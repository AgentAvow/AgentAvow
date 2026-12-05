"""Merge stored PyPI rows that are one project under two spellings (2026-12-05).

PyPI treats ``typing_extensions`` and ``typing-extensions`` as one project (PEP 503), but
``community_scans`` kept one row per spelling a scan was asked with, so Browse and the
tool pages could show two answers for one package. New scans store the PEP 503 form
(``src/package_names.py``); this one-off folds the old rows into it:

* rows are grouped by the PEP 503 form of their name;
* the most recently scanned row of a group is kept (its answer is the newest) and
  renamed to the PEP 503 form; it keeps the earliest ``first_scanned_at``, the summed
  ``scan_count`` and the best adoption figures of the group;
* the other rows of the group are deleted;
* a lone row stored under another spelling is renamed.

Dry run by default: it prints the plan and writes nothing. ``--apply`` writes one group
per transaction. Watches, claims and the Redis scan cache are not touched (the cache
expires within 7 days; the next scan writes the PEP 503 key). Run on the host,
one-off container, nice 19:

    python3 scripts/merge_pypi_spellings.py --dry-run [--json-out /tmp/pypi-merge.json]
    python3 scripts/merge_pypi_spellings.py --apply
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.package_names import pypi_canonical  # noqa: E402


def plan(rows: list) -> list[dict]:
    """The merges for ``rows`` (``community_scans`` pypi rows): one dict per group that
    changes, ``keep`` (the row id kept), ``drop`` (ids deleted), ``rename_to`` and the
    merged values. Pure: tests call it on plain objects."""
    groups: dict[str, list] = {}
    for r in rows:
        groups.setdefault(pypi_canonical(r.repo), []).append(r)
    out: list[dict] = []
    for canon, members in sorted(groups.items()):
        if len(members) == 1 and members[0].repo == canon:
            continue
        members = sorted(members, key=lambda r: (r.last_scanned_at is not None,
                                                 r.last_scanned_at), reverse=True)
        keep, drop = members[0], members[1:]
        firsts = [r.first_scanned_at for r in members if r.first_scanned_at is not None]
        adopted = [r for r in members if r.adoption_count is not None]
        best = max(adopted, key=lambda r: r.adoption_count) if adopted else None
        values = {"repo": canon, "full_name": f"pypi:{canon}",
                  "scan_count": sum(int(r.scan_count or 1) for r in members)}
        if firsts:
            values["first_scanned_at"] = min(firsts)
        if best is not None and best is not keep:
            values.update(adoption_score=best.adoption_score,
                          adoption_count=best.adoption_count,
                          adoption_unit=best.adoption_unit)
        out.append({"name": canon, "keep": keep.id, "keep_spelling": keep.repo,
                    "keep_decision": keep.decision, "keep_score": keep.trust_score,
                    "drop": [r.id for r in drop],
                    "drop_spellings": [r.repo for r in drop],
                    "drop_answers": [(r.decision, r.trust_score) for r in drop],
                    "values": values})
    return out


async def run(apply: bool, session_factory=None) -> list[dict]:
    from sqlalchemy import delete, select, update

    from src.models import CommunityScan

    if session_factory is None:
        from src.database import async_session as session_factory

    async with session_factory() as db:
        rows = (await db.execute(
            select(CommunityScan).where(CommunityScan.surface == "pypi"))).scalars().all()
        merges = plan(list(rows))
        if not apply:
            return merges
        for m in merges:
            # Drop first: the kept row takes the PEP 503 name, which a dropped row may hold.
            if m["drop"]:
                await db.execute(delete(CommunityScan).where(CommunityScan.id.in_(m["drop"])))
            await db.execute(update(CommunityScan).where(CommunityScan.id == m["keep"])
                             .values(**m["values"]))
            await db.commit()
    return merges


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="print only (the default)")
    mode.add_argument("--apply", action="store_true", help="merge the rows")
    ap.add_argument("--json-out", type=Path, help="write the plan here")
    args = ap.parse_args()
    merges = asyncio.run(run(bool(args.apply)))
    dropped = sum(len(m["drop"]) for m in merges)
    print(f"{'applied' if args.apply else 'dry run'}: {len(merges)} PyPI projects stored "
          f"under another spelling; {dropped} duplicate rows "
          f"{'deleted' if args.apply else 'to delete'}")
    for m in merges:
        others = ", ".join(f"{s} ({d}, {sc})" for s, (d, sc)
                           in zip(m["drop_spellings"], m["drop_answers"], strict=True))
        print(f"  {m['name']}: keep {m['keep_spelling']} ({m['keep_decision']}, "
              f"{m['keep_score']})" + (f"; drop {others}" if others else ""))
    if args.json_out:
        args.json_out.write_text(json.dumps(merges, indent=1, default=str))
        print(f"wrote {args.json_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
