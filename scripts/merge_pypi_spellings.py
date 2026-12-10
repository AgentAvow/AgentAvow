"""Merge stored PyPI data that is one project under two spellings (2026-12-05).

PyPI treats ``typing_extensions`` and ``typing-extensions`` as one project (PEP 503), but
we stored one row per spelling a scan, watch or claim was asked with, so Browse and the
tool pages could show two answers for one package. New writes use the PEP 503 form
(``src/package_names.py``); this one-off moves the old data to it:

* ``community_scans``: rows are grouped by the PEP 503 form of their name. The row
  kept is the one with the STRICTEST answer (Do not connect, then Review, then Safe;
  the newest scan breaks a tie), renamed to the PEP 503 form. It keeps the earliest
  ``first_scanned_at``, the summed ``scan_count`` and the best adoption figures of the
  group. The other rows are deleted. Groups whose rows disagree on the answer are
  printed on their own, to read before ``--apply``. A lone row under another spelling
  is renamed.
* ``tool_watches`` and ``repo_claims``: renamed to the PEP 503 form. When the same
  watcher (or account) already has one under that name, the duplicate is deleted (a
  claim keeps its verified copy).
* ``scan_history``: ``repo`` and ``full_name`` renamed, so a package keeps one timeline.

Dry run by default: it prints the plan and writes nothing. ``--apply`` needs
``--backup PATH``: every row it will delete is written there as JSON first, and
nothing is changed if that write fails. One transaction for the whole pass. The Redis
scan cache is not touched (reads fall back to an old-spelling key; it expires within 7
days). Run on the host, one-off container, nice 19:

    python3 scripts/merge_pypi_spellings.py --dry-run [--json-out /tmp/pypi-merge.json]
    python3 scripts/merge_pypi_spellings.py --apply --backup /work/backups/pypi-merge.json
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.package_names import pypi_canonical  # noqa: E402

_STRICTNESS = {"do_not_connect": 3, "review": 2, "safe": 1}
_EPOCH = datetime.min.replace(tzinfo=timezone.utc)


def _at(v) -> datetime:
    if v is None:
        return _EPOCH
    return v if v.tzinfo else v.replace(tzinfo=timezone.utc)


def _strictness(r) -> tuple:
    """Sort key: the strictest answer first, then the newest scan."""
    return (_STRICTNESS.get(r.decision or "", 0), _at(r.last_scanned_at))


def plan(rows: list) -> list[dict]:
    """The merges for ``rows`` (``community_scans`` pypi rows): one dict per group that
    changes, ``keep`` (the row id kept), ``drop`` (ids deleted), ``conflict`` (the
    group's rows disagree on the answer) and the values written to the kept row. Pure:
    tests call it on plain objects."""
    groups: dict[str, list] = {}
    for r in rows:
        groups.setdefault(pypi_canonical(r.repo), []).append(r)
    out: list[dict] = []
    for canon, members in sorted(groups.items()):
        if len(members) == 1 and members[0].repo == canon:
            continue
        members = sorted(members, key=_strictness, reverse=True)
        keep, drop = members[0], members[1:]
        firsts = [r.first_scanned_at for r in members if r.first_scanned_at is not None]
        adopted = [r for r in members if r.adoption_count is not None]
        best = max(adopted, key=lambda r: r.adoption_count) if adopted else None
        values = {"repo": canon, "full_name": f"pypi:{canon}",
                  "scan_count": sum(int(r.scan_count or 1) for r in members)}
        if firsts:
            values["first_scanned_at"] = min(firsts, key=_at)
        if best is not None and best is not keep:
            values.update(adoption_score=best.adoption_score,
                          adoption_count=best.adoption_count,
                          adoption_unit=best.adoption_unit)
        out.append({"name": canon, "keep": keep.id, "keep_spelling": keep.repo,
                    "keep_decision": keep.decision, "keep_score": keep.trust_score,
                    "drop": [r.id for r in drop],
                    "drop_spellings": [r.repo for r in drop],
                    "drop_answers": [(r.decision, r.trust_score) for r in drop],
                    "conflict": len({r.decision for r in members}) > 1,
                    "values": values})
    return out


def rename_plan(rows: list, scope: str | tuple[str, ...],
                prefer_verified: bool = False) -> tuple[list, list]:
    """(renames, drops) for watch or claim rows: each row moves to its PEP 503 name;
    when one ``scope`` (watcher / account) holds the name twice, one is kept (a
    verified claim, else the one already spelled right, else the newest).

    ``scope`` may name several columns: watches are scoped by (watcher_id,
    email_watch_id), because a watch by email has no watcher_id and two different
    people's email watches must never be merged."""
    cols = (scope,) if isinstance(scope, str) else tuple(scope)
    groups: dict[tuple, list] = {}
    for r in rows:
        key = tuple(getattr(r, c, None) for c in cols)
        groups.setdefault((key, pypi_canonical(r.repo)), []).append(r)
    renames, drops = [], []
    for (_s, canon), members in groups.items():
        if len(members) == 1 and members[0].repo == canon:
            continue
        members = sorted(members, key=lambda r: (
            prefer_verified and getattr(r, "status", None) == "verified",
            r.repo == canon, _at(r.created_at)), reverse=True)
        keep = members[0]
        if keep.repo != canon:
            renames.append((keep.id, canon))
        drops.extend(members[1:])
    return renames, drops


def _row_dict(r) -> dict:
    return {c.name: getattr(r, c.key) for c in r.__table__.columns}


async def run(apply: bool, session_factory=None, backup: Path | None = None) -> dict:
    from sqlalchemy import delete, select, update
    from sqlalchemy.orm import undefer

    from src.models import CommunityScan, RepoClaim, ScanHistory, ToolWatch

    if apply and backup is None:
        raise SystemExit("--apply needs --backup PATH (every deleted row is written there)")
    if session_factory is None:
        from src.database import async_session as session_factory

    async with session_factory() as db:
        scans = (await db.execute(select(CommunityScan).options(
            undefer(CommunityScan.page_snapshot)).where(
            CommunityScan.surface == "pypi"))).scalars().all()
        merges = plan(list(scans))
        watches = (await db.execute(select(ToolWatch).where(
            ToolWatch.surface == "pypi"))).scalars().all()
        w_ren, w_drop = rename_plan(list(watches), ("watcher_id", "email_watch_id"))
        claims = (await db.execute(select(RepoClaim).where(
            RepoClaim.surface == "pypi"))).scalars().all()
        c_ren, c_drop = rename_plan(list(claims), "entity_id", prefer_verified=True)
        history = (await db.execute(select(ScanHistory.id, ScanHistory.repo).where(
            ScanHistory.surface == "pypi"))).all()
        h_ren = [(i, pypi_canonical(repo)) for i, repo in history
                 if repo != pypi_canonical(repo)]
        by_id = {r.id: r for r in scans}
        report = {"community": merges,
                  "watches": {"rename": len(w_ren), "drop": [str(r.id) for r in w_drop]},
                  "claims": {"rename": len(c_ren), "drop": [str(r.id) for r in c_drop]},
                  "history_renamed": len(h_ren)}
        if not apply:
            return report
        deleted = {
            "community_scans": [_row_dict(by_id[i]) for m in merges for i in m["drop"]],
            "tool_watches": [_row_dict(r) for r in w_drop],
            "repo_claims": [_row_dict(r) for r in c_drop],
        }
        backup.write_text(json.dumps(deleted, indent=1, default=str))  # before any change
        # Deletes first: a kept row takes the PEP 503 name a dropped row may hold.
        drop_scans = [i for m in merges for i in m["drop"]]
        if drop_scans:
            await db.execute(delete(CommunityScan).where(CommunityScan.id.in_(drop_scans)))
        if w_drop:
            await db.execute(delete(ToolWatch).where(ToolWatch.id.in_([r.id for r in w_drop])))
        if c_drop:
            await db.execute(delete(RepoClaim).where(RepoClaim.id.in_([r.id for r in c_drop])))
        for m in merges:
            await db.execute(update(CommunityScan).where(CommunityScan.id == m["keep"])
                             .values(**m["values"]))
        for i, canon in w_ren:
            await db.execute(update(ToolWatch).where(ToolWatch.id == i).values(repo=canon))
        for i, canon in c_ren:
            await db.execute(update(RepoClaim).where(RepoClaim.id == i)
                             .values(repo=canon, full_name=f"pypi:{canon}"))
        for i, canon in h_ren:
            await db.execute(update(ScanHistory).where(ScanHistory.id == i)
                             .values(repo=canon, full_name=f"pypi:{canon}"))
        await db.commit()
    return report


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="print only (the default)")
    mode.add_argument("--apply", action="store_true", help="merge the rows")
    ap.add_argument("--backup", type=Path, help="JSON file for every deleted row (--apply)")
    ap.add_argument("--json-out", type=Path, help="write the plan here")
    args = ap.parse_args()
    report = asyncio.run(run(bool(args.apply), backup=args.backup))
    merges = report["community"]
    dropped = sum(len(m["drop"]) for m in merges)
    print(f"{'applied' if args.apply else 'dry run'}: {len(merges)} PyPI projects stored "
          f"under another spelling; {dropped} duplicate catalog rows "
          f"{'deleted' if args.apply else 'to delete'}; watches {report['watches']['rename']} "
          f"renamed, {len(report['watches']['drop'])} duplicates; claims "
          f"{report['claims']['rename']} renamed, {len(report['claims']['drop'])} "
          f"duplicates; {report['history_renamed']} history rows renamed")
    conflicts = [m for m in merges if m["conflict"]]
    if conflicts:
        print(f"{len(conflicts)} groups whose spellings disagree on the answer "
              "(the strictest is kept). CHECK THESE BEFORE --apply:")
    for title, rows in (("", conflicts),
                        ("other groups:", [m for m in merges if not m["conflict"]])):
        if title and rows:
            print(title)
        for m in rows:
            others = ", ".join(f"{s} ({d}, {sc})" for s, (d, sc)
                               in zip(m["drop_spellings"], m["drop_answers"], strict=True))
            print(f"  {m['name']}: keep {m['keep_spelling']} ({m['keep_decision']}, "
                  f"{m['keep_score']})" + (f"; drop {others}" if others else ""))
    if args.apply:
        print(f"deleted rows backed up to {args.backup}")
    if args.json_out:
        args.json_out.write_text(json.dumps(report, indent=1, default=str))
        print(f"wrote {args.json_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
