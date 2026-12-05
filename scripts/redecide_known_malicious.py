"""Re-decide stored package answers against our known-malicious list (2026-12-05).

A scan applies ``src/scanner/known_malicious.json`` when it runs. A package scanned
before its entry was added keeps its old answer in ``community_scans`` until a re-scan,
and a package the registry has since removed (PyPI took confext down) may never be
re-scanned. Reads apply the list already (the scan cache, Browse and the tool page:
``known_malicious.apply_to_result`` / ``listed_answer``); this one-off moves the stored
rows too, so the row itself, the Trust Index and every count agree.

For each stored npm / PyPI / crates row whose name an active entry lists and whose
answer is not already Do not connect:

* the scanned version comes from the row's page snapshot (``package_version``), else
  the cached scan (fresh, then the 7-day copy);
* a listed version moves to Do not connect with the reason a fresh scan gives;
* with no version known, a package the registry no longer serves at all (a malware
  takedown, ``artifact_fetch.package_gone``) moves too: our list names it and there is
  nothing left to re-scan;
* anything else is listed as unresolved and left alone (a re-scan decides it).

Dry run by default: it prints what would move and writes nothing. ``--apply`` writes,
one UPDATE per row guarded on the row's answer being unchanged, committed every
``--batch`` rows. Run on the host, one-off container, nice 19:

    python3 scripts/redecide_known_malicious.py --dry-run [--json-out /tmp/km.json]
    python3 scripts/redecide_known_malicious.py --apply
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.scanner import known_malicious  # noqa: E402
from src.scanner.verdict import DECISION_DO_NOT_CONNECT  # noqa: E402

BATCH = 200


async def _cached_version(surface: str, name: str) -> str | None:
    """The version the cached scan of this package read (fresh, then stale copy)."""
    try:
        from src.api.public_scan_router import _get_cached, _get_stale_cached

        data = await _get_cached(surface, name) or await _get_stale_cached(surface, name)
        return known_malicious.stored_version(data) if isinstance(data, dict) else None
    except Exception:  # noqa: BLE001 — no cache: unknown
        return None


async def _gone(surface: str, name: str) -> bool:
    from src.scanner.artifact_fetch import package_gone

    try:
        return await package_gone(surface, name)
    except Exception:  # noqa: BLE001 — unknown is not gone
        return False


def _removed_answer() -> tuple[str, str]:
    from src.scanner.verdict import decide

    d = decide({"incident_history": {"current_version_affected": True}})
    return d.decision, d.reason


async def community_moves(apply: bool, batch: int = BATCH, session_factory=None, *,
                          cached_version=_cached_version, gone=_gone,
                          ) -> tuple[list[dict], list[dict]]:
    """(moves, unresolved). ``cached_version`` and ``gone`` are injectable for tests."""
    from sqlalchemy import select, update
    from sqlalchemy.orm import undefer

    from scripts.redecide_stricter_safe import uncertified_grade
    from src.models import CommunityScan

    if session_factory is None:
        from src.database import async_session as session_factory

    moves: list[dict] = []
    unresolved: list[dict] = []
    pending = 0
    q = (select(CommunityScan).options(undefer(CommunityScan.page_snapshot))
         .where(CommunityScan.surface.in_(known_malicious.PACKAGE_SURFACES)))
    async with session_factory() as reader, session_factory() as writer:
        rows = [r for r in (await reader.execute(q)).scalars()
                if known_malicious.is_listed_name(r.surface, r.repo)
                and r.decision != DECISION_DO_NOT_CONNECT]
        for r in rows:
            snap = r.page_snapshot if isinstance(r.page_snapshot, dict) else None
            version = (snap or {}).get("package_version") or await cached_version(
                r.surface, r.repo)
            row = {"surface": r.surface, "name": r.repo, "version": version,
                   "old_decision": r.decision, "old_reason": r.decision_reason}
            new = known_malicious.listed_answer(r.surface, r.repo, version) if version \
                else None
            how = "listed version"
            if new is None and not version and await gone(r.surface, r.repo):
                new, how = _removed_answer(), "removed from the registry"
            if new is None:
                unresolved.append({**row, "why": "version not listed" if version
                                   else "version unknown and still on the registry"})
                continue
            grade = uncertified_grade(r.grade, r.trust_score, r.critical)
            moves.append({**row, "new_decision": new[0], "new_reason": new[1], "how": how})
            if not apply:
                continue
            values = {"decision": new[0], "decision_reason": new[1], "grade": grade}
            if version and snap is not None and not snap.get("package_version"):
                values["page_snapshot"] = {**snap, "package_version": version}
            await writer.execute(
                update(CommunityScan)
                .where(CommunityScan.id == r.id,
                       CommunityScan.decision.is_not_distinct_from(r.decision),
                       CommunityScan.decision_reason.is_not_distinct_from(
                           r.decision_reason))
                .values(**values))
            pending += 1
            if pending >= batch:
                await writer.commit()
                pending = 0
        if apply and pending:
            await writer.commit()
    return moves, unresolved


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="print only (the default)")
    mode.add_argument("--apply", action="store_true", help="write the moves")
    ap.add_argument("--batch", type=int, default=BATCH, help="rows per commit")
    ap.add_argument("--json-out", type=Path, help="write every move and unresolved row")
    args = ap.parse_args()
    apply = bool(args.apply)

    moves, unresolved = asyncio.run(community_moves(apply, batch=max(1, args.batch)))
    print(f"{'applied' if apply else 'dry run'}: {len(moves)} stored answers -> Do not "
          f"connect (known-malicious list); {len(unresolved)} listed by name but left "
          "alone")
    for m in moves:
        print(f"  {m['surface']}:{m['name']}@{m['version'] or '?'} ({m['how']}): "
              f"{m['old_decision']} -> {m['new_decision']}")
    for u in unresolved:
        print(f"  left alone {u['surface']}:{u['name']}@{u['version'] or '?'}: {u['why']}")
    if args.json_out:
        args.json_out.write_text(json.dumps({"moves": moves, "unresolved": unresolved},
                                            indent=1))
        print(f"wrote {args.json_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
