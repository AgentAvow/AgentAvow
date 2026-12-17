"""Vulnerability watch lane 1: review the pending re-scan list and re-scan approved rows.

The watch job (``src/jobs/vuln_watch.py``) only LISTS stored answers a new advisory may
change. Re-scans start approval-first (Kenne, #690): this script is that approval.

    python3 scripts/vuln_watch_approve.py                 # print the pending list
    python3 scripts/vuln_watch_approve.py --approve now   # every KEV / malware / critical
    python3 scripts/vuln_watch_approve.py --approve GHSA-xxxx-xxxx-xxxx,MAL-2026-1  # by advisory
    python3 scripts/vuln_watch_approve.py --approve 1,3   # by position (can shift if the
                                                          # watch pass adds entries meanwhile)
    python3 scripts/vuln_watch_approve.py --approve all
    python3 scripts/vuln_watch_approve.py --drop 2,4      # take off the list, no re-scan

Each approved stored answer gets one forced fresh scan (once per tool, however many of
its advisories were approved) through the same code the public routes use, so the
stored answer, Browse and badges update as for any scan (a worse answer is public at
once). Rows that people watch are then re-checked by the normal watch pass, which sends
their email / webhook alerts. Prints before -> after per tool. Run on the host, one-off
container, nice 19.

Rules (Kenne, #710 review 2026-12-15):

* An entry leaves the pending list only once its re-scan really happened: the row's
  ``last_scanned_at`` moved forward. ``public_scan`` can hand back the cached result
  without scanning (low GitHub budget) or stop waiting on a big repo, and a one-off
  ``asyncio.run`` then cancels the background scan. Those rows print NOT RE-SCANNED
  and stay pending.
* The list is never written back from the copy read at start: approved pairs are
  removed from a fresh read (``vuln_watch.remove_pending``), so entries the watch pass
  added during the run survive.
* Decision 5 (a better answer waits for a confirming second scan) is not applied by
  this forced scan yet: a better answer goes public at once and prints BETTER. Tracked
  in #764.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


async def _load(redis) -> list[dict]:
    from src.jobs.vuln_watch import PENDING_KEY
    raw = await redis.get(PENDING_KEY)
    return json.loads(raw) if raw else []


def _print(pending: list[dict]) -> None:
    if not pending:
        print("Pending list is empty.")
        return
    for i, e in enumerate(pending, 1):
        dev = " (dev)" if e.get("dev") else ""
        print(f"{i:>3}. [{e.get('priority')}] {e.get('full_name')}  {e.get('advisory')} "
              f"({e.get('reason')}) via {e.get('package')}{dev}")


async def _rescan(db, row) -> None:
    from src.api.public_scan_router import public_scan, scan_package_endpoint
    if row.surface == "github":
        await public_scan(owner=row.owner, repo=row.repo, force=True, db=db)
    else:
        await scan_package_endpoint(row.surface, row.repo, request=None, force=True,
                                    behavioral=False, version=None, wait=None,
                                    stored=False, db=db)


async def approve_entries(chosen: list[dict], rescan_one) -> tuple[set, list[tuple]]:
    """Re-scan each tool in ``chosen`` once. ``rescan_one(full_name)`` re-scans it and
    returns ``(before, after, scanned)`` (None when there is no stored answer). Returns
    the (full_name, advisory) pairs that are done and a report line per tool."""
    from src.jobs.vuln_watch import got_better, got_worse, pending_pair

    by_tool: dict[str, list[dict]] = {}
    for e in chosen:
        by_tool.setdefault(e["full_name"], []).append(e)
    done: set = set()
    report: list[tuple] = []
    for full_name, entries in by_tool.items():
        try:
            res = await rescan_one(full_name)
        except Exception as exc:  # noqa: BLE001 — stays on the list for next time
            report.append((full_name, f"FAILED: {exc}"))
            continue
        if res is None:
            report.append((full_name, "skip: no stored answer"))
            done.update(pending_pair(e) for e in entries)
            continue
        before, after, scanned = res
        if not scanned:
            report.append((full_name, f"NOT RE-SCANNED (cached or still running; "
                                      f"stays pending): {before}"))
            continue
        mark = ("  WORSE" if got_worse(before, after)
                else "  BETTER (unconfirmed)" if got_better(before, after) else "")
        report.append((full_name, f"{before} -> {after}{mark}"))
        done.update(pending_pair(e) for e in entries)
    return done, report


async def run(approve: str | None, drop: str | None) -> int:
    from sqlalchemy import select, update

    from src.database import async_session
    from src.jobs.vuln_watch import pending_pair, remove_pending, select_approved, unmatched_parts
    from src.models import CommunityScan, ToolWatch
    from src.redis_client import get_redis

    redis = get_redis()
    pending = await _load(redis)
    if drop:
        for part in unmatched_parts(pending, drop):
            print(f"No pending entry for {part}.")
        dropped, _ = select_approved(pending, drop)
        pending = await remove_pending(redis, {pending_pair(e) for e in dropped})
        print(f"Dropped {len(dropped)}.")
    if not approve:
        _print(pending)
        return 0
    for part in unmatched_parts(pending, approve):
        print(f"No pending entry for {part}.")
    chosen, _ = select_approved(pending, approve)
    watched = 0

    async def rescan_one(full_name: str):
        nonlocal watched
        async with async_session() as db:
            row = (await db.execute(select(CommunityScan).where(
                CommunityScan.full_name == full_name))).scalars().first()
            if row is None:
                return None
            before, scanned_before = row.decision, row.last_scanned_at
            await _rescan(db, row)
            await db.refresh(row)
            scanned = row.last_scanned_at is not None and (
                scanned_before is None or row.last_scanned_at > scanned_before)
            if scanned:
                # People watching this tool: put their watch first in the next watch
                # pass, which compares against their baseline and sends the alert.
                res = await db.execute(update(ToolWatch).where(
                    ToolWatch.active.is_(True), ToolWatch.surface == row.surface,
                    ToolWatch.owner == row.owner, ToolWatch.repo == row.repo,
                ).values(last_attempt_at=None))
                watched += res.rowcount or 0
                await db.commit()
            return before, row.decision, scanned

    done, report = await approve_entries(chosen, rescan_one)
    for full_name, line in report:
        print(f"  {full_name}: {line}")
    rest = await remove_pending(redis, done)
    if watched:
        from src.jobs.scheduler import _run_watch_rescan
        await _run_watch_rescan(limit=watched)
        print(f"Re-checked {watched} watch(es); alerts went out where an answer changed.")
    print(f"Done: {len(done)} of {len(chosen)} approved entries cleared, "
          f"{len(rest)} still pending.")
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--approve", metavar="SPEC", help="all | now | ADVISORY-ID,... | 1,3,5")
    p.add_argument("--drop", metavar="SPEC", help="remove from the list without re-scanning")
    a = p.parse_args()
    return asyncio.run(run(a.approve, a.drop))


if __name__ == "__main__":
    raise SystemExit(main())
