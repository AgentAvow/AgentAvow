"""Vulnerability watch lane 1: review the pending re-scan list and re-scan approved rows.

The watch job (``src/jobs/vuln_watch.py``) only LISTS stored answers a new advisory may
change. Re-scans start approval-first (Kenne, #690): this script is that approval.

    python3 scripts/vuln_watch_approve.py                 # print the pending list
    python3 scripts/vuln_watch_approve.py --approve now   # every KEV / malware / critical
    python3 scripts/vuln_watch_approve.py --approve 1,3   # by position in the list
    python3 scripts/vuln_watch_approve.py --approve all
    python3 scripts/vuln_watch_approve.py --drop 2,4      # take off the list, no re-scan

Each approved row gets a forced fresh scan through the same code the public routes use,
so the stored answer, Browse and badges update as for any scan (a worse answer is
public at once). Rows that people watch are then re-checked by the normal watch pass,
which sends their email / webhook alerts. Prints before -> after per row. Run on the
host, one-off container, nice 19.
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


async def _save(redis, pending: list[dict]) -> None:
    from src.jobs.vuln_watch import PENDING_KEY
    await redis.set(PENDING_KEY, json.dumps(pending))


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


async def run(approve: str | None, drop: str | None) -> int:
    from sqlalchemy import select, update

    from src.database import async_session
    from src.jobs.vuln_watch import got_worse, select_approved
    from src.models import CommunityScan, ToolWatch
    from src.redis_client import get_redis

    redis = get_redis()
    pending = await _load(redis)
    if drop:
        _dropped, pending = select_approved(pending, drop)
        await _save(redis, pending)
        print(f"Dropped {len(_dropped)}.")
    if not approve:
        _print(pending)
        return 0
    chosen, rest = select_approved(pending, approve)
    watched = 0
    for e in chosen:
        async with async_session() as db:
            row = (await db.execute(select(CommunityScan).where(
                CommunityScan.full_name == e["full_name"]))).scalars().first()
            if row is None:
                print(f"  skip {e['full_name']}: no stored answer")
                continue
            before = row.decision
            try:
                await _rescan(db, row)
            except Exception as exc:  # noqa: BLE001 — keep it on the list for next time
                print(f"  FAILED {e['full_name']}: {exc}")
                rest.append(e)
                continue
            await db.refresh(row)
            after = row.decision
            mark = "  WORSE" if got_worse(before, after) else ""
            print(f"  {e['full_name']}: {before} -> {after}{mark}")
            # People watching this tool: put their watch first in the next watch pass,
            # which compares against their baseline and sends the alert.
            res = await db.execute(update(ToolWatch).where(
                ToolWatch.active.is_(True), ToolWatch.surface == row.surface,
                ToolWatch.owner == row.owner, ToolWatch.repo == row.repo,
            ).values(last_attempt_at=None))
            watched += res.rowcount or 0
            await db.commit()
    await _save(redis, rest)
    if watched:
        from src.jobs.scheduler import _run_watch_rescan
        await _run_watch_rescan(limit=watched)
        print(f"Re-checked {watched} watch(es); alerts went out where an answer changed.")
    print(f"Done: {len(chosen)} approved, {len(rest)} still pending.")
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--approve", metavar="SPEC", help="all | now | 1,3,5")
    p.add_argument("--drop", metavar="SPEC", help="remove from the list without re-scanning")
    a = p.parse_args()
    return asyncio.run(run(a.approve, a.drop))


if __name__ == "__main__":
    raise SystemExit(main())
