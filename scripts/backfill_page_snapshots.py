"""One-off: fill community_scans.page_snapshot from the Redis scan cache.

Rows captured before migration t35 have no page snapshot, so their tool page carries
noindex ("findings-not-stored") and stays out of /sitemap-tools.xml until the catalog
loop re-scans them. This copies the top findings from each row's cached scan (fresh
1 h copy, else the 7-day stale copy) into the row. It reads the cache only: it never
scans, and it skips a row whose cached scan is older than the row (beyond the same
one-hour tolerance the tool page uses: the row is written just after the scan).

Nothing runs this automatically. Run it once after deploying t35, in a one-off
container of the backend image (same env as the backend):

    python3 scripts/backfill_page_snapshots.py --dry-run   # count only, writes nothing
    python3 scripts/backfill_page_snapshots.py             # write the snapshots
    python3 scripts/backfill_page_snapshots.py --limit 500 # at most 500 rows

Safe to run again: only rows whose snapshot is still null are touched.
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

logger = logging.getLogger("backfill_page_snapshots")


async def backfill(session_factory, *, dry_run: bool, limit: int | None,
                   batch: int = 200) -> dict[str, int]:
    """Fill null snapshots from the cache. Returns counts: seen, filled, no_cache, stale."""
    from sqlalchemy import select, update

    from src.api.public_scan_router import page_snapshot
    from src.api.tool_pages_router import _CACHE_SKEW, Coord, _aware, _parse_when, cached_scan
    from src.models import CommunityScan

    counts = {"seen": 0, "filled": 0, "no_cache": 0, "stale": 0}
    last_id = None
    while limit is None or counts["seen"] < limit:
        async with session_factory() as db:
            q = (select(CommunityScan.id, CommunityScan.surface, CommunityScan.owner,
                        CommunityScan.repo, CommunityScan.last_scanned_at)
                 .where(CommunityScan.page_snapshot.is_(None))
                 .order_by(CommunityScan.id).limit(batch))
            if last_id is not None:
                q = q.where(CommunityScan.id > last_id)
            rows = (await db.execute(q)).all()
            if not rows:
                break
            for rid, surface, owner, repo, scanned in rows:
                last_id = rid
                if limit is not None and counts["seen"] >= limit:
                    break
                counts["seen"] += 1
                data = await cached_scan(Coord((surface or "github").lower(), owner, repo))
                if data is None:
                    counts["no_cache"] += 1
                    continue
                when = _parse_when(data.get("scanned_at"))
                if when is not None and scanned is not None \
                        and when < _aware(scanned) - _CACHE_SKEW:
                    counts["stale"] += 1
                    continue
                snap = page_snapshot(data)
                if snap is None:
                    counts["no_cache"] += 1
                    continue
                counts["filled"] += 1
                if not dry_run:
                    await db.execute(update(CommunityScan).where(CommunityScan.id == rid)
                                     .values(page_snapshot=snap))
            if not dry_run:
                await db.commit()
    return counts


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--dry-run", action="store_true", help="count only; write nothing")
    ap.add_argument("--limit", type=int, default=None, help="at most this many rows")
    args = ap.parse_args(argv)

    from src.observability import setup_logging
    setup_logging()
    from src.database import async_session

    counts = asyncio.run(backfill(async_session, dry_run=args.dry_run, limit=args.limit))
    verb = "would fill" if args.dry_run else "filled"
    logger.info("page snapshots: %d rows without one, %s %d, %d not in the cache, "
                "%d cache older than the row", counts["seen"], verb, counts["filled"],
                counts["no_cache"], counts["stale"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
