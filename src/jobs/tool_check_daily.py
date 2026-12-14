"""Copy finished days of per-tool, per-app check counts from Redis into Postgres.

``src.tool_checks`` counts checks per tool and app in Redis (kept 14 days, distinct
callers 3 days, and Redis may evict them). This job writes each finished UTC day into
``tool_check_daily`` so the counts outlive Redis. It runs from the 6-hour scheduler
loop and copies yesterday and the day before (a missed night is caught up on the next
run). Idempotent: rows are upserted on (day, client, page_key), and a re-run keeps the
larger of the stored and the read value, so a later read of a key Redis has since
evicted never lowers a stored count. Each run also deletes rows older than 13 months
(Legal section 5), and a distinct-caller estimate under 5 is stored as NULL.

Counts only. Nothing here reads or writes an IP, a User-Agent, an install ID, a session
or an account; no public route reads the table.
"""
from __future__ import annotations

import logging
from datetime import date, datetime, timedelta, timezone
from urllib.parse import unquote

from sqlalchemy import func
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

logger = logging.getLogger(__name__)

DAYS_BACK = 2
MIN_UNIQUES = 5  # distinct-caller estimates below this are stored as NULL
KEEP_MONTHS = 13  # Legal section 5: daily totals per tool kept up to 13 months
_MAX_OWNER = 255
_MAX_REPO = 1024


def coordinates(page_key: str) -> tuple[str, str, str] | None:
    """(surface, owner, repo) for a page key, as community_scans, repo_claims and
    tool_watches name a tool; None for a key that is not a tool page."""
    if page_key.startswith("/check/mcp?endpoint="):
        url = unquote(page_key[len("/check/mcp?endpoint="):])
        return ("mcp", "mcp", url) if url else None
    if page_key.startswith("/check/pkg/"):
        parts = page_key[len("/check/pkg/"):].split("/", 1)
        if len(parts) == 2 and parts[0] and parts[1]:
            return parts[0], parts[0], parts[1]
        return None
    if page_key.startswith("/check/skill/"):
        parts = page_key[len("/check/skill/"):].split("/", 1)
        if len(parts) == 2 and parts[0] and parts[1]:
            return "openclaw", parts[0], parts[1]
        return None
    if page_key.startswith("/check/"):
        parts = page_key[len("/check/"):].split("/", 1)
        if len(parts) == 2 and parts[0] and parts[1]:
            return "github", parts[0], parts[1]
    return None


async def copy_day(db: AsyncSession, day: date) -> int | None:
    """Upsert one day's counts. The number of rows written, or None when Redis could
    not be read (nothing is written then)."""
    from src import tool_checks
    from src.models import ToolCheckDaily

    counts = await tool_checks.day_client_counts(day)
    if counts is None:
        return None
    rows = []
    for client, per_tool in counts.items():
        for page_key, (checks, uniques) in per_tool.items():
            coords = coordinates(page_key)
            if coords is None or len(page_key) > 1024:
                continue
            surface, owner, repo = coords
            if len(surface) > 16 or len(owner) > _MAX_OWNER or len(repo) > _MAX_REPO:
                continue
            # An estimate can't exceed the checks it came from. Under MIN_UNIQUES it is
            # stored as NULL: "2 machines checked this tool on this day", joined with
            # watches or claims, can point to one person.
            approx = min(int(uniques), int(checks))
            rows.append({"day": day, "page_key": page_key, "client": client,
                         "surface": surface, "owner": owner, "repo": repo,
                         "checks": int(checks),
                         "approx_uniques": approx if approx >= MIN_UNIQUES else None})
    for i in range(0, len(rows), 500):
        stmt = insert(ToolCheckDaily).values(rows[i:i + 500])
        stmt = stmt.on_conflict_do_update(
            constraint="uq_tool_check_daily_day_client_key",
            set_={
                "checks": func.greatest(ToolCheckDaily.checks, stmt.excluded.checks),
                "approx_uniques": func.greatest(ToolCheckDaily.approx_uniques,
                                                stmt.excluded.approx_uniques),
                "updated_at": func.now(),
            },
        )
        await db.execute(stmt)
    return len(rows)


def retention_cutoff(today: date, months: int = KEEP_MONTHS) -> date:
    """The first day still kept: the same day of the month ``months`` months back
    (clamped to that month's last day)."""
    import calendar

    y, m = divmod(today.year * 12 + today.month - 1 - months, 12)
    m += 1
    return date(y, m, min(today.day, calendar.monthrange(y, m)[1]))


async def prune(db: AsyncSession, today: date) -> int:
    """Delete rows older than KEEP_MONTHS. The number deleted."""
    from sqlalchemy import delete

    from src.models import ToolCheckDaily

    res = await db.execute(
        delete(ToolCheckDaily).where(ToolCheckDaily.day < retention_cutoff(today)))
    return int(res.rowcount or 0)


async def run_tool_check_daily(db: AsyncSession, today: date | None = None,
                               days_back: int = DAYS_BACK) -> dict[str, int | None]:
    """Copy the last ``days_back`` finished days (never today, which is still
    counting), then delete rows past the retention. {day: rows written, or None if
    Redis was unreadable; "pruned": rows deleted}. The caller commits."""
    today = today or datetime.now(timezone.utc).date()
    out: dict[str, int | None] = {}
    for i in range(1, days_back + 1):
        day = today - timedelta(days=i)
        out[day.isoformat()] = await copy_day(db, day)
    out["pruned"] = await prune(db, today)
    logger.info("tool check daily copy: %s", out)
    return out
