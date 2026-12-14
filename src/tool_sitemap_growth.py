"""The tool sitemap grows by itself as Google indexes it.

/sitemap-tools.xml lists the first N indexable tool pages (src/api/tool_pages_router.py).
N is the larger of ``settings.tool_pages_sitemap_size`` (the floor) and the size stored in
``tool_sitemap_steps`` (the newest row). After each complete weekly Search Console run
(src/gsc_report.py), ``maybe_step`` moves N one rung up ``LADDER`` when:

* the last TWO complete runs each found at least ``THRESHOLD`` of the tool-sitemap URLs
  they inspected indexed (a sampled run counts by its sample: URL Inspection allows 2,000
  calls a day, so above ``gsc_inspect_budget`` a run inspects a sample, and its ratio is
  the estimate);
* both runs measured the size in use now (each run records it in
  ``counts["tool_sitemap_size"]``), so runs taken at an older size never count;
* each inspected at least ``MIN_INSPECTED`` tool URLs (or every one listed), so a run cut
  short doesn't decide on a handful of URLs;
* the last step is at least a week old (never more than one step a week);
* N is not at the top of the ladder.

No review gate (owner decision 2026-12-14); every step is logged and stored.
"""
from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.config import settings

logger = logging.getLogger(__name__)

LADDER: tuple[int, ...] = (150, 300, 600, 1200, 2500, 5000, 10000)
THRESHOLD = 0.70
RUNS_NEEDED = 2
MIN_INSPECTED = 30
MIN_STEP_GAP = timedelta(days=7)
SIZE_KEY = "tool_sitemap_size"


def floor_size() -> int:
    return max(0, int(settings.tool_pages_sitemap_size))


def effective_size(stored: int | None) -> int:
    """The size in use: the config floor or the stored step, whichever is larger."""
    return max(floor_size(), int(stored or 0))


def next_step(size: int) -> int | None:
    """The next rung above ``size``; None at (or past) the top of the ladder."""
    return next((s for s in LADDER if s > size), None)


@dataclass
class StepState:
    stored: int | None
    stepped_at: datetime | None

    @property
    def size(self) -> int:
        return effective_size(self.stored)


async def state(db: AsyncSession) -> StepState:
    """The newest stored step (none yet: the floor alone). A read error is "none"."""
    from src.models import ToolSitemapStep

    try:
        row = (await db.execute(
            select(ToolSitemapStep.size, ToolSitemapStep.stepped_at)
            .order_by(ToolSitemapStep.stepped_at.desc()).limit(1))).first()
    except Exception:  # noqa: BLE001 - the floor still holds
        logger.warning("tool sitemap step read failed", exc_info=True)
        return StepState(None, None)
    return StepState(row[0], row[1]) if row else StepState(None, None)


async def current_size(db: AsyncSession) -> int:
    return (await state(db)).size


def _complete(run: Any) -> bool:
    """An ok run that inspected everything it chose (a run cut short by quota is
    ``partial``)."""
    if getattr(run, "status", None) != "ok":
        return False
    if getattr(run, "partial", False):
        return False
    return not (run.counts or {}).get("partial")


def _run_size(run: Any) -> int | None:
    v = (run.counts or {}).get(SIZE_KEY)
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def _inspected_enough(run: Any) -> bool:
    c = (run.counts or {}).get("tools") or {}
    inspected, listed = int(c.get("inspected") or 0), int(c.get("listed") or 0)
    return inspected > 0 and inspected >= min(MIN_INSPECTED, listed)


def decide_step(runs: list[Any], size: int, last_step_at: datetime | None,
                now: datetime) -> int | None:
    """The size to step to, or None. ``runs``: the newest complete runs, newest first."""
    from src.gsc_report import tool_indexed_ratio

    target = next_step(size)
    if target is None:
        return None
    if last_step_at is not None and now - last_step_at < MIN_STEP_GAP:
        return None
    recent = runs[:RUNS_NEEDED]
    if len(recent) < RUNS_NEEDED:
        return None
    for run in recent:
        if _run_size(run) != size or not _inspected_enough(run):
            return None
        ratio = tool_indexed_ratio(run)
        if ratio is None or ratio < THRESHOLD:
            return None
    return target


async def _recent_complete_runs(db: AsyncSession, n: int = RUNS_NEEDED) -> list[Any]:
    """The newest ``n`` complete runs. Partial runs are skipped, not counted as a break:
    they measured too little to say either way."""
    from src.models import GscRun

    runs = (await db.execute(select(GscRun).where(GscRun.status == "ok")
                             .order_by(GscRun.started_at.desc()).limit(n * 5))).scalars().all()
    return [r for r in runs if _complete(r)][:n]


async def maybe_step(db: AsyncSession, now: datetime | None = None) -> int | None:
    """Step the tool sitemap up one rung if the rule allows; returns the new size. Adds
    the row; the caller commits."""
    from src.gsc_report import tool_indexed_ratio
    from src.models import ToolSitemapStep

    now = now or datetime.now(timezone.utc)
    st = await state(db)
    size = st.size
    runs = await _recent_complete_runs(db)
    target = decide_step(runs, size, st.stepped_at, now)
    if target is None:
        return None
    ratios = [round(tool_indexed_ratio(r) or 0.0, 4) for r in runs[:RUNS_NEEDED]]
    db.add(ToolSitemapStep(id=uuid.uuid4(), stepped_at=now, previous_size=size, size=target,
                           run_ids=[str(r.id) for r in runs[:RUNS_NEEDED]], ratios=ratios))
    await db.flush()
    logger.info("Tool sitemap stepped up from %d to %d pages (indexed share %s in the "
                "last two Search Console runs)", size, target,
                ", ".join(f"{x:.0%}" for x in ratios))
    try:
        from src.api.tool_pages_router import reset_index_cache
        reset_index_cache()  # this process; the others within the cache's 10 minutes
    except Exception:  # noqa: BLE001
        pass
    return target


async def summary(db: AsyncSession) -> dict:
    """What the admin tile shows: pages listed, the next rung, the last step's date."""
    st = await state(db)
    return {"size": st.size, "floor": floor_size(), "next_size": next_step(st.size),
            "threshold": THRESHOLD, "last_step_at": st.stepped_at}
