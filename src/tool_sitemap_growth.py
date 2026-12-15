"""The tool sitemap grows by itself as Google indexes it.

/sitemap-tools.xml lists the first N indexable tool pages (src/api/tool_pages_router.py).
N is the larger of ``settings.tool_pages_sitemap_size`` (the floor) and the size stored in
``tool_sitemap_steps`` (the newest row). After each complete weekly Search Console run
(src/gsc_report.py), ``maybe_step`` moves N one rung up ``LADDER`` when:

* the last TWO complete runs (status ``ok``; partial and failed runs are skipped), at
  least ``MIN_RUN_GAP`` apart, each found at least ``THRESHOLD`` of the tool-sitemap URLs
  they inspected indexed (a sampled run counts by its sample: URL Inspection allows 2,000
  calls a day, so above ``gsc_inspect_budget`` a run inspects a sample, and its ratio is
  the estimate);
* the newest run listed at least ``MIN_FILL`` of the size: when fewer pages pass the
  quality gate than the sitemap may list, a bigger size would list nothing more;
* both runs measured the size in use now (each run records it in
  ``counts["tool_sitemap_size"]``), so runs taken at an older size never count;
* both runs measured the selection in use now (``counts["tool_sitemap_selection"]``,
  ``tool_sitemap_selection.SELECTION_VERSION``; a run saved before versions were
  recorded counts as version 1): a new selection lists other pages, so its indexed share
  starts over;
* each inspected at least ``MIN_INSPECTED`` tool URLs (or every one listed), so a run cut
  short doesn't decide on a handful of URLs;
* the last step is at least a week old (never more than one step a week);
* the next rung is within ``settings.tool_pages_sitemap_max`` (default 1,200: the top
  until index build times at that size are measured; the admin tile shows the last
  build's time).

No review gate (owner decision 2026-12-14); every step is logged and stored. There is no
step down: a falling indexed share stops growth, nothing more. To shrink the sitemap,
delete rows from ``tool_sitemap_steps`` or lower ``TOOL_PAGES_SITEMAP_MAX``.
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
from src.tool_sitemap_selection import SELECTION_VERSION

logger = logging.getLogger(__name__)

LADDER: tuple[int, ...] = (150, 300, 600, 1200, 2500, 5000, 10000)
THRESHOLD = 0.70
RUNS_NEEDED = 2
MIN_INSPECTED = 30
MIN_STEP_GAP = timedelta(days=7)
MIN_RUN_GAP = timedelta(days=6)
MIN_FILL = 0.90
SIZE_KEY = "tool_sitemap_size"
# The selection version (src/tool_sitemap_selection.py) a run measured; saved next to
# the size in the run's counts.
SELECTION_KEY = "tool_sitemap_selection"


def floor_size() -> int:
    return max(0, int(settings.tool_pages_sitemap_size))


def max_size() -> int:
    """The ceiling: ``settings.tool_pages_sitemap_max``, never past the ladder's top."""
    return max(0, min(int(settings.tool_pages_sitemap_max), LADDER[-1]))


def effective_size(stored: int | None) -> int:
    """The size in use: the config floor or the stored step, whichever is larger, never
    above the ceiling."""
    return min(max(floor_size(), int(stored or 0)), max_size())


def next_step(size: int) -> int | None:
    """The next rung above ``size``; None at the top (the ladder's or the ceiling's)."""
    nxt = next((s for s in LADDER if s > size), None)
    return nxt if nxt is not None and nxt <= max_size() else None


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
        # In a savepoint: a failed read rolls back only itself, not the caller's session.
        async with db.begin_nested():
            row = (await db.execute(
                select(ToolSitemapStep.size, ToolSitemapStep.stepped_at)
                .order_by(ToolSitemapStep.stepped_at.desc()).limit(1))).first()
    except Exception as exc:  # noqa: BLE001 - the floor still holds
        logger.warning("tool sitemap step read failed: %s", type(exc).__name__)
        return StepState(None, None)
    return StepState(row[0], row[1]) if row else StepState(None, None)


async def current_size(db: AsyncSession) -> int:
    return (await state(db)).size


def _run_size(run: Any) -> int | None:
    v = (run.counts or {}).get(SIZE_KEY)
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def run_selection(run: Any) -> int:
    """The selection version a run measured; a run saved before versions were recorded
    measured version 1 (one global adoption sort)."""
    v = (run.counts or {}).get(SELECTION_KEY)
    return v if isinstance(v, int) and not isinstance(v, bool) else 1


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
    if recent[0].started_at - recent[-1].started_at < MIN_RUN_GAP:
        return None  # two weeks running, not two runs in one week
    listed = int(((recent[0].counts or {}).get("tools") or {}).get("listed") or 0)
    if listed < MIN_FILL * size:
        return None  # fewer pages pass the gate than the sitemap may list already
    for run in recent:
        if _run_size(run) != size or run_selection(run) != SELECTION_VERSION \
                or not _inspected_enough(run):
            return None  # another size or another selection: not like with like
        ratio = tool_indexed_ratio(run)  # None for a run that isn't complete
        if ratio is None or ratio < THRESHOLD:
            return None
    return target


async def _recent_complete_runs(db: AsyncSession, n: int = RUNS_NEEDED) -> list[Any]:
    """The newest ``n`` complete runs (status ``ok``). A ``partial`` run (cut short, e.g.
    by the inspection quota) or a failed one is skipped, not counted as a break: it
    measured too little to say either way."""
    from src.models import GscRun

    return list((await db.execute(select(GscRun).where(GscRun.status == "ok")
                                  .order_by(GscRun.started_at.desc()).limit(n))).scalars().all())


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
        from src.api.tool_pages_router import expire_index_cache
        expire_index_cache()  # this process; the others within the cache's 10 minutes
    except Exception:  # noqa: BLE001
        pass
    return target


async def summary(db: AsyncSession) -> dict:
    """What the admin tile shows: pages listed, the next rung, the last step's date."""
    st = await state(db)
    return {"size": st.size, "floor": floor_size(), "max": max_size(),
            "next_size": next_step(st.size), "threshold": THRESHOLD,
            "last_step_at": st.stepped_at}
