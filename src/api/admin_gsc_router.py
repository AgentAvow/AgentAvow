"""Admin-only Search Console report (src/gsc_report.py) for the /admin-dashboard tile.

  * GET  /admin/search-console          -> the last run: pages indexed per sitemap, why
    the rest aren't, top queries and pages (28 days), pages that dropped out of the
    index since the run before, whether a run is in progress, and the tool sitemap's
    size with its next step (src/tool_sitemap_growth.py)
  * POST /admin/search-console/refresh  -> start a run now, in the background (202).
    409 while one is running, after a complete run the same UTC day (the 2,000/day
    URL Inspection quota), or while GSC_SERVICE_ACCOUNT_JSON is unset.
"""
from __future__ import annotations

import asyncio
import logging
import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from src import gsc_report
from src.api.deps import get_current_entity, require_admin
from src.api.rate_limit import rate_limit_reads, rate_limit_writes
from src.audit import log_action
from src.database import get_db
from src.models import Entity

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/admin", tags=["admin"])

# Background runs, kept referenced so they aren't garbage-collected mid-run.
_tasks: set[asyncio.Task] = set()


class GscSearchRow(BaseModel):
    key: str
    clicks: int
    impressions: int
    ctr: float
    position: float


class GscSitemapCounts(BaseModel):
    listed: int
    inspected: int
    indexed: int
    errors: int
    # coverageState -> URLs (not indexed only), most common first.
    not_indexed: dict[str, int]


class GscDropped(BaseModel):
    url: str
    sitemap: str
    coverage_state: str | None = None


class GscLastRun(BaseModel):
    id: uuid.UUID
    started_at: datetime
    finished_at: datetime | None = None
    trigger: str
    sampled: bool
    sitemaps: dict[str, GscSitemapCounts]
    tool_indexed_ratio: float | None = None
    top_queries: list[GscSearchRow]
    top_pages: list[GscSearchRow]
    dropped: list[GscDropped]
    previous_run_at: datetime | None = None


class GscPartialRun(BaseModel):
    id: uuid.UUID
    started_at: datetime
    finished_at: datetime | None = None
    reason: str | None = None
    sampled: bool
    sitemaps: dict[str, GscSitemapCounts]


class GscFailure(BaseModel):
    at: datetime
    error: str | None = None


class GscToolSitemap(BaseModel):
    """The tool sitemap's size (src/tool_sitemap_growth.py)."""

    size: int                       # pages it may list now (floor or stored step)
    listed: int                     # pages it lists now (those passing the gate)
    floor: int                      # settings.tool_pages_sitemap_size
    max: int                        # settings.tool_pages_sitemap_max (the ceiling)
    next_size: int | None = None    # the next step; None at the top of the ladder
    threshold: float                # indexed share needed two runs running
    last_step_at: datetime | None = None
    # The last index build in the serving process: when, and how long it took.
    index_built_at: datetime | None = None
    index_build_seconds: float | None = None


class GscReport(BaseModel):
    enabled: bool
    property: str
    budget: int
    running: bool
    last_run: GscLastRun | None = None
    # A newer run cut short (quota, repeated failures): shown apart, never as current.
    partial_run: GscPartialRun | None = None
    last_failure: GscFailure | None = None
    tool_sitemap: GscToolSitemap | None = None


class GscRefresh(BaseModel):
    run_id: uuid.UUID
    status: str


@router.get("/search-console", response_model=GscReport,
            dependencies=[Depends(rate_limit_reads)])
async def search_console_report(
    current: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
) -> GscReport:
    require_admin(current)
    return GscReport.model_validate(await gsc_report.report(db))


@router.post("/search-console/refresh", response_model=GscRefresh, status_code=202,
             dependencies=[Depends(rate_limit_writes)])
async def search_console_refresh(
    current: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
) -> GscRefresh:
    require_admin(current)
    if not gsc_report.enabled():
        raise HTTPException(409, "Search Console isn't set up: set GSC_SERVICE_ACCOUNT_JSON.")
    if await gsc_report.complete_run_today(db):
        raise HTTPException(409, "A complete Search Console run already finished today "
                                 "(UTC). Google allows 2,000 URL inspections a day per "
                                 "property: try again tomorrow.")
    run = await gsc_report.begin_run(db, trigger="manual")
    if run is None:
        raise HTTPException(409, "A Search Console run is already in progress.")
    await log_action(db, action="gsc.refresh", entity_id=current.id,
                     resource_type="gsc_run", resource_id=run.id)
    await db.commit()
    task = asyncio.create_task(gsc_report.finish_in_background(run.id),
                               name="gsc-report-refresh")
    _tasks.add(task)
    task.add_done_callback(_tasks.discard)
    return GscRefresh(run_id=run.id, status="running")
