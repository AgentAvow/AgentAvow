"""Private phone-widget stats: a few headline counts behind a read-only key.

Admins create a key in the admin dashboard and paste it into a phone widget (the Claude
mobile app), which reads ``GET /api/v1/stats/widget`` with ``Authorization: Bearer
<key>``. The answer is counts only: no names, emails, IPs or tool ids.

Keys (``stats_widget_keys``, migration t56):

* Only full admins create or revoke them (``require_admin``); a read-only admin viewer
  may list (and so sees only their own, which is none). Each admin sees and revokes
  only their own keys, and holds at most ``MAX_ACTIVE_KEYS`` active ones.
* The token is ``agw_`` plus 32 random bytes (urlsafe base64). Only its sha256 and a
  short display prefix are stored. The plaintext is in the create answer only; the
  create route is in ``SECRET_ROUTES`` (src/idempotency.py) so it is never replayed
  from the idempotency store.

The stats call:

* Only the ``Authorization: Bearer`` header is read, never a query string. A missing,
  wrong or revoked key, or one whose owner is no longer an active admin, gets the same
  401. Ending all of an account's sessions (sign out everywhere, password reset,
  deactivation, suspension: ``account_matching.end_all_sessions``) revokes its keys.
* Creating a key locks the owner's ``entities`` row first, so the cap holds under
  concurrent creates.
* Rate-limited per client IP (``RATE_LIMIT_PER_MINUTE``), checked before the key.
* ``last_used_at`` is written at most once a minute per key; every successful read is
  audited (``stats_widget.read``) with the key's prefix, never the token.
* ``Cache-Control: no-store``. The computed payload is cached in Redis for
  ``PAYLOAD_TTL_SECONDS``.
* The numbers come from the admin dashboard's own aggregation
  (``metrics_dashboard_router.cached_aggregate``), so they match it exactly.

Payload versions (``schema``): version 1 had only the flat ``*_today`` / ``checks_7d`` /
``trend_7d`` fields. Version 2 keeps every one of them unchanged and adds, for the four
widget sizes (small, medium, large, extra large):

* ``metrics``: per daily metric (checks, installs, claims, watches, mcp_calls) ``today``,
  ``avg_7d`` (mean of the 7 complete UTC days ending yesterday, the dashboard's default
  window) and ``delta_pct`` = (today - avg_7d) / avg_7d * 100, one decimal; null when
  the average is 0 or unknown. Today is a partial day, so the delta runs low early on.
* ``health`` (green / amber / red) and ``health_detail``; see ``health_status``.
* ``active_installs_total``: the Start-here "Machines protected (active installs)" count,
  distinct plugin installs that sent the once-a-day active signal in the 7 days to
  yesterday (``active_installs_7d``); null before counting began.
* ``do_not_connect_today``: stored tools (``community_scans``) checked today whose stored
  answer is Do not connect, by the dashboard's own answer rule (``_DECISION_CASE``).
* ``trend_30d``: daily checks and new plugin installs, 30 UTC days ending today, oldest
  first (an install day outside the counter's retention is null).
* ``funnel_30d``: checks, new plugin installs, watches created and claims created over the
  30 complete days ending yesterday: the dashboard's 30-day view, same cache entry.
"""
from __future__ import annotations

import hashlib
import logging
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.security import HTTPAuthorizationCredentials
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from src.api.deps import bearer_scheme, get_current_entity, require_admin, require_admin_or_viewer
from src.api.rate_limit import _get_client_ip, _limiter, rate_limit_writes
from src.api.redaction import viewer_safe
from src.audit import log_action
from src.database import get_db
from src.models import Entity, StatsWidgetKey

logger = logging.getLogger(__name__)

router = APIRouter(tags=["admin"])

TOKEN_PREFIX = "agw_"
DISPLAY_PREFIX_LEN = 12  # "agw_" + 8 characters of the random part
MAX_ACTIVE_KEYS = 3
RATE_LIMIT_PER_MINUTE = 30
LAST_USED_EVERY = timedelta(minutes=1)
# v2: a v1 payload cached before a deploy lacks the schema-2 fields, so it must not be read.
PAYLOAD_CACHE_KEY = "stats:widget:v2"
SCHEMA_VERSION = 2
DAILY_METRICS = ("checks", "installs", "claims", "watches", "mcp_calls")
# Health: amber from this share of the red MCP failure rate (red is the mcp_health job's
# own alert threshold, settings.mcp_health_reject_error_ratio).
AMBER_SHARE_OF_RED = 0.5
PAYLOAD_TTL_SECONDS = 60
UNAUTHORIZED_DETAIL = "Unauthorized"
_NO_STORE = {"Cache-Control": "no-store"}


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def new_token() -> str:
    return TOKEN_PREFIX + secrets.token_urlsafe(32)


# --------------------------------------------------------------------------- #
# Models
# --------------------------------------------------------------------------- #
class StatsWidgetKeyCreate(BaseModel):
    label: str = Field(..., min_length=1, max_length=60)

    @field_validator("label")
    @classmethod
    def _strip(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("label must not be blank")
        return v


class StatsWidgetKeyItem(BaseModel):
    id: uuid.UUID
    label: str
    prefix: str
    created_at: datetime
    last_used_at: datetime | None = None
    revoked_at: datetime | None = None


class StatsWidgetKeyCreated(StatsWidgetKeyItem):
    token: str = Field(..., description="The key itself. Shown once; only its hash is kept.")


class StatsWidgetKeyList(BaseModel):
    keys: list[StatsWidgetKeyItem]
    max_active: int


class DailyMetric(BaseModel):
    model_config = ConfigDict(extra="forbid")

    today: int | None = Field(None, description="Today so far (UTC). Null when unknown.")
    avg_7d: float | None = Field(
        None, description="Mean per day over the 7 complete UTC days ending yesterday.")
    delta_pct: float | None = Field(
        None, description="(today - avg_7d) / avg_7d * 100. Null when the average is 0 "
                          "or either number is unknown.")


class WidgetMetrics(BaseModel):
    model_config = ConfigDict(extra="forbid")

    checks: DailyMetric
    installs: DailyMetric = Field(..., description="New plugin installs (install IDs).")
    claims: DailyMetric
    watches: DailyMetric
    mcp_calls: DailyMetric


class WidgetHealthDetail(BaseModel):
    model_config = ConfigDict(extra="forbid")

    api: Literal["ok", "error"] = Field(..., description="Redis reachable from the API.")
    mcp_alerts_open: int = Field(
        ..., description="MCP health checks the mcp_health job has alerted on and that "
                         "have not recovered.")
    mcp_checks_failing: int = Field(
        ..., description="MCP health checks failing but not (yet) alerted on.")
    mcp_failure_rate_today: float | None = Field(
        None, description="Share of today's /mcp tool calls that failed (failures, not "
                          "\"can't answer that\"), 0..1. Null below the minimum call "
                          "count.")
    reasons: list[str]


class WidgetTrend30(BaseModel):
    model_config = ConfigDict(extra="forbid")

    days: list[str]
    checks: list[int]
    installs: list[int | None]


class WidgetFunnel30(BaseModel):
    model_config = ConfigDict(extra="forbid")

    checks: int
    installs: int
    watches: int
    claims: int


class WidgetStats(BaseModel):
    """Counts only. Days are UTC; ``trend_7d`` is oldest first and ends today. Schema 1
    fields are unchanged; schema 2 adds the rest (see the module docstring)."""

    model_config = ConfigDict(extra="forbid")

    schema_version: int = Field(SCHEMA_VERSION, alias="schema",
                                description="Payload version. 2 adds every field below "
                                            "trend_7d; the schema-1 fields are unchanged.")
    checks_today: int
    checks_7d: int
    new_plugin_installs_today: int | None = Field(
        None, description="Null when the install counter could not be read.")
    new_claims_today: int
    new_watches_today: int
    mcp_calls_today: int
    trend_7d: list[int]
    metrics: WidgetMetrics
    health: Literal["green", "amber", "red"]
    health_detail: WidgetHealthDetail
    active_installs_total: int | None = Field(
        None, description="Distinct plugin installs that sent the daily active signal in "
                          "the 7 days to yesterday. Null before counting began.")
    do_not_connect_today: int = Field(
        ..., description="Tools checked today whose stored answer is Do not connect.")
    trend_30d: WidgetTrend30
    funnel_30d: WidgetFunnel30
    as_of: datetime


def _item(row: StatsWidgetKey) -> dict:
    return {
        "id": row.id,
        "label": row.label,
        "prefix": row.key_prefix,
        "created_at": row.created_at,
        "last_used_at": row.last_used_at,
        "revoked_at": row.revoked_at,
    }


# --------------------------------------------------------------------------- #
# Admin: create, list, revoke
# --------------------------------------------------------------------------- #
@router.post(
    "/admin/stats-widget-keys",
    response_model=StatsWidgetKeyCreated,
    status_code=201,
    dependencies=[Depends(rate_limit_writes)],
)
async def create_stats_widget_key(
    body: StatsWidgetKeyCreate,
    request: Request,
    response: Response,
    current_entity: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Create a phone-widget key. Admin only. The answer is the only place the key
    appears: store it in the widget, then close the page."""
    require_admin(current_entity)
    # Lock the owner's row so concurrent creates count one after another and the cap
    # holds (released at commit).
    await db.execute(
        select(Entity.id).where(Entity.id == current_entity.id).with_for_update()
    )
    active = await db.scalar(
        select(func.count()).select_from(StatsWidgetKey).where(
            StatsWidgetKey.entity_id == current_entity.id,
            StatsWidgetKey.revoked_at.is_(None),
        )
    ) or 0
    if active >= MAX_ACTIVE_KEYS:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"You already have {MAX_ACTIVE_KEYS} active widget keys. "
                   "Revoke one first.",
        )
    token = new_token()
    row = StatsWidgetKey(
        id=uuid.uuid4(),
        entity_id=current_entity.id,
        label=body.label,
        key_hash=hash_token(token),
        key_prefix=token[:DISPLAY_PREFIX_LEN],
        created_at=datetime.now(timezone.utc),
    )
    db.add(row)
    await db.flush()
    await log_action(
        db, action="stats_widget_key.create", entity_id=current_entity.id,
        resource_type="stats_widget_key", resource_id=row.id,
        details={"key_prefix": row.key_prefix, "label": row.label},
        ip_address=_get_client_ip(request),
    )
    response.headers.update(_NO_STORE)
    return {**_item(row), "token": token}


@router.get("/admin/stats-widget-keys", response_model=StatsWidgetKeyList)
async def list_stats_widget_keys(
    response: Response,
    current_entity: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Your own phone-widget keys, newest first: label, prefix, created, last used and
    revoked. Never the key itself. A read-only admin viewer may read it (they cannot
    create keys, so theirs is empty)."""
    viewer = require_admin_or_viewer(current_entity)
    rows = (await db.execute(
        select(StatsWidgetKey)
        .where(StatsWidgetKey.entity_id == current_entity.id)
        .order_by(StatsWidgetKey.created_at.desc())
    )).scalars().all()
    response.headers.update(_NO_STORE)
    return viewer_safe(
        {"keys": [_item(r) for r in rows], "max_active": MAX_ACTIVE_KEYS}, viewer,
    )


@router.delete(
    "/admin/stats-widget-keys/{key_id}",
    response_model=StatsWidgetKeyItem,
    dependencies=[Depends(rate_limit_writes)],
)
async def revoke_stats_widget_key(
    key_id: uuid.UUID,
    request: Request,
    response: Response,
    current_entity: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Revoke one of your own phone-widget keys. It stops working at once. Revoking a
    revoked key changes nothing; another admin's key answers 404."""
    require_admin(current_entity)
    row = await db.scalar(
        select(StatsWidgetKey).where(
            StatsWidgetKey.id == key_id, StatsWidgetKey.entity_id == current_entity.id,
        )
    )
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Key not found")
    if row.revoked_at is None:
        row.revoked_at = datetime.now(timezone.utc)
        await db.flush()
        await log_action(
            db, action="stats_widget_key.revoke", entity_id=current_entity.id,
            resource_type="stats_widget_key", resource_id=row.id,
            details={"key_prefix": row.key_prefix},
            ip_address=_get_client_ip(request),
        )
    response.headers.update(_NO_STORE)
    return _item(row)


# --------------------------------------------------------------------------- #
# The stats call
# --------------------------------------------------------------------------- #
def _unauthorized() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=UNAUTHORIZED_DETAIL,
        headers={"WWW-Authenticate": "Bearer", **_NO_STORE},
    )


def delta(today: int | None, avg: float | None) -> float | None:
    """Percent change of today against the 7-day average, one decimal. None when the
    average is 0 (no meaningful percentage) or either side is unknown."""
    if today is None or avg is None or avg == 0:
        return None
    return round((today - avg) / avg * 100, 1)


def daily_metric(today: int | None, avg: float | None) -> dict:
    return {
        "today": today,
        "avg_7d": None if avg is None else round(avg, 1),
        "delta_pct": delta(today, avg),
    }


def health_status(
    *,
    redis_ok: bool,
    alerts_open: int,
    checks_failing: int,
    mcp_failures: int,
    mcp_calls: int,
    red_ratio: float,
    min_calls: int,
) -> tuple[str, float | None, list[str]]:
    """``(status, mcp_failure_rate, reasons)``. Pure, so the thresholds are testable.

    Red when any of:
      * the API cannot reach Redis (``/health`` would answer 503 "degraded");
      * an MCP health check (``src/jobs/mcp_health``: the /mcp probe in both protocol
        eras, the tools/list drift check, the client reject rate, TLS certificates) is
        alerted on and has not recovered;
      * today's /mcp failure rate (failures / calls, from the dashboard's "today" window)
        is at or above ``red_ratio`` (``mcp_health_reject_error_ratio``, 10%), once
        there are at least ``min_calls`` calls (``mcp_health_reject_min_requests``, 30).
    Amber when none of those, but any of:
      * an MCP health check is failing and not yet alerted on (a first timeout waits for
        a second failure before the job emails);
      * the failure rate is at or above ``AMBER_SHARE_OF_RED`` of the red line (5%).
    Green otherwise. Below ``min_calls`` calls the rate is not judged (null)."""
    rate = (mcp_failures / mcp_calls) if mcp_calls >= max(1, min_calls) else None
    amber_ratio = red_ratio * AMBER_SHARE_OF_RED
    red: list[str] = []
    amber: list[str] = []
    if not redis_ok:
        red.append("API cannot reach Redis")
    if alerts_open:
        red.append(f"{alerts_open} MCP health alert(s) open")
    if rate is not None and rate >= red_ratio:
        red.append(f"MCP failure rate today {rate:.0%} (red at {red_ratio:.0%})")
    elif rate is not None and rate >= amber_ratio:
        amber.append(f"MCP failure rate today {rate:.0%} (amber at {amber_ratio:.0%})")
    if checks_failing:
        amber.append(f"{checks_failing} MCP health check(s) failing, not yet alerted")
    if red:
        return "red", rate, red + amber
    if amber:
        return "amber", rate, amber
    return "green", rate, []


async def _mcp_health_states() -> tuple[int, int]:
    """``(alerted, failing_not_alerted)`` from the mcp_health job's per-check state in
    Redis. A key exists only while its check is failing or recovering. Fail-open."""
    import json

    from src.jobs.mcp_health import STATE_PREFIX
    from src.redis_client import get_redis

    alerted = failing = 0
    try:
        r = get_redis()
        async for k in r.scan_iter(match=f"{STATE_PREFIX}*", count=100):
            raw = await r.get(k)
            try:
                state = json.loads(raw) if raw else None
            except ValueError:
                state = None
            if not isinstance(state, dict):
                continue
            if state.get("alerted"):
                alerted += 1
            elif int(state.get("fails") or 0) > 0:
                failing += 1
    except Exception:
        logger.debug("mcp health state unavailable", exc_info=True)
    return alerted, failing


def _checks_per_day(agg: dict) -> list[int]:
    from src.scan_kind import CHECK_KINDS

    series = agg.get("series", {})
    n_days = len(agg.get("days", []))
    return [
        sum(int((series.get(f"scan_kind:{k}") or [0] * n_days)[i]) for k in CHECK_KINDS)
        for i in range(n_days)
    ]


def _int_or_none(v) -> int | None:
    return int(v) if v is not None else None


async def _do_not_connect_today(db: AsyncSession) -> int:
    """Stored tools checked today (UTC) whose stored answer is Do not connect, by the
    admin dashboard's answer rule over ``community_scans``."""
    from src.api.metrics_dashboard_router import _DECISION_CASE
    from src.models import CommunityScan

    start = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    return int(await db.scalar(
        select(func.count()).select_from(CommunityScan).where(
            CommunityScan.trust_score.isnot(None),
            CommunityScan.last_scanned_at >= start,
            _DECISION_CASE == "do_not_connect",
        )
    ) or 0)


async def _compute(db: AsyncSession) -> dict:
    """The widget payload, from the admin dashboard's own numbers."""
    from src.api.metrics_dashboard_router import cached_aggregate
    from src.config import settings
    from src.install_activity import active_ping_series, install_series
    from src.redis_client import check_redis

    today = await cached_aggregate(db, "today", True)
    week = await cached_aggregate(db, "7d", True)
    # The dashboard's default views: complete UTC days ending yesterday.
    week_done = await cached_aggregate(db, "7d", False)
    month_done = await cached_aggregate(db, "30d", False)

    trend = _checks_per_day(week)
    checks_today = int(sum(today["scan_kinds"]["checks"].values()))

    # Install counter over today-30 .. today: [:30] is the 30 complete days, [-8:-1]
    # the 7 complete days, [-1] today, [1:] the 30 days ending today.
    now = datetime.now(timezone.utc)
    install_days = [(now.date() - timedelta(days=i)).isoformat() for i in range(30, -1, -1)]
    installs_new = list((await install_series(install_days)).get("installs_new")
                        or [None] * len(install_days))
    installs_new += [None] * (len(install_days) - len(installs_new))
    installs_today = _int_or_none(installs_new[-1])
    week_installs = [int(v) for v in installs_new[-8:-1] if v is not None]
    installs_avg = sum(week_installs) / len(week_installs) if week_installs else None

    def avg7(total) -> float:
        return int(total) / 7

    metrics = {
        "checks": daily_metric(
            checks_today, avg7(sum(week_done["scan_kinds"]["checks"].values()))),
        "installs": daily_metric(installs_today, installs_avg),
        "claims": daily_metric(int(today["claims"]["created_window"]),
                               avg7(week_done["claims"]["created_window"])),
        "watches": daily_metric(int(today["watches"]["created_window"]),
                                avg7(week_done["watches"]["created_window"])),
        "mcp_calls": daily_metric(int(today["mcp"]["calls_window"]),
                                  avg7(week_done["mcp"]["calls_window"])),
    }

    month_checks = _checks_per_day(month_done)
    trend_days = [d.isoformat() for d in
                  (now.date() - timedelta(days=i) for i in range(29, -1, -1))]
    trend_30d = {
        "days": trend_days,
        "checks": (month_checks[1:] + [checks_today])[-30:],
        "installs": [_int_or_none(v) for v in installs_new[1:]],
    }
    funnel_30d = {
        "checks": int(sum(month_done["scan_kinds"]["checks"].values())),
        "installs": int(sum(int(v) for v in installs_new[:30] if v is not None)),
        "watches": int(month_done["funnel"]["watched"]),
        "claims": int(month_done["funnel"]["claimed"]),
    }

    yesterday = (now.date() - timedelta(days=1)).isoformat()
    active = (await active_ping_series([yesterday]))["series"].get("active_installs_7d")
    active_total = _int_or_none(active[0]) if active else None

    redis_ok = bool(await check_redis())
    alerts_open, checks_failing = await _mcp_health_states()
    status_, rate, reasons = health_status(
        redis_ok=redis_ok, alerts_open=alerts_open, checks_failing=checks_failing,
        mcp_failures=int(today["mcp"].get("failures_window") or 0),
        mcp_calls=int(today["mcp"]["calls_window"]),
        red_ratio=float(settings.mcp_health_reject_error_ratio),
        min_calls=int(settings.mcp_health_reject_min_requests),
    )

    return {
        "schema": SCHEMA_VERSION,
        "checks_today": checks_today,
        "checks_7d": int(sum(week["scan_kinds"]["checks"].values())),
        "new_plugin_installs_today": installs_today,
        "new_claims_today": int(today["claims"]["created_window"]),
        "new_watches_today": int(today["watches"]["created_window"]),
        "mcp_calls_today": int(today["mcp"]["calls_window"]),
        "trend_7d": trend,
        "metrics": metrics,
        "health": status_,
        "health_detail": {
            "api": "ok" if redis_ok else "error",
            "mcp_alerts_open": alerts_open,
            "mcp_checks_failing": checks_failing,
            "mcp_failure_rate_today": None if rate is None else round(rate, 4),
            "reasons": reasons,
        },
        "active_installs_total": active_total,
        "do_not_connect_today": await _do_not_connect_today(db),
        "trend_30d": trend_30d,
        "funnel_30d": funnel_30d,
        "as_of": now.isoformat(),
    }


@router.get(
    "/stats/widget",
    response_model=WidgetStats,
    responses={401: {"description": "Missing, wrong or revoked key"},
               429: {"description": "Rate limit exceeded"}},
)
async def widget_stats(
    request: Request,
    response: Response,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Headline counts for a private phone widget. Send ``Authorization: Bearer <key>``
    with a key an admin created in the admin dashboard. Counts only; UTC days."""
    ip = _get_client_ip(request)
    if not await _limiter.check(f"stats_widget:{ip}", RATE_LIMIT_PER_MINUTE):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded",
            headers={"Retry-After": "60", **_NO_STORE},
        )
    token = (credentials.credentials or "").strip() if credentials else ""
    if not token.startswith(TOKEN_PREFIX):
        raise _unauthorized()
    # The key reads admin metrics, so it works only while its owner is an active admin:
    # a demoted, deactivated or suspended owner's keys get the same 401.
    key = await db.scalar(
        select(StatsWidgetKey)
        .join(Entity, Entity.id == StatsWidgetKey.entity_id)
        .where(
            StatsWidgetKey.key_hash == hash_token(token),
            StatsWidgetKey.revoked_at.is_(None),
            Entity.is_active.is_(True),
            Entity.is_admin.is_(True),
        )
    )
    if key is None:
        raise _unauthorized()

    now = datetime.now(timezone.utc)
    if key.last_used_at is None or now - key.last_used_at >= LAST_USED_EVERY:
        key.last_used_at = now
    await log_action(
        db, action="stats_widget.read", entity_id=key.entity_id,
        resource_type="stats_widget_key", resource_id=key.id,
        details={"key_prefix": key.key_prefix}, ip_address=ip,
    )

    from src import cache

    payload = await cache.get(PAYLOAD_CACHE_KEY)
    if payload is None:
        payload = await _compute(db)
        await cache.set(PAYLOAD_CACHE_KEY, payload, ttl=PAYLOAD_TTL_SECONDS)
    response.headers.update(_NO_STORE)
    return payload
