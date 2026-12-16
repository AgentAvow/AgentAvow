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
"""
from __future__ import annotations

import hashlib
import logging
import secrets
import uuid
from datetime import datetime, timedelta, timezone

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
PAYLOAD_CACHE_KEY = "stats:widget:v1"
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


class WidgetStats(BaseModel):
    """Counts only. Days are UTC; ``trend_7d`` is oldest first and ends today."""

    model_config = ConfigDict(extra="forbid")

    checks_today: int
    checks_7d: int
    new_plugin_installs_today: int | None = Field(
        None, description="Null when the install counter could not be read.")
    new_claims_today: int
    new_watches_today: int
    mcp_calls_today: int
    trend_7d: list[int]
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


async def _compute(db: AsyncSession) -> dict:
    """The widget payload, from the admin dashboard's own numbers."""
    from src.api.metrics_dashboard_router import cached_aggregate
    from src.install_activity import install_series
    from src.scan_kind import CHECK_KINDS

    today = await cached_aggregate(db, "today", True)
    week = await cached_aggregate(db, "7d", True)
    series = week.get("series", {})
    n_days = len(week.get("days", []))
    trend = [
        sum(int((series.get(f"scan_kind:{k}") or [0] * n_days)[i]) for k in CHECK_KINDS)
        for i in range(n_days)
    ]
    today_str = datetime.now(timezone.utc).date().isoformat()
    installs_new = (await install_series([today_str])).get("installs_new") or [None]
    return {
        "checks_today": int(sum(today["scan_kinds"]["checks"].values())),
        "checks_7d": int(sum(week["scan_kinds"]["checks"].values())),
        "new_plugin_installs_today": (
            int(installs_new[0]) if installs_new[0] is not None else None
        ),
        "new_claims_today": int(today["claims"]["created_window"]),
        "new_watches_today": int(today["watches"]["created_window"]),
        "mcp_calls_today": int(today["mcp"]["calls_window"]),
        "trend_7d": trend,
        "as_of": datetime.now(timezone.utc).isoformat(),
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
