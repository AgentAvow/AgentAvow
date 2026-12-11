"""Admin email dashboard: what happened to the emails we sent (src/email_events.py).

``GET /api/v1/admin/email-events?days=30``: counts of sent, delivered, bounced,
complained and failed emails, by kind (confirm, alert, digest, digest_confirm, sign_in, setup,
welcome, account, other) and per UTC day, plus the latest errors. Full admins only. Rows hold no
address, only a hashed one and its domain.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query
from sqlalchemy import cast, func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.types import Date

from src.api.deps import get_current_entity, require_admin
from src.api.rate_limit import rate_limit_reads
from src.config import settings
from src.database import get_db
from src.email_events import DASHBOARD_EVENTS, KINDS
from src.models import EmailAddressHealth, EmailEvent, Entity

router = APIRouter(prefix="/admin", tags=["admin"])

ERROR_EVENTS = ("failed", "bounced", "complained", "suppressed", "delayed")


@router.get("/email-events", dependencies=[Depends(rate_limit_reads)])
async def email_events_dashboard(
    days: int = Query(30, ge=1, le=90),
    current: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
) -> dict:
    require_admin(current)
    now = datetime.now(timezone.utc)
    first = (now - timedelta(days=days - 1)).date()
    day_list = [(first + timedelta(days=i)).isoformat() for i in range(days)]
    start = datetime(first.year, first.month, first.day, tzinfo=timezone.utc)

    day = cast(func.timezone("UTC", EmailEvent.created_at), Date)
    rows = (await db.execute(
        select(day, EmailEvent.kind, EmailEvent.event, func.count())
        .where(EmailEvent.created_at >= start)
        .group_by(day, EmailEvent.kind, EmailEvent.event)
    )).all()

    events = list(DASHBOARD_EVENTS) + ["suppressed", "delayed"]
    index = {d: i for i, d in enumerate(day_list)}
    totals = dict.fromkeys(events, 0)
    by_kind: dict[str, dict[str, int]] = {}
    series = {e: [0] * days for e in events}
    series_by_kind: dict[str, dict[str, list[int]]] = {}
    for d, kind, event, n in rows:
        if event not in totals:
            continue
        i = index.get(d.isoformat() if hasattr(d, "isoformat") else str(d))
        totals[event] += n
        by_kind.setdefault(kind, dict.fromkeys(events, 0))[event] += n
        if i is not None:
            series[event][i] += n
            series_by_kind.setdefault(kind, {e: [0] * days for e in events})[event][i] += n

    errors = (await db.execute(
        select(EmailEvent.created_at, EmailEvent.kind, EmailEvent.event,
               EmailEvent.recipient_domain, EmailEvent.error)
        .where(EmailEvent.event.in_(ERROR_EVENTS), EmailEvent.created_at >= start)
        .order_by(EmailEvent.created_at.desc()).limit(50)
    )).all()
    paused = await db.scalar(select(func.count()).select_from(EmailAddressHealth).where(
        EmailAddressHealth.paused_at.is_not(None)))

    ordered_kinds = [k for k in KINDS if k in by_kind]
    return {
        "days": day_list,
        "events": events,
        "kinds": ordered_kinds,
        "totals": totals,
        "by_kind": {k: by_kind[k] for k in ordered_kinds},
        "series": series,
        "series_by_kind": {k: series_by_kind.get(k, {}) for k in ordered_kinds},
        "recent_errors": [
            {"at": at.isoformat(), "kind": kind, "event": event, "domain": domain,
             "error": err}
            for at, kind, event, domain, err in errors
        ],
        "paused_addresses": int(paused or 0),
        # Whether the monthly digest goes out (DIGEST_ENABLED); the Email tab shows it
        # beside the preview buttons.
        "digest_enabled": bool(settings.digest_enabled),
    }
