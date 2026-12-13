from __future__ import annotations

import re
from datetime import date, datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import and_, exists, func, literal_column, or_, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from src.api.deps import get_current_entity, require_admin, require_admin_or_viewer
from src.api.rate_limit import rate_limit_analytics, rate_limit_reads, rate_limit_writes
from src.api.redaction import viewer_safe
from src.database import get_db
from src.models import AnalyticsEvent, AnalyticsFirstTouch, Entity, InteractionEvent

router = APIRouter(prefix="/analytics", tags=["analytics"])

# Every funnel read leaves out events whose User-Agent class is "bot" (crawlers,
# pre-renderers, headless browsers). Events from before t30 have no class and count.
_NOT_BOT = AnalyticsEvent.ua_class.is_distinct_from("bot")


async def request_privacy_fields(request: Request) -> dict:
    """What an analytics row keeps about the request: a daily-salted hash of the
    client IP (never the IP itself) and a coarse UA class (never the UA)."""
    from src.api.metrics_dashboard_router import daily_salted_hash
    from src.api.rate_limit import _get_client_ip
    from src.traffic_class import analytics_ua_class

    ip = _get_client_ip(request)
    return {
        "ip_address": None,
        "ip_hash": await daily_salted_hash(ip if ip and ip != "unknown" else None),
        "ua_class": analytics_ua_class(request.headers.get("user-agent")),
    }

ALLOWED_EVENT_TYPES = {
    "guest_page_view",
    "guest_cta_click",
    "register_start",
    "register_complete",
    "first_action",
    "login_start",
    "login_complete",
    "ios_waitlist",
    "newsletter_signup",
    "lp_view",
    "check_submit",
    "result_view",
    "cta_click",
    "badge_copied",
    "contact_submit",
    "page_action",
}

# A page_action carries `<area>:<action>` in `intent` (web/src/lib/analytics.ts,
# trackPageAction): the main actions on the catalog and developer pages.
PAGE_ACTION_AREAS = ("browse", "trust_index", "certified", "preflight", "dev")
_PAGE_ACTION_RE = re.compile(r"^(?:" + "|".join(PAGE_ACTION_AREAS) + r"):[a-z0-9_]{1,32}$")

# The pages whose views and actions the page-actions view reports, by area. The live site
# serves them at the root; before cutover they sit under /rebrand.
PAGE_ACTION_PATHS = {
    "/browse": "browse", "/index": "trust_index", "/certified": "certified",
    "/preflight": "preflight", "/for-developers": "dev",
}

# A cta_click carries its destination in `intent`.
# email_setup: "Email me the setup" sent; share_link: the page link shared or copied
# (both on the phone path of /claude-code and the X-ad homepage).
CTA_DESTINATIONS = {
    "copy_plugin_cmd", "open_plugin_dir", "add_claude", "add_chatgpt",
    "email_setup", "share_link",
}

# The website's install actions: copying a plugin install command (copy_plugin_cmd fires
# for the Claude Code /plugin command and the Codex one alike), and the "Add to Claude"
# and "Add to ChatGPT" buttons. "Installs" on the admin dashboard is
# distinct sessions that took any of them, so a visit that copied and added counts once.
INSTALL_INTENTS = ("copy_plugin_cmd", "add_claude", "add_chatgpt")

UTM_FIELDS = ("utm_source", "utm_medium", "utm_campaign", "utm_content", "utm_term")
UTM_MAX_LENGTH = 200

CAMPAIGN_EVENT_TYPES = {
    "lp_view", "check_submit", "result_view", "cta_click", "badge_copied", "contact_submit",
}

# A session counts as paid when its first-touch tags say so. The same sets the site uses
# for the bare paid landing layout (web/src/rebrand/RebrandLayout.tsx, isPaidArrival).
PAID_MEDIUMS = ("paid-social", "paid", "cpc", "ppc", "display")
PAID_SOURCES = ("reddit", "meta", "facebook", "instagram")
# The utm_medium values our own ad links carry: Reddit ads paid-social, Google ads
# paid-search (plus the generic paid ones). Ad cost per install counts only visits whose
# first touch has one of these, so an unpaid post tagged utm_source=reddit is not an ad.
AD_MEDIUMS = (*PAID_MEDIUMS, "paid-search")

FUNNEL_ORDER = [
    "guest_page_view",
    "guest_cta_click",
    "register_start",
    "register_complete",
    "first_action",
]


# --- Schemas ---


class NewsletterSignupRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=254, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    source: str = Field(..., max_length=64)


class TrackEventRequest(BaseModel):
    event_type: str = Field(..., max_length=50)
    session_id: str = Field(..., max_length=64)
    page: str = Field(..., max_length=200)
    intent: str | None = Field(None, max_length=50)
    referrer: str | None = Field(None, max_length=500)
    metadata: dict | None = None


class FunnelStep(BaseModel):
    event_type: str
    count: int
    conversion_rate: float | None = None  # % of previous step


class ConversionSummary(BaseModel):
    period_days: int
    funnel: list[FunnelStep]
    top_pages: list[dict]
    top_intents: list[dict]
    total_events: int


class DailyConversion(BaseModel):
    period_days: int
    daily: list[dict]
    # Per day: distinct sessions that landed (lp_view), that copied the plugin command, and
    # that took any install action (``install``: INSTALL_INTENTS, each session once, and
    # only sessions that also landed that day), each also split out for sessions whose
    # first touch was paid (see _paid_first_touch).
    landing: list[dict] = Field(default_factory=list)


class PageActivity(BaseModel):
    """Distinct sessions per area: page views, and each main action on the page."""

    period_days: int
    views: dict[str, int]
    actions: dict[str, int]


class UtmFunnelStep(BaseModel):
    event_type: str
    count: int


class UtmSourceData(BaseModel):
    source: str
    medium: str | None = None
    events: list[UtmFunnelStep]
    total: int


class AttributionSummary(BaseModel):
    period_days: int
    sources: list[UtmSourceData]
    total_attributed: int
    total_unattributed: int


class CampaignRow(BaseModel):
    """Sessions that reached each step, grouped by the session's first campaign tags."""

    source: str | None = None
    medium: str | None = None
    campaign: str | None = None
    content: str | None = None
    term: str | None = None
    sessions: int = 0
    lp_view: int = 0
    check_submit: int = 0
    result_view: int = 0
    copy_plugin_cmd: int = 0
    open_plugin_dir: int = 0
    add_claude: int = 0
    add_chatgpt: int = 0
    # Sessions that took any install action (INSTALL_INTENTS), each counted once.
    install: int = 0
    email_setup: int = 0
    share_link: int = 0
    badge_copied: int = 0
    contact_submit: int = 0


class CampaignAttribution(BaseModel):
    period_days: int
    campaigns: list[CampaignRow]


def referrer_host(referrer: str | None) -> str | None:
    """Only the host of a referrer is ever stored: a path or query string can carry a
    search term. Accepts a bare host ("www.google.com") or a URL; None when empty,
    unparseable, or our own site."""
    from urllib.parse import urlsplit

    raw = (referrer or "").replace("\x00", "").strip()
    if not raw:
        return None
    try:
        host = urlsplit(raw if "//" in raw else f"//{raw}").hostname or ""
    except ValueError:
        return None
    host = host.lower().strip(".")[:253]
    if "." not in host or not all(c.isalnum() or c in "-." for c in host):
        return None
    if host in ("agentavow.com", "www.agentavow.com", "localhost"):
        return None
    return host


def _first_touch_tags(metadata: dict | None) -> dict[str, str]:
    """The usable UTM tags in an event's metadata, cleaned to fit the first-touch columns."""
    tags: dict[str, str] = {}
    for field in UTM_FIELDS:
        value = (metadata or {}).get(field)
        if isinstance(value, str):
            cleaned = value.replace("\x00", "").strip()[:UTM_MAX_LENGTH]
            if cleaned:
                tags[field] = cleaned
    return tags


# --- Public endpoint ---


@router.post(
    "/event",
    status_code=status.HTTP_200_OK,
    dependencies=[Depends(rate_limit_analytics)],
)
async def track_event(
    body: TrackEventRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Record a conversion funnel event. No auth required."""
    if body.event_type not in ALLOWED_EVENT_TYPES:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Invalid event_type. Must be one of: {', '.join(sorted(ALLOWED_EVENT_TYPES))}",
        )
    if body.event_type == "cta_click" and body.intent not in CTA_DESTINATIONS:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Invalid destination. Must be one of: {', '.join(sorted(CTA_DESTINATIONS))}",
        )
    if body.event_type == "page_action" and not _PAGE_ACTION_RE.match(body.intent or ""):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Invalid page action. Must be '<area>:<action>' for a known area.",
        )

    event = AnalyticsEvent(
        event_type=body.event_type,
        session_id=body.session_id,
        page=body.page,
        intent=body.intent,
        referrer=referrer_host(body.referrer),
        extra_metadata=body.metadata or {},
        **(await request_privacy_fields(request)),
    )
    db.add(event)
    await db.flush()

    # The first tags seen for a session win, so a return visit keeps its campaign.
    tags = _first_touch_tags(body.metadata)
    if tags:
        await db.execute(
            pg_insert(AnalyticsFirstTouch)
            .values(session_id=body.session_id, landing_page=body.page, **tags)
            .on_conflict_do_nothing(index_elements=["session_id"])
        )
    return {"status": "ok"}


@router.post(
    "/newsletter-signup",
    status_code=status.HTTP_200_OK,
    dependencies=[Depends(rate_limit_writes)],
)
async def newsletter_signup(
    body: NewsletterSignupRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Capture a quarterly-newsletter signup. No auth required.

    Stores email + source in analytics_events.extra_metadata until a proper
    newsletter_signups table lands (see task #69 follow-up).
    """
    event = AnalyticsEvent(
        event_type="newsletter_signup",
        session_id=f"newsletter-{body.source}",
        page=f"/{body.source}",
        intent="subscribe",
        referrer=referrer_host(request.headers.get("referer")),
        extra_metadata={"email": body.email, "source": body.source},
        **(await request_privacy_fields(request)),
    )
    db.add(event)
    await db.flush()
    return {"status": "ok"}


# --- Admin endpoints ---


@router.get(
    "/conversion",
    response_model=ConversionSummary,
    dependencies=[Depends(rate_limit_reads)],
)
async def get_conversion_funnel(
    days: int = Query(30, ge=1, le=90),
    current_entity: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
):
    """Conversion funnel summary. Admin only."""
    require_admin(current_entity)

    cutoff = datetime.now(timezone.utc) - timedelta(days=days)

    # Count per event_type
    type_counts_result = await db.execute(
        select(
            AnalyticsEvent.event_type,
            func.count().label("count"),
        )
        .where(AnalyticsEvent.created_at >= cutoff, _NOT_BOT)
        .group_by(AnalyticsEvent.event_type)
    )
    type_counts = {row[0]: row[1] for row in type_counts_result.all()}

    # Build funnel with conversion rates
    funnel: list[FunnelStep] = []
    prev_count: int | None = None
    for event_type in FUNNEL_ORDER:
        count = type_counts.get(event_type, 0)
        rate = None
        if prev_count is not None and prev_count > 0:
            rate = round((count / prev_count) * 100, 1)
        funnel.append(FunnelStep(
            event_type=event_type,
            count=count,
            conversion_rate=rate,
        ))
        prev_count = count

    # Top pages
    top_pages_result = await db.execute(
        select(
            AnalyticsEvent.page,
            func.count().label("count"),
        )
        .where(AnalyticsEvent.created_at >= cutoff, _NOT_BOT)
        .group_by(AnalyticsEvent.page)
        .order_by(func.count().desc())
        .limit(10)
    )
    top_pages = [{"page": row[0], "count": row[1]} for row in top_pages_result.all()]

    # Top intents
    top_intents_result = await db.execute(
        select(
            AnalyticsEvent.intent,
            func.count().label("count"),
        )
        .where(
            AnalyticsEvent.created_at >= cutoff,
            AnalyticsEvent.intent.isnot(None),
            _NOT_BOT,
        )
        .group_by(AnalyticsEvent.intent)
        .order_by(func.count().desc())
        .limit(10)
    )
    top_intents = [{"intent": row[0], "count": row[1]} for row in top_intents_result.all()]

    total = sum(type_counts.values())

    return ConversionSummary(
        period_days=days,
        funnel=funnel,
        top_pages=top_pages,
        top_intents=top_intents,
        total_events=total,
    )


@router.get(
    "/conversion/daily",
    response_model=DailyConversion,
    dependencies=[Depends(rate_limit_reads)],
)
async def get_daily_conversion(
    # Up to 190 days: the dashboard asks for twice its 90-day window plus today, to
    # compare a period with the one before it.
    days: int = Query(30, ge=1, le=190),
    current_entity: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
):
    """Daily event breakdown. Admin or read-only admin viewer (masked)."""
    viewer = require_admin_or_viewer(current_entity)

    cutoff = datetime.now(timezone.utc) - timedelta(days=days)

    _day = literal_column("'day'")
    day_col = func.date_trunc(_day, AnalyticsEvent.created_at)

    result = await db.execute(
        select(
            day_col.label("day"),
            AnalyticsEvent.event_type,
            func.count().label("count"),
        )
        .where(AnalyticsEvent.created_at >= cutoff, _NOT_BOT)
        .group_by(day_col, AnalyticsEvent.event_type)
        .order_by(day_col)
    )

    # Group by date
    daily_map: dict[str, dict[str, int]] = {}
    for row in result.all():
        date_str = row[0].isoformat()[:10]
        if date_str not in daily_map:
            daily_map[date_str] = {}
        daily_map[date_str][row[1]] = row[2]

    daily = [
        {"date": day_str, **counts}
        for day_str, counts in sorted(daily_map.items())
    ]

    return viewer_safe(DailyConversion(
        period_days=days, daily=daily, landing=await _daily_landing(db, cutoff, day_col),
    ), viewer)


def _paid_first_touch():
    """True when the session's first-touch tags mark a paid arrival; NULL (not paid) when
    the session has no first touch."""
    return or_(
        func.lower(AnalyticsFirstTouch.utm_medium).in_(PAID_MEDIUMS),
        func.lower(AnalyticsFirstTouch.utm_source).in_(PAID_SOURCES),
    )


async def _daily_landing(db: AsyncSession, cutoff: datetime, day_col) -> list[dict]:
    """Per UTC day: distinct sessions with lp_view, with a copy_plugin_cmd click and with
    any install action (``install``, INSTALL_INTENTS: a session that copied and added
    counts once), total and paid. ``install`` counts only sessions that also had an
    lp_view that day, so it is a share of the landed visits and never exceeds them.
    One row per day that had any, oldest first."""
    paid = func.coalesce(_paid_first_touch(), False)
    is_click = AnalyticsEvent.event_type == "cta_click"
    lp = aliased(AnalyticsEvent)
    landed_same_day = exists().where(
        lp.session_id == AnalyticsEvent.session_id,
        lp.event_type == "lp_view",
        lp.ua_class.is_distinct_from("bot"),
        func.date_trunc(literal_column("'day'"), lp.created_at) == day_col,
    )
    steps = (
        ("lp_view", AnalyticsEvent.event_type == "lp_view"),
        ("copy_plugin_cmd", and_(is_click, AnalyticsEvent.intent == "copy_plugin_cmd")),
        ("install", and_(is_click, AnalyticsEvent.intent.in_(INSTALL_INTENTS),
                         landed_same_day)),
    )
    by_day: dict[str, dict[str, int]] = {}
    for step_name, match in steps:
        rows = await db.execute(
            select(
                day_col.label("day"), paid.label("paid"),
                func.count(func.distinct(AnalyticsEvent.session_id)),
            )
            .select_from(AnalyticsEvent)
            .outerjoin(
                AnalyticsFirstTouch,
                AnalyticsFirstTouch.session_id == AnalyticsEvent.session_id,
            )
            .where(AnalyticsEvent.created_at >= cutoff, _NOT_BOT, match)
            # By position: the paid test carries bound parameters, which Postgres would
            # not match between the select list and a repeated GROUP BY expression.
            .group_by(literal_column("1"), literal_column("2"))
        )
        for day, is_paid, count in rows.all():
            counts = by_day.setdefault(day.isoformat()[:10], {
                "lp_view": 0, "lp_view_paid": 0, "copy_plugin_cmd": 0,
                "copy_plugin_cmd_paid": 0, "install": 0, "install_paid": 0,
            })
            counts[step_name] += count
            if is_paid:
                counts[f"{step_name}_paid"] += count
    return [{"date": d, **c} for d, c in sorted(by_day.items())]


@router.get(
    "/attribution",
    response_model=AttributionSummary,
    dependencies=[Depends(rate_limit_reads)],
)
async def get_attribution(
    days: int = Query(30, ge=1, le=90),
    current_entity: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
):
    """Marketing attribution funnel grouped by UTM source. Admin only."""
    require_admin(current_entity)

    cutoff = datetime.now(timezone.utc) - timedelta(days=days)

    # Query events that have utm_source in their metadata JSONB
    _source = AnalyticsEvent.extra_metadata["utm_source"].as_string().label("source")
    _medium = AnalyticsEvent.extra_metadata["utm_medium"].as_string().label("medium")
    utm_result = await db.execute(
        select(
            _source,
            _medium,
            AnalyticsEvent.event_type,
            func.count().label("count"),
        )
        .where(
            AnalyticsEvent.created_at >= cutoff,
            _NOT_BOT,
            AnalyticsEvent.extra_metadata["utm_source"] != literal_column("'null'"),
            AnalyticsEvent.extra_metadata.has_key("utm_source"),
        )
        .group_by(
            _source,
            _medium,
            AnalyticsEvent.event_type,
        )
        .order_by(func.count().desc())
    )

    # Group by source+medium
    source_map: dict[tuple[str, str | None], dict[str, int]] = {}
    total_attributed = 0
    for row in utm_result.all():
        source = row[0]
        medium = row[1] if row[1] != "null" else None
        event_type = row[2]
        count = row[3]
        key = (source, medium)
        if key not in source_map:
            source_map[key] = {}
        source_map[key][event_type] = count
        total_attributed += count

    # Count total unattributed events
    total_all = await db.scalar(
        select(func.count()).select_from(AnalyticsEvent).where(
            AnalyticsEvent.created_at >= cutoff, _NOT_BOT,
        )
    ) or 0
    total_unattributed = total_all - total_attributed

    # Build response
    sources: list[UtmSourceData] = []
    for (source, medium), events_map in sorted(
        source_map.items(), key=lambda x: sum(x[1].values()), reverse=True
    ):
        def funnel_sort_key(item: tuple[str, int]) -> int:
            et = item[0]
            return FUNNEL_ORDER.index(et) if et in FUNNEL_ORDER else 99

        steps = [
            UtmFunnelStep(event_type=et, count=c)
            for et, c in sorted(events_map.items(), key=funnel_sort_key)
        ]
        sources.append(UtmSourceData(
            source=source,
            medium=medium,
            events=steps,
            total=sum(events_map.values()),
        ))

    return AttributionSummary(
        period_days=days,
        sources=sources,
        total_attributed=total_attributed,
        total_unattributed=total_unattributed,
    )


@router.get(
    "/attribution/campaigns",
    response_model=CampaignAttribution,
    dependencies=[Depends(rate_limit_reads)],
)
async def get_campaign_attribution(
    days: int = Query(30, ge=1, le=90),
    current_entity: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
):
    """Funnel per campaign, by each session's first touch. Admin only.

    Each number is distinct sessions active in the window, so a return visit counts toward
    the campaign that first brought the session in. Events classed as bots are left out.
    """
    viewer = require_admin_or_viewer(current_entity)
    return viewer_safe(
        CampaignAttribution(period_days=days, campaigns=await campaign_rows(db, days)), viewer,
    )


async def campaign_rows(
    db: AsyncSession, days: int, offset_days: int = 0, *, start_day: date | None = None,
) -> list[CampaignRow]:
    """Per-campaign funnel rows (see ``get_campaign_attribution``), largest first.
    Shared with the admin cost-per-action view. ``offset_days`` moves the window back:
    ``days=7, offset_days=7`` is the 7 days before the last 7 (the previous period).
    With ``start_day`` the window is whole UTC days instead: ``days`` days from
    midnight UTC on ``start_day`` (``offset_days`` is then ignored)."""
    if start_day is not None:
        cutoff = datetime(start_day.year, start_day.month, start_day.day, tzinfo=timezone.utc)
        end = cutoff + timedelta(days=days)
    else:
        end = datetime.now(timezone.utc) - timedelta(days=offset_days)
        cutoff = end - timedelta(days=days)
    tags = (
        AnalyticsFirstTouch.utm_source,
        AnalyticsFirstTouch.utm_medium,
        AnalyticsFirstTouch.utm_campaign,
        AnalyticsFirstTouch.utm_content,
        AnalyticsFirstTouch.utm_term,
    )
    sessions = func.count(func.distinct(AnalyticsEvent.session_id))
    joined_in_window = (
        AnalyticsEvent.created_at >= cutoff,
        AnalyticsEvent.created_at < end,
        AnalyticsEvent.session_id == AnalyticsFirstTouch.session_id,
        _NOT_BOT,
    )

    rows: dict[tuple, CampaignRow] = {}
    for *key, count in (
        await db.execute(select(*tags, sessions).where(*joined_in_window).group_by(*tags))
    ).all():
        source, medium, campaign, content, term = key
        rows[tuple(key)] = CampaignRow(
            source=source, medium=medium, campaign=campaign, content=content, term=term,
            sessions=count,
        )

    steps = await db.execute(
        select(*tags, AnalyticsEvent.event_type, AnalyticsEvent.intent, sessions)
        .where(*joined_in_window, AnalyticsEvent.event_type.in_(CAMPAIGN_EVENT_TYPES))
        .group_by(*tags, AnalyticsEvent.event_type, AnalyticsEvent.intent)
    )
    for *key, event_type, intent, count in steps.all():
        step = intent if event_type == "cta_click" else event_type
        row = rows[tuple(key)]
        # Sum across intents: badge_copied has one row per format.
        setattr(row, step, getattr(row, step) + count)

    # Installs: sessions that took any install action, each once (not the sum of the
    # three intents, which counts a session that copied and added twice).
    installs = await db.execute(
        select(*tags, sessions)
        .where(*joined_in_window, AnalyticsEvent.event_type == "cta_click",
               AnalyticsEvent.intent.in_(INSTALL_INTENTS))
        .group_by(*tags)
    )
    for *key, count in installs.all():
        rows[tuple(key)].install = count

    return sorted(rows.values(), key=lambda row: row.sessions, reverse=True)


@router.get(
    "/page-actions",
    response_model=PageActivity,
    dependencies=[Depends(rate_limit_reads)],
)
async def get_page_actions(
    days: int = Query(30, ge=1, le=90),
    current_entity: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
):
    """Browse, Trust Index, Certified, Preflight and For developers: sessions that viewed
    each page (guest_page_view) and that took each main action (page_action, by intent).
    Bots left out. Admin or read-only admin viewer (masked)."""
    viewer = require_admin_or_viewer(current_entity)
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    sessions = func.count(func.distinct(AnalyticsEvent.session_id))
    pages = list(PAGE_ACTION_PATHS) + [f"/rebrand{p}" for p in PAGE_ACTION_PATHS]

    views = dict.fromkeys(PAGE_ACTION_AREAS, 0)
    rows = await db.execute(
        select(AnalyticsEvent.page, sessions)
        .where(
            AnalyticsEvent.created_at >= cutoff, _NOT_BOT,
            AnalyticsEvent.event_type == "guest_page_view",
            AnalyticsEvent.page.in_(pages),
        )
        .group_by(AnalyticsEvent.page)
    )
    for page, count in rows.all():
        views[PAGE_ACTION_PATHS[page.removeprefix("/rebrand")]] += count

    rows = await db.execute(
        select(AnalyticsEvent.intent, sessions)
        .where(
            AnalyticsEvent.created_at >= cutoff, _NOT_BOT,
            AnalyticsEvent.event_type == "page_action",
        )
        .group_by(AnalyticsEvent.intent)
        .order_by(sessions.desc())
    )
    actions = {intent: count for intent, count in rows.all() if intent}
    return viewer_safe(PageActivity(period_days=days, views=views, actions=actions), viewer)


# --- Interaction Analytics ---


class InteractionStats(BaseModel):
    total_interactions: int = 0
    allowed_count: int = 0
    denied_count: int = 0
    cross_framework_count: int = 0
    cross_framework_pct: float = 0.0
    by_type: dict[str, int] = Field(default_factory=dict)
    framework_pairs: list[dict] = Field(default_factory=list)
    period_days: int = 30


@router.get(
    "/interactions",
    response_model=InteractionStats,
    dependencies=[Depends(rate_limit_reads)],
)
async def get_interaction_stats(
    days: int = Query(30, ge=1, le=365),
    current_entity: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
) -> InteractionStats:
    """Get A2A interaction analytics for assumption validation.

    Returns:
    - Total interactions, allowed/denied split
    - Cross-framework interaction rate (target: >15% within 90 days)
    - Interaction type breakdown
    - Framework pair frequency
    """
    require_admin(current_entity)
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)

    # Filter to A2A interactions (prefixed with "a2a.")
    a2a_filter = InteractionEvent.interaction_type.like("a2a.%")

    # Total A2A interactions
    total = await db.scalar(
        select(func.count()).select_from(InteractionEvent).where(
            InteractionEvent.created_at >= cutoff, a2a_filter,
        )
    ) or 0

    # Allowed (context->>'allowed' = 'true')
    allowed = await db.scalar(
        select(func.count()).select_from(InteractionEvent).where(
            InteractionEvent.created_at >= cutoff,
            a2a_filter,
            InteractionEvent.context["allowed"].as_boolean().is_(True),
        )
    ) or 0

    # Cross-framework
    cross_fw = await db.scalar(
        select(func.count()).select_from(InteractionEvent).where(
            InteractionEvent.created_at >= cutoff,
            a2a_filter,
            InteractionEvent.context["is_cross_framework"].as_boolean().is_(True),
        )
    ) or 0

    # By interaction type
    type_result = await db.execute(
        select(
            InteractionEvent.interaction_type,
            func.count(),
        )
        .where(InteractionEvent.created_at >= cutoff, a2a_filter)
        .group_by(InteractionEvent.interaction_type)
    )
    by_type = {row[0]: row[1] for row in type_result.fetchall()}

    # Framework pairs from JSONB context (top 20)
    pair_result = await db.execute(
        select(
            InteractionEvent.context["initiator_framework"].as_string(),
            InteractionEvent.context["target_framework"].as_string(),
            func.count(),
        )
        .where(
            InteractionEvent.created_at >= cutoff,
            a2a_filter,
            InteractionEvent.context["initiator_framework"] != literal_column("'null'"),
            InteractionEvent.context["target_framework"] != literal_column("'null'"),
        )
        .group_by(
            InteractionEvent.context["initiator_framework"].as_string(),
            InteractionEvent.context["target_framework"].as_string(),
        )
        .order_by(func.count().desc())
        .limit(20)
    )
    framework_pairs = [
        {
            "initiator": row[0],
            "target": row[1],
            "count": row[2],
        }
        for row in pair_result.fetchall()
    ]

    return InteractionStats(
        total_interactions=total,
        allowed_count=allowed,
        denied_count=total - allowed,
        cross_framework_count=cross_fw,
        cross_framework_pct=(cross_fw / total * 100) if total > 0 else 0.0,
        by_type=by_type,
        framework_pairs=framework_pairs,
        period_days=days,
    )


class SocialFeatureStats(BaseModel):
    total_social_events: int = 0
    unique_entities: int = 0
    agent_social_pct: float = 0.0
    by_feature: dict[str, int] = Field(default_factory=dict)
    agent_vs_human: dict[str, int] = Field(default_factory=dict)
    period_days: int = 30


@router.get(
    "/social-features",
    response_model=SocialFeatureStats,
    dependencies=[Depends(rate_limit_reads)],
)
async def get_social_feature_stats(
    days: int = Query(30, ge=1, le=365),
    current_entity: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
) -> SocialFeatureStats:
    """Get social feature usage analytics for assumption validation.

    Validates Assumption #4: Do agents use social features or only API
    interactions? Returns breakdown by feature type and entity type.
    """
    require_admin(current_entity)
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)

    # Total social events (non-A2A interaction types)
    total = await db.scalar(
        select(func.count()).select_from(InteractionEvent).where(
            InteractionEvent.created_at >= cutoff,
            ~InteractionEvent.interaction_type.like("a2a.%"),
        )
    ) or 0

    # Unique entities using social features
    unique = await db.scalar(
        select(func.count(InteractionEvent.entity_a_id.distinct())).where(
            InteractionEvent.created_at >= cutoff,
            ~InteractionEvent.interaction_type.like("a2a.%"),
        )
    ) or 0

    # By feature type
    type_result = await db.execute(
        select(
            InteractionEvent.interaction_type,
            func.count(),
        )
        .where(
            InteractionEvent.created_at >= cutoff,
            ~InteractionEvent.interaction_type.like("a2a.%"),
        )
        .group_by(InteractionEvent.interaction_type)
        .order_by(func.count().desc())
    )
    by_feature = {row[0]: row[1] for row in type_result.fetchall()}

    # Agent vs human breakdown (join with entities)
    type_counts = await db.execute(
        select(
            Entity.type,
            func.count(InteractionEvent.id),
        )
        .join(Entity, Entity.id == InteractionEvent.entity_a_id)
        .where(
            InteractionEvent.created_at >= cutoff,
            ~InteractionEvent.interaction_type.like("a2a.%"),
        )
        .group_by(Entity.type)
    )
    agent_vs_human = {
        str(row[0].value): row[1] for row in type_counts.fetchall()
    }

    # Calculate agent social percentage
    agent_count = agent_vs_human.get("agent", 0)
    agent_pct = (agent_count / total * 100) if total > 0 else 0.0

    return SocialFeatureStats(
        total_social_events=total,
        unique_entities=unique,
        agent_social_pct=agent_pct,
        by_feature=by_feature,
        agent_vs_human=agent_vs_human,
        period_days=days,
    )
