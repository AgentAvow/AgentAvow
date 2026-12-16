"""Engagement / usage metrics dashboard — admin-only.

AgentAvow has no user signups (checking a tool is anonymous), so
account-creation can't measure engagement. This dashboard is the real
signal, computed entirely from data the product already stores:

  * on-demand scans          -> community_scans (one row per repo, upserted)
  * watches                  -> tool_watches
  * repo ownership claims     -> repo_claims
  * per-account alert hooks   -> alert_webhooks
  * API keys                 -> api_keys
  * formal attestations       -> formal_attestations / verification_badges
  * static launch corpus      -> data/launch-scans/*.json (scan-catalog)

Two signals the product did NOT previously persist — trust-badge SVG
fetches and API-key call volume — are captured here via lightweight,
best-effort Redis day counters (``bump_metric``). They start counting at
deploy time (no historical backfill) and never block the hot path.

Endpoints (both under the ``/admin`` prefix, reusing ``require_admin``):
  * GET /admin/metrics            -> JSON aggregation (window = today|7d|30d)
  * GET /admin/metrics/dashboard  -> minimal server-rendered HTML view
  * GET /admin/metrics/behavioral -> behavioral sandbox health (Redis counters) plus
    the latest scheduled eval report (``last_eval``) and the known-good corpus
  * POST /admin/metrics/behavioral/eval   -> start an eval run now (202 / 409 if running)
  * POST /admin/metrics/behavioral/corpus -> add / remove a known-good corpus entry

The read-only GETs (/metrics, /metrics/behavioral, /metrics/traffic, /metrics/growth)
also admit a read-only admin viewer (``require_admin_or_viewer``), with personal data
masked by ``src.api.redaction``. Both POSTs stay ``require_admin``.
"""
from __future__ import annotations

import asyncio
import hashlib
import logging
import secrets
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import case, func, literal_column, select
from sqlalchemy.ext.asyncio import AsyncSession

from src.api.deps import get_current_entity, require_admin, require_admin_or_viewer
from src.api.rate_limit import rate_limit_reads, rate_limit_writes
from src.api.redaction import viewer_safe
from src.database import get_db
from src.models import (
    AlertWebhook,
    APIKey,
    CommunityScan,
    Entity,
    FormalAttestation,
    GitHubAppInstallation,
    PrivateScanResult,
    RepoClaim,
    ToolWatch,
    VerificationBadge,
)
from src.trust_tiers import TIERS
from src.usage_scope import LEGACY_HOSTS, REDIRECTED_METRIC, RULES_CHANGED_ON

router = APIRouter(prefix="/admin", tags=["admin"])

_WINDOW_DAYS = {"today": 1, "7d": 7, "30d": 30}

# ---------------------------------------------------------------------------
# Lightweight best-effort Redis day counters (badge fetches, API-key calls).
# These are the ONLY new instrumentation; everything else reads stored rows.
# ---------------------------------------------------------------------------
_METRICS_PREFIX = "ag:metrics:"
_COUNTER_TTL = 60 * 60 * 24 * 45  # keep ~45 days of daily counters


async def bump_metric(name: str) -> None:
    """Increment today's counter for ``name``. Best-effort — never raises.

    Safe to call from hot public paths (badge render, API-key auth): a Redis
    outage is swallowed and the request proceeds unaffected.

    Inside a request the bump first asks ``src.usage_scope.admit``: a redirect or
    a legacy-host request is not usage and the bump is dropped (or queued until
    the response status is known). Outside a request it always counts.
    """
    from src.usage_scope import admit

    if not admit(name):
        return
    try:
        from src.redis_client import get_redis

        day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        key = f"{_METRICS_PREFIX}{name}:{day}"
        r = get_redis()
        await r.incr(key)
        await r.expire(key, _COUNTER_TTL)
    except Exception:
        pass


async def bump_metric_by_client(name: str, user_agent: str | None) -> None:
    """Increment ``name`` and ``name:client:<human|agent|automated>`` for the caller.

    The aggregate counter is unchanged, so existing readers keep working; the
    per-class counters let the dashboard separate people and agents from the
    crawlers, monitors and scripts that otherwise pass as usage.
    """
    from src.traffic_class import classify_user_agent

    await bump_metric(name)
    await bump_metric(f"{name}:client:{classify_user_agent(user_agent)}")


async def _read_client_split(name: str, day_strs: list[str]) -> dict[str, int]:
    """``{total, human, agent, automated}`` for ``name`` over the window."""
    from src.traffic_class import CLIENT_CLASSES

    out = {"total": sum((await _read_daily_counter(name, day_strs)).values())}
    for cls in CLIENT_CLASSES:
        out[cls] = sum((await _read_daily_counter(f"{name}:client:{cls}", day_strs)).values())
    return out


# ---------------------------------------------------------------------------
# Unique human visitors per UTC day — a salted HyperLogLog.
#
# Method: for every request the User-Agent classifies as ``human``
# (src/traffic_class) and that counts as usage (src/usage_scope), the member
# ``sha256(daily_salt || client_ip || user_agent)`` is PFADDed to the day's HLL.
# The salt is 16 random bytes, created on first use with SET NX, kept only in
# Redis under a 48-hour TTL, and never logged — so the HLL holds no raw IP or
# UA, and once the salt expires nothing in it can be re-derived. Each day has
# its own salt, so the same person hashes differently on different days and
# days cannot be joined: ``unique_humans`` over a window is the union of the
# daily HLLs, which is the SUM of each day's distinct humans (one person on
# three days counts three). Reads degrade to 0 when Redis is unavailable.
# ---------------------------------------------------------------------------
_HUMANS_PREFIX = f"{_METRICS_PREFIX}unique_humans:"
_HUMANS_SALT_TTL = 60 * 60 * 48
_salt_cache: dict[str, str] = {}  # {day: salt}; one entry, in-process only


async def _daily_salt(r, day: str) -> str | None:
    """Today's salt: from the in-process cache, else Redis, else freshly minted
    (SET NX so concurrent workers agree). None when Redis is unavailable."""
    cached = _salt_cache.get(day)
    if cached:
        return cached
    key = f"{_HUMANS_PREFIX}salt:{day}"
    salt = await r.get(key)
    if not salt:
        candidate = secrets.token_hex(16)
        if await r.set(key, candidate, nx=True, ex=_HUMANS_SALT_TTL):
            salt = candidate
        else:
            salt = await r.get(key)
    if isinstance(salt, bytes):
        salt = salt.decode()
    if salt:
        _salt_cache.clear()
        _salt_cache[day] = salt
    return salt or None


async def daily_salted_hash(value: str | None, length: int = 32) -> str | None:
    """sha256(today's salt | value), truncated to ``length`` hex chars, or None when
    there is no value or Redis (and so the salt) is unavailable. The same daily salt as
    the HLLs below: it lives 48h in Redis only, so once it expires a stored hash can no
    longer be tied to an IP, and hashes from different days cannot be joined. Used for
    analytics_events.ip_hash, which must never fall back to the raw value."""
    if not value:
        return None
    try:
        from src.redis_client import get_redis

        day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        salt = await _daily_salt(get_redis(), day)
        if not salt:
            return None
        raw = f"{salt}|{value}".encode("utf-8", "ignore")
        return hashlib.sha256(raw).hexdigest()[:length]
    except Exception:
        return None


async def record_human_visitor(client_ip: str | None, user_agent: str | None) -> None:
    """PFADD this human request's salted identity to today's HLL. Best-effort —
    never raises, and stores nothing that identifies the visitor (see above).
    The caller is responsible for the ``human`` classification and usage scope."""
    try:
        from src.redis_client import get_redis

        r = get_redis()
        day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        salt = await _daily_salt(r, day)
        if not salt:
            return
        raw = f"{salt}|{client_ip or ''}|{user_agent or ''}".encode("utf-8", "ignore")
        key = f"{_HUMANS_PREFIX}{day}"
        await r.pfadd(key, hashlib.sha256(raw).hexdigest())
        await r.expire(key, _COUNTER_TTL)
    except Exception:
        pass


async def _read_unique_humans(day_strs: list[str]) -> int:
    """PFCOUNT over the window's daily HLLs (missing days count 0). 0 on failure."""
    if not day_strs:
        return 0
    try:
        from src.redis_client import get_redis

        r = get_redis()
        return int(await r.pfcount(*[f"{_HUMANS_PREFIX}{d}" for d in day_strs]))
    except Exception:
        return 0


# Distinct callers per UTC day for any named metric — the same salted HLL as
# ``unique_humans`` (same daily salt, same privacy properties: nothing stored can
# name a machine, days cannot be joined), keyed by a metric name so the dashboard
# can say "N distinct machines invoked the connector from Claude Code today"
# rather than "N calls". A caller is sha256(daily salt | client IP | User-Agent).
# Limitation: traffic that reaches us through a vendor proxy (the claude.ai
# connector arrives from a few Anthropic egress IPs with one User-Agent) collapses
# to a handful of callers; the direct surfaces (Claude Code, Cursor, the hook)
# are per-machine and read true.
_UNIQ_PREFIX = f"{_METRICS_PREFIX}uniq:"


async def record_unique(name: str, client_ip: str | None, user_agent: str | None) -> None:
    """PFADD this caller's salted identity to today's HLL for ``name``. Best-effort —
    never raises, stores nothing identifying (see ``record_human_visitor``)."""
    try:
        from src.redis_client import get_redis

        r = get_redis()
        day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        salt = await _daily_salt(r, day)
        if not salt:
            return
        raw = f"{salt}|{client_ip or ''}|{user_agent or ''}".encode("utf-8", "ignore")
        key = f"{_UNIQ_PREFIX}{name}:{day}"
        await r.pfadd(key, hashlib.sha256(raw).hexdigest())
        await r.expire(key, _COUNTER_TTL)
    except Exception:
        pass


# The Claude Code plugin's hooks identify themselves as
# ``agentavow-precheck/<version> (plugin|manual)`` (session start) and
# ``agentavow-preinstall/<version>`` (install time; ``agentavow-pre_install`` in
# plugin 0.1.28). Their scans go through the public scan API and never touch the MCP
# tool counters; and most of what they grade is already cached, so they are counted
# from the request middleware (src/usage_scope) on EVERY scan request, not from the
# cache-miss path. The nightly snapshot has counted both since 2026-10-14; this live
# counter counts the install-time hook from 2026-11-11.
HOOK_UA_PREFIX = "agentavow-precheck"
HOOK_UA_PREFIXES = ("agentavow-precheck", "agentavow-preinstall", "agentavow-pre_install")
HOOK_PATH_PREFIX = "/api/v1/public/scan"


def is_hook_request(path: str | None, user_agent: str | None) -> bool:
    return bool(
        path and path.startswith(HOOK_PATH_PREFIX)
        and (user_agent or "").strip().lower().startswith(HOOK_UA_PREFIXES)
    )


async def record_hook_checkin(client_ip: str | None, user_agent: str | None) -> None:
    """One hook scan today, on one more distinct machine (salted per-day HLL, nothing
    identifying stored). Best-effort — never raises.

    A machine is keyed on its IP alone, not IP + User-Agent: the hook's User-Agent
    carries the plugin version, so on a release day every upgrading machine would
    otherwise count twice (10-08/10-09 read 80/91 against ~52/54 distinct IPs)."""
    try:
        await bump_metric("hook_scan")
        await record_unique("hook:machines", client_ip, None)
    except Exception:
        pass


async def _read_unique_by_day(name: str, day_strs: list[str]) -> dict[str, int]:
    """``{day: distinct callers}`` for ``name`` (missing days 0; {} on failure).
    Each day is counted on its own: salts differ per day, so a window total is
    the SUM of days, like ``unique_humans``."""
    if not day_strs:
        return {}
    try:
        from src.redis_client import get_redis

        r = get_redis()
        out: dict[str, int] = {}
        for d in day_strs:
            out[d] = int(await r.pfcount(f"{_UNIQ_PREFIX}{name}:{d}"))
        return out
    except Exception:
        return {}


async def _read_daily_counter(name: str, day_strs: list[str]) -> dict[str, int]:
    """Return ``{day: count}`` for the given days. Best-effort ({} on failure)."""
    if not day_strs:
        return {}
    try:
        from src.redis_client import get_redis

        r = get_redis()
        keys = [f"{_METRICS_PREFIX}{name}:{d}" for d in day_strs]
        vals = await r.mget(keys)
        return {d: (int(v) if v is not None else 0) for d, v in zip(day_strs, vals)}
    except Exception:
        return {}


async def _mcp_error_detail(day_strs: list[str], surfaces: list[str]) -> dict:
    """The /mcp error counters that say WHY calls failed (src/bridges/mcp_streamable):

    - ``failures_window`` / ``failures_by_surface``: errors whose reason is a failure
      (FAILURE_REASONS: timeouts, other API errors, rate limits, crashes, a sign-in
      server's source failing), as opposed to a normal "can't answer that" (not found,
      not gradable, still scanning, bad input). ``result:error`` keeps counting both.
    - ``errors_by_tool``: {tool: {reason: n}}, non-zero cells only.
    - ``upstream_status``: {status label: n} for upstream_error and rate_limited answers.

    Counted from 2026-12-08 on (failures from the reason counters of 2026-12-04)."""
    from src.bridges.mcp_streamable import (
        _TOOL_NAMES,
        ERROR_REASONS,
        FAILURE_REASONS,
        UPSTREAM_STATUS_LABELS,
    )

    async def total(name: str) -> int:
        return sum((await _read_daily_counter(name, day_strs)).values())

    failures = 0
    for r in FAILURE_REASONS:
        failures += await total(f"mcp:result:error_reason:{r}")
    by_surface = {}
    for s in surfaces:
        n = 0
        for r in FAILURE_REASONS:
            n += await total(f"mcp:result:error_reason:{r}:{s}")
        by_surface[s] = n
    by_tool: dict[str, dict[str, int]] = {}
    for t in [*sorted(_TOOL_NAMES), "unlisted"]:
        cells = {}
        for r in ERROR_REASONS:
            n = await total(f"mcp:result:error_tool:{t}:{r}")
            if n:
                cells[r] = n
        if cells:
            by_tool[t] = cells
    status = {}
    for label in UPSTREAM_STATUS_LABELS:
        status[label] = await total(f"mcp:result:upstream_status:{label}")
    return {"failures_window": failures, "failures_by_surface": by_surface,
            "errors_by_tool": by_tool, "upstream_status": status}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _utc_date_expr(col):
    """date() of a tz-aware column, normalized to UTC so it aligns with the
    UTC day strings we build in Python (independent of DB session timezone).

    'UTC' is emitted as a SQL literal (not a bind param) so the expression renders
    byte-identically in both the SELECT and GROUP BY clauses — otherwise Postgres
    sees two distinct bind params and raises GroupingError."""
    return func.date(func.timezone(literal_column("'UTC'"), col))


# The distribution buckets ARE the six trust tiers (src/trust_tiers.py): one bucket per
# tier at its floor, keyed by the API's `trust_tier` value. Highest tier first — the
# first floor the score clears wins, exactly as tier_for_score() does in Python.
_TIER_CASE = case(
    *[(CommunityScan.trust_score >= t.floor, t.value) for t in TIERS[:-1]],
    else_=TIERS[-1].value,
)

_TIER_ORDER = [t.value for t in TIERS]

# The three-phrase headline over the same corpus: the row's stored `decision` (decided
# at scan time by `decide()` over the full result, as the tool's page shows it), else
# for a pre-t24 row the `decide()` rule over what it stores (blocking critical / high
# counts + the score). Matches CatalogRow.decision in Browse and the catalog API.
_DECISION_CASE = case(
    (CommunityScan.decision.in_(("safe", "review", "do_not_connect")),
     CommunityScan.decision),
    (func.coalesce(CommunityScan.critical, 0) > 0, "do_not_connect"),
    (func.coalesce(CommunityScan.high, 0) > 0, "review"),
    (CommunityScan.trust_score < 51, "review"),
    else_="safe",
)
_DECISION_ORDER = ["safe", "review", "do_not_connect"]


def metrics_baseline() -> dict:
    """The counting rules, one sentence each, and the date they took effect.

    Shown on the dashboard so the step change in every usage line on
    ``RULES_CHANGED_ON`` reads as what it is — a rule change — not a drop.
    """
    return {
        "rules_changed_on": RULES_CHANGED_ON,
        "rules": [
            "Redirects (301/302/308) are not usage: they reach no counter and are "
            "tallied once as 'requests_redirected'.",
            "Requests whose Host is a retired domain (" + ", ".join(sorted(LEGACY_HOSTS))
            + ") are not usage, whatever their status.",
            "Humans = a real browser User-Agent; agents = Claude, ChatGPT, Perplexity, "
            "Cursor, VS Code and README badge renders; AgentAvow clients = our plugin "
            "hooks, gates and SDK adapters (own row from 2026-11-11); everything else "
            "(crawlers, monitors, scripts) is automated.",
            "Unique humans = distinct sha256(daily random salt + IP + UA) per UTC day in "
            "a HyperLogLog; the salt lives 48h in Redis only, so days cannot be joined "
            "and a window is the sum of its days.",
        ],
    }


def _x402_summary(rows: list) -> dict:
    """x402 listings on their own: how many there are, how many carry a score, the
    answer mix over the scored listings the site shows (testnet-only ones excluded),
    and how many scored listings are testnet-only and so hidden from the site's
    default views. ``rows`` are the static catalog's x402 rows."""
    scored = [r for r in rows if getattr(r, "trust_score", None) is not None]
    answers = {d: 0 for d in _DECISION_ORDER}
    for r in scored:
        if getattr(r, "testnet_only", None):
            continue
        d = getattr(r, "decision", None)
        if d in answers:
            answers[d] += 1
    return {
        "listings": len(rows),
        "scored": len(scored),
        "answers": answers,
        "testnet_hidden": sum(1 for r in scored if getattr(r, "testnet_only", None)),
    }


def window_days(n_days: int, include_today: bool = True) -> list:
    """The window's UTC dates, oldest first. With ``include_today`` False the window is
    the ``n_days`` COMPLETE days ending yesterday, so no number in it covers a partial
    day (the dashboard's default; a partial today makes every line fall at the end)."""
    end = datetime.now(timezone.utc).date()
    if not include_today:
        end -= timedelta(days=1)
    return [end - timedelta(days=i) for i in range(n_days - 1, -1, -1)]


async def _aggregate(db: AsyncSession, window: str, include_today: bool = True) -> dict:
    n_days = _WINDOW_DAYS[window]
    days = window_days(n_days, include_today)  # ascending
    day_strs = [d.isoformat() for d in days]
    cutoff = datetime(days[0].year, days[0].month, days[0].day, tzinfo=timezone.utc)
    # Exclusive upper bound: the start of the day after the window's last day. With
    # today included it is tomorrow 00:00 UTC, so it changes nothing.
    end = datetime(days[-1].year, days[-1].month, days[-1].day,
                   tzinfo=timezone.utc) + timedelta(days=1)
    # Site-wide distinct checkers over the window (HLL union over the window's days, so a
    # real window-unique count, no raw IPs).
    try:
        from src.scanner.adoption_sources import get_global_unique_checkers_for_days
        unique_checkers_window = await get_global_unique_checkers_for_days(day_strs)
    except Exception:
        unique_checkers_window = 0

    # --- Scans (community_scans: one upserted row per repo) ---
    scans_total_alltime = await db.scalar(
        select(func.coalesce(func.sum(CommunityScan.scan_count), 0))
    ) or 0
    unique_repos_total = await db.scalar(
        select(func.count()).select_from(CommunityScan)
    ) or 0
    repos_scanned_window = await db.scalar(
        select(func.count()).select_from(CommunityScan).where(
            CommunityScan.last_scanned_at >= cutoff,
            CommunityScan.last_scanned_at < end,
        )
    ) or 0
    new_repos_window = await db.scalar(
        select(func.count()).select_from(CommunityScan).where(
            CommunityScan.first_scanned_at >= cutoff,
            CommunityScan.first_scanned_at < end,
        )
    ) or 0

    # Trust-tier distribution over the live scanned corpus (single grouped query).
    # The response key stays `grade_distribution`; its keys are the six tier values.
    grade_rows = (
        await db.execute(
            select(_TIER_CASE.label("tier"), func.count().label("cnt"))
            .where(CommunityScan.trust_score.isnot(None))
            .group_by(_TIER_CASE)
        )
    ).all()
    grade_map = {g: c for g, c in grade_rows}
    grade_distribution = {g: int(grade_map.get(g, 0)) for g in _TIER_ORDER}
    decision_rows = (
        await db.execute(
            select(_DECISION_CASE.label("decision"), func.count().label("cnt"))
            .where(CommunityScan.trust_score.isnot(None))
            .group_by(_DECISION_CASE)
        )
    ).all()
    _dmap = {d: c for d, c in decision_rows}
    decision_distribution = {d: int(_dmap.get(d, 0)) for d in _DECISION_ORDER}

    # --- Watches ---
    watches_created_window = await db.scalar(
        select(func.count()).select_from(ToolWatch).where(
            ToolWatch.created_at >= cutoff, ToolWatch.created_at < end)
    ) or 0
    watches_active = await db.scalar(
        select(func.count()).select_from(ToolWatch).where(ToolWatch.active.is_(True))
    ) or 0
    watches_total = await db.scalar(
        select(func.count()).select_from(ToolWatch)
    ) or 0

    # --- API keys (usage volume not persisted per-key; see notes) ---
    api_keys_active = await db.scalar(
        select(func.count()).select_from(APIKey).where(APIKey.is_active.is_(True))
    ) or 0
    api_keys_created_window = await db.scalar(
        select(func.count()).select_from(APIKey).where(
            APIKey.created_at >= cutoff, APIKey.created_at < end)
    ) or 0

    # --- Repo claims ---
    claims_created_window = await db.scalar(
        select(func.count()).select_from(RepoClaim).where(
            RepoClaim.created_at >= cutoff, RepoClaim.created_at < end)
    ) or 0
    claims_verified_total = await db.scalar(
        select(func.count()).select_from(RepoClaim).where(RepoClaim.status == "verified")
    ) or 0
    # Public vs private claims (is_private is authoritative, set at claim time).
    claims_private = await db.scalar(
        select(func.count()).select_from(RepoClaim).where(
            RepoClaim.status == "verified", RepoClaim.is_private.is_(True)
        )
    ) or 0
    claims_public = await db.scalar(
        select(func.count()).select_from(RepoClaim).where(
            RepoClaim.status == "verified", RepoClaim.is_private.is_(False)
        )
    ) or 0
    # Private-repo scanning: GitHub-App path (stored, source="app") + published-to-
    # search + active installs. One-time token scans are ephemeral → Redis counter.
    private_scans_app = await db.scalar(
        select(func.count()).select_from(PrivateScanResult).where(PrivateScanResult.source == "app")
    ) or 0
    private_published = await db.scalar(
        select(func.count()).select_from(PrivateScanResult).where(PrivateScanResult.published.is_(True))
    ) or 0
    app_installs_active = await db.scalar(
        select(func.count()).select_from(GitHubAppInstallation).where(
            GitHubAppInstallation.revoked_at.is_(None)
        )
    ) or 0
    onetime_by_day = await _read_daily_counter("private_scan_onetime", day_strs)
    private_scans_onetime_window = sum(onetime_by_day.values())

    # --- Alert webhooks ---
    alert_webhooks_active = await db.scalar(
        select(func.count()).select_from(AlertWebhook).where(AlertWebhook.active.is_(True))
    ) or 0

    # --- Attestations issued (persisted rows; scan JWS are signed on the fly) ---
    attestations_window = await db.scalar(
        select(func.count()).select_from(FormalAttestation).where(
            FormalAttestation.is_revoked.is_(False),
            FormalAttestation.created_at >= cutoff,
            FormalAttestation.created_at < end,
        )
    ) or 0
    attestations_total = await db.scalar(
        select(func.count()).select_from(FormalAttestation).where(
            FormalAttestation.is_revoked.is_(False)
        )
    ) or 0
    badges_issued_total = await db.scalar(
        select(func.count()).select_from(VerificationBadge).where(
            VerificationBadge.is_active.is_(True)
        )
    ) or 0

    # --- Redis-backed counters (badge fetches, API-key calls, + v2 signals) ---
    badge_by_day = await _read_daily_counter("badge_fetch", day_strs)
    readme_render_by_day = await _read_daily_counter("badge_render_readme", day_strs)
    api_call_by_day = await _read_daily_counter("api_call", day_strs)
    adoption_by_day = await _read_daily_counter("adoption_hit", day_strs)
    rescan_by_day = await _read_daily_counter("force_rescan", day_strs)
    install_by_day = await _read_daily_counter("install_click", day_strs)
    # One-click installs by the client the deeplink opens (Check page). Counted from the
    # deploy that split them; before it every click is in the total only.
    from src.api.public_scan_router import INSTALL_CLIENTS
    install_by_client = {
        c: sum((await _read_daily_counter(f"install_{c}", day_strs)).values())
        for c in INSTALL_CLIENTS
    }
    # Redirects and legacy-host requests never reach a usage counter
    # (src/usage_scope); they are counted once here so the junk volume stays visible.
    redirected_by_day = await _read_daily_counter(REDIRECTED_METRIC, day_strs)
    requests_redirected_window = sum(redirected_by_day.values())
    # Distinct people (browser UA) per day, salted HLL — see record_human_visitor.
    unique_humans_window = await _read_unique_humans(day_strs)
    badge_fetches_window = sum(badge_by_day.values())
    readme_renders_window = sum(readme_render_by_day.values())
    # Who is calling: the same counters split by client class (src/traffic_class).
    # Counting started when the split shipped, so "total" here can trail the
    # aggregate counters above for the first window.
    scan_requests_by_client = await _read_client_split("scan_request", day_strs)
    badge_fetches_by_client = await _read_client_split("badge_fetch", day_strs)
    # "Badges rendering in READMEs" leaderboard (cumulative, all-time) — the live
    # adoption-proof list + warmest re-outreach targets.
    from src.scanner.adoption_sources import get_readme_badge_leaderboard
    readme_leaderboard = await get_readme_badge_leaderboard(15)
    api_calls_window = sum(api_call_by_day.values())
    adoption_hits_window = sum(adoption_by_day.values())
    force_rescans_window = sum(rescan_by_day.values())
    install_clicks_window = sum(install_by_day.values())

    # --- MCP Directory connector usage (fail-open counters from src/bridges/mcp_streamable) ---
    mcp_tools = [
        "scan_repo", "scan_package", "scan_mcp_server", "verify_trust",
        "check_interaction_safety", "lookup_identity", "get_trust_badge", "about_agentavow",
    ]
    mcp_calls_by_day = await _read_daily_counter("mcp:calls:total", day_strs)
    mcp_calls_window = sum(mcp_calls_by_day.values())
    mcp_errors_window = sum((await _read_daily_counter("mcp:result:error", day_strs)).values())
    # Why those calls errored (src/bridges/mcp_streamable.ERROR_REASONS). Counted from
    # 2026-12 on; older errors have no reason, so the split can sum to less than the total.
    from src.bridges.mcp_streamable import ERROR_REASONS as _MCP_ERROR_REASONS

    mcp_errors_by_reason = {
        r: sum((await _read_daily_counter(f"mcp:result:error_reason:{r}", day_strs)).values())
        for r in _MCP_ERROR_REASONS
    }
    mcp_safe_window = sum((await _read_daily_counter("mcp:verdict:safe", day_strs)).values())
    mcp_surfaces = ["claude", "chatgpt", "claude-code", "cursor", "vscode", "codex", "grok",
                    "gemini", "other"]
    mcp_error_detail = await _mcp_error_detail(day_strs, mcp_surfaces)
    mcp_review_window = sum(
        (await _read_daily_counter("mcp:verdict:needs_review", day_strs)).values()
    )
    mcp_by_tool = {
        t: sum((await _read_daily_counter(f"mcp:tool:{t}", day_strs)).values())
        for t in mcp_tools
    }
    # Calls to a tool name we do not serve (or one retired) still count in the total;
    # list them as their own row so the per-tool rows add up to "Total calls".
    mcp_by_tool["unlisted"] = max(0, mcp_calls_window - sum(mcp_by_tool.values()))
    # The three answers (Safe / Review / Do not connect), counted from 2026-11-11.
    mcp_answers = {
        a: sum((await _read_daily_counter(f"mcp:answer:{a}", day_strs)).values())
        for a in _DECISION_ORDER
    }
    # Hand-run checks: tool calls minus about_agentavow and owner machines.
    mcp_checks_by_day = await _read_daily_counter("mcp:checks", day_strs)
    # Per-surface attribution (from the request User-Agent, tagged in
    # src/bridges/mcp_streamable._bump_s). Surfaces sum back to the aggregate.
    # (mcp_surfaces is defined above, with the error detail.)
    # Per-day calls and distinct callers per surface (the trend lines). Callers come
    # from the salted per-day HLL fed by src/bridges/mcp_streamable._record_caller.
    mcp_calls_by_surface_day = {
        s: await _read_daily_counter(f"mcp:calls:total:{s}", day_strs) for s in mcp_surfaces
    }
    mcp_callers_by_surface_day = {
        s: await _read_unique_by_day(f"mcp:callers:{s}", day_strs) for s in mcp_surfaces
    }
    mcp_callers_by_day = await _read_unique_by_day("mcp:callers", day_strs)
    mcp_callers_window = sum(mcp_callers_by_day.values())
    # The Claude Code plugin's session-start hook grades servers through the public
    # scan API (never the MCP tool counter), so it is its own adoption signal: scans
    # it ran, and distinct machines it ran on.
    hook_scans_by_day = await _read_daily_counter("hook_scan", day_strs)
    hook_machines_by_day = await _read_unique_by_day("hook:machines", day_strs)
    from src.traffic_class import CLIENT_CLASSES

    scan_requests_by_class_day = {
        c: await _read_daily_counter(f"scan_request:client:{c}", day_strs) for c in CLIENT_CLASSES
    }
    mcp_by_surface = {
        s: {
            "calls": sum(mcp_calls_by_surface_day[s].values()),
            "callers": sum(mcp_callers_by_surface_day[s].values()),
            "errors": sum(
                (await _read_daily_counter(f"mcp:result:error:{s}", day_strs)).values()
            ),
            "failures": mcp_error_detail["failures_by_surface"][s],
            "safe": sum(
                (await _read_daily_counter(f"mcp:verdict:safe:{s}", day_strs)).values()
            ),
            "needs_review": sum(
                (await _read_daily_counter(f"mcp:verdict:needs_review:{s}", day_strs)).values()
            ),
            "checks": sum(
                (await _read_daily_counter(f"mcp:checks:{s}", day_strs)).values()
            ),
            **{
                f"answer_{a}": sum(
                    (await _read_daily_counter(f"mcp:answer:{a}:{s}", day_strs)).values()
                )
                for a in _DECISION_ORDER
            },
        }
        for s in mcp_surfaces
    }

    # --- Scan requests by kind (src/scan_kind) and watch alerts by trigger ---
    from src.jobs.scheduler import ALERT_TRIGGER_CODES
    from src.scan_kind import CHECK_KINDS, RENDER_KINDS, SCAN_KINDS

    scan_kind_by_day = {
        k: await _read_daily_counter(f"scan_kind:{k}", day_strs) for k in SCAN_KINDS
    }
    alerts_by_day = {
        (c, sc): await _read_daily_counter(f"watch_alert:{c}:{sc}", day_strs)
        for c in ALERT_TRIGGER_CODES for sc in ("public", "private")
    }

    # --- Daily time-series (grouped queries, then aligned to day_strs) ---
    async def _series_by_date(date_col) -> dict[str, int]:
        day_expr = _utc_date_expr(date_col)
        rows = (
            await db.execute(
                select(day_expr.label("d"), func.count().label("cnt"))
                .where(date_col >= cutoff, date_col < end)
                .group_by(day_expr)
            )
        ).all()
        out: dict[str, int] = {}
        for d, cnt in rows:
            key = d.isoformat() if hasattr(d, "isoformat") else str(d)
            out[key] = int(cnt)
        return out

    repos_scanned_by_day = await _series_by_date(CommunityScan.last_scanned_at)
    new_repos_by_day = await _series_by_date(CommunityScan.first_scanned_at)
    watches_by_day = await _series_by_date(ToolWatch.created_at)

    def _align(d: dict[str, int]) -> list[int]:
        return [int(d.get(ds, 0)) for ds in day_strs]

    series = {
        "repos_scanned": _align(repos_scanned_by_day),
        "new_repos": _align(new_repos_by_day),
        "watches_created": _align(watches_by_day),
        "badge_fetches": _align(badge_by_day),
        "api_calls": _align(api_call_by_day),
        "adoption_hits": _align(adoption_by_day),
        "force_rescans": _align(rescan_by_day),
        "install_clicks": _align(install_by_day),
        "requests_redirected": _align(redirected_by_day),
        # Adoption trend lines (daily). ``mcp_callers*`` and ``hook_machines`` are
        # distinct machines per day; the rest are request counts.
        "mcp_calls": _align(mcp_calls_by_day),
        "mcp_callers": _align(mcp_callers_by_day),
        "hook_scans": _align(hook_scans_by_day),
        "hook_machines": _align(hook_machines_by_day),
    }
    for s_name in mcp_surfaces:
        series[f"mcp_calls:{s_name}"] = _align(mcp_calls_by_surface_day[s_name])
        series[f"mcp_callers:{s_name}"] = _align(mcp_callers_by_surface_day[s_name])
    for c_name in CLIENT_CLASSES:
        series[f"scan_requests:{c_name}"] = _align(scan_requests_by_class_day[c_name])
    for k_name in SCAN_KINDS:
        series[f"scan_kind:{k_name}"] = _align(scan_kind_by_day[k_name])
    for c_name in ALERT_TRIGGER_CODES:
        series[f"watch_alert:{c_name}"] = [
            a + b for a, b in zip(_align(alerts_by_day[(c_name, "public")]),
                                  _align(alerts_by_day[(c_name, "private")]))
        ]

    # --- Surface breakdown: static launch corpus + live community scans ---
    # x402 listings are scored from their public listing alone and live only under
    # their own kind on the site (#296), so they are left out of every catalog total
    # here too and reported on their own (``x402`` below).
    surface_breakdown: dict[str, int] = {}
    category_breakdown: dict[str, int] = {}
    catalog_static_total = 0
    x402_block = _x402_summary([])
    try:
        from src.api.scan_catalog_router import _get_catalog

        cat = _get_catalog()
        static_rows = cat["rows"]
        surface_breakdown = {
            k: int(v) for k, v in cat["summary"].by_surface.items() if k != "x402"
        }
        non_x402 = [r for r in static_rows if r.surface != "x402"]
        catalog_static_total = len(non_x402)
        for r in non_x402:
            key = r.category or "Library"
            category_breakdown[key] = category_breakdown.get(key, 0) + 1
        x402_block = _x402_summary([r for r in static_rows if r.surface == "x402"])
    except Exception:
        category_breakdown = {}
    surface_breakdown["community"] = int(unique_repos_total)
    catalog_size_total = catalog_static_total + int(unique_repos_total)

    notes = [
        "Scans are stored as one upserted row per repo (community_scans): "
        "'repos scanned' counts distinct repos touched in the window; "
        "'scans (all-time)' sums per-repo scan_count.",
        "Live on-demand scans are GitHub repos (the 'community' surface). "
        "Per-surface counts for mcp/npm/pypi/openclaw come from the static "
        "launch corpus (data/launch-scans/*.json). x402 listings are left out of "
        "every catalog total (as on the site) and reported on their own under 'x402'.",
        "Badge fetches and API-key calls are counted via best-effort Redis day "
        "counters added with this dashboard — they start at deploy time and have "
        "NO historical backfill. Zero can mean 'no traffic' or 'counter not yet "
        "deployed'.",
        "Per-key API call volume is not otherwise persisted (rate limiting is "
        "ephemeral in Redis); only active/created key counts come from the DB.",
        "Grade distribution is over the live scanned corpus (community_scans), "
        "not the static launch corpus.",
        "MCP connector metrics come from fail-open Redis day counters in the "
        "Streamable-HTTP server (src/bridges/mcp_streamable): total calls, per-tool "
        "calls, safe/needs-review scan verdicts, and errors. Ok = total - errors. "
        "No backfill; zero means no connector traffic yet.",
        "Since " + RULES_CHANGED_ON + " a 301/302/308 response, or any request whose "
        "Host is a retired domain (" + ", ".join(sorted(LEGACY_HOSTS)) + "), is not "
        "usage: it reaches no counter above and is tallied once as "
        "'requests_redirected'. Only redirects the backend itself serves are seen "
        "here; the ones nginx answers never reach the app.",
        "'mcp_callers' (total and per surface) and 'hook_machines' are distinct "
        "callers per UTC day from the same salted HyperLogLog as unique_humans: "
        "sha256(daily salt + IP + User-Agent). Over a window they are the sum of each "
        "day's distinct callers. Surfaces that arrive through a vendor proxy (the "
        "claude.ai connector) share a few IPs and one User-Agent, so their caller "
        "count is a floor; Claude Code, Cursor and the hook are per-machine. "
        "'hook_scans' / 'hook_machines' count the Claude Code plugin's session-start "
        "hook (User-Agent agentavow-precheck) grading servers through the public scan "
        "API — automated use that the MCP call counters never see.",
        "'unique_humans' is distinct browser-UA visitors per UTC day from a salted "
        "HyperLogLog: sha256(daily random salt + IP + UA), salt kept only in Redis "
        "for 48h and never logged. Days cannot be joined, so over a window it is the "
        "sum of each day's distinct people. 0 when Redis is unavailable.",
    ]

    return {
        "window": window,
        "include_today": include_today,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "days": day_strs,
        "headline": {
            "repos_scanned": int(repos_scanned_window),
            "new_repos": int(new_repos_window),
            "watches_created": int(watches_created_window),
            "badge_fetches": int(badge_fetches_window),
            "readme_renders": int(readme_renders_window),
            "attestations_issued": int(attestations_window),
            "api_calls": int(api_calls_window),
            "adoption_hits": int(adoption_hits_window),
            "force_rescans": int(force_rescans_window),
            "install_clicks": int(install_clicks_window),
            "unique_checkers": int(unique_checkers_window),
            "mcp_calls": int(mcp_calls_window),
            "mcp_callers": int(mcp_callers_window),
            "hook_scans": int(sum(hook_scans_by_day.values())),
            "hook_machines": int(sum(hook_machines_by_day.values())),
            "requests_redirected": int(requests_redirected_window),
            "unique_humans": int(unique_humans_window),
        },
        "scans": {
            "repos_scanned_window": int(repos_scanned_window),
            "new_repos_window": int(new_repos_window),
            "unique_repos_total": int(unique_repos_total),
            "scans_total_alltime": int(scans_total_alltime),
            "grade_distribution": grade_distribution,
            "decision_distribution": decision_distribution,
        },
        "watches": {
            "created_window": int(watches_created_window),
            "active": int(watches_active),
            "total": int(watches_total),
        },
        "api_keys": {
            "active": int(api_keys_active),
            "created_window": int(api_keys_created_window),
            "calls_window": int(api_calls_window),
        },
        "attestations": {
            "issued_window": int(attestations_window),
            "issued_total": int(attestations_total),
            "verification_badges_active": int(badges_issued_total),
        },
        "claims": {
            "created_window": int(claims_created_window),
            "verified_total": int(claims_verified_total),
            "public": int(claims_public),
            "private": int(claims_private),
        },
        "private_repos": {
            "app_scans": int(private_scans_app),
            "published_to_search": int(private_published),
            "app_installs_active": int(app_installs_active),
            "onetime_scans_window": int(private_scans_onetime_window),
        },
        "mcp": {
            "calls_window": int(mcp_calls_window),
            "callers_window": int(mcp_callers_window),
            "errors_window": int(mcp_errors_window),
            "errors_by_reason": {r: int(n) for r, n in mcp_errors_by_reason.items()},
            # Errors that are failures (see _mcp_error_detail); the rest are normal
            # "can't answer that" replies.
            "failures_window": int(mcp_error_detail["failures_window"]),
            "errors_by_tool": mcp_error_detail["errors_by_tool"],
            "upstream_status": mcp_error_detail["upstream_status"],
            "ok_window": int(max(0, mcp_calls_window - mcp_errors_window)),
            "safe_window": int(mcp_safe_window),
            "needs_review_window": int(mcp_review_window),
            "answers_window": {a: int(n) for a, n in mcp_answers.items()},
            "checks_window": int(sum(mcp_checks_by_day.values())),
            "by_tool": {t: int(n) for t, n in mcp_by_tool.items()},
            "by_surface": {
                s: {k: int(v) for k, v in d.items()} for s, d in mcp_by_surface.items()
            },
        },
        "alert_webhooks": {"active": int(alert_webhooks_active)},
        # Humans vs agents vs automation, from the User-Agent. "automated" is the
        # crawlers, monitors and scripts; the honest usage number is total minus it.
        "traffic_quality": {
            "scan_requests": scan_requests_by_client,
            "badge_fetches": badge_fetches_by_client,
        },
        "badges": {
            "fetches_window": int(badge_fetches_window),
            "readme_renders_window": int(readme_renders_window),
            "leaderboard": [
                {"repo": repo, "renders": renders} for repo, renders in readme_leaderboard
            ],
        },
        "catalog": {
            "size_total": int(catalog_size_total),
            "community_scans": int(unique_repos_total),
            "static_corpus": int(catalog_static_total),
            "by_surface": surface_breakdown,
            "by_category": dict(sorted(category_breakdown.items(), key=lambda kv: -kv[1])),
        },
        "x402": x402_block,
        # Public scan-API requests by kind, from 2026-11 (PR 2): checks per surface,
        # renders (badge / card / OG / verdict.json) and other reads, split out.
        "scan_kinds": {
            "checks": {k: int(sum(scan_kind_by_day[k].values())) for k in CHECK_KINDS},
            "renders": {k: int(sum(scan_kind_by_day[k].values())) for k in RENDER_KINDS},
            "other": {
                k: int(sum(scan_kind_by_day[k].values()))
                for k in SCAN_KINDS if k not in CHECK_KINDS and k not in RENDER_KINDS
            },
        },
        # Watch alerts by trigger, public watches vs private repos (GitHub App). The
        # series starts with the PR 2 deploy, after the #292 reset (t28).
        "watch_alerts": {
            c: {sc: int(sum(alerts_by_day[(c, sc)].values())) for sc in ("public", "private")}
            for c in ALERT_TRIGGER_CODES
        },
        # The Claude Code plugin's session-start hook: scans it ran + machines it ran on.
        "hook": {
            "scans_window": int(sum(hook_scans_by_day.values())),
            "machines_window": int(sum(hook_machines_by_day.values())),
        },
        # Adoption funnel — how far users travel: scan → watch → claim (the drop-off).
        "funnel": {
            "scanned": int(repos_scanned_window),
            "watched": int(watches_created_window),
            "claimed": int(claims_created_window),
            "installs": int(install_clicks_window),
        },
        "installs_by_client": {c: int(n) for c, n in install_by_client.items()},
        "series": series,
        "notes": notes,
        # The counting rules + the date they changed, so the trend break is explained.
        "baseline": metrics_baseline(),
    }


@router.get("/metrics", dependencies=[Depends(rate_limit_reads)])
async def engagement_metrics(
    window: str = Query("7d", pattern="^(today|7d|30d)$"),
    include_today: bool = Query(True),
    current_entity: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Engagement / usage metrics over a selectable window. Admin only.

    Every number is backed by stored data (community_scans, tool_watches,
    repo_claims, alert_webhooks, api_keys, formal_attestations) except badge
    fetches / API-key calls, which come from best-effort Redis day counters.
    ``include_today=false`` makes the window the complete UTC days ending yesterday
    (``today`` always covers today). Read-only admin viewers may read it, with
    personal data masked.
    """
    viewer = require_admin_or_viewer(current_entity)
    result = await cached_aggregate(db, window, include_today)
    return viewer_safe(result, viewer)


async def cached_aggregate(db: AsyncSession, window: str, include_today: bool = True) -> dict:
    """``_aggregate`` behind the dashboard's short cache. The phone-widget stats
    (src/api/stats_widget_router.py) read through here too, so both show the same
    numbers from the same cache entry."""
    from src import cache

    include_today = include_today or window == "today"
    cache_key = f"admin:metrics:{window}" + ("" if include_today else ":complete")
    cached = await cache.get(cache_key)
    if cached is not None:
        return cached

    result = await _aggregate(db, window, include_today)
    await cache.set(cache_key, result, ttl=cache.TTL_SHORT)
    return result


# ---------------------------------------------------------------------------
# Behavioral sandbox counters (written by src/api/public_scan_router.py).
# Daily keys carry a ``:<YYYY-MM-DD>`` (UTC) suffix; lifetime totals have none.
# Readers here are defensive: a missing key is 0, a malformed value is 0.
# ---------------------------------------------------------------------------
BEHAVIORAL_PREFIX = f"{_METRICS_PREFIX}behavioral:"
BEHAVIORAL_DAILY = (
    "runs", "exercised", "with_findings", "canary_leaks", "slot_rejected",
    "cache_hit", "cache_miss", "killed", "duration_sum", "duration_max",
    "queued", "queue_started", "queue_dropped", "pending_expired",
)
BEHAVIORAL_START_REASONS = (
    "started", "needs_credentials", "needs_arguments", "missing_binary",
    "install_failed", "resource_limit", "no_entrypoint", "timeout", "crashed",
    "unknown", "not_applicable",
)
BEHAVIORAL_RULES = (
    "behavioral_undeclared_egress", "annotation_readonly_violated",
    "annotation_open_world_violated", "credential_canary_exfiltrated",
    "canary_echoed_in_result", "tool_call_crashed_server", "cloud_metadata_probe",
)
BEHAVIORAL_TOTALS = ("runs", "exercised", "tools_called", "findings", "canary_leaks")


def _num(v: object) -> float:
    """Redis value -> number; None, garbage or negatives read as 0."""
    if v is None:
        return 0.0
    try:
        if isinstance(v, bytes):
            v = v.decode()
        n = float(v)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return 0.0
    return n if n > 0 and n == n else 0.0  # drop negatives and NaN


def window_day_strs(n_days: int) -> list[str]:
    """The last ``n_days`` UTC dates, oldest first, as YYYY-MM-DD."""
    today = datetime.now(timezone.utc).date()
    return [(today - timedelta(days=i)).isoformat() for i in range(n_days - 1, -1, -1)]


def behavioral_daily_names() -> list[str]:
    """Every daily counter name under ``behavioral:`` the readers know about."""
    return (
        list(BEHAVIORAL_DAILY)
        + [f"start:{r}" for r in BEHAVIORAL_START_REASONS]
        + [f"rule:{r}" for r in BEHAVIORAL_RULES]
    )


async def read_behavioral_counters(
    day_strs: list[str], daily: list[str], totals: tuple[str, ...] | list[str] = (),
) -> tuple[dict[str, list[float]], dict[str, float]]:
    """Read daily + lifetime behavioral counters in ONE Redis MGET.

    Returns ``(daily_values, totals)`` where ``daily_values[name]`` is aligned to
    ``day_strs``. On any Redis failure everything reads as 0.
    """
    keys = [f"{BEHAVIORAL_PREFIX}{name}:{d}" for name in daily for d in day_strs]
    keys += [f"{BEHAVIORAL_PREFIX}total:{t}" for t in totals]
    vals: list[object]
    try:
        from src.redis_client import get_redis

        vals = list(await get_redis().mget(keys)) if keys else []
        if len(vals) != len(keys):
            vals = [None] * len(keys)
    except Exception:
        vals = [None] * len(keys)
    n = len(day_strs)
    out_daily: dict[str, list[float]] = {}
    for i, name in enumerate(daily):
        out_daily[name] = [_num(v) for v in vals[i * n:(i + 1) * n]]
    base = len(daily) * n
    out_totals = {t: _num(vals[base + j]) for j, t in enumerate(totals)}
    return out_daily, out_totals


def behavioral_scaling_hint(runs: int, slot_rejected: int, killed: int) -> str:
    """'add capacity' when >5% of attempts were turned away for lack of a slot,
    'watch memory' when >10% of runs were killed, else 'ok'."""
    attempts = runs + slot_rejected
    if attempts and slot_rejected / attempts > 0.05:
        return "add capacity"
    if runs and killed / runs > 0.10:
        return "watch memory"
    return "ok"


BACKFILL_DAILY = ("attempted", "started", "deferred", "skipped")
TRIGGER_REASONS = ("version_change", "watch", "backfill")


async def _behavioral_backfill_block(day_strs: list[str]) -> dict:
    """Backfill progress (``ag:backfill:behavioral:progress``) + the window's backfill
    and trigger counters, for the ``backfill`` key of /admin/metrics/behavioral."""
    from src.jobs.behavioral_backfill import read_backfill_progress

    names = [f"backfill:{n}" for n in BACKFILL_DAILY]
    names += [f"trigger:{r}" for r in TRIGGER_REASONS]
    names += [f"trigger:{r}:started" for r in TRIGGER_REASONS]
    daily, _ = await read_behavioral_counters(day_strs, names)
    progress = await read_backfill_progress()

    def tot(name: str) -> int:
        return int(sum(daily.get(name, [])))

    total = int(progress.get("total_eligible") or 0)
    done = int(progress.get("done") or 0)
    return {
        **progress,
        "pct_done": round(100.0 * done / total, 1) if total else None,
        **{n: tot(f"backfill:{n}") for n in BACKFILL_DAILY},
        "triggers": {
            r: {"enqueued": tot(f"trigger:{r}"), "started": tot(f"trigger:{r}:started")}
            for r in TRIGGER_REASONS
        },
        "series": {n: [int(v) for v in daily[f"backfill:{n}"]] for n in ("started", "deferred")},
    }


async def _behavioral_live() -> dict:
    """Right now: how many sandbox slots are held and how deep the wait queue is."""
    from src.scanner.behavioral import slots
    return {"slots_held": await slots.slots_in_use(), "slots": slots.max_slots(),
            "queue_depth": await slots.queue_depth()}


async def _behavioral_aggregate(window: str, include_today: bool = True) -> dict:
    from src.config import settings

    day_strs = [d.isoformat() for d in window_days(_WINDOW_DAYS[window], include_today)]
    daily, _ = await read_behavioral_counters(day_strs, behavioral_daily_names())

    def tot(name: str) -> int:
        return int(sum(daily.get(name, [])))

    runs = tot("runs")
    slot_rejected = tot("slot_rejected")
    killed = tot("killed")
    hits, misses = tot("cache_hit"), tot("cache_miss")
    duration_sum = sum(daily.get("duration_sum", []))
    duration_max = max(daily.get("duration_max", []) or [0.0])
    return {
        "window": window,
        "include_today": include_today,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "days": day_strs,
        "runs": runs,
        "exercised": tot("exercised"),
        "with_findings": tot("with_findings"),
        "canary_leaks": tot("canary_leaks"),
        "slot_rejected": slot_rejected,
        "queued": tot("queued"),
        "queue_started": tot("queue_started"),
        "queue_dropped": tot("queue_dropped"),
        "pending_expired": tot("pending_expired"),
        "live": await _behavioral_live(),
        "killed": killed,
        "cache_hits": hits,
        "cache_misses": misses,
        "cache_hit_rate": round(hits / (hits + misses), 3) if hits + misses else None,
        "avg_duration_s": round(duration_sum / runs, 1) if runs else None,
        "max_duration_s": round(duration_max, 1) if duration_max else None,
        "start_reasons": {r: tot(f"start:{r}") for r in BEHAVIORAL_START_REASONS},
        "findings_by_rule": {r: tot(f"rule:{r}") for r in BEHAVIORAL_RULES},
        "series": {
            k: [int(v) for v in daily[k]] for k in ("runs", "exercised", "slot_rejected")
        },
        "concurrency_limit": int(
            getattr(settings, "scanner_behavioral_max_concurrent", 2) or 2
        ),
        "scaling_hint": behavioral_scaling_hint(runs, slot_rejected, killed),
        "backfill": await _behavioral_backfill_block(day_strs),
        "last_eval": await _last_eval(),
        "corpus": await _eval_corpus(),
    }


async def _last_eval() -> dict | None:
    """The latest scheduled-eval report minus its rows, plus whether one is running.
    Never raises: a Redis outage reads as no report."""
    try:
        from src.jobs import behavioral_eval as be

        summary = be.report_summary(await be.read_latest())
        running = await be.is_running()
    except Exception:
        return None
    if summary is None and not running:
        return None
    return dict(summary or {}, running=running)


async def _eval_corpus() -> list[dict]:
    try:
        from src.jobs import behavioral_eval as be

        return await be.corpus_view()
    except Exception:
        return []


@router.get("/metrics/behavioral", dependencies=[Depends(rate_limit_reads)])
async def behavioral_metrics(
    window: str = Query("7d", pattern="^(today|7d|30d)$"),
    include_today: bool = Query(True),
    current_entity: Entity = Depends(get_current_entity),
) -> dict:
    """Behavioral sandbox health over a window. Admin only. ``include_today=false``:
    the complete UTC days ending yesterday, as on /admin/metrics.

    Runs, exercised servers, findings, canary leaks, slot rejections (runs turned
    away because every sandbox slot was busy), killed runs, cache hit rate,
    durations, start-reason and finding-rule breakdowns, a per-day series, and a
    ``scaling_hint`` ('add capacity' | 'watch memory' | 'ok'). One Redis MGET.
    """
    viewer = require_admin_or_viewer(current_entity)
    include_today = include_today or window == "today"
    return viewer_safe(await _behavioral_aggregate(window, include_today), viewer)


_TRAFFIC_PREFIX = f"{_METRICS_PREFIX}traffic:"
_TRAFFIC_INT_COLUMNS = (
    "cc_machines", "cc_new_machines_30d", "cc_reqs", "cc_sessions", "claudeai_reqs",
    "claudeai_ips", "hook_machines_nginx", "hook_reqs", "gate_machines",
    "preinstall_machines", "scans_200", "badges_200", "calls_claude", "callers_claude",
    "calls_claude_code", "callers_claude_code", "calls_chatgpt", "callers_chatgpt",
    "calls_other", "callers_other", "calls_total", "hook_machines_hll",
    "owner_cc_reqs", "owner_cc_sessions", "owner_hook_reqs", "owner_scans_200",
    "cc_machines_excl_owner", "hook_machines_excl_owner", "log_complete",
    "checked_machines", "checked_machines_excl_owner", "preinstall_reqs",
    "cc_session_starters", "cc_machines_7d", "checked_machines_7d",
    "d1_cohort", "d1_returned", "d7_cohort", "d7_returned",
    "calls_cursor", "callers_cursor", "calls_vscode", "callers_vscode",
    "calls_codex", "callers_codex",
    "checks_claude", "checks_claude_code", "checks_chatgpt", "checks_cursor",
    "checks_vscode", "checks_codex", "checks_other", "checks_total",
    "cc_machines_desktop", "cc_machines_cli", "cc_machines_sdk", "cc_machines_cloud",
    "cc_machines_other",
    "checked_machines_desktop", "checked_machines_cli", "checked_machines_sdk",
    "checked_machines_cloud", "checked_machines_other",
    "cc_machines_7d_excl_cloud", "checked_machines_7d_excl_cloud",
    "new_checked_same_day", "d7_cohort_checked",
    "tool_gate_machines", "tool_gate_reqs", "a2a_card_fetches", "a2a_card_fetchers",
    "cc_machines_plugin", "checked_machines_plugin",
    "d7w_cohort", "d7w_returned", "returning_machines", "returning_machines_excl_cloud",
    "codex_plugin_machines", "codex_plugin_reqs", "codex_checked_machines_7d",
    "d1_cohort_plugin", "d1_returned_plugin", "d1_cohort_connector", "d1_returned_connector",
    "d7w_cohort_plugin", "d7w_returned_plugin", "d7w_cohort_connector",
    "d7w_returned_connector",
    "calls_grok", "callers_grok", "calls_gemini", "callers_gemini",
    "checks_grok", "checks_gemini",
)
_TRAFFIC_NOTES = [
    "checked_machines_7d and cc_machines_7d are rolling 7-day counts of distinct machines, "
    "owner excluded. Use these for the share of machines protected: the session-start "
    "hook caches a grade for up to 7 days, so the one-day count can miss protected "
    "machines. checked_machines_7d is complete from 2026-11-14.",
    "d1/d7_cohort = machines first seen 1 or 7 days before this day; d1/d7_returned = how "
    "many of them connected on this day. Machines are IP addresses, so an address change "
    "reads as a new machine and lowers retention.",
    "d7w_cohort = d7_cohort (machines first seen 7 days before this day); d7w_returned = "
    "how many of them connected again on any day from the day after their first through "
    "this day, not only on this day. returning_machines = this day's machines, owner "
    "excluded, first seen on an earlier day; _excl_cloud also drops machines seen on a "
    "cloud entrypoint in the last 30 days. From 2026-11-17.",
    "d1_cohort_plugin / d1_cohort_connector and d7w_cohort_plugin / d7w_cohort_connector "
    "split the d1 and d7w cohorts by whether any plugin signal came from that address on "
    "or before the day it was first seen: a hook check, the plugin's own connector "
    "(POST /mcp?via=plugin) or its once-a-day active request (plugin) or none of them "
    "(connector only: no plugin signal from that address by its first day). The matching "
    "*_returned_* columns use the same return test, so each pair sums to the unsplit "
    "column. A plugin on a version older than 0.1.37 (no ?via=plugin) and 0.1.41 (no "
    "active request) whose check was answered from its cache can still read as connector "
    "only. From 2026-12-10; empty (null) on earlier days, never 0.",
    "codex_plugin_machines / codex_plugin_reqs = distinct machines and requests, owner "
    "excluded, where the plugin's session-start or install-time hook ran in Codex (plugin "
    "0.1.44+ tags its User-Agent '(plugin; codex)'); codex_checked_machines_7d = the same "
    "machines over the last 7 days. From 2026-11-18 these requests are left out of the "
    "Claude Code hook_*, preinstall_* and checked_machines* columns; earlier days had no "
    "Codex plugin traffic, so those series carry on unbroken.",
    "checked_machines = distinct machines where the plugin checked something on its own "
    "that day (session-start hook or install-time hook), excluding the owner's test "
    "machines in the _excl_owner variant. This is the headline usage number: the plugin "
    "earns its keep through these automatic checks far more than through hand-called "
    "tools. Install-time checks are counted separately from plugin 0.1.28 (2026-10-14).",
    "Claude-origin traffic per UTC day, written once a day by scripts/ops/"
    "anthropic_traffic_snapshot.py on the prod host (cron 00:40 UTC for the previous day); "
    "kept in Redis without expiry so the series outlives the 4-day nginx log window.",
    "cc_machines = distinct client IPs that POSTed /mcp with a claude-code/* user agent "
    "(Claude Code connecting the plugin's MCP server); cc_new_machines_30d = not seen in "
    "the previous 30 days (salted hashes, no IPs stored). These are nginx-origin counts, "
    "NOT the Redis tool-call counters shown elsewhere on this page.",
    "claudeai_reqs = requests from the claude.ai connector (Claude-User UA, via Anthropic's "
    "proxy, so claudeai_ips is a floor). hook_machines_nginx = distinct IPs running the "
    "plugin's session-start hook; hook_machines_hll = the same from the salted HLL.",
    "calls_*/callers_* = real MCP tool invocations and distinct machines per surface (the "
    "same Redis counters as the MCP panel). owner_* and *_excl_owner strip IPs listed in "
    "data/owner-ips.txt on the host (Kenne's test machines). Cursor, VS Code and Codex "
    "columns start 2026-11-11.",
    "cc_machines_<entrypoint> / checked_machines_<entrypoint> split Claude Code machines by "
    "the entrypoint in their User-Agent: desktop, cli (terminal and IDE extensions), sdk, "
    "cloud (Anthropic-hosted remote sessions), other. A machine on two entrypoints that day "
    "counts in both. *_7d_excl_cloud drop machines seen on a cloud entrypoint in the last "
    "30 days. new_checked_same_day = machines first seen that day that the hook also "
    "checked that day; d7_cohort_checked = of d7_cohort, how many the hook checked within "
    "6 days of first being seen (complete 7 days after the PR 2 deploy).",
    "checks_* = hand-run checks per surface: MCP tool calls minus about_agentavow and "
    "minus calls from the IPs in METRICS_OWNER_IPS. Empty on days before the counter "
    "existed (2026-11-11); the Start here card uses calls_* for those days.",
    "gate_machines = distinct IPs sending the plugin gate's User-Agent (agentavow-gate/); "
    "tool_gate_machines / tool_gate_reqs = the npm SDK's tool gate (agentavow-tool-gate/), "
    "counted on its own from 2026-11-12. a2a_card_fetches / a2a_card_fetchers = answered "
    "fetches of our own A2A Agent Card (/.well-known/agent-card.json, or the legacy "
    "agent.json) and the distinct IPs fetching it, from 2026-11-12.",
    "log_complete = 0 means the nginx log did not cover all 24 hours of that day (partial "
    "day or a log rotation gap); treat that row as a lower bound.",
    "cc_sessions = Claude Code session starts. Through 2026-10-19 it counted the one "
    "protocol-version rejection (HTTP 400) every new session hit before retrying (mcp 1.x); "
    "the MCP SDK 2.3 upgrade (2026-10-20) removed that rejection, so the old count fell to "
    "zero while use did not. Days from 2026-10-20 show no value until the snapshot reads "
    "the server's own session-start counter (rows marked cc_sessions_source = session_start). "
    "Series break at 2026-10-20: the two counts are not spliced together.",
]

# First UTC day whose nginx-derived cc_sessions (a count of protocol-version 400s) no
# longer counts session starts (the MCP SDK 2.3 upgrade, 2026-10-20 00:16Z). From here a
# row's cc_sessions is shown only when it came from the session-start counter.
_CC_SESSIONS_PROXY_END = "2026-10-20"


def _drop_dead_cc_sessions(row: dict) -> dict:
    """Blank cc_sessions / owner_cc_sessions on a row past the proxy's end unless the
    snapshot wrote it from the session-start counter (``cc_sessions_source``)."""
    if (row.get("day", "") >= _CC_SESSIONS_PROXY_END
            and row.get("cc_sessions_source") != "session_start"):
        row["cc_sessions"] = None
        if "owner_cc_sessions" in row:
            row["owner_cc_sessions"] = None
    return row


async def _traffic_rows(n_days: int) -> tuple[list[str], list[dict]]:
    """``(days, rows)`` for the last ``n_days`` UTC days from the durable traffic hashes.
    Missing days are absent from ``rows`` (never fabricated). Fail-open: ([], [])."""
    days = window_day_strs(n_days)
    rows: list[dict] = []
    try:
        from src.redis_client import get_redis

        r = get_redis()
        for day in days:
            raw = await r.hgetall(f"{_TRAFFIC_PREFIX}{day}")
            if not raw:
                continue
            row: dict = {"day": day}
            for k, v in raw.items():
                key = k.decode() if isinstance(k, bytes) else str(k)
                val = v.decode() if isinstance(v, bytes) else str(v)
                if key in _TRAFFIC_INT_COLUMNS:
                    try:
                        row[key] = int(float(val)) if val != "" else None
                    except ValueError:
                        row[key] = None
                elif key != "day":
                    row[key] = val
            rows.append(_drop_dead_cc_sessions(row))
    except Exception:
        logging.getLogger(__name__).exception("traffic rows unavailable")
        return [], []
    return days, rows


@router.get("/metrics/traffic", dependencies=[Depends(rate_limit_reads)])
async def traffic_metrics(
    days: int = Query(30, ge=1, le=366),
    current_entity: Entity = Depends(get_current_entity),
) -> dict:
    """Durable Claude-origin traffic series (machines connecting, claude.ai connector
    requests, plugin-hook machines, tool calls + distinct callers by surface), one row per
    UTC day, for the admin dashboard. Admin only. See ``notes`` for what each column counts
    and why it differs from the live MCP counters."""
    viewer = require_admin_or_viewer(current_entity)
    from src.install_activity import (
        ACTIVE_NOTES,
        INSTALL_NOTES,
        active_ping_series,
        install_series,
    )

    day_strs, rows = await _traffic_rows(days)
    by_day = {r["day"]: r for r in rows}
    series = {
        col: [by_day.get(d, {}).get(col) for d in day_strs]
        for col in ("cc_machines", "cc_new_machines_30d", "cc_sessions", "claudeai_reqs",
                    "hook_machines_nginx", "hook_reqs", "calls_claude_code",
                    "callers_claude_code", "calls_claude", "callers_claude", "calls_chatgpt",
                    "cc_machines_excl_owner", "hook_machines_excl_owner",
                    "checked_machines", "checked_machines_excl_owner", "preinstall_machines",
                    "preinstall_reqs", "cc_machines_7d", "checked_machines_7d",
                    "d7_cohort", "d7_returned", "d7w_cohort", "d7w_returned",
                    "d7w_cohort_plugin", "d7w_returned_plugin", "d7w_cohort_connector",
                    "d7w_returned_connector", "returning_machines", "gate_machines", "tool_gate_machines",
                    "a2a_card_fetches", "codex_plugin_machines", "codex_plugin_reqs",
                    "codex_checked_machines_7d")
    }
    latest = rows[-1] if rows else None
    # Plugin installs by the hooks' random install ID (src/install_activity): kept apart
    # from the IP-derived rows above, one value per day in ``installs.days``. The same
    # columns join ``series`` when it is laid out on the same days.
    install_days = day_strs or window_day_strs(days)
    installs = await install_series(install_days)
    # Machines protected by the plugin's once-a-day active request (plugin 0.1.41+),
    # on the same days. Counting starts on the day the first one arrived.
    active = await active_ping_series(install_days)
    if day_strs:
        series.update(installs)
        series.update(active["series"])
    return viewer_safe({
        "days": day_strs,
        "rows": rows,
        "series": series,
        "latest": latest,
        "covered_days": len(rows),
        "installs": {
            "days": install_days,
            "series": installs,
            "latest": {col: vals[-1] if vals else None for col, vals in installs.items()},
        },
        "active_installs": {
            "days": install_days,
            "counting_from": active["counting_from"],
            "seven_day_complete_from": active["seven_day_complete_from"],
            "series": active["series"],
            "latest": {col: vals[-1] if vals else None
                       for col, vals in active["series"].items()},
        },
        "notes": _TRAFFIC_NOTES + INSTALL_NOTES + ACTIVE_NOTES,
    }, viewer)


# Referrer hosts grouped for the "search referrals" view. A host matches a group when
# it equals or ends with one of the group's domains (google.co.uk -> "google").
_SEARCH_ENGINES = {
    "google": ("google.com", "google."), "bing": ("bing.com",),
    "duckduckgo": ("duckduckgo.com",), "yahoo": ("search.yahoo.com", "yahoo.com"),
    "ecosia": ("ecosia.org",), "brave": ("search.brave.com",), "kagi": ("kagi.com",),
    "yandex": ("yandex.",), "baidu": ("baidu.com",),
}
_AI_ASSISTANTS = {
    "chatgpt": ("chatgpt.com", "chat.openai.com"), "perplexity": ("perplexity.ai",),
    "claude": ("claude.ai",), "gemini": ("gemini.google.com",),
    "copilot": ("copilot.microsoft.com",),
}


def referrer_group(host: str) -> tuple[str, str]:
    """``(kind, name)`` for a referrer host: kind is search | ai | other."""
    h = (host or "").lower()
    for kind, table in (("ai", _AI_ASSISTANTS), ("search", _SEARCH_ENGINES)):
        for name, domains in table.items():
            for d in domains:
                if d.endswith("."):
                    if h.startswith(d) or f".{d}" in h:
                        return kind, name
                elif h == d or h.endswith(f".{d}"):
                    return kind, name
    return "other", h


async def _referrals(db: AsyncSession, days: int) -> dict:
    """Landing sessions by referrer host (lp_view, bots left out), grouped."""
    from src.models import AnalyticsEvent

    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    rows = (await db.execute(
        select(AnalyticsEvent.referrer, func.count(func.distinct(AnalyticsEvent.session_id)))
        .where(AnalyticsEvent.event_type == "lp_view",
               AnalyticsEvent.created_at >= cutoff,
               AnalyticsEvent.referrer.isnot(None),
               AnalyticsEvent.ua_class.is_distinct_from("bot"))
        .group_by(AnalyticsEvent.referrer)
    )).all()
    by_kind: dict[str, dict[str, int]] = {"search": {}, "ai": {}, "other": {}}
    for host, n in rows:
        kind, name = referrer_group(host or "")
        by_kind[kind][name] = by_kind[kind].get(name, 0) + int(n)
    top_other = dict(sorted(by_kind["other"].items(), key=lambda kv: -kv[1])[:15])
    return {
        "search": by_kind["search"], "ai": by_kind["ai"], "other_top": top_other,
        "search_total": sum(by_kind["search"].values()),
        "ai_total": sum(by_kind["ai"].values()),
        "other_total": sum(by_kind["other"].values()),
    }


@router.get("/metrics/growth", dependencies=[Depends(rate_limit_reads)])
async def growth_metrics(
    days: int = Query(30, ge=1, le=366),
    current_entity: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Daily series the 6-hour job keeps (catalog answer mix + Certified, x402
    excluded; npm / PyPI downloads), the catalog mix right now, and search / AI
    referrals to landing pages over ``days``. Admin only."""
    viewer = require_admin_or_viewer(current_entity)
    from src import cache
    from src.catalog_growth.state import recent_runs as recent_catalog_growth_runs
    from src.indexnow_record import recent_runs as recent_indexnow_runs
    from src.jobs.metrics_daily import (
        CATALOG_PREFIX,
        DOWNLOADS_PREFIX,
        current_catalog_mix,
        read_daily,
    )

    cache_key = f"admin:metrics:growth:{days}"
    cached = await cache.get(cache_key)
    if cached is not None:
        return viewer_safe(cached, viewer)

    day_strs = window_day_strs(days)
    catalog = await read_daily(CATALOG_PREFIX, day_strs)
    downloads = await read_daily(DOWNLOADS_PREFIX, day_strs)
    try:
        now = await current_catalog_mix(db)
    except Exception:
        logging.getLogger(__name__).exception("catalog mix unavailable")
        now = None
    latest_dl = downloads[max(downloads)] if downloads else None
    result = {
        "days": day_strs,
        "catalog_daily": catalog,
        "catalog_now": now,
        "downloads_daily": downloads,
        "downloads_latest": latest_dl,
        "referrals": await _referrals(db, days),
        "indexnow_runs": await recent_indexnow_runs(5),
        "catalog_growth_runs": await recent_catalog_growth_runs(10),
        "notes": [
            "catalog_daily is written by the 6-hour scheduler job (src/jobs/metrics_daily) "
            "from the PR 2 deploy on; days before it are absent, not zero. x402 listings "
            "are excluded, as on the site.",
            "catalog_now and catalog_daily rows that carry all_rows count the rows the "
            "public Browse list holds (one row per page, community scans merged in, a "
            "skill collection's skill row dropped), so safe + review + "
            "do_not_connect equals the site's total. total adds the listed rows with no "
            "answer yet; flagged is the answered rows with a high or critical finding. "
            "all_rows is the older, larger count: corpus rows plus every community scan "
            "before merging (a page with both counts twice). Daily rows without all_rows "
            "were written before 2026-11-13 and used that older count.",
            "downloads: npm last-week downloads, and PyPI downloads over the last 7 and 30 "
            "days summed from pypistats' daily series (mirrors excluded), of "
            "agentavow-trust, fetched by the same job. A source that failed is absent. "
            "pypi_month stored before 2026-11-13 came from pypistats /recent, whose month "
            "lagged its week; read those days' pypi_month as unreliable.",
            "referrals: landing sessions (lp_view, bots left out) by the host of the page "
            "that sent them. Only the host is stored. Counted from the PR 2 deploy.",
            "indexnow_runs: the newest IndexNow pings, newest first (when, outcome, URLs "
            "submitted, HTTP status), stored by scripts/deploy-prod.sh after each deploy.",
            "catalog_growth_runs: the newest catalog discovery / version-refresh runs, "
            "newest first (src/catalog_growth): job (discover | refresh), mode (dry-run | "
            "on), totals and by_source counts (discovered, new, already, queued, changed, "
            "unchanged, baselined, scanned, failed, deferred, skipped_with_url, "
            "no_code_no_url, below_floor, dnc_held...), registry requests per policy, "
            "duration_s, and why a run stopped early. A dry run scans nothing.",
        ],
    }
    await cache.set(cache_key, result, ttl=cache.TTL_SHORT)
    return viewer_safe(result, viewer)


_EVAL_TASKS: set[asyncio.Task] = set()


@router.post("/metrics/behavioral/eval", status_code=202,
             dependencies=[Depends(rate_limit_writes)])
async def trigger_behavioral_eval(
    current_entity: Entity = Depends(get_current_entity),
) -> dict:
    """Start a behavioral eval run now (fixtures + known-good corpus through the
    sandbox). Admin only. 202 when queued; 409 when a run is already in progress.
    The run holds one sandbox slot at a time and takes tens of minutes; the report
    lands in ``last_eval`` on ``GET /admin/metrics/behavioral``."""
    from src.jobs import behavioral_eval as be

    require_admin(current_entity)
    if not await be.mark_running():
        raise HTTPException(status_code=409, detail="A behavioral eval is already running")

    async def _run() -> None:
        try:
            await be.run_behavioral_eval(reason="admin", _already_marked=True)
        except Exception:
            logging.getLogger(__name__).exception("admin-triggered behavioral eval failed")

    # Detached from the request (a Starlette BackgroundTask is tied to it); the strong
    # reference keeps the task alive until it finishes.
    task = asyncio.create_task(_run(), name="behavioral-eval-admin")
    _EVAL_TASKS.add(task)
    task.add_done_callback(_EVAL_TASKS.discard)
    return {"status": "queued", "reason": "admin"}


class CorpusEdit(BaseModel):
    action: str = Field(pattern="^(add|remove)$")
    surface: str = Field(min_length=1, max_length=16)
    name: str | None = Field(default=None, max_length=200)
    repo: str | None = Field(default=None, max_length=200)
    expect_rules: list[str] = Field(default_factory=list, max_length=20)


@router.post("/metrics/behavioral/corpus", dependencies=[Depends(rate_limit_writes)])
async def edit_behavioral_corpus(
    body: CorpusEdit,
    current_entity: Entity = Depends(get_current_entity),
) -> dict:
    """Add or remove a known-good corpus entry (admin override kept in Redis, merged
    with the file corpus on every eval). ``surface`` is npm / pypi / skill; a skill
    is named by ``repo`` (owner/repo). ``expect_rules`` marks findings that are true,
    not false positives. Removing a file entry hides it; adding it back restores it."""
    from src.jobs import behavioral_eval as be

    require_admin(current_entity)
    name = (body.name or body.repo or "").strip()
    if not name:
        raise HTTPException(status_code=422, detail="name (or repo for a skill) is required")
    try:
        corpus = await be.apply_corpus_edit(
            body.action, body.surface, name,
            [r.strip() for r in body.expect_rules if r and r.strip()])
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e)) from e
    except Exception as e:
        raise HTTPException(status_code=503, detail="corpus store unavailable") from e
    return {"corpus": corpus}
