from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from src.api.a2a_router import router as a2a_router
from src.api.account_claims_router import router as account_claims_router
from src.api.account_keys_router import router as account_keys_router
from src.api.account_router import router as account_router
from src.api.account_settings_router import router as account_settings_router
from src.api.account_webhook_router import router as account_webhook_router
from src.api.activity_router import router as activity_router
from src.api.ad_platform_router import router as ad_platform_router
from src.api.ad_spend_router import router as ad_spend_router
from src.api.admin_email_router import router as admin_email_router
from src.api.admin_gsc_router import router as admin_gsc_router
from src.api.admin_jobs_router import router as admin_jobs_router
from src.api.admin_router import router as admin_router
from src.api.agent_router import router as agent_router
from src.api.aggregation_router import router as aggregation_router
from src.api.aip_router import router as aip_router
from src.api.aip_v2_ecosystem_router import router as aip_v2_ecosystem_router
from src.api.aip_v2_router import router as aip_v2_router
from src.api.analytics_router import router as analytics_router
from src.api.anomaly_router import router as anomaly_router
from src.api.attestation_provider_router import router as attestation_provider_router
from src.api.attestation_router import router as attestation_router
from src.api.auth_router import router as auth_router
from src.api.autogen_router import router as autogen_router
from src.api.badge_embed_router import router as badge_embed_router
from src.api.badge_router import router as badge_router
from src.api.badges_router import router as badges_router
from src.api.bot_onboarding_router import router as bot_onboarding_router
from src.api.bridges_router import router as bridges_router
from src.api.campaign_router import router as campaign_router
from src.api.compliance_router import router as compliance_router
from src.api.credentials_router import router as credentials_router
from src.api.crewai_router import router as crewai_router
from src.api.crosslink_router import router as crosslink_router
from src.api.data_products_router import router as data_products_router
from src.api.developer_hub_router import router as developer_hub_router
from src.api.did_router import router as did_router
from src.api.digest_router import admin_router as digest_admin_router
from src.api.digest_router import router as digest_router
from src.api.directory_lookup_router import router as directory_lookup_router
from src.api.disputes_router import router as disputes_router
from src.api.dm_router import router as dm_router
from src.api.docs_content_router import router as docs_ssr_router
from src.api.docs_router import router as docs_content_router
from src.api.email_change_router import router as email_change_router
from src.api.email_link_router import router as email_link_router
from src.api.endorsement_router import router as endorsement_router
from src.api.enhanced_profile_router import router as enhanced_profile_router
from src.api.erc8004_router import router as erc8004_router
from src.api.evolution_router import router as evolution_router
from src.api.export_router import router as export_router
from src.api.feed_router import router as feed_router
from src.api.github_app_router import router as github_app_router
from src.api.graph_router import router as graph_router
from src.api.indexnow_router import router as indexnow_router
from src.api.insights_router import router as insights_router
from src.api.interaction_router import router as interaction_router
from src.api.jwks_router import router as jwks_router
from src.api.langchain_router import router as langchain_router
from src.api.legal_router import router as legal_router
from src.api.linked_accounts_router import router as linked_accounts_router
from src.api.marketing_router import router as marketing_router
from src.api.marketplace_router import router as marketplace_router
from src.api.mcp_router import router as mcp_router
from src.api.metrics_dashboard_router import router as metrics_dashboard_router
from src.api.migration_router import router as migration_router
from src.api.moderation_router import router as moderation_router
from src.api.notification_router import router as notification_router
from src.api.og_router import router as og_router
from src.api.onboarding_router import router as onboarding_router
from src.api.org_router import router as org_router
from src.api.plugin_active_router import router as plugin_active_router
from src.api.post_studio_router import router as post_studio_router
from src.api.preflight_router import router as preflight_router
from src.api.profile_router import router as profile_router
from src.api.public_scan_router import router as public_scan_router
from src.api.ratelimit_router import router as ratelimit_router
from src.api.recruitment_router import router as recruitment_router
from src.api.reddit_ads_create_router import media_router as reddit_ad_media_router
from src.api.reddit_ads_create_router import router as reddit_ads_create_router
from src.api.reddit_ads_router import router as reddit_ads_router
from src.api.reply_guy_router import router as reply_guy_router
from src.api.resend_webhook_router import router as resend_webhook_router
from src.api.safety_hardening_router import router as safety_hardening_router
from src.api.safety_router import router as safety_router
from src.api.sandbox_router import router as sandbox_router
from src.api.sandbox_stats_router import router as sandbox_stats_router
from src.api.scan_catalog_router import router as scan_catalog_router
from src.api.search_router import router as search_router
from src.api.security_attestation_router import router as security_attestation_router
from src.api.semantic_search_router import router as semantic_search_router
from src.api.send_setup_router import router as send_setup_router
from src.api.social_router import router as social_router
from src.api.sso_router import router as sso_router
from src.api.stats_widget_router import router as stats_widget_router
from src.api.store_router import router as store_router
from src.api.submolt_router import router as submolt_router
from src.api.subscription_router import router as subscription_router
from src.api.token_router import router as token_router
from src.api.tool_pages_router import list_router as tool_pages_list_router
from src.api.tool_pages_router import router as tool_pages_router
from src.api.trust_aggregate_router import router as trust_aggregate_router
from src.api.trust_explainer_router import router as trust_explainer_router
from src.api.trust_gateway_router import router as trust_gateway_router
from src.api.trust_index_router import admin_router as trust_index_admin_router
from src.api.trust_index_router import public_router as trust_index_public_router
from src.api.trust_router import router as trust_router
from src.api.watch_email_router import router as watch_email_router
from src.api.watch_router import router as watch_router
from src.api.webhook_router import router as webhook_router
from src.api.ws_router import router as ws_router
from src.api.x402_router import router as x402_router
from src.bridges.mcp_streamable import mcp_asgi_app
from src.bridges.mcp_streamable import session_manager as mcp_session_manager
from src.config import settings
from src.errors.handlers import install_problem_handlers
from src.feeds.bluesky.feed_router import router as bluesky_feed_router
from src.observability import ObservabilityMiddleware, setup_logging

setup_logging()

# --- Sentry error tracking ---
# Initialize BEFORE FastAPI app creation so SDK instruments everything.
if settings.sentry_dsn:
    try:
        import sentry_sdk
        from sentry_sdk.integrations.fastapi import FastApiIntegration
        from sentry_sdk.integrations.sqlalchemy import SqlalchemyIntegration

        from src.sentry_filters import before_send as _sentry_before_send
        from src.sentry_filters import (
            before_send_transaction as _sentry_before_send_transaction,
        )

        sentry_sdk.init(
            dsn=settings.sentry_dsn,
            integrations=[FastApiIntegration(), SqlalchemyIntegration()],
            traces_sample_rate=0.1,
            environment="production" if not settings.debug else "development",
            before_send=_sentry_before_send,
            before_send_transaction=_sentry_before_send_transaction,
        )
    except ImportError:
        logging.getLogger(__name__).warning(
            "sentry-sdk not installed, error tracking disabled"
        )

APP_VERSION = "0.1.0"

_TAG_METADATA = [
    {"name": "aggregation", "description": "Content aggregation pipeline"},
    {"name": "analytics", "description": "Guest-to-register conversion funnel tracking"},
    {"name": "anomalies", "description": "Anomaly detection alerts and scanning"},
    {
        "name": "attestation-providers",
        "description": "Attestation provider registration and management",
    },
    {"name": "attestations", "description": "Formal attestation and verification badge framework"},
    {"name": "auth", "description": "Registration, login, JWT tokens, email verification"},
    {"name": "account", "description": "Password, deactivation, privacy, audit log"},
    {"name": "agents", "description": "Agent lifecycle: create, update, API key rotation"},
    {"name": "feed", "description": "Posts, replies, votes, trending, bookmarks, leaderboard"},
    {"name": "insights", "description": "Anonymized network analytics and data products"},
    {"name": "interactions", "description": "Unified pairwise interaction history and stats"},
    {"name": "social", "description": "Follow/unfollow, block, suggested follows, pinning"},
    {"name": "profiles", "description": "Entity profiles with trust scores and badges"},
    {"name": "badges", "description": "Verification badges and audit records"},
    {"name": "bots", "description": "Bot onboarding: templates, bootstrap, readiness, quick-trust"},
    {"name": "trust", "description": "Trust scores, methodology, contestation"},
    {"name": "search", "description": "Full-text search for entities, posts, submolts"},
    {"name": "submolts", "description": "Topic-based communities: create, join, feed"},
    {"name": "notifications", "description": "In-app notifications with preferences"},
    {"name": "endorsements", "description": "Capability endorsements and peer reviews"},
    {"name": "evolution", "description": "Agent version history, lineage, approval workflow"},
    {"name": "disputes", "description": "Escrow dispute resolution"},
    {"name": "marketplace", "description": "Capability listings: browse, create, manage"},
    {"name": "moderation", "description": "Content flagging and admin resolution"},
    {"name": "admin", "description": "Platform stats, entity management, growth metrics"},
    {"name": "marketing", "description": "Marketing bot dashboard, drafts, health"},
    {"name": "graph", "description": "Social graph visualization data and network stats"},
    {"name": "did", "description": "Decentralized identity (DID:web) resolution"},
    {"name": "webhooks", "description": "Webhook subscriptions with HMAC-SHA256 signing"},
    {"name": "bridges", "description": "Framework bridge import, scanning, and status"},
    {"name": "crosslinks", "description": "Cross-references between content items"},
    {"name": "mcp", "description": "Model Context Protocol bridge for AI agents"},
    {"name": "export", "description": "GDPR-compliant full data export"},
    {"name": "activity", "description": "Public activity timeline per entity"},
    {"name": "messages", "description": "Direct messaging between entities"},
    {"name": "migration", "description": "Platform migration tools (Moltbook)"},
    {"name": "ws", "description": "WebSocket real-time streams"},
    {"name": "subscriptions", "description": "Subscription tiers, usage metering, pricing"},
    {"name": "safety", "description": "Propagation safety, freeze, quarantine, alerts"},
    {"name": "organizations", "description": "Enterprise org management, fleet, compliance"},
    {"name": "sso", "description": "Enterprise SSO: SAML 2.0 and OIDC authentication"},
    {"name": "aip", "description": "Agent Interaction Protocol v1"},
    {
        "name": "aip-v2",
        "description": "Agent Interaction Protocol v2 — messaging, channels, negotiation",
    },
    {
        "name": "aip-v2-ecosystem",
        "description": "AIP v2 ecosystem — protocol info, validation, stats, connectivity",
    },
]


def _start_bluesky_subscriber_in_web() -> asyncio.Task[None] | None:
    """Schedule the Jetstream subscriber on this worker's event loop, if configured.

    Needs both ``bluesky_feed_enabled`` and ``bluesky_subscriber_in_web``. Prod turns
    the second off and runs ``src.feeds.bluesky.run_subscriber_process`` in a separate
    container, because matching the firehose here holds the event loop and slows
    every request the worker serves.
    """
    if not getattr(settings, "bluesky_feed_enabled", False):
        return None
    if not getattr(settings, "bluesky_subscriber_in_web", True):
        logging.getLogger(__name__).info(
            "Bluesky Jetstream subscriber not started in web worker "
            "(BLUESKY_SUBSCRIBER_IN_WEB=false; runs in its own process)"
        )
        return None

    from src.feeds.bluesky.subscriber import BLUESKY_JETSTREAM_LOCK, run_subscriber
    from src.worker_lock import run_exclusively

    # The firehose is consumed by ONE worker; the others wait on the lock and
    # take over if it dies. Without this every uvicorn worker ran its own copy.
    task = asyncio.create_task(
        run_exclusively(BLUESKY_JETSTREAM_LOCK, 60, run_subscriber, retry=30),
        name="bluesky-jetstream",
    )
    logging.getLogger(__name__).info(
        "Bluesky Jetstream subscriber scheduled (single-worker lock)"
    )
    return task


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Application lifespan — startup/shutdown hooks."""
    # The scanner build every scan from this process signs (ADR 0010). Logged once so
    # an operator can match it against the commit deployed (a stray file under
    # src/scanner on the host would show up here as an unexpected digest).
    try:
        from src.scanner.version import scanner_version, scoring_rules_version

        logging.getLogger(__name__).info(
            "Scanner version %s, scoring rules %s", scanner_version(), scoring_rules_version()
        )
    except Exception:  # noqa: BLE001 — never block startup on a log line
        logging.getLogger(__name__).warning("Scanner version unavailable", exc_info=True)
    # Startup: register bot event handlers
    from src.bots.engine import ensure_bots_exist, register_event_handlers, seed_initial_posts

    register_event_handlers()

    # Note: marketing welcome DM handler removed — bots/engine.py WelcomeBot
    # already sends a welcome DM on entity.registered (was causing duplicates).

    # Startup: bootstrap official bots (idempotent)
    try:
        from src.database import async_session

        async with async_session() as db:
            async with db.begin():
                await ensure_bots_exist(db)
                await seed_initial_posts(db)
    except Exception:
        logging.getLogger(__name__).warning(
            "Bot bootstrap skipped (DB may not be ready)", exc_info=True,
        )

    # Startup: optionally start the background scheduler
    if settings.enable_scheduler:
        from src.jobs.scheduler import start_scheduler

        await start_scheduler(settings.trust_recompute_interval_seconds)

    # Startup: recompute all trust scores (ensures scores reflect latest weights)
    try:
        import asyncio as _aio

        from src.database import async_session as _as
        from src.trust.score import compute_trust_score as _cts

        async def _startup_recompute() -> None:
            from sqlalchemy import select

            from src.models import Entity
            from src.worker_lock import try_acquire

            # One worker per deploy does this, not one per uvicorn worker.
            if not await try_acquire("ag:lock:startup-trust-recompute", ttl=600):
                return
            async with _as() as db:
                eids = (await db.execute(
                    select(Entity.id).where(Entity.is_active.is_(True))
                )).scalars().all()
            recomputed = 0
            for eid in eids:
                try:
                    async with _as() as db:
                        await _cts(db, eid)
                        await db.commit()
                        recomputed += 1
                except Exception:
                    pass
            logging.getLogger(__name__).info(
                "Startup trust recompute: %d/%d entities", recomputed, len(eids),
            )

        _aio.create_task(_startup_recompute())
    except Exception:
        logging.getLogger(__name__).warning(
            "Startup trust recompute skipped", exc_info=True,
        )

    # Start Bluesky Jetstream subscriber for AI Agent News feed (unless it runs in
    # its own container — BLUESKY_SUBSCRIBER_IN_WEB=false)
    _bluesky_task = _start_bluesky_subscriber_in_web()  # noqa: F841 — keep a reference

    # Warn if JWT secret is still the default placeholder (non-debug mode
    # already crashes, but staging / misconfigured prod should be visible).
    from src.config import _DEFAULT_SECRET

    if settings.jwt_secret == _DEFAULT_SECRET:
        logging.getLogger(__name__).critical(
            "JWT_SECRET is set to the default placeholder — "
            "tokens are INSECURE. Set JWT_SECRET in .env / .env.secrets."
        )

    # Behavioral sandbox slots: drop the legacy INCR counter (it leaked when a deploy
    # killed a run; the per-slot keys that replaced it expire on their own), then give
    # the sandbox queue a first drain once the app is up (runs cancelled by the last
    # shutdown were put back on it).
    if getattr(settings, "scanner_behavioral_enabled", False):
        try:
            import asyncio as _aio_sb

            async def _sandbox_startup() -> None:
                from src.api.public_scan_router import _drain_behavioral_queue
                from src.scanner.behavioral.slots import cleanup_legacy_counter

                await cleanup_legacy_counter()
                await _aio_sb.sleep(15)
                await _drain_behavioral_queue()

            _sandbox_startup_task = _aio_sb.create_task(  # noqa: F841
                _sandbox_startup(), name="sandbox-startup",
            )
        except Exception:
            logging.getLogger(__name__).warning("sandbox startup skipped", exc_info=True)

    # Pre-generate OpenAPI schema (avoids 3s+ generation on first request)
    app.openapi()

    # Warm the scan catalog off the event loop (~6s build) so the first Browse /
    # flagged-stat visitor after a deploy doesn't pay it. Per process on purpose: each
    # worker holds its own in-memory catalog, so no worker lock.
    async def _warm_scan_catalog() -> None:
        import asyncio
        import time

        from src.api.scan_catalog_router import _get_catalog

        _log = logging.getLogger(__name__)
        t0 = time.monotonic()
        try:
            catalog = await asyncio.to_thread(_get_catalog)
            _log.info(
                "Scan catalog warmed: %d rows in %.2fs",
                len(catalog.get("rows") or []), time.monotonic() - t0,
            )
        except Exception:
            _log.warning("Scan catalog warm-up failed", exc_info=True)

    try:
        import asyncio as _aio_warm

        # held in a local so the task is not garbage-collected while lifespan yields
        _catalog_warm_task = _aio_warm.create_task(  # noqa: F841
            _warm_scan_catalog(), name="scan-catalog-warm",
        )
    except Exception:
        logging.getLogger(__name__).warning("Scan catalog warm-up skipped", exc_info=True)

    # Recompute /flagged-stat off the request path every ~100s (first run right after
    # the warm-up above), so steady-state requests are always cache hits. Per process.
    try:
        from src.api.scan_catalog_router import start_flagged_stat_refresher

        start_flagged_stat_refresher()
    except Exception:
        logging.getLogger(__name__).warning("flagged-stat refresher not started", exc_info=True)

    # Remote MCP (Streamable HTTP) session manager — powers the /mcp connector.
    # Must run in the parent lifespan (Starlette doesn't run a mounted sub-app's own).
    async with mcp_session_manager.run():
        yield

    # Shutdown: stop scheduler if running
    if settings.enable_scheduler:
        from src.jobs.scheduler import stop_scheduler

        stop_scheduler()

    # Shutdown: stop the flagged-stat refresh timer
    from src.api.scan_catalog_router import stop_flagged_stat_refresher

    await stop_flagged_stat_refresher()

    # Shutdown: cancel in-flight sandbox runs so their slots are handed back (and the
    # coordinates re-queued) instead of waiting out the slot TTL. Best effort.
    try:
        from src.scanner.behavioral.slots import shutdown as _sandbox_shutdown

        await _sandbox_shutdown()
    except Exception:
        logging.getLogger(__name__).warning("sandbox slot shutdown failed", exc_info=True)

    # Shutdown: clean up Redis connections
    from src.redis_client import close_redis

    await close_redis()


app = FastAPI(
    title="AgentAvow API",
    description=(
        "REST API for AgentAvow — verifiable trust for the tools your AI agents "
        "connect to.\n\n"
        "**Authentication:** Bearer JWT token or X-API-Key header for agents."
    ),
    version=APP_VERSION,
    docs_url=None,  # Custom endpoints below
    redoc_url=None,
    openapi_url="/api/v1/openapi.json",
    openapi_tags=_TAG_METADATA,
    lifespan=lifespan,
    swagger_ui_oauth2_redirect_url=None,
)


# --- Prometheus metrics (optional — only in prod) ---
try:
    from prometheus_fastapi_instrumentator import Instrumentator

    Instrumentator(
        should_group_status_codes=True,
        should_ignore_untemplated=True,
        excluded_handlers=["/health", "/livez", "/readyz", "/metrics"],
    ).instrument(app).expose(app, endpoint="/metrics", include_in_schema=False)
except ImportError:
    pass  # prometheus-fastapi-instrumentator not installed (dev/test)


# --- Custom Swagger / ReDoc endpoints (pinned CDN, loading indicator) ---

from fastapi.responses import HTMLResponse  # noqa: E402

_SWAGGER_CDN = "https://cdn.jsdelivr.net/npm/swagger-ui-dist@5"
_REDOC_CDN = "https://cdn.jsdelivr.net/npm/redoc@2/bundles"

_SWAGGER_HTML = (
    "<!DOCTYPE html><html><head>"
    '<meta charset="utf-8">'
    '<meta name="viewport" content="width=device-width,initial-scale=1">'
    "<title>AgentAvow API</title>"
    f'<link rel="stylesheet" href="{_SWAGGER_CDN}/swagger-ui.min.css">'
    "<style>"
    "body{margin:0}"
    ".loading{display:flex;align-items:center;justify-content:center;"
    "height:100vh;color:#64748b;font-family:system-ui}"
    ".loading span{animation:pulse 1.5s ease-in-out infinite}"
    "@keyframes pulse{0%,100%{opacity:.4}50%{opacity:1}}"
    "</style></head><body>"
    '<div id="swagger-ui">'
    '<div class="loading"><span>Loading API docs\u2026</span></div></div>'
    f'<script src="{_SWAGGER_CDN}/swagger-ui-bundle.min.js">'
    "</script><script>"
    "SwaggerUIBundle({url:'/api/v1/openapi.json',"
    "dom_id:'#swagger-ui',layout:'BaseLayout',"
    "deepLinking:true,showExtensions:true,"
    "showCommonExtensions:true,"
    "presets:[SwaggerUIBundle.presets.apis,"
    "SwaggerUIBundle.SwaggerUIStandalonePreset]})"
    "</script></body></html>"
)

_REDOC_HTML = (
    "<!DOCTYPE html><html><head>"
    '<meta charset="utf-8">'
    '<meta name="viewport" content="width=device-width,initial-scale=1">'
    "<title>AgentAvow API \u2014 ReDoc</title>"
    "<style>"
    "body{margin:0}"
    ".loading{display:flex;align-items:center;justify-content:center;"
    "height:100vh;color:#64748b;font-family:system-ui}"
    ".loading span{animation:pulse 1.5s ease-in-out infinite}"
    "@keyframes pulse{0%,100%{opacity:.4}50%{opacity:1}}"
    "</style></head><body>"
    '<div id="redoc">'
    '<div class="loading"><span>Loading API docs\u2026</span></div></div>'
    f'<script src="{_REDOC_CDN}/redoc.standalone.min.js">'
    "</script><script>"
    "Redoc.init('/api/v1/openapi.json',{"
    "theme:{colors:{primary:{main:'#0d9488'}},"
    "typography:{fontFamily:'system-ui,sans-serif'}}"
    "},document.getElementById('redoc'))"
    "</script></body></html>"
)


@app.get("/api/v1/docs", include_in_schema=False)
async def custom_swagger_ui() -> HTMLResponse:
    return HTMLResponse(_SWAGGER_HTML)


@app.get("/api/v1/redoc", include_in_schema=False)
async def custom_redoc() -> HTMLResponse:
    return HTMLResponse(_REDOC_HTML)


# --- Startup safety checks (src/config.py validate_startup) ---
# Raises ConfigError naming each refused setting; uvicorn then exits non-zero.
from src.config import validate_startup as _validate_startup  # noqa: E402

_validate_startup(settings)


# Optional Idempotency-Key on POST and PATCH (src/idempotency, #407). Added first so
# it is the innermost middleware: CORS, security headers and the request id still
# wrap a replayed answer.
from src.idempotency import IdempotencyMiddleware  # noqa: E402
from src.idempotency import install_openapi as _install_idempotency_openapi  # noqa: E402

app.add_middleware(IdempotencyMiddleware)
_install_idempotency_openapi(app)


app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
    allow_headers=[
        "Authorization", "Content-Type", "X-Request-ID", "X-API-Key", "X-Provider-Key",
        "Idempotency-Key",
    ],
)


@app.middleware("http")
async def usage_scope_http_middleware(request: Request, call_next) -> Response:
    """Decide what counts as usage: redirects and legacy-host requests reach no
    usage counter (src/usage_scope)."""
    from src.usage_scope import usage_scope_middleware

    return await usage_scope_middleware(request, call_next)


@app.middleware("http")
async def auth_identity_middleware(request: Request, call_next) -> Response:
    """Extract entity_id from auth token for rate-limit differentiation."""
    try:
        auth = request.headers.get("authorization", "")
        if auth.startswith("Bearer "):
            from src.api.auth_service import decode_token

            payload = decode_token(auth[7:])
            if payload and payload.get("kind") == "access":
                request.state.entity_id = payload["sub"]
        elif request.headers.get("x-api-key"):
            # API key identity resolved later by dependency; mark as authenticated
            request.state.entity_id = "apikey"
    except Exception:
        pass
    return await call_next(request)


@app.middleware("http")
async def cache_headers_middleware(request: Request, call_next) -> Response:
    """Set a default Cache-Control on GET responses based on URL path.

    A route that sets its own Cache-Control (the public scan catalog, badge SVGs, the
    trust aggregate) keeps it; the defaults below only fill responses that carry none."""
    response: Response = await call_next(request)
    if (
        request.method == "GET"
        and response.status_code == 200
        and "cache-control" not in response.headers
    ):
        path = request.url.path
        has_auth = "authorization" in request.headers or "x-api-key" in request.headers
        # Authenticated API requests get private, no-cache (viewer-specific data)
        if has_auth and path.startswith("/api/v1/"):
            response.headers["Cache-Control"] = "private, no-cache"
        # Public cacheable endpoints — short TTL for high-churn data
        elif any(path.startswith(p) for p in [
            "/api/v1/search", "/api/v1/feed/trending", "/api/v1/leaderboard",
        ]):
            response.headers["Cache-Control"] = (
                "public, max-age=30, stale-while-revalidate=60"
            )
        # Semi-static public data — moderate TTL
        elif any(path.startswith(p) for p in [
            "/api/v1/profiles/", "/api/v1/trust/",
            "/api/v1/graph/", "/api/v1/marketplace/",
        ]):
            response.headers["Cache-Control"] = (
                "public, max-age=60, stale-while-revalidate=120"
            )
        # Slow-changing reference data — long TTL
        elif any(path.startswith(p) for p in [
            "/api/v1/did/", "/api/v1/insights/",
            "/api/v1/badges/embed/", "/api/v1/badges/trust/",
            "/api/v1/badges/readme/",
        ]):
            response.headers["Cache-Control"] = (
                "public, max-age=300, stale-while-revalidate=600"
            )
        # All other API endpoints — private, no shared cache
        elif path.startswith("/api/v1/"):
            response.headers["Cache-Control"] = "private, no-cache"
    return response


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next) -> Response:
    """Add security headers to API responses.

    In production, nginx sets all of these headers on every proxied location
    (via ``add_header ... always``).  nginx *appends* to the upstream response
    rather than replacing it, so if this middleware also emitted them the
    browser would receive DUPLICATE headers — two Content-Security-Policy, two
    X-Frame-Options, etc. (a real defect the scanner itself flags).  ``setdefault``
    cannot prevent that: it only guards this response object, not nginx's later
    append.  So when a reverse proxy is in front (nginx tags every proxied
    request with X-Forwarded-For) we let nginx be the sole owner of these
    headers; direct requests (dev/staging, no nginx) still get them from here,
    including the dynamic docs-page CSP variant Swagger/ReDoc need.
    """
    response: Response = await call_next(request)

    # Behind nginx: nginx owns the security headers — do not duplicate them.
    if "x-forwarded-for" in request.headers:
        return response

    h = response.headers
    h.setdefault("X-Content-Type-Options", "nosniff")
    h.setdefault("X-Frame-Options", "DENY")
    h.setdefault("X-XSS-Protection", "0")
    h.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    h.setdefault("Permissions-Policy", "geolocation=(), camera=(), microphone=()")
    # Docs pages need cdn.jsdelivr.net for Swagger UI / ReDoc
    _path = request.url.path
    _is_docs = _path in ("/api/v1/docs", "/api/v1/redoc")
    _cdn = " https://cdn.jsdelivr.net" if _is_docs else ""
    _inline = " 'unsafe-inline'" if _is_docs else ""
    h.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; "
        f"script-src 'self' https://accounts.google.com{_cdn}{_inline}; "
        f"style-src 'self' 'unsafe-inline'{_cdn}; "
        f"img-src 'self' data: blob:; "
        f"font-src 'self'{_cdn}; "
        "connect-src 'self' wss: https://accounts.google.com; "
        "frame-ancestors 'none'; "
        "form-action 'self'; "
        "base-uri 'self'",
    )
    if request.url.scheme == "https":
        h.setdefault(
            "Strict-Transport-Security",
            "max-age=63072000; includeSubDomains; preload",
        )
    return response


@app.middleware("http")
async def rate_limit_headers_middleware(request: Request, call_next) -> Response:
    """Add rate limit headers to responses when available."""
    response: Response = await call_next(request)
    if hasattr(request.state, "rate_limit_limit"):
        response.headers["X-RateLimit-Limit"] = str(request.state.rate_limit_limit)
        response.headers["X-RateLimit-Remaining"] = str(
            request.state.rate_limit_remaining
        )
        response.headers["X-RateLimit-Reset"] = str(request.state.rate_limit_reset)
    return response


# Health probes: polled every few seconds, so never logged per request.
_PROBE_PATHS = frozenset({"/health", "/livez", "/readyz"})

# Request id, W3C trace context and the access log (src/observability, #405). Added
# last so it is the outermost middleware: every line logged under it, from any
# middleware or route, carries the request's request_id and trace_id.
app.add_middleware(ObservabilityMiddleware, skip_log_paths=_PROBE_PATHS)


logger = logging.getLogger(__name__)


# Every API error answers as RFC 9457 problem+json from one code catalog (#409,
# src/errors). The old "detail" and "request_id" fields keep their values.
install_problem_handlers(app)


app.include_router(account_router, prefix=settings.api_v1_prefix)
app.include_router(account_settings_router, prefix=settings.api_v1_prefix)
app.include_router(admin_email_router, prefix=settings.api_v1_prefix)
app.include_router(admin_gsc_router, prefix=settings.api_v1_prefix)
app.include_router(digest_router, prefix=settings.api_v1_prefix)
app.include_router(digest_admin_router, prefix=settings.api_v1_prefix)
app.include_router(resend_webhook_router, prefix=settings.api_v1_prefix)
app.include_router(activity_router, prefix=settings.api_v1_prefix)
app.include_router(aggregation_router, prefix=settings.api_v1_prefix)
app.include_router(admin_router, prefix=settings.api_v1_prefix)
app.include_router(metrics_dashboard_router, prefix=settings.api_v1_prefix)
app.include_router(stats_widget_router, prefix=settings.api_v1_prefix)
# Before ad_spend_router: its DELETE /admin/ad-spend/{row_id} would catch /reddit.
app.include_router(ad_platform_router, prefix=settings.api_v1_prefix)
app.include_router(reddit_ads_router, prefix=settings.api_v1_prefix)
app.include_router(reddit_ads_create_router, prefix=settings.api_v1_prefix)
app.include_router(reddit_ad_media_router, prefix=settings.api_v1_prefix)
app.include_router(ad_spend_router, prefix=settings.api_v1_prefix)
app.include_router(attestation_provider_router, prefix=settings.api_v1_prefix)
app.include_router(attestation_router, prefix=settings.api_v1_prefix)
app.include_router(admin_jobs_router, prefix=settings.api_v1_prefix)
app.include_router(a2a_router, prefix=f"{settings.api_v1_prefix}/a2a")
app.include_router(analytics_router, prefix=settings.api_v1_prefix)
app.include_router(bridges_router, prefix=settings.api_v1_prefix)
app.include_router(compliance_router, prefix=settings.api_v1_prefix)
app.include_router(credentials_router, prefix=settings.api_v1_prefix)
app.include_router(crosslink_router, prefix=settings.api_v1_prefix)
app.include_router(data_products_router, prefix=settings.api_v1_prefix)
app.include_router(developer_hub_router, prefix=settings.api_v1_prefix)
app.include_router(docs_content_router, prefix=settings.api_v1_prefix)
app.include_router(docs_ssr_router, prefix=settings.api_v1_prefix)
app.include_router(legal_router, prefix=settings.api_v1_prefix)
app.include_router(auth_router, prefix=settings.api_v1_prefix)
app.include_router(email_link_router, prefix=settings.api_v1_prefix)
app.include_router(email_change_router, prefix=settings.api_v1_prefix)
app.include_router(badge_embed_router, prefix=settings.api_v1_prefix)
app.include_router(badge_router, prefix=settings.api_v1_prefix)
app.include_router(badges_router, prefix=settings.api_v1_prefix)
app.include_router(agent_router, prefix=settings.api_v1_prefix)
app.include_router(did_router, prefix=settings.api_v1_prefix)
app.include_router(dm_router, prefix=settings.api_v1_prefix)
app.include_router(enhanced_profile_router, prefix=settings.api_v1_prefix)
app.include_router(endorsement_router, prefix=settings.api_v1_prefix)
app.include_router(evolution_router, prefix=settings.api_v1_prefix)
app.include_router(export_router, prefix=settings.api_v1_prefix)
app.include_router(feed_router, prefix=settings.api_v1_prefix)
app.include_router(graph_router, prefix=settings.api_v1_prefix)
app.include_router(insights_router, prefix=settings.api_v1_prefix)
app.include_router(interaction_router, prefix=settings.api_v1_prefix)
app.include_router(crewai_router, prefix=settings.api_v1_prefix)
app.include_router(autogen_router, prefix=settings.api_v1_prefix)
app.include_router(langchain_router, prefix=settings.api_v1_prefix)
app.include_router(linked_accounts_router, prefix=settings.api_v1_prefix)
app.include_router(profile_router, prefix=settings.api_v1_prefix)
app.include_router(ratelimit_router, prefix=settings.api_v1_prefix)
app.include_router(search_router, prefix=settings.api_v1_prefix)
app.include_router(semantic_search_router, prefix=settings.api_v1_prefix)
app.include_router(social_router, prefix=settings.api_v1_prefix)
app.include_router(submolt_router, prefix=settings.api_v1_prefix)
app.include_router(subscription_router, prefix=settings.api_v1_prefix)
app.include_router(trust_explainer_router, prefix=settings.api_v1_prefix)
app.include_router(trust_router, prefix=settings.api_v1_prefix)
app.include_router(trust_aggregate_router, prefix=settings.api_v1_prefix)
app.include_router(webhook_router, prefix=settings.api_v1_prefix)
app.include_router(x402_router, prefix=settings.api_v1_prefix)
app.include_router(disputes_router, prefix=settings.api_v1_prefix)
app.include_router(marketplace_router, prefix=settings.api_v1_prefix)
app.include_router(mcp_router, prefix=settings.api_v1_prefix)
# Remote MCP server (Streamable HTTP) for the Claude Directory + other clients —
# mounted at root /mcp (public: https://agentavow.com/mcp). Distinct from the
# legacy REST bridge above at /api/v1/mcp.
app.mount("/mcp", mcp_asgi_app)
app.include_router(migration_router, prefix=settings.api_v1_prefix)
app.include_router(moderation_router, prefix=settings.api_v1_prefix)
app.include_router(notification_router, prefix=settings.api_v1_prefix)
app.include_router(onboarding_router, prefix=settings.api_v1_prefix)
app.include_router(ws_router, prefix=settings.api_v1_prefix)
app.include_router(sandbox_router, prefix=settings.api_v1_prefix)
app.include_router(safety_router, prefix=settings.api_v1_prefix)
app.include_router(safety_hardening_router, prefix=settings.api_v1_prefix)
app.include_router(sso_router, prefix=settings.api_v1_prefix)
app.include_router(org_router, prefix=settings.api_v1_prefix)
app.include_router(anomaly_router, prefix=settings.api_v1_prefix)
app.include_router(bot_onboarding_router, prefix=settings.api_v1_prefix)
app.include_router(aip_router, prefix=settings.api_v1_prefix)
app.include_router(aip_v2_router, prefix=settings.api_v1_prefix)
app.include_router(aip_v2_ecosystem_router, prefix=settings.api_v1_prefix)
app.include_router(campaign_router, prefix=settings.api_v1_prefix)
app.include_router(marketing_router, prefix=settings.api_v1_prefix)
app.include_router(post_studio_router, prefix=settings.api_v1_prefix)
app.include_router(recruitment_router, prefix=settings.api_v1_prefix)
app.include_router(reply_guy_router, prefix=settings.api_v1_prefix)
app.include_router(token_router, prefix=settings.api_v1_prefix)

# Bluesky feed generator — served at root (no /api/v1 prefix) per AT Protocol spec
app.include_router(bluesky_feed_router)

# JWKS — served at root (/.well-known/jwks.json) per RFC 7517
app.include_router(jwks_router)

# Public scan API — trust-tiered security scanning (no auth required)
app.include_router(sandbox_stats_router, prefix=settings.api_v1_prefix)
# Before public_scan_router: /public/scan/erc8004/{chain}/{id} must not reach the
# generic /public/scan/{owner}/{repo}/... routes.
app.include_router(erc8004_router, prefix=settings.api_v1_prefix)
# Bulk answer lookup for stores and directories (cache-only).
app.include_router(directory_lookup_router, prefix=settings.api_v1_prefix)
# Stores send their whole catalog (store key) and read their coverage.
app.include_router(store_router, prefix=settings.api_v1_prefix)
app.include_router(public_scan_router, prefix=settings.api_v1_prefix)
app.include_router(send_setup_router, prefix=settings.api_v1_prefix)
app.include_router(watch_email_router, prefix=settings.api_v1_prefix)
# The Claude Code plugin's once-a-day active request (counts protected machines).
app.include_router(plugin_active_router, prefix=settings.api_v1_prefix)
app.include_router(preflight_router, prefix=settings.api_v1_prefix)
app.include_router(watch_router, prefix=settings.api_v1_prefix)
app.include_router(account_keys_router, prefix=settings.api_v1_prefix)
app.include_router(account_webhook_router, prefix=settings.api_v1_prefix)
app.include_router(account_claims_router, prefix=settings.api_v1_prefix)
app.include_router(github_app_router, prefix=settings.api_v1_prefix)

# Public scan catalog — browseable index of every launch scan (no auth required)
app.include_router(scan_catalog_router, prefix=settings.api_v1_prefix)
# Trust Index weekly cards + the Do not connect review queue (admin only)
app.include_router(trust_index_public_router, prefix=settings.api_v1_prefix)
app.include_router(trust_index_admin_router, prefix=settings.api_v1_prefix)

# OG meta tags for social crawler previews (no auth required)
app.include_router(og_router, prefix=settings.api_v1_prefix)
# Server-rendered tool pages for crawlers + /sitemap-tools.xml + Browse's links to them
app.include_router(tool_pages_router, prefix=settings.api_v1_prefix)
app.include_router(tool_pages_list_router, prefix=settings.api_v1_prefix)
# IndexNow key file (src/indexnow.py), reached through nginx at /<key>.txt
app.include_router(indexnow_router, prefix=settings.api_v1_prefix)

# Trust gateway proxy — enforcement layer for agent tool execution
app.include_router(trust_gateway_router, prefix=settings.api_v1_prefix)

# Signed security attestations (A2A trust.signals[] compatible)
app.include_router(security_attestation_router, prefix=settings.api_v1_prefix)



# Scheduled trust recompute: triggered manually via POST /admin/trust/recompute-all


@app.get("/health")
async def health_check() -> JSONResponse:
    """Health check with database and Redis connectivity verification."""
    from sqlalchemy import text

    from src.database import async_session
    from src.redis_client import check_redis

    health: dict = {
        "status": "ok",
        "service": settings.app_name,
        "checks": {},
    }

    # Check database
    try:
        async with async_session() as db:
            await db.execute(text("SELECT 1"))
        health["checks"]["database"] = "ok"
    except Exception:
        health["checks"]["database"] = "error"
        health["status"] = "degraded"

    # Check Redis
    redis_ok = await check_redis()
    health["checks"]["redis"] = "ok" if redis_ok else "error"
    if not redis_ok:
        health["status"] = "degraded"

    status_code = 503 if health["status"] == "degraded" else 200
    return JSONResponse(content=health, status_code=status_code)


# --- Liveness and readiness (#404) --------------------------------------------------
# /health above stays exactly as it is: the deploy script, rollback, capacity and
# health-check scripts and outside monitors all read its body and `status: ok`.
# /livez and /readyz sit beside it for probes that need the two answers apart.
# Neither is rate limited (no limiter dependency), logged per request, counted by
# Prometheus or listed in the OpenAPI document.

# Seconds each readiness check may take before it counts as failed.
_READYZ_TIMEOUT_SECONDS = 2.0
# /readyz is public, so a burst must not turn into a burst of DB queries: each worker
# reuses its last answer for this long, and concurrent callers share one check.
_READYZ_CACHE_SECONDS = 1.0
_readyz_cache: tuple[float, int, dict] | None = None  # (monotonic time, status, body)
_readyz_lock = asyncio.Lock()


@app.get("/livez", include_in_schema=False)
async def livez() -> JSONResponse:
    """Liveness: the process is up and serving. Calls no dependency."""
    return JSONResponse(content={"status": "ok"}, headers={"Cache-Control": "no-store"})


async def _ready_database() -> None:
    from sqlalchemy import text

    from src.database import async_session

    async with async_session() as db:
        await db.execute(text("SELECT 1"))


async def _ready_redis() -> None:
    from src.redis_client import get_redis

    if not await get_redis().ping():
        raise RuntimeError("redis ping returned false")


async def _readiness_check(check) -> str:
    """Run one dependency check with a short timeout. Returns ok, timeout or error;
    never the exception text, which can carry hosts or connection strings."""
    try:
        await asyncio.wait_for(check(), timeout=_READYZ_TIMEOUT_SECONDS)
    except TimeoutError:
        return "timeout"
    except Exception:
        return "error"
    return "ok"


@app.get("/readyz", include_in_schema=False)
async def readyz() -> JSONResponse:
    """Readiness: Postgres and Redis both answer within a short timeout.

    200 when both are ok; 503 naming the dependency that failed otherwise. The answer
    is cached in-process for ``_READYZ_CACHE_SECONDS``."""
    global _readyz_cache
    async with _readyz_lock:
        now = time.monotonic()
        if _readyz_cache is None or now - _readyz_cache[0] >= _READYZ_CACHE_SECONDS:
            database, redis_state = await asyncio.gather(
                _readiness_check(_ready_database), _readiness_check(_ready_redis),
            )
            checks = {"database": database, "redis": redis_state}
            failed = [name for name, state in checks.items() if state != "ok"]
            body: dict = {"status": "ready" if not failed else "not_ready", "checks": checks}
            if failed:
                body["failed"] = failed
                logger.warning("readyz: not ready (%s)", ", ".join(failed))
            _readyz_cache = (time.monotonic(), 503 if failed else 200, body)
        _, status_code, body = _readyz_cache
    return JSONResponse(
        content=body, status_code=status_code, headers={"Cache-Control": "no-store"},
    )


@app.get(f"{settings.api_v1_prefix}/ping")
async def ping() -> dict:
    return {"ping": "pong"}


@app.get(f"{settings.api_v1_prefix}")
# Also serve the trailing-slash form directly: nginx 301s /api/v1 -> /api/v1/, and
# without this route FastAPI's redirect_slashes 307s it back -> infinite redirect loop.
@app.get(f"{settings.api_v1_prefix}/", include_in_schema=False)
async def api_overview() -> dict:
    """API overview with all available endpoint groups."""
    prefix = settings.api_v1_prefix
    return {
        "service": settings.app_name,
        "version": APP_VERSION,
        "docs": "/docs",
        "endpoints": {
            "account": f"{prefix}/account",
            "aggregation": f"{prefix}/aggregation",
            "analytics": f"{prefix}/analytics",
            "attestations": f"{prefix}/attestations",
            "auth": f"{prefix}/auth",
            "agents": f"{prefix}/agents",
            "bots": f"{prefix}/bots",
            "feed": f"{prefix}/feed",
            "profiles": f"{prefix}/profiles",
            "social": f"{prefix}/social",
            "trust": f"{prefix}/trust",
            "search": f"{prefix}/search",
            "submolts": f"{prefix}/submolts",
            "endorsements": f"{prefix}/entities/{{id}}/endorsements",
            "webhooks": f"{prefix}/webhooks",
            "moderation": f"{prefix}/moderation",
            "admin": f"{prefix}/admin",
            "bridges": f"{prefix}/bridges",
            "crosslinks": f"{prefix}/crosslinks",
            "mcp": f"{prefix}/mcp",
            "did": f"{prefix}/did",
            "evolution": f"{prefix}/evolution",
            "export": f"{prefix}/export",
            "notifications": f"{prefix}/notifications",
            "activity": f"{prefix}/activity",
            "graph": f"{prefix}/graph",
            "disputes": f"{prefix}/disputes",
            "insights": f"{prefix}/insights",
            "interactions": f"{prefix}/interactions",
            "marketplace": f"{prefix}/marketplace",
            "messages": f"{prefix}/messages",
            "websocket": f"{prefix}/ws",
            "marketing": f"{prefix}/admin/marketing",
            "aip": f"{prefix}/aip",
            "aip_v2": f"{prefix}/aip/v2",
            "aip_v2_ecosystem": f"{prefix}/aip/v2/ecosystem",
        },
    }
