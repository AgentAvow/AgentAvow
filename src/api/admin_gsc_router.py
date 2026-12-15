"""Admin-only Search Console report (src/gsc_report.py) for the /admin-dashboard tile.

  * GET  /admin/search-console          -> the last run: pages indexed per sitemap, why
    the rest aren't, top queries and pages (28 days), pages that dropped out of the
    index since the run before, whether a run is in progress, and the tool sitemap's
    size with its next step (src/tool_sitemap_growth.py), and the connected Google
    account (email when known, connected_at; never a token)
  * POST /admin/search-console/refresh  -> start a run now, in the background (202).
    409 while one is running, after a complete run the same UTC day (the 2,000/day
    URL Inspection quota), or while no credential is there.

Connect Google Search Console (the admin's own Google account, read-only), modeled on
Connect Reddit Ads (src/api/ad_platform_router.py):

  * POST   /admin/search-console/google/connect  -> the Google consent URL with a fresh
    ``state`` (scope webmasters.readonly only, offline access, consent prompt)
  * GET    /admin/search-console/google/callback -> Google redirects the browser here
    after Allow; checks ``state``, trades the code for tokens, checks the granted scope,
    stores the refresh token sealed in ad_platform_connections (platform
    ``google_search_console``), then redirects to /admin-dashboard?gsc=connected (or
    ?gsc=error&reason=...)
  * DELETE /admin/search-console/google          -> disconnect: revoke at Google (best
    effort) and delete the row

The client is its own OAuth client (GSC_OAUTH_CLIENT_ID / GSC_OAUTH_CLIENT_SECRET), never
the Google sign-in one: every sign-in mints a refresh token on that client and Google
keeps only about 100 per account per client. The redirect URI is GSC_OAUTH_REDIRECT_URI
(default {BASE_URL}/api/v1/admin/search-console/google/callback). The callback carries
no bearer token (a top-level browser navigation), so the guard is ``state``: 32 random
bytes, single use (GETDEL on the security Redis), valid 10 minutes, bound to the admin
who started the connect, who must still be an active full admin when the browser comes
back, and bound to that browser by an HttpOnly, Secure, SameSite=Lax cookie holding a
hash of the state (path: the callback only), cleared on the way back.

Nothing here logs or answers the code, the refresh token or an access token.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import re
import secrets
import time
import uuid
from datetime import datetime, timezone
from urllib.parse import urlencode

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.responses import RedirectResponse
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from src import gsc_report
from src.ad_platform_connections import (
    GOOGLE_SEARCH_CONSOLE,
    ConnectionCryptoError,
    encryption_ready,
    get_connection,
    seal,
    unseal,
)
from src.api.deps import get_current_entity, require_admin, require_admin_session
from src.api.rate_limit import rate_limit_reads, rate_limit_writes
from src.audit import log_action
from src.config import settings
from src.database import get_db
from src.models import AdPlatformConnection, Entity

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/admin", tags=["admin"])

# Background runs, kept referenced so they aren't garbage-collected mid-run.
_tasks: set[asyncio.Task] = set()

STATE_KEY = "ag:gsc:google:oauth_state"
STATE_TTL_SECONDS = 600
DASHBOARD_PATH = "/admin-dashboard"
# The browser that started the connect gets a cookie holding a hash of the state; the
# callback requires it, so a consent link opened in another browser can't finish it.
STATE_COOKIE = "ag_gsc_oauth"
CALLBACK_PATH = f"{settings.api_v1_prefix}/admin/search-console/google/callback"
_STATE_RE = re.compile(r"^[A-Za-z0-9_-]{20,128}$")
_TIMEOUT = 20.0
# Tests swap this for an httpx.MockTransport; production uses the real network.
HTTP_TRANSPORT: httpx.AsyncBaseTransport | None = None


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


class GscConnection(BaseModel):
    """The connected Google account (never a token)."""

    connected: bool
    account_email: str | None = None
    connected_at: datetime | None = None
    last_error: str | None = None
    service_account: bool               # GSC_SERVICE_ACCOUNT_JSON is set (the fallback)
    oauth_client_configured: bool       # GSC_OAUTH_CLIENT_ID / _SECRET are set
    can_connect: bool                   # that client and the encryption key are set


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
    connection: GscConnection | None = None


class GscRefresh(BaseModel):
    run_id: uuid.UUID
    status: str


class GscConnectStart(BaseModel):
    authorize_url: str
    expires_in: int


class GscDisconnect(BaseModel):
    status: str
    revoked: bool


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
    if not await gsc_report.is_enabled(db):
        raise HTTPException(409, "Search Console isn't connected: select Connect Google "
                                 "Search Console (or set GSC_SERVICE_ACCOUNT_JSON).")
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


# --- Connect Google Search Console ----------------------------------------------------


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=_TIMEOUT, transport=HTTP_TRANSPORT,
                             follow_redirects=False)


def _state_key(state: str) -> str:
    return f"{STATE_KEY}:{hashlib.sha256(state.encode('ascii')).hexdigest()[:40]}"


async def _save_state(state: str, admin_id: uuid.UUID) -> None:
    # The security Redis (noeviction in prod): the state guards a callback that carries
    # no bearer token, so it must not share the evicting main Redis.
    from src.redis_client import get_security_redis

    value = json.dumps({"admin_id": str(admin_id),
                        "exp": int(time.time()) + STATE_TTL_SECONDS})
    await get_security_redis().set(_state_key(state), value, ex=STATE_TTL_SECONDS)


async def _take_state(state: str) -> uuid.UUID | None:
    """The admin id the state was issued to, consuming it (single use). None when it is
    unknown, already used or older than STATE_TTL_SECONDS."""
    from src.redis_client import get_security_redis

    try:
        raw = await get_security_redis().getdel(_state_key(state))
    except Exception:
        logger.warning("Search Console connect: could not read the OAuth state from Redis.")
        return None
    if raw is None:
        return None
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", "replace")
    try:
        data = json.loads(raw)
        if int(data["exp"]) < int(time.time()):
            return None
        return uuid.UUID(str(data["admin_id"]))
    except (ValueError, KeyError, TypeError):
        return None


def _back(result: str, reason: str | None = None) -> RedirectResponse:
    q = {"gsc": result}
    if reason:
        q["reason"] = reason
    # 303 to our own page by a relative path, so it stays on this origin.
    resp = RedirectResponse(f"{DASHBOARD_PATH}?{urlencode(q)}", status_code=303,
                            headers={"Cache-Control": "no-store",
                                     "Referrer-Policy": "no-referrer"})
    # The browser binding is single use too, whatever the outcome.
    resp.delete_cookie(STATE_COOKIE, path=CALLBACK_PATH, secure=True, httponly=True,
                       samesite="lax")
    return resp


def _state_hash(state: str) -> str:
    return hashlib.sha256(state.encode("ascii")).hexdigest()


def _same_browser(request: Request, state: str) -> bool:
    """The callback came to the browser that started the connect (its cookie holds a
    hash of this state)."""
    cookie = request.cookies.get(STATE_COOKIE) or ""
    return bool(cookie) and hmac.compare_digest(cookie, _state_hash(state))


def _code_form(code: str) -> dict[str, str]:
    """The authorization-code grant form, built here so no running frame holds it."""
    return {"grant_type": "authorization_code", "code": code,
            "client_id": settings.gsc_oauth_client_id or "",
            "client_secret": settings.gsc_oauth_client_secret or "",
            "redirect_uri": gsc_report.oauth_redirect_uri()}


async def _exchange_code(code: str) -> dict | None:
    """Google's token answer for ``code``, or None when Google refuses it."""
    async with _client() as client:
        resp = await client.post(gsc_report.TOKEN_URL, data=_code_form(code))
    if resp.status_code != 200:
        logger.warning("Search Console connect: Google refused the code (%s).",
                       resp.status_code)
        return None
    try:
        data = resp.json()
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


async def _google_email(access: str) -> str | None:
    """The Google account's email when Google says it (tokeninfo, posted so the token
    stays out of URLs). With the read-only scope alone it usually doesn't: None then."""
    try:
        async with _client() as client:
            resp = await client.post(gsc_report.TOKENINFO_URL, data={"access_token": access})
        data = resp.json() if resp.status_code == 200 else {}
    except (httpx.HTTPError, ValueError):
        return None
    email = data.get("email") if isinstance(data, dict) else None
    if isinstance(email, str) and "@" in email and len(email) <= 200:
        return email
    return None


async def _revoke(token: str) -> bool:
    """Ask Google to revoke ``token`` (best effort). True when Google said yes."""
    try:
        async with _client() as client:
            resp = await client.post(gsc_report.REVOKE_URL, data={"token": token})
    except httpx.HTTPError as exc:
        logger.info("Search Console: revoking at Google failed (%s).", type(exc).__name__)
        return False
    return resp.status_code == 200


@router.post("/search-console/google/connect", response_model=GscConnectStart,
             dependencies=[Depends(rate_limit_writes)])
async def search_console_connect(
    response: Response,
    current: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
) -> GscConnectStart:
    """The Google consent URL the browser opens to connect the admin's Google account
    to the Search Console report (read-only). Connecting again replaces the stored
    account once Google sends the browser back. Sets a 10-minute cookie, sent only to
    the callback, that binds the consent to this browser."""
    require_admin(current)
    if not gsc_report.oauth_client_ready():
        raise HTTPException(503, "Search Console OAuth client not configured "
                                 "(GSC_OAUTH_CLIENT_ID / GSC_OAUTH_CLIENT_SECRET).")
    if not encryption_ready():
        raise HTTPException(503, "The server has no encryption key "
                                 "(WEBHOOK_ENCRYPTION_KEY), so it will not store a token.")
    state = secrets.token_urlsafe(32)
    try:
        await _save_state(state, current.id)
    except Exception:
        logger.warning("Search Console connect: could not store the OAuth state in Redis.")
        raise HTTPException(503, "Could not start the connection; try again in a minute.")
    await log_action(db, action="admin.gsc.google.connect_started", entity_id=current.id,
                     resource_type="ad_platform_connection",
                     details={"platform": GOOGLE_SEARCH_CONSOLE})
    await db.flush()
    url = gsc_report.AUTHORIZE_URL + "?" + urlencode({
        "client_id": settings.gsc_oauth_client_id, "response_type": "code",
        "redirect_uri": gsc_report.oauth_redirect_uri(), "scope": gsc_report.SCOPE,
        "access_type": "offline", "prompt": "consent",
        "include_granted_scopes": "false", "state": state,
    })
    # Lax: the callback is a top-level GET navigation coming back from Google.
    response.set_cookie(STATE_COOKIE, _state_hash(state), max_age=STATE_TTL_SECONDS,
                        path=CALLBACK_PATH, secure=True, httponly=True, samesite="lax")
    return GscConnectStart(authorize_url=url, expires_in=STATE_TTL_SECONDS)


@router.get("/search-console/google/callback", response_class=RedirectResponse,
            status_code=303, dependencies=[Depends(rate_limit_reads)])
async def search_console_callback(
    request: Request,
    state: str = Query("", max_length=256),
    code: str | None = Query(None, max_length=2048),
    error: str | None = Query(None, max_length=200),
    db: AsyncSession = Depends(get_db),
) -> RedirectResponse:
    """Google sends the browser here after Allow (or Cancel). Not behind a bearer token:
    ``state`` (single use, 10 minutes, bound to the admin who started the connect and,
    by a cookie, to the browser that started it) is the guard. Always answers a
    redirect to /admin-dashboard."""
    if not _STATE_RE.match(state or ""):
        return _back("error", "state")
    if not _same_browser(request, state):
        return _back("error", "browser")
    admin_id = await _take_state(state)
    if admin_id is None:
        return _back("error", "state")
    admin = await db.get(Entity, admin_id)
    if admin is None or not admin.is_active or not admin.is_admin:
        return _back("error", "not_admin")
    if error:
        return _back("error", "denied")
    code = (code or "").strip()
    if not code:
        return _back("error", "no_code")
    if not gsc_report.oauth_client_ready():
        return _back("error", "not_configured")
    if not encryption_ready():
        return _back("error", "crypto")
    try:
        tokens = await _exchange_code(code)
    except httpx.HTTPError as exc:
        logger.warning("Search Console connect: token exchange failed (%s).",
                       type(exc).__name__)
        tokens = None
    if tokens is None:
        return _back("error", "token_exchange")
    refresh = tokens.get("refresh_token")
    access = tokens.get("access_token")
    granted = str(tokens.get("scope") or "").split()
    if gsc_report.SCOPE not in granted:
        # The box was left unticked: the token can't read Search Console. Drop it.
        for t in (refresh, access):
            if isinstance(t, str) and t:
                await _revoke(t)
                break
        return _back("error", "scope")
    if not isinstance(refresh, str) or not refresh:
        return _back("error", "no_refresh_token")
    email = await _google_email(access) if isinstance(access, str) and access else None
    try:
        refresh_enc = seal(refresh)
        client_id_enc = seal(settings.gsc_oauth_client_id or "")
        # The client secret stays in settings; the column is NOT NULL, so seal nothing.
        secret_enc = seal("")
    except ConnectionCryptoError:
        await _revoke(refresh)
        return _back("error", "crypto")
    conn = await get_connection(db, GOOGLE_SEARCH_CONSOLE)
    if conn is None:
        conn = AdPlatformConnection(id=uuid.uuid4(), platform=GOOGLE_SEARCH_CONSOLE)
        db.add(conn)
    conn.status = "connected"
    conn.client_id_enc = client_id_enc
    conn.client_secret_enc = secret_enc
    conn.refresh_token_enc = refresh_enc
    conn.account_id_enc = None
    conn.account_choices_enc = None
    conn.account_name = email
    conn.granted_scope = " ".join(granted)[:200]
    conn.connected_by = admin_id
    conn.connected_at = datetime.now(timezone.utc)
    conn.last_error = None
    await log_action(db, action="admin.gsc.google.connected", entity_id=admin_id,
                     resource_type="ad_platform_connection",
                     details={"platform": GOOGLE_SEARCH_CONSOLE,
                              "email_known": email is not None})
    await db.commit()
    gsc_report.forget_tokens()
    logger.info("Search Console: a Google account was connected from the dashboard.")
    return _back("connected")


@router.delete("/search-console/google", response_model=GscDisconnect,
               dependencies=[Depends(rate_limit_writes)])
async def search_console_disconnect(
    current: Entity = Depends(require_admin_session),
    db: AsyncSession = Depends(get_db),
) -> GscDisconnect:
    """Disconnect the Google account: ask Google to revoke the refresh token (best
    effort) and delete it here. Runs already stored stay. With GSC_SERVICE_ACCOUNT_JSON
    set, the report goes back to the service account."""
    conn = await get_connection(db, GOOGLE_SEARCH_CONSOLE)
    if conn is None:
        return GscDisconnect(status="not_connected", revoked=False)
    revoked = False
    try:
        refresh = unseal(conn.refresh_token_enc)
    except ConnectionCryptoError:
        refresh = ""
    if refresh:
        revoked = await _revoke(refresh)
    await db.delete(conn)
    gsc_report.forget_tokens()
    await log_action(db, action="admin.gsc.google.disconnected", entity_id=current.id,
                     resource_type="ad_platform_connection",
                     details={"platform": GOOGLE_SEARCH_CONSOLE, "revoked": revoked})
    await db.flush()
    return GscDisconnect(status="not_connected", revoked=revoked)
