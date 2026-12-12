"""Connect Reddit Ads from the admin dashboard: no Mac helper, no Terminal.

The admin creates a Reddit developer app whose Redirect URL is exactly
``settings.reddit_ads_redirect_uri`` (https://agentavow.com/api/v1/admin/ad-spend/reddit/
callback), pastes its App ID and Secret on /admin-dashboard and selects Connect, then
Allow on Reddit. The server keeps everything encrypted in ad_platform_connections
(src/ad_platform_connections.py) and the 6-hourly sync (src/jobs/reddit_ads_spend.py)
reads it before the older REDDIT_ADS_* env settings.

Endpoints (full admin only, except the callback, which Reddit's redirect opens):
  * GET    /admin/ad-spend/reddit           -> connection status (never a credential)
  * POST   /admin/ad-spend/reddit/connect   -> store app id + secret, return the
    Reddit consent URL with a fresh ``state``
  * GET    /admin/ad-spend/reddit/callback  -> Reddit redirects the browser here after
    Allow; checks ``state``, trades the code for tokens, lists the ad accounts, then
    redirects to /admin-dashboard?reddit=connected (or ?reddit=error&reason=...)
  * POST   /admin/ad-spend/reddit/reconnect -> "Reconnect to allow edits": a new consent
    with the saved app, asking for adsread + adsedit; the callback swaps the token in
    and keeps the ad account (src/api/reddit_ads_router.py makes the edits)
  * POST   /admin/ad-spend/reddit/account   -> pick the ad account when there are several
  * POST   /admin/ad-spend/reddit/sync      -> run one sync now
  * DELETE /admin/ad-spend/reddit           -> disconnect: revoke at Reddit (best
    effort) and delete the row

The callback carries no bearer token (it is a top-level browser navigation and the app
authenticates with bearer tokens only), so the guard is ``state``: 32 random bytes,
single use (GETDEL on the security Redis, which never evicts), valid 10 minutes, bound
server-side to the admin who started the connect, who must still be an active full
admin when the browser comes back.

Nothing here logs or answers the app secret, the refresh token or an access token.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import secrets
import time
import uuid
from datetime import datetime, timezone
from urllib.parse import urlencode

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from src.ad_platform_connections import (
    REDDIT,
    ConnectionCryptoError,
    encryption_ready,
    get_connection,
    seal,
    seal_json,
    unseal,
    unseal_json,
)
from src.api.deps import get_current_entity, require_admin, require_admin_session
from src.api.rate_limit import rate_limit_reads, rate_limit_writes
from src.audit import log_action
from src.config import settings
from src.database import get_db
from src.jobs import reddit_ads_spend as reddit
from src.models import AdPlatformConnection, Entity

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/admin", tags=["admin"])

STATE_KEY = "ag:ad_spend:reddit:oauth_state"
STATE_TTL_SECONDS = 600
DASHBOARD_PATH = "/admin-dashboard"
_TIMEOUT = 20.0
# Reddit app ids and secrets are URL-safe base64-ish strings.
_CLIENT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{6,64}$")
_SECRET_RE = re.compile(r"^[A-Za-z0-9_-]{10,128}$")
_STATE_RE = re.compile(r"^[A-Za-z0-9_-]{20,128}$")
# Tests swap this for an httpx.MockTransport; production uses the real network.
HTTP_TRANSPORT: httpx.AsyncBaseTransport | None = None


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=_TIMEOUT, transport=HTTP_TRANSPORT,
                             follow_redirects=False)


def _state_key(state: str) -> str:
    return f"{STATE_KEY}:{hashlib.sha256(state.encode('ascii')).hexdigest()[:40]}"


async def _save_state(state: str, admin_id: uuid.UUID, mode: str = "connect") -> None:
    # The security Redis (noeviction in prod): the state guards a callback that carries
    # no bearer token, so it must not share the evicting main Redis.
    from src.redis_client import get_security_redis

    value = json.dumps({"admin_id": str(admin_id), "mode": mode,
                        "exp": int(time.time()) + STATE_TTL_SECONDS})
    await get_security_redis().set(_state_key(state), value, ex=STATE_TTL_SECONDS)


async def _take_state(state: str) -> tuple[uuid.UUID, str] | None:
    """``(admin id, mode)`` the state was issued with, consuming it (single use); mode
    is "connect" or "reconnect". None when the state is unknown, already used or
    older than STATE_TTL_SECONDS."""
    from src.redis_client import get_security_redis

    try:
        raw = await get_security_redis().getdel(_state_key(state))
    except Exception:
        logger.warning("Reddit Ads connect: could not read the OAuth state from Redis.")
        return None
    if raw is None:
        return None
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", "replace")
    try:
        data = json.loads(raw)
        if int(data["exp"]) < int(time.time()):
            return None
        mode = "reconnect" if data.get("mode") == "reconnect" else "connect"
        return uuid.UUID(str(data["admin_id"])), mode
    except (ValueError, KeyError, TypeError):
        return None


def _back(result: str, reason: str | None = None) -> RedirectResponse:
    q = {"reddit": result}
    if reason:
        q["reason"] = reason
    # 303: the browser follows with a GET to our own page; a relative path keeps it on
    # this origin.
    return RedirectResponse(f"{DASHBOARD_PATH}?{urlencode(q)}", status_code=303,
                            headers={"Cache-Control": "no-store",
                                     "Referrer-Policy": "no-referrer"})


def _status_out(conn: AdPlatformConnection | None) -> dict:
    env_on = reddit.configured()
    if conn is None:
        return {"status": "not_connected", "env_configured": env_on,
                "redirect_uri": settings.reddit_ads_redirect_uri,
                "encryption_ready": encryption_ready()}
    out: dict = {
        "status": conn.status, "env_configured": env_on,
        "redirect_uri": settings.reddit_ads_redirect_uri,
        "encryption_ready": encryption_ready(),
        "account_id": None, "account_name": conn.account_name,
        "accounts": [],
        "connected_at": conn.connected_at.isoformat() if conn.connected_at else None,
        "last_sync_at": conn.last_sync_at.isoformat() if conn.last_sync_at else None,
        "last_error": conn.last_error,
        # Edits (budget, spend cap, pause) need Reddit's adsedit scope; a connection
        # made before edits existed has only adsread and must be reconnected once.
        "can_edit": conn.status == "connected" and reddit.can_edit(conn.granted_scope),
        "edit_scope_missing": conn.status == "connected"
        and not reddit.can_edit(conn.granted_scope),
    }
    try:
        out["account_id"] = unseal(conn.account_id_enc) or None
        if conn.status == "choose_account":
            choices = unseal_json(conn.account_choices_enc)
            out["accounts"] = [
                {"id": str(c.get("id")), "name": str(c.get("name") or "")}
                for c in (choices if isinstance(choices, list) else [])
                if isinstance(c, dict)]
    except ConnectionCryptoError:
        out["last_error"] = "stored credentials do not decrypt; disconnect and connect again"
    return out


@router.get("/ad-spend/reddit", dependencies=[Depends(rate_limit_reads)])
async def reddit_connection_status(
    current_entity: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Whether Reddit Ads is connected, to which ad account, and how the last sync
    went. Never returns the app secret or a token."""
    require_admin(current_entity)
    return _status_out(await get_connection(db, REDDIT))


class ConnectIn(BaseModel):
    client_id: str = Field(..., min_length=1, max_length=200)
    client_secret: str = Field(..., min_length=1, max_length=200, repr=False)


@router.post("/ad-spend/reddit/connect", dependencies=[Depends(rate_limit_writes)])
async def reddit_connect(
    body: ConnectIn,
    current_entity: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Save the Reddit app's id and secret (encrypted) and return the consent URL the
    browser opens. Refused while a connection is live: disconnect first."""
    require_admin(current_entity)
    client_id = body.client_id.strip()
    client_secret = body.client_secret.strip()
    if not _CLIENT_ID_RE.match(client_id):
        raise HTTPException(status_code=422, detail="That does not look like a Reddit "
                            "App ID (letters, digits, - and _ only).")
    if not _SECRET_RE.match(client_secret):
        raise HTTPException(status_code=422, detail="That does not look like a Reddit "
                            "app Secret (letters, digits, - and _ only).")
    conn = await get_connection(db, REDDIT)
    if conn is not None and conn.status == "connected":
        raise HTTPException(status_code=409,
                            detail="Reddit Ads is already connected. Disconnect it first.")
    try:
        id_enc, secret_enc = seal(client_id), seal(client_secret)
    except ConnectionCryptoError:
        raise HTTPException(status_code=503, detail="The server has no encryption key "
                            "(WEBHOOK_ENCRYPTION_KEY), so it will not store the secret.")
    state = secrets.token_urlsafe(32)
    try:
        await _save_state(state, current_entity.id)
    except Exception:
        logger.warning("Reddit Ads connect: could not store the OAuth state in Redis.")
        raise HTTPException(status_code=503, detail="Could not start the connection; "
                            "try again in a minute.")
    if conn is None:
        conn = AdPlatformConnection(id=uuid.uuid4(), platform=REDDIT)
        db.add(conn)
    conn.status = "pending"
    conn.client_id_enc = id_enc
    conn.client_secret_enc = secret_enc
    conn.refresh_token_enc = None
    conn.account_id_enc = None
    conn.account_choices_enc = None
    conn.account_name = None
    conn.connected_by = current_entity.id
    conn.connected_at = None
    conn.last_error = None
    await log_action(db, action="admin.ad_spend.reddit.connect_started",
                     entity_id=current_entity.id, resource_type="ad_platform_connection",
                     details={"platform": REDDIT})
    await db.flush()
    url = reddit.AUTHORIZE_URL + "?" + urlencode({
        "client_id": client_id, "response_type": "code", "state": state,
        "redirect_uri": settings.reddit_ads_redirect_uri, "duration": "permanent",
        "scope": reddit.SCOPE,
    })
    return {"authorize_url": url, "expires_in": STATE_TTL_SECONDS}


@router.get("/ad-spend/reddit/callback", include_in_schema=True,
            dependencies=[Depends(rate_limit_reads)], response_class=RedirectResponse,
            status_code=303)
async def reddit_callback(
    state: str = Query("", max_length=256),
    code: str | None = Query(None, max_length=2048),
    error: str | None = Query(None, max_length=200),
    db: AsyncSession = Depends(get_db),
) -> RedirectResponse:
    """Reddit sends the browser here after Allow (or Decline). Not behind a bearer
    token: ``state`` (single use, 10 minutes, bound to the admin who started the
    connect) is the guard. Always answers a redirect to /admin-dashboard."""
    if not _STATE_RE.match(state or ""):
        return _back("error", "state")
    taken = await _take_state(state)
    if taken is None:
        return _back("error", "state")
    admin_id, mode = taken
    admin = await db.get(Entity, admin_id)
    if admin is None or not admin.is_active or not admin.is_admin:
        return _back("error", "not_admin")
    conn = await get_connection(db, REDDIT)
    if mode == "reconnect":
        return await _finish_reconnect(db, conn, admin_id, code, error)
    if conn is None or conn.status != "pending" or conn.connected_by != admin_id:
        return _back("error", "not_started")
    if error:
        conn.last_error = "Reddit consent was declined"
        await db.commit()
        return _back("error", "denied")
    code = (code or "").strip().removesuffix("#_")
    if not code:
        return _back("error", "no_code")
    try:
        client_id, client_secret = unseal(conn.client_id_enc), unseal(conn.client_secret_enc)
    except ConnectionCryptoError:
        return _back("error", "crypto")

    accounts: list[dict] = []
    try:
        async with _client() as client:
            tokens = await reddit.exchange_code(client, client_id, client_secret, code,
                                                settings.reddit_ads_redirect_uri)
            refresh = tokens.get("refresh_token")
            access = tokens.get("access_token")
            if not isinstance(refresh, str) or not refresh:
                conn.last_error = "Reddit sent no refresh token"
                await db.commit()
                return _back("error", "no_refresh_token")
            try:
                if isinstance(access, str) and access:
                    accounts = await reddit.list_ad_accounts(client, access)
            except (httpx.HTTPError, reddit.RedditAdsError) as exc:
                logger.warning("Reddit Ads connect: listing ad accounts failed (%s); the "
                               "admin can enter the account id.", type(exc).__name__)
            if len(accounts) == 1 and not accounts[0]["name"] and isinstance(access, str):
                accounts[0]["name"] = await reddit.fetch_account_name(
                    client, access, accounts[0]["id"])
    except (httpx.HTTPError, reddit.RedditAdsError) as exc:
        reason = str(exc) if isinstance(exc, reddit.RedditAdsError) else type(exc).__name__
        logger.warning("Reddit Ads connect: token exchange failed: %s", reason)
        conn.last_error = reason[:200]
        await db.commit()
        return _back("error", "token_exchange")

    conn.refresh_token_enc = seal(refresh)
    conn.granted_scope = _granted(tokens)
    conn.last_error = None
    if len(accounts) == 1:
        conn.account_id_enc = seal(accounts[0]["id"])
        conn.account_name = accounts[0]["name"] or None
        conn.account_choices_enc = None
        conn.status = "connected"
        conn.connected_at = datetime.now(timezone.utc)
    else:
        conn.account_choices_enc = seal_json(accounts)
        conn.status = "choose_account"
    await log_action(db, action="admin.ad_spend.reddit.connected", entity_id=admin_id,
                     resource_type="ad_platform_connection",
                     details={"platform": REDDIT, "accounts_found": len(accounts),
                              "status": conn.status})
    await db.commit()
    logger.info("Reddit Ads connected from the dashboard (%d ad accounts found).",
                len(accounts))
    return _back("connected")


def _granted(tokens: dict) -> str:
    """The scopes Reddit says it granted, normalized; the scopes the consent asked for
    when Reddit's answer names none."""
    return reddit.normalize_scope(tokens.get("scope")) or reddit.normalize_scope(
        reddit.SCOPE)


async def _finish_reconnect(db: AsyncSession, conn: AdPlatformConnection | None,
                            admin_id: uuid.UUID, code: str | None,
                            error: str | None) -> RedirectResponse:
    """The callback for "Reconnect to allow edits": same app, same ad account, a new
    refresh token with the scopes the consent now asks for (adsread adsedit). The live
    connection keeps working until the new token is in hand; nothing changes when the
    consent fails or comes back for a login that cannot see the chosen ad account."""
    if conn is None or conn.status != "connected":
        return _back("error", "not_started")
    if error:
        return _back("error", "denied")
    code = (code or "").strip().removesuffix("#_")
    if not code:
        return _back("error", "no_code")
    try:
        client_id, client_secret = unseal(conn.client_id_enc), unseal(conn.client_secret_enc)
        account_id = unseal(conn.account_id_enc)
        old_refresh = unseal(conn.refresh_token_enc)
    except ConnectionCryptoError:
        return _back("error", "crypto")
    try:
        async with _client() as client:
            tokens = await reddit.exchange_code(client, client_id, client_secret, code,
                                                settings.reddit_ads_redirect_uri)
            refresh = tokens.get("refresh_token")
            access = tokens.get("access_token")
            if not isinstance(refresh, str) or not refresh:
                return _back("error", "no_refresh_token")
            # Fail closed: the new token must itself read the connected ad account.
            # No access token, an error, or another account: drop the NEW token and
            # keep the working one.
            readable = isinstance(access, str) and bool(access) and \
                await reddit.can_read_account(client, access, account_id)
            if not readable:
                await reddit.revoke(client, client_id, client_secret, refresh)
                await log_action(db, action="admin.ad_spend.reddit.reconnect_refused",
                                 entity_id=admin_id, resource_type="ad_platform_connection",
                                 details={"platform": REDDIT, "reason": "other_account"})
                await db.commit()
                return _back("error", "other_account")
    except (httpx.HTTPError, reddit.RedditAdsError) as exc:
        reason = str(exc) if isinstance(exc, reddit.RedditAdsError) else type(exc).__name__
        logger.warning("Reddit Ads reconnect: token exchange failed: %s", reason)
        return _back("error", "token_exchange")
    # Store and commit the new token first; only then let go of the old one.
    before = conn.granted_scope
    try:
        conn.refresh_token_enc = seal(refresh)
    except ConnectionCryptoError:
        async with _client() as client:
            await reddit.revoke(client, client_id, client_secret, refresh)
        return _back("error", "crypto")
    conn.granted_scope = _granted(tokens)
    conn.last_error = None
    await log_action(db, action="admin.ad_spend.reddit.reconnected", entity_id=admin_id,
                     resource_type="ad_platform_connection",
                     details={"platform": REDDIT, "scope_before": before,
                              "scope_after": conn.granted_scope})
    await db.commit()
    logger.info("Reddit Ads reconnected from the dashboard (scope: %s).",
                conn.granted_scope)
    if old_refresh and old_refresh != refresh:
        try:
            async with _client() as client:
                await reddit.revoke(client, client_id, client_secret, old_refresh)
        except (httpx.HTTPError, reddit.RedditAdsError) as exc:
            logger.info("Reddit Ads reconnect: revoking the old token failed (%s).",
                        type(exc).__name__)
    return _back("reconnected" if reddit.can_edit(conn.granted_scope) else "read_only")


@router.post("/ad-spend/reddit/reconnect", dependencies=[Depends(rate_limit_writes)])
async def reddit_reconnect(
    current_entity: Entity = Depends(require_admin_session),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Start "Reconnect to allow edits": a new Reddit consent with the saved app id
    and secret, asking for adsread and adsedit. The connection keeps syncing until the
    admin selects Allow; then its token is replaced and its ad account kept. Dashboard
    sign-in only (no API key)."""
    conn = await get_connection(db, REDDIT)
    if conn is None or conn.status != "connected":
        raise HTTPException(status_code=409, detail="Connect Reddit Ads first.")
    try:
        client_id = unseal(conn.client_id_enc)
    except ConnectionCryptoError:
        raise HTTPException(status_code=409, detail="The saved app details do not "
                            "decrypt. Disconnect and connect again.")
    state = secrets.token_urlsafe(32)
    try:
        await _save_state(state, current_entity.id, mode="reconnect")
    except Exception:
        logger.warning("Reddit Ads reconnect: could not store the OAuth state in Redis.")
        raise HTTPException(status_code=503, detail="Could not start the reconnect; "
                            "try again in a minute.")
    await log_action(db, action="admin.ad_spend.reddit.reconnect_started",
                     entity_id=current_entity.id, resource_type="ad_platform_connection",
                     details={"platform": REDDIT})
    await db.flush()
    url = reddit.AUTHORIZE_URL + "?" + urlencode({
        "client_id": client_id, "response_type": "code", "state": state,
        "redirect_uri": settings.reddit_ads_redirect_uri, "duration": "permanent",
        "scope": reddit.SCOPE,
    })
    return {"authorize_url": url, "expires_in": STATE_TTL_SECONDS}


async def _lookup_account_name(conn: AdPlatformConnection, account_id: str) -> str:
    """The ad account's name from Reddit (GET /ad_accounts/{id}) with the connection's
    refresh token; empty on any failure (the next sync tries again). A refresh token
    Reddit rotates on the way is kept, encrypted."""
    try:
        creds = reddit.Creds(unseal(conn.client_id_enc), unseal(conn.client_secret_enc),
                             unseal(conn.refresh_token_enc), account_id, "db")
    except ConnectionCryptoError:
        return ""
    if not (creds.client_id and creds.client_secret and creds.refresh_token):
        return ""
    try:
        async with _client() as client:
            token = await reddit.access_token(client, creds)
            name = await reddit.fetch_account_name(client, token, account_id)
    except (httpx.HTTPError, reddit.RedditAdsError) as exc:
        logger.info("Reddit Ads: could not look up the ad account name (%s).",
                    type(exc).__name__)
        return ""
    if creds.rotated:
        try:
            conn.refresh_token_enc = seal(creds.rotated)
        except ConnectionCryptoError:
            pass
    return name


class AccountIn(BaseModel):
    account_id: str = Field(..., min_length=1, max_length=64)


@router.post("/ad-spend/reddit/account", dependencies=[Depends(rate_limit_writes)])
async def reddit_choose_account(
    body: AccountIn,
    current_entity: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Pick the ad account the sync reads, after a consent that found several (or
    none, when the id is typed from Reddit Ads Manager)."""
    require_admin(current_entity)
    conn = await get_connection(db, REDDIT)
    if conn is None or conn.status != "choose_account":
        raise HTTPException(status_code=409, detail="Connect Reddit Ads first.")
    account_id = body.account_id.strip()
    if not reddit.valid_account_id(account_id):
        raise HTTPException(status_code=422, detail="Not a valid ad account id.")
    try:
        choices = unseal_json(conn.account_choices_enc)
    except ConnectionCryptoError:
        raise HTTPException(status_code=409, detail="Disconnect and connect again.")
    choices = [c for c in (choices if isinstance(choices, list) else [])
               if isinstance(c, dict)]
    names = {str(c.get("id")): str(c.get("name") or "") for c in choices}
    if choices and account_id not in names:
        raise HTTPException(status_code=422,
                            detail="That ad account is not one this Reddit login can see.")
    name = names.get(account_id, "").strip()
    if not name:
        # Typed by hand, or the list came back without names: ask Reddit for it.
        name = await _lookup_account_name(conn, account_id)
    conn.account_id_enc = seal(account_id)
    conn.account_name = name or None
    conn.account_choices_enc = None
    conn.status = "connected"
    conn.connected_at = datetime.now(timezone.utc)
    await log_action(db, action="admin.ad_spend.reddit.account_chosen",
                     entity_id=current_entity.id, resource_type="ad_platform_connection",
                     details={"platform": REDDIT})
    await db.flush()
    return _status_out(conn)


@router.post("/ad-spend/reddit/sync", dependencies=[Depends(rate_limit_writes)])
async def reddit_sync_now(
    current_entity: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Run one Reddit spend sync now (the same job the scheduler runs every 6 hours).
    Answers its counts, or the error it hit."""
    require_admin(current_entity)
    out = await reddit.run_reddit_ads_sync(db, transport=HTTP_TRANSPORT)
    if out.get("status") == "not_configured":
        raise HTTPException(status_code=409, detail="Reddit Ads is not connected.")
    await db.commit()
    return {"status": out.get("status"), "rows": out.get("rows"),
            "imported": out.get("imported"), "skipped": out.get("skipped"),
            "first_day": out.get("first_day"), "last_day": out.get("last_day"),
            "error": out.get("error"), "credentials_from": out.get("credentials_from")}


@router.delete("/ad-spend/reddit", dependencies=[Depends(rate_limit_writes)])
async def reddit_disconnect(
    current_entity: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Disconnect: ask Reddit to revoke the refresh token (best effort) and delete the
    stored connection. Spend already imported stays. Env settings, if any, are
    untouched and become the sync's credentials again."""
    require_admin(current_entity)
    conn = await get_connection(db, REDDIT)
    if conn is None:
        return {"status": "not_connected", "revoked": False}
    revoked = False
    try:
        client_id, client_secret = unseal(conn.client_id_enc), unseal(conn.client_secret_enc)
        refresh = unseal(conn.refresh_token_enc)
        if refresh:
            async with _client() as client:
                revoked = await reddit.revoke(client, client_id, client_secret, refresh)
    except (ConnectionCryptoError, reddit.RedditAdsError):
        revoked = False
    await db.delete(conn)
    await log_action(db, action="admin.ad_spend.reddit.disconnected",
                     entity_id=current_entity.id, resource_type="ad_platform_connection",
                     details={"platform": REDDIT, "revoked": revoked})
    await db.flush()
    return {"status": "not_connected", "revoked": revoked}
