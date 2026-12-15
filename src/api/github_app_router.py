"""GitHub App connect flow — opt-in scoped access for scheduled PRIVATE-repo
scanning. The owner installs the AgentAvow App on their repos; GitHub mints
short-lived, auto-rotating installation tokens on demand, so no long-lived secret
is stored and the owner can revoke in GitHub anytime.

Flow:
  1. GET  /account/github-app/authorize-url -> GitHub's OAuth sign-in URL
     (github.com/login/oauth/authorize) with a fresh ``state`` bound server-side to
     the signed-in account. GitHub always sends that ``state`` back, also when the
     App is already installed (its install/configure return does not).
     GET  /account/github-app/install-url   -> github.com/apps/<slug>/installations/new,
     for when the App isn't installed yet (also carries a bound ``state``).
  2. GET  /account/github-app/setup         -> the App's single callback URL.
     With a valid ``state`` and a ``code``: exchanges the code for a user token,
     lists GET /user/installations (paginated, this App only) and keeps each
     installation on the user's own account (numeric id) or on an organization the
     user is an active admin of (GET /user/memberships/orgs/{org}). Then 302 to My
     Tools with ?gh_connect=<opaque>, or ?gh_setup=install_needed when none qualify.
     Without a valid ``state`` (a fresh install or a configure coming back from
     GitHub) nothing is linked: a stateless ``code`` is never proof of who started
     it. 302 to My Tools with ?gh_setup=installed, whose Connect button runs step 1.
  3. POST /account/github-app/connect-options -> {"state": <opaque>}: the proven
     installations, which My Tools shows as a checklist (doesn't use up the state)
     POST /account/github-app/connect       -> {"state": <opaque>, "installation_ids":
     [...]}: links the picked installations, each of which must be in the proven
     set, to the signed-in owner (who must be the one who started step 1)
  4. GET  /account/github-app/status        -> connected installations + their repos
  5. DELETE /account/github-app/{id}        -> disconnect (mark revoked)

All states are 32 random bytes, single use (GETDEL on the security Redis, which
never evicts), valid 10 minutes, and stored only as a hash in the key. A start
state is also bound to the browser that asked for it by an HttpOnly, SameSite=Lax
cookie holding a nonce whose hash is stored with the state; a state that comes
back without that cookie counts as no state. Bodies read from GitHub during a
connect are capped at MAX_GH_BODY_BYTES. The user
token is used for those GitHub calls and then revoked; it is never stored,
logged or put in a URL, and neither is the ``code``. A raw installation id on
/connect is refused with 403.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
import secrets
import time
import uuid
from typing import Annotated
from urllib.parse import quote, urlencode

import httpx
from fastapi import APIRouter, BackgroundTasks, Cookie, Depends, HTTPException, Query, Response
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.api.deps import get_current_entity
from src.api.rate_limit import rate_limit_reads, rate_limit_scans, rate_limit_writes
from src.config import settings
from src.database import get_db
from src.models import Entity, GitHubAppInstallation, RepoClaim

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/account/github-app", tags=["account"])

STATE_TTL_SECONDS = 600
# Both /authorize-url and /install-url states live here (the record's "flow" tells
# them apart); the key name predates /authorize-url, so in-flight states survive.
_START_STATE_KEY = "ag:github_app:install_state"
_CONNECT_STATE_KEY = "ag:github_app:connect_state"
_STATE_RE = re.compile(r"^[A-Za-z0-9_-]{20,128}$")
_MAX_INSTALLATION_PAGES = 10
_GH_API = "https://api.github.com"
_GH_TOKEN_URL = "https://github.com/login/oauth/access_token"
_GH_AUTHORIZE_URL = "https://github.com/login/oauth/authorize"
CALLBACK_PATH = "/api/v1/account/github-app/setup"
# The start state is also bound to the browser that asked for it: a random nonce in
# an HttpOnly cookie, whose hash is stored with the state. A state that comes back
# without the matching cookie is treated as no state at all.
BROWSER_COOKIE = "ag_gh_app_start"
_COOKIE_PATH = "/api/v1/account/github-app"
# Bodies read from GitHub during a connect are capped; a larger one is a refusal.
MAX_GH_BODY_BYTES = 1_000_000
_TIMEOUT = 10.0
# The most one background scan of a just-claimed (or retried) repo may take.
BACKGROUND_SCAN_TIMEOUT_SECONDS = 300
RECONNECT_DETAIL = (
    "Reconnect through GitHub: start from My Tools so GitHub can confirm you can "
    "access this installation."
)
# Tests swap this for an httpx.MockTransport; production uses the real network.
HTTP_TRANSPORT: httpx.AsyncBaseTransport | None = None


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=_TIMEOUT, transport=HTTP_TRANSPORT,
                             follow_redirects=False)


def _now() -> float:
    return time.time()


def _oauth_configured() -> bool:
    return bool(settings.github_app_slug and settings.github_app_client_id
                and settings.github_app_client_secret)


def _state_key(prefix: str, state: str) -> str:
    return f"{prefix}:{hashlib.sha256(state.encode('ascii')).hexdigest()[:40]}"


async def _put_state(prefix: str, state: str, data: dict) -> None:
    """Store ``data`` under ``state`` on the security Redis for STATE_TTL_SECONDS.
    Raises when Redis can't be written (callers fail closed)."""
    from src.redis_client import get_security_redis

    value = json.dumps({**data, "exp": int(_now()) + STATE_TTL_SECONDS})
    await get_security_redis().set(_state_key(prefix, state), value, ex=STATE_TTL_SECONDS)


async def _take_state(prefix: str, state: str | None) -> dict | None:
    """The record stored under ``state``, consuming it (single use). None when the
    state is malformed, unknown, already used, expired, or Redis can't be read."""
    return await _read_state(prefix, state, consume=True)


async def _peek_state(prefix: str, state: str | None) -> dict | None:
    """Like _take_state, but leaves the record in place."""
    return await _read_state(prefix, state, consume=False)


async def _read_state(prefix: str, state: str | None, *, consume: bool) -> dict | None:
    if not state or not _STATE_RE.match(state):
        return None
    from src.redis_client import get_security_redis

    try:
        r = get_security_redis()
        key = _state_key(prefix, state)
        raw = await (r.getdel(key) if consume else r.get(key))
    except Exception:
        logger.warning("GitHub App connect: could not read a state from Redis.")
        return None
    if raw is None:
        return None
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", "replace")
    try:
        data = json.loads(raw)
        if int(data["exp"]) < int(_now()):
            return None
        return data
    except (ValueError, KeyError, TypeError):
        return None


def _gh_headers(token: str) -> dict:
    return {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
    }


async def _exchange_code(client: httpx.AsyncClient, code: str) -> str | None:
    """Trade the install-time OAuth ``code`` for a user-to-server token. None on any
    failure. Only the status code is ever logged."""
    status, data = await _gh_call(
        client, "POST", _GH_TOKEN_URL,
        data={
            "client_id": settings.github_app_client_id,
            "client_secret": settings.github_app_client_secret,
            "code": code,
        },
        headers={"Accept": "application/json"},
    )
    if status != 200:
        logger.warning("GitHub App connect: code exchange answered %s", status)
        return None
    token =data.get("access_token") if isinstance(data, dict) else None
    if not token or not isinstance(token, str):
        logger.warning("GitHub App connect: code exchange returned no token")
        return None
    return token


def _is_our_app(item: dict) -> bool:
    """GET /user/installations already lists only this App's installations for a
    token this App issued; check the app id / slug anyway when GitHub sends them."""
    app_id, slug = item.get("app_id"), item.get("app_slug")
    if app_id is not None and settings.github_app_id:
        return str(app_id) == str(settings.github_app_id)
    if slug and settings.github_app_slug:
        return str(slug).lower() == str(settings.github_app_slug).lower()
    return True


async def _user_installations(client: httpx.AsyncClient, token: str) -> list[dict]:
    """Every installation of this App the GitHub user can access, from GET
    /user/installations (all pages, up to _MAX_INSTALLATION_PAGES). Raises
    ConnectRefusedError("github") when GitHub doesn't answer as expected."""
    found: list[dict] = []
    for page in range(1, _MAX_INSTALLATION_PAGES + 1):
        status, data = await _gh_call(
            client, "GET", f"{_GH_API}/user/installations",
            params={"per_page": 100, "page": page},
            headers=_gh_headers(token),
        )
        if status != 200:
            logger.warning("GitHub App connect: /user/installations answered %s", status)
            raise ConnectRefusedError("github")
        items =data.get("installations") if isinstance(data, dict) else None
        if not isinstance(items, list):
            raise ConnectRefusedError("github")
        found.extend(i for i in items
                     if isinstance(i, dict) and str(i.get("id", "")).isdigit()
                     and _is_our_app(i))
        if len(items) < 100:
            break
    return found


async def _gh_call(client: httpx.AsyncClient, method: str, url: str, **kwargs):
    """(status, JSON body or None) for one GitHub call, reading at most
    MAX_GH_BODY_BYTES of the body. A larger body raises ConnectRefusedError."""
    async with client.stream(method, url, **kwargs) as resp:
        declared = resp.headers.get("content-length", "")
        if declared.isdigit() and int(declared) > MAX_GH_BODY_BYTES:
            logger.warning("GitHub App connect: GitHub answer too large")
            raise ConnectRefusedError("github")
        body = bytearray()
        async for chunk in resp.aiter_bytes():
            body.extend(chunk)
            if len(body) > MAX_GH_BODY_BYTES:
                logger.warning("GitHub App connect: GitHub answer too large")
                raise ConnectRefusedError("github")
        status = resp.status_code
    try:
        return status, json.loads(bytes(body))
    except ValueError:
        return status, None


async def _github_user(client: httpx.AsyncClient, token: str) -> dict:
    status, data = await _gh_call(client, "GET", f"{_GH_API}/user",
                                  headers=_gh_headers(token))
    if status != 200 or not isinstance(data, dict):
        return {}
    return {"id": data.get("id"), "login": data.get("login")}


async def _is_active_org_admin(client: httpx.AsyncClient, token: str, org: str) -> bool:
    """True when the token's user is an active admin of ``org``. Any other answer
    (403 without the Members permission, 404 for a non-member) is False."""
    status, data = await _gh_call(
        client, "GET", f"{_GH_API}/user/memberships/orgs/{quote(org, safe='')}",
        headers=_gh_headers(token))
    if status != 200 or not isinstance(data, dict):
        return False
    return data.get("state") == "active" and data.get("role") == "admin"


def _same_account(acct: dict, user: dict) -> bool:
    """The installation's User account is the authenticated GitHub user, by numeric
    id (a login can be renamed and then taken by someone else)."""
    if acct.get("id") is None or user.get("id") is None:
        return False
    return str(acct["id"]) == str(user["id"])


async def _revoke_token(client: httpx.AsyncClient, token: str) -> None:
    """Best effort: revoke the user token now that the check is done."""
    try:
        await _gh_call(
            client, "DELETE",
            f"{_GH_API}/applications/{settings.github_app_client_id}/token",
            auth=(settings.github_app_client_id or "", settings.github_app_client_secret or ""),
            json={"access_token": token},
            headers={"Accept": "application/vnd.github+json",
                     "X-GitHub-Api-Version": "2022-11-28"},
        )
    except Exception:
        logger.debug("GitHub App connect: user token revoke failed")


class ConnectRefusedError(Exception):
    """The installation can't be linked; ``reason`` goes back to My Tools."""

    def __init__(self, reason: str, org: str | None = None):
        super().__init__(reason)
        self.reason = reason
        self.org = org


async def prove_installations(code: str) -> dict:
    """Exchange ``code`` for a user token and find every installation of this App
    the GitHub user controls: one on their own User account (same numeric id), or
    on an Organization they are an active admin of. A plain org member is refused.

    Returns what /connect needs, never the token: ``installations`` (possibly
    empty), the GitHub user, and ``refused_org``, an org whose install was skipped
    because the user isn't an admin there (for the message on My Tools). The token
    is revoked whatever the outcome. Raises ConnectRefusedError("github") when the
    exchange or a GitHub call fails."""
    proven: list[dict] = []
    refused_org: str | None = None
    try:
        async with _client() as client:
            token = await _exchange_code(client, code)
            if token is None:
                raise ConnectRefusedError("github")
            try:
                user = await _github_user(client, token)
                if user.get("id") is None or not user.get("login"):
                    raise ConnectRefusedError("github")
                seen: set[str] = set()
                for inst in await _user_installations(client, token):
                    if str(inst["id"]) in seen:
                        continue
                    seen.add(str(inst["id"]))
                    acct =inst.get("account") if isinstance(inst.get("account"), dict) else {}
                    acct_type, acct_login = acct.get("type"), acct.get("login")
                    if acct_type == "User":
                        ok = _same_account(acct, user)
                    elif acct_type == "Organization" and acct_login:
                        ok = await _is_active_org_admin(client, token, str(acct_login))
                        if not ok and refused_org is None:
                            refused_org = str(acct_login)
                    else:
                        ok = False
                    if ok:
                        proven.append({
                            "installation_id": str(inst["id"]),
                            "account_login": acct_login,
                            "account_type": acct_type,
                        })
            finally:
                await _revoke_token(client, token)
    except httpx.HTTPError as exc:
        logger.warning("GitHub App connect: GitHub unreachable (%s)", type(exc).__name__)
        raise ConnectRefusedError("github") from None
    return {
        "installations": proven,
        "github_user_id": user.get("id"),
        "github_login": user.get("login"),
        "refused_org": refused_org,
    }


async def _scan_installation_bg(installation_pk: uuid.UUID) -> None:
    """Best-effort: scan a freshly-connected installation in its own session so
    connecting immediately scans + verified-claims the owner's repos. Fire-and-
    forget — any failure is swallowed (a connect must never fail because the scan
    did). Runs after the response, so the installation row is already committed."""
    try:
        from src.database import async_session
        from src.jobs.app_scan import list_claimed, scan_installation

        async with async_session() as db:
            inst = await db.get(GitHubAppInstallation, installation_pk)
            if inst is None or inst.revoked_at is not None:
                return
            summary = await scan_installation(db, inst)
            await db.commit()
        await list_claimed(summary)
    except Exception as exc:
        logger.warning("connect auto-scan failed for %s (%s)", installation_pk,
                       type(exc).__name__)


def _serialize(i: GitHubAppInstallation) -> dict:
    return {
        "id": str(i.id),
        "installation_id": i.installation_id,
        "account_login": i.account_login,
        "account_type": i.account_type,
        "created_at": i.created_at.isoformat() if i.created_at else None,
        "revoked": i.revoked_at is not None,
    }


_REPOS_PER_PAGE = 100
# 10 pages = 1,000 repos per installation; past that the list is cut short (logged).
_MAX_REPO_PAGES = 10


async def _installation_repos(installation_id: str) -> list[dict]:
    """List the repos an installation can access (via a freshly-minted token),
    following GitHub's pages up to ``_MAX_REPO_PAGES``. A page GitHub refuses ends
    the list there."""
    from src.github_auth import mint_installation_token

    token = await mint_installation_token(installation_id)
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    out: list[dict] = []
    async with _client() as client:
        for page in range(1, _MAX_REPO_PAGES + 1):
            resp = await client.get(
                "https://api.github.com/installation/repositories",
                params={"per_page": _REPOS_PER_PAGE, "page": page},
                headers=headers,
            )
            if resp.status_code != 200:
                break
            body = resp.json()
            batch = body.get("repositories", []) or []
            out.extend(
                {"full_name": r["full_name"], "private": r.get("private", False)}
                for r in batch
            )
            total = body.get("total_count")
            if len(batch) < _REPOS_PER_PAGE or (isinstance(total, int) and len(out) >= total):
                break
        else:
            logger.warning(
                "GitHub App installation %s: repo list stopped at the %d-page cap (%d repos)",
                installation_id, _MAX_REPO_PAGES, len(out),
            )
    return out


def _nonce_hash(nonce: str) -> str:
    return hashlib.sha256(nonce.encode("utf-8")).hexdigest()


async def _new_start_state(entity: Entity, flow: str, response: Response) -> str:
    """A fresh single-use state bound to ``entity`` and, through an HttpOnly
    cookie set on ``response``, to this browser. 503 when it can't be stored."""
    if not _oauth_configured():
        raise HTTPException(status_code=503, detail="GitHub App not configured yet")
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    try:
        await _put_state(_START_STATE_KEY, state, {
            "entity_id": str(entity.id), "flow": flow, "browser": _nonce_hash(nonce)})
    except Exception as exc:
        logger.warning("GitHub App connect: could not store the %s state (%s)",
                       flow, type(exc).__name__)
        raise HTTPException(status_code=503, detail="Try again in a moment") from exc
    response.set_cookie(
        BROWSER_COOKIE, nonce, max_age=STATE_TTL_SECONDS, path=_COOKIE_PATH,
        # Secure wherever the site is https (prod enforces it); a plain-http
        # staging or dev site couldn't set a Secure cookie at all.
        secure=settings.base_url.lower().startswith("https://"),
        httponly=True, samesite="lax",
    )
    return state


def _same_browser(started: dict, nonce: str | None) -> bool:
    """The browser that comes back holds the cookie set with this state."""
    expected = started.get("browser")
    if not nonce or not isinstance(expected, str):
        return False
    return secrets.compare_digest(_nonce_hash(nonce), expected)


def _callback_url() -> str:
    return f"{settings.base_url.rstrip('/')}{CALLBACK_PATH}"


@router.get("/authorize-url")
async def authorize_url(
    response: Response,
    entity: Entity = Depends(get_current_entity),
    _: None = Depends(rate_limit_reads),
):
    """GitHub's sign-in (OAuth) URL for connecting the App. Carries a fresh
    ``state`` bound to the signed-in account (and, by cookie, to this browser);
    GitHub sends it back to the callback whether or not the App is already
    installed, and the callback refuses any other. Quick when the person has
    authorized the App before."""
    state = await _new_start_state(entity, "authorize", response)
    query = urlencode({
        "client_id": settings.github_app_client_id,
        "state": state,
        "redirect_uri": _callback_url(),
    })
    return {"url": f"{_GH_AUTHORIZE_URL}?{query}"}


@router.get("/install-url")
async def install_url(
    response: Response,
    entity: Entity = Depends(get_current_entity),
    _: None = Depends(rate_limit_reads),
):
    """The GitHub URL where the owner installs the App on their repos. Carries a
    fresh ``state`` bound to the signed-in account and this browser; if GitHub
    sends it back, the callback goes on to the connect step at once, otherwise My
    Tools asks to Connect."""
    state = await _new_start_state(entity, "install", response)
    query = urlencode({"state": state})
    return {"url": f"https://github.com/apps/{settings.github_app_slug}/installations/new?{query}"}


def _to_tools(**params: str) -> RedirectResponse:
    # The live (cutover) site serves the rebrand at root, so the My Tools page is
    # /tools — NOT /rebrand/tools (which falls through to the homepage catch-all,
    # where the connect handler isn't mounted → the connect state is dropped).
    base = settings.base_url.rstrip("/")
    return RedirectResponse(
        url=f"{base}/tools?{urlencode(params)}", status_code=302,
        headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"},
    )


@router.get("/setup")
async def setup_callback(
    installation_id: str | None = Query(None, max_length=32),
    setup_action: str | None = Query(None, max_length=32),
    code: str | None = Query(None, max_length=256),
    state: str | None = Query(None, max_length=256),
    browser: str | None = Cookie(None, alias=BROWSER_COOKIE, max_length=128),
):
    """The App's callback, for both GitHub's sign-in (from /authorize-url) and an
    install or configure (from /install-url or straight from GitHub).

    With a valid ``state``, coming back to the browser it was issued to (the
    cookie): exchanges ``code``, finds every installation the GitHub user
    controls, and sends the browser to My Tools with an opaque single-use state
    for choosing which to connect (or ``gh_setup=install_needed`` when none
    qualifies). Without one, nothing is linked: GitHub's install/configure return
    doesn't carry the state, and a stateless ``code`` proves nothing about who
    started it. My Tools then says the app is installed and Connect finishes
    through sign-in. ``installation_id`` and ``setup_action`` are never trusted
    as proof. The browser cookie is cleared whatever the outcome."""
    del installation_id  # never proof; GET /user/installations is the source
    resp = await _setup(setup_action, code, state, browser)
    resp.delete_cookie(BROWSER_COOKIE, path=_COOKIE_PATH,
                       secure=settings.base_url.lower().startswith("https://"),
                       httponly=True, samesite="lax")
    return resp


async def _setup(setup_action: str | None, code: str | None, state: str | None,
                 browser: str | None) -> RedirectResponse:
    started = await _take_state(_START_STATE_KEY, state)
    if started is not None and not _same_browser(started, browser):
        # Someone else's state, or a link opened in another browser: no proof.
        started = None
    if setup_action == "request":
        # An org member asked an owner to install; there is nothing to connect yet.
        return _to_tools(gh_setup="request")
    if started is None:
        return _to_tools(gh_setup="installed")
    if not code or not _oauth_configured():
        return _to_tools(gh_setup="error", gh_reason="authorize")
    try:
        proof = await prove_installations(code)
    except ConnectRefusedError as refused:
        return _to_tools(gh_setup="error", gh_reason=refused.reason)
    if not proof["installations"]:
        params = {"gh_setup": "install_needed"}
        if proof.get("refused_org"):
            params["gh_org"] = proof["refused_org"]
        return _to_tools(**params)
    connect_state = secrets.token_urlsafe(32)
    record = {k: proof[k] for k in ("installations", "github_user_id", "github_login")}
    try:
        await _put_state(_CONNECT_STATE_KEY, connect_state,
                         {**record, "entity_id": started["entity_id"]})
    except Exception:
        logger.warning("GitHub App connect: could not store the connect state")
        return _to_tools(gh_setup="error", gh_reason="start_over")
    return _to_tools(gh_connect=connect_state, gh_setup="connect")


def _proven(proof: dict | None, entity: Entity) -> list[dict]:
    """The installations a connect record proves, for ``entity`` only. 403
    otherwise."""
    if proof is None or proof.get("entity_id") != str(entity.id):
        raise HTTPException(status_code=403, detail=RECONNECT_DETAIL)
    proven = proof.get("installations")
    if not isinstance(proven, list) or not proven:
        raise HTTPException(status_code=403, detail=RECONNECT_DETAIL)
    if any(not isinstance(p, dict) or not str(p.get("installation_id") or "").isdigit()
           for p in proven):
        raise HTTPException(status_code=403, detail=RECONNECT_DETAIL)
    return proven


class ConnectOptionsRequest(BaseModel):
    # The opaque state the setup callback handed to My Tools.
    state: str = Field(..., max_length=256)


@router.post("/connect-options")
async def connect_options(
    body: ConnectOptionsRequest,
    entity: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
    _: None = Depends(rate_limit_reads),
):
    """The installations GitHub confirmed the signed-in owner controls, for My
    Tools to list as a checklist. Doesn't use up the state; /connect does.
    ``checked`` is the suggested default: every box starts ticked, since a row
    this account disconnected can't be told apart from one the 12-14 reconnect
    migration revoked; the owner's pick on /connect is what counts."""
    proven = _proven(await _peek_state(_CONNECT_STATE_KEY, body.state.strip()), entity)
    rows = {r.installation_id: r for r in (await db.execute(
        select(GitHubAppInstallation).where(
            GitHubAppInstallation.entity_id == entity.id,
            GitHubAppInstallation.installation_id.in_(
                [str(p["installation_id"]) for p in proven]),
        )
    )).scalars().all()}
    out = []
    for p in proven:
        row = rows.get(str(p["installation_id"]))
        out.append({
            "installation_id": str(p["installation_id"]),
            "account_login": p.get("account_login"),
            "account_type": p.get("account_type"),
            "connected": row is not None and row.revoked_at is None,
            "checked": True,
        })
    return {"installations": out}


class ConnectRequest(BaseModel):
    # The opaque state the setup callback handed to My Tools.
    state: str | None = Field(None, max_length=256)
    # The installations the owner ticked; each must be one the state proves.
    installation_ids: list[Annotated[str, Field(max_length=32)]] | None = Field(
        None, max_length=100)
    # Accepted only to answer older clients with a clear 403: a bare installation
    # id is not proof that the caller can access it.
    installation_id: str | None = Field(None, max_length=32)


@router.post("/connect", status_code=201)
async def connect(
    body: ConnectRequest,
    background: BackgroundTasks,
    entity: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
    _: None = Depends(rate_limit_writes),
):
    """Link the installations the owner picked. Needs the state from the setup
    callback, which records the installations GitHub confirmed the user controls
    and which account started the connect; it works once, for that account only.
    Every picked id must be in that proven set, or nothing is linked."""
    if not body.state or body.installation_id is not None:
        # No state, or an older client naming a bare installation id.
        raise HTTPException(status_code=403, detail=RECONNECT_DETAIL)
    if not body.installation_ids:
        raise HTTPException(status_code=400,
                            detail="Choose which GitHub accounts to connect.")
    proven = _proven(await _take_state(_CONNECT_STATE_KEY, body.state.strip()), entity)
    by_id = {str(p["installation_id"]): p for p in proven}
    picked = list(dict.fromkeys(i.strip() for i in body.installation_ids))
    if any(i not in by_id for i in picked):
        raise HTTPException(status_code=403, detail=RECONNECT_DETAIL)

    linked: list[GitHubAppInstallation] = []
    for inst_id in picked:
        p = by_id[inst_id]
        row = (await db.execute(
            select(GitHubAppInstallation).where(
                GitHubAppInstallation.entity_id == entity.id,
                GitHubAppInstallation.installation_id == inst_id,
            )
        )).scalar_one_or_none()
        if row is None:
            row = GitHubAppInstallation(entity_id=entity.id, installation_id=inst_id)
            db.add(row)
        # A proven connect the owner picked is the only thing that brings back a
        # revoked row.
        row.revoked_at = None
        row.account_login = p.get("account_login")
        row.account_type = p.get("account_type")
        linked.append(row)
    await db.flush()
    for row in linked:
        await db.refresh(row)
    # Installing the App on a repo proves admin access to it, so connecting claims
    # every repo these installations cover (owner decision 12-15): claims the owner
    # already made that sit at pending (the reconnect migration reset them) are
    # verified again, and covered repos with no claim yet get a verified one. Public
    # ones are then listed in the catalog; a private repo's report stays private
    # until its owner makes it public.
    out = {"installations": [_serialize(r) for r in linked]}
    result = await _claim_installation_repos(db, entity.id, linked)
    out["reverified"] = result.reverified
    out["claimed"] = result.claimed
    if result.to_scan or result.to_list or result.claimed or result.reverified:
        # Commit first so the background scans and listings (own sessions) see the
        # verified claims, and the claim rows aren't held locked while they run (as
        # /claim-repo does).
        await db.commit()
        for inst_id, owner, repo in result.to_scan:
            background.add_task(_scan_one_repo_bg, inst_id, entity.id, owner, repo)
        for claim_id in result.to_list:
            background.add_task(_auto_list_bg, claim_id)
    return out


async def _auto_list_bg(claim_id: uuid.UUID) -> None:
    """List a just-claimed PUBLIC repo in the catalog (own session, best-effort).
    ``auto_list_claim`` re-reads the claim and never lists a private one."""
    from src.api.account_claims_router import auto_list_claim

    await auto_list_claim(claim_id)


class _ClaimedRepos:
    """What one pass of :func:`_claim_installation_repos` did."""

    def __init__(self) -> None:
        self.reverified: list[str] = []   # pending claims verified again
        self.claimed: list[str] = []      # covered repos claimed for the first time
        # (installation id, owner, repo) per newly verified PRIVATE repo with no
        # stored result yet, to scan now rather than wait for the daily re-scan.
        self.to_scan: list[tuple[str, str, str]] = []
        # Claim ids of newly verified PUBLIC repos, to list in the catalog.
        self.to_list: list[uuid.UUID] = []


async def _claim_installation_repos(
    db: AsyncSession, entity_id: uuid.UUID, installations: list[GitHubAppInstallation]
) -> _ClaimedRepos:
    """Claim, for ``entity_id``, the repos the just-linked installations cover (an
    installation's repo list is the proof, as on /claim-repo): verify the account's
    own PENDING github claims on them, and make a verified claim for each covered
    repo it has no claim on yet, up to ``_MAX_REPOS_PER_INSTALL`` of each
    installation's repos (the same cap as its scans; the daily re-scan claims the
    same ones). Never touches another account's claims or a verified one.
    Best-effort: a repo list GitHub won't give, or a claim that fails to update,
    just leaves those repos as they were; the connect itself never fails here."""
    from src.jobs.app_scan import _MAX_REPOS_PER_INSTALL, _ensure_verified_claim
    from src.models import PrivateScanResult

    out = _ClaimedRepos()
    # Lower-cased name -> status of every github/openclaw claim the account holds.
    # Plain values up front: a rolled-back savepoint must not leave us reading
    # expired ORM attributes on the next claim.
    held: dict[str, set[tuple[str, str]]] = {}
    for surface, owner, repo, status in (await db.execute(
        select(RepoClaim.surface, RepoClaim.owner, RepoClaim.repo, RepoClaim.status).where(
            RepoClaim.entity_id == entity_id,
            RepoClaim.surface.in_(("github", "openclaw")),
        )
    )).all():
        held.setdefault(f"{owner}/{repo}".lower(), set()).add((surface, status))
    # Repos whose claim the owner removed: never claimed again by themselves.
    from src.api.account_claims_router import opted_out

    removed = await opted_out(db, entity_id)

    # lower-cased full name -> (GitHub's spelling, private, installation id, new claim ok)
    reachable: dict[str, tuple[str, bool, str, bool]] = {}
    for inst in installations:
        try:
            repos = await _installation_repos(inst.installation_id)
        except Exception:
            logger.warning("connect auto-claim: repo list unavailable for an installation")
            continue
        for i, r in enumerate(repos):
            canonical = str((r or {}).get("full_name") or "")
            name = canonical.lower()
            if "/" in name and name not in reachable:
                reachable[name] = (canonical, bool(r.get("private", False)),
                                   inst.installation_id, i < _MAX_REPOS_PER_INSTALL)

    private_done: list[tuple[str, str, str]] = []
    for key, (full_name, is_private, inst_id, may_create) in reachable.items():
        mine = held.get(key, set())
        if ("github", "verified") in mine:
            continue
        if ("github", "pending") in mine:
            bucket = out.reverified
        elif not mine and may_create and key not in removed:
            bucket = out.claimed
        else:
            # Only a skill claim on these coordinates, past the cap, or a repo whose
            # claim the owner removed.
            continue
        # From here on the claim uses GitHub's spelling, which is the name its scan
        # result is stored under and the one My Tools matches it by.
        owner, repo = full_name.split("/", 1)
        try:
            # A savepoint per claim: one that fails rolls back alone.
            async with db.begin_nested():
                claim_id = await _ensure_verified_claim(
                    db, entity_id, owner, repo, full_name, is_private=is_private,
                    from_github=True)
        except Exception:
            logger.warning("connect auto-claim: a claim could not be verified; left as is",
                           exc_info=True)
            continue
        bucket.append(full_name)
        if is_private:
            private_done.append((inst_id, owner, repo))
        elif claim_id is not None:
            out.to_list.append(claim_id)
    if private_done:
        stored = {
            (o.lower(), r.lower()) for o, r in (await db.execute(
                select(PrivateScanResult.owner, PrivateScanResult.repo).where(
                    PrivateScanResult.entity_id == entity_id)
            )).all()
        }
        out.to_scan = [t for t in private_done if (t[1].lower(), t[2].lower()) not in stored]
    if out.reverified or out.claimed:
        logger.info("connect auto-claim: %d claim(s) verified again, %d new, "
                    "%d private scan(s) queued", len(out.reverified), len(out.claimed),
                    len(out.to_scan))
    return out


class ClaimRepoRequest(BaseModel):
    owner: str = Field(..., max_length=255)
    repo: str = Field(..., max_length=255)


@router.post("/claim-repo", status_code=201)
async def claim_repo(
    body: ClaimRepoRequest,
    background: BackgroundTasks,
    entity: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
    _: None = Depends(rate_limit_writes),
    # Every call (a claim or a Retry) starts a scan of up to 5 minutes: the scan
    # limit applies too.
    __: None = Depends(rate_limit_scans),
):
    """Claim ONE repo the owner reaches through a connected App installation. The
    install proves ownership, so we verify-claim it immediately (fast → shows in
    'Your repos' now) and scan it in the background (result populates shortly).
    Connecting and the daily re-scan claim covered repos by themselves; this is for
    one past the per-installation cap, or one added since. A public repo is listed
    in the catalog; a private one's report stays private.

    Also My Tools' Retry for a private repo whose scan didn't finish: on a claim
    that's already verified it proves access again and queues a fresh scan of just
    that repo. Names match GitHub's without regard to case; the claim takes
    GitHub's spelling."""
    from src.jobs.app_scan import _ensure_verified_claim

    owner, repo = body.owner.strip(), body.repo.strip()
    wanted = f"{owner}/{repo}".lower()

    # Find a live installation of the caller that can actually reach this repo.
    rows = (await db.execute(
        select(GitHubAppInstallation).where(
            GitHubAppInstallation.entity_id == entity.id,
            GitHubAppInstallation.revoked_at.is_(None),
        )
    )).scalars().all()
    match = None
    is_private = False
    for i in rows:
        try:
            repos = await _installation_repos(i.installation_id)
        except Exception:
            repos = []
        hit = next((r for r in repos
                    if str((r or {}).get("full_name") or "").lower() == wanted), None)
        if hit is not None:
            match = i
            is_private = bool(hit.get("private", False))
            break
    if match is None:
        raise HTTPException(status_code=404, detail="No connected installation can reach that repo")

    full_name = str(hit["full_name"])
    owner, repo = full_name.split("/", 1)
    # Claimed by hand: a removal the owner made before no longer holds, so the App's
    # automatic claiming covers this repo again.
    from src.api.account_claims_router import clear_optout

    await clear_optout(db, entity.id, full_name)
    claim_id = await _ensure_verified_claim(db, entity.id, owner, repo, full_name,
                                            is_private=is_private, from_github=True)
    # Commit NOW so the repo_claims row lock releases immediately. Otherwise the
    # request transaction stays open (idle-in-transaction) for the whole slow
    # background scan, blocking every other claim write (they pile up on the lock).
    await db.commit()
    # Scan ONLY this repo in the background — never the whole installation.
    background.add_task(_scan_one_repo_bg, match.installation_id, entity.id, owner, repo)
    if claim_id is not None and not is_private:
        # A public repo that just became claimed is listed in the catalog.
        background.add_task(_auto_list_bg, claim_id)
    return {"claimed": True, "full_name": full_name}


async def _scan_one_repo_bg(installation_id: str, entity_id, owner: str, repo: str) -> None:
    """Best-effort background scan of a single just-claimed repo (own session).
    Logs its start and finish, and any failure at WARNING (names only, never a
    token), so a scan that never lands shows up in the logs."""
    full_name = f"{owner}/{repo}"
    logger.info("scan_one_repo: starting background scan of %s", full_name)
    try:
        from src.database import async_session
        from src.jobs.app_scan import scan_one_repo

        async def _run() -> None:
            async with async_session() as db:
                await scan_one_repo(db, installation_id, entity_id, owner, repo)
                await db.commit()

        # A hard cap on the whole scan: one that stalls is cut off and logged, and
        # My Tools shows Retry once SCAN_STUCK_AFTER passes with no result.
        await asyncio.wait_for(_run(), timeout=BACKGROUND_SCAN_TIMEOUT_SECONDS)
    except TimeoutError:
        logger.warning("scan_one_repo: background scan of %s timed out after %ds",
                       full_name, BACKGROUND_SCAN_TIMEOUT_SECONDS)
        return
    except Exception as exc:
        logger.warning("scan_one_repo: background scan of %s failed (%s)",
                       full_name, type(exc).__name__)
        return
    logger.info("scan_one_repo: background scan of %s finished", full_name)


@router.get("/status")
async def status(
    entity: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
    _: None = Depends(rate_limit_reads),
):
    """The owner's connected installations + the repos each can scan."""
    rows = (await db.execute(
        select(GitHubAppInstallation)
        .where(
            GitHubAppInstallation.entity_id == entity.id,
            GitHubAppInstallation.revoked_at.is_(None),
        )
        .order_by(GitHubAppInstallation.created_at.desc())
    )).scalars().all()
    out = []
    for i in rows:
        info = _serialize(i)
        try:
            info["repos"] = await _installation_repos(i.installation_id)
        except Exception:
            info["repos"] = []
        out.append(info)
    return {
        "installations": out,
        "app_configured": bool(getattr(settings, "github_app_slug", None)),
    }


@router.delete("/{installation_pk}", status_code=204)
async def disconnect(
    installation_pk: uuid.UUID,
    entity: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
    _: None = Depends(rate_limit_writes),
):
    """Forget an installation locally (the owner should also uninstall in GitHub).
    Also removes the App-derived verified claims + stored private results for this
    installation's repos, so they drop out of 'Your repos' on disconnect."""
    from sqlalchemy import delete as sa_delete
    from sqlalchemy import func as safunc

    from src.api.account_claims_router import _private_result_where
    from src.models import PrivateScanResult, RepoClaim

    inst = await db.get(GitHubAppInstallation, installation_pk)
    if inst is None or inst.entity_id != entity.id:
        raise HTTPException(status_code=404, detail="Not found")

    # Best-effort cleanup: list the install's repos (token usually still valid at
    # disconnect) and drop their claims + private results under this owner. If the
    # token is already dead (uninstalled in GitHub first), just mark it revoked.
    try:
        repos = await _installation_repos(inst.installation_id)
        for r in repos:
            fn = (r or {}).get("full_name")
            if not fn or "/" not in fn:
                continue
            owner, repo = fn.split("/", 1)
            # In any case: a claim or result may be spelled differently from GitHub.
            await db.execute(sa_delete(PrivateScanResult).where(
                *_private_result_where(entity.id, owner, repo)))
            await db.execute(sa_delete(RepoClaim).where(
                RepoClaim.entity_id == entity.id,
                safunc.lower(RepoClaim.owner) == owner.lower(),
                safunc.lower(RepoClaim.repo) == repo.lower(),
            ))
    except Exception:
        logger.debug(
            "disconnect cleanup skipped for %s (token unavailable)",
            inst.installation_id, exc_info=True,
        )

    inst.revoked_at = safunc.now()
    await db.flush()
