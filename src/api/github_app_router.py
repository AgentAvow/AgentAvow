"""GitHub App connect flow — opt-in scoped access for scheduled PRIVATE-repo
scanning. The owner installs the AgentAvow App on their repos; GitHub mints
short-lived, auto-rotating installation tokens on demand, so no long-lived secret
is stored and the owner can revoke in GitHub anytime.

Flow:
  1. GET  /account/github-app/install-url  -> the github.com/apps/<slug>/installations/new
     URL with a fresh OAuth ``state`` bound server-side to the signed-in account
  2. (owner installs the App on GitHub; with "Request user authorization (OAuth)
     during installation" on, GitHub sends the browser to the callback URL with
     ``installation_id``, ``code`` and ``state``)
  3. GET  /account/github-app/setup         -> checks ``state``, exchanges ``code`` for
     a user token, and accepts the installation only if GET /user/installations
     lists it AND it is on the user's own account, or on an organization the user
     is an active admin of (GET /user/memberships/orgs/{org}). Then 302 to the
     frontend with ?gh_connect=<opaque>
  4. POST /account/github-app/connect       -> {"state": <opaque>}: links the proven
     installation to the signed-in owner (who must be the one who started step 1)
  5. GET  /account/github-app/status        -> connected installations + their repos
  6. DELETE /account/github-app/{id}        -> disconnect (mark revoked)

Both states are 32 random bytes, single use (GETDEL on the security Redis, which
never evicts), valid 10 minutes, and stored only as a hash in the key. The user
token is used for those two GitHub calls and then revoked; it is never stored,
logged or put in a URL, and neither is the ``code``. A raw installation id on
/connect is refused with 403.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import secrets
import time
import uuid
from urllib.parse import quote, urlencode

import httpx
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.api.deps import get_current_entity
from src.api.rate_limit import rate_limit_reads, rate_limit_writes
from src.config import settings
from src.database import get_db
from src.models import Entity, GitHubAppInstallation

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/account/github-app", tags=["account"])

STATE_TTL_SECONDS = 600
_INSTALL_STATE_KEY = "ag:github_app:install_state"
_CONNECT_STATE_KEY = "ag:github_app:connect_state"
_STATE_RE = re.compile(r"^[A-Za-z0-9_-]{20,128}$")
_MAX_INSTALLATION_PAGES = 10
_GH_API = "https://api.github.com"
_GH_TOKEN_URL = "https://github.com/login/oauth/access_token"
_TIMEOUT = 10.0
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
    if not state or not _STATE_RE.match(state):
        return None
    from src.redis_client import get_security_redis

    try:
        raw = await get_security_redis().getdel(_state_key(prefix, state))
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
    resp = await client.post(
        _GH_TOKEN_URL,
        data={
            "client_id": settings.github_app_client_id,
            "client_secret": settings.github_app_client_secret,
            "code": code,
        },
        headers={"Accept": "application/json"},
    )
    if resp.status_code != 200:
        logger.warning("GitHub App connect: code exchange answered %s", resp.status_code)
        return None
    data = _json(resp)
    token = data.get("access_token") if isinstance(data, dict) else None
    if not token or not isinstance(token, str):
        logger.warning("GitHub App connect: code exchange returned no token")
        return None
    return token


async def _user_installation(
    client: httpx.AsyncClient, token: str, installation_id: str,
) -> dict | None:
    """The installation from GET /user/installations whose id is
    ``installation_id``, i.e. one of this App's installations the GitHub user can
    access. None when it isn't listed."""
    for page in range(1, _MAX_INSTALLATION_PAGES + 1):
        resp = await client.get(
            f"{_GH_API}/user/installations",
            params={"per_page": 100, "page": page},
            headers=_gh_headers(token),
        )
        if resp.status_code != 200:
            logger.warning("GitHub App connect: /user/installations answered %s",
                           resp.status_code)
            return None
        data = _json(resp)
        items = data.get("installations") if isinstance(data, dict) else None
        if not isinstance(items, list):
            return None
        for item in items:
            if isinstance(item, dict) and str(item.get("id")) == installation_id:
                return item
        if len(items) < 100:
            return None
    return None


def _json(resp: httpx.Response):
    """The response body as JSON, or None when it isn't JSON."""
    try:
        return resp.json()
    except ValueError:
        return None


async def _github_user(client: httpx.AsyncClient, token: str) -> dict:
    resp = await client.get(f"{_GH_API}/user", headers=_gh_headers(token))
    data = _json(resp) if resp.status_code == 200 else None
    if not isinstance(data, dict):
        return {}
    return {"id": data.get("id"), "login": data.get("login")}


async def _is_active_org_admin(client: httpx.AsyncClient, token: str, org: str) -> bool:
    """True when the token's user is an active admin of ``org``."""
    resp = await client.get(f"{_GH_API}/user/memberships/orgs/{quote(org, safe='')}",
                            headers=_gh_headers(token))
    data = _json(resp) if resp.status_code == 200 else None
    if not isinstance(data, dict):
        return False
    return data.get("state") == "active" and data.get("role") == "admin"


def _same_account(acct: dict, user: dict) -> bool:
    """The installation's User account is the authenticated GitHub user."""
    if acct.get("id") is not None and user.get("id") is not None:
        return str(acct["id"]) == str(user["id"])
    a, u = acct.get("login"), user.get("login")
    return bool(a and u and str(a).lower() == str(u).lower())


async def _revoke_token(client: httpx.AsyncClient, token: str) -> None:
    """Best effort: revoke the user token now that the check is done."""
    try:
        await client.request(
            "DELETE",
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


async def prove_installation(code: str, installation_id: str) -> dict:
    """Exchange ``code`` and check the GitHub user controls ``installation_id``: it
    is this App's installation on their own User account, or on an Organization
    they are an active admin of. Returns what /connect needs (account + GitHub
    user), never the token. Raises ConnectRefusedError otherwise."""
    try:
        async with _client() as client:
            token = await _exchange_code(client, code)
            if token is None:
                raise ConnectRefusedError("github")
            try:
                inst = await _user_installation(client, token, installation_id)
                if inst is None:
                    raise ConnectRefusedError("no_access")
                acct = inst.get("account") if isinstance(inst.get("account"), dict) else {}
                user = await _github_user(client, token)
                if not user.get("login"):
                    raise ConnectRefusedError("github")
                acct_type, acct_login = acct.get("type"), acct.get("login")
                if acct_type == "User":
                    if not _same_account(acct, user):
                        raise ConnectRefusedError("no_access")
                elif acct_type == "Organization" and acct_login:
                    if not await _is_active_org_admin(client, token, str(acct_login)):
                        raise ConnectRefusedError("not_org_admin", org=str(acct_login))
                else:
                    raise ConnectRefusedError("no_access")
            finally:
                await _revoke_token(client, token)
    except httpx.HTTPError as exc:
        logger.warning("GitHub App connect: GitHub unreachable (%s)", type(exc).__name__)
        raise ConnectRefusedError("github") from None
    return {
        "installation_id": installation_id,
        "account_login": acct_login,
        "account_type": acct_type,
        "github_user_id": user.get("id"),
        "github_login": user.get("login"),
    }


async def _scan_installation_bg(installation_pk: uuid.UUID) -> None:
    """Best-effort: scan a freshly-connected installation in its own session so
    connecting immediately scans + verified-claims the owner's repos. Fire-and-
    forget — any failure is swallowed (a connect must never fail because the scan
    did). Runs after the response, so the installation row is already committed."""
    try:
        from src.database import async_session
        from src.jobs.app_scan import scan_installation

        async with async_session() as db:
            inst = await db.get(GitHubAppInstallation, installation_pk)
            if inst is None or inst.revoked_at is not None:
                return
            await scan_installation(db, inst)
            await db.commit()
    except Exception:
        logger.debug("connect auto-scan failed for %s", installation_pk, exc_info=True)


def _serialize(i: GitHubAppInstallation) -> dict:
    return {
        "id": str(i.id),
        "installation_id": i.installation_id,
        "account_login": i.account_login,
        "account_type": i.account_type,
        "created_at": i.created_at.isoformat() if i.created_at else None,
        "revoked": i.revoked_at is not None,
    }


async def _installation_repos(installation_id: str) -> list[dict]:
    """List the repos an installation can access (via a freshly-minted token)."""
    import httpx

    from src.github_auth import mint_installation_token

    token = await mint_installation_token(installation_id)
    async with httpx.AsyncClient(timeout=10.0) as client:
        resp = await client.get(
            "https://api.github.com/installation/repositories?per_page=100",
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {token}",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )
    if resp.status_code != 200:
        return []
    return [
        {"full_name": r["full_name"], "private": r.get("private", False)}
        for r in resp.json().get("repositories", [])
    ]


@router.get("/install-url")
async def install_url(
    entity: Entity = Depends(get_current_entity),
    _: None = Depends(rate_limit_reads),
):
    """The GitHub URL where the owner installs the App on their repos. Carries a
    fresh ``state`` bound to the signed-in account; the callback refuses any other."""
    if not _oauth_configured():
        raise HTTPException(status_code=503, detail="GitHub App not configured yet")
    state = secrets.token_urlsafe(32)
    try:
        await _put_state(_INSTALL_STATE_KEY, state, {"entity_id": str(entity.id)})
    except Exception as exc:
        logger.warning("GitHub App connect: could not store the install state (%s)",
                       type(exc).__name__)
        raise HTTPException(status_code=503, detail="Try again in a moment") from exc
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
):
    """GitHub's callback after an install (with user authorization during
    installation on). Checks the ``state`` from /install-url, then confirms the
    GitHub user who installed can access ``installation_id``. Only then does it
    send the browser to My Tools, with an opaque single-use state for /connect."""
    if setup_action == "request":
        # An org member asked an owner to install; there is nothing to connect yet.
        await _take_state(_INSTALL_STATE_KEY, state)
        return _to_tools(gh_setup="request")
    started = await _take_state(_INSTALL_STATE_KEY, state)
    if started is None:
        return _to_tools(gh_setup="error", gh_reason="start_over")
    inst_id = (installation_id or "").strip()
    if not inst_id.isdigit():
        return _to_tools(gh_setup="error")
    if not code or not _oauth_configured():
        return _to_tools(gh_setup="error", gh_reason="authorize")
    try:
        proof = await prove_installation(code, inst_id)
    except ConnectRefusedError as refused:
        params = {"gh_setup": "error", "gh_reason": refused.reason}
        if refused.org:
            params["gh_org"] = refused.org
        return _to_tools(**params)
    connect_state = secrets.token_urlsafe(32)
    try:
        await _put_state(_CONNECT_STATE_KEY, connect_state,
                         {**proof, "entity_id": started["entity_id"]})
    except Exception:
        logger.warning("GitHub App connect: could not store the connect state")
        return _to_tools(gh_setup="error", gh_reason="start_over")
    action = setup_action if setup_action in ("install", "update") else "install"
    return _to_tools(gh_connect=connect_state, gh_setup=action)


class ConnectRequest(BaseModel):
    # The opaque state the setup callback handed to My Tools.
    state: str | None = Field(None, max_length=256)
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
    """Link an installation to the signed-in owner. Needs the state from the setup
    callback, which records that GitHub confirmed the installer can access it and
    which account started the install; it works once, for that account only."""
    if not body.state:
        raise HTTPException(status_code=403, detail=RECONNECT_DETAIL)
    proof = await _take_state(_CONNECT_STATE_KEY, body.state.strip())
    if proof is None or proof.get("entity_id") != str(entity.id):
        raise HTTPException(status_code=403, detail=RECONNECT_DETAIL)
    inst_id = str(proof.get("installation_id") or "")
    if not inst_id.isdigit():
        raise HTTPException(status_code=403, detail=RECONNECT_DETAIL)
    acct = {"login": proof.get("account_login"), "type": proof.get("account_type")}

    existing = (await db.execute(
        select(GitHubAppInstallation).where(
            GitHubAppInstallation.entity_id == entity.id,
            GitHubAppInstallation.installation_id == inst_id,
        )
    )).scalar_one_or_none()
    if existing is not None:
        existing.revoked_at = None
        existing.account_login = acct.get("login")
        existing.account_type = acct.get("type")
        await db.flush()
        await db.refresh(existing)
        # Connecting grants access only — the owner claims each repo explicitly
        # (POST /claim-repo), which is when it's verified + scanned + listed.
        return _serialize(existing)

    inst = GitHubAppInstallation(
        entity_id=entity.id,
        installation_id=inst_id,
        account_login=acct.get("login"),
        account_type=acct.get("type"),
    )
    db.add(inst)
    await db.flush()
    await db.refresh(inst)
    return _serialize(inst)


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
):
    """Claim ONE repo the owner reaches through a connected App installation. The
    install proves ownership, so we verify-claim it immediately (fast → shows in
    'Your repos' now) and scan it in the background (result populates shortly)."""
    from src.jobs.app_scan import _ensure_verified_claim

    owner, repo = body.owner.strip(), body.repo.strip()
    full_name = f"{owner}/{repo}"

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
        hit = next((r for r in repos if (r or {}).get("full_name") == full_name), None)
        if hit is not None:
            match = i
            is_private = bool(hit.get("private", False))
            break
    if match is None:
        raise HTTPException(status_code=404, detail="No connected installation can reach that repo")

    await _ensure_verified_claim(db, entity.id, owner, repo, full_name, is_private=is_private)
    # Commit NOW so the repo_claims row lock releases immediately. Otherwise the
    # request transaction stays open (idle-in-transaction) for the whole slow
    # background scan, blocking every other claim write (they pile up on the lock).
    await db.commit()
    # Scan ONLY this repo in the background — never the whole installation.
    background.add_task(_scan_one_repo_bg, match.installation_id, entity.id, owner, repo)
    return {"claimed": True, "full_name": full_name}


async def _scan_one_repo_bg(installation_id: str, entity_id, owner: str, repo: str) -> None:
    """Best-effort background scan of a single just-claimed repo (own session)."""
    try:
        from src.database import async_session
        from src.jobs.app_scan import scan_one_repo

        async with async_session() as db:
            await scan_one_repo(db, installation_id, entity_id, owner, repo)
            await db.commit()
    except Exception:
        logger.debug("claim scan failed for %s/%s", owner, repo, exc_info=True)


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
            await db.execute(sa_delete(PrivateScanResult).where(
                PrivateScanResult.entity_id == entity.id,
                PrivateScanResult.owner == owner,
                PrivateScanResult.repo == repo,
            ))
            await db.execute(sa_delete(RepoClaim).where(
                RepoClaim.entity_id == entity.id,
                RepoClaim.owner == owner,
                RepoClaim.repo == repo,
            ))
    except Exception:
        logger.debug(
            "disconnect cleanup skipped for %s (token unavailable)",
            inst.installation_id, exc_info=True,
        )

    inst.revoked_at = safunc.now()
    await db.flush()
