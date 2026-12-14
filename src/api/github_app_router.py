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
  3. POST /account/github-app/connect       -> {"state": <opaque>}: links every proven
     installation to the signed-in owner (who must be the one who started step 1)
  4. GET  /account/github-app/status        -> connected installations + their repos
  5. DELETE /account/github-app/{id}        -> disconnect (mark revoked)

All states are 32 random bytes, single use (GETDEL on the security Redis, which
never evicts), valid 10 minutes, and stored only as a hash in the key. The user
token is used for those GitHub calls and then revoked; it is never stored,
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
        resp = await client.get(
            f"{_GH_API}/user/installations",
            params={"per_page": 100, "page": page},
            headers=_gh_headers(token),
        )
        if resp.status_code != 200:
            logger.warning("GitHub App connect: /user/installations answered %s",
                           resp.status_code)
            raise ConnectRefusedError("github")
        data = _json(resp)
        items = data.get("installations") if isinstance(data, dict) else None
        if not isinstance(items, list):
            raise ConnectRefusedError("github")
        found.extend(i for i in items
                     if isinstance(i, dict) and str(i.get("id", "")).isdigit()
                     and _is_our_app(i))
        if len(items) < 100:
            break
    return found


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
    """The installation's User account is the authenticated GitHub user, by numeric
    id (a login can be renamed and then taken by someone else)."""
    if acct.get("id") is None or user.get("id") is None:
        return False
    return str(acct["id"]) == str(user["id"])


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


async def _new_start_state(entity: Entity, flow: str) -> str:
    """A fresh single-use state bound to ``entity``. 503 when it can't be stored."""
    if not _oauth_configured():
        raise HTTPException(status_code=503, detail="GitHub App not configured yet")
    state = secrets.token_urlsafe(32)
    try:
        await _put_state(_START_STATE_KEY, state,
                         {"entity_id": str(entity.id), "flow": flow})
    except Exception as exc:
        logger.warning("GitHub App connect: could not store the %s state (%s)",
                       flow, type(exc).__name__)
        raise HTTPException(status_code=503, detail="Try again in a moment") from exc
    return state


def _callback_url() -> str:
    return f"{settings.base_url.rstrip('/')}{CALLBACK_PATH}"


@router.get("/authorize-url")
async def authorize_url(
    entity: Entity = Depends(get_current_entity),
    _: None = Depends(rate_limit_reads),
):
    """GitHub's sign-in (OAuth) URL for connecting the App. Carries a fresh
    ``state`` bound to the signed-in account; GitHub sends it back to the callback
    whether or not the App is already installed, and the callback refuses any
    other. Quick when the person has authorized the App before."""
    state = await _new_start_state(entity, "authorize")
    query = urlencode({
        "client_id": settings.github_app_client_id,
        "state": state,
        "redirect_uri": _callback_url(),
    })
    return {"url": f"{_GH_AUTHORIZE_URL}?{query}"}


@router.get("/install-url")
async def install_url(
    entity: Entity = Depends(get_current_entity),
    _: None = Depends(rate_limit_reads),
):
    """The GitHub URL where the owner installs the App on their repos. Carries a
    fresh ``state`` bound to the signed-in account; if GitHub sends it back, the
    callback links the install at once, otherwise My Tools asks to Connect."""
    state = await _new_start_state(entity, "install")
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
    """The App's callback, for both GitHub's sign-in (from /authorize-url) and an
    install or configure (from /install-url or straight from GitHub).

    With a valid ``state``: exchanges ``code``, finds every installation the GitHub
    user controls, and sends the browser to My Tools with an opaque single-use
    state for /connect (or ``gh_setup=install_needed`` when none qualifies).
    Without one, nothing is linked: GitHub's install/configure return doesn't carry
    the state, and a stateless ``code`` proves nothing about who started it. My
    Tools then says the app is installed and Connect finishes through sign-in.
    ``installation_id`` and ``setup_action`` are never trusted as proof."""
    del installation_id  # never proof; GET /user/installations is the source
    started = await _take_state(_START_STATE_KEY, state)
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
    """Link the proven installations to the signed-in owner. Needs the state from
    the setup callback, which records the installations GitHub confirmed the user
    controls and which account started the connect; it works once, for that
    account only."""
    if not body.state:
        raise HTTPException(status_code=403, detail=RECONNECT_DETAIL)
    proof = await _take_state(_CONNECT_STATE_KEY, body.state.strip())
    if proof is None or proof.get("entity_id") != str(entity.id):
        raise HTTPException(status_code=403, detail=RECONNECT_DETAIL)
    proven = proof.get("installations")
    if not isinstance(proven, list) or not proven:
        raise HTTPException(status_code=403, detail=RECONNECT_DETAIL)
    if any(not isinstance(p, dict) or not str(p.get("installation_id") or "").isdigit()
           for p in proven):
        raise HTTPException(status_code=403, detail=RECONNECT_DETAIL)

    linked: list[GitHubAppInstallation] = []
    for p in proven:
        inst_id = str(p["installation_id"])
        row = (await db.execute(
            select(GitHubAppInstallation).where(
                GitHubAppInstallation.entity_id == entity.id,
                GitHubAppInstallation.installation_id == inst_id,
            )
        )).scalar_one_or_none()
        if row is None:
            row = GitHubAppInstallation(entity_id=entity.id, installation_id=inst_id)
            db.add(row)
        # A proven connect is the only thing that brings back a revoked row.
        row.revoked_at = None
        row.account_login = p.get("account_login")
        row.account_type = p.get("account_type")
        linked.append(row)
    await db.flush()
    for row in linked:
        await db.refresh(row)
    # Connecting grants access only — the owner claims each repo explicitly
    # (POST /claim-repo), which is when it's verified + scanned + listed.
    return {"installations": [_serialize(r) for r in linked]}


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
