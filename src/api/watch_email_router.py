""""Watch this tool" by email, no password (double opt-in); the click makes the account.

* ``POST /api/v1/public/watch-email`` {email, surface, owner, repo, digest} sends ONE
  confirm email. Nothing is stored yet: the request travels inside the confirm link's
  token, encrypted and authenticated with a server key (Fernet) and good for
  ``watch_email_confirm_ttl_hours``. So an address that never confirms is never kept,
  and never gets a second email.
* ``GET /api/v1/public/watch-email/confirm?token=`` only shows a page with a button
  (mail security scanners open links on their own); the button POSTs to the same path.
  The click proves the address, so it creates the account for it (or finds it; one
  account per verified email, src/api/account_matching.py), watches the tool from that
  account (src/api/account_watches.py, within the free limit), and signs the person in
  once, landing on their watch list. Watches made by email before accounts existed
  (``email_watches``) move into the account then too.
* ``GET /api/v1/public/watch-email/unsubscribe?token=`` (the footer link) likewise shows
  a page with a button. ``POST`` on the same path stops the watch (an old email watch,
  or an account watch by its ``unsubscribe_token``): the RFC 8058 one-click request a
  mail app sends from ``List-Unsubscribe`` / ``List-Unsubscribe-Post`` answers 200 JSON;
  the page's button (``?page=1``) lands on the tool's page with ``?watch=stopped``.
* A confirm link can't bring back a watch that was unsubscribed after the link was
  sent: unsubscribing keeps a keyed hash of (address, tool) in Redis, with the time,
  for as long as a confirm link lives (``_unsub_key``).

Watches made by email before accounts existed, not yet moved into an account, alert
from the same loop (``send_email_watch_alert``): email only, with the unsubscribe footer
and the sender's postal address (``settings.email_postal_address``). Account watches'
alert emails carry the same one-click unsubscribe (``account_watch_email_extras``).

Abuse: per-IP limits (hour and day) and a per-address limit on the shared rate
limiter, keyed on a keyed hash of the address, as POST /public/send-setup does. The
answer is the same whether or not the address already watches the tool.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import logging
import re
import time
from urllib.parse import quote

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from src.api.rate_limit import _get_client_ip, _limiter, _rate_limit_response
from src.config import settings
from src.database import get_db
from src.models import EmailWatch, ToolWatch

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/public", tags=["public"])

HOUR = 3600
DAY = 86400
# Fixed: nothing the caller typed goes in a subject line.
CONFIRM_SUBJECT = "Confirm your AgentAvow watch"
_PACKAGE_SURFACES = ("npm", "pypi", "crates", "huggingface", "docker")
# GitHub's own name rules (owner: letters, digits, hyphen, up to 39; repo: letters,
# digits, . _ -, up to 100), allowing . and _ in the owner as other GitHub paths here do.
_GH_OWNER = re.compile(r"^[A-Za-z0-9._-]{1,39}$")
_GH_REPO = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
# A package name never holds whitespace, control characters, quotes or angle brackets.
_PKG_BAD = re.compile(r"[\s\x00-\x1f\x7f<>\"'`]")


class WatchEmailRequest(BaseModel):
    email: EmailStr = Field(..., max_length=254)
    # The tool, as the result page and POST /watches name it: 'github' and 'openclaw'
    # owner/repo; a package surface with repo = the package name; 'mcp' with repo =
    # the endpoint URL. For packages and MCP the owner is ignored.
    surface: str = Field("github", max_length=16)
    owner: str = Field("", max_length=255)
    repo: str = Field(..., min_length=1, max_length=512)
    # "Also send me the monthly digest" (unticked by default).
    digest: bool = False


# --- the confirm token --------------------------------------------------------


def _fernet():
    from cryptography.fernet import Fernet

    raw = hashlib.sha256(("watch-email-confirm|" + settings.jwt_secret).encode()).digest()
    return Fernet(base64.urlsafe_b64encode(raw))


def make_confirm_token(email: str, surface: str, owner: str, repo: str, digest: bool) -> str:
    """The confirm link's token: the request itself, encrypted (the address never shows
    in a URL or a log) and timestamped. Read back by ``read_confirm_token``."""
    # v2: made under the form that says accounts get the digest unless turned off (no
    # tick box). A token without "v" came from the old form, where an unticked box
    # meant no digest.
    body = json.dumps({"e": email, "s": surface, "o": owner, "r": repo, "d": bool(digest),
                       "v": 2}, separators=(",", ":"))
    return _fernet().encrypt(body.encode()).decode()


def read_confirm_token(token: str) -> dict | None:
    """The request a confirm token carries, plus ``issued`` (its Unix time), or None
    when it is forged, damaged or older than ``watch_email_confirm_ttl_hours``."""
    from cryptography.fernet import InvalidToken

    f = _fernet()
    try:
        raw = f.decrypt((token or "").encode(), ttl=settings.watch_email_confirm_ttl_hours * HOUR)
        data = json.loads(raw)
        issued = f.extract_timestamp((token or "").encode())
    except (InvalidToken, ValueError, TypeError):
        return None
    if not isinstance(data, dict) or not all(
            isinstance(data.get(k), str) for k in ("e", "s", "o", "r")):
        return None
    data["issued"] = issued
    return data


def _unsub_key(email: str, surface: str, owner: str, repo: str) -> str:
    """Redis key marking an unsubscribe of (address, tool): a keyed hash, never the
    address."""
    norm = "|".join((email.strip().lower(), surface, owner, repo)).encode("utf-8")
    key = ("watch-email-unsub|" + settings.jwt_secret).encode("utf-8")
    return "watch_email:unsub:" + hmac.new(key, norm, hashlib.sha256).hexdigest()[:40]


async def _mark_unsubscribed(email: str, surface: str, owner: str, repo: str) -> None:
    """Remember the unsubscribe for as long as a confirm link sent before it could
    still work, so replaying that link doesn't bring the watch back."""
    try:
        from src.redis_client import get_security_redis
        ttl = settings.watch_email_confirm_ttl_hours * HOUR + HOUR
        await get_security_redis().set(_unsub_key(email, surface, owner, repo),
                                       str(int(time.time())), ex=ttl)
    except Exception:
        logger.warning("watch-email: could not record an unsubscribe", exc_info=True)


async def _unsubscribed_after(data: dict, surface: str, owner: str, repo: str) -> bool:
    """True when (address, tool) unsubscribed at or after the token was issued.
    Fails closed: if Redis can't answer, the confirm is refused for now.

    The marks live on the security Redis. Marks written to the main Redis before it
    split off are still read there while one could be live (they expire within
    watch_email_confirm_ttl_hours + 1 h of the switch); that second read can go after."""
    from src.redis_client import get_redis, get_security_redis, security_redis_is_separate
    key = _unsub_key(data["e"], surface, owner, repo)
    raw = await get_security_redis().get(key)
    if raw is None and security_redis_is_separate():
        raw = await get_redis().get(key)
    if raw is None:
        return False
    try:
        return int(raw) >= int(data.get("issued") or 0)
    except (TypeError, ValueError):
        return True


# --- the tool ------------------------------------------------------------------


def normalize_target(surface: str, owner: str, repo: str) -> tuple[str, str, str]:
    """The stored (surface, owner, repo) of a watch made by email: the same rules as
    POST /watches (supported surface, no credential in an MCP URL, one row per PyPI
    project), and for packages and MCP the owner is the surface, as the result pages
    send it. 400 when the tool can't be watched."""
    from src.api.watch_router import WATCH_SURFACES

    surface = (surface or "github").strip().lower()
    if surface not in WATCH_SURFACES:
        raise HTTPException(status_code=400, detail="This kind of tool can't be watched yet.")
    owner = (owner or "").strip().strip("/")
    repo = (repo or "").strip()
    if surface == "mcp":
        from src.ssrf import CredentialedURLError, mcp_endpoint_identity
        try:
            repo = mcp_endpoint_identity(repo)
        except CredentialedURLError:
            raise HTTPException(
                status_code=400,
                detail="endpoint path looks like a credential; remove it and retry",
            )
        except Exception:
            repo = ""
        if not repo.startswith(("https://", "http://")):
            raise HTTPException(status_code=400, detail="That isn't an MCP server address.")
        owner = "mcp"
    else:
        repo = repo.strip("/")
    if surface in _PACKAGE_SURFACES:
        owner = surface
    if not owner or not repo:
        raise HTTPException(status_code=400, detail="owner and repo are required")
    if surface in ("github", "openclaw"):
        if (not _GH_OWNER.match(owner) or not _GH_REPO.match(repo)
                or repo in (".", "..") or owner in (".", "..")):
            raise HTTPException(status_code=400, detail="That isn't a GitHub owner/repo.")
    elif surface in _PACKAGE_SURFACES and (_PKG_BAD.search(repo) or len(repo) > 214):
        raise HTTPException(status_code=400, detail="That isn't a package name.")
    from src.package_names import canonical_package_name
    return surface, owner, canonical_package_name(surface, repo)


def tool_label(surface: str, owner: str, repo: str) -> str:
    """How an email names the tool: owner/repo, "npm package x", or the MCP URL."""
    if surface in _PACKAGE_SURFACES:
        return f"{surface} package {repo}"
    if surface == "mcp":
        return repo
    return f"{owner}/{repo}"


def tool_page_url(surface: str, owner: str, repo: str) -> str:
    """The tool's result page on the site (absolute)."""
    from src.api.scan_catalog_router import page_path_for

    path = page_path_for(surface, repo, f"{owner}/{repo}",
                         endpoint_url=repo if surface == "mcp" else None)
    return settings.base_url.rstrip("/") + (path or "/check")


def _with_param(url: str, name: str, value: str) -> str:
    return url + ("&" if "?" in url else "?") + f"{name}={quote(value)}"


def unsubscribe_url(token: str) -> str:
    """The one-click unsubscribe link (API route, absolute)."""
    return (settings.base_url.rstrip("/") + settings.api_v1_prefix
            + "/public/watch-email/unsubscribe?token=" + quote(token, safe=""))


def unsubscribe_headers(token: str) -> dict[str, str]:
    """RFC 2369 / RFC 8058 headers: mail apps show their own Unsubscribe button and
    POST to the link with one click."""
    return {
        "List-Unsubscribe": f"<{unsubscribe_url(token)}>",
        "List-Unsubscribe-Post": "List-Unsubscribe=One-Click",
    }


# --- limits ----------------------------------------------------------------------


def address_key(email: str) -> str:
    """A keyed hash of the normalized address, for the per-address limit (never the
    address itself in Redis)."""
    norm = email.strip().lower().encode("utf-8")
    key = ("watch-email|" + settings.jwt_secret).encode("utf-8")
    return hmac.new(key, norm, hashlib.sha256).hexdigest()[:32]


async def _limit(key: str, limit: int, window: int) -> None:
    if not await _limiter.check(key, limit, window):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many requests. Try again later.",
            headers=_rate_limit_response(0, limit, window),
        )


def _enabled() -> None:
    if not settings.watch_email_enabled:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found")


# --- emails ----------------------------------------------------------------------


def render_confirm_email(tool: str, confirm_url: str, digest: bool) -> str:
    from src.email import _load_template, postal_address_line

    return _load_template(
        "watch_email_confirm.html",
        _raw={"postal_line": postal_address_line()},
        tool=tool,
        confirm_url=confirm_url,
        ttl_hours=str(settings.watch_email_confirm_ttl_hours),
        digest_line=(" You also asked for the monthly digest." if digest else ""),
        fallback=f"Confirm to start watching {tool}: {confirm_url}",
    )


async def watch_adoption(surface: str, owner: str, repo: str) -> dict | None:
    """The watched tool's adoption ``{count, unit, score_0_100}`` for its alert email,
    or None when it has none. The catalog's stored reading first (a database read;
    ``community_scans`` keys a tool the way ``tool_watches`` does), else the same live
    summary the badges read, with a short timeout. Fail-open: an email never waits on
    or fails over adoption.

    The stored read runs in its own short session, never the caller's: a failed
    statement would leave the caller's transaction aborted (the re-scan loop then
    can't write the watch's new baseline and re-alerts every pass), and the caller's
    transaction would sit idle through the live lookup."""
    import asyncio

    from src import database
    from src.models import CommunityScan

    try:
        async with database.async_session() as s:
            row = (await s.execute(
                select(CommunityScan.adoption_score, CommunityScan.adoption_count,
                       CommunityScan.adoption_unit)
                .where(CommunityScan.surface == surface, CommunityScan.owner == owner,
                       CommunityScan.repo == repo)
                .limit(1))).first()
        if row is not None and (row[1] or row[0]):
            return {"count": row[1], "unit": row[2], "score_0_100": row[0]}
    except Exception:
        logger.debug("stored adoption lookup failed for %s/%s", owner, repo)
    try:
        from src.api.public_scan_router import surface_adoption_summary

        score, count, unit = await asyncio.wait_for(
            surface_adoption_summary(surface, owner, repo), timeout=5.0)
        if count or score:
            return {"count": count, "unit": unit, "score_0_100": score}
    except Exception:
        logger.debug("live adoption lookup failed for %s/%s", owner, repo)
    return None


async def send_email_watch_alert(
    db: AsyncSession, w: ToolWatch, kind: str,
    old_score: int | None, new_score: int | None,
    decision: dict | None = None, old_decision: dict | None = None,
) -> bool:
    """Email one alert (``render_watch_notification`` ``kind``) to the address behind
    a watch made by email, with the one-click unsubscribe link and headers. False when
    the watch has no confirmed email watch (never sends to an unconfirmed address:
    there is no row for one). The adoption score beside the trust score is looked up
    here (``watch_adoption``)."""
    ew = await db.get(EmailWatch, w.email_watch_id) if w.email_watch_id else None
    if ew is None:
        return False
    from src.email import render_watch_notification, send_email, watch_email_footer

    surface = w.surface or "github"
    subj, body = render_watch_notification(
        kind, w.owner, w.repo, old_score, new_score,
        decision=decision, old_decision=old_decision,
        footer_html=watch_email_footer(
            tool_label(surface, w.owner, w.repo), unsubscribe_url(ew.unsubscribe_token)),
        page_url=tool_page_url(surface, w.owner, w.repo),
        adoption=await watch_adoption(surface, w.owner, w.repo),
    )
    return await send_email(ew.email, subj, body, private=True,
                            headers=unsubscribe_headers(ew.unsubscribe_token), kind="alert")


async def account_watch_email_extras(
    db: AsyncSession, w: ToolWatch,
) -> tuple[str, dict[str, str]]:
    """(footer_html, headers) for an account watch's alert email: the "Manage your
    watches" link plus the one-click unsubscribe link (no sign-in) and its RFC 8058
    headers."""
    from src.api.account_watches import ensure_unsubscribe_token
    from src.email import account_watch_email_footer

    token = await ensure_unsubscribe_token(db, w)
    surface = w.surface or "github"
    footer = account_watch_email_footer(
        tool_label(surface, w.owner, w.repo),
        settings.base_url.rstrip("/") + "/account",
        unsubscribe_url(token),
    )
    return footer, unsubscribe_headers(token)


# --- routes ------------------------------------------------------------------------


@router.post("/watch-email", status_code=status.HTTP_202_ACCEPTED)
async def watch_by_email(body: WatchEmailRequest, request: Request) -> dict:
    """Ask to watch a tool by email: sends one confirm email. No auth, nothing stored.

    202 once the email is handed over (the same answer whether or not the address
    already watches the tool), 400 for a tool that can't be watched, 422 for a bad
    address, 429 past a limit, 502 when the email couldn't be sent, 404 when off."""
    _enabled()
    surface, owner, repo = normalize_target(body.surface, body.owner, body.repo)

    ip = _get_client_ip(request)
    await _limit(f"watch_email:ip:h:{ip}", settings.watch_email_per_ip_per_hour, HOUR)
    await _limit(f"watch_email:ip:d:{ip}", settings.watch_email_per_ip_per_day, DAY)
    email = str(body.email).strip().lower()
    await _limit(f"watch_email:addr:{address_key(email)}",
                 settings.watch_email_per_address_per_day, DAY)

    token = make_confirm_token(email, surface, owner, repo, body.digest)
    confirm_url = (settings.base_url.rstrip("/") + settings.api_v1_prefix
                   + "/public/watch-email/confirm?token=" + quote(token, safe=""))
    tool = tool_label(surface, owner, repo)

    from src.email import send_email

    ok = await send_email(
        email, CONFIRM_SUBJECT, render_confirm_email(tool, confirm_url, body.digest),
        private=True, kind="confirm",
    )
    if not ok:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="We couldn't send the email just now. Try again in a minute.",
        )
    return {"status": "sent"}


_PAGE_STYLE = ("margin:0;background:#0a0e18;color:#c3ccdf;font-family:-apple-system,"
               "BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;")
_BUTTON_STYLE = ("display:inline-block;background:#2dd4bf;color:#06231f;border:0;"
                 "padding:13px 30px;border-radius:10px;font-weight:700;font-size:15px;"
                 "cursor:pointer;")


def _page(title: str, text: str, code: int = 200, *, tool: str = "",
          action: str = "", button: str = "") -> HTMLResponse:
    """A small page of our own: what a link says, and (``action``) one button that
    POSTs, so a link opened by a mail scanner changes nothing."""
    e = html.escape
    home = e(settings.base_url.rstrip("/") + "/", quote=True)
    tool_html = (f'<p style="color:#93a1c0;font-family:\'SF Mono\',Menlo,Consolas,monospace;'
                 f'font-size:13px;word-break:break-all;margin:0 0 16px;">{e(tool)}</p>'
                 if tool else "")
    form = (f'<form method="post" action="{e(action, quote=True)}" style="margin:0 0 28px;">'
            f'<button type="submit" style="{_BUTTON_STYLE}">{e(button)}</button></form>'
            if action else "")
    return HTMLResponse(
        status_code=code,
        headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"},
        content=(
            "<!DOCTYPE html><html><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            "<meta name=\"robots\" content=\"noindex\">"
            f"<title>{e(title)} · AgentAvow</title></head>"
            f"<body style=\"{_PAGE_STYLE}\">"
            "<main style=\"max-width:520px;margin:0 auto;padding:72px 24px;\">"
            f"<h1 style=\"color:#eef2fb;font-size:22px;margin:0 0 16px;\">{e(title)}</h1>"
            f"{tool_html}"
            f"<p style=\"font-size:15px;line-height:1.65;margin:0 0 24px;\">{e(text)}</p>"
            f"{form}"
            f"<a href=\"{home}\" style=\"color:#2dd4bf;text-decoration:none;font-weight:600;\">"
            "Go to AgentAvow &rarr;</a></main></body></html>"
        ),
    )


def _route(name: str, token: str, **extra: str) -> str:
    """A same-origin path to one of these routes (a form posts here; CSP form-action
    is 'self')."""
    q = "token=" + quote(token, safe="") + "".join(f"&{k}={quote(v)}" for k, v in extra.items())
    return f"{settings.api_v1_prefix}/public/watch-email/{name}?{q}"


def _expired_page() -> HTMLResponse:
    return _page(
        "This link has expired",
        "Confirm links work for a limited time. Open the tool's page on AgentAvow "
        "and enter your email again.", 400)


async def _read_target(token: str) -> tuple[dict, tuple[str, str, str]] | None:
    from src.sign_in_links import canonical_token_bytes

    if canonical_token_bytes(token) is None:
        return None
    data = read_confirm_token(token)
    if data is None:
        return None
    try:
        return data, normalize_target(data["s"], data["o"], data["r"])
    except HTTPException:
        return None


@router.get("/watch-email/confirm", response_class=HTMLResponse,
            responses={400: {"description": "The link is damaged or expired"}})
async def confirm_page(token: str = Query(..., max_length=4096)):
    """The confirm link: a page with a "Start watching" button. Opening the link
    changes nothing; the button POSTs."""
    _enabled()
    read = await _read_target(token)
    if read is None:
        return _expired_page()
    _, (surface, owner, repo) = read
    return _page(
        "Start watching this tool?",
        "We'll re-check it every day and email you if its answer gets worse, its trust "
        "score drops, or its tool definitions change.",
        tool=tool_label(surface, owner, repo),
        action=_route("confirm", token), button="Start watching")


def _signed_in_redirect(entity_id, entity_type: str, next_path: str, *,
                        token_version: int = 0) -> RedirectResponse:
    """Sign the person in and land on ``next_path``: the site's /auth/callback reads the
    tokens once and clears them from the address bar, as after GitHub or Google."""
    from urllib.parse import urlencode

    from src.api.auth_service import create_access_token, create_refresh_token, sign_in_now

    # A used confirm link proves the mailbox: a real sign-in.
    signed_in_at = sign_in_now()
    params = urlencode({
        "access_token": create_access_token(entity_id, entity_type,
                                            token_version=token_version,
                                            auth_time=signed_in_at),
        "refresh_token": create_refresh_token(entity_id, token_version=token_version,
                                              auth_time=signed_in_at),
        "expires_in": str(settings.jwt_access_token_expire_minutes * 60),
        "next": next_path,
    })
    # In the fragment: never sent to a server, so in no access log.
    return RedirectResponse(settings.base_url.rstrip("/") + "/auth/callback#" + params,
                            status_code=status.HTTP_303_SEE_OTHER)


@router.post("/watch-email/confirm", response_class=RedirectResponse,
             responses={303: {"description": "Confirmed: signed in, to the watch list "
                                             "(or the tool's page on a second press)"},
                        400: {"description": "The link is damaged, expired or was "
                                             "unsubscribed since"},
                        403: {"description": "The account is deactivated"},
                        503: {"description": "Try again shortly"}})
async def confirm_watch_by_email(
    request: Request,
    token: str = Query(..., max_length=4096),
    db: AsyncSession = Depends(get_db),
):
    """The confirm button. The click proves the address, so it creates the account for
    it (or finds it) and watches the tool from that account; watches made by email
    earlier move into the account too.

    It signs the person in only when this click created the account, only once per
    link, and only when the button was pressed on our own page (``_from_our_page``).
    Then it lands on the watch list (``/account?watch=confirmed``, or ``?watch=limit`` at
    the free limit). For an account that already existed it adds the watch and lands on
    the tool's page (``?watch=added``) with a prompt to sign in to manage it.

    The first re-scan after this sets the watch's baseline from the tool as it is now
    (no alert), so an alert never reports a change from before."""
    _enabled()
    read = await _read_target(token)
    if read is None:
        return _expired_page()
    data, (surface, owner, repo) = read
    try:
        if await _unsubscribed_after(data, surface, owner, repo):
            return _page(
                "This link has been used up",
                "You unsubscribed from this tool after this link was sent. To watch it "
                "again, open the tool's page and enter your email again.", 400)
    except Exception:
        logger.warning("watch-email: unsubscribe check unavailable", exc_info=True)
        return _page("Try again in a minute",
                     "We couldn't confirm your watch just now. Please try the button again "
                     "shortly.", 503)
    email, digest = data["e"].strip().lower(), bool(data.get("d"))
    old_form = data.get("v") is None

    from datetime import datetime, timedelta, timezone

    from src.api.account_matching import AccountUnavailableError, account_for_proven_email
    from src.api.account_watches import (
        attach_email_watches,
        digest_chosen,
        watch_for_account,
    )
    from src.audit import log_action
    from src.sign_in_links import mark_used

    ip = _get_client_ip(request)
    issued = datetime.fromtimestamp(int(data.get("issued") or 0), tz=timezone.utc)
    first_use = await mark_used(
        db, "watch_confirm", token,
        issued + timedelta(hours=settings.watch_email_confirm_ttl_hours))
    try:
        entity, created = await account_for_proven_email(
            db, email, method="watch_confirm", ip=ip)
    except AccountUnavailableError:
        return _page("This address can't watch tools here",
                     "Use another email address, or sign in with GitHub or Google.", 400)
    if not entity.is_active:
        return _page("This account is turned off",
                     "Contact us if you think that is a mistake.", 403)
    await attach_email_watches(db, entity)
    from src.email_events import clear_pause

    # The confirm link arrived: the address receives mail, so sending to it resumes.
    await clear_pause(db, email)
    watch, outcome = await watch_for_account(db, entity.id, surface, owner, repo)
    if digest:
        if entity.digest_opt_out:
            entity.digest_opt_out = False
        await log_action(db, action="account.digest_on", entity_id=entity.id,
                         details={"source": "watch_confirm_ticked"})
    elif old_form and not entity.digest_opt_out and not await digest_chosen(db, entity.id):
        # Asked under the old form, which offered the digest as an unticked box.
        entity.digest_opt_out = True
        await log_action(db, action="account.digest_off", entity_id=entity.id,
                         details={"source": "watch_confirm_unticked"})
    if watch is not None:
        await log_action(db, action="watch.confirmed_by_email", entity_id=entity.id,
                         resource_type="tool_watch", resource_id=watch.id, ip_address=ip)
    entity_id, entity_type = entity.id, entity.type.value
    token_version = entity.token_version or 0
    sign_in = (first_use and created and not entity.is_admin
               and _from_our_page(request))
    try:
        await db.commit()
    except IntegrityError:
        # The same button pressed twice at once: the other press stored it.
        await db.rollback()
        sign_in = False

    if sign_in:
        state = "limit" if outcome == "limit" else "confirmed"
        await log_action(db, action="auth.login.watch_confirm", entity_id=entity_id,
                         ip_address=ip)
        await db.commit()
        return _signed_in_redirect(entity_id, entity_type, f"/account?watch={state}",
                                   token_version=token_version)
    if outcome == "limit":
        return _page("You're at the free limit",
                     _limit_text() + " Sign in on AgentAvow to manage your watches.", 409)
    return RedirectResponse(
        _with_param(tool_page_url(surface, owner, repo), "watch",
                    "confirmed" if created else "added"),
        status_code=status.HTTP_303_SEE_OTHER)


def _from_our_page(request: Request) -> bool:
    """Whether the POST came from our own confirm page (a browser says so in
    Sec-Fetch-Site or Origin). Anything else may still add the watch, never sign in."""
    from urllib.parse import urlsplit

    if request.headers.get("sec-fetch-site", "").lower() == "same-origin":
        return True
    origin = (request.headers.get("origin") or "").rstrip("/").lower()
    base = urlsplit(settings.base_url)
    return bool(origin) and origin == f"{base.scheme}://{base.netloc}".lower()


def _limit_text() -> str:
    from src.api.account_watches import watch_limit_message

    return watch_limit_message()


async def _account_watch_for(db: AsyncSession, token: str) -> ToolWatch | None:
    """An account watch by its one-click unsubscribe code (src/api/account_watches.py)."""
    if not token:
        return None
    return (await db.execute(
        select(ToolWatch).where(ToolWatch.unsubscribe_token == token)
    )).scalar_one_or_none()


async def _unsubscribe(db: AsyncSession, token: str) -> tuple[str, str, str] | None:
    """Stop the watch behind an unsubscribe code: a watch made by email (its
    ToolWatch goes with it) or an account watch. Remember the unsubscribe
    (``_mark_unsubscribed``). Returns the tool (surface, owner, repo), or None for an
    unknown code."""
    if not token:
        return None
    ew = (await db.execute(
        select(EmailWatch).where(EmailWatch.unsubscribe_token == token)
    )).scalar_one_or_none()
    if ew is not None:
        gone = (ew.surface, ew.owner, ew.repo)
        email = ew.email
        await db.execute(delete(ToolWatch).where(ToolWatch.email_watch_id == ew.id))
        await db.execute(delete(EmailWatch).where(EmailWatch.id == ew.id))
        await db.commit()
        await _mark_unsubscribed(email, *gone)
        return gone
    w = await _account_watch_for(db, token)
    if w is None:
        return None
    gone = (w.surface or "github", w.owner, w.repo)
    from src.models import Entity

    watcher = await db.get(Entity, w.watcher_id) if w.watcher_id else None
    email = (watcher.email or "") if watcher is not None else ""
    await db.execute(delete(ToolWatch).where(ToolWatch.id == w.id))
    await db.commit()
    if email:
        await _mark_unsubscribed(email, *gone)
    return gone


@router.get("/watch-email/unsubscribe", response_class=HTMLResponse)
async def unsubscribe_page(
    token: str = Query(..., max_length=128),
    db: AsyncSession = Depends(get_db),
):
    """The footer link: a page with an "Unsubscribe" button (no sign-in). Opening the
    link changes nothing; the button POSTs."""
    ew = (await db.execute(
        select(EmailWatch).where(EmailWatch.unsubscribe_token == token)
    )).scalar_one_or_none() if token else None
    if ew is not None:
        return _page(
            "Stop emails about this tool?",
            "You'll get no more emails about it, and we delete your address for this "
            "watch.",
            tool=tool_label(ew.surface, ew.owner, ew.repo),
            action=_route("unsubscribe", token, page="1"), button="Unsubscribe")
    w = await _account_watch_for(db, token)
    if w is None:
        return _page("You're unsubscribed",
                     "This watch is already gone. You won't get more emails about it.")
    return _page(
        "Stop emails about this tool?",
        "We stop watching it for your account, and you'll get no more emails about it. "
        "Your other watches stay on.",
        tool=tool_label(w.surface or "github", w.owner, w.repo),
        action=_route("unsubscribe", token, page="1"), button="Stop this watch")


@router.post("/watch-email/unsubscribe")
async def unsubscribe_one_click(
    token: str = Query(..., max_length=128),
    page: str = Query("", max_length=1),
    db: AsyncSession = Depends(get_db),
):
    """Unsubscribe. A mail app's RFC 8058 one-click request (from List-Unsubscribe)
    gets 200 JSON, always (an unknown token is already unsubscribed). The page's
    button (``?page=1``) lands on the tool's page with ``?watch=stopped``."""
    gone = await _unsubscribe(db, token)
    if page == "1":
        if gone is None:
            return _page("You're unsubscribed",
                         "This watch is already gone. You won't get more emails about it.")
        return RedirectResponse(_with_param(tool_page_url(*gone), "watch", "stopped"),
                                status_code=status.HTTP_303_SEE_OTHER)
    return {"status": "unsubscribed"}
