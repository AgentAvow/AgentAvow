"""Sign in with an emailed link, no password ("Email me a link").

* ``POST /api/v1/auth/email-link`` {email, next} emails one sign-in link. The answer is
  always the same ("Check your email for a sign-in link and a 6-digit code"), whether or not an
  account exists, so the route can't be used to find out who has one; the email goes out
  after the answer, so timing doesn't tell either. Nothing is stored: the address
  travels encrypted inside the link (src/sign_in_links.py).
* The link opens the site's ``/login/link#token=…`` page (the token in the fragment, so
  no server log holds it), which shows the masked address (``/email-link/preview``) and
  a "Sign in" button (mail security scanners open links on their own, so opening the
  link changes nothing). The button calls ``POST /api/v1/auth/email-link/verify`` {token}, which
  uses the link up and answers the session tokens, as ``/auth/login`` does.
* The first sign-in for an address creates the account, its email confirmed. Signing in
  to an account whose email was never confirmed confirms it (see
  src/api/account_matching.py for what else that does).
* The same email carries a 6-digit code, for when it opens on another device than the
  one that asked (the link signs in whichever browser opens it). The 202 answers a
  random ``request_id`` (always, so it reveals nothing); the asking browser sends
  ``POST /api/v1/auth/email-link/code`` {request_id, code} and gets the same sign-in
  answer as verify. The code works only with its request id, dies after
  ``sign_in_code_max_attempts`` wrong tries, and using it uses up the link (and the
  other way round). See src/sign_in_codes.py.
* ``reauth: true`` marks a sign-in again to confirm a sensitive change (Settings, Change
  email). Such a link never creates an account: used for an address with none, it
  answers 409 ("That's not the account you were changing."), so signing in with the
  wrong address can't leave a second, empty account behind. The 202 is the same either
  way, so the flag tells nobody whether an account exists. The 409 uses the link up;
  ``POST /api/v1/auth/email-link/plain`` {token} then emails a normal sign-in link to
  the same address ("Send me a normal sign-in link instead").

Links and codes work once, for ``sign_in_link_ttl_minutes``, and only for signing in. Sending is
limited per client IP (429) and per address (a keyed hash of it, never the address):
per network and overall, answering the same 202 past those.
"""
from __future__ import annotations

import logging
from urllib.parse import quote

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, status
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy.ext.asyncio import AsyncSession

from src.api.account_matching import AccountUnavailableError, account_for_proven_email
from src.api.auth_service import (
    create_access_token,
    create_refresh_token,
    get_entity_by_email,
    suspension_over,
)
from src.api.rate_limit import _get_client_ip, _limiter
from src.api.watch_email_router import _limit, address_key
from src.audit import log_action
from src.config import settings
from src.database import get_db
from src.models import EntityType
from src.sign_in_codes import (
    MAX_CODE_INPUT,
    REQUEST_ID_PATTERN,
    display_code,
    new_code,
    new_request_id,
    normalize_code,
    store_code,
    take_code,
)
from src.sign_in_links import (
    MAX_NEXT_LENGTH,
    MAX_TOKEN_LENGTH,
    PURPOSE_SIGN_IN,
    consume_link_token,
    make_link_token,
    read_link_token,
    safe_next,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/auth", tags=["auth"])

HOUR = 3600
DAY = 86400
SENT_MESSAGE = "Check your email for a sign-in link and a 6-digit code."
BAD_LINK = "This link has expired or was already used. Ask for a new one."
BAD_CODE = "That code is wrong, expired or already used. Check it, or ask for a new email."
NOT_THE_ACCOUNT = "That's not the account you were changing."


class EmailLinkRequest(BaseModel):
    email: EmailStr = Field(..., max_length=254)
    # Where to land after signing in: a same-site path, else ignored.
    next: str | None = Field(None, max_length=MAX_NEXT_LENGTH)
    # Signing in again to confirm a sensitive change: the link never creates an account.
    reauth: bool = False


class EmailLinkSent(BaseModel):
    message: str
    # For the 6-digit code: send it back with the code to /email-link/code. Random, and
    # returned every time, whether or not anything was sent.
    request_id: str


class EmailCodeRequest(BaseModel):
    request_id: str = Field(..., pattern=REQUEST_ID_PATTERN)
    # Six digits; spaces and a hyphen are ignored ("123 456").
    code: str = Field(..., min_length=1, max_length=MAX_CODE_INPUT)


class EmailLinkVerifyRequest(BaseModel):
    token: str = Field(..., min_length=1, max_length=MAX_TOKEN_LENGTH)


class EmailLinkPreview(BaseModel):
    # The address the link signs in to, masked ("k•••@example.com").
    email: str


class EmailLinkSignInResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int
    # The same-site path the link asked to land on, or null.
    next: str | None = None
    # True when this sign-in created the account.
    new_account: bool = False


def _enabled() -> None:
    if not settings.sign_in_link_enabled:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found")


def _ttl_seconds() -> int:
    return settings.sign_in_link_ttl_minutes * 60


def sign_in_url(token: str) -> str:
    """The emailed link: the site's sign-in-link page (it shows a button). The token is
    in the URL fragment, which browsers never send to a server, so it isn't in any
    access log."""
    return settings.base_url.rstrip("/") + "/login/link#token=" + quote(token, safe="")


def network_of(ip: str) -> str:
    """The client's network for the per-address limit: the /24 of an IPv4 address,
    the /64 of an IPv6 one."""
    import ipaddress

    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ip or "unknown"
    prefix = 24 if addr.version == 4 else 64
    return str(ipaddress.ip_network(f"{addr}/{prefix}", strict=False))


async def _send_link(email: str, subject: str, html: str,
                     code: tuple[str, str, str] | None = None) -> None:
    """The send itself, after the answer has gone (same timing whether or not anything
    is sent). ``code`` is (request id, code, link token): stored first, so the code
    works by the time the email arrives. A failure is logged without the address."""
    from src.email import send_email

    if code is not None:
        await store_code(*code, email, _ttl_seconds())
    try:
        if not await send_email(email, subject, html, private=True, kind="sign_in"):
            logger.warning("sign-in link email not sent")
    except Exception as exc:
        logger.warning("sign-in link email failed: %s", type(exc).__name__)


def render_sign_in_email(link_url: str, *, new_account: bool, code: str
                         ) -> tuple[str, str]:
    """(subject, html) of a sign-in link email."""
    from src.email import _load_template, postal_address_line

    shown = display_code(code)
    if new_account:
        subject = f"{shown} is your code to create your AgentAvow account"
        heading = "Create your AgentAvow account"
        body = "Click the button to create your free account and sign in. No password needed."
        button = "Create my account"
    else:
        subject = f"{shown} is your AgentAvow sign-in code"
        heading = "Sign in to AgentAvow"
        body = "Click the button to sign in."
        button = "Sign in"
    code_hint = "Or type this code on the page where you asked to sign in:"
    html = _load_template(
        "sign_in_link.html",
        _raw={"postal_line": postal_address_line()},
        preheader=f"Your code is {shown}.",
        heading=heading,
        body=body,
        link_url=link_url,
        button=button,
        code_hint=code_hint,
        code=shown,
        ignore_line="If you didn't ask to sign in, you can ignore this email.",
        fallback=f"{heading}: {link_url} {code_hint} {shown}",
    )
    return subject, html


@router.post("/email-link", response_model=EmailLinkSent,
             status_code=status.HTTP_202_ACCEPTED,
             responses={429: {"description": "Too many requests from this network"}})
async def request_email_link(
    body: EmailLinkRequest, request: Request, background: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
) -> EmailLinkSent:
    """Email a one-time sign-in link. The same answer, sent at the same speed, whether
    or not an account exists for the address (no account enumeration). The email goes
    out after the answer. The answer carries a random ``request_id`` every time; the
    email's 6-digit code works only with it (``/email-link/code``).

    Limits: per client IP (429), and per address, counted per network plus a higher
    overall cap. Past a per-address limit the answer is the same 202 and nothing is
    sent, so nobody can keep someone else from signing in by asking for their links."""
    _enabled()
    ip = _get_client_ip(request)
    request_id = new_request_id()
    sent = EmailLinkSent(message=SENT_MESSAGE, request_id=request_id)
    await _limit(f"sign_in_link:ip:h:{ip}", settings.sign_in_link_per_ip_per_hour, HOUR)
    await _limit(f"sign_in_link:ip:d:{ip}", settings.sign_in_link_per_ip_per_day, DAY)
    await _queue_link(db, background, ip, request_id, str(body.email), body.next,
                      reauth=body.reauth)
    return sent


async def _queue_link(db: AsyncSession, background: BackgroundTasks, ip: str,
                      request_id: str, email: str, next_path: str | None, *,
                      reauth: bool) -> None:
    """Queue one sign-in email after the answer, within the per-address limits.
    Sends nothing, silently, past a limit or for an account that can't sign in here."""
    email = email.strip().lower()
    addr = address_key(email)
    net = address_key(network_of(ip))
    allowed = (
        await _limiter.check(f"sign_in_link:addr:h:{addr}:{net}",
                             settings.sign_in_link_per_address_per_hour, HOUR)
        and await _limiter.check(f"sign_in_link:addr:d:{addr}:{net}",
                                 settings.sign_in_link_per_address_per_day, DAY)
        and await _limiter.check(f"sign_in_link:addr:all:{addr}",
                                 settings.sign_in_link_per_address_per_day_all, DAY)
    )
    if not allowed:
        return

    entity = await get_entity_by_email(db, email)
    # Nothing is proven yet, so nothing changes here: an account whose timed suspension
    # has run out gets its link, and using the link lifts the suspension
    # (account_for_proven_email).
    if entity is not None and (entity.type != EntityType.HUMAN or (
            not entity.is_active and not suspension_over(entity))):
        # Can't sign in here: send nothing, answer the same.
        return

    token = make_link_token(PURPOSE_SIGN_IN, email, next_path,
                            extra={"reauth": 1} if reauth else None)
    code = new_code()
    # A re-auth link never creates an account, so it never says it will.
    subject, html = render_sign_in_email(sign_in_url(token),
                                         new_account=entity is None and not reauth,
                                         code=code)
    background.add_task(_send_link, email, subject, html, (request_id, code, token))
    if entity is not None:
        await log_action(db, action="auth.email_link.sent", entity_id=entity.id,
                         ip_address=ip)


@router.post("/email-link/plain", response_model=EmailLinkSent,
             status_code=status.HTTP_202_ACCEPTED,
             responses={400: {"description": "Not a re-auth link, damaged or expired"},
                        429: {"description": "Too many requests from this network"}})
async def request_plain_link(
    body: EmailLinkVerifyRequest, request: Request, background: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
) -> EmailLinkSent:
    """"Send me a normal sign-in link instead", on /login/link after a re-auth link
    answered 409: emails a normal sign-in link (one that creates the account) to the
    address the re-auth link was for. Takes that link's token, used or not, within its
    lifetime: only someone who opened the email can ask, and the new link goes to the
    same address. The same limits as ``/email-link``."""
    _enabled()
    ip = _get_client_ip(request)
    await _limit(f"sign_in_link:ip:h:{ip}", settings.sign_in_link_per_ip_per_hour, HOUR)
    await _limit(f"sign_in_link:ip:d:{ip}", settings.sign_in_link_per_ip_per_day, DAY)
    data = read_link_token(PURPOSE_SIGN_IN, body.token, _ttl_seconds())
    if data is None or not (data.get("extra") or {}).get("reauth"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=BAD_LINK)
    request_id = new_request_id()
    await _queue_link(db, background, ip, request_id, data["email"], data.get("next"),
                      reauth=False)
    return EmailLinkSent(message=SENT_MESSAGE, request_id=request_id)


def mask_email(email: str) -> str:
    """"k•••@example.com": enough for the person to recognise their address on the
    sign-in page, not enough to read it off someone's screen."""
    local, _, domain = email.partition("@")
    return (local[:1] or "•") + "•••@" + domain


@router.post("/email-link/preview", response_model=EmailLinkPreview,
             responses={400: {"description": "The link is damaged or expired"}})
async def preview_email_link(body: EmailLinkVerifyRequest, request: Request) -> dict:
    """Which address a sign-in link is for (masked), shown on /login/link before the
    button so nobody is signed in to an account that isn't theirs without noticing.
    Doesn't use the link up."""
    _enabled()
    await _limit(f"sign_in_link:preview:ip:{_get_client_ip(request)}", 120, HOUR)
    data = read_link_token(PURPOSE_SIGN_IN, body.token, _ttl_seconds())
    if data is None:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=BAD_LINK)
    return {"email": mask_email(data["email"])}


@router.post("/email-link/verify", response_model=EmailLinkSignInResponse,
             responses={400: {"description": "The link is damaged, expired or used"},
                        403: {"description": "The account is deactivated"},
                        409: {"description": "A re-auth link for an address with no "
                                             "account (none is created)"}})
async def verify_email_link(
    body: EmailLinkVerifyRequest, request: Request, db: AsyncSession = Depends(get_db),
) -> EmailLinkSignInResponse:
    """Use a sign-in link (the button on /login/link): signs in, creating the account the
    first time. Works once."""
    _enabled()
    ip = _get_client_ip(request)
    # Guessing at tokens gets nowhere (they are authenticated), but keep it cheap.
    await _limit(f"sign_in_link:verify:ip:{ip}", 60, HOUR)

    data = await consume_link_token(db, PURPOSE_SIGN_IN, body.token, _ttl_seconds())
    if data is None:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=BAD_LINK)
    return await _sign_in(db, data, ip, bad=BAD_LINK, action="auth.login.email_link")


@router.post("/email-link/code", response_model=EmailLinkSignInResponse,
             responses={400: {"description": "The code is wrong, expired, used or dead"},
                        403: {"description": "The account is deactivated"},
                        409: {"description": "A re-auth code for an address with no "
                                             "account (none is created)"},
                        429: {"description": "Too many tries from this network"}})
async def verify_email_code(
    body: EmailCodeRequest, request: Request, db: AsyncSession = Depends(get_db),
) -> EmailLinkSignInResponse:
    """Sign in with the 6-digit code from the sign-in email, on the browser that asked
    for it (``request_id`` from the 202). The same answer as verify. The code works once,
    only with its request id, and dies after a few wrong tries; using it uses up the
    link too."""
    _enabled()
    ip = _get_client_ip(request)
    await _limit(f"sign_in_code:ip:h:{ip}", settings.sign_in_code_per_ip_per_hour, HOUR)
    await _limit(f"sign_in_code:ip:d:{ip}", settings.sign_in_code_per_ip_per_day, DAY)
    token = await take_code(body.request_id, normalize_code(body.code))
    data = None
    if token is not None:
        # Uses the link up as a click would: a used link means a dead code.
        data = await consume_link_token(db, PURPOSE_SIGN_IN, token, _ttl_seconds())
    if data is None:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=BAD_CODE)
    return await _sign_in(db, data, ip, bad=BAD_CODE, action="auth.login.email_code")


async def _sign_in(db: AsyncSession, data: dict, ip: str, *, bad: str,
                   action: str) -> EmailLinkSignInResponse:
    """Sign in to the account for a proven address (a used link or code). A re-auth
    link (``reauth``) signs in only to an account that exists: it never creates one.

    The 409 for a re-auth link with no account comes after the link (and its code) was
    used up, as any other outcome does: pressing the button again answers 400. From
    there, ``/email-link/plain`` sends a normal link to the same address."""
    if (data.get("extra") or {}).get("reauth") and await get_entity_by_email(
            db, data["email"]) is None:
        # Keep the link used up (the error would otherwise roll the mark back).
        await db.commit()
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=NOT_THE_ACCOUNT)
    try:
        entity, created = await account_for_proven_email(
            db, data["email"], method="email_link", ip=ip)
    except AccountUnavailableError:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=bad)
    if not entity.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail="Account is deactivated")

    from src.api.account_watches import attach_email_watches
    from src.email_events import clear_pause

    await attach_email_watches(db, entity)
    # The link arrived: the address receives mail again, so sending to it resumes.
    await clear_pause(db, entity.email)
    await log_action(db, action=action, entity_id=entity.id,
                     ip_address=ip)
    entity_id, entity_type = entity.id, entity.type.value
    token_version = entity.token_version or 0
    await db.commit()
    from src.api.auth_service import sign_in_now

    signed_in_at = sign_in_now()
    return EmailLinkSignInResponse(
        access_token=create_access_token(entity_id, entity_type,
                                         token_version=token_version,
                                         auth_time=signed_in_at),
        refresh_token=create_refresh_token(entity_id, token_version=token_version,
                                           auth_time=signed_in_at),
        expires_in=settings.jwt_access_token_expire_minutes * 60,
        next=safe_next(data.get("next")),
        new_account=created,
    )
