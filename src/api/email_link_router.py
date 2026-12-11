"""Sign in with an emailed link, no password ("Email me a link").

* ``POST /api/v1/auth/email-link`` {email, next} emails one sign-in link. The answer is
  always the same ("If that address can sign in, we sent a link"), whether or not an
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

Links work once, for ``sign_in_link_ttl_minutes``, and only for signing in. Sending is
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
)
from src.api.rate_limit import _get_client_ip, _limiter
from src.api.watch_email_router import _limit, address_key
from src.audit import log_action
from src.config import settings
from src.database import get_db
from src.models import EntityType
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
SENT_MESSAGE = "If that address can sign in, we sent a link. Check your email."
BAD_LINK = "This link has expired or was already used. Ask for a new one."


class EmailLinkRequest(BaseModel):
    email: EmailStr = Field(..., max_length=254)
    # Where to land after signing in: a same-site path, else ignored.
    next: str | None = Field(None, max_length=MAX_NEXT_LENGTH)


class EmailLinkSent(BaseModel):
    message: str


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


def _ttl_text() -> str:
    m = settings.sign_in_link_ttl_minutes
    if m % 60 == 0:
        h = m // 60
        return "1 hour" if h == 1 else f"{h} hours"
    return f"{m} minutes"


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


async def _send_link(email: str, subject: str, html: str) -> None:
    """The send itself, after the answer has gone (same timing whether or not anything
    is sent). A failure is logged without the address."""
    from src.email import send_email

    try:
        if not await send_email(email, subject, html, private=True, kind="sign_in"):
            logger.warning("sign-in link email not sent")
    except Exception as exc:
        logger.warning("sign-in link email failed: %s", type(exc).__name__)


def render_sign_in_email(link_url: str, *, new_account: bool) -> tuple[str, str]:
    """(subject, html) of a sign-in link email."""
    from src.email import _load_template, postal_address_line

    if new_account:
        subject = "Confirm and create your AgentAvow account"
        heading = "Confirm and create your account"
        body = ("Click below to create your free AgentAvow account and sign in. There's "
                "no password: next time, ask for a new link or continue with GitHub or "
                "Google.")
        button = "Confirm and create my account"
        badge = "Create your account"
    else:
        subject = "Your AgentAvow sign-in link"
        heading = "Sign in to AgentAvow"
        body = "Click below to sign in. You'll stay signed in on that browser for 30 days."
        button = "Sign in"
        badge = "Sign-in link"
    html = _load_template(
        "sign_in_link.html",
        _raw={"postal_line": postal_address_line()},
        preheader=heading + ".",
        badge=badge,
        heading=heading,
        body=body,
        link_url=link_url,
        button=button,
        ttl_text=_ttl_text(),
        ignore_line=("Someone asked for this link on agentavow.com. If it wasn't you, "
                     "ignore this email: nothing happens unless the button is pressed."),
        fallback=f"{heading}: {link_url}",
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
    out after the answer.

    Limits: per client IP (429), and per address, counted per network plus a higher
    overall cap. Past a per-address limit the answer is the same 202 and nothing is
    sent, so nobody can keep someone else from signing in by asking for their links."""
    _enabled()
    ip = _get_client_ip(request)
    await _limit(f"sign_in_link:ip:h:{ip}", settings.sign_in_link_per_ip_per_hour, HOUR)
    await _limit(f"sign_in_link:ip:d:{ip}", settings.sign_in_link_per_ip_per_day, DAY)
    email = str(body.email).strip().lower()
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
        return EmailLinkSent(message=SENT_MESSAGE)

    entity = await get_entity_by_email(db, email)
    if entity is not None and (entity.type != EntityType.HUMAN or not entity.is_active):
        # Can't sign in here: send nothing, answer the same.
        return EmailLinkSent(message=SENT_MESSAGE)

    token = make_link_token(PURPOSE_SIGN_IN, email, body.next)
    subject, html = render_sign_in_email(sign_in_url(token), new_account=entity is None)
    background.add_task(_send_link, email, subject, html)
    if entity is not None:
        await log_action(db, action="auth.email_link.sent", entity_id=entity.id,
                         ip_address=ip)
    return EmailLinkSent(message=SENT_MESSAGE)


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
                        403: {"description": "The account is deactivated"}})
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
    try:
        entity, created = await account_for_proven_email(
            db, data["email"], method="email_link", ip=ip)
    except AccountUnavailableError:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=BAD_LINK)
    if not entity.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail="Account is deactivated")

    from src.api.account_watches import attach_email_watches
    from src.email_events import clear_pause

    await attach_email_watches(db, entity)
    # The link arrived: the address receives mail again, so sending to it resumes.
    await clear_pause(db, entity.email)
    await log_action(db, action="auth.login.email_link", entity_id=entity.id,
                     ip_address=ip)
    entity_id, entity_type = entity.id, entity.type.value
    await db.commit()
    return EmailLinkSignInResponse(
        access_token=create_access_token(entity_id, entity_type),
        refresh_token=create_refresh_token(entity_id),
        expires_in=settings.jwt_access_token_expire_minutes * 60,
        next=safe_next(data.get("next")),
        new_account=created,
    )
