"""Change an account's email by link.

* ``POST /api/v1/account/email-change`` {email} (signed in, a browser session: an API
  key can't do it). Emails a one-time link to the NEW address and answers 202. Nothing
  changes yet. The answer is the same whether or not the new address can be used: when
  it already belongs to another account, the new address gets a short "this address
  already has an account" note instead of a link, so the person asking learns nothing
  about who has an account. Emails go out after the answer, so timing doesn't tell
  either.
* The link opens the site's ``/settings/email#token=…`` page (the token in the
  fragment, so no server log holds it), which shows a "Confirm" button: mail security
  scanners open links on their own, so opening the link changes nothing. The button
  calls ``POST /api/v1/account/email-change/confirm`` {token}, which uses the link up
  and moves the account to the new address.

The link is bound to the account, to its current address (a keyed hash) and to its
``token_version`` when asked. So it dies when the address changes some other way, when
every session is ended, and when another change link is used first. It works once and
for ``email_change_ttl_minutes`` (src/sign_in_links.py, purpose ``email_change``).

What the change does:

* **Sessions.** ``token_version`` goes up, so every other session and refresh token
  stops working. The confirm answer carries fresh tokens, so the browser that clicked
  the link stays (or becomes) signed in: it just proved the new mailbox, which could ask
  for a sign-in link anyway.
* **Mail.** The monthly digest and watch alerts read the account's address when they
  send, so they go to the new address from then on. Watches someone made by email for
  the new address move into the account (``attach_email_watches``), and a bounce pause
  on the new address is lifted (the link arrived). The email health records
  (src/email_events.py) hash each address on its own, so nothing is rewritten.
* **The old address** gets one notice when the change is done ("your email was changed
  to n•••@new.example"), if it was a confirmed address. Sent on completion, not on
  request: only a finished change is news, an abandoned or mistyped request doesn't
  alarm anyone, and the old mailbox can't be flooded by someone repeating requests.
* **Google and GitHub.** Those sign-ins find the account by the provider's own id first
  (``Entity.sso_provider_id``, src/api/auth_router.py), so a linked Google or GitHub
  login keeps opening this account after the change. A provider login that was never
  linked matches by address, so it now needs the new address.

Limits: per account and per client IP (429), on the security Redis (src/api/rate_limit
``_limiter``), plus a quiet per-new-address cap. Never log an address or a token.
"""
from __future__ import annotations

import logging
import uuid
from urllib.parse import quote

from fastapi import APIRouter, BackgroundTasks, Depends, Header, HTTPException, Request, status
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from src.api.auth_service import create_access_token, create_refresh_token, get_entity_by_email
from src.api.deps import get_current_entity
from src.api.email_link_router import mask_email
from src.api.rate_limit import _get_client_ip, _limiter
from src.api.watch_email_router import _limit, address_key
from src.audit import log_action
from src.config import settings
from src.database import get_db
from src.models import Entity, EntityType
from src.sign_in_links import (
    MAX_TOKEN_LENGTH,
    PURPOSE_EMAIL_CHANGE,
    consume_link_token,
    make_link_token,
    read_link_token,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/account", tags=["account"])

HOUR = 3600
DAY = 86400
# The same new address gets at most this many emails a day from change requests; past
# it the answer is the same 202 and nothing is sent.
NEW_ADDRESS_PER_DAY = 5
SENT_MESSAGE = "We sent a link to the new address. Your email changes when you click it."
BAD_LINK = "This link has expired or was already used. Ask for a new one in Settings."
SECURITY_CONTACT = "security@agentavow.com"


class EmailChangeRequest(BaseModel):
    email: EmailStr = Field(..., max_length=254)


class EmailChangeSent(BaseModel):
    message: str


class EmailChangeConfirm(BaseModel):
    token: str = Field(..., min_length=1, max_length=MAX_TOKEN_LENGTH)


class EmailChangeDone(BaseModel):
    # The account's new address (the person just proved it).
    email: str
    # Fresh session for the browser that clicked; every other session has ended.
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int


def _ttl_seconds() -> int:
    return settings.email_change_ttl_minutes * 60


def confirm_url(token: str) -> str:
    """The emailed link: the site's confirm page. The token is in the URL fragment,
    which browsers never send to a server, so it isn't in any access log."""
    return settings.base_url.rstrip("/") + "/settings/email#token=" + quote(token, safe="")


def _postal() -> dict[str, str]:
    from src.email import postal_address_line

    return {"postal_line": postal_address_line()}


def render_confirm_email(link_url: str) -> tuple[str, str]:
    """(subject, html) of the link sent to the new address."""
    from src.email import _load_template

    heading = "Confirm your new email"
    body = ("Click the button to make this your AgentAvow email. "
            "Your email changes when you click it.")
    html = _load_template(
        "email_change.html", _raw=_postal(),
        preheader="Confirm this address for your AgentAvow account.",
        tag="Email change",
        heading=heading, body=body,
        link_url=link_url, button="Confirm new email",
        foot=(f"The link works once, for {settings.email_change_ttl_minutes} minutes. "
              "If you didn't ask for this, ignore this email and nothing changes."),
        fallback=f"{heading}: {link_url}",
    )
    return "Confirm your new AgentAvow email", html


def render_taken_email() -> tuple[str, str]:
    """(subject, html) for a new address that already has its own account."""
    from src.email import _load_template

    heading = "This address already has an account"
    body = ("Someone asked to move an AgentAvow account to this address, but it already "
            "has its own account, so nothing changed. To use it, sign in with this "
            "address, or delete that account in Settings first.")
    html = _load_template(
        "email_change.html", _raw=_postal(),
        preheader="Nothing changed.", tag="Email change",
        heading=heading, body=body,
        link_url=settings.base_url.rstrip("/") + "/login", button="Sign in",
        foot="If you didn't ask for this, you can ignore this email.",
        fallback=f"{heading}. {body}",
    )
    return "Your AgentAvow email wasn't changed", html


def render_old_address_notice(new_email: str) -> tuple[str, str]:
    """(subject, html) of the notice to the old address after the change."""
    from src.email import _load_template

    masked = mask_email(new_email)
    heading = "Your email was changed"
    body = (f"Your AgentAvow account now uses {masked}. We won't send account emails "
            "to this address any more.")
    html = _load_template(
        "email_change.html", _raw=_postal(),
        preheader=f"Your AgentAvow email is now {masked}.", tag="Email changed",
        heading=heading, body=body,
        link_url=f"mailto:{SECURITY_CONTACT}", button="This wasn't me",
        foot=f"If this wasn't you, contact us at {SECURITY_CONTACT} right away.",
        fallback=f"{heading} to {masked}. If this wasn't you, contact {SECURITY_CONTACT}.",
    )
    return "Your AgentAvow email was changed", html


async def _send(to: str, subject: str, html: str, kind: str) -> None:
    """After the answer has gone. A failure is logged without the address."""
    from src.email import send_email

    try:
        if not await send_email(to, subject, html, private=True, kind=kind):
            logger.warning("email-change email not sent")
    except Exception as exc:
        logger.warning("email-change email failed: %s", type(exc).__name__)


def _session_only(x_api_key: str | None = Header(None)) -> None:
    """A leaked API key must not be able to move the account to another mailbox."""
    if x_api_key is not None:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail="Change your email while signed in on the site.")


@router.post("/email-change", response_model=EmailChangeSent,
             status_code=status.HTTP_202_ACCEPTED,
             dependencies=[Depends(_session_only)],
             responses={400: {"description": "That's already the account's email"},
                        403: {"description": "Not a person's account, or an API key"},
                        429: {"description": "Too many requests"}})
async def request_email_change(
    body: EmailChangeRequest, request: Request, background: BackgroundTasks,
    current: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
) -> EmailChangeSent:
    """Email a one-time link to the new address; the change happens when it's clicked.
    The same answer whether or not the address can be used (no account enumeration)."""
    if current.type != EntityType.HUMAN:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail="Only people's accounts have an email to change")
    new_email = str(body.email).strip().lower()
    old_email = (current.email or "").strip().lower()
    if new_email == old_email:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                            detail="That's already your email.")

    ip = _get_client_ip(request)
    acct = str(current.id)
    await _limit(f"email_change:ip:h:{ip}", settings.email_change_per_ip_per_hour, HOUR)
    await _limit(f"email_change:acct:h:{acct}",
                 settings.email_change_per_account_per_hour, HOUR)
    await _limit(f"email_change:acct:d:{acct}",
                 settings.email_change_per_account_per_day, DAY)
    sent = EmailChangeSent(message=SENT_MESSAGE)
    await log_action(db, action="account.email_change.requested", entity_id=current.id,
                     ip_address=ip)
    await db.commit()
    if not await _limiter.check(f"email_change:new:d:{address_key(new_email)}",
                                NEW_ADDRESS_PER_DAY, DAY):
        return sent

    other = await get_entity_by_email(db, new_email)
    if other is not None and other.id != current.id:
        subject, html = render_taken_email()
        background.add_task(_send, new_email, subject, html, "confirm")
        return sent

    token = make_link_token(PURPOSE_EMAIL_CHANGE, new_email, extra={
        "a": acct,
        "o": address_key(old_email) if old_email else "",
        "v": int(current.token_version or 0),
    })
    subject, html = render_confirm_email(confirm_url(token))
    background.add_task(_send, new_email, subject, html, "confirm")
    return sent


@router.post("/email-change/confirm", response_model=EmailChangeDone,
             responses={400: {"description": "The link is damaged, expired, used or "
                                             "can't be used any more"}})
async def confirm_email_change(
    body: EmailChangeConfirm, request: Request, background: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
) -> EmailChangeDone:
    """Use an email-change link (the button on /settings/email): moves the account to
    the new address, ends every other session and signs this browser in. Works once."""
    ip = _get_client_ip(request)
    await _limit(f"email_change:confirm:ip:{ip}", 60, HOUR)

    def bad() -> HTTPException:
        # One answer for every reason, so the link tells nobody whether the new address
        # was taken in the meantime.
        return HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=BAD_LINK)

    data = read_link_token(PURPOSE_EMAIL_CHANGE, body.token, _ttl_seconds())
    if data is None:
        raise bad()
    extra = data["extra"]
    try:
        entity_id = uuid.UUID(str(extra.get("a")))
        version = int(extra.get("v"))
    except (TypeError, ValueError):
        raise bad()
    new_email = data["email"]

    entity = await db.get(Entity, entity_id)
    if (entity is None or entity.type != EntityType.HUMAN or not entity.is_active
            or int(entity.token_version or 0) != version):
        raise bad()
    old_email = (entity.email or "").strip().lower()
    if (address_key(old_email) if old_email else "") != extra.get("o"):
        raise bad()
    other = await get_entity_by_email(db, new_email)
    if other is not None and other.id != entity.id:
        raise bad()
    if await consume_link_token(db, PURPOSE_EMAIL_CHANGE, body.token,
                                _ttl_seconds()) is None:
        raise bad()

    old_confirmed = bool(entity.email_verified)
    try:
        # One compare-and-set: a second change link (or a sign-out everywhere) that won
        # the race leaves no row to update. The unique email index catches an account
        # made for the new address in the same instant.
        async with db.begin_nested():
            new_version = (await db.execute(
                update(Entity)
                .where(Entity.id == entity_id, Entity.token_version == version)
                .values(email=new_email, email_verified=True,
                        token_version=Entity.token_version + 1)
                .returning(Entity.token_version)
                .execution_options(synchronize_session=False)
            )).scalar_one_or_none()
    except IntegrityError:
        raise bad()
    if new_version is None:
        raise bad()
    await db.refresh(entity)

    from src.api.account_watches import attach_email_watches
    from src.email_events import clear_pause

    await attach_email_watches(db, entity)
    # The link arrived: the new address receives mail.
    await clear_pause(db, new_email)
    await log_action(db, action="account.email_changed", entity_id=entity.id,
                     resource_type="entity", resource_id=entity.id, ip_address=ip)
    entity_type = entity.type.value
    await db.commit()

    if old_email and old_confirmed:
        subject, html = render_old_address_notice(new_email)
        background.add_task(_send, old_email, subject, html, "account")
    return EmailChangeDone(
        email=new_email,
        access_token=create_access_token(entity_id, entity_type,
                                         token_version=int(new_version)),
        refresh_token=create_refresh_token(entity_id, token_version=int(new_version)),
        expires_in=settings.jwt_access_token_expire_minutes * 60,
    )
