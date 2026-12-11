"""Change an account's email by link, with an undo link to the old address.

* ``POST /api/v1/account/email-change`` {email}. Needs a signed-in browser session (an
  API key can't do it) and a recent sign-in: the token's ``auth_time`` (set by a real
  sign-in, never renewed by /auth/refresh) no older than
  ``sensitive_action_reauth_minutes``. Otherwise 403 with the header
  ``X-Reauth-Required: true``; the site sends the person through sign-in and back. A
  stolen session alone can't move the account.

  It emails a one-time link to the NEW address and answers 202. Nothing changes yet.
  The answer is the same whether or not the new address can be used: when it already
  belongs to another account, the new address gets a short "this address already has
  an account" note instead of a link, so the person asking learns nothing about who has
  an account. Emails go out after the answer, so timing doesn't tell either.
* The link opens the site's ``/settings/email#token=…`` page (the token in the
  fragment, so no server log holds it). The page names the account that asked (its
  current address, masked, from ``/email-change/preview``) and has a "Confirm" button:
  mail security scanners open links on their own, so opening the link changes nothing.
  The button calls ``POST /api/v1/account/email-change/confirm`` {token}, which needs a
  signed-in session of the account that asked: a click alone, by whoever holds the
  mailbox, can never pull that address into someone else's account.

The link is bound to the account, to its current address (a keyed hash) and to its
``token_version`` when asked. So it dies when the address changes some other way, when
every session is ended, and when another change link is used first. It works once and
for ``email_change_ttl_minutes`` (src/sign_in_links.py, purpose ``email_change``).

What the change does:

* **Sessions.** ``token_version`` goes up, so every other session and refresh token
  stops working. The confirm answer carries fresh tokens for the session that
  confirmed (with its original sign-in time), so it stays signed in.
* **Mail.** The monthly digest and watch alerts read the account's address when they
  send, so they go to the new address from then on. Footer digest sign-ups and email
  watches for the OLD address are deleted, so it gets nothing more. Watches made by
  email for the new address move into the account (``attach_email_watches``), and a
  bounce pause on the new address is lifted. An account that already got this month's
  digest isn't sent it again at the new address (src/jobs/monthly_digest.py). Email
  health records (src/email_events.py) hash each address on its own; nothing is
  rewritten.
* **Pending tokens.** Unused password-reset and email-verification tokens of the
  account are expired.
* **The old address** gets one notice when the change is done ("your email was changed
  to n•••@new.example"), if it was a confirmed address. Sent on completion, not on
  request: only a finished change is news, an abandoned or mistyped request doesn't
  alarm anyone, and the old mailbox can't be flooded by repeated requests. It carries an
  **undo link** (purpose ``email_change_undo``, ``email_change_undo_ttl_hours``, works
  once, and only the OLDEST live one per account): ``POST
  /api/v1/account/email-change/undo`` {token} moves the email back, ends every
  session, removes what was added since the change (a Google or GitHub link, API keys,
  alert and event webhooks, linked accounts) and signs the clicking browser in. It
  needs no session: the person it protects may be locked out. An account made for the
  old address after the change (the owner signing in there first) is folded back in:
  deactivated, its watches moved over. An account that deactivated itself after the
  change is reactivated. The address the account is moved away from gets a short
  notice.

  While an undo link is live, a further change sends its old address (the middle of a
  chain, the suspicious one) a notice without an undo link: the first owner's link
  stays the one that works, so a second change can't kill it.
* **Google and GitHub.** Those sign-ins find the account by the provider's own id first
  (``Entity.sso_provider_id``, src/api/auth_router.py), so a linked Google or GitHub
  login keeps opening this account after the change. A provider login that was never
  linked matches by address, so it now needs the new address.

Limits: per account and per client IP (429), on the security Redis (src/api/rate_limit
``_limiter``), plus quiet caps on emails to one new address (per account, and overall).
Never log an address or a token.
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, status
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from src.api.auth_service import (
    auth_time_of,
    create_access_token,
    create_refresh_token,
    get_entity_by_email,
    sign_in_now,
)
from src.api.deps import get_current_entity, get_session_claims, require_recent_sign_in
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
    PURPOSE_EMAIL_UNDO,
    consume_link_token,
    make_link_token,
    read_link_token,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/account", tags=["account"])

HOUR = 3600
DAY = 86400
SENT_MESSAGE = "We sent a link to the new address. Your email changes when you click it."
BAD_LINK = "This link has expired or was already used. Ask for a new one in Settings."
BAD_UNDO = "This link has expired or was already used."
UNDO_TAKEN = ("That address now belongs to another account, so we couldn't move your "
              "email back. Contact security@agentavow.com.")
REAUTH = "For your security, sign in again to change your email."
WRONG_ACCOUNT = "Sign in to the account that asked for this, then press Confirm."
SECURITY_CONTACT = "security@agentavow.com"


class EmailChangeRequest(BaseModel):
    email: EmailStr = Field(..., max_length=254)


class EmailChangeSent(BaseModel):
    message: str


class EmailChangeToken(BaseModel):
    token: str = Field(..., min_length=1, max_length=MAX_TOKEN_LENGTH)


class EmailChangePreview(BaseModel):
    # The account that asked, by its current address, masked ("k•••@example.com"),
    # or "" when it has none.
    current: str
    # The address the link moves it to, masked.
    new: str


class EmailChangeDone(BaseModel):
    # The account's address now.
    email: str
    # Fresh session for this browser; every other session has ended.
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int


def _ttl_seconds() -> int:
    return settings.email_change_ttl_minutes * 60


def _undo_ttl_seconds() -> int:
    return settings.email_change_undo_ttl_hours * HOUR


def _undo_window() -> str:
    """"3 days" for 72 hours, else "N hours"."""
    h = settings.email_change_undo_ttl_hours
    if h % 24 == 0:
        d = h // 24
        return f"{d} day" + ("" if d == 1 else "s")
    return f"{h} hours"


def _now_ms() -> int:
    return int(datetime.now(timezone.utc).timestamp() * 1000)


def _undo_key(entity_id: uuid.UUID) -> str:
    return f"email_change:undo_live:{entity_id}"


async def _claim_undo(entity_id: uuid.UUID, t_ms: int) -> bool:
    """Store this change's time as the account's live undo, unless one is live already
    (SET NX, with the undo TTL). True when this change gets an undo link. The OLDEST
    live link wins: in a chain of changes the first old address is the owner's, the
    later ones may be whoever took the account. When Redis can't be reached it answers
    True (fail open): the link is still one-time and expiring, and undo is how a
    locked-out owner gets back in."""
    from src.redis_client import get_security_redis

    try:
        return bool(await get_security_redis().set(
            _undo_key(entity_id), str(t_ms), ex=_undo_ttl_seconds(), nx=True))
    except Exception as exc:
        logger.warning("undo time not stored: %s", type(exc).__name__)
        return True


async def _not_the_live_undo(entity_id: uuid.UUID, t_ms: int) -> bool:
    """True when another undo time is stored for the account. Fails open when Redis
    can't be read (see _claim_undo)."""
    from src.redis_client import get_security_redis

    try:
        raw = await get_security_redis().get(_undo_key(entity_id))
    except Exception as exc:
        logger.warning("undo time not read: %s", type(exc).__name__)
        return False
    if raw is None:
        return False
    try:
        return int(raw) != t_ms
    except ValueError:
        return True


async def _clear_undo(entity_id: uuid.UUID) -> None:
    from src.redis_client import get_security_redis

    try:
        await get_security_redis().delete(_undo_key(entity_id))
    except Exception as exc:
        logger.warning("undo time not cleared: %s", type(exc).__name__)


def _site(path: str, token: str) -> str:
    """A link to a site page with the token in the URL fragment, which browsers never
    send to a server, so it isn't in any access log."""
    return settings.base_url.rstrip("/") + path + "#token=" + quote(token, safe="")


def confirm_url(token: str) -> str:
    return _site("/settings/email", token)


def undo_url(token: str) -> str:
    return _site("/settings/email/undo", token)


def _sso_key(sso: str | None) -> str:
    """A keyed hash of the account's Google/GitHub link (or "" for none), for the undo
    link: the link itself never carries the provider id."""
    if not sso:
        return ""
    key = ("email-change-sso|" + settings.jwt_secret).encode()
    return hmac.new(key, sso.encode(), hashlib.sha256).hexdigest()[:32]


def _raw(extra: str = "") -> dict[str, str]:
    """The template's pre-rendered parts: the postal line, and an optional second
    paragraph (escaped here)."""
    import html as html_mod

    from src.email import postal_address_line

    block = ""
    if extra:
        block = ('<p style="color:#c3ccdf;font-size:14px;line-height:1.6;margin:0 0 16px;">'
                 + html_mod.escape(extra) + "</p>")
    return {"postal_line": postal_address_line(), "extra_block": block}


def _account_line(current_email: str | None) -> str:
    if current_email:
        return f"Someone signed in as {mask_email(current_email)}"
    return "Someone signed in to AgentAvow"


def render_confirm_email(link_url: str, current_email: str | None) -> tuple[str, str]:
    """(subject, html) of the link sent to the new address. Names the account that
    asked (masked), so nobody confirms a move they didn't start."""
    from src.email import _load_template

    heading = "Confirm your new email"
    body = (f"{_account_line(current_email)} asked to move their AgentAvow account to "
            "this address. Only confirm if that's you. You'll need to be signed in to "
            "that account.")
    html = _load_template(
        "email_change.html", _raw=_raw(),
        preheader="Confirm this address for your AgentAvow account.",
        tag="Email change",
        heading=heading, body=body,
        link_url=link_url, button="Confirm new email",
        foot=(f"The link works once, for {settings.email_change_ttl_minutes} minutes. "
              f"For {_undo_window()}, your old address can undo this change. "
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
        "email_change.html", _raw=_raw(),
        preheader="Nothing changed.", tag="Email change",
        heading=heading, body=body,
        link_url=settings.base_url.rstrip("/") + "/login", button="Sign in",
        foot="If you didn't ask for this, you can ignore this email.",
        fallback=f"{heading}. {body}",
    )
    return "Your AgentAvow email wasn't changed", html


def render_old_address_notice(new_email: str, undo_link: str | None) -> tuple[str, str]:
    """(subject, html) of the notice to the old address after the change, with the
    undo link (none when an earlier change's undo link is still live)."""
    from src.email import _load_template

    masked = mask_email(new_email)
    heading = "Your email was changed"
    if undo_link is None:
        body = (f"Your AgentAvow account now uses {masked}. If this wasn't you, contact "
                f"us at {SECURITY_CONTACT} right away.")
        extra = ("A linked Google or GitHub sign-in still opens the account. API keys "
                 "and webhooks on the account are unchanged.")
        html = _load_template(
            "email_change.html", _raw=_raw(extra),
            preheader=f"Your AgentAvow email is now {masked}.", tag="Email changed",
            heading=heading, body=body,
            link_url=f"mailto:{SECURITY_CONTACT}", button="This wasn't me",
            foot="If you made this change, you can ignore this email.",
            fallback=f"{heading} to {masked}. If this wasn't you, contact "
                     f"{SECURITY_CONTACT}.",
        )
        return "Your AgentAvow email was changed", html
    body = (f"Your AgentAvow account now uses {masked}. If this wasn't you, press the "
            f"button within {_undo_window()} to move it back and sign everyone else "
            f"out, and contact us at {SECURITY_CONTACT}. Press the button below. Don't "
            "sign up again with this address first.")
    extra = ("A linked Google or GitHub sign-in still opens the account. API keys and "
             "webhooks on the account are unchanged. Review them in Settings if this "
             "wasn't you.")
    html = _load_template(
        "email_change.html", _raw=_raw(extra),
        preheader=f"Your AgentAvow email is now {masked}.", tag="Email changed",
        heading=heading, body=body,
        link_url=undo_link, button="This wasn't me: undo",
        foot="If you made this change, you can ignore this email.",
        fallback=f"{heading} to {masked}. Undo: {undo_link}",
    )
    return "Your AgentAvow email was changed", html


def render_undone_notice(back_to: str) -> tuple[str, str]:
    """(subject, html) to the address the account was moved away from by an undo."""
    from src.email import _load_template

    masked = mask_email(back_to)
    heading = "Your email was moved back"
    body = (f"Your AgentAvow email was moved back to {masked}. If that wasn't you, "
            f"contact {SECURITY_CONTACT}.")
    html = _load_template(
        "email_change.html", _raw=_raw(),
        preheader=f"Your AgentAvow email is {masked} again.", tag="Email changed",
        heading=heading, body=body,
        link_url=f"mailto:{SECURITY_CONTACT}", button="Contact us",
        foot="We won't send account emails to this address any more.",
        fallback=f"{heading} to {masked}. If that wasn't you, contact {SECURITY_CONTACT}.",
    )
    return "Your AgentAvow email was moved back", html


async def _send(to: str, subject: str, html: str, kind: str) -> None:
    """After the answer has gone. A failure is logged without the address."""
    from src.email import send_email

    try:
        if not await send_email(to, subject, html, private=True, kind=kind):
            logger.warning("email-change email not sent")
    except Exception as exc:
        logger.warning("email-change email failed: %s", type(exc).__name__)


def _human(entity: Entity) -> None:
    if entity.type != EntityType.HUMAN:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail="Only people's accounts have an email to change")


@router.post("/email-change", response_model=EmailChangeSent,
             status_code=status.HTTP_202_ACCEPTED,
             responses={400: {"description": "That's already the account's email"},
                        403: {"description": "Not a person's account, an API key, or "
                                             "the sign-in is too old (header "
                                             "X-Reauth-Required: true)"},
                        429: {"description": "Too many requests"}})
async def request_email_change(
    body: EmailChangeRequest, request: Request, background: BackgroundTasks,
    payload: dict = Depends(get_session_claims),
    current: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
) -> EmailChangeSent:
    """Email a one-time link to the new address; the change happens when it's
    confirmed. The same answer whether or not the address can be used (no account
    enumeration)."""
    _human(current)
    require_recent_sign_in(payload, REAUTH)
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
    new_key = address_key(new_email)
    if not (await _limiter.check(f"email_change:new:d:{acct}:{new_key}",
                                 settings.email_change_new_address_per_day, DAY)
            and await _limiter.check(f"email_change:new:all:d:{new_key}",
                                     settings.email_change_new_address_per_day_all, DAY)):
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
    subject, html = render_confirm_email(confirm_url(token), old_email or None)
    background.add_task(_send, new_email, subject, html, "confirm")
    return sent


def _bad(detail: str = BAD_LINK) -> HTTPException:
    # One answer for every reason a link can't be used, so it tells nobody whether the
    # new address was taken in the meantime.
    return HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=detail)


def _account_id(extra: dict) -> uuid.UUID:
    try:
        return uuid.UUID(str(extra.get("a")))
    except (TypeError, ValueError):
        raise _bad()


@router.post("/email-change/preview", response_model=EmailChangePreview,
             responses={400: {"description": "The link is damaged or expired"}})
async def preview_email_change(
    body: EmailChangeToken, request: Request, db: AsyncSession = Depends(get_db),
) -> EmailChangePreview:
    """Which account a change link is for and where it moves it (both masked), shown on
    /settings/email before the button. Doesn't use the link up."""
    await _limit(f"email_change:preview:ip:{_get_client_ip(request)}", 120, HOUR)
    data = read_link_token(PURPOSE_EMAIL_CHANGE, body.token, _ttl_seconds())
    if data is None:
        raise _bad()
    extra = data["extra"]
    entity = await db.get(Entity, _account_id(extra))
    old = ((entity.email or "") if entity is not None else "").strip().lower()
    try:
        version = int(extra.get("v"))
    except (TypeError, ValueError):
        raise _bad()
    if (entity is None or entity.type != EntityType.HUMAN or not entity.is_active
            or int(entity.token_version or 0) != version
            or (address_key(old) if old else "") != extra.get("o")):
        raise _bad()
    return EmailChangePreview(current=mask_email(old) if old else "",
                              new=mask_email(data["email"]))


async def _expire_pending_tokens(db: AsyncSession, entity_id: uuid.UUID) -> None:
    """Password-reset and email-verification tokens issued for the old address."""
    from src.models import EmailVerification, PasswordResetToken

    for model in (PasswordResetToken, EmailVerification):
        await db.execute(update(model).where(
            model.entity_id == entity_id, model.is_used.is_(False)).values(is_used=True))


async def _stop_mail_to(db: AsyncSession, email: str) -> None:
    """The old address gets nothing more: its footer digest sign-up and any watch made
    by email for it go."""
    from src.models import DigestSubscriber, EmailWatch, ToolWatch

    await db.execute(delete(DigestSubscriber).where(DigestSubscriber.email == email))
    ids = (await db.execute(select(EmailWatch.id).where(EmailWatch.email == email))
           ).scalars().all()
    if ids:
        await db.execute(delete(ToolWatch).where(ToolWatch.email_watch_id.in_(ids)))
        await db.execute(delete(EmailWatch).where(EmailWatch.id.in_(ids)))


@router.post("/email-change/confirm", response_model=EmailChangeDone,
             responses={400: {"description": "The link is damaged, expired, used or "
                                             "can't be used any more"},
                        401: {"description": "Not signed in"},
                        403: {"description": "Signed in to another account than the "
                                             "one that asked, or an API key"}})
async def confirm_email_change(
    body: EmailChangeToken, request: Request, background: BackgroundTasks,
    payload: dict = Depends(get_session_claims),
    current: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
) -> EmailChangeDone:
    """Use an email-change link (the button on /settings/email), signed in to the
    account that asked: moves the account to the new address, ends every other session
    and keeps this one. Works once."""
    ip = _get_client_ip(request)
    await _limit(f"email_change:confirm:ip:{ip}",
                 settings.email_change_confirm_per_ip_per_hour, HOUR)

    data = read_link_token(PURPOSE_EMAIL_CHANGE, body.token, _ttl_seconds())
    if data is None:
        raise _bad()
    extra = data["extra"]
    entity_id = _account_id(extra)
    if current.id != entity_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=WRONG_ACCOUNT)
    try:
        version = int(extra.get("v"))
    except (TypeError, ValueError):
        raise _bad()
    new_email = data["email"]

    entity = current
    if (entity.type != EntityType.HUMAN or not entity.is_active
            or int(entity.token_version or 0) != version):
        raise _bad()
    old_email = (entity.email or "").strip().lower()
    if (address_key(old_email) if old_email else "") != extra.get("o"):
        raise _bad()
    other = await get_entity_by_email(db, new_email)
    if other is not None and other.id != entity.id:
        raise _bad()
    if await consume_link_token(db, PURPOSE_EMAIL_CHANGE, body.token,
                                _ttl_seconds()) is None:
        raise _bad()

    old_confirmed = bool(entity.email_verified)
    sso_at_change = entity.sso_provider_id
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
        raise _bad()
    if new_version is None:
        raise _bad()
    await db.refresh(entity)

    from src.api.account_watches import attach_email_watches
    from src.email_events import clear_pause

    await _expire_pending_tokens(db, entity_id)
    if old_email:
        await _stop_mail_to(db, old_email)
    await attach_email_watches(db, entity)
    # The link arrived: the new address receives mail.
    await clear_pause(db, new_email)
    await log_action(db, action="account.email_changed", entity_id=entity_id,
                     resource_type="entity", resource_id=entity_id, ip_address=ip)
    entity_type = entity.type.value
    await db.commit()

    if old_email and old_confirmed:
        t_ms = _now_ms()
        link = None
        # Only when no earlier change's undo link is live: the oldest live link wins,
        # so whoever took the account can't replace the owner's link by changing the
        # address again (the middle address of a chain gets a notice without a link).
        if await _claim_undo(entity_id, t_ms):
            # The undo token is deliberately NOT bound to the account's current address
            # or token_version: whoever took the account could otherwise kill the
            # owner's undo by changing the address again or ending sessions. It is
            # bound to the account and to the stored change time, is one-time and
            # expires.
            link = undo_url(make_link_token(PURPOSE_EMAIL_UNDO, old_email, extra={
                "a": str(entity_id),
                "s": _sso_key(sso_at_change),
                "t": t_ms,
            }))
        subject, html = render_old_address_notice(new_email, link)
        background.add_task(_send, old_email, subject, html, "account")
    # Not a new sign-in: the session keeps its sign-in time.
    auth_time = auth_time_of(payload)
    return EmailChangeDone(
        email=new_email,
        access_token=create_access_token(entity_id, entity_type,
                                         token_version=int(new_version),
                                         auth_time=auth_time),
        refresh_token=create_refresh_token(entity_id, token_version=int(new_version),
                                           auth_time=auth_time),
        expires_in=settings.jwt_access_token_expire_minutes * 60,
    )


# A clock difference allowed between the app (which sets an undo link's time) and the
# database (which stamps created_at).
_UNDO_SKEW = timedelta(seconds=60)


async def _fold_in_trap_account(db: AsyncSession, trap: Entity, owner: Entity,
                                ip: str) -> None:
    """The owner, locked out, signed in with the old address before pressing undo,
    which made a new empty account there. That account is folded back into the owner's:
    its watches move over (a tool both watch keeps the owner's watch), and it is
    deactivated (cascade_deactivate: sessions, keys and the rest) and freed of the
    address."""
    from src.api.deactivation import cascade_deactivate
    from src.models import ToolWatch

    for w in (await db.execute(select(ToolWatch).where(
            ToolWatch.watcher_id == trap.id))).scalars().all():
        mine = await db.scalar(select(ToolWatch.id).where(
            ToolWatch.watcher_id == owner.id, ToolWatch.surface == w.surface,
            ToolWatch.owner == w.owner, ToolWatch.repo == w.repo))
        if mine is None:
            w.watcher_id = owner.id
        else:
            await db.delete(w)
    trap.email = None
    trap.email_verified = False
    trap.sso_provider_id = None
    trap.is_active = False
    await db.flush()
    await cascade_deactivate(db, trap.id, performed_by=owner.id, ip_address=ip)
    await log_action(db, action="account.email_change.undo_folded_in", entity_id=trap.id,
                     resource_type="entity", resource_id=owner.id, ip_address=ip)


async def _deactivated_itself_since(db: AsyncSession, entity_id: uuid.UUID,
                                   since: datetime) -> bool:
    """True when the account's latest deactivation-type record is its own
    self-deactivation, made since ``since``, and no admin acted on it since."""
    from sqlalchemy import or_

    from src.models import AuditLog

    rows = (await db.execute(
        select(AuditLog.action, AuditLog.created_at).where(
            or_(AuditLog.entity_id == entity_id, AuditLog.resource_id == entity_id),
            AuditLog.created_at >= since - _UNDO_SKEW,
            or_(AuditLog.action == "account.self_deactivate",
                AuditLog.action == "account.deleted",
                AuditLog.action.like("admin.%")),
        ).order_by(AuditLog.created_at.desc()))).all()
    actions = [a for a, _ in rows]
    return "account.self_deactivate" in actions and not any(
        a == "account.deleted" or a.startswith("admin.") for a in actions)


async def _remove_added_since(db: AsyncSession, entity_id: uuid.UUID,
                              since: datetime) -> None:
    """What was attached to the account since the change: API keys, alert and event
    webhooks, linked accounts (the same set _secure_unproven_account cuts, limited to
    what was added after ``since``)."""
    from src.models import AlertWebhook, APIKey, LinkedAccount, WebhookSubscription

    await db.execute(update(APIKey).where(
        APIKey.entity_id == entity_id, APIKey.is_active.is_(True),
        APIKey.created_at >= since,
    ).values(is_active=False, revoked_at=datetime.now(timezone.utc)))
    await db.execute(update(WebhookSubscription).where(
        WebhookSubscription.entity_id == entity_id,
        WebhookSubscription.created_at >= since).values(is_active=False))
    await db.execute(delete(AlertWebhook).where(
        AlertWebhook.entity_id == entity_id, AlertWebhook.created_at >= since))
    await db.execute(delete(LinkedAccount).where(
        LinkedAccount.entity_id == entity_id, LinkedAccount.created_at >= since))


@router.post("/email-change/undo", response_model=EmailChangeDone,
             responses={400: {"description": "The link is damaged, expired or used, "
                                             "not the account's live undo link, or the "
                                             "old address now has another account"}})
async def undo_email_change(
    body: EmailChangeToken, request: Request, background: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
) -> EmailChangeDone:
    """The undo link in the notice to the old address (the button on
    /settings/email/undo): moves the email back, ends every session, removes what was
    added since the change, and signs this browser in. No session needed. Works once,
    and only the account's live (oldest) undo link works."""
    ip = _get_client_ip(request)
    await _limit(f"email_change:undo:ip:{ip}",
                 settings.email_change_confirm_per_ip_per_hour, HOUR)
    data = read_link_token(PURPOSE_EMAIL_UNDO, body.token, _undo_ttl_seconds())
    if data is None:
        raise _bad(BAD_UNDO)
    extra = data["extra"]
    try:
        entity_id = uuid.UUID(str(extra.get("a")))
        t_ms = int(extra.get("t"))
        changed_at = datetime.fromtimestamp(t_ms / 1000, tz=timezone.utc)
    except (TypeError, ValueError, OverflowError):
        raise _bad(BAD_UNDO)
    if await _not_the_live_undo(entity_id, t_ms):
        raise _bad(BAD_UNDO)
    old_email = data["email"]

    entity = await db.get(Entity, entity_id, populate_existing=True)
    if entity is None or entity.type != EntityType.HUMAN:
        raise _bad(BAD_UNDO)
    reactivate = False
    if not entity.is_active:
        # Whoever took the account may have turned it off to lock the owner out. Only
        # a self-deactivation since the change is undone; anything an admin did (or a
        # deletion) stands.
        if not await _deactivated_itself_since(db, entity_id, changed_at):
            raise _bad(BAD_UNDO)
        reactivate = True
    other = await get_entity_by_email(db, old_email)
    trap = None
    if other is not None and other.id != entity.id:
        # The address was this account's until the change (one account per address), so
        # an account holding it now and made since then is the owner's own sign-in.
        # One made earlier got the address by its own email change: not ours to take.
        made = other.created_at
        if (other.type != EntityType.HUMAN or made is None
                or made < changed_at - _UNDO_SKEW):
            raise _bad(UNDO_TAKEN)
        trap = other
    if await consume_link_token(db, PURPOSE_EMAIL_UNDO, body.token,
                                _undo_ttl_seconds()) is None:
        raise _bad(BAD_UNDO)
    if trap is not None:
        await _fold_in_trap_account(db, trap, entity, ip)

    moved_from = (entity.email or "").strip().lower()
    values: dict = {"email": old_email, "email_verified": True,
                    "token_version": Entity.token_version + 1}
    if reactivate:
        values["is_active"] = True
    if _sso_key(entity.sso_provider_id) != extra.get("s"):
        # A Google or GitHub link added since the change is not the owner's.
        values["sso_provider_id"] = None
    try:
        async with db.begin_nested():
            new_version = (await db.execute(
                update(Entity).where(Entity.id == entity_id).values(**values)
                .returning(Entity.token_version)
                .execution_options(synchronize_session=False)
            )).scalar_one()
    except IntegrityError:
        raise _bad(UNDO_TAKEN)
    await db.refresh(entity)
    await _remove_added_since(db, entity_id, changed_at)
    await _expire_pending_tokens(db, entity_id)
    if moved_from and moved_from != old_email:
        await _stop_mail_to(db, moved_from)

    from src.api.account_watches import attach_email_watches
    from src.email_events import clear_pause

    await attach_email_watches(db, entity)
    await clear_pause(db, old_email)
    await log_action(db, action="account.email_change.undone", entity_id=entity_id,
                     resource_type="entity", resource_id=entity_id, ip_address=ip)
    entity_type = entity.type.value
    await db.commit()
    await _clear_undo(entity_id)

    if moved_from and moved_from != old_email:
        subject, html = render_undone_notice(old_email)
        background.add_task(_send, moved_from, subject, html, "account")
    # The link proved the old mailbox: a real sign-in.
    signed_in_at = sign_in_now()
    return EmailChangeDone(
        email=old_email,
        access_token=create_access_token(entity_id, entity_type,
                                         token_version=int(new_version),
                                         auth_time=signed_in_at),
        refresh_token=create_refresh_token(entity_id, token_version=int(new_version),
                                           auth_time=signed_in_at),
        expires_in=settings.jwt_access_token_expire_minutes * 60,
    )
