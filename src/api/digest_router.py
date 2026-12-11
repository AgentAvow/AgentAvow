"""The monthly email about unsafe tools: the footer sign-up, Turn off, and the admin
preview. The sender is src/jobs/monthly_digest.py.

* ``POST /api/v1/digest/subscribe`` {email} (the footer box, shown only when signed
  out): answers the same 202 every time, whether or not the address is known, signed up
  already, or past its limit, and sends one confirm email after the answer. Nothing is
  stored: the address travels encrypted inside the confirm link (src/sign_in_links.py,
  purpose ``digest_confirm``), which works once, for ``digest_confirm_ttl_hours``. A
  filled-in ``website`` field (hidden from people; bots fill it), and an address that
  marked one of our emails as spam, are answered the same and get nothing.
  Limits: per client IP (429) and per keyed hash of the address
  (the same 202, nothing sent).
* ``GET /api/v1/digest/confirm?token=`` only shows a page with a button (mail security
  scanners open links on their own); the button POSTs to the same path. The click uses
  the link up and signs the address up: an address with an account turns that
  account's digest on (or, for an account that can't get it: deactivated, suspended,
  not a person's, changes nothing); any other address goes in ``digest_subscribers``.
* ``GET /api/v1/digest/unsubscribe?token=`` (the email's "Turn off" link) shows a page
  with a button. ``POST`` on the same path turns the digest off for that address, with
  no sign-in: the RFC 8058 one-click request a mail app sends from
  ``List-Unsubscribe`` / ``List-Unsubscribe-Post`` answers 200 JSON, the page's button
  (``?page=1``) answers a page.
* ``POST /api/v1/admin/digest/preview`` (full admins): sends the digest as it would go
  out now to the admin's own address, marked [Preview]. Works while the monthly send is
  off, and for a month that would be skipped (a banner at the top says so).
"""
from __future__ import annotations

import logging
from urllib.parse import quote

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request, status
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from src.api.deps import get_current_entity, require_admin
from src.api.rate_limit import _get_client_ip, _limiter, rate_limit_writes
from src.api.watch_email_router import _limit, _page, address_key
from src.config import settings
from src.database import get_db
from src.models import DigestSubscriber, Entity, EntityType
from src.sign_in_links import (
    MAX_TOKEN_LENGTH,
    PURPOSE_DIGEST_CONFIRM,
    consume_link_token,
    make_link_token,
    read_link_token,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/digest", tags=["digest"])
admin_router = APIRouter(prefix="/admin/digest", tags=["admin"])

HOUR = 3600
DAY = 86400
CONFIRM_SUBJECT = "Confirm your AgentAvow monthly email"
SENT_MESSAGE = "Check your email and click the link to confirm."


class DigestSubscribeRequest(BaseModel):
    email: EmailStr = Field(..., max_length=254)
    # Hidden from people in the form; a bot that fills it gets the same answer and
    # nothing is sent.
    website: str = Field("", max_length=200)


class DigestSubscribeAnswer(BaseModel):
    status: str
    message: str


class DigestPreviewAnswer(BaseModel):
    sent: bool
    count: int = 0
    items: int = 0
    month: str = ""
    # False when this month would be skipped (too few tools to name); the preview
    # still sends, with a banner saying so.
    would_send: bool = True
    skip_reason: str = ""


def _enabled() -> None:
    if not settings.digest_signup_enabled:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found")


def _digest_eligible(entity: Entity) -> bool:
    """An account that may get the digest: a person's, active, not suspended."""
    from datetime import datetime, timezone

    until = entity.suspended_until
    if until is not None and until.tzinfo is None:
        until = until.replace(tzinfo=timezone.utc)
    return (entity.type == EntityType.HUMAN and bool(entity.is_active)
            and (until is None or until <= datetime.now(timezone.utc)))


async def _complained(db: AsyncSession, email: str) -> bool:
    """Whether this address ever marked our email as spam. Fail-closed: when the
    answer can't be read, treat it as yes (the person can try again later)."""
    from sqlalchemy import select

    from src.email_events import recipient_hash
    from src.models import EmailAddressHealth

    try:
        n = await db.scalar(select(EmailAddressHealth.complaints).where(
            EmailAddressHealth.recipient_hash == recipient_hash(email)))
    except Exception:
        logger.warning("digest signup: complaint check failed", exc_info=False)
        return True
    return bool(n)


def _ttl_seconds() -> int:
    return settings.digest_confirm_ttl_hours * HOUR


def _route(name: str, token: str, **extra: str) -> str:
    q = "token=" + quote(token, safe="") + "".join(f"&{k}={quote(v)}" for k, v in extra.items())
    return f"{settings.api_v1_prefix}/digest/{name}?{q}"


def confirm_url(token: str) -> str:
    return settings.base_url.rstrip("/") + _route("confirm", token)


def render_confirm_email(url: str) -> str:
    from src.email import _load_template, postal_address_line

    return _load_template(
        "digest_confirm.html",
        _raw={"postal_line": postal_address_line()},
        confirm_url=url,
        ttl_hours=str(settings.digest_confirm_ttl_hours),
        fallback=f"Confirm to get the AgentAvow monthly email: {url}",
    )


async def _send_confirm(email: str, html: str) -> None:
    """The send itself, after the answer has gone. A failure is logged without the
    address."""
    from src.email import send_email

    try:
        if not await send_email(email, CONFIRM_SUBJECT, html, private=True,
                                kind="digest_confirm"):
            logger.warning("digest confirm email not sent")
    except Exception as exc:
        logger.warning("digest confirm email failed: %s", type(exc).__name__)


@router.post("/subscribe", response_model=DigestSubscribeAnswer,
             status_code=status.HTTP_202_ACCEPTED,
             responses={429: {"description": "Too many requests from this network"}})
async def subscribe(body: DigestSubscribeRequest, request: Request,
                    background: BackgroundTasks,
                    db: AsyncSession = Depends(get_db)) -> DigestSubscribeAnswer:
    """Sign up for the monthly email: sends one confirm email. No sign-in, nothing
    stored. The same answer every time (see the module docstring)."""
    _enabled()
    answer = DigestSubscribeAnswer(status="sent", message=SENT_MESSAGE)
    ip = _get_client_ip(request)
    await _limit(f"digest_signup:ip:h:{ip}", settings.digest_signup_per_ip_per_hour, HOUR)
    await _limit(f"digest_signup:ip:d:{ip}", settings.digest_signup_per_ip_per_day, DAY)
    if body.website.strip():
        return answer
    email = str(body.email).strip().lower()
    if not await _limiter.check(f"digest_signup:addr:{address_key(email)}",
                                settings.digest_signup_per_address_per_day, DAY):
        return answer
    if await _complained(db, email):
        # Marked our email as spam before: send nothing, answer the same.
        return answer
    token = make_link_token(PURPOSE_DIGEST_CONFIRM, email)
    background.add_task(_send_confirm, email, render_confirm_email(confirm_url(token)))
    return answer


def _expired_page() -> HTMLResponse:
    return _page(
        "This link has expired or was already used",
        "Confirm links work once, for a limited time. If you haven't signed up yet, enter "
        "your email again at the bottom of any page on AgentAvow.", 400)


def _signed_up_page() -> HTMLResponse:
    return _page(
        "You're signed up",
        "Once a month we'll email you the new tools we found that read Do not connect. "
        "Every email has a Turn off link that needs no sign-in.")


@router.get("/confirm", response_class=HTMLResponse,
            responses={400: {"description": "The link is damaged or expired"}})
async def confirm_page(token: str = Query(..., max_length=MAX_TOKEN_LENGTH)):
    """The confirm link: a page with one button. Opening the link changes nothing."""
    _enabled()
    if read_link_token(PURPOSE_DIGEST_CONFIRM, token, _ttl_seconds()) is None:
        return _expired_page()
    return _page(
        "Get the monthly email?",
        "Once a month: the new tools we found that read Do not connect, with the reason, "
        "the trust score and the adoption score. Safety findings only.",
        action=_route("confirm", token), button="Yes, send me the monthly email")


@router.post("/confirm", response_class=HTMLResponse,
             responses={400: {"description": "The link is damaged, expired or used"}})
async def confirm(
    request: Request,
    token: str = Query(..., max_length=MAX_TOKEN_LENGTH),
    db: AsyncSession = Depends(get_db),
):
    """The confirm button: uses the link up and signs the address up. An address with
    an account turns that account's digest on instead of being stored again."""
    _enabled()
    data = await consume_link_token(db, PURPOSE_DIGEST_CONFIRM, token, _ttl_seconds())
    if data is None:
        return _expired_page()
    email = data["email"].strip().lower()

    from src.api.auth_service import get_entity_by_email
    from src.audit import log_action
    from src.email_events import clear_pause

    entity = await get_entity_by_email(db, email)
    if entity is not None:
        # The address has an account: its switch decides, never a second sign-up row.
        # An account that can't get the digest (deactivated, suspended, not a
        # person's) gets the same page and nothing is stored or changed.
        if not _digest_eligible(entity):
            await db.commit()  # keeps the link used up
            return _signed_up_page()
        if entity.digest_opt_out:
            entity.digest_opt_out = False
        await log_action(db, action="account.digest_on", entity_id=entity.id,
                         details={"source": "footer_signup"},
                         ip_address=_get_client_ip(request))
    else:
        await db.execute(
            pg_insert(DigestSubscriber).values(email=email)
            .on_conflict_do_nothing(index_elements=["email"]))
    # The link arrived: the address receives mail, so sending to it resumes.
    await clear_pause(db, email)
    await db.commit()
    return _signed_up_page()


@router.get("/unsubscribe", response_class=HTMLResponse)
async def unsubscribe_page(token: str = Query(..., max_length=128)):
    """The email's Turn off link: a page with one button (no sign-in). Opening the link
    changes nothing."""
    return _page(
        "Turn off the monthly email?",
        "You'll get no more monthly emails about unsafe tools. Alerts about tools you "
        "watch are separate and stay on.",
        action=_route("unsubscribe", token, page="1"), button="Turn off")


@router.post("/unsubscribe")
async def unsubscribe(
    token: str = Query(..., max_length=128),
    page: str = Query("", max_length=1),
    db: AsyncSession = Depends(get_db),
):
    """Turn the monthly email off for the address the email went to. A mail app's RFC
    8058 one-click request gets 200 JSON, always (an unknown code is already off). The
    page's button (``?page=1``) gets a page."""
    from src.jobs.monthly_digest import turn_off_by_token

    await turn_off_by_token(db, token)
    if page == "1":
        return _page("The monthly email is off",
                     "You won't get more monthly emails about unsafe tools from AgentAvow. "
                     "Changed your mind? Sign up again at the bottom of any page.")
    return {"status": "unsubscribed"}


@admin_router.post("/preview", response_model=DigestPreviewAnswer,
                   dependencies=[Depends(rate_limit_writes)])
async def send_preview(
    variant: str = Query("account", pattern="^(account|subscriber)$"),
    current: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
) -> DigestPreviewAnswer:
    """Send this month's digest, as it would go out now, to your own address (marked
    [Preview], with the first-time line for ``variant``: an account or a footer
    sign-up). Full admins only."""
    require_admin(current)
    from src.jobs.monthly_digest import send_preview as _send

    got = await _send(db, current, account=variant == "account")
    return DigestPreviewAnswer(**got) if "count" in got else DigestPreviewAnswer(sent=False)

