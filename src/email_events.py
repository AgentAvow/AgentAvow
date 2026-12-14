"""Email health: what happened to the emails we send, and pausing addresses that bounce.

* ``record_send``: every ``src.email.send_email`` call records one ``email_events`` row
  (sent, failed, or suppressed), with its kind (confirm, alert, digest, digest_confirm,
  sign_in, setup, welcome, account, other).
* ``record_provider_event``: Resend's webhook (src/api/resend_webhook_router.py) adds
  delivered, delayed, bounced, complained and failed rows, tied to the send by Resend's
  email id. A bounce counts toward the address's pause; a spam complaint pauses it at
  once.
* ``is_paused``: after ``settings.email_bounce_pause_after`` bounces, alerts, the digest
  and the welcome email to the address stop (``PAUSABLE_KINDS``); emails the person asks
  for and admin/ops emails still go. A
  sign-in by emailed link proves the address works again and lifts the pause
  (``clear_pause``).

No email body is stored, and never the address: a keyed hash of it
(``recipient_hash``) and its domain, and for ``REQUESTED_KINDS`` not even those (the
row only counts the send). Provider events are tied to an address only through a
recorded send that has one. Recording is fail-open: an email never fails
because its record couldn't be written.
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import re
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from src.config import settings
from src.models import EmailAddressHealth, EmailEvent

logger = logging.getLogger(__name__)

KINDS = ("confirm", "alert", "digest", "digest_confirm", "sign_in", "setup", "welcome",
         "account", "other")
# Sent because the person asked for it just now: never held back by a pause, and never
# tied to the address (counted only). Before the click there is no account and we
# promise not to keep the address; after a deletion there is none any more.
REQUESTED_KINDS = frozenset({"confirm", "digest_confirm", "sign_in", "setup", "account"})
# Held back while an address is paused. Emails people ask for and admin/ops emails
# ("other") always go.
PAUSABLE_KINDS = frozenset({"alert", "digest", "welcome"})
# Rows older than this are pruned by the daily cleanup (prune_email_events).
RETENTION_DAYS = 180
# The events the dashboard counts, in order.
DASHBOARD_EVENTS = ("sent", "delivered", "bounced", "complained", "failed")

# Resend webhook type -> our event.
PROVIDER_EVENTS = {
    "email.delivered": "delivered",
    "email.delivery_delayed": "delayed",
    "email.bounced": "bounced",
    "email.complained": "complained",
    "email.failed": "failed",
}

_ADDRESS = re.compile(r"[^\s<>\"'@]+@[^\s<>\"'@]+")


def normalize_kind(kind: str | None) -> str:
    return kind if kind in KINDS else "other"


def recipient_hash(email: str) -> str:
    """A keyed one-way hash of the address (never the address itself)."""
    norm = (email or "").strip().lower().encode("utf-8")
    return hmac.new(_hash_key(), norm, hashlib.sha256).hexdigest()


def _hash_key() -> bytes:
    """``settings.email_event_hash_key`` when set (keeps pauses and history across a
    JWT_SECRET rotation), else derived from the JWT secret."""
    if settings.email_event_hash_key:
        return ("email-events|" + settings.email_event_hash_key).encode("utf-8")
    return ("email-events|" + settings.jwt_secret).encode("utf-8")


def recipient_domain(email: str) -> str | None:
    _, _, domain = (email or "").strip().lower().rpartition("@")
    return domain[:253] or None


# A display name before an address ("Jane Doe <jane@x>") or a quoted name.
_NAMED = re.compile(r'"[^"]*"\s*<[^<>]*@[^<>]*>'
                    r'|[A-Za-z][^\s,;:()<>"@]*(?:\s+[A-Za-z][^\s,;:()<>"@]*){0,2}'
                    r'\s*<[^<>]*@[^<>]*>')


def clean_error(text: str | None) -> str | None:
    """A short reason, with any address, and a name written next to one, taken out."""
    if not text:
        return None
    text = _NAMED.sub("<address>", str(text))
    return _ADDRESS.sub("<address>", text).strip()[:300] or None


async def prune_email_events(db: AsyncSession) -> int:
    """Delete email_events rows older than RETENTION_DAYS. Returns how many."""
    from datetime import timedelta

    from sqlalchemy import delete

    cutoff = datetime.now(timezone.utc) - timedelta(days=RETENTION_DAYS)
    res = await db.execute(delete(EmailEvent).where(EmailEvent.created_at < cutoff))
    await db.flush()
    return res.rowcount or 0


async def _with_session(fn):
    from src import database

    async with database.async_session() as s:
        result = await fn(s)
        await s.commit()
        return result


async def record_send(kind: str | None, to: str, event: str, *,
                      provider_id: str | None = None, error: str | None = None) -> None:
    """Record one send (``event``: sent, failed or suppressed). Fail-open."""
    if not settings.email_events_enabled:
        return

    kind = normalize_kind(kind)
    anonymous = kind in REQUESTED_KINDS

    async def _add(s: AsyncSession):
        s.add(EmailEvent(kind=kind, event=event,
                         recipient_hash=None if anonymous else recipient_hash(to),
                         recipient_domain=None if anonymous else recipient_domain(to),
                         provider_id=(provider_id or None) and provider_id[:64],
                         error=clean_error(error)))

    try:
        await _with_session(_add)
    except Exception as exc:
        logger.debug("email event not recorded: %s", type(exc).__name__)


async def is_paused(to: str) -> bool:
    """Whether sending to this address is paused. Fail-open (False)."""
    if not settings.email_events_enabled:
        return False

    async def _get(s: AsyncSession):
        return await s.scalar(select(EmailAddressHealth.paused_at).where(
            EmailAddressHealth.recipient_hash == recipient_hash(to)))

    try:
        return (await _with_session(_get)) is not None
    except Exception as exc:
        logger.debug("email pause check skipped: %s", type(exc).__name__)
        return False


async def paused_in(db: AsyncSession, email: str | None) -> bool:
    """Whether sending to this address is paused, read in the caller's session."""
    if not email:
        return False
    return (await db.scalar(select(EmailAddressHealth.paused_at).where(
        EmailAddressHealth.recipient_hash == recipient_hash(email)))) is not None


async def clear_pause(db: AsyncSession, email: str | None) -> None:
    """Send to this address again (it just proved it receives mail, or the person
    asked). Bounce and complaint counts start over."""
    if not email:
        return
    row = await db.get(EmailAddressHealth, recipient_hash(email))
    if row is not None and (row.paused_at is not None or row.bounces or row.complaints):
        row.paused_at = None
        row.bounces = 0
        row.complaints = 0
        await db.flush()


def _first_recipient(data: dict) -> str:
    to = data.get("to")
    if isinstance(to, list) and to:
        to = to[0]
    return to if isinstance(to, str) else ""


def _reason(event: str, data: dict) -> str | None:
    for key in ("bounce", "failed", "complaint"):
        part = data.get(key)
        if isinstance(part, dict):
            bits = [str(part.get(k)) for k in ("type", "subType", "message", "reason")
                    if part.get(k)]
            if bits:
                return " · ".join(bits)
        elif isinstance(part, str) and part:
            return part
    return event if event in ("bounced", "complained", "failed") else None


async def record_provider_event(db: AsyncSession, payload: dict,
                                webhook_id: str | None) -> str | None:
    """Store one Resend webhook event; count bounces and complaints toward the pause.
    Returns the event recorded, or None (ignored type, or a delivery seen before)."""
    event = PROVIDER_EVENTS.get(str(payload.get("type") or ""))
    data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
    if event is None:
        return None
    to = _first_recipient(data)
    provider_id = str(data.get("email_id") or "")[:64] or None
    # Tie the event to an address only through the send it belongs to, and only when
    # that send kept one (not for REQUESTED_KINDS).
    kind, h = "other", None
    if provider_id:
        sent = (await db.execute(
            select(EmailEvent.kind, EmailEvent.recipient_hash)
            .where(EmailEvent.provider_id == provider_id, EmailEvent.event == "sent")
            .limit(1))).first()
        if sent is not None:
            kind, h = sent[0], sent[1]
    if h is not None and to and recipient_hash(to) != h:
        h = None  # not the address we sent to: count it, don't tie it
    stored = await db.execute(
        pg_insert(EmailEvent).values(
            kind=kind, event=event, recipient_hash=h,
            recipient_domain=recipient_domain(to) if h else None, provider_id=provider_id,
            webhook_id=(webhook_id or None) and webhook_id[:64],
            error=clean_error(_reason(event, data)),
        ).on_conflict_do_nothing(index_elements=["webhook_id"]).returning(EmailEvent.id))
    if stored.scalar_one_or_none() is None:
        return None  # this delivery was counted already
    if event in ("bounced", "complained") and h is not None:
        row = await db.get(EmailAddressHealth, h)
        if row is None:
            row = EmailAddressHealth(recipient_hash=h, bounces=0, complaints=0)
            db.add(row)
        if event == "bounced":
            row.bounces = (row.bounces or 0) + 1
        else:
            row.complaints = (row.complaints or 0) + 1
        if row.paused_at is None and (
                event == "complained" or row.bounces >= settings.email_bounce_pause_after):
            row.paused_at = datetime.now(timezone.utc)
            logger.info("email: sending paused for an address after %s", event)
        await db.flush()
    return event
