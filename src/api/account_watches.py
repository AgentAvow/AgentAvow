"""Watches belong to accounts.

* ``watch_for_account``: add (or turn back on) a watch for an account, within the free
  limit (``settings.free_watch_limit`` watches that are on; paused ones don't count).
* ``attach_email_watches``: the watches someone made by email before accounts existed
  (``email_watches``, #619) move into their account the first time that address signs
  in. Each keeps its unsubscribe code, so links in emails already sent keep working.
* ``ensure_unsubscribe_token``: every account watch's alert emails carry a one-click
  unsubscribe link (no sign-in).
"""
from __future__ import annotations

import logging
import secrets
import uuid

from sqlalchemy import delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from src.config import settings
from src.models import EmailWatch, Entity, ToolWatch

logger = logging.getLogger(__name__)


def watch_limit_message() -> str:
    n = settings.free_watch_limit
    return f"You're watching {n} tools. Stop one, or ask us about teams."


async def active_watch_count(db: AsyncSession, entity_id: uuid.UUID) -> int:
    return int(await db.scalar(
        select(func.count()).select_from(ToolWatch).where(
            ToolWatch.watcher_id == entity_id, ToolWatch.active.is_(True))) or 0)


async def at_watch_limit(db: AsyncSession, entity_id: uuid.UUID) -> bool:
    return await active_watch_count(db, entity_id) >= settings.free_watch_limit


def new_unsubscribe_token() -> str:
    return secrets.token_urlsafe(32)


async def ensure_unsubscribe_token(db: AsyncSession, w: ToolWatch) -> str:
    """The watch's one-click unsubscribe code, made the first time it's needed."""
    if not w.unsubscribe_token:
        w.unsubscribe_token = new_unsubscribe_token()
        await db.flush()
    return w.unsubscribe_token


async def watch_for_account(
    db: AsyncSession, entity_id: uuid.UUID, surface: str, owner: str, repo: str,
) -> tuple[ToolWatch | None, str]:
    """Watch a tool for an account. Returns ``(watch, status)``: "exists" (already on),
    "resumed" (was paused, now on), "created", or "limit" (``(None, "limit")``: the
    account already has the free limit of watches on). A new watch has no baseline:
    the re-scan loop's first pass sets it without alerting."""
    w = (await db.execute(select(ToolWatch).where(
        ToolWatch.watcher_id == entity_id, ToolWatch.surface == surface,
        ToolWatch.owner == owner, ToolWatch.repo == repo,
    ))).scalar_one_or_none()
    if w is not None and w.active:
        return w, "exists"
    if await at_watch_limit(db, entity_id):
        return None, "limit"
    if w is not None:
        w.active = True
        await db.flush()
        return w, "resumed"
    w = ToolWatch(watcher_id=entity_id, surface=surface, owner=owner, repo=repo,
                  unsubscribe_token=new_unsubscribe_token())
    db.add(w)
    await db.flush()
    return w, "created"


async def attach_email_watches(db: AsyncSession, entity: Entity) -> int:
    """Move the watches made by email to this account's address into the account.
    Only for a confirmed address. Returns how many moved. Not subject to the free
    limit: nothing that was already watched is dropped.

    * A tool the account already watches keeps the account's watch; it takes the email
      watch's unsubscribe code if it had none (old links keep working), and is turned
      back on if paused, since the email watch was on.
    * The old form asked for the digest with an unticked box: if none of the moved
      watches ticked it and the account never chose, the digest stays off for it."""
    if not entity.email or not entity.email_verified:
        return 0
    email = entity.email.strip().lower()
    rows = (await db.execute(
        select(EmailWatch).where(EmailWatch.email == email))).scalars().all()
    if not rows:
        return 0
    moved = 0
    for ew in rows:
        mine = (await db.execute(select(ToolWatch).where(
            ToolWatch.watcher_id == entity.id, ToolWatch.surface == ew.surface,
            ToolWatch.owner == ew.owner, ToolWatch.repo == ew.repo))).scalar_one_or_none()
        if mine is None:
            # One statement, so the row is never without an owner (ck_tool_watch_owner).
            res = await db.execute(
                update(ToolWatch).where(ToolWatch.email_watch_id == ew.id)
                .values(watcher_id=entity.id, email_watch_id=None,
                        unsubscribe_token=ew.unsubscribe_token))
            moved += res.rowcount or 0
            token_kept = True
        else:
            token_kept = False
            if not mine.active:
                mine.active = True
        # The email watch itself goes (its tool_watches row, if still tied, with it).
        await db.execute(delete(EmailWatch).where(EmailWatch.id == ew.id))
        if mine is not None and not mine.unsubscribe_token and not token_kept:
            await db.flush()
            mine.unsubscribe_token = ew.unsubscribe_token
        await db.flush()
    await db.flush()
    from src.audit import log_action

    if not any(ew.digest for ew in rows) and not await digest_chosen(db, entity.id):
        entity.digest_opt_out = True
        await log_action(db, action="account.digest_off", entity_id=entity.id,
                         details={"source": "email_watch_unticked"})
    if moved:
        await log_action(db, action="watch.moved_to_account", entity_id=entity.id,
                         details={"count": moved})
    return moved


async def digest_chosen(db: AsyncSession, entity_id: uuid.UUID) -> bool:
    """Whether the account ever turned the digest on or off itself."""
    from src.models import AuditLog

    return (await db.scalar(select(AuditLog.id).where(
        AuditLog.entity_id == entity_id,
        AuditLog.action.in_(("account.digest_on", "account.digest_off"))).limit(1))
    ) is not None
