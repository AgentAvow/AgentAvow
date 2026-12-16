"""One account per verified email: how every way in finds or makes the account.

An account is its verified email address. GitHub, Google and the emailed sign-in link
all land in the same account when they prove the same address.

The rules:

* **Proven address, no account:** a new account, its email confirmed.
* **Proven address, confirmed account:** sign in to that account.
* **Proven address, account whose email was never confirmed:** the proven sign-in wins.
  The email is marked confirmed and everything someone else could have attached first
  is cut off (``_secure_unproven_account``): password, sessions, API keys, another
  GitHub/Google link, linked accounts, webhooks. Otherwise someone could create an
  account with another person's address before they arrive and keep a way in.
* **Unproven address** (a provider that says it hasn't verified the address): refused;
  no account is made or attached.
"""
from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone

from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from src.api.auth_service import (
    generate_did_web,
    get_entity_by_email,
    lift_expired_suspension,
)
from src.audit import log_action
from src.models import Entity, EntityType

logger = logging.getLogger(__name__)


class AccountUnavailableError(Exception):
    """The address belongs to something that can't sign in here (not a person)."""


def default_display_name(email: str) -> str:
    local = (email.split("@", 1)[0] or "").strip()
    return (local or "AgentAvow user")[:100]


async def end_all_sessions(db: AsyncSession, entity_id: uuid.UUID) -> int:
    """Refuse every token issued to this account up to now: bump
    ``Entity.token_version`` in the caller's transaction and return the new value.

    Every access and refresh token carries the version it was issued under (``tv``);
    deps.get_current_entity, /auth/refresh and the WebSocket check refuse a mismatch.
    Postgres is the record, so the end survives a Redis eviction, and it has no
    timestamp, so a token issued in the same second is refused too. Tokens issued after
    this call (this very sign-in) must read the new value: the in-session Entity, if
    loaded, is updated here."""
    from sqlalchemy import update
    from sqlalchemy.orm.attributes import set_committed_value
    from sqlalchemy.orm.util import identity_key

    new_version = (await db.execute(
        update(Entity)
        .where(Entity.id == entity_id)
        .values(token_version=Entity.token_version + 1)
        .returning(Entity.token_version)
        .execution_options(synchronize_session=False)
    )).scalar_one_or_none()
    loaded = db.identity_map.get(identity_key(Entity, entity_id))
    if loaded is not None and new_version is not None:
        set_committed_value(loaded, "token_version", new_version)
    # Phone-widget stats keys (src/api/stats_widget_router.py) are bearer credentials
    # too: every path that ends all sessions (sign out everywhere, password reset,
    # deactivation and suspension) revokes them as well.
    from datetime import datetime, timezone

    from src.models import StatsWidgetKey

    await db.execute(
        update(StatsWidgetKey)
        .where(StatsWidgetKey.entity_id == entity_id, StatsWidgetKey.revoked_at.is_(None))
        .values(revoked_at=datetime.now(timezone.utc))
        .execution_options(synchronize_session=False)
    )
    return int(new_version or 0)


async def _secure_unproven_account(
    db: AsyncSession, entity: Entity, *, method: str, ip: str | None,
    sso_provider_id: str | None,
) -> None:
    """An account whose email was never confirmed is about to be confirmed by the
    person who proved the address. Whatever someone else may have attached to it before
    that is cut off: its password, every session, its API keys, a GitHub/Google link
    that isn't the one proving the address now, linked accounts and alert or event
    webhooks."""
    from sqlalchemy import delete, update

    from src.models import AlertWebhook, APIKey, LinkedAccount, WebhookSubscription

    now = datetime.now(timezone.utc)
    had_password = bool(entity.password_hash)
    entity.email_verified = True
    entity.password_hash = None
    if entity.sso_provider_id and entity.sso_provider_id != sso_provider_id:
        entity.sso_provider_id = None
    await db.execute(update(APIKey).where(APIKey.entity_id == entity.id,
                                          APIKey.is_active.is_(True))
                     .values(is_active=False, revoked_at=now))
    await db.execute(update(WebhookSubscription).where(
        WebhookSubscription.entity_id == entity.id).values(is_active=False))
    await db.execute(delete(AlertWebhook).where(AlertWebhook.entity_id == entity.id))
    await db.execute(delete(LinkedAccount).where(LinkedAccount.entity_id == entity.id))
    await db.flush()
    await end_all_sessions(db, entity.id)
    await log_action(
        db, action="auth.email_confirmed_by_sign_in", entity_id=entity.id,
        details={"method": method, "password_removed": had_password},
        ip_address=ip,
    )


async def account_for_proven_email(
    db: AsyncSession,
    email: str,
    *,
    method: str,
    ip: str | None = None,
    display_name: str | None = None,
    avatar_url: str | None = None,
    sso_provider_id: str | None = None,
) -> tuple[Entity, bool]:
    """The account for an address the person just proved they control (``method``:
    "email_link", "google" or "github"). Returns ``(entity, created)``.

    Raises ``AccountUnavailableError`` when the address belongs to a non-person entity. The
    caller checks ``entity.is_active``."""
    email = email.strip().lower()
    entity = await get_entity_by_email(db, email)
    if entity is None:
        entity_id = uuid.uuid4()
        fresh = Entity(
            id=entity_id,
            type=EntityType.HUMAN,
            email=email,
            password_hash=None,
            display_name=(display_name or default_display_name(email))[:100],
            avatar_url=(avatar_url or "")[:2000] or None,
            email_verified=True,
            did_web=generate_did_web(entity_id),
            sso_provider_id=sso_provider_id,
            registration_ip=ip,
        )
        try:
            # A savepoint: two first sign-ins for one address at once must not 500.
            async with db.begin_nested():
                db.add(fresh)
                await db.flush()
        except IntegrityError:
            entity = await get_entity_by_email(db, email)
            if entity is None:
                raise
        else:
            await log_action(db, action=f"auth.register.{method}", entity_id=fresh.id,
                             ip_address=ip)
            return fresh, True

    if entity.type != EntityType.HUMAN:
        raise AccountUnavailableError()
    # A suspension that has run out ends here: the old sessions were ended when it
    # started, so this sign-in is how the account comes back.
    await lift_expired_suspension(db, entity)

    if not entity.email_verified:
        await _secure_unproven_account(db, entity, method=method, ip=ip,
                                       sso_provider_id=sso_provider_id)

    if avatar_url and not entity.avatar_url:
        entity.avatar_url = avatar_url[:2000]
    if sso_provider_id and not entity.sso_provider_id:
        entity.sso_provider_id = sso_provider_id
    await db.flush()
    return entity, False
