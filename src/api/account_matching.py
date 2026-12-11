"""One account per verified email: how every way in finds or makes the account.

An account is its verified email address. GitHub, Google and the emailed sign-in link
all land in the same account when they prove the same address.

The rules:

* **Proven address, no account:** a new account, its email confirmed.
* **Proven address, confirmed account:** sign in to that account.
* **Proven address, account whose email was never confirmed:** the proven sign-in wins.
  The email is marked confirmed, any password on the account is removed, and every
  session it had is ended. Otherwise someone could create an account with another
  person's address before they arrive, keep its password, and share the account once the
  real owner signs in.
* **Unproven address** (a provider that says it hasn't verified the address): never
  attaches to an account by email; see ``UnverifiedEmailInUseError``.
"""
from __future__ import annotations

import logging
import time
import uuid

from sqlalchemy.ext.asyncio import AsyncSession

from src.api.auth_service import generate_did_web, get_entity_by_email
from src.audit import log_action
from src.config import settings
from src.models import Entity, EntityType

logger = logging.getLogger(__name__)


class AccountUnavailableError(Exception):
    """The address belongs to something that can't sign in here (not a person)."""


class UnverifiedEmailInUseError(Exception):
    """A provider gave an address it hasn't verified, and an account already has it."""


def default_display_name(email: str) -> str:
    local = (email.split("@", 1)[0] or "").strip()
    return (local or "AgentAvow user")[:100]


async def end_all_sessions(entity_id: uuid.UUID) -> None:
    """Refuse every token issued to this account up to now (the same Redis mark a
    password change sets, read in deps.get_current_entity and /auth/refresh).

    The mark is one second in the past, so tokens issued right after it (this very
    sign-in) still work."""
    from src import cache

    await cache.set(
        f"token:inv:{entity_id}", int(time.time()) - 1,
        ttl=settings.jwt_refresh_token_expire_days * 86400,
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
        entity = Entity(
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
        db.add(entity)
        await db.flush()
        await log_action(db, action=f"auth.register.{method}", entity_id=entity.id,
                         ip_address=ip)
        return entity, True

    if entity.type != EntityType.HUMAN:
        raise AccountUnavailableError()

    if not entity.email_verified:
        had_password = bool(entity.password_hash)
        entity.email_verified = True
        entity.password_hash = None
        await db.flush()
        if had_password:
            await end_all_sessions(entity.id)
        await log_action(
            db, action="auth.email_confirmed_by_sign_in", entity_id=entity.id,
            details={"method": method, "password_removed": had_password},
            ip_address=ip,
        )

    if avatar_url and not entity.avatar_url:
        entity.avatar_url = avatar_url[:2000]
    if sso_provider_id and not entity.sso_provider_id:
        entity.sso_provider_id = sso_provider_id
    await db.flush()
    return entity, False


async def account_for_unverified_provider_email(
    db: AsyncSession,
    email: str,
    *,
    method: str,
    ip: str | None = None,
    display_name: str | None = None,
    avatar_url: str | None = None,
    sso_provider_id: str | None = None,
) -> Entity:
    """A provider sign-in whose address the provider has NOT verified. It never attaches
    to an existing account by email: with no account at that address it makes a new one
    (email unconfirmed); with one, it raises ``UnverifiedEmailInUseError``."""
    email = email.strip().lower()
    if await get_entity_by_email(db, email) is not None:
        raise UnverifiedEmailInUseError()
    entity_id = uuid.uuid4()
    entity = Entity(
        id=entity_id,
        type=EntityType.HUMAN,
        email=email,
        password_hash=None,
        display_name=(display_name or default_display_name(email))[:100],
        avatar_url=(avatar_url or "")[:2000] or None,
        email_verified=False,
        did_web=generate_did_web(entity_id),
        sso_provider_id=sso_provider_id,
        registration_ip=ip,
    )
    db.add(entity)
    await db.flush()
    await log_action(db, action=f"auth.register.{method}", entity_id=entity.id,
                     details={"email_verified": False}, ip_address=ip)
    return entity
