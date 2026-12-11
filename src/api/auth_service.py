from __future__ import annotations

import logging
import secrets
import uuid
from datetime import datetime, timedelta, timezone

import jwt
from pwdlib import PasswordHash
from pwdlib.exceptions import PwdlibError
from pwdlib.hashers.bcrypt import BcryptHasher
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from src.config import settings
from src.models import (
    EmailVerification,
    Entity,
    EntityType,
    PasswordResetToken,
    TokenBlacklist,
)

# bcrypt cost for every stored password. tests/conftest.py swaps in a cheaper
# hasher for the suite; nothing in the app lowers it.
PASSWORD_HASH_ROUNDS = 12
_pwd_hasher = PasswordHash((BcryptHasher(rounds=PASSWORD_HASH_ROUNDS),))

logger = logging.getLogger(__name__)

# bcrypt only reads the first 72 bytes of a password, and bcrypt 5 raises
# ValueError instead of truncating. The limit is in UTF-8 bytes, not
# characters: "€" is one character and three bytes.
MAX_PASSWORD_BYTES = 72
PASSWORD_TOO_LONG_MESSAGE = f"Password is too long: at most {MAX_PASSWORD_BYTES} bytes"

# Checked against the stored hash in place of an over-long password, so a
# login with one costs the same bcrypt work as a wrong password.
_TIMING_DUMMY_PASSWORD = "timing-attack-dummy"


class PasswordTooLongError(ValueError):
    """A password bcrypt cannot hash: more than MAX_PASSWORD_BYTES in UTF-8."""


def password_too_long(password: str) -> bool:
    return len(password.encode("utf-8")) > MAX_PASSWORD_BYTES


def hash_password(password: str) -> str:
    if password_too_long(password):
        raise PasswordTooLongError(PASSWORD_TOO_LONG_MESSAGE)
    return _pwd_hasher.hash(password)


def verify_password(plain: str, hashed: str) -> bool:
    """Check a password against a stored hash.

    An over-long password is a wrong password: it could never have been
    hashed, so it returns False after the same bcrypt work as a real check.
    """
    too_long = password_too_long(plain)
    try:
        matched = _pwd_hasher.verify(
            _TIMING_DUMMY_PASSWORD if too_long else plain, hashed,
        )
    except (ValueError, PwdlibError):
        # Defensive: the hasher rejected the input or the stored hash.
        # Treat it as a failed check, never a 500.
        logger.warning("Password check failed inside the hasher; treated as no match")
        return False
    return matched and not too_long


def sign_in_now() -> int:
    """The ``auth_time`` for a token minted by a real sign-in (an emailed link or code,
    Google, GitHub, SSO): now, in Unix seconds."""
    return int(datetime.now(timezone.utc).timestamp())


def create_access_token(
    entity_id: uuid.UUID, entity_type: str, *, token_version: int = 0,
    auth_time: int | None = None,
) -> str:
    """``token_version`` is the account's ``Entity.token_version`` at issue time (the
    ``tv`` claim): the token is refused once it no longer matches. Pass it at every
    issue site; a forgotten one fails closed after the account's first bump.

    ``auth_time``: when the person last really signed in (``sign_in_now()`` at a
    sign-in; /auth/refresh copies it from the refresh token and never renews it).
    Sensitive routes (changing the email) ask for a recent one; a token without it
    counts as an old sign-in."""
    expire = datetime.now(timezone.utc) + timedelta(
        minutes=settings.jwt_access_token_expire_minutes
    )
    payload = {
        "sub": str(entity_id),
        "type": entity_type,
        "exp": expire,
        "iat": datetime.now(timezone.utc),
        "kind": "access",
        "jti": secrets.token_urlsafe(16),
        "tv": int(token_version or 0),
    }
    if auth_time is not None:
        payload["auth_time"] = int(auth_time)
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def auth_time_of(payload: dict | None) -> int | None:
    """A decoded token's ``auth_time``, or None when it has none (or a bad one)."""
    raw = (payload or {}).get("auth_time")
    if isinstance(raw, bool) or not isinstance(raw, int):
        return None
    return raw


def signed_in_recently(payload: dict | None, minutes: int, *, skew: int = 60) -> bool:
    """True when the token's ``auth_time`` is no older than ``minutes`` (a little clock
    skew allowed for one that sits in the future). A token without one is never
    recent: sensitive routes (changing the email, deleting the account) then ask the
    person to sign in again."""
    at = auth_time_of(payload)
    if at is None:
        return False
    age = int(datetime.now(timezone.utc).timestamp()) - at
    return -skew <= age <= minutes * 60


def create_refresh_token(entity_id: uuid.UUID, *, token_version: int = 0,
                         auth_time: int | None = None) -> str:
    expire = datetime.now(timezone.utc) + timedelta(days=settings.jwt_refresh_token_expire_days)
    payload = {
        "sub": str(entity_id),
        "exp": expire,
        "iat": datetime.now(timezone.utc),
        "kind": "refresh",
        "jti": secrets.token_urlsafe(16),
        "tv": int(token_version or 0),
    }
    if auth_time is not None:
        payload["auth_time"] = int(auth_time)
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def token_version_matches(payload: dict, entity: Entity) -> bool:
    """True when the token's ``tv`` is the account's current ``token_version``.

    A token without ``tv`` (issued before migration t41) counts as version 0, so it
    keeps working until the account's first bump."""
    tv = payload.get("tv", 0)
    if isinstance(tv, bool) or not isinstance(tv, int):
        return False
    return tv == (entity.token_version or 0)


async def legacy_invalidated(entity_id: object, payload: dict) -> bool:
    """The old Redis "end all sessions" mark (``token:inv:<id>``), still honoured so
    sessions ended before ``token_version`` existed stay ended.

    No code writes it any more; Postgres (``Entity.token_version``) is the record. It
    can go once every refresh token issued before t41 has expired (30 days after the
    deploy). Fails open on purpose: an evicted or unreachable key only drops this
    extra check, never the token_version one."""
    from src import cache

    try:
        inv_ts = await cache.get(f"token:inv:{entity_id}")
    except Exception:
        return False
    return inv_ts is not None and payload.get("iat", 0) <= inv_ts


def decode_token(token: str) -> dict | None:
    try:
        return jwt.decode(
            token,
            settings.jwt_secret,
            algorithms=[settings.jwt_algorithm],
            options={"require": ["exp", "iat", "sub"]},
        )
    except jwt.PyJWTError:
        return None


def generate_did_web(entity_id: uuid.UUID) -> str:
    return f"did:web:agentgraph.co:users:{entity_id}"


async def register_human(
    db: AsyncSession,
    email: str,
    password: str,
    display_name: str,
    registration_ip: str | None = None,
) -> Entity:
    entity_id = uuid.uuid4()
    email = email.lower()
    entity = Entity(
        id=entity_id,
        type=EntityType.HUMAN,
        email=email,
        password_hash=hash_password(password),
        display_name=display_name,
        did_web=generate_did_web(entity_id),
        registration_ip=registration_ip,
    )
    db.add(entity)
    await db.flush()
    return entity


async def get_entity_by_email(db: AsyncSession, email: str) -> Entity | None:
    result = await db.execute(
        select(Entity).where(func.lower(Entity.email) == email.lower())
    )
    return result.scalar_one_or_none()


async def get_entity_by_id(db: AsyncSession, entity_id: uuid.UUID) -> Entity | None:
    return await db.get(Entity, entity_id)


async def create_verification_token(db: AsyncSession, entity_id: uuid.UUID) -> str:
    """Create an email verification token (valid for 24 hours).

    Invalidates any previous unused tokens for the same entity.
    """
    # Invalidate old unused tokens for this entity
    await db.execute(
        update(EmailVerification)
        .where(
            EmailVerification.entity_id == entity_id,
            EmailVerification.is_used.is_(False),
        )
        .values(is_used=True)
    )

    token = secrets.token_urlsafe(48)
    verification = EmailVerification(
        id=uuid.uuid4(),
        entity_id=entity_id,
        token=token,
        expires_at=datetime.now(timezone.utc) + timedelta(hours=24),
    )
    db.add(verification)
    await db.flush()
    return token


async def verify_email_token(db: AsyncSession, token: str) -> Entity | None:
    """Verify an email token and mark the entity as verified."""
    result = await db.execute(
        select(EmailVerification).where(
            EmailVerification.token == token,
            EmailVerification.is_used.is_(False),
        )
    )
    verification = result.scalar_one_or_none()
    if verification is None:
        return None

    if verification.expires_at < datetime.now(timezone.utc):
        return None

    entity = await db.get(Entity, verification.entity_id)
    if entity is None:
        return None

    verification.is_used = True
    entity.email_verified = True
    await db.flush()
    return entity


async def authenticate_human(
    db: AsyncSession, email: str, password: str
) -> Entity | None:
    email = email.lower()
    entity = await get_entity_by_email(db, email)
    if entity is None:
        # Prevent timing attacks — hash a dummy to consume same time as real verify
        _pwd_hasher.hash("timing-attack-dummy")
        return None
    if not entity.password_hash:
        # OAuth-only user — no password set, can't authenticate via password
        return None
    if not verify_password(password, entity.password_hash):
        return None
    await lift_expired_suspension(db, entity)
    if not entity.is_active:
        return None
    return entity


async def lift_expired_suspension(db: AsyncSession, entity: Entity) -> None:
    """Reactivate an account whose suspension has run out.

    Suspending ends every session (cascade_deactivate bumps token_version), so the
    account comes back through a fresh sign-in, not an old token: every sign-in path
    calls this before it checks ``is_active``, once the person is proven (password,
    proven address), as get_current_entity does. Never on an unproven request: use
    ``suspension_over`` there."""
    if suspension_over(entity):
        entity.is_active = True
        entity.suspended_until = None
        await db.flush()


def suspension_over(entity: Entity) -> bool:
    """The account is inactive only because of a timed suspension that has run out.
    Read-only: for checks made before the person has proven who they are.

    Only a timed suspension leaves ``suspended_until`` set: every other deactivation
    goes through cascade_deactivate, which clears it, and the suspend route sets it
    after the cascade."""
    return (not entity.is_active and entity.suspended_until is not None
            and datetime.now(timezone.utc) >= entity.suspended_until)


# --- Password Reset ---


async def create_password_reset_token(
    db: AsyncSession, entity_id: uuid.UUID,
) -> str:
    """Create a password reset token (valid for 1 hour).

    Invalidates any previous unused tokens for the same entity.
    """
    # Invalidate old unused tokens for this entity
    await db.execute(
        update(PasswordResetToken)
        .where(
            PasswordResetToken.entity_id == entity_id,
            PasswordResetToken.is_used.is_(False),
        )
        .values(is_used=True)
    )

    token = secrets.token_urlsafe(48)
    reset = PasswordResetToken(
        id=uuid.uuid4(),
        entity_id=entity_id,
        token=token,
        expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
    )
    db.add(reset)
    await db.flush()
    return token


async def verify_password_reset_token(
    db: AsyncSession, token: str,
) -> Entity | None:
    """Verify a password reset token and return the associated entity."""
    result = await db.execute(
        select(PasswordResetToken).where(
            PasswordResetToken.token == token,
            PasswordResetToken.is_used.is_(False),
        )
    )
    reset = result.scalar_one_or_none()
    if reset is None:
        return None
    if reset.expires_at < datetime.now(timezone.utc):
        return None

    entity = await db.get(Entity, reset.entity_id)
    if entity is None:
        return None

    reset.is_used = True
    await db.flush()
    return entity


# --- Token Blacklist ---


async def blacklist_token(
    db: AsyncSession, jti: str, entity_id: uuid.UUID, expires_at: datetime,
) -> None:
    """Add a JWT token ID to the blacklist.

    Handles duplicate key gracefully (concurrent refresh race condition).
    """
    from sqlalchemy.exc import IntegrityError as SAIntegrityError

    entry = TokenBlacklist(
        id=uuid.uuid4(),
        jti=jti,
        entity_id=entity_id,
        expires_at=expires_at,
    )
    db.add(entry)
    try:
        await db.flush()
    except SAIntegrityError:
        await db.rollback()
        # Token already blacklisted by a concurrent request — safe to ignore


async def cleanup_expired_blacklist(db: AsyncSession) -> int:
    """Delete expired entries from the token blacklist. Returns count removed."""
    from sqlalchemy import delete

    result = await db.execute(
        delete(TokenBlacklist).where(
            TokenBlacklist.expires_at < datetime.now(timezone.utc)
        )
    )
    await db.flush()
    return result.rowcount


async def is_token_blacklisted(db: AsyncSession, jti: str) -> bool:
    """Check if a token has been blacklisted."""
    result = await db.scalar(
        select(TokenBlacklist).where(TokenBlacklist.jti == jti)
    )
    return result is not None


async def claim_refresh_jti(
    db: AsyncSession, jti: str, entity_id: uuid.UUID, expires_at: datetime,
) -> bool:
    """Blacklist a refresh token's jti as it is used, atomically.

    ``INSERT ... ON CONFLICT (jti) DO NOTHING RETURNING``: of two refreshes racing with
    the same token, exactly one inserts the row and gets True; the other waits on the
    unique index, then sees the conflict and gets False. Only the winner may issue new
    tokens."""
    from sqlalchemy.dialects.postgresql import insert as pg_insert

    stmt = (
        pg_insert(TokenBlacklist)
        .values(id=uuid.uuid4(), jti=jti, entity_id=entity_id, expires_at=expires_at)
        .on_conflict_do_nothing(index_elements=[TokenBlacklist.jti])
        .returning(TokenBlacklist.id)
    )
    return (await db.execute(stmt)).scalar_one_or_none() is not None
