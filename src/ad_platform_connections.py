"""Ad platform connections made from the admin dashboard (table ad_platform_connections).

The credentials an admin pastes (app id, app secret) and the ones the OAuth consent
returns (refresh token, ad account) are stored as Fernet ciphertext with the
WEBHOOK_ENCRYPTION_KEY that already protects webhook signing secrets
(src/encryption.py). Unlike ``encrypt_secret``, ``seal`` never falls back to plaintext:
without the key nothing is stored (``ConnectionCryptoError``).
"""
from __future__ import annotations

import json
import logging

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.models import AdPlatformConnection

logger = logging.getLogger(__name__)

REDDIT = "reddit"
# The admin's own Google account, read-only Search Console (src/gsc_report.py,
# src/api/admin_gsc_router.py). Not an ad platform, but the same sealed storage.
GOOGLE_SEARCH_CONSOLE = "google_search_console"
_PREFIX = "enc:"


class ConnectionCryptoError(Exception):
    """The encryption key is missing, or a stored value does not decrypt with it."""


def _fernet():
    from src import encryption

    try:
        f = encryption._get_fernet()
    except RuntimeError as exc:
        raise ConnectionCryptoError("WEBHOOK_ENCRYPTION_KEY is not set") from exc
    if f is None:
        raise ConnectionCryptoError("WEBHOOK_ENCRYPTION_KEY is not set")
    return f


def encryption_ready() -> bool:
    try:
        _fernet()
    except ConnectionCryptoError:
        return False
    return True


def seal(plaintext: str) -> str:
    """Fernet ciphertext for ``plaintext`` (prefixed ``enc:``); never plaintext."""
    return _PREFIX + _fernet().encrypt(plaintext.encode("utf-8")).decode("ascii")


def unseal(stored: str | None) -> str:
    """The plaintext behind ``seal``. Empty for None; refuses anything not sealed."""
    if not stored:
        return ""
    if not stored.startswith(_PREFIX):
        raise ConnectionCryptoError("stored value is not encrypted")
    from cryptography.fernet import InvalidToken

    try:
        return _fernet().decrypt(stored[len(_PREFIX):].encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError) as exc:
        raise ConnectionCryptoError("stored value does not decrypt with the current key") \
            from exc


def seal_json(value: object) -> str:
    return seal(json.dumps(value, separators=(",", ":")))


def unseal_json(stored: str | None) -> object:
    text = unseal(stored)
    if not text:
        return None
    try:
        return json.loads(text)
    except ValueError:
        return None


async def get_connection(db: AsyncSession, platform: str) -> AdPlatformConnection | None:
    return (await db.execute(
        select(AdPlatformConnection).where(AdPlatformConnection.platform == platform)
        .execution_options(populate_existing=True)
    )).scalar_one_or_none()
