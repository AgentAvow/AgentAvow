"""One-time emailed links (sign-in).

A link's token is the request itself, encrypted and authenticated with a server key
(Fernet), as the watch-confirm links of src/api/watch_email_router.py are: it carries
the address, the purpose and the same-site path to land on, and it is timestamped. So
nothing is stored when a link is sent, and an address that never clicks is never kept.

* **Bound to its purpose.** Each purpose has its own key (derived from the server
  secret) and the purpose is inside the token too, so a link minted for one thing can't
  be used for another.
* **Expires.** ``consume_link_token`` refuses a token older than its TTL (Fernet
  checks the timestamp under its authentication tag).
* **Works once.** Using a link records a SHA-256 of the token in
  ``used_sign_in_links`` with an insert that conflicts on a second use, atomically, so
  two clicks at once can't both get in. Only hashes are ever stored.
* **Constant time.** Fernet verifies its HMAC with a constant-time compare, and the
  used-link check is a primary-key insert, never a string compare of the token.

Never log a token or the address it carries.
"""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import secrets
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from src.config import settings
from src.models import UsedSignInLink

logger = logging.getLogger(__name__)

PURPOSE_SIGN_IN = "sign_in"
PURPOSES = frozenset({PURPOSE_SIGN_IN})

# A token never needs to be longer than this (Fernet over a short JSON body).
MAX_TOKEN_LENGTH = 2048
MAX_NEXT_LENGTH = 512


def safe_next(raw: str | None) -> str | None:
    """A same-site path to land on after sign-in, or None.

    Only a path on this site is kept: it must start with one "/" (never "//host" or
    "/\\host", which browsers read as another origin), hold no backslash, whitespace or
    control character, and not point back at the sign-in page."""
    if not raw or not isinstance(raw, str) or len(raw) > MAX_NEXT_LENGTH:
        return None
    if not raw.startswith("/") or raw.startswith("//"):
        return None
    if any(ch == "\\" or ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        return None
    path = raw.split("?", 1)[0].split("#", 1)[0]
    if path.rstrip("/") in ("/login", "/rebrand/login") or path.startswith(
            ("/login/", "/rebrand/login/")):
        return None
    return raw


def _fernet(purpose: str):
    from cryptography.fernet import Fernet

    if purpose not in PURPOSES:
        raise ValueError("unknown link purpose")
    raw = hashlib.sha256(f"sign-in-link|{purpose}|{settings.jwt_secret}".encode()).digest()
    return Fernet(base64.urlsafe_b64encode(raw))


def make_link_token(purpose: str, email: str, next_path: str | None = None) -> str:
    """A new one-time link token for ``purpose`` and ``email`` (lower-cased)."""
    body = json.dumps(
        {"p": purpose, "e": email.strip().lower(), "n": safe_next(next_path) or "",
         # Two links asked for in the same second still differ.
         "r": secrets.token_urlsafe(9)},
        separators=(",", ":"),
    )
    return _fernet(purpose).encrypt(body.encode()).decode()


def token_hash(token: str) -> str:
    """What is stored for a used link: a SHA-256 of the token, never the token."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def read_link_token(purpose: str, token: str, ttl_seconds: int) -> dict | None:
    """The token's ``{"email", "next", "issued"}``, or None when it is forged, damaged,
    for another purpose, or older than ``ttl_seconds``. Doesn't mark it used."""
    from cryptography.fernet import InvalidToken

    if not token or len(token) > MAX_TOKEN_LENGTH:
        return None
    f = _fernet(purpose)
    try:
        raw = f.decrypt(token.encode(), ttl=ttl_seconds)
        data = json.loads(raw)
        issued = f.extract_timestamp(token.encode())
    except (InvalidToken, ValueError, TypeError):
        return None
    if not isinstance(data, dict) or data.get("p") != purpose:
        return None
    email = data.get("e")
    if not isinstance(email, str) or "@" not in email:
        return None
    nxt = data.get("n") if isinstance(data.get("n"), str) else ""
    return {"email": email, "next": safe_next(nxt), "issued": issued}


async def consume_link_token(
    db: AsyncSession, purpose: str, token: str, ttl_seconds: int,
) -> dict | None:
    """Read the token and mark it used, atomically. None when it is invalid, expired or
    was already used. The mark is part of the caller's transaction: if the caller fails
    and rolls back, the link still works."""
    data = read_link_token(purpose, token, ttl_seconds)
    if data is None:
        return None
    expires_at = datetime.fromtimestamp(data["issued"], tz=timezone.utc) + timedelta(
        seconds=ttl_seconds)
    if not await mark_used(db, purpose, token, expires_at):
        return None  # used before
    return data


async def mark_used(db: AsyncSession, purpose: str, token: str,
                    expires_at: datetime) -> bool:
    """Record that a one-time link was used: True the first time, False after. Atomic
    (a primary-key insert), part of the caller's transaction. Also used for the
    sign-in half of a watch-confirm link (src/api/watch_email_router.py)."""
    now = datetime.now(timezone.utc)
    stored = await db.execute(
        pg_insert(UsedSignInLink)
        .values(token_hash=token_hash(token), purpose=purpose, used_at=now,
                expires_at=expires_at)
        .on_conflict_do_nothing(index_elements=["token_hash"])
        .returning(UsedSignInLink.token_hash)
    )
    if stored.scalar_one_or_none() is None:
        return False
    # Housekeeping: links past their expiry can't be used anyway.
    await db.execute(delete(UsedSignInLink).where(UsedSignInLink.expires_at < now))
    return True
