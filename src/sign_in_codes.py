"""The 6-digit sign-in code that rides in the sign-in email next to the link.

The link signs in whichever browser opens it. When the email opens on another device,
the person types the code into the page that asked for it instead. So a code is bound
to that request:

* **Request id.** ``POST /auth/email-link`` always answers a fresh random request id
  (also when nothing is sent, so it tells nobody whether an account exists). Only the
  browser that asked holds it.
* **Stored as hashes only.** Redis holds, under a keyed hash of the request id, a keyed
  hash of (request id + code) and the link's token sealed with a key derived from
  (request id + code). Neither the code nor the request id is stored, and the stored
  record can't sign anyone in without the code. It expires with the link.
* **Five wrong tries.** Every try counts against the request id; past
  ``sign_in_code_max_attempts`` the record is deleted and the code is dead. Tries are
  limited per client IP as well (the router).
* **Single use, and linked to the link.** A right code deletes the record (atomically,
  so two tries at once can't both win) and hands back the link's token, which the router
  then uses up exactly as the link would (``consume_link_token``). So a used link kills
  the code, and a used code kills the link.
* **Constant-time compare** (``hmac.compare_digest``), codes from ``secrets``.

Never log a code, a request id or an address.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import re
import secrets

from src.config import settings

logger = logging.getLogger(__name__)

CODE_DIGITS = 6
# A request id is secrets.token_urlsafe(24): 32 URL-safe characters.
REQUEST_ID_PATTERN = r"^[A-Za-z0-9_-]{32}$"
MAX_CODE_INPUT = 16
_KEY_PREFIX = "sign_in_code:"


def new_request_id() -> str:
    return secrets.token_urlsafe(24)


def new_code() -> str:
    return f"{secrets.randbelow(10 ** CODE_DIGITS):0{CODE_DIGITS}d}"


def display_code(code: str) -> str:
    """"123 456": easier to read and type."""
    return f"{code[:3]} {code[3:]}"


def normalize_code(raw: str) -> str | None:
    """The six digits of what was typed ("123 456", "123-456", " 123456 "), or None."""
    digits = re.sub(r"[\s-]", "", raw or "")
    if len(digits) != CODE_DIGITS or not digits.isascii() or not digits.isdigit():
        return None
    return digits


def _mac(label: str, *parts: str) -> bytes:
    key = ("sign-in-code|" + label + "|" + settings.jwt_secret).encode()
    return hmac.new(key, "|".join(parts).encode(), hashlib.sha256).digest()


def _record_key(request_id: str) -> str:
    return _KEY_PREFIX + _mac("rid", request_id).hex()[:40]


def _fernet(request_id: str, code: str):
    from cryptography.fernet import Fernet

    return Fernet(base64.urlsafe_b64encode(_mac("seal", request_id, code)))


async def store_code(request_id: str, code: str, token: str, ttl_seconds: int) -> bool:
    """Remember the code for this request (hashes and the sealed link token only), for
    ``ttl_seconds``. False when Redis can't be reached (the link still works)."""
    from src.redis_client import get_redis

    record = json.dumps({
        "h": _mac("code", request_id, code).hex(),
        "s": _fernet(request_id, code).encrypt(token.encode()).decode(),
    })
    try:
        await get_redis().set(_record_key(request_id), record, ex=ttl_seconds)
        return True
    except Exception as exc:
        logger.warning("sign-in code not stored: %s", type(exc).__name__)
        return False


async def take_code(request_id: str, code: str | None, ttl_seconds: int) -> str | None:
    """The link token behind a right code, removing the record so the code works once.
    None for a wrong, dead, expired or unknown code; every call counts as a try."""
    from cryptography.fernet import InvalidToken

    from src.redis_client import get_redis

    key = _record_key(request_id)
    tries_key = key + ":tries"
    limit = settings.sign_in_code_max_attempts
    try:
        r = get_redis()
        pipe = r.pipeline()
        pipe.incr(tries_key)
        pipe.expire(tries_key, ttl_seconds)
        tries = int((await pipe.execute())[0])
        if tries > limit:
            await r.delete(key)
            return None
        raw = await r.get(key)
        if raw is None:
            return None
        record = json.loads(raw)
        expected = bytes.fromhex(record["h"])
        given = _mac("code", request_id, code or "-")
        if code is None or not hmac.compare_digest(expected, given):
            if tries >= limit:
                await r.delete(key)  # that was the last try: the code is dead
            return None
        # Right code: take the record. Only one of two tries at once gets it.
        if not await r.delete(key):
            return None
    except Exception as exc:
        logger.warning("sign-in code check failed: %s", type(exc).__name__)
        return None
    try:
        return _fernet(request_id, code).decrypt(record["s"].encode()).decode()
    except (InvalidToken, KeyError, ValueError, TypeError):
        return None
