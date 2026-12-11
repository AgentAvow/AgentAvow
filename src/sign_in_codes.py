"""The 6-digit sign-in code that rides in the sign-in email next to the link.

The link signs in whichever browser opens it. When the email opens on another device,
the person types the code into the page that asked for it instead. So a code is bound
to that request:

* **Request id.** ``POST /auth/email-link`` always answers a fresh random request id
  (also when nothing is sent, so it tells nobody whether an account exists). Only the
  browser that asked holds it.
* **Stored as hashes only.** Redis holds, under a keyed hash of the request id, a keyed
  hash of (request id + code), a keyed hash of the address, and the link's token sealed
  with a key derived from (request id + code). Neither the code nor the request id is
  stored, and the record can't sign anyone in without the code. It expires with the
  link.
* **Five wrong tries.** Every try counts against the request id; past
  ``sign_in_code_max_attempts`` the record is deleted and the code is dead. Wrong tries
  also count per address (a keyed hash of it) across all its requests: past
  ``sign_in_code_wrong_per_address_per_day``, every code for that address is dead for
  the day (its links still work). Tries are limited per client IP as well (the router).
  Count, compare and delete run as one Redis script, so parallel tries can't race.
* **Single use, and linked to the link.** A right code deletes the record (atomically,
  so two tries at once can't both win) and hands back the link's token, which the router
  then uses up exactly as the link would (``consume_link_token``). So a used link kills
  the code, and a used code kills the link.
* **Compare on keyed hashes** (HMAC under the server secret), so timing tells nothing;
  codes from ``secrets``.

Never log a code, a request id or an address.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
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


# One atomic step per try (Redis runs a script without interleaving), so parallel tries
# can't race each other and the try count lives inside the record itself.
# KEYS[1] the record. ARGV: max tries, the keyed hash of what was typed ("" when it
# wasn't six digits), the per-address wrong-try cap, its window, the address counter's
# key prefix. Returns {1, sealed token} for a right code, else {0}.
_TAKE_SCRIPT = """
local rec = KEYS[1]
if redis.call('EXISTS', rec) == 0 then return {0} end
local akey = ARGV[5] .. (redis.call('HGET', rec, 'a') or '-')
local cap = tonumber(ARGV[3])
if tonumber(redis.call('GET', akey) or '0') >= cap then
  redis.call('DEL', rec)
  return {0}
end
local tries = redis.call('HINCRBY', rec, 't', 1)
local max = tonumber(ARGV[1])
if tries > max then
  redis.call('DEL', rec)
  return {0}
end
if ARGV[2] ~= '' and ARGV[2] == redis.call('HGET', rec, 'h') then
  local sealed = redis.call('HGET', rec, 's')
  redis.call('DEL', rec)
  return {1, sealed}
end
local wrong = redis.call('INCR', akey)
if wrong == 1 then redis.call('EXPIRE', akey, tonumber(ARGV[4])) end
if tries >= max or wrong >= cap then redis.call('DEL', rec) end
return {0}
"""
_ADDR_PREFIX = _KEY_PREFIX + "wrong:"
DAY = 86400


async def store_code(request_id: str, code: str, token: str, email: str,
                     ttl_seconds: int) -> bool:
    """Remember the code for this request (hashes, the sealed link token and the keyed
    hash of the address the per-address wrong-try cap counts on), for ``ttl_seconds``.
    False when Redis can't be reached (the link still works)."""
    from src.api.watch_email_router import address_key
    from src.redis_client import get_security_redis

    key = _record_key(request_id)
    record = {
        "h": _mac("code", request_id, code).hex(),
        "s": _fernet(request_id, code).encrypt(token.encode()).decode(),
        "a": address_key(email),
        "t": 0,
    }
    try:
        pipe = get_security_redis().pipeline(transaction=True)
        pipe.hset(key, mapping=record)
        pipe.expire(key, ttl_seconds)
        await pipe.execute()
        return True
    except Exception as exc:
        logger.warning("sign-in code not stored: %s", type(exc).__name__)
        return False


async def take_code(request_id: str, code: str | None) -> str | None:
    """The link token behind a right code, removing the record so the code works once.
    None for a wrong, dead, expired or unknown code.

    Every try on a live record counts against it (``sign_in_code_max_attempts``), and
    every wrong one against its address too: past
    ``sign_in_code_wrong_per_address_per_day`` wrong tries across all of an address's
    requests, every code for that address is dead for the day (the links still work).
    The compare runs inside the script on keyed hashes (HMAC under the server secret),
    so its timing says nothing about the code."""
    from cryptography.fernet import InvalidToken

    from src.redis_client import get_security_redis

    given = _mac("code", request_id, code).hex() if code is not None else ""
    try:
        out = await get_security_redis().eval(
            _TAKE_SCRIPT, 1, _record_key(request_id),
            settings.sign_in_code_max_attempts, given,
            settings.sign_in_code_wrong_per_address_per_day, DAY, _ADDR_PREFIX)
    except Exception as exc:
        logger.warning("sign-in code check failed: %s", type(exc).__name__)
        return None
    if not out or int(out[0]) != 1 or code is None:
        return None
    try:
        return _fernet(request_id, code).decrypt(str(out[1]).encode()).decode()
    except (InvalidToken, ValueError, TypeError):
        return None
