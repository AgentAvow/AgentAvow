"""Optional ``Idempotency-Key`` on POST and PATCH, with the outcome shared in Redis (#407).

A client that retries a write after a timeout can send the same ``Idempotency-Key``
both times. The first request runs; its response (status, the headers that describe
the body, the body) is stored in Redis for ``RECORD_TTL_SECONDS``. A repeat with the
same key and the same request is answered from the store, with
``Idempotent-Replayed: true``, and the write does not run again.

The header is optional everywhere. A request without it runs exactly as before, and a
Redis outage never touches it. See docs/adr/0007-idempotency-key.md.

- Scope: the key is stored per (key, method, path, caller). The caller is the API key
  (hashed) or the JWT subject, so two accounts that pick the same key never see each
  other's responses. A request without a credential (anonymous) or whose bearer
  token is not a valid access token runs as if it sent no key: nothing is checked or
  stored, so an anonymous caller can't fill the store.
- Budget per account and per client IP: at most ``MAX_NEW_RECORDS_PER_HOUR`` new
  keys an hour per account (``MAX_NEW_RECORDS_PER_IP_PER_HOUR`` per IP); past it a
  keyed request answers 429 ``rate_limited`` and does not run. At most
  ``MAX_STORED_BYTES_PER_DAY`` of stored answers a day per account
  (``MAX_STORED_BYTES_PER_IP_PER_DAY`` per IP); past it an answer goes out but is not
  stored, like an oversized one. The account is the entity behind the API key or
  the JWT subject, so minting more API keys buys no more budget.
- Store nearly full: past ``STORE_FULL_FRACTION`` of the store's maxmemory (checked
  at most every ``STORE_CHECK_SECONDS``), a new keyed request runs unstored (a stored
  key still replays). The security Redis is noeviction and also holds the rate
  limits and sign-in codes, so it must never fill up with replays.
- Before anything stored is answered (replay, 409, 422) to a caller with a
  credential, the credential passes the check a protected route runs
  (``get_current_entity``): a logged-out token or a revoked key gets its 401.
- Secrets are never stored: routes that mint or rotate one (``SECRET_ROUTES``) ignore
  the header, and an answer with a secret-named string member is not stored.
- Same key, different request (body, query or content type): 422
  ``idempotency_key_reused``.
- Same key while the first request still runs: 409 ``idempotency_key_in_use`` with
  ``Retry-After``.
- Key not 1-255 printable ASCII characters, or sent twice: 400
  ``idempotency_key_invalid``.
- Redis unreachable and the request sent a key: 503 ``idempotency_unavailable`` with
  ``Retry-After``. The write does not run unguarded.
- Not stored, so a retry runs again: 5xx, 401, 404, 405, 408, 425 and 429 answers
  (404 and 405 also cover a path no route matches), an unhandled
  exception, a streamed (``text/event-stream``) answer and a body over
  ``MAX_STORED_BODY_BYTES``.

Only ``/api/v1`` routes are covered, minus ``EXCLUDED_PREFIXES`` (the hosted ``/mcp``
connector is outside ``/api/v1`` and never covered).
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import re
import secrets
import time
from collections.abc import Callable
from typing import Any

from starlette.requests import Request

from src.errors import catalog
from src.errors.handlers import ProblemResponse, problem_body

logger = logging.getLogger(__name__)

HEADER = "Idempotency-Key"
REPLAYED_HEADER = "Idempotent-Replayed"
METHODS = frozenset({"POST", "PATCH"})
COVERED_PREFIX = "/api/v1/"

# Routes that ignore the header: it is neither checked nor stored, and the request
# runs as it always has. Add a reason with every entry (and in ADR 0007).
EXCLUDED_PREFIXES: tuple[str, ...] = (
    # Public scans, /submit and /beacon/{event}: anonymous callers (MCP server,
    # GitHub Action, GitLab component, plugin hooks, ChatGPT app); a scan is already
    # close to idempotent through its 1-hour cache.
    "/api/v1/public/scan",
    # The plugin hooks' anonymous activity ping.
    "/api/v1/public/plugin/",
    # Login, register, refresh and the rest: anonymous, and their answers carry
    # tokens and cookies that must not sit in a shared store.
    "/api/v1/auth/",
    # The SAML callback is posted by the identity provider, not by our clients.
    "/api/v1/sso/",
    # Webhooks we receive: the sender has its own retry and delivery ids (Resend's
    # email events are deduplicated by their svix-id).
    "/api/v1/marketplace/stripe/webhook",
    "/api/v1/gateway/webhook/rescan",
    "/api/v1/email/resend/webhook",
    # The MCP bridge speaks JSON-RPC, which has its own retry semantics (like /mcp).
    "/api/v1/mcp/",
)

# Routes whose answer carries a plaintext secret shown once (an API key, a signing
# secret, a claim or bearer token, a payment client secret). They ignore the header
# like the prefixes above, so such a secret never sits in Redis. Each pattern matches
# the whole path; ``_SEG`` stands for one path parameter.
_SEG = r"[^/]+"
SECRET_ROUTES: tuple[tuple[str, str], ...] = (
    ("/api/v1/account/api-keys", "returns a new personal API key (key)"),
    ("/api/v1/account/alert-webhook/rotate-secret",
     "returns a new alert-webhook signing secret (signing_secret)"),
    ("/api/v1/webhooks", "returns a new webhook signing secret (secret)"),
    ("/api/v1/agents", "returns a new agent API key and claim token"),
    ("/api/v1/agents/register", "returns a new agent API key and claim token"),
    (f"/api/v1/agents/{_SEG}/rotate-key", "returns a new agent API key"),
    (f"/api/v1/agents/{_SEG}/recover-key", "returns a new agent API key"),
    ("/api/v1/a2a/agent-card/import", "returns a new agent API key"),
    ("/api/v1/bots/bootstrap", "returns a new bot API key and claim token"),
    ("/api/v1/bots/import-source", "returns a new bot API key and claim token"),
    ("/api/v1/attestation-providers/register", "returns a new provider API key"),
    (f"/api/v1/organizations/{_SEG}/api-keys", "returns a new organization API key"),
    ("/api/v1/migration/moltbook", "returns a claim token"),
    ("/api/v1/sandbox/token", "returns a sandbox bearer token"),
    ("/api/v1/account/email-change/confirm",
     "returns new session tokens (access_token, refresh_token)"),
    ("/api/v1/account/email-change/undo",
     "returns new session tokens (access_token, refresh_token)"),
    (f"/api/v1/marketplace/{_SEG}/purchase", "returns a Stripe client_secret"),
    (f"/api/v1/marketplace/purchases/{_SEG}/confirm", "returns a Stripe client_secret"),
    (f"/api/v1/marketplace/purchases/{_SEG}/cancel", "returns a Stripe client_secret"),
    (f"/api/v1/marketplace/purchases/{_SEG}/refund", "returns a Stripe client_secret"),
    (f"/api/v1/marketplace/capabilities/{_SEG}/adopt", "returns a Stripe client_secret"),
    ("/api/v1/stores", "returns a new store key (store_key)"),
    (f"/api/v1/stores/{_SEG}/rotate-key", "returns a new store key (store_key)"),
    ("/api/v1/admin/stats-widget-keys", "returns a new phone-widget stats key (token)"),
)
_SECRET_ROUTE_RE = re.compile(
    "^(?:" + "|".join(pattern for pattern, _ in SECRET_ROUTES) + ")/?$",
)

# A JSON member with one of these names and a non-empty string value counts as a
# secret. SECRET_ROUTES is the rule; this is the backstop: an answer that carries one
# is never stored (the key is freed and a retry runs again).
# A bare "key" is too common an identifier (onboarding step keys) to match here; the
# one route that answers a raw key under that name is in SECRET_ROUTES.
SECRET_FIELD_RE = re.compile(
    r"^(?:.*_)?(?:secret|api_?key|private_?key|signing_?key|secret_?key|access_?key|store_?key"
    r"|token|password|passphrase|credentials?)$",
    re.IGNORECASE,
)

RECORD_TTL_SECONDS = 24 * 60 * 60
# How long a request may hold its key before a repeat may run it again. Covers a
# watch's baseline scan; a crashed worker frees the key after this.
IN_FLIGHT_TTL_SECONDS = 5 * 60
MAX_STORED_BODY_BYTES = 256 * 1024
MAX_KEY_LENGTH = 255
REDIS_TIMEOUT_SECONDS = 2.0
IN_USE_RETRY_AFTER = "1"
UNAVAILABLE_RETRY_AFTER = "5"

# Answers that are not stored: the retry runs the write again.
# 404 and 405 also cover paths no route matches, which would otherwise let a caller
# store a record per made-up path.
_NOT_STORED_STATUSES = frozenset({401, 404, 405, 408, 425, 429})

# Budget on the store (the security Redis is small and never evicts), per account
# (the entity behind the credential) and per client IP.
MAX_NEW_RECORDS_PER_HOUR = 120
MAX_STORED_BYTES_PER_DAY = 4 * 1024 * 1024
MAX_NEW_RECORDS_PER_IP_PER_HOUR = 300
MAX_STORED_BYTES_PER_IP_PER_DAY = 8 * 1024 * 1024
# Past this share of maxmemory, new keyed requests run unstored. The answer to the
# memory check is reused for this many seconds (one INFO per worker, not per request).
STORE_FULL_FRACTION = 0.7
STORE_CHECK_SECONDS = 5.0
_store_check: tuple[float, bool] | None = None  # (monotonic time, full)
_QUOTA = "quota:"
# Response headers a replay repeats. Everything else (cookies, rate-limit counters,
# request and trace ids) belongs to the request that produced it.
_REPLAYED_HEADERS = frozenset({
    b"content-type", b"content-language", b"content-disposition", b"location",
    b"etag", b"last-modified", b"link", b"cache-control",
})

_KEY_PREFIX = "idem:v1:"
_IN_FLIGHT = "inflight:"
_DONE = "done:"

# Replace the in-flight marker only when it is still ours.
_FINISH_LUA = """
if redis.call('GET', KEYS[1]) == ARGV[1] then
  return redis.call('SET', KEYS[1], ARGV[2], 'EX', tonumber(ARGV[3]))
end
return nil
"""
# Add ARGV[1] to a counter and give it a TTL of ARGV[2] when it has none, atomically.
_COUNT_LUA = """
local n = redis.call('INCRBY', KEYS[1], tonumber(ARGV[1]))
if redis.call('TTL', KEYS[1]) < 0 then
  redis.call('EXPIRE', KEYS[1], tonumber(ARGV[2]))
end
return n
"""
_RELEASE_LUA = """
if redis.call('GET', KEYS[1]) == ARGV[1] then
  return redis.call('DEL', KEYS[1])
end
return 0
"""


class StoreUnavailableError(Exception):
    """Redis did not answer: a keyed request fails closed."""


def is_covered(method: str, path: str) -> bool:
    """True when a POST or PATCH to ``path`` honours ``Idempotency-Key``."""
    if method.upper() not in METHODS or not path.startswith(COVERED_PREFIX):
        return False
    if path.startswith(EXCLUDED_PREFIXES):
        return False
    return not _SECRET_ROUTE_RE.match(path)


def carries_secret(value: Any) -> bool:
    """True when a decoded JSON value has a secret-named member with a string value."""
    if isinstance(value, dict):
        for name, item in value.items():
            if isinstance(item, str) and item and SECRET_FIELD_RE.match(str(name)):
                return True
            if carries_secret(item):
                return True
    elif isinstance(value, list):
        return any(carries_secret(item) for item in value)
    return False


def _body_carries_secret(content_type: bytes, body: bytes) -> bool:
    if b"json" not in content_type.lower():
        return False
    try:
        return carries_secret(json.loads(body))
    except ValueError:
        return False


def valid_key(value: str) -> bool:
    """1-255 characters, each printable ASCII (space to tilde)."""
    return 0 < len(value) <= MAX_KEY_LENGTH and all(" " <= ch <= "~" for ch in value)


def _sha256(*parts: bytes) -> str:
    digest = hashlib.sha256()
    for part in parts:
        digest.update(len(part).to_bytes(8, "big"))
        digest.update(part)
    return digest.hexdigest()


def _quota_key(kind: str, subject: str, window: int) -> str:
    return f"{_KEY_PREFIX}{_QUOTA}{kind}:{_sha256(subject.encode())[:32]}:{window}"


def caller_subject(headers: dict[bytes, bytes]) -> str:
    """Who the key belongs to. Never the raw credential: only a hash or the JWT sub."""
    api_key = headers.get(b"x-api-key")
    if api_key is not None:
        # get_current_entity tries the API key first, so it decides the caller.
        return "apikey:" + _sha256(api_key)
    auth = headers.get(b"authorization", b"")
    if auth:
        if auth[:7].lower() == b"bearer ":
            from src.api.auth_service import decode_token

            payload = decode_token(auth[7:].decode("latin-1").strip())
            if payload and payload.get("kind") == "access" and payload.get("sub"):
                return "sub:" + str(payload["sub"])
        # Not a valid access token: the request runs as if it sent no key.
        return INVALID_CREDENTIAL
    return "anon"


INVALID_CREDENTIAL = "invalid-credential"


async def check_credentials(scope: dict) -> Any:
    """Run the credential check a protected route runs (``get_current_entity``): the
    API key must be active, the JWT not blacklisted by logout nor invalidated by a
    password change, the account active. Raises its ``HTTPException`` on failure;
    returns the entity otherwise."""
    from fastapi.security import HTTPAuthorizationCredentials

    from src.api.deps import get_current_entity
    from src.database import get_db

    headers = dict(scope.get("headers") or [])
    api_key = headers.get(b"x-api-key")
    auth = headers.get(b"authorization", b"").decode("latin-1")
    credentials = None
    if auth[:7].lower() == "bearer ":
        credentials = HTTPAuthorizationCredentials(
            scheme="Bearer", credentials=auth[7:].strip(),
        )
    # The app's own get_db, honouring dependency overrides (tests).
    overrides = getattr(scope.get("app"), "dependency_overrides", None) or {}
    sessions = overrides.get(get_db, get_db)()
    db = await sessions.__anext__()
    try:
        return await get_current_entity(
            credentials=credentials,
            x_api_key=api_key.decode("latin-1") if api_key is not None else None,
            db=db,
        )
    finally:
        await sessions.aclose()


def storage_key(subject: str, method: str, path: str, key: str) -> str:
    return _KEY_PREFIX + _sha256(
        subject.encode(), method.encode(), path.encode(), key.encode("ascii"),
    )


def request_fingerprint(scope: dict, body: bytes) -> str:
    """The request a key was first used with: method, path, query, content type, body."""
    headers = dict(scope.get("headers") or [])
    return _sha256(
        scope["method"].encode(),
        scope["path"].encode(),
        scope.get("query_string") or b"",
        headers.get(b"content-type", b""),
        body,
    )


def _default_redis():
    # Security Redis: an evicted record would let a retried POST run twice.
    from src.redis_client import get_security_redis

    return get_security_redis()


class IdempotencyMiddleware:
    """Pure ASGI middleware. Added innermost in src/main.py, so CORS, security
    headers and the request id still wrap a replayed answer."""

    def __init__(self, app, redis_factory: Callable[[], Any] | None = None,
                 credential_check: Callable[[dict], Any] | None = None) -> None:
        self.app = app
        self.redis_factory = redis_factory or _default_redis
        self.credential_check = credential_check or check_credentials

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http" or not is_covered(scope["method"], scope["path"]):
            await self.app(scope, receive, send)
            return
        values = [v for k, v in scope.get("headers") or [] if k == b"idempotency-key"]
        if not values:
            await self.app(scope, receive, send)
            return

        subject = caller_subject(dict(scope.get("headers") or []))
        if subject in ("anon", INVALID_CREDENTIAL):
            # Anonymous: the header is ignored and nothing is stored, so no one without
            # an account can fill the store. An expired or unknown token: the route
            # answers it (a 401 where auth is required) as it would without the key.
            await self.app(scope, receive, send)
            return

        if len(values) > 1:
            await self._problem(scope, receive, send, 400, "idempotency_key_invalid",
                                "Send one Idempotency-Key header, not several.")
            return
        try:
            key = values[0].decode("ascii").strip()
        except UnicodeDecodeError:
            key = ""
        if not valid_key(key):
            await self._problem(
                scope, receive, send, 400, "idempotency_key_invalid",
                f"Idempotency-Key must be 1 to {MAX_KEY_LENGTH} printable ASCII characters.",
            )
            return

        body, disconnected = await _read_body(receive)
        if disconnected:
            return  # The client left before sending its request; nothing to run.
        replay_receive = _replaying_receive(body, receive)

        method = scope["method"]
        rkey = storage_key(subject, method, scope["path"], key)
        fingerprint = request_fingerprint(scope, body)
        marker = f"{_IN_FLIGHT}{secrets.token_hex(8)}:{fingerprint}"

        if await self._store_full():
            # Nearly full: a stored key still answers, a new one runs unstored.
            try:
                existing = await self._redis_call(lambda r: r.get(rkey))
            except StoreUnavailableError:
                existing = None
            if existing is None:
                await self.app(scope, replay_receive, send)
                return
            if isinstance(existing, bytes):
                existing = existing.decode()
            if not await self._credential_ok(scope, replay_receive, send):
                return
            await self._answer_existing(scope, replay_receive, send, existing, fingerprint)
            return

        try:
            acquired, existing = await self._acquire(rkey, marker)
        except StoreUnavailableError:
            await self._problem(
                scope, replay_receive, send, 503, "idempotency_unavailable",
                "The Idempotency-Key store is unavailable, so this write was not run. "
                "Retry later, or send the request without the key.",
                {"Retry-After": UNAVAILABLE_RETRY_AFTER},
            )
            return

        if not acquired:
            # Nothing from the store goes out before the credential passes the check
            # the route runs: a logged-out token or a revoked key gets its 401.
            if not await self._credential_ok(scope, replay_receive, send):
                return
            await self._answer_existing(scope, replay_receive, send, existing, fingerprint)
            return

        budgets = await self._take_budget(scope, replay_receive, send, subject, rkey, marker)
        if budgets is None:
            return  # answered: 401, 429 or 503; the key is freed

        await self._run_and_store(scope, replay_receive, send, rkey, marker, fingerprint,
                                  budgets)

    # -- budget -----------------------------------------------------------------------

    async def _store_full(self) -> bool:
        """True when the store is past STORE_FULL_FRACTION of its maxmemory. Cached
        for STORE_CHECK_SECONDS; unknown (INFO failed, no maxmemory) counts as not
        full, and a real outage then answers 503 as before."""
        global _store_check
        now = time.monotonic()
        if _store_check is not None and now - _store_check[0] < STORE_CHECK_SECONDS:
            return _store_check[1]
        full = False
        try:
            mem = await self._redis_call(lambda r: r.info("memory"))
            used, cap = int(mem.get("used_memory", 0)), int(mem.get("maxmemory", 0))
            full = cap > 0 and used > STORE_FULL_FRACTION * cap
            if full:
                logger.warning("idempotency: store above %d%% of maxmemory (%d of %d "
                               "bytes); new keyed requests run unstored",
                               int(STORE_FULL_FRACTION * 100), used, cap)
        except (StoreUnavailableError, AttributeError, TypeError, ValueError):
            full = False
        _store_check = (now, full)
        return full

    async def _account(self, scope, receive, send, subject: str) -> str | None:
        """The account a budget is charged to: the entity behind the credential. None
        when the credential check answered (401) instead."""
        if subject.startswith("sub:"):
            return "acct:" + subject[4:]
        from starlette.exceptions import HTTPException as StarletteHTTPException

        from src.errors.handlers import http_exception_handler

        try:
            entity = await self.credential_check(scope)
        except StarletteHTTPException as exc:
            response = await http_exception_handler(Request(scope, receive), exc)
            await response(scope, receive, send)
            return None
        entity_id = getattr(entity, "id", None)
        return f"acct:{entity_id}" if entity_id is not None else subject

    async def _take_budget(self, scope, receive, send, subject: str, rkey: str,
                           marker: str) -> list[tuple[str, int]] | None:
        """Charge one new key to the account and the client IP. Returns the
        (budget subject, daily byte cap) pairs the stored answer is charged to, or
        None after answering 401, 429 or 503 (the key is then freed)."""
        account = await self._account(scope, receive, send, subject)
        if account is None:
            await self._release(rkey, marker)
            return None
        from src.api.rate_limit import _get_client_ip

        ip = "ip:" + _get_client_ip(Request(scope, receive))
        checks = ((account, MAX_NEW_RECORDS_PER_HOUR, "this account"),
                  (ip, MAX_NEW_RECORDS_PER_IP_PER_HOUR, "this address"))
        try:
            for who, cap, label in checks:
                if await self._charge(who, "n", 1, 3600) > cap:
                    await self._release(rkey, marker)
                    await self._problem(
                        scope, receive, send, 429, "rate_limited",
                        f"More than {cap} new Idempotency-Key values from {label} this "
                        "hour. Retry later, or send the request without the key.",
                        {"Retry-After": str(3600 - int(time.time()) % 3600)},
                    )
                    return None
        except StoreUnavailableError:
            await self._release(rkey, marker)
            await self._problem(
                scope, receive, send, 503, "idempotency_unavailable",
                "The Idempotency-Key store is unavailable, so this write was not run. "
                "Retry later, or send the request without the key.",
                {"Retry-After": UNAVAILABLE_RETRY_AFTER},
            )
            return None
        return [(account, MAX_STORED_BYTES_PER_DAY), (ip, MAX_STORED_BYTES_PER_IP_PER_DAY)]

    # -- Redis ------------------------------------------------------------------------

    async def _redis_call(self, fn: Callable[[Any], Any]) -> Any:
        try:
            return await asyncio.wait_for(fn(self.redis_factory()), REDIS_TIMEOUT_SECONDS)
        except Exception as exc:  # redis errors, OSError, timeouts
            raise StoreUnavailableError(str(exc)) from exc

    async def _acquire(self, rkey: str, marker: str) -> tuple[bool, str | None]:
        """Take the key for this request, or return what is stored under it."""
        for _ in range(3):
            ok = await self._redis_call(
                lambda r: r.set(rkey, marker, nx=True, ex=IN_FLIGHT_TTL_SECONDS),
            )
            if ok:
                return True, None
            existing = await self._redis_call(lambda r: r.get(rkey))
            if existing is not None:
                return False, existing if isinstance(existing, str) else existing.decode()
            # It expired between SET and GET: try to take it again.
        raise StoreUnavailableError("could not take or read the key")

    async def _charge(self, subject: str, kind: str, amount: int, window: int) -> int:
        """Add ``amount`` to the caller's ``kind`` counter for the current window."""
        qkey = _quota_key(kind, subject, int(time.time()) // window)
        return int(await self._redis_call(
            lambda r: r.eval(_COUNT_LUA, 1, qkey, amount, window + 60),
        ))

    async def _finish(self, rkey: str, marker: str, record: dict,
                      budgets: list[tuple[str, int]]) -> bool:
        """Store the answer. False when it was not stored (over the caller's daily
        byte budget, or Redis failed); the caller then frees the key."""
        value = _DONE + json.dumps(record, separators=(",", ":"))
        try:
            for who, cap in budgets:
                if await self._charge(who, "b", len(value), 86400) > cap:
                    logger.warning("idempotency: over the daily store budget, not stored")
                    return False
        except StoreUnavailableError:
            logger.warning("idempotency: could not store the response", exc_info=True)
            return False
        try:
            await self._redis_call(
                lambda r: r.eval(_FINISH_LUA, 1, rkey, marker, value, RECORD_TTL_SECONDS),
            )
        except StoreUnavailableError:
            # The write ran; only the replay is lost. The in-flight marker expires.
            logger.warning("idempotency: could not store the response", exc_info=True)
            return False
        return True

    async def _release(self, rkey: str, marker: str) -> None:
        try:
            await self._redis_call(lambda r: r.eval(_RELEASE_LUA, 1, rkey, marker))
        except StoreUnavailableError:
            logger.warning("idempotency: could not release the key", exc_info=True)

    # -- answers ----------------------------------------------------------------------

    async def _credential_ok(self, scope, receive, send) -> bool:
        from starlette.exceptions import HTTPException as StarletteHTTPException

        from src.errors.handlers import http_exception_handler

        try:
            await self.credential_check(scope)
        except StarletteHTTPException as exc:
            response = await http_exception_handler(Request(scope, receive), exc)
            await response(scope, receive, send)
            return False
        return True

    async def _answer_existing(self, scope, receive, send, existing: str,
                               fingerprint: str) -> None:
        if existing.startswith(_DONE):
            try:
                record = json.loads(existing[len(_DONE):])
            except ValueError:
                record = {}
            if record.get("fp") != fingerprint:
                await self._reused(scope, receive, send)
                return
            await _send_replay(send, record)
            return
        # In flight: "inflight:<token>:<fingerprint>"
        stored_fp = existing.rsplit(":", 1)[-1]
        if stored_fp != fingerprint:
            await self._reused(scope, receive, send)
            return
        await self._problem(
            scope, receive, send, 409, "idempotency_key_in_use",
            "A request with this Idempotency-Key is still running. Retry shortly to get "
            "its answer.",
            {"Retry-After": IN_USE_RETRY_AFTER},
        )

    async def _reused(self, scope, receive, send) -> None:
        await self._problem(
            scope, receive, send, 422, "idempotency_key_reused",
            "This Idempotency-Key was already used with a different request. Use a new "
            "key for a new request.",
        )

    async def _problem(self, scope, receive, send, status: int, code: str, detail: str,
                       headers: dict[str, str] | None = None) -> None:
        request = Request(scope, receive)
        response = ProblemResponse(
            status_code=status,
            content=problem_body(request, status, catalog.get(code), detail),
            headers=headers,
        )
        await response(scope, receive, send)

    async def _run_and_store(self, scope, receive, send, rkey: str, marker: str,
                             fingerprint: str, budgets: list[tuple[str, int]]) -> None:
        state: dict[str, Any] = {"mode": None, "start": None, "chunks": [], "size": 0,
                                 "stored": False}

        async def flush_buffer() -> None:
            await send(state["start"])
            for chunk in state["chunks"]:
                await send({"type": "http.response.body", "body": chunk, "more_body": True})
            state["chunks"] = []

        async def send_wrapper(message) -> None:
            if message["type"] == "http.response.start":
                status = message["status"]
                ctype = dict(message.get("headers") or []).get(b"content-type", b"")
                if (status >= 500 or status < 200 or status in _NOT_STORED_STATUSES
                        or ctype.startswith(b"text/event-stream")):
                    state["mode"] = "pass"
                    await send(message)
                else:
                    state["mode"] = "buffer"
                    state["start"] = message
                return
            if message["type"] != "http.response.body" or state["mode"] != "buffer":
                await send(message)
                return

            chunk = message.get("body", b"")
            more = message.get("more_body", False)
            state["size"] += len(chunk)
            if state["size"] > MAX_STORED_BODY_BYTES:
                state["mode"] = "pass"
                await flush_buffer()
                await send(message)
                return
            state["chunks"].append(chunk)
            if more:
                return
            start = state["start"]
            body = b"".join(state["chunks"])
            ctype = dict(start.get("headers") or []).get(b"content-type", b"")
            if _body_carries_secret(ctype, body):
                # Backstop for a route missing from SECRET_ROUTES: never store it.
                logger.warning("idempotency: answer carries a secret, not stored: %s %s",
                               scope["method"], scope["path"])
                state["mode"] = "pass"
                await send(start)
                await send({"type": "http.response.body", "body": body, "more_body": False})
                return
            state["stored"] = await self._finish(rkey, marker, {
                "fp": fingerprint,
                "status": start["status"],
                "headers": [
                    [k.decode("latin-1"), v.decode("latin-1")]
                    for k, v in start.get("headers") or []
                    if k.lower() in _REPLAYED_HEADERS
                ],
                "body": base64.b64encode(body).decode("ascii"),
                "stored_at": int(time.time()),
            }, budgets)
            await send(start)
            await send({"type": "http.response.body", "body": body, "more_body": False})

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            if not state["stored"]:
                await self._release(rkey, marker)


async def _read_body(receive) -> tuple[bytes, bool]:
    chunks: list[bytes] = []
    while True:
        message = await receive()
        if message["type"] == "http.disconnect":
            return b"", True
        chunks.append(message.get("body", b""))
        if not message.get("more_body", False):
            return b"".join(chunks), False


def _replaying_receive(body: bytes, receive):
    sent = False

    async def replay():
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return await receive()

    return replay


async def _send_replay(send, record: dict) -> None:
    body = base64.b64decode(record.get("body", ""))
    headers = [
        (k.encode("latin-1"), v.encode("latin-1")) for k, v in record.get("headers", [])
    ]
    headers.append((b"content-length", str(len(body)).encode()))
    headers.append((REPLAYED_HEADER.lower().encode(), b"true"))
    await send({"type": "http.response.start", "status": int(record["status"]),
                "headers": headers})
    await send({"type": "http.response.body", "body": body, "more_body": False})


# -- OpenAPI ------------------------------------------------------------------------

OPENAPI_PARAMETER: dict[str, Any] = {
    "name": HEADER,
    "in": "header",
    "required": False,
    "description": (
        "Optional. Send a unique value (1-255 printable ASCII characters) to make a "
        "retry safe: a repeat with the same key and request gets the first answer "
        f"again, with `{REPLAYED_HEADER}: true`, for 24 hours. The same key with a "
        "different request answers 422, and a repeat while the first still runs "
        "answers 409 with Retry-After. Honoured for callers with an API key or "
        "access token; an anonymous request ignores it. See "
        "docs/adr/0007-idempotency-key.md."
    ),
    "schema": {"type": "string", "minLength": 1, "maxLength": MAX_KEY_LENGTH},
}


def add_openapi_parameter(schema: dict) -> dict:
    """Document the optional header on every covered POST and PATCH operation."""
    for path, ops in (schema.get("paths") or {}).items():
        for method, op in ops.items():
            if not isinstance(op, dict) or not is_covered(method, path):
                continue
            params = op.setdefault("parameters", [])
            if not any(p.get("name") == HEADER and p.get("in") == "header" for p in params):
                params.append(dict(OPENAPI_PARAMETER))
    return schema


def install_openapi(app) -> None:
    """Wrap ``app.openapi`` so the generated document carries the header."""
    original = app.openapi

    def openapi() -> dict:
        if app.openapi_schema:
            return app.openapi_schema
        return add_openapi_parameter(original())

    app.openapi = openapi
