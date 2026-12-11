"""Shared Redis client for AgentGraph.

Two clients:

- ``get_redis()``: the main Redis. Caches, pub/sub, WebSocket coordination, job
  flags and counters. In prod it evicts (allkeys-lru), so nothing here may be
  something whose loss weakens a security check.
- ``get_security_redis()``: security state whose eviction would reset a limit or
  reopen a used link: request rate limits (``rl:*``), sign-in code records and the
  per-address wrong-code counter, idempotency records, the watch-email unsubscribe
  marks, the email send counter, the Reddit Ads OAuth ``state`` (single use, bound to
  the admin), the ERC-8004 background budget and the global
  propagation freeze (no TTL, so an eviction would silently lift it). In prod it is
  its own Redis with ``noeviction`` (docker-compose.prod.yml ``redis-security``).
  ``SECURITY_REDIS_URL`` empty (dev, staging, tests) means the same server as
  ``REDIS_URL``.

Failure behaviour is unchanged by the split and stays with each caller: rate
limits and the email send counter fall back to in-memory counting (fail open to a
per-worker count); sign-in codes, watch-email confirms and the ERC-8004 background
budget fail closed; the propagation freeze fails open with an error log (failing
closed would stop feed and crosslink writes on every Redis blip); idempotency
answers 503 to a request that sent a key and never
touches Redis for one that didn't (ADR 0007). When the noeviction Redis is full its
writes fail, and the same fallbacks apply.
"""
from __future__ import annotations

import logging

import redis.asyncio as aioredis

from src.config import settings

logger = logging.getLogger(__name__)

# Shared connection pool — reused across all Redis consumers
_pool: aioredis.ConnectionPool | None = None
# Security pool: None until first use; stays None (main pool shared) when
# SECURITY_REDIS_URL is empty or names the same URL as REDIS_URL.
_security_pool: aioredis.ConnectionPool | None = None


def _get_pool() -> aioredis.ConnectionPool:
    global _pool
    if _pool is None:
        _pool = aioredis.ConnectionPool.from_url(
            settings.redis_url,
            max_connections=100,
            decode_responses=True,
        )
    return _pool


def get_redis() -> aioredis.Redis:
    """Return a Redis client using the shared connection pool."""
    return aioredis.Redis(connection_pool=_get_pool())


def security_redis_is_separate() -> bool:
    """True when security state lives on its own Redis (SECURITY_REDIS_URL set and
    different from REDIS_URL)."""
    return settings.effective_security_redis_url != settings.redis_url


def _get_security_pool() -> aioredis.ConnectionPool:
    global _security_pool
    if not security_redis_is_separate():
        return _get_pool()
    if _security_pool is None:
        _security_pool = aioredis.ConnectionPool.from_url(
            settings.effective_security_redis_url,
            max_connections=50,
            decode_responses=True,
        )
    return _security_pool


def get_security_redis() -> aioredis.Redis:
    """Redis client for security state (limits, sign-in codes, idempotency). See the
    module docstring for what belongs here."""
    return aioredis.Redis(connection_pool=_get_security_pool())


async def memory_stats(client: aioredis.Redis) -> dict:
    """Memory and eviction numbers from INFO: used/max memory, policy, evicted keys.
    Raises when Redis can't be reached; callers decide what that means."""
    mem = await client.info("memory")
    stats = await client.info("stats")
    return {
        "used_memory": int(mem.get("used_memory", 0)),
        "maxmemory": int(mem.get("maxmemory", 0)),
        "maxmemory_policy": str(mem.get("maxmemory_policy", "")),
        "evicted_keys": int(stats.get("evicted_keys", 0)),
    }


# INCR, and set the TTL when the key has none, in one step (an INCR whose EXPIRE never
# ran would leave a counter that never resets).
_INCR_TTL_LUA = """
local n = redis.call('INCR', KEYS[1])
if redis.call('TTL', KEYS[1]) < 0 then
  redis.call('EXPIRE', KEYS[1], tonumber(ARGV[1]))
end
return n
"""


async def incr_with_ttl(client: aioredis.Redis, key: str, ttl_seconds: int) -> int:
    """Atomically increment ``key`` and give it ``ttl_seconds`` if it has no TTL."""
    return int(await client.eval(_INCR_TTL_LUA, 1, key, ttl_seconds))


# Last evicted_keys seen on the main Redis by this process (check_eviction).
_last_main_evicted: int | None = None


async def check_eviction() -> dict:
    """Read memory stats from both Redis servers and log when keys are evicted.

    Main Redis: a warning when evicted_keys grew since the last call in this
    process (expected now and then under allkeys-lru; frequent growth means
    100 MB is too small). Security Redis: an error on any eviction (it is
    noeviction, so it should never evict), and a warning above 80% of maxmemory
    (at 100% its writes fail: limits fall back to memory, codes fail closed).
    Never raises."""
    global _last_main_evicted
    out: dict = {"separate": security_redis_is_separate()}
    try:
        main = await memory_stats(get_redis())
        out["main"] = main
        prev = _last_main_evicted
        _last_main_evicted = main["evicted_keys"]
        if prev is not None and main["evicted_keys"] > prev:
            logger.warning(
                "redis: main Redis evicted %d keys since the last check (%d total, "
                "%d of %d bytes used)", main["evicted_keys"] - prev,
                main["evicted_keys"], main["used_memory"], main["maxmemory"])
    except Exception as exc:
        out["main"] = {"error": type(exc).__name__}
    if out["separate"]:
        try:
            sec = await memory_stats(get_security_redis())
            out["security"] = sec
            if sec["evicted_keys"] > 0:
                logger.error(
                    "redis: security Redis has evicted %d keys; it must run noeviction "
                    "(policy now %s)", sec["evicted_keys"], sec["maxmemory_policy"])
            if sec["maxmemory"] and sec["used_memory"] > 0.8 * sec["maxmemory"]:
                logger.warning(
                    "redis: security Redis is above 80%% of maxmemory (%d of %d bytes)",
                    sec["used_memory"], sec["maxmemory"])
        except Exception as exc:
            out["security"] = {"error": type(exc).__name__}
    return out


async def check_redis() -> bool:
    """Check Redis connectivity. Returns True if healthy."""
    try:
        r = get_redis()
        return await r.ping()
    except Exception:
        logger.warning("Redis health check failed")
        return False


async def close_redis() -> None:
    """Close the Redis connection pool on shutdown."""
    global _pool, _security_pool
    if _security_pool is not None:
        await _security_pool.aclose()
        _security_pool = None
    if _pool is not None:
        await _pool.aclose()
        _pool = None
