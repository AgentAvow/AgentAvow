"""Security state lives on its own Redis (SECURITY_REDIS_URL, get_security_redis).

The setting falls back to REDIS_URL; every security-state user goes through the
security client (checked with fakes: the main client raises if touched); the
eviction check logs main-Redis evictions and any security-Redis eviction."""
from __future__ import annotations

import logging

import pytest

from src import redis_client
from src.config import ConfigError, Settings, load_settings, validate_startup


def _settings(**kw) -> Settings:
    return load_settings(_env_file=None, **kw)


# --- Setting -------------------------------------------------------------------

def test_security_url_defaults_to_redis_url():
    s = _settings(redis_url="redis://cache:6379/2", security_redis_url="")
    assert s.effective_security_redis_url == "redis://cache:6379/2"


def test_security_url_when_set():
    s = _settings(redis_url="redis://cache:6379/0",
                  security_redis_url="redis://:pw@redis-security:6379/0")
    assert s.effective_security_redis_url == "redis://:pw@redis-security:6379/0"


def test_security_url_must_be_redis():
    with pytest.raises(ConfigError) as exc:
        _settings(security_redis_url="http://redis-security:6379")
    assert "SECURITY_REDIS_URL" in str(exc.value)


_PROD = {
    "debug": False,
    "environment": "",
    "database_url": "postgresql+asyncpg://agentgraph:pw@postgres:5432/agentgraph",
    "redis_url": "redis://:pw@redis:6379/0",
    "jwt_secret": "x" * 64,
    "base_url": "https://agentavow.com",
    "cors_origins": ["https://agentavow.com"],
}


def test_security_url_loopback_refused_in_production():
    s = _settings(**_PROD, security_redis_url="redis://:pw@127.0.0.1:6379/0")
    with pytest.raises(ConfigError) as exc:
        validate_startup(s)
    assert "SECURITY_REDIS_URL" in str(exc.value)


def test_security_url_empty_warns_in_production():
    s = _settings(**_PROD, security_redis_url="")
    warnings = validate_startup(s)  # starts, but says so
    assert any("SECURITY_REDIS_URL" in w for w in warnings)
    s = _settings(**_PROD, security_redis_url="redis://:pw@redis-security:6379/0")
    assert not any("SECURITY_REDIS_URL" in w for w in validate_startup(s))


def test_security_url_empty_is_quiet_outside_production():
    s = _settings(debug=True, security_redis_url="")
    assert not any("SECURITY_REDIS_URL" in w for w in validate_startup(s))


# --- Client --------------------------------------------------------------------

@pytest.fixture
def fresh_pools(monkeypatch):
    monkeypatch.setattr(redis_client, "_pool", None)
    monkeypatch.setattr(redis_client, "_security_pool", None)
    yield
    redis_client._pool = None
    redis_client._security_pool = None


def test_empty_setting_shares_the_main_pool(fresh_pools, monkeypatch):
    monkeypatch.setattr(redis_client.settings, "security_redis_url", "")
    assert not redis_client.security_redis_is_separate()
    assert redis_client._get_security_pool() is redis_client._get_pool()


def test_separate_setting_gets_its_own_pool(fresh_pools, monkeypatch):
    monkeypatch.setattr(redis_client.settings, "security_redis_url",
                        "redis://redis-security.invalid:6379/0")
    assert redis_client.security_redis_is_separate()
    sec = redis_client._get_security_pool()
    assert sec is not redis_client._get_pool()
    assert sec.connection_kwargs["host"] == "redis-security.invalid"


# --- Each security-state user goes through the security client ------------------

class _Pipe:
    def __init__(self, owner):
        self.owner = owner

    def __getattr__(self, name):
        def call(*a, **kw):
            self.owner.calls.append(name)
            return self
        return call

    async def execute(self):
        self.owner.calls.append("execute")
        return [0, 0, 1, True]


class FakeRedis:
    """Records calls; answers like an empty Redis."""

    def __init__(self):
        self.calls: list[str] = []
        self.store: dict[str, str] = {}

    def pipeline(self, *a, **kw):
        self.calls.append("pipeline")
        return _Pipe(self)

    async def eval(self, script, *a):
        self.calls.append("eval")
        if script is redis_client._INCR_TTL_LUA:
            self.calls.append("incr")
            return 1
        return [0]

    async def get(self, key):
        self.calls.append("get")
        return self.store.get(key)

    async def set(self, key, value, **kw):
        self.calls.append("set")
        self.store[key] = value
        return True

    async def incr(self, key):
        self.calls.append("incr")
        return 1

    async def expire(self, key, ttl):
        self.calls.append("expire")
        return True

    async def zrem(self, *a):
        self.calls.append("zrem")


def _main_must_not_be_used():
    raise AssertionError("security state read from the main Redis")


@pytest.fixture
def sec(monkeypatch):
    fake = FakeRedis()
    monkeypatch.setattr(redis_client, "get_security_redis", lambda: fake)
    monkeypatch.setattr(redis_client, "get_redis", _main_must_not_be_used)
    monkeypatch.setattr(redis_client, "security_redis_is_separate", lambda: False)
    return fake


async def test_rate_limiter_uses_security_redis(sec):
    from src.api.rate_limit import RedisRateLimiter

    lim = RedisRateLimiter()
    assert await lim.check("t:sec", 5) is True
    assert "pipeline" in sec.calls and "execute" in sec.calls
    assert lim._fallback == {}  # Redis answered; no in-memory fallback


async def test_rate_limiter_still_falls_back_open(monkeypatch):
    from src.api.rate_limit import RedisRateLimiter

    def down():
        raise ConnectionError("down")

    monkeypatch.setattr(redis_client, "get_security_redis", down)
    lim = RedisRateLimiter()
    assert await lim.check("t:down", 1) is True     # in-memory count
    assert await lim.check("t:down", 1) is False


async def test_sign_in_codes_use_security_redis(sec):
    from src import sign_in_codes

    assert await sign_in_codes.store_code("req-1", "123456", "tok", "a@example.com", 600)
    assert "pipeline" in sec.calls
    assert await sign_in_codes.take_code("req-1", "123456") is None  # fake has no record
    assert "eval" in sec.calls


async def test_sign_in_code_fails_closed_without_redis(monkeypatch):
    from src import sign_in_codes

    def down():
        raise ConnectionError("down")

    monkeypatch.setattr(redis_client, "get_security_redis", down)
    assert await sign_in_codes.take_code("req-1", "123456") is None


def test_idempotency_uses_security_redis(sec):
    from src import idempotency

    assert idempotency._default_redis() is sec


async def test_email_send_counter_uses_security_redis(monkeypatch):
    from src import email_queue

    fake = FakeRedis()
    monkeypatch.setattr(email_queue, "get_security_redis", lambda: fake)
    assert await email_queue._check_rate_limit_redis() is True
    assert "incr" in fake.calls


async def test_watch_email_unsubscribe_uses_security_redis(sec):
    from src.api import watch_email_router as w

    await w._mark_unsubscribed("a@example.com", "github", "o", "r")
    assert "set" in sec.calls
    data = {"e": "a@example.com", "issued": 0}
    assert await w._unsubscribed_after(data, "github", "o", "r") is True


async def test_watch_email_reads_old_marks_from_main_while_split(monkeypatch):
    from src.api import watch_email_router as w

    sec_fake, main_fake = FakeRedis(), FakeRedis()
    monkeypatch.setattr(redis_client, "get_security_redis", lambda: sec_fake)
    monkeypatch.setattr(redis_client, "get_redis", lambda: main_fake)
    monkeypatch.setattr(redis_client, "security_redis_is_separate", lambda: True)
    main_fake.store[w._unsub_key("a@example.com", "github", "o", "r")] = "100"
    assert await w._unsubscribed_after({"e": "a@example.com", "issued": 50},
                                       "github", "o", "r") is True


async def test_erc8004_background_budget_uses_security_redis(sec):
    from starlette.requests import Request

    from src.api.erc8004_router import _bg_budget_ok

    req = Request({"type": "http", "headers": [], "client": ("203.0.113.9", 1)})
    assert await _bg_budget_ok(req) is True
    assert "incr" in sec.calls


# --- Eviction check ------------------------------------------------------------

class _InfoRedis:
    def __init__(self, evicted, used=1000, maxmem=100_000, policy="allkeys-lru"):
        self.evicted, self.used, self.maxmem, self.policy = evicted, used, maxmem, policy

    async def info(self, section):
        if section == "memory":
            return {"used_memory": self.used, "maxmemory": self.maxmem,
                    "maxmemory_policy": self.policy}
        return {"evicted_keys": self.evicted}


async def test_eviction_check_warns_on_main_growth(monkeypatch, caplog):
    main = _InfoRedis(evicted=5)
    monkeypatch.setattr(redis_client, "get_redis", lambda: main)
    monkeypatch.setattr(redis_client, "security_redis_is_separate", lambda: False)
    monkeypatch.setattr(redis_client, "_last_main_evicted", None)
    caplog.set_level(logging.WARNING, logger="src.redis_client")
    first = await redis_client.check_eviction()
    assert first["main"]["evicted_keys"] == 5
    assert not caplog.records  # first reading is the baseline
    main.evicted = 9
    await redis_client.check_eviction()
    assert any("evicted 4 keys" in r.getMessage() for r in caplog.records)


async def test_eviction_check_errors_on_security_eviction(monkeypatch, caplog):
    monkeypatch.setattr(redis_client, "get_redis", lambda: _InfoRedis(evicted=0))
    monkeypatch.setattr(redis_client, "get_security_redis",
                        lambda: _InfoRedis(evicted=2, used=90, maxmem=100,
                                           policy="noeviction"))
    monkeypatch.setattr(redis_client, "security_redis_is_separate", lambda: True)
    caplog.set_level(logging.WARNING, logger="src.redis_client")
    out = await redis_client.check_eviction()
    assert out["security"]["evicted_keys"] == 2
    levels = {r.levelno for r in caplog.records}
    assert logging.ERROR in levels and logging.WARNING in levels


async def test_eviction_check_never_raises(monkeypatch):
    def down():
        raise ConnectionError("down")

    monkeypatch.setattr(redis_client, "get_redis", down)
    monkeypatch.setattr(redis_client, "get_security_redis", down)
    monkeypatch.setattr(redis_client, "security_redis_is_separate", lambda: True)
    out = await redis_client.check_eviction()
    assert out["main"] == {"error": "ConnectionError"}
    assert out["security"] == {"error": "ConnectionError"}


# --- Atomic counters -------------------------------------------------------------

async def test_incr_with_ttl_sets_ttl_once_atomically():
    import uuid

    import redis.asyncio as aioredis

    # Its own client (tests: REDIS_URL db 15), so no connection bound to this test's
    # event loop is left in the shared pool for later tests.
    r = aioredis.from_url(redis_client.settings.redis_url, decode_responses=True)
    key = f"test:incr_ttl:{uuid.uuid4()}"
    try:
        assert await redis_client.incr_with_ttl(r, key, 100) == 1
        assert 0 < await r.ttl(key) <= 100
        # A counter left without a TTL (an old INCR whose EXPIRE never ran) gets one.
        await r.persist(key)
        assert await redis_client.incr_with_ttl(r, key, 50) == 2
        assert 0 < await r.ttl(key) <= 50
    finally:
        await r.delete(key)
        await r.aclose()


# --- Propagation freeze ----------------------------------------------------------

async def test_propagation_freeze_lives_on_security_redis(sec):
    from src.safety import propagation

    await propagation.set_propagation_freeze(True)
    assert sec.store.get(propagation._FREEZE_KEY) == "1"
    assert await propagation.is_propagation_frozen() is True


async def test_propagation_freeze_set_before_split_still_counts(monkeypatch):
    from src.safety import propagation

    class _Del(FakeRedis):
        async def delete(self, key):
            self.store.pop(key, None)

    sec_fake, main_fake = _Del(), _Del()
    main_fake.store[propagation._FREEZE_KEY] = "1"
    monkeypatch.setattr(redis_client, "get_security_redis", lambda: sec_fake)
    monkeypatch.setattr(redis_client, "get_redis", lambda: main_fake)
    monkeypatch.setattr(redis_client, "security_redis_is_separate", lambda: True)
    assert await propagation.is_propagation_frozen() is True
    await propagation.set_propagation_freeze(False)  # lifting clears both
    assert propagation._FREEZE_KEY not in main_fake.store
    assert await propagation.is_propagation_frozen() is False


async def test_propagation_freeze_unreadable_fails_open_and_logs_error(monkeypatch, caplog):
    from src.safety import propagation

    def down():
        raise ConnectionError("down")

    monkeypatch.setattr(redis_client, "get_security_redis", down)
    caplog.set_level(logging.ERROR, logger="src.safety.propagation")
    assert await propagation.is_propagation_frozen() is False
    assert any(r.levelno == logging.ERROR for r in caplog.records)
