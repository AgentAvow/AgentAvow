"""Per-tool check counts by app (src/tool_checks), the distinct-caller HyperLogLog, and
the nightly copy into tool_check_daily (src/jobs/tool_check_daily, migration t49).

Redis is an in-memory fake (HLLs are plain sets, so a test can read every stored
member). The copy-job tests use the ``db`` fixture (rolled back after each test).
"""
from __future__ import annotations

import importlib.util
import re
from datetime import date
from pathlib import Path

import pytest
from sqlalchemy import select
from starlette.requests import Request

from src import tool_checks
from src.api import metrics_dashboard_router as mdr

BROWSER_UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/130.0 Safari/537.36")
PLUGIN_UA = "agentavow-precheck/0.1.71 (plugin)"
PREINSTALL_UA = "agentavow-preinstall/0.1.71"
CLI_UA = "agentavow-scan/1.4.0"
TOKEN = "t" * 40
INSTALL_ID = "3f2b8a4e-1111-4c2d-9e0f-abcdefabcdef"
DAY = date(2026, 12, 13)


class FakePipeline:
    def __init__(self, r: FakeRedis) -> None:
        self.r = r
        self.ops: list[tuple[str, tuple]] = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    def __getattr__(self, name):
        def queue(*args):
            self.ops.append((name, args))
            return self
        return queue

    async def execute(self):
        return [await getattr(self.r, name)(*args) for name, args in self.ops]


class FakeRedis:
    def __init__(self) -> None:
        self.z: dict[str, dict[str, float]] = {}
        self.hll: dict[str, set[str]] = {}
        self.kv: dict[str, str] = {}
        self.expire: dict[str, int] = {}

    def pipeline(self, transaction=True):
        return FakePipeline(self)

    async def get(self, key):
        return self.kv.get(key)

    async def set(self, key, value, nx=False, ex=None):
        if nx and key in self.kv:
            return None
        self.kv[key] = value
        return True

    async def zincrby(self, key, amount, member):
        d = self.z.setdefault(key, {})
        d[member] = d.get(member, 0) + amount
        return d[member]

    async def expireat(self, key, when):
        self.expire[key] = int(when)
        return True

    async def zrange(self, key, start, end, withscores=False):
        items = sorted(self.z.get(key, {}).items(), key=lambda kv: kv[1])
        return [(m.encode(), s) for m, s in items] if withscores else [m for m, _ in items]

    async def pfadd(self, key, *members):
        s = self.hll.setdefault(key, set())
        before = len(s)
        s.update(members)
        return int(len(s) > before)

    async def pfcount(self, *keys):
        return len(set().union(*(self.hll.get(k, set()) for k in keys)))


@pytest.fixture
def fake_redis(monkeypatch):
    r = FakeRedis()
    import src.redis_client as rc
    monkeypatch.setattr(rc, "get_redis", lambda: r)
    mdr._salt_cache.clear()
    yield r
    mdr._salt_cache.clear()


def _request(ua: str, ip: str = "203.0.113.9", headers: dict[str, str] | None = None
             ) -> Request:
    hs = [(b"user-agent", ua.encode()), (b"x-agentavow-install", INSTALL_ID.encode())]
    hs += [(k.encode(), v.encode()) for k, v in (headers or {}).items()]
    return Request({"type": "http", "method": "GET", "path": "/", "query_string": b"",
                    "headers": hs, "client": (ip, 1234)})


def _bridge(surface: str, user_ip: str = "198.51.100.20") -> Request:
    return _request("python-httpx/0.28", ip="127.0.0.1", headers={
        "x-agentavow-internal": TOKEN, "x-agentavow-client-ip": user_ip,
        "x-agentavow-surface": surface})


@pytest.fixture
def bridge_token(monkeypatch):
    from src.config import settings
    monkeypatch.setattr(settings, "mcp_internal_token", TOKEN)
    monkeypatch.setattr(settings, "metrics_owner_ips", "198.51.100.7")


# --- which app a check came from ---------------------------------------------------------
def test_check_client_for_each_app(bridge_token):
    assert tool_checks.check_client(_request(BROWSER_UA)) == "web"
    assert tool_checks.check_client(_request(PLUGIN_UA)) == "plugin"
    assert tool_checks.check_client(_request(PREINSTALL_UA)) == "plugin"
    assert tool_checks.check_client(_request("agentavow-pre_install/0.1.28")) == "plugin"
    assert tool_checks.check_client(_request(CLI_UA)) == "cli_api"
    assert tool_checks.check_client(_request("agentavow-tool-gate/1.0")) == "cli_api"
    assert tool_checks.check_client(_request("Claude-User (claude-code/2.0)")) == "other"
    assert tool_checks.check_client(_bridge("chatgpt")) == "chatgpt"
    assert tool_checks.check_client(_bridge("claude")) == "connector"
    assert tool_checks.check_client(_bridge("claude-code")) == "connector"
    # not a check: bridge with no surface, bots, scripts, owner, no request
    assert tool_checks.check_client(_bridge("other")) is None
    assert tool_checks.check_client(_request("curl/8.0")) is None
    assert tool_checks.check_client(_request("Googlebot/2.1 (+http://google.com/bot)")) is None
    assert tool_checks.check_client(_request("agentavow-mcp-health/1")) is None
    assert tool_checks.check_client(_request(PLUGIN_UA, ip="198.51.100.7")) is None
    assert tool_checks.check_client(None) is None


def test_card_count_is_unchanged_for_our_own_clients(bridge_token):
    """The Trust Index card's set keeps counting people and agents only."""
    assert tool_checks.counts_for(_request(BROWSER_UA)) is True
    assert tool_checks.counts_for(_bridge("chatgpt")) is True
    assert tool_checks.counts_for(_request(PLUGIN_UA)) is False
    assert tool_checks.counts_for(_request(CLI_UA)) is False


def test_plugin_prefixes_match_the_dashboard():
    assert set(tool_checks.PLUGIN_UA_PREFIXES) == set(mdr.HOOK_UA_PREFIXES)


# --- the counted decorator -------------------------------------------------------------
@pytest.mark.asyncio
async def test_each_app_is_counted_per_tool_and_plugin_checks_count(fake_redis, bridge_token):
    @tool_checks.counted(tool_checks.package_key)
    async def route(surface: str, name: str, request=None):
        return {"ok": True}

    for req in (_request(PLUGIN_UA), _request(PLUGIN_UA, ip="203.0.113.10"),
                _request(PREINSTALL_UA), _request(BROWSER_UA), _request(CLI_UA),
                _bridge("chatgpt"), _bridge("claude"), _request("curl/8.0"),
                _request(PLUGIN_UA, ip="198.51.100.7")):
        await route(surface="npm", name="left-pad", request=req)

    key = "/check/pkg/npm/left-pad"
    by_client = {k.split(":")[3]: v.get(key)
                 for k, v in fake_redis.z.items() if k.startswith("ag:checks:client:")}
    assert by_client == {"plugin": 3, "web": 1, "cli_api": 1, "chatgpt": 1, "connector": 1}
    # the card's set: web + bridge only
    legacy = [v for k, v in fake_redis.z.items() if k.startswith("ag:checks:tool:")]
    assert legacy == [{key: 3}]


@pytest.mark.asyncio
async def test_distinct_callers_per_tool_and_app(fake_redis, bridge_token):
    for ip in ("203.0.113.1", "203.0.113.1", "203.0.113.2"):
        await tool_checks.record_client_check("/check/acme/tool", "plugin", ip, PLUGIN_UA,
                                              today=DAY)
    await tool_checks.record_client_check("/check/acme/tool", "web", "203.0.113.1",
                                          BROWSER_UA, today=DAY)
    out = await tool_checks.day_client_counts(DAY)
    assert out == {"plugin": {"/check/acme/tool": (3, 2)},
                   "web": {"/check/acme/tool": (1, 1)}}
    ukey = tool_checks.uniq_key("plugin", DAY, "/check/acme/tool")
    assert fake_redis.expire[ukey] < fake_redis.expire[tool_checks.client_day_key("plugin", DAY)]


@pytest.mark.asyncio
async def test_hll_never_stores_raw_identifiers(fake_redis, bridge_token):
    @tool_checks.counted(tool_checks.repo_key)
    async def route(owner: str, repo: str, request=None):
        return {"ok": True}

    ip = "203.0.113.77"
    await route(owner="acme", repo="tool", request=_request(PLUGIN_UA, ip=ip))
    await route(owner="acme", repo="tool", request=_bridge("claude", user_ip="198.51.100.55"))
    members = [m for s in fake_redis.hll.values() for m in s]
    assert len(members) == 2
    stored = " ".join(list(fake_redis.hll) + members + list(fake_redis.z)
                      + [m for d in fake_redis.z.values() for m in d])
    for raw in (ip, "198.51.100.55", PLUGIN_UA, "agentavow-precheck", INSTALL_ID,
                INSTALL_ID.replace("-", "")):
        assert raw not in stored
    assert all(re.fullmatch(r"[0-9a-f]{64}", m) for m in members)


@pytest.mark.asyncio
async def test_hll_member_changes_with_the_daily_salt(fake_redis):
    await tool_checks.record_client_check("/check/a/b", "web", "203.0.113.1", BROWSER_UA,
                                          today=DAY)
    first = set(fake_redis.hll[tool_checks.uniq_key("web", DAY, "/check/a/b")])
    mdr._salt_cache.clear()
    fake_redis.kv.clear()  # the next day's salt is a new random value
    await tool_checks.record_client_check("/check/a/b", "web", "203.0.113.1", BROWSER_UA,
                                          today=DAY)
    second = fake_redis.hll[tool_checks.uniq_key("web", DAY, "/check/a/b")]
    assert len(second) == 2 and first < second


@pytest.mark.asyncio
async def test_no_salt_means_no_hll_but_the_check_counts(fake_redis, monkeypatch):
    async def no_salt(r, day):
        return None
    monkeypatch.setattr(mdr, "_daily_salt", no_salt)
    await tool_checks.record_client_check("/check/a/b", "web", "203.0.113.1", BROWSER_UA,
                                          today=DAY)
    assert fake_redis.hll == {}
    assert await tool_checks.day_client_counts(DAY) == {"web": {"/check/a/b": (1, 0)}}


@pytest.mark.asyncio
async def test_unknown_client_is_ignored(fake_redis):
    await tool_checks.record_client_check("/check/a/b", "nope", "1.2.3.4", "x", today=DAY)
    assert fake_redis.z == {} and fake_redis.hll == {}


# --- page key → coordinates ------------------------------------------------------------
def test_coordinates():
    from src.jobs.tool_check_daily import coordinates
    assert coordinates("/check/acme/tool") == ("github", "acme", "tool")
    assert coordinates("/check/skill/a/b") == ("openclaw", "a", "b")
    assert coordinates("/check/pkg/npm/@scope/pkg") == ("npm", "npm", "@scope/pkg")
    assert coordinates("/check/pkg/pypi/requests") == ("pypi", "pypi", "requests")
    assert coordinates(tool_checks.mcp_key({"endpoint": "https://mcp.example.com/mcp"})) == \
        ("mcp", "mcp", "https://mcp.example.com/mcp")
    assert coordinates("/check/private") is None
    assert coordinates("/somewhere") is None


# --- the nightly copy ------------------------------------------------------------------
async def _rows(db):
    from src.models import ToolCheckDaily
    res = await db.execute(select(ToolCheckDaily).order_by(ToolCheckDaily.client))
    return [(r.day, r.client, r.surface, r.owner, r.repo, r.page_key, r.checks,
             r.approx_uniques) for r in res.scalars().all()]


@pytest.mark.asyncio
async def test_copy_job_is_idempotent_per_day(db, fake_redis):
    from src.jobs.tool_check_daily import run_tool_check_daily

    for ip in ("203.0.113.1", "203.0.113.2"):
        await tool_checks.record_client_check("/check/pkg/npm/left-pad", "plugin", ip,
                                              PLUGIN_UA, today=DAY)
    await tool_checks.record_client_check("/check/Acme/Tool".lower(), "web", "203.0.113.1",
                                          BROWSER_UA, today=DAY)
    # today is still counting: never copied
    await tool_checks.record_client_check("/check/a/b", "web", "203.0.113.1", BROWSER_UA,
                                          today=date(2026, 12, 14))

    out = await run_tool_check_daily(db, today=date(2026, 12, 14))
    assert out == {"2026-12-13": 2, "2026-12-12": 0, "pruned": 0}
    # checks as-is; distinct callers under 5 stored as NULL
    want = [(DAY, "plugin", "npm", "npm", "left-pad", "/check/pkg/npm/left-pad", 2, None),
            (DAY, "web", "github", "acme", "tool", "/check/acme/tool", 1, None)]
    assert await _rows(db) == want

    # a second run writes the same rows, not new ones
    await run_tool_check_daily(db, today=date(2026, 12, 14))
    assert await _rows(db) == want

    # Redis lost the keys (eviction / expiry): a re-run never lowers what was stored
    fake_redis.z.clear()
    fake_redis.hll.clear()
    await run_tool_check_daily(db, today=date(2026, 12, 14))
    assert await _rows(db) == want


@pytest.mark.asyncio
async def test_copy_job_writes_nothing_when_redis_is_unreadable(db, monkeypatch):
    from src.jobs import tool_check_daily as job

    async def unreadable(day):
        return None
    monkeypatch.setattr(tool_checks, "day_client_counts", unreadable)
    out = await job.run_tool_check_daily(db, today=date(2026, 12, 14))
    assert out == {"2026-12-13": None, "2026-12-12": None, "pruned": 0}
    assert await _rows(db) == []


@pytest.mark.asyncio
async def test_small_distinct_counts_are_stored_as_null(db, fake_redis):
    from src.jobs.tool_check_daily import run_tool_check_daily

    for i in range(5):  # five machines: kept
        await tool_checks.record_client_check("/check/a/five", "plugin", f"203.0.113.{i}",
                                              PLUGIN_UA, today=DAY)
    for i in range(4):  # four machines, six checks: checks kept, distincts NULL
        await tool_checks.record_client_check("/check/a/four", "plugin", f"203.0.113.{i}",
                                              PLUGIN_UA, today=DAY)
    await tool_checks.record_client_check("/check/a/four", "plugin", "203.0.113.0",
                                          PLUGIN_UA, today=DAY)
    await tool_checks.record_client_check("/check/a/four", "plugin", "203.0.113.1",
                                          PLUGIN_UA, today=DAY)
    await run_tool_check_daily(db, today=date(2026, 12, 14))
    got = {r[5]: (r[6], r[7]) for r in await _rows(db)}
    assert got == {"/check/a/five": (5, 5), "/check/a/four": (6, None)}


def test_retention_cutoff_is_13_months():
    from src.jobs.tool_check_daily import retention_cutoff
    assert retention_cutoff(date(2026, 12, 14)) == date(2025, 11, 14)
    assert retention_cutoff(date(2027, 1, 31)) == date(2025, 12, 31)
    assert retention_cutoff(date(2027, 3, 31)) == date(2026, 2, 28)


@pytest.mark.asyncio
async def test_copy_job_deletes_rows_older_than_13_months(db, fake_redis):
    from src.jobs.tool_check_daily import run_tool_check_daily
    from src.models import ToolCheckDaily

    for d in (date(2025, 11, 13), date(2025, 11, 14), date(2026, 6, 1)):
        db.add(ToolCheckDaily(day=d, page_key="/check/a/b", client="web", surface="github",
                              owner="a", repo="b", checks=9, approx_uniques=None))
    await db.flush()
    out = await run_tool_check_daily(db, today=date(2026, 12, 14))
    assert out["pruned"] == 1
    assert sorted(r[0] for r in await _rows(db)) == [date(2025, 11, 14), date(2026, 6, 1)]


# --- migration t49 ---------------------------------------------------------------------
_MIG = (Path(__file__).resolve().parent.parent / "migrations" / "versions"
        / "t49_tool_check_daily.py")


def _load_migration():
    spec = importlib.util.spec_from_file_location("t49_tool_check_daily", _MIG)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_migration_follows_t48_on_a_single_head():
    from alembic.config import Config
    from alembic.script import ScriptDirectory

    mod = _load_migration()
    assert (mod.revision, mod.down_revision) == ("t49", "t48")
    root = Path(__file__).resolve().parent.parent
    cfg = Config(str(root / "alembic.ini"))
    cfg.set_main_option("script_location", str(root / "migrations"))
    script = ScriptDirectory.from_config(cfg)
    heads = script.get_heads()
    assert len(heads) == 1
    # t49 is on the line to the head (a later migration may follow it)
    assert "t49" in {r.revision for r in script.walk_revisions("base", heads[0])}


def test_migration_matches_the_model(monkeypatch):
    from src.models import ToolCheckDaily

    mod = _load_migration()
    calls: list[tuple] = []

    class _Op:
        def create_table(self, name, *items):
            calls.append(("create_table", name, items))

        def create_index(self, name, table, cols):
            calls.append(("create_index", name, table, tuple(cols)))

        def drop_index(self, name, table_name):
            calls.append(("drop_index", name, table_name))

        def drop_table(self, name):
            calls.append(("drop_table", name))

    monkeypatch.setattr(mod, "op", _Op())
    mod.upgrade()
    (_, name, items), (_, ix, ix_table, ix_cols) = calls
    assert name == ToolCheckDaily.__tablename__ == ix_table
    cols = {c.name: c for c in items if hasattr(c, "type") and hasattr(c, "nullable")}
    model = ToolCheckDaily.__table__.columns
    assert set(cols) == set(model.keys())
    for c in model:
        assert cols[c.name].nullable == c.nullable, c.name
        assert type(cols[c.name].type) is type(c.type), c.name
    uniques = [tuple(u.columns.keys()) if u.columns else tuple(u._pending_colargs)
               for u in items if u.__class__.__name__ == "UniqueConstraint"]
    assert uniques == [("day", "client", "page_key")]
    assert ix == "ix_tool_check_daily_tool"
    assert ix_cols == ("surface", "owner", "repo", "day")
    calls.clear()
    mod.downgrade()
    assert calls == [("drop_index", ix, name), ("drop_table", name)]
