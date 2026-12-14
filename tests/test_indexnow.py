"""IndexNow pings for changed tool pages (src/indexnow.py, src/api/indexnow_router.py).

Gating (key AND production), the key file, the queue hook in _capture_community_scan
(new or changed answer only), the sitemap rules a queued URL must pass (indexable, a
Do not connect page only when confirmed, robots), the daily dedupe, the 10k batch, the
payload and the error handling. HTTP is mocked; nothing reaches the network.
"""
from __future__ import annotations

import asyncio
import re
from datetime import datetime, timezone
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src import indexnow
from src.api import tool_pages_router as tpr
from src.api.indexnow_router import indexnow_key_file
from src.api.indexnow_router import router as key_router
from src.api.rate_limit import rate_limit_reads
from src.config import ConfigError, load_settings, settings

ROOT = Path(__file__).resolve().parent.parent
KEY = "0123456789abcdef0123456789abcdef"


class FakeRedis:
    """The few Redis calls src/indexnow.py makes, in memory."""

    def __init__(self) -> None:
        self.kv: dict[str, str] = {}
        self.ttl: dict[str, int] = {}
        self.sets: dict[str, set[str]] = {}

    async def set(self, key, value, nx=False, ex=None):
        if nx and key in self.kv:
            return None
        self.kv[key] = value
        if ex is not None:
            self.ttl[key] = ex
        return True

    async def exists(self, key):
        return int(key in self.kv)

    async def delete(self, key):
        self.kv.pop(key, None)

    async def incr(self, key):
        self.kv[key] = str(int(self.kv.get(key, "0")) + 1)
        return int(self.kv[key])

    async def expire(self, key, seconds):
        self.ttl[key] = seconds

    async def sadd(self, key, *values):
        s = self.sets.setdefault(key, set())
        before = len(s)
        s.update(values)
        return len(s) - before

    async def spop(self, key, count):
        s = self.sets.get(key, set())
        out = [s.pop() for _ in range(min(count, len(s)))]
        return out


@pytest.fixture
def active(monkeypatch):
    monkeypatch.setattr(settings, "indexnow_key", KEY)
    monkeypatch.setattr(settings, "environment", "production")


# --- gating -----------------------------------------------------------------------

def test_off_without_a_key(monkeypatch):
    monkeypatch.setattr(settings, "indexnow_key", None)
    monkeypatch.setattr(settings, "environment", "production")
    assert not indexnow.is_active()


def test_off_outside_production(monkeypatch):
    monkeypatch.setattr(settings, "indexnow_key", KEY)
    monkeypatch.setattr(settings, "environment", "staging")
    assert not indexnow.is_active()
    monkeypatch.setattr(settings, "environment", "")
    monkeypatch.setattr(settings, "debug", True)
    assert not indexnow.is_active()


def test_on_with_a_key_in_production(active):
    assert indexnow.is_active()


def test_production_by_debug_false_with_environment_unset(monkeypatch):
    monkeypatch.setattr(settings, "indexnow_key", KEY)
    monkeypatch.setattr(settings, "environment", "")
    monkeypatch.setattr(settings, "debug", False)
    assert indexnow.is_active()


def test_key_setting_is_checked_and_never_echoed():
    assert load_settings(_env_file=None, indexnow_key=f" {KEY.upper()} ").indexnow_key == KEY
    assert load_settings(_env_file=None, indexnow_key="").indexnow_key is None
    with pytest.raises(ConfigError) as exc:
        load_settings(_env_file=None, indexnow_key="not-a-hex-key-zzz")
    assert "INDEXNOW_KEY" in str(exc.value) and "not-a-hex-key-zzz" not in str(exc.value)


@pytest.mark.asyncio
async def test_flush_does_nothing_when_off(monkeypatch):
    monkeypatch.setattr(settings, "indexnow_key", None)
    r = FakeRedis()
    r.sets[indexnow.QUEUE_KEY] = {"https://agentavow.com/check/a/b"}
    assert (await indexnow.flush_once(r))["outcome"] == "inactive"
    assert r.sets[indexnow.QUEUE_KEY]


@pytest.mark.asyncio
async def test_notify_does_nothing_when_off(monkeypatch):
    monkeypatch.setattr(settings, "indexnow_key", None)
    called = []

    async def queue_page(*a):
        called.append(a)
    monkeypatch.setattr(indexnow, "queue_page", queue_page)
    indexnow.notify_page_changed("github", "a", "b", None, (90, "safe", "x"))
    await asyncio.sleep(0)
    assert called == []


# --- the key file -------------------------------------------------------------------

def _key_client() -> TestClient:
    app = FastAPI()
    app.include_router(key_router, prefix="/api/v1")
    app.dependency_overrides[rate_limit_reads] = lambda: None
    return TestClient(app)


def test_key_file_serves_the_key_as_text(active):
    resp = _key_client().get(f"/api/v1/indexnow/{KEY}.txt")
    assert resp.status_code == 200
    assert resp.text == KEY
    assert resp.headers["content-type"].startswith("text/plain")


@pytest.mark.parametrize("name", [
    "ffffffffffffffffffffffffffffffff.txt", f"{KEY}.html", KEY, "robots.txt",
    f"{KEY}.txt.bak",
])
def test_key_file_404s_for_any_other_name(active, name):
    assert _key_client().get(f"/api/v1/indexnow/{name}").status_code == 404


def test_key_file_404s_without_a_key(monkeypatch):
    monkeypatch.setattr(settings, "indexnow_key", None)
    assert _key_client().get(f"/api/v1/indexnow/{KEY}.txt").status_code == 404


@pytest.mark.asyncio
async def test_key_file_handler_directly(active):
    assert (await indexnow_key_file(f"{KEY}.txt")).body == KEY.encode()


def _avow_server() -> str:
    nginx = (ROOT / "nginx" / "nginx.conf").read_text()
    m = re.search(r"\n    server \{\n        listen 443 ssl;\n        http2 on;\n"
                  r"        server_name agentavow\.com www\.agentavow\.com;", nginx)
    assert m
    return nginx[m.start():]


def test_nginx_routes_only_hex_key_files_static_first():
    avow = _avow_server()
    m = re.search(r'location ~ "\^/\[0-9a-f\]\{32\}\\\.txt\$" \{(.*?)\n        \}', avow, re.S)
    assert m, "the IndexNow key location is missing"
    body = m.group(1)
    assert "try_files $uri @indexnow_key;" in body  # the build's key file wins
    named = re.search(r"location @indexnow_key \{(.*?)\n        \}", avow, re.S)
    assert named and "proxy_pass $backend/api/v1/indexnow$uri;" in named.group(1)
    pattern = re.compile(r"^/[0-9a-f]{32}\.txt$")
    for root_file in ("/robots.txt", "/llms.txt", "/llms-full.txt"):
        assert not pattern.match(root_file)


# --- which pages may be queued ------------------------------------------------------

def _page(surface="github", owner="acme", repo="tool", decision="safe", reason="fine",
          gate_failures=None) -> tpr.ToolPage:
    return tpr.ToolPage(
        coord=tpr.Coord(surface, owner, repo), source="live", score=90,
        answer=tpr.Answer(decision, reason, True),
        scanned_at=datetime.now(timezone.utc),
        gate_failures=list(gate_failures or []),
    )


@pytest.fixture
def pages(monkeypatch):
    """Patch load_page / _confirmed_dnc; returns a dict to fill per test."""
    state: dict = {"page": None, "confirmed": {}}

    async def load_page(db, coord):
        return state["page"]

    async def confirmed(db, keys):
        return {k: v for k, v in state["confirmed"].items() if k in keys}
    monkeypatch.setattr(tpr, "load_page", load_page)
    monkeypatch.setattr(tpr, "_confirmed_dnc", confirmed)
    return state


@pytest.mark.asyncio
async def test_an_indexable_page_is_eligible(pages):
    pages["page"] = _page()
    assert await indexnow.eligible_path(None, "github", "acme", "tool") == "/check/acme/tool"


@pytest.mark.asyncio
async def test_a_noindex_page_is_never_eligible(pages):
    pages["page"] = _page(gate_failures=["answer-not-final"])
    assert await indexnow.eligible_path(None, "github", "acme", "tool") is None
    pages["page"] = None  # unknown tool: a 404
    assert await indexnow.eligible_path(None, "github", "acme", "tool") is None


@pytest.mark.asyncio
async def test_a_surface_outside_the_sitemap_is_never_eligible(pages):
    pages["page"] = _page()
    assert await indexnow.eligible_path(None, "a2a", "acme", "tool") is None


@pytest.mark.asyncio
async def test_do_not_connect_only_once_a_person_confirmed_the_same_reason(pages):
    pages["page"] = _page(decision="do_not_connect", reason="steals tokens")
    assert await indexnow.eligible_path(None, "github", "acme", "tool") is None
    key = pages["page"].coord.page_key
    pages["confirmed"] = {key: "an older reason"}
    assert await indexnow.eligible_path(None, "github", "acme", "tool") is None
    pages["confirmed"] = {key: "steals tokens"}
    assert await indexnow.eligible_path(None, "github", "acme", "tool") == "/check/acme/tool"


@pytest.mark.asyncio
async def test_robots_blocked_or_noindex_paths_are_never_eligible(pages):
    pages["page"] = _page(owner="owner", repo="repo")  # a docs placeholder: noindex
    assert await indexnow.eligible_path(None, "github", "owner", "repo") is None


def test_robots_rules():
    assert indexnow.robots_allowed("/check/acme/tool")
    assert indexnow.robots_allowed("/check/pkg/npm/@playwright/mcp")
    assert indexnow.robots_allowed("/check/mcp?endpoint=https%3A%2F%2Fx.example%2Fmcp")
    for path in ("/check/owner/repo", "/check/you/your-repo", "/check/a2a",
                 "/check/erc8004/1", "/api/v1/public/scan/a/b", "/admin", "/"):
        assert not indexnow.robots_allowed(path), path


def test_placeholder_list_matches_nginx():
    nginx = (ROOT / "nginx" / "nginx.conf").read_text()
    m = re.search(r'map \$request_uri \$check_robots \{.*?"~\*(\^/check/.*?)" "noindex";',
                  nginx, re.S)
    assert m
    assert m.group(1) == indexnow._CHECK_PLACEHOLDERS.pattern


def test_robots_disallow_list_matches_robots_txt():
    robots = (ROOT / "web" / "public" / "robots.txt").read_text()
    disallowed = re.findall(r"^Disallow: (\S+)", robots, re.M)
    assert sorted(disallowed) == sorted(indexnow._ROBOTS_DISALLOW)
    assert not any("/check".startswith(d) or d.startswith("/check") for d in disallowed)


# --- the hook: new or changed answers only -------------------------------------------

def test_answer_changed():
    assert indexnow.answer_changed(None, (90, "safe", "x"))
    assert not indexnow.answer_changed((90, "safe", "x"), (90, "safe", "x"))
    assert indexnow.answer_changed((90, "safe", "x"), (88, "safe", "x"))
    assert indexnow.answer_changed((90, "safe", "x"), (90, "review", "x"))
    assert indexnow.answer_changed((90, "safe", "x"), (90, "safe", "y"))


@pytest.fixture
def queued(monkeypatch):
    calls: list[tuple] = []

    async def queue_page(surface, owner, repo):
        calls.append((surface, owner, repo))
        return True
    monkeypatch.setattr(indexnow, "queue_page", queue_page)
    return calls


@pytest.mark.asyncio
async def test_capture_queues_new_and_changed_rows_only(db, active, queued, monkeypatch):
    from src.api import public_scan_router as psr

    async def no_block(data):
        return None
    monkeypatch.setattr(psr, "_cached_behavioral_for", no_block)

    def scan(score):
        return {"trust_score": score,
                "findings": {"critical": 0, "high": 0, "total": 0, "items": []},
                "metadata": {"files_scanned": 40}}

    await psr._capture_community_scan("indexnow-acme", "tool", scan(90), db)
    await asyncio.sleep(0)
    assert queued == [("github", "indexnow-acme", "tool")]  # a new row

    await psr._capture_community_scan("indexnow-acme", "tool", scan(90), db)
    await asyncio.sleep(0)
    assert len(queued) == 1  # an unchanged re-scan: nothing

    await psr._capture_community_scan("indexnow-acme", "tool", scan(84), db)
    await asyncio.sleep(0)
    assert len(queued) == 2  # the score moved


@pytest.mark.asyncio
async def test_capture_reads_nothing_extra_when_off(db, queued, monkeypatch):
    from src.api import public_scan_router as psr

    monkeypatch.setattr(settings, "indexnow_key", None)

    async def no_block(data):
        return None
    monkeypatch.setattr(psr, "_cached_behavioral_for", no_block)
    await psr._capture_community_scan(
        "indexnow-off", "tool",
        {"trust_score": 90, "findings": {"critical": 0, "high": 0, "total": 0, "items": []}},
        db)
    await asyncio.sleep(0)
    assert queued == []


@pytest.mark.asyncio
async def test_queue_page_never_raises(active, monkeypatch):
    async def boom(*a):
        raise RuntimeError("db down")
    monkeypatch.setattr(indexnow, "eligible_path", boom)
    assert await indexnow.queue_page("github", "a", "b") is False


def test_notify_never_raises_without_a_loop(active):
    # Called from sync code by mistake: logged, never raised.
    indexnow.notify_page_changed("github", "a", "b", None, (1, "safe", ""))


# --- dedupe ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_a_url_is_queued_at_most_once_a_day():
    r = FakeRedis()
    url = "https://agentavow.com/check/acme/tool"
    assert await indexnow.enqueue_url(url, r) is True
    assert await indexnow.enqueue_url(url, r) is False
    assert r.sets[indexnow.QUEUE_KEY] == {url}
    seen = indexnow._seen_key(url)
    assert r.ttl[seen] == 24 * 60 * 60


@pytest.mark.asyncio
async def test_only_our_own_urls_are_queued():
    r = FakeRedis()
    assert await indexnow.enqueue_url("https://evil.example/check/a/b", r) is False
    assert await indexnow.enqueue_url("https://agentavow.com.evil.example/x", r) is False
    assert indexnow.QUEUE_KEY not in r.sets


# --- flush ----------------------------------------------------------------------------

def _fill(r: FakeRedis, n: int) -> list[str]:
    urls = [f"https://agentavow.com/check/acme/tool-{i}" for i in range(n)]
    r.sets[indexnow.QUEUE_KEY] = set(urls)
    return urls


@pytest.fixture
def posted(monkeypatch):
    state: dict = {"payloads": [], "status": 200, "raise": None}

    async def post(payload):
        state["payloads"].append(payload)
        if state["raise"] is not None:
            raise state["raise"]
        return state["status"]
    monkeypatch.setattr(indexnow, "_post", post)
    return state


@pytest.mark.asyncio
async def test_flush_payload_shape(active, posted):
    r = FakeRedis()
    urls = _fill(r, 3)
    out = await indexnow.flush_once(r)
    assert out == {"outcome": "sent", "status": 200, "submitted": 3}
    assert posted["payloads"] == [{
        "host": "agentavow.com",
        "key": KEY,
        "keyLocation": f"https://agentavow.com/{KEY}.txt",
        "urlList": sorted(urls),
    }]
    assert not r.sets[indexnow.QUEUE_KEY]


@pytest.mark.asyncio
async def test_flush_caps_a_batch_at_10k(active, posted):
    r = FakeRedis()
    _fill(r, 10_050)
    await indexnow.flush_once(r)
    assert len(posted["payloads"][0]["urlList"]) == 10_000
    assert len(r.sets[indexnow.QUEUE_KEY]) == 50
    await indexnow.flush_once(r)
    assert len(posted["payloads"][1]["urlList"]) == 50


@pytest.mark.asyncio
async def test_flush_with_an_empty_queue_posts_nothing(active, posted):
    assert (await indexnow.flush_once(FakeRedis()))["outcome"] == "empty"
    assert posted["payloads"] == []


@pytest.mark.asyncio
async def test_202_is_success(active, posted):
    posted["status"] = 202
    r = FakeRedis()
    _fill(r, 2)
    assert (await indexnow.flush_once(r))["outcome"] == "sent"


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [400, 403, 422])
async def test_a_bad_request_is_logged_and_dropped(active, posted, status, caplog):
    posted["status"] = status
    r = FakeRedis()
    _fill(r, 2)
    out = await indexnow.flush_once(r)
    assert out["outcome"] == "dropped"
    assert not r.sets[indexnow.QUEUE_KEY]
    assert indexnow.BACKOFF_KEY not in r.kv
    assert any(rec.levelname == "ERROR" for rec in caplog.records)
    assert KEY not in caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [429, 500, 503])
async def test_rate_limit_and_server_errors_put_the_batch_back_with_backoff(
        active, posted, status):
    posted["status"] = status
    r = FakeRedis()
    urls = _fill(r, 3)
    out = await indexnow.flush_once(r)
    assert out["outcome"] == "retry"
    assert r.sets[indexnow.QUEUE_KEY] == set(urls)
    assert r.ttl[indexnow.BACKOFF_KEY] == indexnow.BACKOFF_BASE_SECONDS
    # Paused: the next tick sends nothing.
    assert (await indexnow.flush_once(r))["outcome"] == "backoff"
    assert len(posted["payloads"]) == 1


@pytest.mark.asyncio
async def test_backoff_grows_and_is_capped(active, posted):
    posted["status"] = 503
    r = FakeRedis()
    _fill(r, 1)
    delays = []
    for _ in range(12):
        r.kv.pop(indexnow.BACKOFF_KEY, None)  # the pause ran out
        delays.append((await indexnow.flush_once(r))["delay"])
    assert delays[:3] == [300, 600, 1200]
    assert max(delays) == indexnow.BACKOFF_MAX_SECONDS
    posted["status"] = 200
    r.kv.pop(indexnow.BACKOFF_KEY, None)
    assert (await indexnow.flush_once(r))["outcome"] == "sent"
    assert indexnow.FAILURES_KEY not in r.kv  # success resets the backoff


@pytest.mark.asyncio
async def test_a_network_error_puts_the_batch_back(active, posted):
    posted["raise"] = httpx.ConnectTimeout("timed out")
    r = FakeRedis()
    urls = _fill(r, 2)
    out = await indexnow.flush_once(r)
    assert out["outcome"] == "retry" and out["status"] is None
    assert r.sets[indexnow.QUEUE_KEY] == set(urls)


@pytest.mark.asyncio
async def test_post_uses_a_timeout_and_the_indexnow_endpoint(monkeypatch):
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["body"] = request.content
        return httpx.Response(202)

    real = httpx.AsyncClient

    def client(**kw):
        seen["timeout"] = kw.get("timeout")
        return real(transport=httpx.MockTransport(handler), **kw)
    monkeypatch.setattr(indexnow.httpx, "AsyncClient", client)
    status = await indexnow._post(indexnow.build_payload(KEY, ["https://agentavow.com/x"]))
    assert status == 202
    assert seen["url"] == "https://api.indexnow.org/indexnow"
    assert seen["timeout"] == indexnow.TIMEOUT_SECONDS
    assert b'"urlList":["https://agentavow.com/x"]' in seen["body"].replace(b" ", b"")
