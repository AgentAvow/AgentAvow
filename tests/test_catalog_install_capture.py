"""Packages the plugin's INSTALL hook checks join the public catalog; the session-start
dependency read does not (owner decision 2026-12-16).

The hook's ``stored=true`` read answers exactly as before. Beside it, a background task
adds a ``community_scans`` row for the unpinned package when there is none, through the
same ``_capture_community_scan`` the fresh scan uses, spending the fresh-scan budget and
a daily cap.
"""
from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import datetime, timezone
from unittest.mock import AsyncMock, patch

import pytest
import pytest_asyncio
from fastapi import HTTPException
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from starlette.requests import Request

import src.api.public_scan_router as psr
from src import tool_checks
from src.database import get_db
from src.main import app

INSTALL_UA = "agentavow-preinstall/0.1.76 (plugin)"
PRECHECK_UA = "agentavow-precheck/0.1.76 (plugin)"
BROWSER_UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/120.0 Safari/537.36")


def _scan_dict(score: int = 70) -> dict:
    return {
        "trust_score": score, "trust_tier": "standard", "scan_result": "clean",
        "recommended_limits": {"requests_per_minute": 60, "max_tokens_per_call": 4000,
                               "require_user_confirmation": False},
        "findings": {"critical": 0, "high": 0, "medium": 0, "total": 0, "categories": {},
                     "suppressed_lines": 0},
        "positive_signals": [], "category_scores": {},
        "metadata": {"files_scanned": 3, "primary_language": "javascript", "has_readme": True,
                     "has_license": True, "has_tests": False, "is_mcp_server": False},
        "scanned_at": datetime.now(timezone.utc).isoformat(),
    }


def _req(ua: str | None) -> Request:
    headers = [(b"user-agent", ua.encode())] if ua is not None else []
    return Request({"type": "http", "method": "GET",
                    "path": "/api/v1/public/scan/package/npm/left-pad", "headers": headers,
                    "client": ("198.51.100.4", 1), "query_string": b"stored=true",
                    "scheme": "http", "server": ("t", 80)})


# --- who counts as the install hook ---------------------------------------------------

@pytest.mark.parametrize("ua,expected", [
    (INSTALL_UA, True),
    ("agentavow-pre_install/0.1.40 (plugin; codex)", True),
    (PRECHECK_UA, False),
    ("agentavow-gate/0.1.76 (plugin)", False),
    ("agentavow-trust/1.0", False),
    (BROWSER_UA, False),
    ("", False),
    (None, False),
])
def test_install_hook_is_told_apart_by_user_agent(ua, expected):
    assert tool_checks.is_install_hook(_req(ua)) is expected


def test_install_hook_prefixes_are_plugin_prefixes():
    assert set(tool_checks.INSTALL_HOOK_UA_PREFIXES) < set(tool_checks.PLUGIN_UA_PREFIXES)
    assert tool_checks.is_install_hook(None) is False


# --- the route schedules a capture for the install hook only --------------------------

@pytest_asyncio.fixture
async def client(db):
    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac
    app.dependency_overrides.clear()


@pytest.fixture
def route_mocks():
    captures: list[tuple] = []
    refreshes: list[tuple] = []
    with patch.object(psr, "_behavioral_block", new=AsyncMock(return_value=None)), \
         patch.object(psr, "_pinned_behavioral_block", new=AsyncMock(return_value=None)), \
         patch.object(psr, "_schedule_install_catalog_capture",
                      new=lambda s, n, r: captures.append((s, n))), \
         patch.object(psr, "_schedule_package_refresh", new=lambda *a: refreshes.append(a)):
        yield captures, refreshes


@pytest.mark.asyncio
async def test_install_hook_unpinned_read_schedules_a_capture_and_answers_as_before(
        client, route_mocks):
    captures, refreshes = route_mocks
    with patch.object(psr, "_get_cached", new=AsyncMock(return_value=None)), \
         patch.object(psr, "_get_stale_cached", new=AsyncMock(return_value=None)):
        r = await client.get("/api/v1/public/scan/package/npm/left-pad",
                             params={"stored": "true"}, headers={"User-Agent": INSTALL_UA})
    assert r.status_code == 202 and r.json()["status"] == "queued"
    assert captures == [("npm", "left-pad")]
    assert refreshes == [("npm", "left-pad", None, "npm", "left-pad")]


@pytest.mark.asyncio
async def test_install_hook_pinned_read_schedules_the_unpinned_capture(client, route_mocks):
    captures, refreshes = route_mocks
    seen_keys = []

    async def cached(owner, repo):
        seen_keys.append((owner, repo))
        return _scan_dict(81)

    with patch.object(psr, "_get_cached", new=cached):
        r = await client.get("/api/v1/public/scan/package/npm/left-pad",
                             params={"stored": "true", "version": "1.3.0"},
                             headers={"User-Agent": INSTALL_UA})
    # The version-specific answer is the one the hook always got.
    assert r.status_code == 200
    body = r.json()
    assert body["trust_score"] == 81 and body["cached"] is True
    assert seen_keys == [("npm", "left-pad@1.3.0")]
    # The capture is for the package name; it records the latest release (unpinned).
    assert captures == [("npm", "left-pad")]
    assert refreshes == []


@pytest.mark.asyncio
@pytest.mark.parametrize("ua", [PRECHECK_UA, BROWSER_UA, "agentavow-trust/1.0"])
@pytest.mark.parametrize("version", [None, "1.3.0"])
async def test_other_stored_callers_do_not_add_catalog_rows(client, route_mocks, ua, version):
    captures, refreshes = route_mocks
    params = {"stored": "true"}
    if version:
        params["version"] = version
    with patch.object(psr, "_get_cached", new=AsyncMock(return_value=None)), \
         patch.object(psr, "_get_stale_cached", new=AsyncMock(return_value=None)):
        r = await client.get("/api/v1/public/scan/package/npm/left-pad", params=params,
                             headers={"User-Agent": ua})
    assert r.status_code == 202
    assert captures == []
    assert len(refreshes) == 1  # today's behavior: just the background refresh


# --- the background capture -----------------------------------------------------------

class _Redis:
    def __init__(self):
        self.kv: dict = {}

    async def set(self, key, value, nx=False, ex=None):
        if nx and key in self.kv:
            return None
        self.kv[key] = value
        return True

    async def incr(self, key):
        self.kv[key] = int(self.kv.get(key, 0)) + 1
        return self.kv[key]

    async def expire(self, key, ttl):
        return True


@pytest.fixture
def capture_env(monkeypatch):
    """Redis, cache, scanner, fresh-scan limiter and the catalog write, all in memory."""
    redis = _Redis()
    state = {"cache": {}, "errors": {}, "rows": set(), "scans": [], "captured": [],
             "limit_calls": 0, "limit_ok": True, "scan_error": None}

    class R:
        def __init__(self):
            self.error = state["scan_error"]

    async def fake_scan(surface, name, version=None):
        state["scans"].append((surface, name, version))
        return R()

    async def set_cached(owner, repo, data):
        state["cache"][(owner, repo)] = data

    async def get_cached(owner, repo):
        return state["cache"].get((owner, repo))

    async def set_err(owner, repo, err):
        state["errors"][(owner, repo)] = err

    async def get_err(owner, repo):
        return state["errors"].get((owner, repo))

    async def row_exists(surface, name):
        return (surface, name) in state["rows"]

    async def limit(request):
        state["limit_calls"] += 1
        if not state["limit_ok"]:
            raise HTTPException(429, "Fresh-scan rate limit exceeded")

    async def capture(owner, repo, data, db, surface="github"):
        state["captured"].append((owner, repo, data["trust_score"], surface))
        state["rows"].add((surface, repo))

    @asynccontextmanager
    async def session():
        yield None

    monkeypatch.setattr("src.redis_client.get_redis", lambda: redis)
    monkeypatch.setattr("src.scanner.scan.scan_package", fake_scan)
    monkeypatch.setattr("src.api.rate_limit.enforce_fresh_scan_limit", limit)
    monkeypatch.setattr("src.database.async_session", session)
    monkeypatch.setattr(psr, "_scan_result_to_dict", lambda r: _scan_dict(77))
    monkeypatch.setattr(psr, "_set_cached", set_cached)
    monkeypatch.setattr(psr, "_get_cached", get_cached)
    monkeypatch.setattr(psr, "_set_refresh_error", set_err)
    monkeypatch.setattr(psr, "_get_refresh_error", get_err)
    monkeypatch.setattr(psr, "_package_row_exists", row_exists)
    monkeypatch.setattr(psr, "_capture_community_scan", capture)
    state["redis"] = redis
    return state


@pytest.mark.asyncio
async def test_capture_scans_the_latest_release_and_writes_the_row(capture_env):
    await psr._install_catalog_capture("npm", "left-pad", _req(INSTALL_UA))
    assert capture_env["scans"] == [("npm", "left-pad", None)]  # unpinned
    assert capture_env["captured"] == [("npm", "left-pad", 77, "npm")]
    assert capture_env["limit_calls"] == 1
    assert capture_env["cache"][("npm", "left-pad")]["trust_score"] == 77


@pytest.mark.asyncio
async def test_capture_reuses_a_fresh_unpinned_scan_without_scanning(capture_env):
    capture_env["cache"][("pypi", "typing-extensions")] = _scan_dict(90)
    await psr._install_catalog_capture("pypi", "Typing_Extensions", _req(INSTALL_UA))
    assert capture_env["scans"] == []
    assert capture_env["captured"] == [("pypi", "Typing_Extensions", 90, "pypi")]


@pytest.mark.asyncio
async def test_capture_skips_a_package_already_in_the_catalog(capture_env):
    capture_env["rows"].add(("npm", "left-pad"))
    await psr._install_catalog_capture("npm", "left-pad", _req(INSTALL_UA))
    assert capture_env["scans"] == [] and capture_env["captured"] == []
    assert capture_env["limit_calls"] == 0  # no budget spent


@pytest.mark.asyncio
async def test_capture_adds_no_row_for_a_package_that_is_not_on_the_registry(capture_env):
    capture_env["scan_error"] = "Package not found on npm"
    await psr._install_catalog_capture("npm", "no-such-pkg-xyz", _req(INSTALL_UA))
    assert capture_env["scans"] == [("npm", "no-such-pkg-xyz", None)]
    assert capture_env["captured"] == []


@pytest.mark.asyncio
async def test_capture_skips_a_recorded_failure_without_rescanning(capture_env):
    capture_env["errors"][("npm", "huge")] = "artifact exceeds unpacked-size cap"
    await psr._install_catalog_capture("npm", "huge", _req(INSTALL_UA))
    assert capture_env["scans"] == [] and capture_env["captured"] == []


@pytest.mark.asyncio
async def test_capture_respects_the_fresh_scan_budget(capture_env):
    capture_env["limit_ok"] = False
    await psr._install_catalog_capture("npm", "left-pad", _req(INSTALL_UA))
    assert capture_env["scans"] == [] and capture_env["captured"] == []


@pytest.mark.asyncio
async def test_capture_respects_the_daily_cap(capture_env, monkeypatch):
    monkeypatch.setattr(psr, "_INSTALL_CATALOG_DAILY_CAP", 2)
    for pkg in ("a-pkg", "b-pkg", "c-pkg"):
        await psr._install_catalog_capture("npm", pkg, _req(INSTALL_UA))
    assert [c[1] for c in capture_env["captured"]] == ["a-pkg", "b-pkg"]
    assert [s[1] for s in capture_env["scans"]] == ["a-pkg", "b-pkg"]  # c-pkg not scanned


@pytest.mark.asyncio
async def test_capture_tries_a_package_once_an_hour(capture_env):
    capture_env["limit_ok"] = False
    await psr._install_catalog_capture("npm", "left-pad", _req(INSTALL_UA))
    capture_env["limit_ok"] = True
    await psr._install_catalog_capture("npm", "left-pad", _req(INSTALL_UA))
    assert capture_env["limit_calls"] == 1 and capture_env["captured"] == []


@pytest.mark.asyncio
async def test_capture_adds_nothing_without_redis(capture_env, monkeypatch):
    def broken():
        raise RuntimeError("no redis")

    monkeypatch.setattr("src.redis_client.get_redis", broken)
    await psr._install_catalog_capture("npm", "left-pad", _req(INSTALL_UA))
    assert capture_env["scans"] == [] and capture_env["captured"] == []


def test_capture_scheduling_shares_the_refresh_queue_cap(monkeypatch):
    monkeypatch.setattr(psr, "_refresh_pending", psr._REFRESH_MAX_PENDING)
    started = []
    monkeypatch.setattr(psr.asyncio, "get_running_loop",
                        lambda: type("L", (), {"create_task": lambda self, c: started.append(c)})())
    psr._schedule_install_catalog_capture("npm", "x", None)
    assert started == []


# --- end to end against the database ---------------------------------------------------

@pytest.mark.asyncio
async def test_capture_writes_a_real_catalog_row(db, monkeypatch):
    from src.models import CommunityScan

    redis = _Redis()

    class R:
        error = None

    async def fake_scan(surface, name, version=None):
        return R()

    @asynccontextmanager
    async def session():
        yield db

    async def no_limit(request):
        return None

    monkeypatch.setattr("src.redis_client.get_redis", lambda: redis)
    monkeypatch.setattr("src.scanner.scan.scan_package", fake_scan)
    monkeypatch.setattr("src.api.rate_limit.enforce_fresh_scan_limit", no_limit)
    monkeypatch.setattr("src.database.async_session", session)
    monkeypatch.setattr(psr, "_scan_result_to_dict", lambda r: _scan_dict(83))
    cache: dict = {}

    async def set_cached(owner, repo, data):
        cache[(owner, repo)] = data

    async def get_cached(owner, repo):
        return cache.get((owner, repo))

    monkeypatch.setattr(psr, "_set_cached", set_cached)
    monkeypatch.setattr(psr, "_get_cached", get_cached)
    monkeypatch.setattr(psr, "_get_refresh_error", AsyncMock(return_value=None))

    await psr._install_catalog_capture("pypi", "PDF_Plumber_Test", _req(INSTALL_UA))
    rows = (await db.execute(select(CommunityScan).where(
        CommunityScan.surface == "pypi"))).scalars().all()
    assert [(r.owner, r.repo, r.full_name, r.trust_score) for r in rows] == [
        ("pypi", "pdf-plumber-test", "pypi:pdf-plumber-test", 83)]
    assert await psr._package_row_exists("pypi", "pdf_plumber_test") is True
    assert await psr._package_row_exists("pypi", "something-else") is False
