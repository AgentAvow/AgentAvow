"""Weekly Search Console report (src/gsc_report.py, src/api/admin_gsc_router.py): the
key is read from raw JSON or base64 and never logged, nothing runs while it is unset,
inspections are throttled and sampled within the budget, Google's answers are parsed
and stored, and only admins can read the report or start a run."""
from __future__ import annotations

import asyncio
import base64
import json
import logging
import uuid
from datetime import date, datetime, timedelta, timezone

import httpx
import jwt
import pytest
import pytest_asyncio
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, text

from src import gsc_report as g
from src.api.auth_service import create_access_token
from src.config import ConfigError, load_settings, settings
from src.database import get_db
from src.main import app
from src.models import Entity, EntityType, GscRun, GscUrlResult

_RSA = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PEM = _RSA.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                         serialization.NoEncryption()).decode()
KEY = {"type": "service_account", "client_email": "gsc@proj.iam.gserviceaccount.com",
       "private_key": PEM, "private_key_id": "kid-1"}
RAW = json.dumps(KEY)
B64 = base64.b64encode(RAW.encode()).decode()
PEM_BODY = PEM.splitlines()[1]  # a line of key material that must never be logged


# ── credential ───────────────────────────────────────────────────────────────


def test_parse_raw_and_base64():
    for value in (RAW, B64, f"  {B64[:40]}\n{B64[40:]}  ", B64.rstrip("=")):
        sa = g.parse_service_account(value)
        assert sa.client_email == KEY["client_email"]
        assert sa.private_key == PEM and sa.private_key_id == "kid-1"
    assert PEM_BODY not in repr(g.parse_service_account(RAW))


@pytest.mark.parametrize("value", [
    None, "", "   ", "not base64 !!", base64.b64encode(b"not json").decode(),
    "[1, 2]", json.dumps({**KEY, "type": "authorized_user"}),
    json.dumps({**KEY, "client_email": None}), json.dumps({**KEY, "private_key": "x"}),
])
def test_parse_invalid_never_quotes_the_value(value):
    with pytest.raises(g.GscConfigError) as exc:
        g.parse_service_account(value)
    assert PEM_BODY not in str(exc.value)
    assert "GSC_SERVICE_ACCOUNT_JSON" in str(exc.value)


def test_enabled_follows_the_key(monkeypatch):
    monkeypatch.setattr(settings, "gsc_service_account_json", None)
    assert not g.enabled()
    monkeypatch.setattr(settings, "gsc_service_account_json", "  ")
    assert not g.enabled()
    monkeypatch.setattr(settings, "gsc_service_account_json", B64)
    assert g.enabled()


@pytest.mark.asyncio
async def test_access_token_signs_a_jwt_for_the_readonly_scope():
    seen = {}

    def handler(req: httpx.Request) -> httpx.Response:
        assert str(req.url) == g.TOKEN_URL
        form = dict(x.split("=", 1) for x in req.content.decode().split("&"))
        seen["claims"] = jwt.decode(form["assertion"], _RSA.public_key(),
                                    algorithms=["RS256"], audience=g.TOKEN_URL)
        seen["kid"] = jwt.get_unverified_header(form["assertion"]).get("kid")
        return httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
        assert await g.access_token(c, g.parse_service_account(RAW)) == "tok"
    assert seen["claims"]["scope"] == g.SCOPE
    assert seen["claims"]["iss"] == KEY["client_email"]
    assert seen["claims"]["exp"] - seen["claims"]["iat"] == 3600
    assert seen["kid"] == "kid-1"


@pytest.mark.asyncio
async def test_access_token_refused_and_bad_key():
    async with httpx.AsyncClient(transport=httpx.MockTransport(
            lambda r: httpx.Response(400, json={"error": "invalid_grant",
                                                "error_description": "Invalid JWT"}))) as c:
        with pytest.raises(g.GscApiError, match="400: Invalid JWT"):
            await g.access_token(c, g.parse_service_account(RAW))
        bad = g.ServiceAccount("a@b", "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----")
        with pytest.raises(g.GscConfigError) as exc:
            await g.access_token(c, bad)
        assert "AAAA" not in str(exc.value)


# ── throttle and sampling ────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_throttle_spaces_calls():
    now = [100.0]
    slept: list[float] = []

    async def sleep(s):
        slept.append(s)
        now[0] += s

    t = g.Throttle(per_second=5, sleep=sleep, clock=lambda: now[0])
    for _ in range(3):
        await t.wait()
    assert slept == pytest.approx([0.2, 0.2])
    now[0] += 1.0  # a slow call: no wait needed
    await t.wait()
    assert len(slept) == 2


def _urls(tools: int, pages: int) -> list[tuple[str, str]]:
    return ([(f"https://agentavow.com/check/t{i}", "tools") for i in range(tools)]
            + [(f"https://agentavow.com/p{i}", "pages") for i in range(pages)])


def test_choose_urls_within_budget_takes_all():
    urls = _urls(10, 5)
    assert g.choose_urls(urls, 15, "2026-W50") == (urls, False)


def test_choose_urls_samples_stably_and_proportionally():
    urls = _urls(900, 100)
    a, sampled = g.choose_urls(urls, 100, "2026-W50")
    assert sampled and len(a) == 100 and len(set(a)) == 100
    assert sum(1 for _, m in a if m == "tools") == 90
    assert sum(1 for _, m in a if m == "pages") == 10
    assert g.choose_urls(list(reversed(urls)), 100, "2026-W50")[0] == a  # order-free
    assert g.choose_urls(urls, 100, "2026-W51")[0] != a
    assert set(a) <= set(urls)


def test_week_seed_is_the_iso_week():
    assert g.week_seed(datetime(2026, 12, 14, tzinfo=timezone.utc)) == "2026-W51"
    assert g.week_seed(datetime(2026, 12, 20, tzinfo=timezone.utc)) == "2026-W51"


# ── parsing Google's answers ─────────────────────────────────────────────────


def _inspection(verdict="PASS", coverage="Submitted and indexed") -> dict:
    return {"inspectionResult": {"inspectionResultLink": "https://x", "indexStatusResult": {
        "verdict": verdict, "coverageState": coverage, "robotsTxtState": "ALLOWED",
        "indexingState": "INDEXING_ALLOWED", "lastCrawlTime": "2026-12-01T10:20:30Z",
        "pageFetchState": "SUCCESSFUL", "crawledAs": "MOBILE"}}}


def test_parse_inspection():
    r = g.parse_inspection(_inspection())
    assert r == {"verdict": "PASS", "coverage_state": "Submitted and indexed",
                 "indexing_state": "INDEXING_ALLOWED", "robots_txt_state": "ALLOWED",
                 "page_fetch_state": "SUCCESSFUL",
                 "last_crawl_time": datetime(2026, 12, 1, 10, 20, 30, tzinfo=timezone.utc)}
    empty = g.parse_inspection({"inspectionResult": None})
    assert set(empty.values()) == {None}
    assert g.parse_inspection({"inspectionResult": {"indexStatusResult": {
        "verdict": "NEUTRAL", "lastCrawlTime": "garbage"}}})["last_crawl_time"] is None


def test_parse_analytics():
    data = {"rows": [
        {"keys": ["mcp scanner"], "clicks": 3, "impressions": 120, "ctr": 0.025,
         "position": 7.456},
        {"keys": []}, "junk", {"keys": [5]},
        {"keys": ["is x safe"], "impressions": 9},
    ]}
    assert g.parse_analytics(data) == [
        {"key": "mcp scanner", "clicks": 3, "impressions": 120, "ctr": 0.025, "position": 7.5},
        {"key": "is x safe", "clicks": 0, "impressions": 9, "ctr": 0.0, "position": 0.0},
    ]
    assert g.parse_analytics({}) == [] and g.parse_analytics({"rows": "x"}) == []
    many = {"rows": [{"keys": [f"q{i}"], "clicks": 1} for i in range(50)]}
    assert len(g.parse_analytics(many)) == g.TOP_N


@pytest.mark.asyncio
async def test_search_analytics_request():
    seen = {}

    def handler(req):
        seen["url"], seen["body"] = str(req.url), json.loads(req.content)
        seen["auth"] = req.headers["authorization"]
        return httpx.Response(200, json={"rows": [{"keys": ["q"], "clicks": 1}]})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
        rows = await g.search_analytics(c, "tok", "sc-domain:agentavow.com", "query",
                                        date(2026, 12, 14))
    assert rows[0]["key"] == "q"
    assert seen["url"] == ("https://www.googleapis.com/webmasters/v3/sites/"
                           "sc-domain%3Aagentavow.com/searchAnalytics/query")
    assert seen["body"]["startDate"] == "2026-11-16" and seen["body"]["endDate"] == "2026-12-13"
    assert seen["body"]["dimensions"] == ["query"] and seen["body"]["rowLimit"] == 20
    assert seen["auth"] == "Bearer tok"


@pytest.mark.asyncio
async def test_inspect_urls_errors_quota_and_refusal():
    calls = []

    def handler(req):
        url = json.loads(req.content)["inspectionUrl"]
        calls.append(url)
        if url.endswith("/a"):
            return httpx.Response(200, json=_inspection())
        if url.endswith("/b"):
            return httpx.Response(500, json={"error": {"message": "backend error"}})
        return httpx.Response(429, json={"error": {"message": "quota"}})

    async def nosleep(_):
        return None

    urls = [("https://agentavow.com/a", "pages"), ("https://agentavow.com/b", "pages"),
            ("https://agentavow.com/c", "pages"), ("https://agentavow.com/d", "pages")]
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
        rows, stopped = await g.inspect_urls(c, "tok", "sc-domain:agentavow.com", urls,
                                             g.Throttle(sleep=nosleep))
    assert [r["url"][-1] for r in rows] == ["a", "b"]  # stopped at the quota answer
    assert "quota" in stopped
    assert rows[0]["verdict"] == "PASS" and rows[1]["error"] == "500: backend error"
    assert len(calls) == 3

    async with httpx.AsyncClient(transport=httpx.MockTransport(
            lambda r: httpx.Response(403, json={"error": {"message": "no access"}}))) as c:
        out: list = []
        with pytest.raises(g.GscAccessError, match="Add the service account"):
            await g.inspect_urls(c, "tok", "p", urls, g.Throttle(sleep=nosleep), out=out)

    many = [(f"https://agentavow.com/e{i}", "tools") for i in range(30)]
    async with httpx.AsyncClient(transport=httpx.MockTransport(
            lambda r: httpx.Response(500))) as c:
        rows, stopped = await g.inspect_urls(c, "tok", "p", many, g.Throttle(sleep=nosleep))
    assert len(rows) == g.MAX_CONSECUTIVE_ERRORS and "in a row" in stopped
    assert all(r["error"] for r in rows)


@pytest.mark.asyncio
async def test_page_urls_from_live_sitemap_or_file():
    xml = ('<?xml version="1.0"?><urlset><url><loc>https://agentavow.com/</loc></url>'
           '<url><loc> https://agentavow.com/check?a=1&amp;b=2 </loc></url>'
           '<url><loc>https://evil.example/x</loc></url></urlset>')
    async with httpx.AsyncClient(transport=httpx.MockTransport(
            lambda r: httpx.Response(200, text=xml))) as c:
        assert await g.page_urls(c) == ["https://agentavow.com/",
                                        "https://agentavow.com/check?a=1&b=2"]
    async with httpx.AsyncClient(transport=httpx.MockTransport(
            lambda r: httpx.Response(404))) as c:
        fallback = await g.page_urls(c)
    assert "https://agentavow.com/" in fallback and "https://agentavow.com/check" in fallback


# ── runs and storage ─────────────────────────────────────────────────────────


def _google(indexed: set[str], pages_xml: str | None = None):
    """A fake Google + agentavow.com: URL in ``indexed`` = PASS, else crawled not indexed."""
    calls = {"inspect": 0, "analytics": 0, "token": 0}

    def handler(req: httpx.Request) -> httpx.Response:
        u = str(req.url)
        if u == g.TOKEN_URL:
            calls["token"] += 1
            return httpx.Response(200, json={"access_token": "tok"})
        if u == g.PAGES_SITEMAP_URL:
            return httpx.Response(200, text=pages_xml or (
                "<urlset><url><loc>https://agentavow.com/</loc></url>"
                "<url><loc>https://agentavow.com/faq</loc></url></urlset>"))
        if u == g.INSPECT_URL:
            calls["inspect"] += 1
            url = json.loads(req.content)["inspectionUrl"]
            if url in indexed:
                return httpx.Response(200, json=_inspection())
            return httpx.Response(200, json=_inspection(
                "NEUTRAL", "Crawled - currently not indexed"))
        if "searchAnalytics" in u:
            calls["analytics"] += 1
            dim = json.loads(req.content)["dimensions"][0]
            key = "agentavow" if dim == "query" else "https://agentavow.com/"
            return httpx.Response(200, json={"rows": [
                {"keys": [key], "clicks": 4, "impressions": 50, "ctr": 0.08, "position": 3.2}]})
        raise AssertionError(f"unexpected call {u}")

    return httpx.MockTransport(handler), calls


TOOL_URLS = [f"https://agentavow.com/check/github/o/r{i}" for i in range(4)]


async def _nosleep(_):
    return None


@pytest.fixture
def gsc_on(monkeypatch):
    monkeypatch.setattr(settings, "gsc_service_account_json", B64)
    monkeypatch.setattr(settings, "gsc_inspect_budget", 1500)

    async def fake_tool_urls(db):
        return list(TOOL_URLS)

    monkeypatch.setattr(g, "tool_urls", fake_tool_urls)


@pytest.mark.asyncio
async def test_feature_off_does_nothing(db, monkeypatch):
    monkeypatch.setattr(settings, "gsc_service_account_json", None)

    def boom(req):
        raise AssertionError("no network call while off")

    out = await g.run_report(db, transport=httpx.MockTransport(boom))
    assert out == {"status": "not_configured"}
    assert (await db.execute(select(GscRun))).scalars().first() is None
    rep = await g.report(db)
    assert rep["enabled"] is False and rep["last_run"] is None


@pytest.mark.asyncio
async def test_run_stores_results_and_reports(db, gsc_on, caplog):
    caplog.set_level(logging.DEBUG)
    transport, calls = _google(set(TOOL_URLS[:3]) | {"https://agentavow.com/"})
    out = await g.run_report(db, transport=transport, sleep=_nosleep)
    assert out["status"] == "ok", out
    run = await db.get(GscRun, uuid.UUID(out["run_id"]))
    assert run.sampled is False and run.finished_at is not None
    assert run.counts["tools"] == {"listed": 4, "inspected": 4, "indexed": 3, "errors": 0}
    assert run.counts["pages"] == {"listed": 2, "inspected": 2, "indexed": 1, "errors": 0}
    assert run.top_queries[0]["key"] == "agentavow" and run.top_pages[0]["clicks"] == 4
    rows = (await db.execute(select(GscUrlResult).where(GscUrlResult.run_id == run.id))
            ).scalars().all()
    assert len(rows) == 6 and calls["inspect"] == 6
    faq = next(r for r in rows if r.url.endswith("/faq"))
    assert faq.sitemap == "pages" and faq.coverage_state == "Crawled - currently not indexed"
    assert faq.last_crawl_time is not None and faq.robots_txt_state == "ALLOWED"
    assert g.tool_indexed_ratio(run) == 0.75
    assert await g.recent_tool_indexed_ratios(db) == [0.75]
    assert PEM_BODY not in caplog.text and B64[:60] not in caplog.text

    # A week later one tool page has dropped out of the index.
    run.started_at -= timedelta(days=7)
    await db.flush()
    transport, _ = _google(set(TOOL_URLS[:2]) | {"https://agentavow.com/"})
    out2 = await g.run_report(db, transport=transport, sleep=_nosleep)
    assert out2["status"] == "ok"
    assert await g.recent_tool_indexed_ratios(db) == [0.5, 0.75]
    rep = await g.report(db)
    last = rep["last_run"]
    assert rep["enabled"] and not rep["running"] and rep["last_failure"] is None
    assert last["sitemaps"]["tools"]["indexed"] == 2
    assert last["sitemaps"]["tools"]["not_indexed"] == {"Crawled - currently not indexed": 2}
    assert last["dropped"] == [{"url": TOOL_URLS[2], "sitemap": "tools",
                                "coverage_state": "Crawled - currently not indexed"}]
    assert last["previous_run_at"] is not None


@pytest.mark.asyncio
async def test_run_samples_over_budget(db, gsc_on, monkeypatch):
    monkeypatch.setattr(settings, "gsc_inspect_budget", 3)
    transport, calls = _google(set(TOOL_URLS))
    out = await g.run_report(db, transport=transport, sleep=_nosleep)
    run = await db.get(GscRun, uuid.UUID(out["run_id"]))
    assert run.sampled is True and calls["inspect"] == 3
    c = run.counts
    assert c["tools"]["listed"] == 4 and c["pages"]["listed"] == 2
    assert c["tools"]["inspected"] + c["pages"]["inspected"] == 3


@pytest.mark.asyncio
async def test_api_errors_fail_the_run_without_raising(db, gsc_on, caplog, monkeypatch):
    caplog.set_level(logging.DEBUG)

    def handler(req):
        if str(req.url) == g.PAGES_SITEMAP_URL:
            return httpx.Response(404)
        if str(req.url) == g.TOKEN_URL:
            return httpx.Response(200, json={"access_token": "tok"})
        return httpx.Response(403, json={"error": {"message": "User does not have access"}})

    out = await g.run_report(db, transport=httpx.MockTransport(handler), sleep=_nosleep)
    assert out["status"] == "failed" and "Add the service account" in out["error"]
    rep = await g.report(db)
    assert rep["last_run"] is None and "403" in rep["last_failure"]["error"]

    # A bad key: failed with a reason, and the key is in no log line.
    bad_key = base64.b64encode(json.dumps(
        {**KEY, "private_key": "-----BEGIN PRIVATE KEY-----\nSECRETBYTES\n-----END "
                               "PRIVATE KEY-----"}).encode()).decode()
    monkeypatch.setattr(settings, "gsc_service_account_json", bad_key)
    run = await g.begin_run(db, trigger="manual")
    await g.execute_run(db, run, transport=httpx.MockTransport(handler), sleep=_nosleep)
    assert run.status == "failed" and "could not sign" in run.error
    assert "SECRETBYTES" not in caplog.text and "SECRETBYTES" not in run.error


@pytest.mark.asyncio
async def test_search_analytics_outage_keeps_the_run(db, gsc_on):
    inner, calls = _google(set(TOOL_URLS))

    async def handler(req):
        if "searchAnalytics" in str(req.url):
            return httpx.Response(503, json={"error": {"message": "unavailable"}})
        return await inner.handle_async_request(req)

    out = await g.run_report(db, transport=httpx.MockTransport(handler), sleep=_nosleep)
    run = await db.get(GscRun, uuid.UUID(out["run_id"]))
    assert run.status == "ok" and run.top_queries is None and calls["inspect"] == 6
    assert (await g.report(db))["last_run"]["top_queries"] == []


@pytest.mark.asyncio
async def test_one_run_at_a_time_and_stale_runs_expire(db, gsc_on):
    first = await g.begin_run(db, trigger="manual")
    assert first is not None
    assert await g.begin_run(db, trigger="manual") is None
    assert (await g.run_report(db))["status"] == "busy"
    first.started_at -= timedelta(hours=7)  # its process died
    await db.flush()
    second = await g.begin_run(db, trigger="manual")
    assert second is not None
    await db.refresh(first)
    assert first.status == "failed" and first.error == "interrupted"


@pytest.mark.asyncio
async def test_is_due_weekly(db, gsc_on):
    now = datetime.now(timezone.utc)
    assert await g.is_due(db, now)
    db.add(GscRun(started_at=now - timedelta(days=3), status="ok", property="p", counts={}))
    await db.flush()
    assert not await g.is_due(db, now)
    assert await g.is_due(db, now + timedelta(days=5))


# ── admin API ────────────────────────────────────────────────────────────────


@pytest_asyncio.fixture
async def client(db):
    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac
    app.dependency_overrides.clear()


async def _person(db, admin=False) -> Entity:
    eid = uuid.uuid4()
    e = Entity(id=eid, type=EntityType.HUMAN, display_name="P",
               email=f"p{eid.hex[:10]}@example.org", email_verified=True, is_admin=admin,
               did_web=f"did:web:agentgraph.co:users:{eid}")
    db.add(e)
    await db.flush()
    return e


def _auth(e: Entity) -> dict:
    return {"Authorization": f"Bearer {create_access_token(e.id, 'human')}"}


@pytest.mark.asyncio
async def test_admin_routes_refuse_non_admins(client, db):
    plain = await _person(db)
    assert (await client.get("/api/v1/admin/search-console", headers=_auth(plain))
            ).status_code == 403
    assert (await client.post("/api/v1/admin/search-console/refresh", headers=_auth(plain))
            ).status_code == 403
    assert (await client.get("/api/v1/admin/search-console")).status_code in (401, 403)


@pytest.mark.asyncio
async def test_admin_report_shape_and_refresh(client, db, monkeypatch):
    from src.api.tool_pages_router import reset_index_cache
    admin = await _person(db, admin=True)
    monkeypatch.setattr(settings, "gsc_service_account_json", None)
    monkeypatch.setattr(settings, "tool_pages_sitemap_size", 150)
    reset_index_cache()
    monkeypatch.setattr(settings, "tool_pages_sitemap_max", 1200)
    r = await client.get("/api/v1/admin/search-console", headers=_auth(admin))
    assert r.status_code == 200
    body = r.json()
    built_at = body["tool_sitemap"].pop("index_built_at")
    took = body["tool_sitemap"].pop("index_build_seconds")
    assert built_at and took >= 0
    conn = body.pop("connection")
    assert conn["connected"] is False and conn["account_email"] is None
    assert conn["service_account"] is False
    assert body == {"enabled": False, "property": settings.gsc_property,
                    "budget": settings.gsc_inspect_budget, "running": False,
                    "last_run": None, "partial_run": None, "last_failure": None,
                    "tool_sitemap": {"size": 150, "listed": 0, "floor": 150, "max": 1200,
                                     "next_size": 300, "threshold": 0.7,
                                     "last_step_at": None}}
    r = await client.post("/api/v1/admin/search-console/refresh", headers=_auth(admin))
    assert r.status_code == 409 and "GSC_SERVICE_ACCOUNT_JSON" in r.json()["detail"]

    monkeypatch.setattr(settings, "gsc_service_account_json", B64)
    started = []

    async def fake_finish(run_id):
        started.append(run_id)

    monkeypatch.setattr(g, "finish_in_background", fake_finish)
    r = await client.post("/api/v1/admin/search-console/refresh", headers=_auth(admin))
    assert r.status_code == 202 and r.json()["status"] == "running"
    r2 = await client.post("/api/v1/admin/search-console/refresh", headers=_auth(admin))
    assert r2.status_code == 409 and "in progress" in r2.json()["detail"]
    assert (await client.get("/api/v1/admin/search-console", headers=_auth(admin))
            ).json()["running"] is True

    # A finished run: the tile's fields.
    run = await db.get(GscRun, uuid.UUID(r.json()["run_id"]))
    run.status, run.finished_at, run.sampled = "ok", datetime.now(timezone.utc), True
    run.counts = {"tools": {"listed": 10, "inspected": 2, "indexed": 1, "errors": 0},
                  "pages": {"listed": 1, "inspected": 1, "indexed": 1, "errors": 0}}
    run.top_queries = [{"key": "q", "clicks": 1, "impressions": 2, "ctr": 0.5, "position": 1.0}]
    run.top_pages = []
    db.add(GscUrlResult(run_id=run.id, url=TOOL_URLS[0], sitemap="tools", verdict="NEUTRAL",
                        coverage_state="Discovered - currently not indexed"))
    await db.flush()
    d = (await client.get("/api/v1/admin/search-console", headers=_auth(admin))).json()
    last = d["last_run"]
    assert d["running"] is False and last["sampled"] is True
    assert last["sitemaps"]["tools"] == {"listed": 10, "inspected": 2, "indexed": 1,
                                         "errors": 0, "not_indexed": {
                                             "Discovered - currently not indexed": 1}}
    assert last["tool_indexed_ratio"] == 0.5
    assert last["top_queries"][0]["key"] == "q" and last["dropped"] == []

    # A complete run today: another Refresh would spend the day's quota twice.
    r3 = await client.post("/api/v1/admin/search-console/refresh", headers=_auth(admin))
    assert r3.status_code == 409 and "already finished today" in r3.json()["detail"]
    assert len(started) == 1


@pytest.mark.asyncio
async def test_refresh_allowed_after_a_partial_or_yesterdays_run(client, db, monkeypatch):
    admin = await _person(db, admin=True)
    monkeypatch.setattr(settings, "gsc_service_account_json", B64)

    async def fake_finish(run_id):
        return None

    monkeypatch.setattr(g, "finish_in_background", fake_finish)
    now = datetime.now(timezone.utc)
    db.add(GscRun(started_at=now - timedelta(days=1, hours=1), status="ok", property="p",
                  counts={}))
    db.add(GscRun(started_at=now - timedelta(minutes=5), status="partial", property="p",
                  counts={}, error="URL Inspection quota reached after 3 URLs"))
    await db.flush()
    r = await client.post("/api/v1/admin/search-console/refresh", headers=_auth(admin))
    assert r.status_code == 202


# ── runs cut short ───────────────────────────────────────────────────────────


def _quota_after(n: int, indexed: set[str]):
    inner, calls = _google(indexed)

    async def handler(req):
        if str(req.url) == g.INSPECT_URL and calls["inspect"] >= n:
            return httpx.Response(429, json={"error": {"message": "Quota exceeded"}})
        return await inner.handle_async_request(req)

    return httpx.MockTransport(handler), calls


@pytest.mark.asyncio
async def test_quota_stop_is_a_partial_run_and_counts_for_nothing(db, gsc_on):
    transport, _ = _quota_after(2, set(TOOL_URLS))
    out = await g.run_report(db, transport=transport, sleep=_nosleep)
    assert out["status"] == "partial" and "quota" in out["error"]
    run = await db.get(GscRun, uuid.UUID(out["run_id"]))
    assert run.counts["tools"]["inspected"] == 2 and run.sampled is False
    # Not the week's run: due again tomorrow, not in 7 days.
    now = datetime.now(timezone.utc)
    assert not await g.is_due(db, now)
    assert await g.is_due(db, now + timedelta(days=1, minutes=1))
    # Never feeds sitemap growth.
    assert g.tool_indexed_ratio(run) is None
    assert await g.recent_tool_indexed_ratios(db) == []
    # Shown apart, labelled; never as the current run.
    rep = await g.report(db)
    assert rep["last_run"] is None
    p = rep["partial_run"]
    assert "quota" in p["reason"] and p["sitemaps"]["tools"]["inspected"] == 2
    # A manual refresh is still allowed the same day (no complete run yet).
    assert not await g.complete_run_today(db)


@pytest.mark.asyncio
async def test_partial_after_a_complete_run_keeps_the_complete_one_current(db, gsc_on):
    transport, _ = _google(set(TOOL_URLS[:3]))
    first = await g.run_report(db, transport=transport, sleep=_nosleep)
    ok = await db.get(GscRun, uuid.UUID(first["run_id"]))
    ok.started_at -= timedelta(days=8)
    await db.flush()
    transport, _ = _quota_after(1, set())
    second = await g.run_report(db, transport=transport, sleep=_nosleep)
    assert second["status"] == "partial"
    assert await g.recent_tool_indexed_ratios(db) == [0.75]
    rep = await g.report(db)
    assert rep["last_run"]["id"] == ok.id and rep["last_run"]["tool_indexed_ratio"] == 0.75
    assert rep["partial_run"]["id"] == uuid.UUID(second["run_id"])
    assert await g.is_due(db, datetime.now(timezone.utc) + timedelta(days=1, minutes=1))


@pytest.mark.asyncio
async def test_unexpected_error_logs_no_traceback(db, gsc_on, caplog):
    caplog.set_level(logging.DEBUG)
    inner, _ = _google(set())

    async def handler(req):
        if str(req.url) == g.INSPECT_URL:
            raise RuntimeError("boom")
        return await inner.handle_async_request(req)

    out = await g.run_report(db, transport=httpx.MockTransport(handler), sleep=_nosleep)
    assert out["status"] == "failed" and out["error"] == "unexpected: RuntimeError"
    assert not any(r.exc_info for r in caplog.records if r.name == "src.gsc_report")
    assert "Bearer" not in caplog.text


@pytest.mark.parametrize("value", [0, -1, 2001])
def test_inspect_budget_bounds(value):
    with pytest.raises(ConfigError) as exc:
        load_settings(_env_file=None, gsc_inspect_budget=value)
    assert "GSC_INSPECT_BUDGET" in str(exc.value)


def test_inspect_budget_in_bounds():
    assert load_settings(_env_file=None, gsc_inspect_budget=1).gsc_inspect_budget == 1
    assert load_settings(_env_file=None, gsc_inspect_budget=2000).gsc_inspect_budget == 2000


# ── a run can't hang silently ────────────────────────────────────────────────

SECRET_TOKEN = "ya29.SECRET-ACCESS-TOKEN-never-logged"


def _hanging(at: str, after: int = 0, reached: asyncio.Event | None = None):
    """``_google``, except the ``at`` call ("token" or "inspect") never answers once
    ``after`` of them were answered, as a Google call stuck past every timeout would."""
    inner, calls = _google(set(TOOL_URLS[:2]))

    async def handler(req):
        u = str(req.url)
        if u == g.TOKEN_URL:
            if at == "token":
                if reached is not None:
                    reached.set()
                await asyncio.Event().wait()
            return httpx.Response(200, json={"access_token": SECRET_TOKEN})
        if u == g.INSPECT_URL and at == "inspect" and calls["inspect"] >= after:
            if reached is not None:
                reached.set()
            await asyncio.Event().wait()
        return await inner.handle_async_request(req)

    return httpx.MockTransport(handler), calls


def test_run_timeout_setting_bounds_and_derived_default(monkeypatch):
    assert load_settings(_env_file=None).gsc_run_timeout_seconds == 0
    assert load_settings(_env_file=None, gsc_run_timeout_seconds=60).gsc_run_timeout_seconds \
        == 60
    monkeypatch.setattr(settings, "gsc_run_timeout_seconds", 0)
    monkeypatch.setattr(settings, "gsc_inspect_budget", 1500)
    assert g.run_timeout_seconds() == 5100  # a full run of the default budget fits
    monkeypatch.setattr(settings, "gsc_inspect_budget", 100)
    assert g.run_timeout_seconds() == 1800  # never under 30 minutes
    monkeypatch.setattr(settings, "gsc_run_timeout_seconds", 900)
    assert g.run_timeout_seconds() == 900  # an explicit setting overrides
    for bad in (-1, 59, 21601):
        with pytest.raises(ConfigError) as exc:
            load_settings(_env_file=None, gsc_run_timeout_seconds=bad)
        assert "GSC_RUN_TIMEOUT_SECONDS" in str(exc.value)


@pytest.mark.asyncio
async def test_deadline_in_inspection_keeps_the_rows_as_partial(db, gsc_on):
    transport, _ = _hanging("inspect", after=2)
    out = await g.run_report(db, transport=transport, sleep=_nosleep, timeout=0.5)
    assert out["status"] == "partial"
    assert out["error"] == "timed out during inspection after 2 of 6 URLs"
    run = await db.get(GscRun, uuid.UUID(out["run_id"]))
    assert run.finished_at is not None and run.counts["tools"]["inspected"] == 2
    rows = (await db.execute(select(GscUrlResult).where(GscUrlResult.run_id == run.id))
            ).scalars().all()
    assert len(rows) == 2
    assert g.tool_indexed_ratio(run) is None  # a partial run never feeds growth


@pytest.mark.asyncio
async def test_deadline_before_inspection_fails_the_run(db, gsc_on):
    transport, _ = _hanging("token")
    out = await g.run_report(db, transport=transport, sleep=_nosleep, timeout=0.5)
    assert out == {"status": "failed", "run_id": out["run_id"],
                   "error": "timed out during token"}
    run = await db.get(GscRun, uuid.UUID(out["run_id"]))
    assert run.finished_at is not None
    assert (await g.report(db))["last_failure"]["error"] == "timed out during token"


@pytest.mark.asyncio
async def test_stuck_index_rebuild_never_blocks_the_report(db, gsc_on, monkeypatch):
    """The hang class this guards: a tool-page index rebuild that holds the lock (stuck
    on a read) made ``index_build(fresh=True)`` wait with no limit."""
    from src.api import tool_pages_router as tp

    lock = tp._lock()
    await lock.acquire()  # a rebuild in this worker, stuck while holding the lock
    try:
        with pytest.raises(TimeoutError):  # the old call: waits for as long as it's held
            async with asyncio.timeout(0.3):
                await tp.index_build(db, fresh=True)
        # Now the report waits a bounded time, then builds without the lock.
        monkeypatch.setattr(g, "INDEX_LOCK_TIMEOUT", 0.1)
        transport, _ = _google(set(TOOL_URLS))
        out = await g.run_report(db, transport=transport, sleep=_nosleep)
        assert out["status"] == "ok", out
    finally:
        lock.release()


# These cases roll the session back, which in the ``db`` fixture would undo the whole
# test transaction: they run on a session that really commits, and clean up after.

@pytest_asyncio.fixture
async def committed_db():
    from sqlalchemy import delete
    from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

    engine = create_async_engine(settings.database_url)
    session = AsyncSession(engine, expire_on_commit=False)
    try:
        yield session
    finally:
        await session.rollback()
        await session.execute(delete(GscUrlResult))
        await session.execute(delete(GscRun))
        await session.commit()
        await session.close()
        await engine.dispose()


async def _stored(db, run_id: str) -> GscRun:
    """The row as committed (read past the session's identity map)."""
    return (await db.execute(select(GscRun).where(GscRun.id == uuid.UUID(run_id))
                             .execution_options(populate_existing=True))).scalars().one()


@pytest.mark.asyncio
async def test_deadline_inside_a_db_call_rolls_back_and_fails_the_run(committed_db,
                                                                      gsc_on, monkeypatch):
    db = committed_db

    async def slow_credential(db_):
        await db_.execute(text("SELECT pg_sleep(30)"))  # a query that never comes back

    monkeypatch.setattr(g, "load_credential", slow_credential)
    transport, _ = _google(set(TOOL_URLS))
    out = await g.run_report(db, transport=transport, sleep=_nosleep, timeout=0.5)
    assert out["status"] == "failed" and out["error"] == "timed out during credential"
    run = await _stored(db, out["run_id"])
    assert run.status == "failed" and run.error == "timed out during credential"
    assert run.finished_at is not None


@pytest.mark.asyncio
async def test_lock_wait_past_the_deadline_fails_the_run(committed_db, gsc_on,
                                                         monkeypatch):
    from src.api import tool_pages_router as tp

    monkeypatch.setattr(g, "INDEX_LOCK_TIMEOUT", 60.0)
    lock = tp._lock()
    await lock.acquire()
    try:
        transport, _ = _google(set(TOOL_URLS))
        out = await g.run_report(committed_db, transport=transport, sleep=_nosleep,
                                 timeout=0.3)
    finally:
        lock.release()
    assert out["status"] == "failed" and out["error"] == "timed out during index build"
    run = await _stored(committed_db, out["run_id"])
    assert run.status == "failed" and run.finished_at is not None


@pytest.mark.asyncio
async def test_cancelled_run_report_marks_the_row_interrupted(committed_db, gsc_on):
    db = committed_db
    reached = asyncio.Event()
    transport, _ = _hanging("inspect", after=1, reached=reached)
    task = asyncio.create_task(g.run_report(db, transport=transport, sleep=_nosleep))
    await asyncio.wait_for(reached.wait(), 5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    run = (await db.execute(select(GscRun).execution_options(populate_existing=True))
           ).scalars().one()
    assert run.status == "failed" and run.error == "interrupted"
    assert run.finished_at is not None
    # It no longer blocks the next start.
    assert await g.begin_run(db, trigger="manual") is not None


class _SharedSession:
    """``async_session()`` stand-in that hands out the test's session without closing it."""

    def __init__(self, db):
        self.db = db

    async def __aenter__(self):
        return self.db

    async def __aexit__(self, *exc):
        return False


@pytest.mark.asyncio
async def test_cancelled_refresh_task_marks_the_row_interrupted(db, gsc_on, monkeypatch,
                                                                 caplog):
    from src import database

    caplog.set_level(logging.INFO)
    monkeypatch.setattr(database, "async_session", lambda: _SharedSession(db))
    reached = asyncio.Event()
    transport, _ = _hanging("inspect", after=0, reached=reached)
    real = g.execute_run

    async def execute(db_, run_, **kw):
        return await real(db_, run_, transport=transport, sleep=_nosleep)

    monkeypatch.setattr(g, "execute_run", execute)
    run = await g.begin_run(db, trigger="manual")
    await db.commit()
    task = asyncio.create_task(g.finish_in_background(run.id))
    await asyncio.wait_for(reached.wait(), 5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    await db.refresh(run)
    assert run.status == "failed" and run.error == "interrupted"
    assert "interrupted" in caplog.text


@pytest.mark.asyncio
async def test_refresh_task_error_never_leaves_the_row_running(db, gsc_on, monkeypatch):
    from src import database

    monkeypatch.setattr(database, "async_session", lambda: _SharedSession(db))

    async def broken(db_, run_, **kw):
        raise RuntimeError("saving failed")

    monkeypatch.setattr(g, "execute_run", broken)
    run = await g.begin_run(db, trigger="manual")
    await db.commit()
    await g.finish_in_background(run.id)
    await db.refresh(run)
    assert run.status == "failed" and run.error == "unexpected: RuntimeError"


@pytest.mark.asyncio
async def test_stale_threshold_is_the_deadline_plus_a_margin(db, gsc_on, monkeypatch):
    assert g.stale_after() == timedelta(seconds=5100 + 1800)  # budget 1500, derived
    monkeypatch.setattr(settings, "gsc_inspect_budget", 100)  # a 30-minute deadline
    assert g.stale_after() == timedelta(hours=1)
    now = datetime.now(timezone.utc)
    recent = GscRun(started_at=now - timedelta(minutes=50), status="running",
                    trigger="manual", property="p", counts={})
    db.add(recent)
    await db.flush()
    assert await g.begin_run(db, trigger="manual") is None  # 50 minutes: still live
    assert (await g.report(db))["running"] is True
    recent.started_at = now - timedelta(minutes=61)  # the stuck 04:08 run, an hour on
    await db.flush()
    assert (await g.report(db))["running"] is False
    assert await g.begin_run(db, trigger="manual") is not None
    await db.refresh(recent)
    assert recent.status == "failed" and recent.error == "interrupted"
    monkeypatch.setattr(settings, "gsc_run_timeout_seconds", 7200)
    assert g.stale_after() == timedelta(hours=2, minutes=30)


@pytest.mark.asyncio
async def test_each_stage_logs_counts_and_no_secrets(db, gsc_on, monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)
    monkeypatch.setattr(g, "PROGRESS_EVERY", 2)
    inner, _ = _google(set(TOOL_URLS))

    async def handler(req):
        if str(req.url) == g.TOKEN_URL:
            return httpx.Response(200, json={"access_token": SECRET_TOKEN})
        return await inner.handle_async_request(req)

    out = await g.run_report(db, transport=httpx.MockTransport(handler), sleep=_nosleep)
    assert out["status"] == "ok", out
    mine = [r.getMessage() for r in caplog.records if r.name == "src.gsc_report"]
    text_ = "\n".join(mine)
    for expected in ("started (scheduled, deadline 5100s)",
                     "index built (tool sitemap size",
                     "URLs collected 6 (tools 4, pages 2); inspecting 6",
                     "token ok (service account)",
                     "top queries done (1 queries, 1 pages)",
                     "inspected 2 of 6 URLs (0 errors)",
                     "inspected 6 of 6 URLs (0 errors)",
                     "saving (ok, 6 URL results)"):
        assert expected in text_, (expected, mine)
    assert SECRET_TOKEN not in caplog.text and "Bearer" not in caplog.text
    assert PEM_BODY not in caplog.text and B64[:60] not in caplog.text
    assert "https://" not in text_  # counts only, never a URL
