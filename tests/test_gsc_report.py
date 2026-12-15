"""Weekly Search Console report (src/gsc_report.py, src/api/admin_gsc_router.py): the
key is read from raw JSON or base64 and never logged, nothing runs while it is unset,
inspections are throttled and sampled within the budget, Google's answers are parsed
and stored, and only admins can read the report or start a run."""
from __future__ import annotations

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
from sqlalchemy import select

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
