"""Bulk answer lookup for stores and directories (``/api/v1/public/scan/lookup``).

Shape, cache-only behaviour (it reads Browse's stored rows and never starts a scan),
the per-IP limit, bad input, and the MCP attestation route it links to.
"""
from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import AsyncMock, patch

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

import src.api.directory_lookup_router as dl
from src.api.scan_catalog_router import CatalogRow
from src.database import get_db
from src.main import app

URL = "/api/v1/public/scan/lookup"

ROWS = [
    CatalogRow(surface="github", name="Acme/Widget", full_name="Acme/Widget",
               trust_score=91, decision="safe", decision_reason="No blocking findings.",
               certified_mark=True, adoption_score=72, scan_source="live",
               last_scanned_at=datetime(2026, 12, 1, tzinfo=timezone.utc)),
    CatalogRow(surface="npm", name="left-pad-x", trust_score=58, decision="review",
               decision_reason="2 medium findings.", adoption_score=31),
    CatalogRow(surface="pypi", name="typing_extensions_x", trust_score=30,
               decision="do_not_connect", decision_reason="Shipped critical finding.",
               critical=1, adoption_score=90),
    CatalogRow(surface="mcp", name="https://mcp.example.com/mcp",
               endpoint_url="https://mcp.example.com/mcp", trust_score=77,
               decision="safe", decision_reason="ok"),
    CatalogRow(surface="npm", name="errored-pkg", trust_score=None, scan_error="boom"),
]


@pytest.fixture(autouse=True)
def _fresh_index():
    dl.invalidate_index()
    yield
    dl.invalidate_index()


@pytest.fixture
def rows():
    """Browse's rows, stubbed; and every scan entry point wired to fail the test."""
    boom = AsyncMock(side_effect=AssertionError("the lookup must never scan"))
    with patch("src.api.scan_catalog_router.browse_listed_rows",
               new=AsyncMock(return_value=ROWS)) as listed, \
            patch("src.scanner.scan.scan_package", new=boom), \
            patch("src.scanner.scan.scan_mcp", new=boom), \
            patch("src.api.public_scan_router.public_scan", new=boom):
        yield listed


@pytest_asyncio.fixture
async def client():
    async def no_db():
        yield None

    app.dependency_overrides[get_db] = no_db
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac
    app.dependency_overrides.clear()


@pytest.mark.asyncio
async def test_post_returns_one_result_per_id_in_order(client, rows):
    ids = ["acme/widget", "npm/left-pad-x", "pypi:Typing.Extensions-X",
           "https://mcp.example.com/mcp/", "npm/never-seen", "not an id"]
    r = await client.post(URL, json={"ids": ids})
    assert r.status_code == 200
    assert r.headers["access-control-allow-origin"] == "*"
    body = r.json()
    assert body["schema_version"] == 1
    res = body["results"]
    assert [x["id"] for x in res] == ids

    gh = res[0]
    assert gh["status"] == "graded" and gh["kind"] == "github"
    assert gh["answer"] == "safe" and gh["answer_label"] == "Safe to connect"
    assert gh["trust_score"] == 91 and gh["adoption_score"] == 72 and gh["certified"] is True
    assert gh["report_url"] == "https://agentavow.com/check/acme/widget"
    assert gh["attestation_url"] == (
        "https://agentavow.com/api/v1/public/scan/acme/widget/verdict.json")
    assert "grade" not in gh  # never a letter grade

    assert res[1]["answer_label"] == "Review before you connect"
    assert res[1]["attestation_url"].endswith("/package/npm/left-pad-x/verdict.json")
    # PyPI names match in their PEP 503 form.
    assert res[2]["answer"] == "do_not_connect"
    assert res[2]["answer_label"] == "Do not connect"
    assert res[2]["coordinate"] == "pypi:typing-extensions-x"
    # An MCP URL matches with or without its trailing slash.
    assert res[3]["kind"] == "mcp" and res[3]["answer"] == "safe"
    assert res[3]["attestation_url"].startswith(
        "https://agentavow.com/api/v1/public/scan/mcp/verdict.json?endpoint=https%3A")

    assert res[4]["status"] == "not_scanned" and res[4]["answer"] is None
    assert res[4]["report_url"] == "https://agentavow.com/check/pkg/npm/never-seen"
    assert res[5]["status"] == "invalid" and res[5]["kind"] is None


@pytest.mark.asyncio
async def test_get_is_the_browser_form(client, rows):
    r = await client.get(URL, params=[("id", "npm:left-pad-x"), ("id", "Acme/Widget")],
                         headers={"Origin": "https://some-directory.example"})
    assert r.status_code == 200
    assert r.headers["access-control-allow-origin"] == "*"
    assert "set-cookie" not in r.headers
    assert r.headers["cache-control"] == "public, max-age=300"
    assert [x["answer"] for x in r.json()["results"]] == ["review", "safe"]


@pytest.mark.asyncio
async def test_a_row_with_no_score_is_not_scanned(client, rows):
    r = await client.post(URL, json={"ids": ["npm/errored-pkg"]})
    assert r.json()["results"][0]["status"] == "not_scanned"


@pytest.mark.asyncio
async def test_index_is_reused_within_its_ttl(client, rows):
    await client.post(URL, json={"ids": ["acme/widget"]})
    await client.get(URL, params={"id": "acme/widget"})
    assert rows.await_count == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("payload", [{"ids": []}, {"ids": ["a/b"] * 51}, {}, {"ids": "a/b"}])
async def test_bad_post_bodies_are_refused(client, rows, payload):
    r = await client.post(URL, json=payload)
    assert r.status_code in (400, 422)
    rows.assert_not_awaited()


@pytest.mark.asyncio
async def test_bad_get_queries_are_refused(client, rows):
    assert (await client.get(URL)).status_code in (400, 422)
    many = [("id", f"o/r{i}") for i in range(51)]
    assert (await client.get(URL, params=many)).status_code == 400


@pytest.mark.asyncio
async def test_an_overlong_id_is_refused(client, rows):
    long_id = "https://mcp.example.com/" + "a" * dl.LOOKUP_MAX_ID_LENGTH
    assert (await client.post(URL, json={"ids": [long_id]})).status_code == 422
    assert (await client.get(URL, params={"id": long_id})).status_code == 422
    rows.assert_not_awaited()


@pytest.mark.asyncio
async def test_rate_limited_per_ip(client, rows, monkeypatch):
    from src.config import settings

    monkeypatch.setattr(settings, "rate_limit_lookups_per_minute", 2)
    codes = [(await client.post(URL, json={"ids": ["acme/widget"]})).status_code
             for _ in range(3)]
    assert codes == [200, 200, 429]


@pytest.mark.parametrize("raw,kind,coordinate", [
    ("owner/repo", "github", "owner/repo"),
    ("github:owner/repo", "github", "owner/repo"),
    ("https://github.com/owner/repo.git", "github", "owner/repo"),
    ("npm/@scope/name", "npm", "npm:@scope/name"),
    ("npm:chalk", "npm", "npm:chalk"),
    ("hf/org/model", "huggingface", "huggingface:org/model"),
    ("python/Requests", "pypi", "pypi:requests"),
    ("mcp:https://mcp.example.com/mcp?token=x", "mcp", "mcp:https://mcp.example.com/mcp"),
])
def test_parse_tool_id_accepts(raw, kind, coordinate):
    t = dl.parse_tool_id(raw)
    assert t is not None and t.kind == kind and t.coordinate == coordinate


@pytest.mark.parametrize("raw", [
    "", "   ", "justaword", "a/b/c", "npm/", "npm/../etc", "hf/onlyone",
    "http://mcp.example.com/mcp",  # MCP must be https
    "https://mcp.example.com/k/0123456789abcdef0123456789abcdef",  # credential in path
    "https://github.com/owner", "x" * 600,
])
def test_parse_tool_id_refuses(raw):
    assert dl.parse_tool_id(raw) is None


@pytest.mark.asyncio
async def test_mcp_verdict_is_cache_only(client):
    boom = AsyncMock(side_effect=AssertionError("must not scan"))
    with patch("src.ssrf._check_resolved_ips", new=lambda *a, **k: None), \
            patch("src.api.public_scan_router._get_cached", new=AsyncMock(return_value=None)), \
            patch("src.api.public_scan_router._get_stale_cached",
                  new=AsyncMock(return_value=None)), \
            patch("src.scanner.scan.scan_mcp", new=boom):
        r = await client.get("/api/v1/public/scan/mcp/verdict.json",
                             params={"endpoint": "https://mcp.example.com/mcp"})
    assert r.status_code == 200
    assert r.headers["access-control-allow-origin"] == "*"
    assert r.json() == {"coordinate": "mcp:https://mcp.example.com/mcp", "jws": None,
                        "error": "not_scanned"}


@pytest.mark.asyncio
async def test_lookup_reads_stored_community_rows(db):
    """End to end against the database: a stored scan row is what the lookup answers."""
    from src.api import scan_catalog_router as scr
    from src.models import CommunityScan

    db.add(CommunityScan(surface="npm", owner="npm", repo="dirlookup-probe",
                         full_name="npm:dirlookup-probe", trust_score=86, grade="A",
                         critical=0, high=0, findings_count=1, decision="safe",
                         decision_reason="No blocking findings.", adoption_score=44))
    await db.flush()
    scr.invalidate_community_rows_cache()

    async def use_db():
        yield db

    app.dependency_overrides[get_db] = use_db
    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
            r = await ac.post(URL, json={"ids": ["npm/dirlookup-probe"]})
    finally:
        app.dependency_overrides.clear()
        scr.invalidate_community_rows_cache()
    res = r.json()["results"][0]
    assert res["status"] == "graded", res
    assert (res["answer"], res["trust_score"], res["adoption_score"]) == ("safe", 86, 44)
