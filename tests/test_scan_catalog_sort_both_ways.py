"""Browse: every sort key flips both ways (GET /public/scan-catalog?sort=<key>&dir=).

Each key has a natural direction (name A-Z, adoption most used, checked newest, answer
Safe first, score highest) and ``dir`` flips it. Rows with no value sort last either
way, ties come back in one stable order, the old score-asc / score-desc spellings keep
working, and anything outside the whitelist is a 422."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import httpx
import pytest
from fastapi import FastAPI

import src.api.scan_catalog_router as m
from src.api.scan_catalog_router import CatalogRow

T0 = datetime(2026, 12, 1, tzinfo=timezone.utc)


def _row(name, *, score=None, decision=None, adoption=None, checked=None):
    return CatalogRow(
        surface="mcp", name=name, full_name=f"acme/{name}", trust_score=score,
        decision=decision, adoption_count=adoption, last_scanned_at=checked,
        critical=0, high=0, page_path=f"/check/acme/{name}",
    )


def _rows():
    return [
        _row("delta", score=90, decision="safe", adoption=50, checked=T0 + timedelta(days=3)),
        _row("alpha", score=40, decision="do_not_connect", adoption=900,
             checked=T0 + timedelta(days=1)),
        # A naive timestamp (an old launch-corpus file) sorts with the aware ones.
        _row("Charlie", score=70, decision="review", adoption=5,
             checked=(T0 + timedelta(days=2)).replace(tzinfo=None)),
        _row("bravo", score=95, decision="safe", adoption=None, checked=None),
        _row("echo", score=None, decision=None, adoption=0, checked=T0),
        _row("foxtrot", score=20, decision="do_not_connect", adoption=None, checked=None),
    ]


@pytest.fixture
def catalog(monkeypatch):
    monkeypatch.setattr(m, "_CATALOG_CACHE", m._build_catalog(_rows()))

    async def _none(db):
        return []
    monkeypatch.setattr(m, "_community_rows", _none)


async def _names(sort, direction=None):
    resp = await m._catalog_view("mcp", None, None, None, None, None, sort, 50, 0, None,
                                 direction=direction)
    return [r.name for r in resp.rows]


EXPECTED = {
    ("name", "asc"): ["alpha", "bravo", "Charlie", "delta", "echo", "foxtrot"],
    ("name", "desc"): ["foxtrot", "echo", "delta", "Charlie", "bravo", "alpha"],
    # Unknown adoption (bravo, foxtrot) last both ways, in identity order.
    ("adoption", "desc"): ["alpha", "delta", "Charlie", "echo", "bravo", "foxtrot"],
    ("adoption", "asc"): ["echo", "Charlie", "delta", "alpha", "bravo", "foxtrot"],
    ("checked", "desc"): ["delta", "Charlie", "alpha", "echo", "bravo", "foxtrot"],
    ("checked", "asc"): ["echo", "alpha", "Charlie", "delta", "bravo", "foxtrot"],
    # Safe first (stronger score first inside it); flipped, Do not connect first
    # (weakest first). No answer (echo) last both ways.
    ("answer", "asc"): ["bravo", "delta", "Charlie", "alpha", "foxtrot", "echo"],
    ("answer", "desc"): ["foxtrot", "alpha", "Charlie", "delta", "bravo", "echo"],
    ("score", "desc"): ["bravo", "delta", "Charlie", "alpha", "foxtrot", "echo"],
    ("score", "asc"): ["foxtrot", "alpha", "Charlie", "delta", "bravo", "echo"],
}


@pytest.mark.parametrize(("key", "direction"), sorted(EXPECTED))
async def test_each_key_sorts_both_ways(catalog, key, direction):
    assert await _names(key, direction) == EXPECTED[(key, direction)]


@pytest.mark.parametrize("key", sorted(m.SORT_NATURAL_DIR))
async def test_no_dir_takes_the_natural_direction(catalog, key):
    assert await _names(key) == EXPECTED[(key, m.SORT_NATURAL_DIR[key])]


async def test_legacy_score_spellings_still_work(catalog):
    assert await _names("score-desc") == EXPECTED[("score", "desc")]
    assert await _names("score-asc") == EXPECTED[("score", "asc")]
    # An explicit dir wins over the direction the old spelling names.
    assert await _names("score-desc", "asc") == EXPECTED[("score", "asc")]


async def test_default_rank_ignores_dir(catalog):
    assert await _names("default", "asc") == await _names("default")


def test_ties_are_stable_by_identity():
    rows = [_row(n, score=50) for n in ("c", "a", "b")]
    assert [r.name for r in m._sort_rows(rows, "score", "desc")] == ["a", "b", "c"]
    assert [r.name for r in m._sort_rows(rows, "score", "asc")] == ["a", "b", "c"]
    assert [r.name for r in m._sort_rows(list(reversed(rows)), "score", "asc")] == [
        "a", "b", "c"]


def test_explicit_dir_is_never_served_from_the_view_cache():
    assert m._default_view_key("mcp", None, None, None, None, None, "adoption", 30, 0) == (
        "mcp", "adoption", 30)
    assert m._default_view_key("mcp", None, None, None, None, None, "adoption", 30, 0,
                               "asc") is None


@pytest.fixture
def client(catalog):
    from src.api.rate_limit import rate_limit_reads
    from src.database import get_db

    app = FastAPI()
    app.include_router(m.router, prefix="/api/v1")

    async def _no_db():
        yield None

    async def _no_limit():
        return None

    app.dependency_overrides[get_db] = _no_db
    app.dependency_overrides[rate_limit_reads] = _no_limit
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t")


@pytest.mark.parametrize(("key", "direction"), sorted(EXPECTED))
async def test_http_each_key_both_ways(client, key, direction):
    async with client as c:
        r = await c.get("/api/v1/public/scan-catalog",
                        params={"surface": "mcp", "sort": key, "dir": direction})
    assert r.status_code == 200
    assert [x["name"] for x in r.json()["rows"]] == EXPECTED[(key, direction)]


@pytest.mark.parametrize("params", [
    {"sort": "id"},
    {"sort": "name; DROP TABLE community_scans"},
    {"sort": "trust_score"},
    {"sort": "name", "dir": "up"},
    {"sort": "name", "dir": "DESC"},
])
async def test_http_bad_sort_or_dir_is_422(client, params):
    async with client as c:
        r = await c.get("/api/v1/public/scan-catalog", params=params)
    assert r.status_code == 422
