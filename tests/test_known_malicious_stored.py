"""Our known-malicious list applied to STORED results (site audit 2026-12-05, issue 1).

confext 0.7.2, mailreader and colook were scanned before the list named them and kept
reading Review on the page, in Browse and in the signed verdict.json. PyPI has removed
confext, so a re-scan can't fix it. The list is now applied when a stored result is read,
and ``scripts/redecide_known_malicious.py`` moves the stored rows.
"""
from __future__ import annotations

from datetime import date
from types import SimpleNamespace

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from src.scanner import known_malicious as km
from src.scanner.verdict import decide

TODAY = date(2026, 12, 5)
ENTRIES = [
    {"id": "2026-0001", "ecosystem": "PyPI", "name": "conf_ext", "versions": ["0.7.2"],
     "source": "https://example.com/r", "added": "2026-12-04", "reason": "loader"},
    {"id": "2026-0002", "ecosystem": "npm", "name": "@evil/pkg", "versions": "*",
     "source": "https://example.com/r", "added": "2026-12-04", "reason": "worm"},
]
DNC_REASON = "this version is a known-malicious package (malware advisory)"


def _scan(version, score=82, files=6):
    return {"trust_score": score, "package_version": version,
            "metadata": {"files_scanned": files, "primary_language": "python",
                         "has_readme": True, "has_license": True, "has_tests": False,
                         "is_mcp_server": False},
            "findings": {"critical": 0, "high": 0, "items": []}}


# ── the helper ──

def test_listed_version_reads_do_not_connect():
    data = _scan("0.7.2")
    assert decide(data).decision == "review"  # too little code to check, before
    out = km.apply_to_result(data, "pypi", "conf-ext", today=TODAY, entries=ENTRIES)
    d = decide(out)
    assert (d.decision, d.reason) == ("do_not_connect", DNC_REASON)
    inc = out["incident_history"]["incidents"][0]
    assert inc["id"] == "MAL-AGENTAVOW-2026-0001" and inc["source"] == "https://example.com/r"
    assert "incident_history" not in data  # the cached dict is never mutated


def test_pep503_spelling_and_version_rules():
    for name in ("conf_ext", "Conf-Ext", "conf.ext", "CONF__EXT"):
        out = km.apply_to_result(_scan("0.7.2"), "pypi", name, today=TODAY, entries=ENTRIES)
        assert decide(out).decision == "do_not_connect"
    assert km.apply_to_result(_scan("0.7.2"), "pypi", "conf-ext", today=TODAY,
                              entries=ENTRIES)["trust_score"] == 82
    other = _scan("0.7.3")
    assert km.apply_to_result(other, "pypi", "conf-ext", today=TODAY,
                              entries=ENTRIES) is other
    unknown = _scan(None)
    assert km.apply_to_result(unknown, "pypi", "conf-ext", today=TODAY,
                              entries=ENTRIES) is unknown
    clean = _scan("1.0.0")
    assert km.apply_to_result(clean, "pypi", "requests", today=TODAY,
                              entries=ENTRIES) is clean
    # an every-version entry needs no version; another surface never matches
    assert km.listed_answer("npm", "@evil/pkg", None, today=TODAY, entries=ENTRIES) == (
        "do_not_connect", DNC_REASON)
    assert km.listed_answer("github", "conf_ext", "0.7.2", today=TODAY,
                            entries=ENTRIES) is None
    # past its expiry the entry is off
    assert km.listed_answer("pypi", "conf-ext", "0.7.2", today=date(2028, 1, 1),
                            entries=[{**ENTRIES[0], "expires": "2027-03-04"}]) is None


def test_pypi_versions_match_by_pep440():
    entries = [{**ENTRIES[0], "versions": ["1.0", "2.0rc1"]}]
    for v in ("1.0", "1.0.0", "1.0.0.0", "2.0RC1", "2.0-rc.1"):
        assert km.listed_answer("pypi", "conf_ext", v, today=TODAY, entries=entries), v
    assert not km.listed_answer("pypi", "conf_ext", "1.0.1", today=TODAY, entries=entries)
    assert not km.listed_answer("pypi", "conf_ext", "not a version", today=TODAY,
                                entries=entries)
    # npm compares exactly
    npm = [{**ENTRIES[1], "versions": ["1.0.0"]}]
    assert km.listed_answer("npm", "@evil/pkg", "1.0.0", today=TODAY, entries=npm)
    assert not km.listed_answer("npm", "@evil/pkg", "1.0", today=TODAY, entries=npm)


def test_redecide_reads_only_listed_names(monkeypatch):
    from sqlalchemy.dialects import postgresql

    from scripts.redecide_known_malicious import listed_rows_clause
    from src.models import CommunityScan

    monkeypatch.setattr(km, "load_entries", lambda: ENTRIES)
    sql = str(listed_rows_clause(CommunityScan).compile(
        dialect=postgresql.dialect(), compile_kwargs={"literal_binds": True}))
    assert "conf-ext" in sql and "@evil/pkg" in sql and "regexp_replace" in sql
    monkeypatch.setattr(km, "load_entries", lambda: [])
    assert "false" in str(listed_rows_clause(CommunityScan).compile(
        dialect=postgresql.dialect())).lower()


def test_apply_is_idempotent_and_keeps_osv_incidents():
    data = {**_scan("0.7.2"), "incident_history": {
        "checked": True, "incidents": [{"id": "GHSA-x", "current_version_affected": False}]}}
    once = km.apply_to_result(data, "pypi", "conf-ext", today=TODAY, entries=ENTRIES)
    assert [i["id"] for i in once["incident_history"]["incidents"]] == [
        "MAL-AGENTAVOW-2026-0001", "GHSA-x"]
    assert km.apply_to_result(once, "pypi", "conf-ext", today=TODAY,
                              entries=ENTRIES) is once


def test_cache_key_name_parsing(monkeypatch):
    from src.api import public_scan_router as psr

    monkeypatch.setattr(km, "load_entries", lambda: ENTRIES)
    out = psr._with_known_malicious("pypi", "conf-ext@0.7.2", _scan("0.7.2"))
    assert decide(out).decision == "do_not_connect"
    out = psr._with_known_malicious("npm", "@evil/pkg", _scan("3.0.0"))
    assert decide(out).decision == "do_not_connect"
    out = psr._with_known_malicious("npm", "@evil/pkg@3.0.0", _scan("3.0.0"))
    assert decide(out).decision == "do_not_connect"
    # repos and other surfaces are never touched
    data = _scan("0.7.2")
    assert psr._with_known_malicious("github", "confext", data) is data
    assert psr._with_known_malicious("pypi", "conf-ext", None) is None


def test_tool_page_row_answer(monkeypatch):
    from src.api import tool_pages_router as tp

    monkeypatch.setattr(km, "load_entries", lambda: ENTRIES)
    row = SimpleNamespace(surface="pypi", repo="conf-ext",
                          page_snapshot={"package_version": "0.7.2"})
    assert tp._known_malicious_answer(row) == ("do_not_connect", DNC_REASON)
    row.page_snapshot = {"package_version": "0.7.1"}
    assert tp._known_malicious_answer(row) is None
    assert tp._known_malicious_answer(SimpleNamespace(surface="github", repo="a/b")) is None


# ── read paths (Redis + Postgres) ──

@pytest_asyncio.fixture
async def client(db):
    from src.database import get_db
    from src.main import app

    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac
    app.dependency_overrides.clear()


@pytest.mark.asyncio
async def test_verdict_json_and_cache_read_the_list(client, monkeypatch):
    """A cached Review result for a listed version (scanned before the entry, and the
    package since removed from PyPI) reads Do not connect in the signed verdict.json."""
    from src.api.public_scan_router import _get_cached, _set_cached

    monkeypatch.setattr(km, "load_entries", lambda: ENTRIES)
    await _set_cached("pypi", "conf-ext", {
        **_scan("0.7.2"), "trust_tier": "trusted", "scan_result": "clean",
        "recommended_limits": {"requests_per_minute": 60, "max_tokens_per_call": 4000,
                               "require_user_confirmation": False},
        "findings": {"critical": 0, "high": 0, "medium": 0, "total": 0, "categories": {},
                     "suppressed_lines": 0, "items": []},
        "positive_signals": [], "category_scores": {},
        "scanned_at": "2026-12-04T16:40:00+00:00"})
    got = await _get_cached("pypi", "conf-ext")
    assert decide(got).decision == "do_not_connect"
    body = (await client.get("/api/v1/public/scan/package/pypi/conf-ext/verdict.json")).json()
    assert (body["decision"], body["decision_reason"]) == ("do_not_connect", DNC_REASON)
    assert body["jws"]


@pytest.mark.asyncio
async def test_browse_row_reads_the_list(db, monkeypatch):
    from src.api import scan_catalog_router as scr
    from src.models import CommunityScan

    monkeypatch.setattr(km, "load_entries", lambda: ENTRIES)
    review = "too little code to check: 6 files read"
    db.add_all([
        CommunityScan(surface="pypi", owner="pypi", repo="conf-ext", full_name="pypi:conf-ext",
                      trust_score=82, decision="review", decision_reason=review,
                      page_snapshot={"package_version": "0.7.2", "items": []}),
        CommunityScan(surface="pypi", owner="pypi", repo="conf_ext2",
                      full_name="pypi:conf_ext2", trust_score=82, decision="review",
                      decision_reason=review, page_snapshot={"items": []}),
    ])
    await db.flush()
    rows = {r.name: r for r in await scr._fetch_community_rows(db)}
    assert (rows["conf-ext"].decision, rows["conf-ext"].decision_reason) == (
        "do_not_connect", DNC_REASON)
    assert rows["conf_ext2"].decision == "review"


# ── the re-decide pass ──

@pytest.mark.integration
@pytest.mark.asyncio
async def test_redecide_moves_listed_rows_including_removed_packages(monkeypatch):
    from sqlalchemy import delete, select
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
    from sqlalchemy.orm import undefer
    from sqlalchemy.pool import NullPool

    from scripts.redecide_known_malicious import community_moves
    from src.config import settings
    from src.models import CommunityScan

    entries = ENTRIES + [
        {"id": "2026-0003", "ecosystem": "PyPI", "name": "mailreader",
         "versions": ["2.7.1"], "source": "https://example.com/r", "added": "2026-12-04",
         "reason": "front"},
        {"id": "2026-0004", "ecosystem": "PyPI", "name": "colook", "versions": ["1.1.3"],
         "source": "https://example.com/r", "added": "2026-12-04", "reason": "x"},
        {"id": "2026-0005", "ecosystem": "PyPI", "name": "webreader",
         "versions": ["2.3.8"], "source": "https://example.com/r", "added": "2026-12-04",
         "reason": "x"},
        {"id": "2026-0006", "ecosystem": "PyPI", "name": "pafer", "versions": ["0.9.7"],
         "source": "https://example.com/r", "added": "2026-12-04", "reason": "x"},
    ]
    monkeypatch.setattr(km, "load_entries", lambda: entries)
    engine = create_async_engine(settings.database_url, poolclass=NullPool)
    session = async_sessionmaker(engine, expire_on_commit=False)
    rows = [
        ("Conf.Ext", {"package_version": "0.7.2", "items": []}),  # snapshot version
        ("mailreader", None),                                       # cached scan version
        ("colook", {"items": []}),                                  # removed from PyPI
        ("webreader", None),                                        # unknown, still listed
        ("pafer", {"package_version": "0.9.6", "items": []}),      # another version
        ("colook2", {"package_version": "1.1.3", "items": []}),    # not listed
        ("requests", {"package_version": "2.32.5", "items": []}),  # not listed
    ]
    async with session() as db:
        for name, snap in rows:
            db.add(CommunityScan(surface="pypi", owner="pypi", repo=name,
                                 full_name=f"pypi:{name}", trust_score=82, grade="A",
                                 decision="review", decision_reason="old",
                                 page_snapshot=snap))
        await db.commit()

    async def cached_version(surface, name):
        return "2.7.1" if name == "mailreader" else None

    async def gone(surface, name):
        return name == "colook"

    names = [n for n, _ in rows]
    mine = CommunityScan.repo.in_(names)
    kw = {"cached_version": cached_version, "gone": gone, "session_factory": session}
    moves, unresolved = await community_moves(False, batch=1, **kw)
    moves = [m for m in moves if m["name"] in names]
    unresolved = [u for u in unresolved if u["name"] in names]
    assert sorted(m["name"] for m in moves) == ["Conf.Ext", "colook", "mailreader"]
    assert {m["name"]: m["how"] for m in moves}["colook"] == "removed from the registry"
    assert sorted(u["name"] for u in unresolved) == ["pafer", "webreader"]
    async with session() as db:  # a dry run writes nothing
        assert {r.decision for r in (await db.execute(
            select(CommunityScan).where(mine))).scalars()} == {"review"}
    await community_moves(True, batch=1, **kw)
    async with session() as db:
        got = {r.repo: r for r in (await db.execute(
            select(CommunityScan).options(undefer(CommunityScan.page_snapshot))
            .where(mine))).scalars()}
    for name in ("Conf.Ext", "mailreader", "colook"):
        assert (got[name].decision, got[name].decision_reason) == (
            "do_not_connect", DNC_REASON)
    for name in ("webreader", "pafer", "requests", "colook2"):
        assert got[name].decision == "review"
    # a second run finds nothing of ours left to move
    assert [m for m in (await community_moves(False, **kw))[0] if m["name"] in names] == []
    async with session() as db:
        await db.execute(delete(CommunityScan).where(mine))
        await db.commit()
    await engine.dispose()


@pytest.mark.integration
@pytest.mark.asyncio
async def test_redecide_sets_answer_changed_at_only_on_rows_it_moves(monkeypatch):
    """The sitemap's <lastmod> reads answer_changed_at: a moved row gets it, a row the
    pass leaves keeps its own (here NULL)."""
    from sqlalchemy import delete, select
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
    from sqlalchemy.pool import NullPool

    from scripts.redecide_known_malicious import community_moves
    from src.config import settings
    from src.models import CommunityScan

    monkeypatch.setattr(km, "load_entries", lambda: ENTRIES)
    engine = create_async_engine(settings.database_url, poolclass=NullPool)
    session = async_sessionmaker(engine, expire_on_commit=False)
    names = ["Conf.Ext", "lastmod-unlisted"]
    mine = CommunityScan.repo.in_(names)
    async with session() as db:
        for name in names:
            db.add(CommunityScan(surface="pypi", owner="pypi", repo=name,
                                 full_name=f"pypi:{name}", trust_score=82, grade="A",
                                 decision="review", decision_reason="old",
                                 page_snapshot={"package_version": "0.7.2", "items": []}))
        await db.commit()

    async def cached_version(surface, name):
        return None

    async def gone(surface, name):
        return False

    try:
        await community_moves(True, batch=1, cached_version=cached_version, gone=gone,
                              session_factory=session)
        async with session() as db:
            got = {r.repo: r for r in (await db.execute(
                select(CommunityScan).where(mine))).scalars()}
        assert got["Conf.Ext"].decision == "do_not_connect"
        assert got["Conf.Ext"].answer_changed_at is not None
        assert got["lastmod-unlisted"].decision == "review"
        assert got["lastmod-unlisted"].answer_changed_at is None
    finally:
        async with session() as db:
            await db.execute(delete(CommunityScan).where(mine))
            await db.commit()
        await engine.dispose()
