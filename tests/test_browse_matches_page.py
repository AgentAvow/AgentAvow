"""Browse, the badge and the tool page show one answer and one score (site audit
2026-12-05, issue 4).

* paperclipai/paperclip is listed as an MCP server by its repo: Browse read Safe 92 while
  its page led with its skill's Review 60. A row that opens a repo's page now leads the
  same way a github row does.
* chromadb: its page folded the cached sandbox observation into the score (12) while
  Browse and the badge read the static 22. The stored row now keeps the page's score,
  and is refreshed when a sandbox run lands; the badge and card read the page's number.
"""
from __future__ import annotations

from unittest.mock import AsyncMock

import pytest

from src.api import public_scan_router as psr
from src.api import scan_catalog_router as scr
from src.api.scan_catalog_router import CatalogRow

_COLL = {"trust_score": 60,
         "findings": {"critical": 0, "high": 0, "medium": 13, "items": []},
         "coverage_gaps": {"skill_refs_unread": 1},
         "surface_detail": {"collection": True,
                            "worst_skill": ".agents/skills/run-verify-fix",
                            "skills_total": 84, "skills": [{"path": "x"}] * 34}}


def _row(surface, full, score, **kw):
    return CatalogRow(surface=surface, name=full, full_name=full, trust_score=score,
                      grade=None, critical=0, high=0, decision="safe",
                      decision_reason="no critical or high findings in 200 files", **kw)


def test_repo_page_rows():
    assert scr._is_repo_page_row(_row("github", "a/b", 90))
    assert scr._is_repo_page_row(_row("mcp", "paperclipai/paperclip", 92))
    assert not scr._is_repo_page_row(
        _row("mcp", "https://mcp.example.com/mcp", 90,
             endpoint_url="https://mcp.example.com/mcp"))
    assert not scr._is_repo_page_row(_row("openclaw", "a/b", 90))
    assert not scr._is_repo_page_row(_row("npm", "left-pad", 90))


@pytest.mark.asyncio
async def test_mcp_repo_row_leads_with_its_worse_skill(monkeypatch):
    async def coll(owner, repo):
        return dict(_COLL) if f"{owner}/{repo}" == "paperclipai/paperclip" else None
    monkeypatch.setattr(psr, "_skill_collection_data", coll)
    monkeypatch.setattr(psr, "cached_collection_repos", AsyncMock(return_value=set()))
    rows = [_row("mcp", "paperclipai/paperclip", 92),
            _row("openclaw", "paperclipai/paperclip", 57)]
    out = await scr._repo_leads_skill_collections(rows)
    assert len(out) == 1  # the skill row folds into the repo's row
    lead = out[0]
    assert (lead.surface, lead.decision, lead.trust_score) == ("mcp", "review", 60)
    assert lead.decision_reason.startswith("its skill run-verify-fix: ")
    oa = lead.other_answer
    assert (oa.subject, oa.decision, oa.trust_score) == ("repository", "safe", 92)


# ── the page's score on the badge, the card and the stored row ──

_STATIC = {"trust_score": 22, "grade": "D",
           "findings": {"critical": 0, "high": 0, "items": []},
           "metadata": {"files_scanned": 300}}


def _applied(data, block):
    return {**data, "trust_score": 12, "grade": "F",
            "behavioral_score_effect": {"applied": True, "static_score": 22, "score": 12,
                                        "delta": -10, "reason": "egress"}}


@pytest.mark.asyncio
async def test_served_view_reads_the_page_score(monkeypatch):
    monkeypatch.setattr(psr, "_behavioral_peek", AsyncMock(return_value={"ran": True}))
    monkeypatch.setattr(psr, "_apply_behavioral_score", _applied)
    d, mark, score = await psr._served_view(dict(_STATIC), 22, ("pypi", "chromadb"))
    assert score == 12 and mark is False
    # no block: the static number stands; no scan: the given score stands
    monkeypatch.setattr(psr, "_behavioral_peek", AsyncMock(return_value=None))
    assert (await psr._served_view(dict(_STATIC), 22, ("pypi", "chromadb")))[2] == 22
    assert (await psr._served_view(None, 40))[2] == 40
    # an API response is already the page's view
    api = {**_STATIC, "decision": "review", "certified_mark": False}
    assert await psr._served_view(api, 33) == ("review", False, 33)


def test_stored_score_follows_an_applied_observation():
    assert psr._stored_score_and_grade(_STATIC, _applied(_STATIC, None), "D") == (12, "F")
    assert psr._stored_score_and_grade(_STATIC, dict(_STATIC), "D") == (22, "D")


@pytest.mark.asyncio
async def test_capture_stores_the_page_score(db, monkeypatch):
    from sqlalchemy import select

    from src.models import CommunityScan

    async def page_applied(data, coordinate=None):
        return {**_applied(data, None), "behavioral": {"ran": True}}
    monkeypatch.setattr(psr, "_page_applied", page_applied)
    await psr._capture_community_scan("pypi", "chromadb-x", dict(_STATIC), db,
                                      surface="pypi")
    row = (await db.execute(select(CommunityScan).where(
        CommunityScan.repo == "chromadb-x"))).scalar_one()
    assert (row.trust_score, row.grade) == (12, "F")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_sandbox_finish_refreshes_the_stored_row(monkeypatch):
    from sqlalchemy import delete, select

    from src.api.scan_catalog_router import _refill_sessionmaker
    from src.models import CommunityScan

    session = _refill_sessionmaker()
    async with session() as db:
        db.add(CommunityScan(surface="pypi", owner="pypi", repo="sbx-refresh",
                             full_name="pypi:sbx-refresh", trust_score=22, grade="D",
                             decision="safe", decision_reason="old"))
        await db.commit()
    monkeypatch.setattr(psr, "_get_cached", AsyncMock(return_value=dict(_STATIC)))

    async def page_applied(data, coordinate=None):
        return {**_applied(data, None), "behavioral": {"ran": True}}
    monkeypatch.setattr(psr, "_page_applied", page_applied)
    assert await psr.refresh_stored_package_answer("pypi", "sbx-refresh") is True
    assert await psr.refresh_stored_package_answer("pypi", "sbx-refresh") is False  # same
    assert await psr.refresh_stored_package_answer("github", "a/b") is False
    async with session() as db:
        row = (await db.execute(select(CommunityScan).where(
            CommunityScan.repo == "sbx-refresh"))).scalar_one()
        assert (row.trust_score, row.grade) == (12, "F")
        await db.execute(delete(CommunityScan).where(CommunityScan.repo == "sbx-refresh"))
        await db.commit()


@pytest.mark.integration
@pytest.mark.asyncio
async def test_sandbox_refresh_moves_answer_changed_at_only_when_it_changes(monkeypatch):
    """The sitemap's <lastmod>: a sandbox run that changes the stored answer sets
    answer_changed_at; a refresh with nothing new leaves it."""
    from datetime import datetime, timezone

    from sqlalchemy import delete, select

    from src.api.scan_catalog_router import _refill_sessionmaker
    from src.models import CommunityScan

    old = datetime(2026, 10, 2, tzinfo=timezone.utc)
    session = _refill_sessionmaker()
    async with session() as db:
        db.add(CommunityScan(surface="pypi", owner="pypi", repo="sbx-lastmod",
                             full_name="pypi:sbx-lastmod", trust_score=22, grade="D",
                             decision="safe", decision_reason="old",
                             answer_changed_at=old))
        await db.commit()
    monkeypatch.setattr(psr, "_get_cached", AsyncMock(return_value=dict(_STATIC)))

    async def page_applied(data, coordinate=None):
        return {**_applied(data, None), "behavioral": {"ran": True}}
    monkeypatch.setattr(psr, "_page_applied", page_applied)

    async def changed_at():
        async with session() as db:
            return (await db.execute(select(CommunityScan.answer_changed_at).where(
                CommunityScan.repo == "sbx-lastmod"))).scalar_one()
    try:
        assert await psr.refresh_stored_package_answer("pypi", "sbx-lastmod") is True
        moved = await changed_at()
        assert moved > old
        assert await psr.refresh_stored_package_answer("pypi", "sbx-lastmod") is False
        assert await changed_at() == moved
    finally:
        async with session() as db:
            await db.execute(delete(CommunityScan).where(CommunityScan.repo == "sbx-lastmod"))
            await db.commit()
