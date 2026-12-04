"""A GitHub repo that is a collection of agent skills leads with the REPO's own answer
on every surface: the result page, Browse, the README badge, the card, the OG image and
the OG tags (owner decision 2026-12-04, as the crawler tool pages do since #555). The
collection's answer (its worst skill) is a linked second line, and the skill page still
shows the skill's own answer."""
from __future__ import annotations

import re
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from src.api import og_router
from src.api import public_scan_router as psr
from src.api import scan_catalog_router as scr
from src.api.scan_catalog_router import CatalogRow
from src.scanner.verdict import decide

ROOT = Path(__file__).resolve().parent.parent

# The repo's own code scan: Safe to connect.
_REPO = {"trust_score": 90, "findings": {"critical": 0, "high": 0, "medium": 0, "items": []},
         "metadata": {"files_scanned": 40}}
# Its skill collection: Do not connect (one skill ships a critical finding).
_COLL = {"trust_score": 30,
         "findings": {"critical": 1, "high": 0, "medium": 0, "items": [
             {"severity": "critical", "category": "secrets", "name": "hardcoded key"}]},
         "surface_detail": {"collection": True, "worst_skill": "skills/bad",
                            "skills_total": 3, "skills": [{"path": "skills/bad"}] * 3}}


def test_fixtures_disagree():
    assert decide(_REPO).decision == "safe"
    assert decide(_COLL).decision == "do_not_connect"


@pytest.fixture
def repo_and_collection(monkeypatch):
    async def cached(owner, repo=None):
        # _get_cached("skill", key) is the skill cache; (owner, repo) the repo scan.
        return None if owner == "skill" else dict(_REPO)
    monkeypatch.setattr(psr, "_get_cached", cached)
    monkeypatch.setattr(psr, "_get_stale_cached", AsyncMock(return_value=None))
    monkeypatch.setattr(psr, "_skill_collection_data", AsyncMock(return_value=dict(_COLL)))
    monkeypatch.setattr(psr, "_get_entity_trust", AsyncMock(return_value=None))
    monkeypatch.setattr(psr, "_behavioral_peek", AsyncMock(return_value=None))
    monkeypatch.setattr(psr, "_card_adoption", AsyncMock(return_value=("github", 0, 0, None)))
    monkeypatch.setattr(psr, "public_scan", AsyncMock(side_effect=AssertionError("scanned")))


# --- badge, card, OG image -----------------------------------------------------------

@pytest.mark.asyncio
async def test_readme_badge_shows_the_repo_answer(repo_and_collection):
    resp = await psr.scan_badge("acme", "skills", metric="trust", style="classic",
                                theme="auto", db=None)
    body = resp.body.decode()
    assert "Safe · 90/100" in body
    assert "connect" not in body.replace("Safe", "")  # no Don't connect anywhere
    assert "30/100" not in body


@pytest.mark.asyncio
async def test_avow_badge_and_card_read_the_repo_scan(repo_and_collection, monkeypatch):
    seen = []

    async def avow(owner, repo, **kw):
        seen.append((kw["score"], kw["decision"]))
        from fastapi import Response
        return Response(content=b"<svg/>", media_type="image/svg+xml")
    monkeypatch.setattr(psr, "_avow_badge_response", avow)
    await psr.scan_badge("acme", "skills", metric="trust", style="compact", theme="auto",
                         db=None)
    await psr.scan_card("acme", "skills", style="card", theme="auto", db=None)
    assert seen == [(90, "safe"), (90, "safe")]


@pytest.mark.asyncio
async def test_classic_card_shows_the_repo_answer(repo_and_collection, monkeypatch):
    got = {}

    def render(**kw):
        got.update(kw)
        return "<svg/>"
    monkeypatch.setattr("src.api.card_svg.render_card_svg", render)
    await psr.scan_card("acme", "skills", style="classic", theme="auto", db=None)
    assert got["score"] == 90 and got["decision"] == "safe"


@pytest.mark.asyncio
async def test_og_image_shows_the_repo_answer(repo_and_collection, monkeypatch):
    got = {}

    def render(**kw):
        got.update(kw)
        return b"png"
    monkeypatch.setattr("src.api.og_image.render_og_png", render)
    await psr.scan_og_image("acme", "skills", db=None)
    assert got["score"] == 90 and got["decision"] == "safe"


@pytest.mark.asyncio
async def test_og_tags_show_the_repo_answer(repo_and_collection, monkeypatch):
    monkeypatch.setattr(og_router, "_page_mark", AsyncMock(return_value=False))
    html = (await og_router.og_check("acme", "skills", db=None)).body.decode()
    title = re.search(r'property="og:title" content="([^"]*)"', html).group(1)
    assert "Safe to connect" in title and "90/100" in title
    assert "Do not connect" not in html


@pytest.mark.asyncio
async def test_repo_scan_still_carries_the_collection_answer(monkeypatch):
    """The second line's data: the collection summary keeps the skill's own answer."""
    monkeypatch.setattr(psr, "_skill_collection_data", AsyncMock(return_value=dict(_COLL)))
    out = await psr.scan_skill_collection("acme", "skills")
    assert out["decision"] == "do_not_connect" and out["trust_score"] == 30
    assert out["report_url"].endswith("/check/skill/acme/skills")


# --- Browse ------------------------------------------------------------------------

def _row(surface, full, score, critical=0):
    return CatalogRow(surface=surface, name=full, full_name=full, trust_score=score,
                      grade=None, critical=critical, high=0)


@pytest.mark.asyncio
async def test_browse_lists_the_repo_row_with_the_skill_answer_beside_it(monkeypatch):
    async def coll(owner, repo):
        return dict(_COLL) if f"{owner}/{repo}".lower() == "acme/skills" else None
    monkeypatch.setattr(psr, "_skill_collection_data", coll)
    repo_row = _row("github", "acme/skills", 90)
    skill_row = _row("openclaw", "acme/skills", 64)
    rows = [repo_row, skill_row, _row("github", "solo/skill", 75),
            _row("openclaw", "solo/skill", 70), _row("openclaw", "only/skill", 50)]
    out = await scr._repo_leads_skill_collections(rows)
    acme = [r for r in out if (r.full_name or "").lower() == "acme/skills"]
    assert len(acme) == 1 and acme[0].surface == "github"
    # The repo's own stored answer leads, untouched.
    assert acme[0].trust_score == 90 and acme[0].decision == "safe"
    assert acme[0].page_path == "/check/acme/skills"
    sa = acme[0].skill_answer
    assert sa is not None and sa.decision == "do_not_connect" and sa.trust_score == 30
    assert sa.page_path == "/check/skill/acme/skills"
    # Not a collection: both rows stay; a skill with no repo row stays.
    assert sum(1 for r in out if r.full_name == "solo/skill") == 2
    assert any(r.full_name == "only/skill" for r in out)
    assert all(r.skill_answer is None for r in out if r.full_name != "acme/skills")
    # Cached rows are not mutated.
    assert repo_row.skill_answer is None and skill_row.trust_score == 64


@pytest.mark.asyncio
async def test_browse_view_serializes_the_skill_answer(monkeypatch):
    async def coll(owner, repo):
        return dict(_COLL)
    monkeypatch.setattr(psr, "_skill_collection_data", coll)
    out = await scr._repo_leads_skill_collections(
        [_row("github", "acme/skills", 90), _row("openclaw", "acme/skills", 64)])
    dumped = scr.as_catalog_row(scr._compact(out[0])).model_dump()
    assert dumped["skill_answer"] == {"decision": "do_not_connect", "trust_score": 30,
                                      "page_path": "/check/skill/acme/skills"}


# --- the web pages (static checks on the source) -----------------------------------

CHECK = (ROOT / "web/src/rebrand/pages/Check.tsx").read_text()
BROWSE = (ROOT / "web/src/rebrand/pages/Browse.tsx").read_text()


def _fn(name: str) -> str:
    """The source of one top-level function in Check.tsx."""
    i = CHECK.index(f"function {name}(")
    j = CHECK.find("\nfunction ", i + 10)
    return CHECK[i:j if j > 0 else len(CHECK)]


def test_repo_page_no_longer_redirects_to_the_skill_page():
    body = _fn("Result")
    assert "Navigate" not in body
    assert "<SkillAnswerLine" in body
    assert "fetchSkillCollectionLead" not in CHECK


def test_repo_page_second_line_links_the_skill_page():
    i = CHECK.index("function SkillAnswerLine(")
    body = CHECK[i:CHECK.index("\n}\n", i)]
    assert "Its skill: " in body
    assert "/rebrand/check/skill/${owner}/${repo}" in body
    assert "decisionPhrase(collection.decision).phrase" in body


def test_skill_page_keeps_its_own_answer_and_no_repo_badge():
    body = _fn("SkillResult")
    assert "fetchSkillScan(owner, repo" in body
    assert "repoBadgeAssets" not in body  # the repo badge shows the repo's answer
    assert "/og-image`" not in body  # nor the repo's share image
    assert "skillOgImage(" in body


def test_browse_card_shows_the_skill_answer_line():
    assert "row.skill_answer" in BROWSE
    assert "Its skill:" in BROWSE

