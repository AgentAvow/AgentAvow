"""Server-rendered tool pages for crawlers (src/api/tool_pages_router.py).

SEO audit 2026-12-04 fix 1, with the owner's decisions of the same day: pages come from
the STORED result (never a scan), unknown tools 404, stale rows carry noindex, Do not
connect pages show their located findings, the scan date and a maintainer re-check
link, and a repo page leads over its skill's answer.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.orm import undefer

from src.api import tool_pages_router as tp
from src.database import get_db
from src.main import app
from src.models import CommunityScan, DncReview

RECENT = datetime(2026, 11, 20, 12, 0, tzinfo=timezone.utc)
OLD = datetime(2026, 9, 1, tzinfo=timezone.utc)


@pytest_asyncio.fixture
async def client(db):
    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    tp.reset_index_cache()
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac
    app.dependency_overrides.clear()
    tp.reset_index_cache()


_REAL_CACHED_SCAN_DATA = None


@pytest.fixture(autouse=True)
def _no_corpus(monkeypatch):
    """No launch corpus unless a test sets one, no Redis scan cache fallback (a test
    that wants the cache calls ``_real_cache``), and every scanner raises: no page path
    may ever start a scan."""
    global _REAL_CACHED_SCAN_DATA
    from src.scanner import scan as scanner
    from src.scanner.behavioral import trigger
    if _REAL_CACHED_SCAN_DATA is None:
        _REAL_CACHED_SCAN_DATA = trigger.cached_scan_data
    monkeypatch.setattr("src.api.scan_catalog_router._get_catalog",
                        lambda: {"rows": [], "static_by_key": {}})

    async def _none(*a, **k):
        return None
    monkeypatch.setattr(trigger, "cached_scan_data", _none)

    async def _no_scan(*a, **k):
        raise AssertionError("a tool page started a scan")
    for fn in ("scan_repo", "scan_package", "scan_mcp", "scan_skill"):
        monkeypatch.setattr(scanner, fn, _no_scan)
    monkeypatch.setattr("src.api.public_scan_router.public_scan", _no_scan)


def _real_cache(monkeypatch):
    from src.scanner.behavioral import trigger
    monkeypatch.setattr(trigger, "cached_scan_data", _REAL_CACHED_SCAN_DATA)


def _snapshot(items=None, desc="Browser automation for agents.") -> dict:
    return {"tool_description": desc, "items": items or [], "files_scanned": 120,
            "is_mcp_server": True}


CRIT = {"category": "code_execution", "name": "Shell command built from tool input",
        "severity": "critical", "file_path": "src/server.ts", "line_number": 42,
        "shipped": True, "kind": "defect"}


def _row(surface="github", owner="acme", repo="tool", *, score=92, decision="safe",
         reason="no blocking findings", when=RECENT, findings=0, critical=0, high=0,
         snapshot=None, adoption=None, grade=None) -> CommunityScan:
    if surface in tp._PKG_SURFACES:
        full = f"{surface}:{repo}"
    elif surface == "mcp":
        full = repo
    else:
        full = f"{owner}/{repo}"
    return CommunityScan(
        surface=surface, owner=owner, repo=repo, full_name=full, trust_score=score,
        decision=decision, decision_reason=reason, critical=critical, high=high,
        findings_count=findings, page_snapshot=snapshot, adoption_count=adoption,
        adoption_unit="stars" if adoption else None, grade=grade,
        first_scanned_at=when, last_scanned_at=when,
    )


async def _add(db, *rows):
    for r in rows:
        db.add(r)
    await db.flush()


def _ld(text: str) -> dict:
    m = re.search(r'<script type="application/ld\+json">(.*?)</script>', text, re.S)
    assert m
    return json.loads(m.group(1))


# ── pages ───────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_safe_repo_page_is_indexable_with_title_answer_date_and_attestation(client, db):
    await _add(db, _row(snapshot=_snapshot(), adoption=5000))
    r = await client.get("/api/v1/toolpages/repo/acme/tool")
    assert r.status_code == 200
    t = r.text
    assert "<title>Is acme/tool safe? Safe to connect, 92/100 · AgentAvow</title>" in t
    assert "<h1>Is acme/tool safe?</h1>" in t
    assert "no blocking findings" in t
    assert "As of November 20, 2026" in t
    assert 'href="/api/v1/public/scan/acme/tool/verdict.json"' in t
    assert '<link rel="canonical" href="https://agentavow.com/check/acme/tool">' in t
    assert 'property="og:image" content="https://agentavow.com/api/v1/public/scan/acme/tool/og-image"' in t
    assert "noindex" not in t and "x-robots-tag" not in r.headers
    assert "Maintainer?" in t and "/tools?coord=acme%2Ftool" in t
    assert "No findings in what we read." in t


@pytest.mark.asyncio
async def test_json_ld_is_software_application_with_no_rating(client, db):
    await _add(db, _row(snapshot=_snapshot()))
    t = (await client.get("/api/v1/toolpages/repo/acme/tool")).text
    ld = _ld(t)
    types = [n["@type"] for n in ld["@graph"]]
    assert "SoftwareApplication" in types
    app_node = next(n for n in ld["@graph"] if n["@type"] == "SoftwareApplication")
    assert app_node["dateModified"] == "2026-11-20"
    blob = json.dumps(ld)
    assert "Review" not in blob and "Rating" not in blob and "aggregateRating" not in blob


@pytest.mark.asyncio
async def test_do_not_connect_page_shows_located_findings_and_recheck_link(client, db):
    await _add(db, _row(score=20, decision="do_not_connect",
                        reason="a critical finding in code the tool ships", findings=3,
                        critical=1, snapshot=_snapshot([CRIT])))
    r = await client.get("/api/v1/toolpages/repo/acme/tool")
    assert r.status_code == 200
    t = r.text
    assert "Is acme/tool safe? Do not connect, 20/100" in t
    assert "<code>src/server.ts:42</code>" in t
    assert "As of November 20, 2026" in t
    assert "Request a re-check" in t
    # Indexable only once a person confirmed this answer (review of 12-14).
    assert '<meta name="robots" content="noindex">' in t
    assert "do-not-connect-unconfirmed" in r.headers["x-tool-page-gate"]
    db.add(DncReview(page_key="/check/acme/tool", page_path="/check/acme/tool",
                     surface="github", name="acme/tool", decision_at_review="do_not_connect",
                     reason_at_review="a critical finding in code the tool ships",
                     verdict="confirmed"))
    await db.flush()
    r = await client.get("/api/v1/toolpages/repo/acme/tool")
    assert "noindex" not in r.text and "x-robots-tag" not in r.headers


@pytest.mark.asyncio
async def test_do_not_connect_without_stored_findings_is_noindex(client, db):
    await _add(db, _row(score=20, decision="do_not_connect", reason="x", findings=3,
                        critical=1, snapshot=None))
    r = await client.get("/api/v1/toolpages/repo/acme/tool")
    assert r.status_code == 200
    assert '<meta name="robots" content="noindex">' in r.text
    assert r.headers["x-robots-tag"] == "noindex"
    assert "findings-not-stored" in r.headers["x-tool-page-gate"]


@pytest.mark.asyncio
async def test_row_scanned_before_cutoff_is_noindex(client, db):
    await _add(db, _row(when=OLD, snapshot=_snapshot()))
    r = await client.get("/api/v1/toolpages/repo/acme/tool")
    assert r.status_code == 200
    assert r.headers["x-tool-page-gate"] == "scanned-before-cutoff"
    assert "noindex" in r.text


@pytest.mark.asyncio
async def test_cutoff_is_a_setting(client, db, monkeypatch):
    from src.config import settings
    monkeypatch.setattr(settings, "tool_pages_min_scanned_at", "2026-08-01")
    await _add(db, _row(when=OLD, snapshot=_snapshot()))
    r = await client.get("/api/v1/toolpages/repo/acme/tool")
    assert "x-robots-tag" not in r.headers


@pytest.mark.asyncio
async def test_unknown_tool_is_a_real_404(client):
    r = await client.get("/api/v1/toolpages/repo/nonexistent-owner-zz/nonexistent-repo-zz")
    assert r.status_code == 404
    assert r.headers["x-robots-tag"] == "noindex"
    assert "Couldn" not in r.text


@pytest.mark.asyncio
async def test_launch_corpus_row_is_noindex(client, monkeypatch):
    from src.api.scan_catalog_router import CatalogRow
    row = CatalogRow(surface="github", name="old/thing", full_name="old/thing",
                     trust_score=0, critical=2, high=0)
    monkeypatch.setattr("src.api.scan_catalog_router._get_catalog",
                        lambda: {"rows": [row], "static_by_key": {"/check/old/thing": row}})
    r = await client.get("/api/v1/toolpages/repo/old/thing")
    assert r.status_code == 200
    assert "launch-corpus" in r.headers["x-tool-page-gate"]
    assert "no-scan-date" in r.headers["x-tool-page-gate"]
    assert "launch scan" in r.text


@pytest.mark.asyncio
async def test_pending_sandbox_answer_is_noindex(client, db):
    await _add(db, _row(reason="no blocking findings; sandbox still running",
                        snapshot=_snapshot()))
    r = await client.get("/api/v1/toolpages/repo/acme/tool")
    assert "answer-not-final" in r.headers["x-tool-page-gate"]


@pytest.mark.asyncio
async def test_repo_page_leads_and_links_its_skill_answer(client, db):
    await _add(db,
               _row(snapshot=_snapshot()),
               _row("openclaw", score=10, decision="do_not_connect",
                    reason="a skill runs a downloaded script", findings=1, critical=1,
                    snapshot=_snapshot([{**CRIT, "file_path": "SKILL.md", "line_number": 3}])))
    repo = await client.get("/api/v1/toolpages/repo/acme/tool")
    assert "Safe to connect, 92/100" in repo.text
    # Not a graded multi-skill collection (no cached collection result): no pair line,
    # the same rule the React pages and Browse use (PR #560).
    assert "Its skill" not in repo.text
    assert "x-robots-tag" not in repo.headers
    skill = await client.get("/api/v1/toolpages/skill/acme/tool")
    assert skill.status_code == 200
    assert "repo-page-leads" in skill.headers["x-tool-page-gate"]
    assert "Its repository" not in skill.text


def _collection(monkeypatch, score, decision_items, critical=0, high=0):
    """A cached multi-skill collection result for acme/tool."""
    data = {"trust_score": score,
            "findings": {"critical": critical, "high": high, "medium": 0,
                         "items": decision_items},
            "metadata": {"files_scanned": 40},
            "surface_detail": {"collection": True, "worst_skill": "skills/bad",
                               "skills_total": 2, "skills": [{"path": "skills/bad"}] * 2}}

    async def coll(owner, repo):
        return dict(data) if f"{owner}/{repo}".lower() == "acme/tool" else None
    monkeypatch.setattr("src.api.public_scan_router._skill_collection_data", coll)


_SKILL_CRIT = [{**CRIT, "file_path": "skills/bad/SKILL.md", "line_number": 3}]


@pytest.mark.asyncio
async def test_collection_with_a_worse_skill_leads_the_repo_page(client, db, monkeypatch):
    """Option A (owner 2026-12-04): the worse answer leads, its reason names the skill,
    and the repository's own answer is the second line."""
    _collection(monkeypatch, 10, _SKILL_CRIT, critical=1)
    await _add(db, _row(snapshot=_snapshot()), _row("openclaw", score=10,
                                                    decision="do_not_connect"))
    repo = await client.get("/api/v1/toolpages/repo/acme/tool")
    assert "Do not connect, 10/100" in repo.text
    assert "its skill bad: " in repo.text
    assert "The repository itself: Safe to connect · trust score 92/100" in repo.text
    assert '<a href="/check/skill/acme/tool">See its skills</a>' in repo.text
    assert "Certified" not in re.search(r"<title>(.*?)</title>", repo.text).group(1)
    skill = await client.get("/api/v1/toolpages/skill/acme/tool")
    assert 'Its repository: <a href="/check/acme/tool">' in skill.text


@pytest.mark.asyncio
async def test_collection_no_worse_than_the_repo_keeps_the_repo_lead(client, db,
                                                                     monkeypatch):
    _collection(monkeypatch, 88, [])  # a Safe collection: a tie keeps the repo
    await _add(db, _row(snapshot=_snapshot()))
    repo = await client.get("/api/v1/toolpages/repo/acme/tool")
    assert "Safe to connect, 92/100" in repo.text
    assert ('Its skill: <a href="/check/skill/acme/tool">Safe to connect · '
            "trust score 88/100</a>") in repo.text


@pytest.mark.asyncio
@pytest.mark.parametrize("coll", ["dnc", "review", "safe", None])
async def test_tool_page_and_browse_use_one_rule(client, db, monkeypatch, coll):
    """The crawler page and Browse lead with the same answer and show the second line in
    the same cases (a graded multi-skill collection only)."""
    from src.api import scan_catalog_router as scr
    if coll == "dnc":
        _collection(monkeypatch, 10, _SKILL_CRIT, critical=1)
    elif coll == "review":
        _collection(monkeypatch, 70, [{"severity": "high", "name": "d",
                                       "category": "skill_capability"}], high=1)
    elif coll == "safe":
        _collection(monkeypatch, 88, [])
    else:
        _collection(monkeypatch, 0, [])
        monkeypatch.setattr("src.api.public_scan_router._skill_collection_data",
                            AsyncMock(return_value=None))
    repo_row, skill_row = _row(snapshot=_snapshot()), _row("openclaw", score=10,
                                                           decision="do_not_connect")
    await _add(db, repo_row, skill_row)
    page = await tp.load_page(db, tp.Coord("github", "acme", "tool"))
    rows = await scr._repo_leads_skill_collections([
        scr.CatalogRow(surface="github", name="acme/tool", full_name="acme/tool",
                       trust_score=92, decision="safe", critical=0, high=0),
        scr.CatalogRow(surface="openclaw", name="acme/tool", full_name="acme/tool",
                       trust_score=10, decision="do_not_connect", critical=1, high=0)])
    lead = next(r for r in rows if r.surface == "github")
    assert page.answer.decision == lead.decision
    assert page.score == lead.trust_score
    assert bool(page.sibling_line) == (lead.other_answer is not None)
    if lead.other_answer is not None:
        assert page.sibling.answer.decision == lead.other_answer.decision
        assert page.sibling.score == lead.other_answer.trust_score


@pytest.mark.asyncio
async def test_stored_answer_is_used_and_missing_one_is_decided_like_browse(client, db):
    from src.scanner.verdict import decide
    await _add(db, _row(owner="a", repo="b", score=40, decision=None, reason=None,
                        critical=1, findings=1, snapshot=_snapshot([CRIT])))
    t = (await client.get("/api/v1/toolpages/repo/a/b")).text
    d = decide({"trust_score": 40, "findings": {"critical": 1, "high": 0}})
    from src.trust_tiers import verdict_phrase
    assert f"Is a/b safe? {verdict_phrase(d.decision)}, 40/100" in t


@pytest.mark.asyncio
async def test_package_and_mcp_pages(client, db):
    await _add(db,
               _row("npm", "npm", "@scope/pkg", snapshot=_snapshot()),
               _row("mcp", "mcp", "https://mcp.example.com/mcp", snapshot=_snapshot()))
    pkg = await client.get("/api/v1/toolpages/pkg/npm/@scope/pkg")
    assert pkg.status_code == 200
    assert "Is @scope/pkg (npm) safe? Safe to connect" in pkg.text
    assert 'href="https://agentavow.com/check/pkg/npm/@scope/pkg"' in pkg.text
    assert "/api/v1/public/scan/package/npm/@scope/pkg/verdict.json" in pkg.text
    assert "/api/v1/public/scan/og.png?" in pkg.text
    mcp = await client.get("/api/v1/toolpages/mcp",
                           params={"endpoint": "https://mcp.example.com/mcp"})
    assert mcp.status_code == 200
    assert "Is mcp.example.com/mcp safe? Safe to connect" in mcp.text
    assert "check/mcp?endpoint=https%3A%2F%2Fmcp.example.com%2Fmcp" in mcp.text
    bad = await client.get("/api/v1/toolpages/pkg/nope/x")
    assert bad.status_code == 404


@pytest.mark.asyncio
async def test_page_escapes_stored_text(client, db):
    await _add(db, _row(snapshot=_snapshot(
        [{**CRIT, "name": "<script>alert(1)</script>"}], desc="<img src=x onerror=1>"),
        findings=1, critical=1, score=30, decision="do_not_connect", reason="<b>bad</b>"))
    t = (await client.get("/api/v1/toolpages/repo/acme/tool")).text
    assert "<script>alert" not in t and "<img src=x" not in t and "<b>bad" not in t


# ── sitemap and Browse links ───────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_sitemap_lists_indexable_pages_only(client, db, monkeypatch):
    await _add(db,
               _row(owner="good", repo="one", snapshot=_snapshot(), adoption=10),
               _row(owner="old", repo="one", snapshot=_snapshot(), when=OLD, adoption=99),
               _row(owner="dnc", repo="one", score=5, decision="do_not_connect", reason="r",
                    findings=1, critical=1, snapshot=_snapshot([CRIT]), adoption=50),
               _row(owner="good", repo="skillrepo", snapshot=_snapshot(), adoption=5),
               _row("openclaw", "good", "skillrepo", snapshot=_snapshot(), adoption=500))
    r = await client.get("/api/v1/toolpages/sitemap.xml")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("application/xml")
    locs = re.findall(r"<loc>([^<]+)</loc>", r.text)
    assert "https://agentavow.com/check/good/one" in locs
    assert "https://agentavow.com/check/good/skillrepo" in locs
    assert "https://agentavow.com/check/skill/good/skillrepo" not in locs  # repo leads
    assert "https://agentavow.com/check/old/one" not in locs                # stale
    assert "https://agentavow.com/check/dnc/one" not in locs                # not reviewed
    assert "<lastmod>2026-11-20</lastmod>" in r.text


@pytest.mark.asyncio
async def test_sitemap_lists_do_not_connect_once_a_person_confirmed_it(client, db):
    await _add(db, _row(owner="dnc", repo="one", score=5, decision="do_not_connect",
                        reason="r", findings=1, critical=1, snapshot=_snapshot([CRIT])))
    db.add(DncReview(page_key="/check/dnc/one", page_path="/check/dnc/one", surface="github",
                     name="dnc/one", decision_at_review="do_not_connect",
                     reason_at_review="r", verdict="confirmed"))
    await db.flush()
    r = await client.get("/api/v1/toolpages/sitemap.xml")
    assert "https://agentavow.com/check/dnc/one" in r.text


@pytest.mark.asyncio
async def test_sitemap_size_setting_and_priority_pages_first(client, db, monkeypatch):
    from src.config import settings
    monkeypatch.setattr(settings, "tool_pages_sitemap_size", 2)
    await _add(db,
               _row(owner="a", repo="popular", snapshot=_snapshot(), adoption=10**6),
               _row(owner="b", repo="popular2", snapshot=_snapshot(), adoption=10**5),
               _row(owner="microsoft", repo="playwright-mcp", snapshot=_snapshot(), adoption=1))
    locs = re.findall(r"<loc>([^<]+)</loc>",
                      (await client.get("/api/v1/toolpages/sitemap.xml")).text)
    assert locs == ["https://agentavow.com/check/microsoft/playwright-mcp",
                    "https://agentavow.com/check/a/popular"]


@pytest.mark.asyncio
async def test_browse_link_list_matches_sitemap(client, db):
    await _add(db, _row(owner="good", repo="one", snapshot=_snapshot(), adoption=10))
    r = await client.get("/api/v1/public/scan-catalog/tool-pages")
    assert r.status_code == 200
    assert r.json() == {"pages": [{"path": "/check/good/one", "name": "good/one",
                                   "surface": "github"}]}


@pytest.mark.asyncio
async def test_indexable_page_links_similar_tools(client, db):
    await _add(db, _row(owner="good", repo="one", snapshot=_snapshot(), adoption=10),
               _row(owner="good", repo="two", snapshot=_snapshot(), adoption=5),
               _row(owner="good", repo="three", score=70, decision="review", reason="r",
                    snapshot=_snapshot(), adoption=4))
    t = (await client.get("/api/v1/toolpages/repo/good/one")).text
    assert "<h2>Similar tools</h2>" in t
    assert ('<li><a href="/check/good/two">good/two</a> · '
            '<span class="safe">Safe to connect</span></li>') in t
    assert ('<a href="/check/good/three">good/three</a> · '
            '<span class="review">Review before you connect</span>') in t
    assert '<a href="/check/good/one">' not in t


@pytest.mark.asyncio
async def test_noindex_page_links_only_listed_pages(client, db):
    await _add(db, _row(owner="good", repo="one", snapshot=_snapshot(), adoption=10),
               _row(owner="old", repo="stale", when=OLD, snapshot=_snapshot(), adoption=99))
    r = await client.get("/api/v1/toolpages/repo/old/stale")
    assert r.headers["x-robots-tag"] == "noindex"
    assert '<a href="/check/good/one">good/one</a>' in r.text
    assert '<a href="/check/old/stale">' not in r.text


# ── similar tools selection ─────────────────────────────────────────────────────

def _ip(path, surface, kind="", decision="safe"):
    return tp.IndexedPage(path, path.rsplit("/", 1)[-1], surface, decision, RECENT,
                          kind=kind)


def _similar_fixture():
    return [
        _ip("/check/pkg/npm/n1", "npm"), _ip("/check/a/r1", "github", "mcp"),
        _ip("/check/pkg/pypi/p1", "pypi"), _ip("/check/pkg/npm/n2", "npm"),
        _ip("/check/a/r2", "github"), _ip("/check/mcp?endpoint=https%3A//x.dev/mcp", "mcp",
                                          "mcp"),
        _ip("/check/pkg/npm/n3", "npm"), _ip("/check/skill/a/s1", "openclaw"),
        _ip("/check/a/r3", "github", "mcp"), _ip("/check/pkg/pypi/p2", "pypi"),
        _ip("/check/pkg/npm/n4", "npm"), _ip("/check/a/r4", "github"),
    ]


def test_similar_same_surface_first_excludes_self_and_caps_at_five():
    idx = tp.SimilarIndex(_similar_fixture())
    picks = [p.path for p in idx.pick("/check/pkg/npm/n2", "npm")]
    assert len(picks) == 5
    assert "/check/pkg/npm/n2" not in picks
    assert picks[:3] == ["/check/pkg/npm/n1", "/check/pkg/npm/n3", "/check/pkg/npm/n4"]
    assert len(set(picks)) == 5


def test_similar_mcp_server_links_mcp_servers_on_any_surface_then_group():
    idx = tp.SimilarIndex(_similar_fixture())
    picks = [p.path for p in idx.pick("/check/a/r1", "github", "mcp")]
    # MCP servers first, nearest in rank, whatever their surface: the endpoint, then r3.
    assert picks[:2] == ["/check/mcp?endpoint=https%3A//x.dev/mcp", "/check/a/r3"]
    assert set(picks[2:5]) == {"/check/a/r2", "/check/skill/a/s1", "/check/a/r4"}


def test_similar_mcp_package_links_mcp_repos_and_endpoints():
    pages = [*_similar_fixture(), _ip("/check/pkg/npm/m1", "npm", "mcp")]
    idx = tp.SimilarIndex(pages)
    picks = [p.path for p in idx.pick("/check/pkg/npm/m1", "npm", "mcp")]
    mcp = {"/check/a/r1", "/check/a/r3", "/check/mcp?endpoint=https%3A//x.dev/mcp"}
    assert set(picks[:3]) == mcp
    # Then npm packages (its own group), never itself.
    assert set(picks[3:5]) <= {"/check/pkg/npm/n1", "/check/pkg/npm/n2",
                               "/check/pkg/npm/n3", "/check/pkg/npm/n4"}
    assert "/check/pkg/npm/m1" not in picks
    # A page that isn't an MCP server keeps its own group and kind first.
    plain = [p.path for p in idx.pick("/check/pkg/npm/n2", "npm")]
    assert all(p.startswith("/check/pkg/npm/") for p in plain[:4])


def test_similar_only_listed_pages_and_deterministic():
    pages = _similar_fixture()
    listed = {p.path for p in pages}
    idx = tp.SimilarIndex(pages)
    a = idx.pick("/check/unlisted/tool", "github")
    b = tp.SimilarIndex(_similar_fixture()).pick("/check/unlisted/tool", "github")
    assert [p.path for p in a] == [p.path for p in b]
    assert a and all(p.path in listed for p in a)
    assert [p.path for p in a][:4] and all(
        tp.similar_group(p.surface) == "repo" for p in a[:4])


def test_similar_excludes_twin_and_handles_empty_and_small_lists():
    assert tp.SimilarIndex([]).pick("/check/a/b", "github") == []
    one = tp.SimilarIndex([_ip("/check/a/r1", "github")])
    assert one.pick("/check/a/r1", "github") == []
    idx = tp.SimilarIndex(_similar_fixture())
    picks = [p.path for p in idx.pick("/check/a/s1", "github",
                                      exclude=("/check/skill/a/s1",))]
    assert "/check/skill/a/s1" not in picks
    assert tp.IndexBuild([], 1, RECENT, 0.0, 0.0).similar.pick("/x", "npm") == []


def test_similar_html_names_and_phrases():
    page = tp.ToolPage(coord=tp.Coord("npm", "npm", "n2"), source="live", score=90,
                       answer=None, scanned_at=RECENT)
    html_out = tp._similar_html(page, [_ip("/check/pkg/npm/n2", "npm"),
                                       _ip("/check/pkg/npm/n9", "npm", decision="do_not_connect")])
    assert '<a href="/check/pkg/npm/n2">' not in html_out
    assert ('<a href="/check/pkg/npm/n9">n9</a> · '
            '<span class="do_not_connect">Do not connect</span>') in html_out
    assert tp._similar_html(page, []) == ""


# ── sitemap lastmod ─────────────────────────────────────────────────────────────

async def _capture(db, data):
    from src.api.public_scan_router import _capture_community_scan
    await _capture_community_scan("lm", "tool", data, db)


async def _lm_row(db):
    return (await db.execute(select(CommunityScan).where(CommunityScan.owner == "lm"))
            ).scalar_one()


def _lm_data(score=92, critical=0):
    return {"trust_score": score,
            "findings": {"critical": critical, "high": 0, "total": critical,
                         "items": [CRIT] if critical else []},
            "metadata": {"files_scanned": 3}}


async def _age_row(db, changed, scanned):
    from sqlalchemy import update
    await db.execute(update(CommunityScan).where(CommunityScan.owner == "lm")
                     .values(answer_changed_at=changed, last_scanned_at=scanned))
    await db.flush()
    db.expire_all()


@pytest.mark.asyncio
async def test_capture_sets_answer_changed_at_on_a_new_row(db):
    await _capture(db, _lm_data())
    row = await _lm_row(db)
    assert row.answer_changed_at is not None


@pytest.mark.asyncio
async def test_rescan_with_the_same_answer_keeps_answer_changed_at(db):
    await _capture(db, _lm_data())
    await _age_row(db, OLD, RECENT)
    await _capture(db, _lm_data())
    row = await _lm_row(db)
    assert row.answer_changed_at == OLD
    assert row.scan_count == 2


@pytest.mark.asyncio
async def test_rescan_with_a_new_score_or_answer_moves_answer_changed_at(db):
    await _capture(db, _lm_data())
    await _age_row(db, OLD, OLD)
    await _capture(db, _lm_data(score=20, critical=1))
    row = await _lm_row(db)
    assert row.answer_changed_at != OLD and row.answer_changed_at > OLD


@pytest.mark.asyncio
async def test_rescan_with_a_new_reason_only_moves_answer_changed_at(db):
    await _capture(db, _lm_data())
    from sqlalchemy import update
    await db.execute(update(CommunityScan).where(CommunityScan.owner == "lm")
                     .values(decision_reason="an older wording", answer_changed_at=OLD,
                             last_scanned_at=OLD))
    await db.flush()
    db.expire_all()
    await _capture(db, _lm_data())
    assert (await _lm_row(db)).answer_changed_at > OLD


@pytest.mark.asyncio
async def test_pre_migration_row_keeps_its_previous_scan_time_when_unchanged(db):
    await _capture(db, _lm_data())
    await _age_row(db, None, OLD)
    await _capture(db, _lm_data())
    assert (await _lm_row(db)).answer_changed_at == OLD


@pytest.mark.asyncio
async def test_sitemap_lastmod_reads_answer_changed_at(client, db):
    row = _row(owner="lm", repo="one", snapshot=_snapshot(), adoption=10)
    row.answer_changed_at = datetime(2026, 11, 2, tzinfo=timezone.utc)
    await _add(db, row)
    t = (await client.get("/api/v1/toolpages/sitemap.xml")).text
    assert "<loc>https://agentavow.com/check/lm/one</loc><lastmod>2026-11-02</lastmod>" in t


@pytest.mark.asyncio
async def test_sitemap_lastmod_falls_back_to_scan_date_and_shows_a_redecide(client, db):
    null_row = _row(owner="lm", repo="null", snapshot=_snapshot(), adoption=10)
    # A re-decide script moved the answer after the last scan: lastmod shows it.
    redecided = _row(owner="lm", repo="redecided", snapshot=_snapshot(), adoption=9)
    redecided.answer_changed_at = RECENT + timedelta(days=5)
    await _add(db, null_row, redecided)
    t = (await client.get("/api/v1/toolpages/sitemap.xml")).text
    assert "<loc>https://agentavow.com/check/lm/null</loc><lastmod>2026-11-20</lastmod>" in t
    assert ("<loc>https://agentavow.com/check/lm/redecided</loc>"
            "<lastmod>2026-11-25</lastmod>") in t


def test_lastmod_helper():
    now = RECENT + timedelta(days=10)
    assert tp._lastmod(None, RECENT, now) == RECENT
    assert tp._lastmod(OLD, RECENT, now) == OLD
    later = RECENT + timedelta(days=2)
    assert tp._lastmod(later, RECENT, now) == later            # a re-decide after the scan
    assert tp._lastmod(now + timedelta(days=1), RECENT, now) == now  # never in the future
    assert tp._lastmod(OLD.replace(tzinfo=None), RECENT, now) == OLD
    assert tp._lastmod(datetime(2999, 1, 1, tzinfo=timezone.utc), RECENT) <= \
        datetime.now(timezone.utc)


@pytest.mark.asyncio
async def test_failed_rescan_with_no_score_keeps_answer_changed_at(db):
    await _capture(db, _lm_data())
    await _age_row(db, OLD, RECENT)
    await _capture(db, {"trust_score": None, "findings": {}, "metadata": {}})
    row = await _lm_row(db)
    assert row.trust_score is None
    assert row.answer_changed_at == OLD


def test_migration_t51_adds_and_drops_the_column(monkeypatch):
    import importlib.util
    path = (Path(__file__).resolve().parent.parent / "migrations" / "versions"
            / "t51_answer_changed_at.py")
    spec = importlib.util.spec_from_file_location("t51_answer_changed_at", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.revision == "t51"
    calls = []
    monkeypatch.setattr(mod.op, "add_column",
                        lambda table, col: calls.append(("add", table, col.name,
                                                         col.nullable)), raising=False)
    monkeypatch.setattr(mod.op, "drop_column",
                        lambda table, col: calls.append(("drop", table, col)), raising=False)
    mod.upgrade()
    mod.downgrade()
    assert calls == [("add", "community_scans", "answer_changed_at", True),
                     ("drop", "community_scans", "answer_changed_at")]


# ── stored snapshot ──────────────────────────────────────────────────────────────

def test_page_snapshot_keeps_locations_and_drops_everything_else():
    from src.api.public_scan_router import page_snapshot
    items = [{**CRIT, "snippet": "rm -rf /", "remediation": "x"} for _ in range(12)]
    snap = page_snapshot({"tool_description": "d", "findings": {"items": items},
                          "metadata": {"files_scanned": 7, "is_mcp_server": True}})
    assert len(snap["items"]) == tp.TOP_FINDINGS
    assert snap["items"][0] == {k: CRIT[k] for k in CRIT}
    assert "snippet" not in json.dumps(snap)
    assert snap["files_scanned"] == 7 and snap["tool_description"] == "d"
    assert page_snapshot("nope") is None
    assert page_snapshot({})["items"] == []


@pytest.mark.asyncio
async def test_capture_stores_page_snapshot(db):
    from sqlalchemy import select

    from src.api.public_scan_router import _capture_community_scan
    data = {"trust_score": 30, "findings": {"critical": 1, "high": 0, "total": 1,
                                            "items": [CRIT]},
            "metadata": {"files_scanned": 3}, "tool_description": "A tool."}
    await _capture_community_scan("cap", "tool", data, db)
    row = (await db.execute(select(CommunityScan).options(undefer(CommunityScan.page_snapshot))
                           .where(CommunityScan.owner == "cap"))).scalar_one()
    assert row.page_snapshot["items"][0]["file_path"] == "src/server.ts"
    assert row.page_snapshot["tool_description"] == "A tool."


def test_gate_rules_are_the_owner_rules():
    page = tp.ToolPage(coord=tp.Coord("github", "a", "b"), source="live", score=90,
                       answer=tp.Answer("safe", "ok", True),
                       scanned_at=RECENT, findings_count=0, snapshot=_snapshot())
    assert tp.gate(page) == []
    page.scanned_at = None
    assert tp.gate(page) == ["no-scan-date"]
    page.scanned_at = tp.min_scanned_at() - timedelta(seconds=1)
    assert tp.gate(page) == ["scanned-before-cutoff"]
    page.scanned_at, page.source = RECENT, "launch"
    assert tp.gate(page) == ["launch-corpus"]


# ── review fixes (2026-12-04) ─────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_browse_query_does_not_load_page_snapshot(db):
    """Browse reads every community row each minute; the snapshot column is deferred."""
    from sqlalchemy import event

    from src.api.scan_catalog_router import _fetch_community_rows
    await _add(db, _row(snapshot=_snapshot([CRIT])))
    seen: list[str] = []

    def _log(conn, cursor, statement, *a):
        if "community_scans" in statement:
            seen.append(statement)
    engine = db.bind.sync_engine if hasattr(db.bind, "sync_engine") else db.bind.engine.sync_engine
    event.listen(engine, "before_cursor_execute", _log)
    try:
        rows = await _fetch_community_rows(db)
    finally:
        event.remove(engine, "before_cursor_execute", _log)
    assert rows and seen
    assert not [q for q in seen if "page_snapshot" in q]


@pytest.mark.asyncio
async def test_url_casing_serves_the_rows_canonical(client, db):
    await _add(db, _row(owner="Acme", repo="Tool", snapshot=_snapshot()))
    for path in ("/api/v1/toolpages/repo/acme/tool", "/api/v1/toolpages/repo/ACME/TOOL"):
        r = await client.get(path)
        assert r.status_code == 200
        assert '<link rel="canonical" href="https://agentavow.com/check/Acme/Tool">' in r.text
        assert "Is Acme/Tool safe?" in r.text


@pytest.mark.asyncio
async def test_package_without_cached_sandbox_state_is_noindex(client, db):
    await _add(db, _row("npm", "npm", "nocache-pkg", snapshot=_snapshot()))
    r = await client.get("/api/v1/toolpages/pkg/npm/nocache-pkg")
    assert r.status_code == 200
    assert "sandbox-state-unknown" in r.headers["x-tool-page-gate"]


@pytest.mark.asyncio
async def test_package_page_answer_matches_the_api(client, db, monkeypatch):
    """The stored row says Safe, but the cached scan (what the API and React read)
    has a shipped critical: the page shows the API's answer, not the stale row's."""
    from src.api.public_scan_router import _set_cached
    _real_cache(monkeypatch)
    name = "tp-answer-parity-pkg"
    from src.api.public_scan_router import _scan_result_to_dict
    from src.scanner.scan import Finding, ScanResult
    result = ScanResult(repo=name, stars=0, description="d", framework="",
                        files_scanned=50, trust_score=92, findings=[Finding(
                            category="code_execution", name="Shell command built from input",
                            severity="critical", file_path="index.js", line_number=7,
                            snippet="")])
    data = _scan_result_to_dict(result)
    await _set_cached("npm", name, data)
    await _add(db, _row("npm", "npm", name, snapshot=_snapshot([CRIT]), findings=1))
    api = await client.get(f"/api/v1/public/scan/package/npm/{name}")
    assert api.status_code == 200, api.text
    api_decision = api.json()["decision"]
    assert api_decision != "safe"  # the stored row says safe; the page must follow the API
    page = await client.get(f"/api/v1/toolpages/pkg/npm/{name}")
    from src.trust_tiers import verdict_phrase
    assert f'class="answer {api_decision}"' in page.text
    assert verdict_phrase(api_decision) in page.text
    assert "sandbox-state-unknown" not in page.headers.get("x-tool-page-gate", "")


@pytest.mark.asyncio
async def test_package_with_sandbox_still_running_is_noindex(client, db, monkeypatch):
    async def _cached(*a, **k):
        return {"trust_score": 92, "findings": {"items": []},
                "metadata": {"files_scanned": 50}}

    async def _pending(*a, **k):
        return {"pending": True, "state": "running"}
    monkeypatch.setattr("src.scanner.behavioral.trigger.cached_scan_data", _cached)
    monkeypatch.setattr("src.api.public_scan_router._behavioral_peek", _pending)
    await _add(db, _row("pypi", "pypi", "slowpkg", snapshot=_snapshot()))
    r = await client.get("/api/v1/toolpages/pkg/pypi/slowpkg")
    assert "answer-not-final" in r.headers["x-tool-page-gate"]


@pytest.mark.asyncio
async def test_mcp_page_never_resolves_the_endpoint(client, db, monkeypatch):
    import socket

    def _boom(*a, **k):
        raise AssertionError("DNS lookup on a crawl")
    await _add(db, _row("mcp", "mcp", "https://mcp.example.com/mcp", snapshot=_snapshot()))
    monkeypatch.setattr(socket, "getaddrinfo", _boom)
    r = await client.get("/api/v1/toolpages/mcp", params={"endpoint": "https://mcp.example.com/mcp"})
    assert r.status_code == 200
    for bad in ("http://mcp.example.com/mcp", "not a url",
                "https://mcp.example.com/0123456789abcdef0123456789abcdef"):
        assert (await client.get("/api/v1/toolpages/mcp", params={"endpoint": bad})).status_code == 404


@pytest.mark.asyncio
async def test_scanned_tool_with_no_row_is_shown_from_cache_with_noindex(client, monkeypatch):
    async def _cached(surface, owner, repo, **k):
        if surface == "openclaw" and (owner, repo) == ("live", "skill"):
            return {"trust_score": 88, "findings": {"items": [], "total": 0},
                    "metadata": {"files_scanned": 4}, "scanned_at": RECENT.isoformat()}
        return None
    monkeypatch.setattr("src.scanner.behavioral.trigger.cached_scan_data", _cached)
    r = await client.get("/api/v1/toolpages/skill/live/skill")
    assert r.status_code == 200
    assert "no-stored-row" in r.headers["x-tool-page-gate"]
    assert "Trust score 88/100" in r.text
    assert (await client.get("/api/v1/toolpages/skill/none/here")).status_code == 404


def _scan_dict(name: str, *, score: int = 50, findings: list | None = None) -> dict:
    from src.api.public_scan_router import _scan_result_to_dict
    from src.scanner.scan import Finding, ScanResult
    fs = [Finding(category="code_execution", name="Shell command built from input",
                  severity="critical", file_path="src/server.ts", line_number=42, snippet="")
          ] if findings is None else findings
    return _scan_result_to_dict(ScanResult(repo=name, stars=0, description="d", framework="",
                                           files_scanned=50, trust_score=score, findings=fs))


@pytest.mark.asyncio
async def test_backfill_script_fills_snapshots_from_the_cache(db, monkeypatch):
    """The real flow: the scan is cached, then captured (the row is written just after
    the scan time it caches); a pre-t35 row has no snapshot yet."""
    import contextlib
    import importlib.util

    from sqlalchemy import update

    from src.api.public_scan_router import _capture_community_scan, _set_cached
    spec = importlib.util.spec_from_file_location(
        "backfill_page_snapshots", Path(__file__).resolve().parents[1]
        / "scripts" / "backfill_page_snapshots.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    _real_cache(monkeypatch)

    hit = _scan_dict("bf-hit")
    await _set_cached("bfown", "bf-hit", hit)
    await _capture_community_scan("bfown", "bf-hit", hit, db)
    # In production the row's now() lands a few ms AFTER the scan time it caches; the
    # test transaction's now() is its start, so set the real ordering explicitly.
    scanned = datetime.fromisoformat(hit["scanned_at"].replace("Z", "+00:00"))
    await db.execute(update(CommunityScan).where(CommunityScan.repo == "bf-hit")
                     .values(last_scanned_at=scanned + timedelta(milliseconds=40)))
    old = {**_scan_dict("bf-old"), "scanned_at": OLD.isoformat()}
    await _set_cached("bfown", "bf-old", old)
    await _add(db, _row(owner="bfown", repo="bf-old"), _row(owner="bfown", repo="bf-miss"))
    await db.execute(update(CommunityScan).where(CommunityScan.owner == "bfown")
                     .values(page_snapshot=None))
    await db.flush()

    @contextlib.asynccontextmanager
    async def _factory():
        yield db

    dry = await mod.backfill(_factory, dry_run=True, limit=None)
    assert (dry["seen"], dry["filled"], dry["no_cache"], dry["stale"]) == (3, 1, 1, 1)
    q = (select(CommunityScan).options(undefer(CommunityScan.page_snapshot))
         .where(CommunityScan.repo == "bf-hit"))
    row = await db.scalar(q)
    assert row.page_snapshot is None
    await mod.backfill(_factory, dry_run=False, limit=None)
    await db.refresh(row, ["page_snapshot"])
    assert row.page_snapshot["items"][0]["file_path"] == "src/server.ts"


@pytest.mark.asyncio
async def test_newer_cached_scan_supplies_findings_counts_and_date_too(client, db, monkeypatch):
    """A cached re-scan newer than the row: answer, score, findings, counts and the
    "As of" date all come from it, never half from the older row."""
    newer = {**_scan_dict("mix", score=95, findings=[]),
             "scanned_at": (RECENT + timedelta(days=1)).isoformat()}

    async def _cached(*a, **k):
        return newer
    monkeypatch.setattr("src.scanner.behavioral.trigger.cached_scan_data", _cached)
    await _add(db, _row(owner="mix", repo="tool", score=20, decision="do_not_connect",
                        reason="r", findings=3, critical=1, snapshot=_snapshot([CRIT])))
    t = (await client.get("/api/v1/toolpages/repo/mix/tool")).text
    assert "Trust score 95/100" in t
    assert "As of November 21, 2026" in t and "November 20" not in t
    assert "src/server.ts" not in t and "No findings in what we read." in t
    assert "1 critical" not in t


@pytest.mark.asyncio
async def test_same_scan_in_cache_keeps_the_rows_date(client, db, monkeypatch):
    same = {**_scan_dict("same"), "scanned_at": (RECENT - timedelta(seconds=1)).isoformat()}

    async def _cached(*a, **k):
        return same
    monkeypatch.setattr("src.scanner.behavioral.trigger.cached_scan_data", _cached)
    await _add(db, _row(owner="same", repo="tool", findings=1, critical=1,
                        snapshot=_snapshot([CRIT])))
    t = (await client.get("/api/v1/toolpages/repo/same/tool")).text
    assert "As of November 20, 2026" in t and "src/server.ts:42" in t


def test_migration_sets_a_lock_timeout():
    text = (Path(__file__).resolve().parents[1] / "migrations" / "versions"
            / "t35_add_community_scan_page_snapshot.py").read_text()
    up = text.split("def upgrade", 1)[1].split("def downgrade", 1)[0]
    assert up.index("SET lock_timeout") < up.index("add_column")


# ── a pinned package version (?version=) ──────────────────────────────────────────

def _og(text: str, prop: str) -> str:
    m = re.search(rf'<meta (?:property|name)="{re.escape(prop)}" content="([^"]*)"', text)
    assert m, prop
    return m.group(1)


@pytest.mark.asyncio
async def test_pinned_version_page_shows_that_versions_answer(client, db, monkeypatch):
    """The latest release reads Review 82; 1.0.15 was cached with a shipped critical.
    The crawler page and its link preview for ?version=1.0.15 show 1.0.15's answer, the
    one the API signs for the same pin, never the latest's."""
    from src.api.public_scan_router import _set_cached
    from src.trust_tiers import verdict_phrase
    _real_cache(monkeypatch)
    name = "tp-pinned-version-pkg"
    await _set_cached("npm", name, _scan_dict(name, score=82, findings=[]))
    await _set_cached("npm", f"{name}@1.0.15", _scan_dict(name, score=45))
    await _add(db, _row("npm", "npm", name, score=82, decision="review",
                        reason="one medium finding", snapshot=_snapshot()))

    api = await client.get(f"/api/v1/public/scan/package/npm/{name}",
                           params={"version": "1.0.15"})
    assert api.status_code == 200, api.text
    want_decision, want_score = api.json()["decision"], api.json()["trust_score"]
    assert want_decision == "do_not_connect"

    r = await client.get(f"/api/v1/toolpages/pkg/npm/{name}", params={"version": "1.0.15"})
    assert r.status_code == 200
    title = _og(r.text, "og:title")
    assert f"{name}@1.0.15" in title
    assert verdict_phrase(want_decision) in title and f"{want_score}/100" in title
    assert "82/100" not in r.text
    assert _og(r.text, "twitter:title") == title
    assert f'class="answer {want_decision}"' in r.text
    assert "decision=do_not_connect" in _og(r.text, "og:image").replace("&amp;", "&")
    # Every pinned page is noindex, cached answer or not.
    assert r.headers["x-robots-tag"] == "noindex"
    assert "pinned-version" in r.headers["x-tool-page-gate"]
    assert '<meta name="robots" content="noindex">' in r.text
    # Canonical stays on the tool's page; the shared link is the pinned one.
    assert f'<link rel="canonical" href="{tp.SITE}/check/pkg/npm/{name}">' in r.text
    assert _og(r.text, "og:url") == f"{tp.SITE}/check/pkg/npm/{name}?version=1.0.15"
    assert "version=1.0.15" in r.text.split("Get the signed attestation")[0][-300:]

    latest = await client.get(f"/api/v1/toolpages/pkg/npm/{name}")
    assert "82/100" in _og(latest.text, "og:title")
    blank = await client.get(f"/api/v1/toolpages/pkg/npm/{name}", params={"version": " "})
    assert _og(blank.text, "og:title") == _og(latest.text, "og:title")


@pytest.mark.asyncio
async def test_pinned_version_with_no_cached_scan_claims_no_answer(client, db, monkeypatch):
    _real_cache(monkeypatch)

    async def _no_run(*a, **k):
        raise AssertionError("a pinned tool page started a scan or sandbox run")

    def _no_schedule(*a, **k):
        raise AssertionError("a pinned tool page queued a scan")
    monkeypatch.setattr("src.scanner.scan.scan_package", _no_run)
    for fn in ("_behavioral_block", "_start_behavioral_payload"):
        monkeypatch.setattr(f"src.api.public_scan_router.{fn}", _no_run)
    monkeypatch.setattr("src.api.public_scan_router._schedule_package_refresh", _no_schedule)
    monkeypatch.setattr("src.scanner.behavioral.trigger.enqueue_behavioral", _no_run)
    name = "tp-pinned-uncached-pkg"
    await _add(db, _row("npm", "npm", name, score=82, decision="review",
                        snapshot=_snapshot()))
    r = await client.get(f"/api/v1/toolpages/pkg/npm/{name}", params={"version": "9.9.9"})
    assert r.status_code == 200
    assert _og(r.text, "og:title") == f"Is {name}@9.9.9 (npm) safe? · AgentAvow"
    assert "82/100" not in r.text
    assert 'class="answer' not in r.text
    assert "no stored answer for version 9.9.9" in r.text
    assert "no-answer" in r.headers["x-tool-page-gate"]
    assert "pinned-version" in r.headers["x-tool-page-gate"]
    assert '"dateModified"' not in r.text  # never the latest release's date
    # An unknown tool is still a 404, pinned or not.
    none = await client.get("/api/v1/toolpages/pkg/npm/tp-nobody-pkg",
                            params={"version": "1.0.0"})
    assert none.status_code == 404


@pytest.mark.asyncio
async def test_pinned_version_cached_with_no_row_is_shown_noindex(client, monkeypatch):
    from src.api.public_scan_router import _set_cached
    _real_cache(monkeypatch)
    name = "tp-pinned-only-pkg"
    await _set_cached("npm", f"{name}@2.0.0", _scan_dict(name, score=45))
    r = await client.get(f"/api/v1/toolpages/pkg/npm/{name}", params={"version": "2.0.0"})
    assert r.status_code == 200
    assert "45/100" in _og(r.text, "og:title")
    assert "no-stored-row" in r.headers["x-tool-page-gate"]


@pytest.mark.parametrize("v", ["1.0.0", "2.0.0rc1", "1.0.0-beta.1+build.5", "1!2.0",
                               "v3", "latest", "sha256:" + "a" * 64, "1.2.3_post~x"])
def test_valid_versions(v):
    assert tp.valid_version(v)


@pytest.mark.parametrize("v", ["", "a" * 101, "../etc", "1.0 0", "1.0.0<script>",
                               "-1.0", '1"x', "1/2", "1..2"])
def test_invalid_versions(v):
    assert not tp.valid_version(v)


@pytest.mark.asyncio
async def test_invalid_version_is_a_404_not_the_latest_answer(client, db):
    await _add(db, _row("npm", "npm", "tp-badver-pkg", score=82, decision="review",
                        snapshot=_snapshot()))
    for bad in ("1.0.0<script>", "x" * 300, "../../x"):
        r = await client.get("/api/v1/toolpages/pkg/npm/tp-badver-pkg", params={"version": bad})
        assert r.status_code == 404
        assert "82/100" not in r.text


@pytest.mark.asyncio
async def test_scoped_npm_pin_reads_that_versions_cache(client, db, monkeypatch):
    from src.api.public_scan_router import _set_cached
    _real_cache(monkeypatch)
    name = "@tp-scope/pinned-pkg"
    await _set_cached("npm", f"{name}@3.1.0", _scan_dict(name, score=45))
    await _add(db, _row("npm", "npm", name, score=82, decision="review",
                        snapshot=_snapshot()))
    r = await client.get(f"/api/v1/toolpages/pkg/npm/{name}", params={"version": "3.1.0"})
    assert r.status_code == 200
    title = _og(r.text, "og:title")
    assert f"{name}@3.1.0" in title and "45/100" in title
    assert "82/100" not in r.text
    assert _og(r.text, "og:url") == f"{tp.SITE}/check/pkg/npm/{name}?version=3.1.0"


@pytest.mark.asyncio
async def test_pypi_spelling_redirect_keeps_the_version(client, db):
    r = await client.get("/api/v1/toolpages/pkg/pypi/Typing_Extensions",
                         params={"version": "4.12.2"})
    assert r.status_code == 301
    assert r.headers["location"] == "/check/pkg/pypi/typing-extensions?version=4.12.2"


def test_reason_sentence_never_doubles_up_on_a_cut_off_reason():
    assert tp._sentence("no critical or high findings in 31 files") == (
        "no critical or high findings in 31 files.")
    assert tp._sentence("one finding.") == "one finding."
    assert tp._sentence("network calls but al…") == "network calls but al…"



# ── fuller pages: both scores, what it is, before you connect, FAQ (SEO review 12-11) ──

def _page(decision="safe", *, surface="github", owner="acme", repo="tool", score=87,
          reason="no critical or high findings in code it ships", certified=False,
          findings=0, snapshot=None, adoption=None, unit=None, adoption_score=None,
          language=None) -> tp.ToolPage:
    p = tp.ToolPage(coord=tp.Coord(surface, owner, repo), source="live", score=score,
                    answer=tp.Answer(decision, reason, True, certified), scanned_at=RECENT,
                    critical=0, high=0, findings_count=findings, adoption_count=adoption,
                    adoption_unit=unit, adoption_score=adoption_score, language=language,
                    snapshot=snapshot if snapshot is not None else _snapshot())
    p.gate_failures = tp.gate(p)
    return p


def _text(html_text: str) -> str:
    body = html_text[html_text.index("<main"):html_text.index("</main>")]
    return re.sub(r"\s+", " ", __import__("html").unescape(re.sub(r"<[^>]+>", " ", body)))


@pytest.mark.asyncio
async def test_adoption_score_is_labelled_next_to_the_trust_score(client, db):
    row = _row(snapshot=_snapshot(), adoption=40881)
    row.adoption_score = 72
    await _add(db, row)
    t = (await client.get("/api/v1/toolpages/repo/acme/tool")).text
    assert "<li>Trust score 92/100</li><li>Adoption 72/100 (40.9k GitHub stars)</li>" in t
    assert "40,881 stars" not in t
    desc = re.search(r'name="description" content="([^"]*)"', t).group(1)
    assert "Trust score 92/100, adoption 72/100." in desc


def test_adoption_falls_back_to_the_badge_scale_and_says_when_unmeasured():
    from src.api.badge_avow import adoption_pct_from_count
    p = _page(surface="npm", owner="npm", repo="pkg", adoption=1_792_293,
              unit="downloads/wk")
    pct = adoption_pct_from_count(1_792_293)
    assert tp._adoption_fact(p) == f"Adoption {pct}/100 (1.8M downloads a week)"
    none = _page()
    assert tp._adoption_fact(none) == "Adoption not measured yet"
    t = _text(tp.render_page(none))
    assert "Adoption not measured yet" in t and "isn't measured yet" in t
    docker = _page(surface="docker", owner="docker", repo="library/nginx", adoption=50,
                   unit="stars", adoption_score=20)
    assert tp._adoption_fact(docker) == "Adoption 20/100 (50 Docker Hub stars)"


def test_title_is_short_with_the_phrase_and_score_and_no_certified():
    p = _page(certified=True)
    assert tp._title(p) == "Is acme/tool safe? Safe to connect, 87/100 · AgentAvow"
    assert "Certified" in tp._description(p)
    real = _page(owner="microsoft", repo="playwright-mcp")
    assert len(tp._title(real)) <= tp.TITLE_MAX
    # A long package name drops the "(npm)" kind before anything else.
    pkg = _page("review", surface="npm", owner="npm", repo="@upstash/context7-mcp", score=68)
    assert tp._title(pkg) == ("Is @upstash/context7-mcp safe? Review before you connect, "
                              "68/100 · AgentAvow")
    short_pkg = _page(surface="npm", owner="npm", repo="zod")
    assert tp._title(short_pkg).startswith("Is zod (npm) safe? Safe to connect, 87/100")


def test_description_keeps_both_scores_when_the_reason_is_long():
    p = _page("review", reason="x " * 200)
    d = tp._description(p)
    assert len(d) <= 155
    assert d.endswith("Trust score 87/100, adoption not measured yet. "
                      "Checked November 20, 2026.")


def test_what_it_is_quotes_only_the_tools_own_description():
    own = _page(language="TypeScript",
                snapshot=_snapshot(desc="Browser automation for agents."))
    t = _text(tp.render_page(own))
    assert "acme/tool is a GitHub repository. Our scan read it as an MCP server." in t
    assert "Its main language is TypeScript." in t
    assert "Its own description reads: “Browser automation for agents.”" in t
    derived = _page(surface="pypi", owner="pypi", repo="pkg",
                    snapshot={**_snapshot(desc="A Python PyPI package"),
                              "package_version": "1.2.3"})
    t = _text(tp.render_page(derived))
    assert "description reads" not in t
    assert "pkg is a PyPI package." in t and "The version we checked is 1.2.3." in t


@pytest.mark.parametrize("decision,opening", [
    ("safe", "Safe to connect means our check of acme/tool found nothing"),
    ("review", "Review before you connect means a person should look at what we found"),
    ("do_not_connect", "Do not connect means we found something in acme/tool"),
])
def test_before_you_connect_says_what_the_answer_means(decision, opening):
    p = _page(decision, reason="a critical finding in code the tool ships", findings=1,
              snapshot=_snapshot([CRIT]))
    t = _text(tp.render_page(p))
    assert "Before you connect" in t and opening in t
    assert "a critical finding in code the tool ships." in t
    if decision != "safe":
        assert ("The first finding listed is Shell command built from tool input "
                "(critical) in src/server.ts:42.") in t
    if decision == "do_not_connect":
        assert "Don't install it or connect it to an agent." in t


def test_faq_block_and_faqpage_json_ld_match():
    p = _page("review", reason="2 high findings in code it ships", adoption=40881,
              unit="stars", adoption_score=72, findings=2, snapshot=_snapshot([CRIT]))
    h = tp.render_page(p)
    t = _text(h)
    q1 = ("AgentAvow's answer is Review before you connect: 2 high findings in code it "
          "ships. Trust score 87/100; adoption score 72/100 (40,881 GitHub stars). "
          "Checked November 20, 2026.")
    assert "Is acme/tool safe to connect?" in t and q1 in t
    assert "AgentAvow read the code in its GitHub repository (120 files)" in t
    assert 'href="/api/v1/public/scan/acme/tool/verdict.json"' in h
    ld = _ld(h)
    faq = next(n for n in ld["@graph"] if n["@type"] == "FAQPage")
    qs = faq["mainEntity"]
    assert [q["name"] for q in qs] == ["Is acme/tool safe to connect?",
                                       "How does AgentAvow check acme/tool?"]
    assert qs[0]["acceptedAnswer"]["text"] == q1
    assert qs[1]["acceptedAnswer"]["text"].endswith(
        "https://agentavow.com/docs/verify-attestations")
    types = {n["@type"] for n in ld["@graph"]}
    assert not types & {"Review", "Rating", "AggregateRating"}
    assert "aggregateRating" not in json.dumps(ld) and "reviewRating" not in json.dumps(ld)


def test_no_answer_page_makes_no_claims():
    p = tp.ToolPage(coord=tp.Coord("github", "acme", "tool"), source="cache", score=None,
                    answer=None, scanned_at=None, snapshot=None)
    p.gate_failures = tp.gate(p)
    h = tp.render_page(p)
    assert "Before you connect" not in h and "FAQPage" not in h and "Questions" not in h


@pytest.mark.parametrize("decision", ["safe", "review", "do_not_connect"])
@pytest.mark.parametrize("surface,owner,repo", [
    ("github", "acme", "tool"), ("npm", "npm", "pkg"), ("openclaw", "acme", "skill"),
    ("mcp", "mcp", "https://mcp.example.com/sse"), ("docker", "docker", "library/x"),
])
def test_added_copy_keeps_house_wording(decision, surface, owner, repo):
    h = tp.render_page(_page(decision, surface=surface, owner=owner, repo=repo,
                             certified=decision == "safe", findings=1,
                             snapshot=_snapshot([CRIT])))
    low = _text(h).lower()
    for banned in ("letter grade", "reputation", " blocks", "grade "):
        assert banned not in low, banned
    assert "trust score" in low and "adoption" in low
    # Certified only as the mark beside the answer.
    assert low.count("certified") == (low.count("· certified"))
