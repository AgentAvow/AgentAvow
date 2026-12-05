"""A GitHub repo that is a collection of agent skills: the WORSE of the repo's own
answer and its skills' answer leads on every surface (owner decision 2026-12-04, option
A): the result page, Browse (lead answer, decision and severity filters, answer mix),
the README badge, the card, the OG image and tags, and the crawler tool page. The other
answer is a second line. Certified shows only when the leading subject earned it. The
Skills tab and the skill page keep the skill's own answer."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from fastapi.responses import JSONResponse

from src.api import og_router
from src.api import public_scan_router as psr
from src.api import scan_catalog_router as scr
from src.api.scan_catalog_router import CatalogRow
from src.scanner.verdict import decide, worse_decision

ROOT = Path(__file__).resolve().parent.parent
_PUBLIC_SCAN = psr.public_scan  # the route itself (the fixture stubs it for the badge)

# The repo's own code scan: Safe to connect.
_REPO = {"trust_score": 90, "findings": {"critical": 0, "high": 0, "medium": 0, "items": []},
         "metadata": {"files_scanned": 40}}
# Its skill collection: Do not connect (one skill ships a critical finding).
_COLL = {"trust_score": 30,
         "findings": {"critical": 1, "high": 0, "medium": 0, "items": [
             {"severity": "critical", "category": "secrets", "name": "hardcoded key"}]},
         "surface_detail": {"collection": True, "worst_skill": "skills/bad",
                            "skills_total": 3, "skills": [{"path": "skills/bad"}] * 3}}
# A repo worse than its skills: Do not connect repo, Review collection.
_BAD_REPO = {"trust_score": 20, "findings": {"critical": 1, "high": 0, "medium": 0, "items": [
    {"severity": "critical", "category": "secrets", "name": "leaked token"}]}}
_REVIEW_COLL = {**_COLL, "trust_score": 67,
                "findings": {"critical": 0, "high": 1, "medium": 0, "items": [
                    {"severity": "high", "category": "skill_capability", "name": "drift"}]}}


def test_fixtures():
    assert decide(_REPO).decision == "safe"
    assert decide(_COLL).decision == "do_not_connect"
    assert decide(_BAD_REPO).decision == "do_not_connect"
    assert decide(_REVIEW_COLL).decision == "review"


# --- the one helper -------------------------------------------------------------------

@pytest.mark.parametrize("a,b,want", [
    ("safe", "review", "review"), ("safe", "do_not_connect", "do_not_connect"),
    ("review", "do_not_connect", "do_not_connect"), ("do_not_connect", "review", "do_not_connect"),
    ("review", "safe", "review"), ("safe", "safe", "safe"), ("review", "review", "review"),
    (None, "review", "review"), ("safe", None, "safe"), (None, None, None),
    ("bogus", "safe", "safe"), ("constructor", "safe", "safe"), ("review", "toString", "review"),
])
def test_worse_decision(a, b, want):
    assert worse_decision(a, b) == want


def test_skill_leads_only_when_strictly_worse():
    line = {"decision": "review", "trust_score": 60}
    assert psr.skill_leads("safe", line)
    assert not psr.skill_leads("review", line)  # a tie keeps the repo
    assert not psr.skill_leads("do_not_connect", line)
    assert psr.skill_leads(None, line)  # no repo answer yet
    assert not psr.skill_leads("safe", None)
    assert not psr.skill_leads("safe", {"decision": "review", "trust_score": None})


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_ts_twin_worse_decision():
    cases = [["safe", "review"], ["review", "safe"], ["review", "do_not_connect"],
             ["safe", "safe"], [None, "review"], ["safe", None], [None, None],
             ["bogus", "safe"], ["constructor", "safe"], ["review", "toString"]]
    script = (
        "const m = await import(process.argv[1]);"
        "let s='';process.stdin.on('data',d=>s+=d);process.stdin.on('end',()=>{"
        "const out=JSON.parse(s).map(([a,b])=>m.worseDecision(a,b) ?? null);"
        "process.stdout.write(JSON.stringify(out));});"
    )
    ts = ROOT / "web" / "src" / "components" / "trust" / "gradeSystem.ts"
    proc = subprocess.run(
        ["node", "--no-warnings", "--experimental-strip-types", "--input-type=module",
         "-e", script, str(ts)],
        input=json.dumps(cases), capture_output=True, text=True, timeout=60)
    if proc.returncode != 0 and "strip-types" in proc.stderr:
        pytest.skip("node lacks type stripping")
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout) == [worse_decision(a, b) for a, b in cases]


def test_ts_severity_table_agrees():
    from src.scanner.verdict import DECISION_SEVERITY
    ts = (ROOT / "web/src/components/trust/gradeSystem.ts").read_text()
    m = re.search(r"DECISION_SEVERITY: [^=]+= \{ safe: (\d), review: (\d), "
                  r"do_not_connect: (\d) \}", ts)
    assert m and tuple(map(int, m.groups())) == (
        DECISION_SEVERITY["safe"], DECISION_SEVERITY["review"],
        DECISION_SEVERITY["do_not_connect"])


@pytest.fixture
def repo_and_collection(monkeypatch):
    """Repo Safe 90 (cached), collection Do not connect 30 (cached)."""
    state = {"repo": dict(_REPO), "coll": dict(_COLL)}

    async def cached(owner, repo=None):
        # _get_cached("skill", key) is the skill cache; (owner, repo) the repo scan.
        return None if owner == "skill" else (dict(state["repo"]) if state["repo"] else None)

    async def coll(owner, repo):
        return dict(state["coll"]) if state["coll"] else None
    monkeypatch.setattr(psr, "_get_cached", cached)
    monkeypatch.setattr(psr, "_get_stale_cached", AsyncMock(return_value=None))
    monkeypatch.setattr(psr, "_skill_collection_data", coll)
    monkeypatch.setattr(psr, "_get_entity_trust", AsyncMock(return_value=None))
    monkeypatch.setattr(psr, "_behavioral_peek", AsyncMock(return_value=None))
    monkeypatch.setattr(psr, "_card_adoption", AsyncMock(return_value=("github", 0, 0, None)))
    monkeypatch.setattr(psr, "public_scan", AsyncMock(side_effect=AssertionError("scanned")))
    monkeypatch.setattr(og_router, "_page_mark", AsyncMock(return_value=False))
    return state


async def _classic_badge() -> str:
    resp = await psr.scan_badge("acme", "skills", metric="trust", style="classic",
                                theme="auto", db=None)
    return resp.body.decode()


# --- badge, card, OG image -----------------------------------------------------------

@pytest.mark.asyncio
async def test_badge_worse_skill_answer_leads(repo_and_collection):
    body = await _classic_badge()
    assert "Don&apos;t connect · 30/100" in body or "Don't connect · 30/100" in body
    assert "90/100" not in body


@pytest.mark.asyncio
async def test_badge_repo_leads_when_it_is_worse_or_equal(repo_and_collection):
    repo_and_collection["repo"] = dict(_BAD_REPO)
    repo_and_collection["coll"] = dict(_REVIEW_COLL)
    body = await _classic_badge()
    assert "20/100" in body and "67/100" not in body
    repo_and_collection["repo"] = {**_REVIEW_COLL, "trust_score": 70}  # a tie: Review
    body = await _classic_badge()
    assert "70/100" in body and "67/100" not in body


@pytest.mark.asyncio
async def test_badge_without_a_collection_is_the_repo(repo_and_collection):
    repo_and_collection["coll"] = None
    assert "Safe · 90/100" in await _classic_badge()


@pytest.mark.asyncio
async def test_badge_cache_miss_still_leads_with_a_cached_worse_skill(repo_and_collection,
                                                                     monkeypatch):
    repo_and_collection["repo"] = None  # repo cache miss; the regenerate fails
    monkeypatch.setattr(psr, "public_scan", AsyncMock(side_effect=RuntimeError("busy")))
    body = await _classic_badge()
    assert "30/100" in body
    repo_and_collection["coll"] = None
    assert "not scanned" in await _classic_badge()


@pytest.mark.asyncio
async def test_badge_cache_miss_regenerates_the_repo_then_applies_the_rule(
        repo_and_collection, monkeypatch):
    from types import SimpleNamespace
    repo_and_collection["repo"] = None
    fresh = SimpleNamespace(security_score=90, model_dump=lambda: dict(_REPO))
    monkeypatch.setattr(psr, "public_scan", AsyncMock(return_value=fresh))
    assert "30/100" in await _classic_badge()  # the Do not connect skill still leads
    repo_and_collection["coll"] = dict(_COLL, trust_score=95, findings={
        "critical": 0, "high": 0, "medium": 0, "items": []})
    assert "90/100" in await _classic_badge()  # a better skill never leads


@pytest.mark.asyncio
async def test_certified_only_beside_the_subject_that_earned_it(repo_and_collection,
                                                               monkeypatch):
    seen = []

    async def avow(owner, repo, **kw):
        seen.append((kw["score"], kw["decision"], kw["certified"]))
        from fastapi import Response
        return Response(content=b"<svg/>", media_type="image/svg+xml")
    monkeypatch.setattr(psr, "_avow_badge_response", avow)
    monkeypatch.setattr(psr, "_served_view",
                        AsyncMock(side_effect=lambda d, score, c=None: ("safe", True, score)))
    # Repo Certified Safe, skill Do not connect: the skill leads, no mark.
    await psr.scan_badge("acme", "skills", metric="trust", style="compact", theme="auto",
                         db=None)
    await psr.scan_card("acme", "skills", style="card", theme="auto", db=None)
    assert seen == [(30, "do_not_connect", False)] * 2
    # A Safe skill never leads, so the repo keeps its own mark.
    seen.clear()
    repo_and_collection["coll"] = dict(_COLL, trust_score=95, findings={
        "critical": 0, "high": 0, "medium": 0, "items": []})
    await psr.scan_badge("acme", "skills", metric="trust", style="compact", theme="auto",
                         db=None)
    assert seen == [(90, "safe", True)]


@pytest.mark.asyncio
async def test_classic_card_and_og_image_lead_with_the_worse_answer(repo_and_collection,
                                                                    monkeypatch):
    got = {}

    def card(**kw):
        got["card"] = kw
        return "<svg/>"

    def png(**kw):
        got["og"] = kw
        return b"png"
    monkeypatch.setattr("src.api.card_svg.render_card_svg", card)
    monkeypatch.setattr("src.api.og_image.render_og_png", png)
    await psr.scan_card("acme", "skills", style="classic", theme="auto", db=None)
    await psr.scan_og_image("acme", "skills", db=None)
    assert (got["card"]["score"], got["card"]["decision"]) == (30, "do_not_connect")
    assert not got["card"]["certified"]
    assert (got["og"]["score"], got["og"]["decision"]) == (30, "do_not_connect")
    assert not got["og"]["certified"]


@pytest.mark.asyncio
async def test_og_tags_name_the_skill_when_it_leads(repo_and_collection):
    html = (await og_router.og_check("acme", "skills", db=None)).body.decode()
    title = re.search(r'property="og:title" content="([^"]*)"', html).group(1)
    desc = re.search(r'property="og:description" content="([^"]*)"', html).group(1)
    assert "Do not connect" in title and "30/100" in title
    assert desc.startswith("Do not connect: its skill bad: ")
    repo_and_collection["coll"] = None
    html = (await og_router.og_check("acme", "skills", db=None)).body.decode()
    assert "Safe to connect" in re.search(
        r'property="og:title" content="([^"]*)"', html).group(1)


@pytest.mark.asyncio
async def test_scan_response_carries_the_line_also_on_a_202(repo_and_collection,
                                                            monkeypatch):
    checking = JSONResponse(status_code=202, headers={"Retry-After": "20"},
                            content={"state": "checking", "retry_after": 20})
    monkeypatch.setattr(psr, "_public_scan_repo", AsyncMock(return_value=checking))
    resp = await _PUBLIC_SCAN(owner="acme", repo="skills", request=None, force=False,
                                 behavioral=False, wait=None, db=None)
    assert resp.status_code == 202 and resp.headers["retry-after"] == "20"
    body = json.loads(resp.body)
    assert body["state"] == "checking"
    assert body["skill_collection"]["decision"] == "do_not_connect"
    assert body["skill_collection"]["lead_reason"].startswith("its skill bad: ")


@pytest.mark.asyncio
async def test_collection_route_keeps_the_skill_answer(repo_and_collection):
    out = await psr.scan_skill_collection("acme", "skills")
    assert out["decision"] == "do_not_connect" and out["trust_score"] == 30
    assert out["critical"] == 1
    assert out["report_url"].endswith("/check/skill/acme/skills")


def test_mcp_skill_line_leads_the_text_when_worse():
    from src.bridges import mcp_streamable as m
    data = {"decision": "safe", "skill_collection": {
        "decision": "do_not_connect", "trust_score": 30,
        "lead_reason": "its skill bad: one critical finding"}}
    text, first = m._skill_collection_text(data, "acme", "skills")
    assert first and text.startswith("Do not connect: its skill bad: one critical finding")
    assert "https://agentavow.com/check/skill/acme/skills" in text
    data["decision"] = "do_not_connect"
    text, first = m._skill_collection_text(data, "acme", "skills")
    assert not first and text.startswith("Its skill: ")
    assert m._skill_collection_text({"decision": "safe"}, "a", "b") == ("", False)
    tok = m._SURFACE.set("chatgpt")
    try:
        assert m._skill_collection_text(data, "acme", "skills") == ("", False)
    finally:
        m._SURFACE.reset(tok)


@pytest.mark.asyncio
async def test_mcp_scan_repo_puts_the_worse_skill_first(monkeypatch):
    from src.bridges import mcp_streamable as m
    monkeypatch.setattr(m, "_record_caller", AsyncMock())
    monkeypatch.setattr(m, "_bump_verdict", AsyncMock())
    monkeypatch.setattr(m, "_adoption", AsyncMock(return_value=None))
    data = {"repo": "acme/skills", "trust_score": 92, "trust_tier": "trusted",
            "decision": "safe", "decision_final": True,
            "decision_reason": "nothing found in 40 files",
            "findings": {"critical": 0, "high": 0, "medium": 0, "total": 0, "items": []},
            "skill_collection": {"decision": "do_not_connect", "trust_score": 30,
                                 "lead_reason": "its skill bad: one critical finding"}}
    monkeypatch.setattr(m, "_get", AsyncMock(return_value=data))
    card, struct = await m._run_tool("scan_repo", {"repo": "acme/skills"})
    text = card[0].text
    assert text.startswith("Do not connect: its skill bad")
    assert text.index("Do not connect: its skill") < text.index("Safe to connect")
    assert struct["decision"] == "safe"  # structuredContent unchanged (repo's own)
    assert "skill_collection" not in struct and "effective_decision" not in struct


@pytest.mark.asyncio
async def test_mcp_scan_repo_202_shows_the_cached_skill(monkeypatch):
    from src.bridges import mcp_streamable as m
    monkeypatch.setattr(m, "_record_caller", AsyncMock())
    monkeypatch.setattr(m, "_bump_error", AsyncMock())
    exc = m.ScanStillChecking("still checking")
    exc.body = {"state": "checking", "skill_collection": {
        "decision": "do_not_connect", "trust_score": 30,
        "lead_reason": "its skill bad: one critical finding"}}
    monkeypatch.setattr(m, "_get", AsyncMock(side_effect=exc))
    out = await m._run_tool("scan_repo", {"repo": "acme/skills"})
    text = out[0].text
    assert text.startswith("Do not connect: its skill bad")
    assert "taking longer than usual" in text
    tok = m._SURFACE.set("chatgpt")
    try:
        out = await m._run_tool("scan_repo", {"owner": "acme", "repo": "skills"})
    finally:
        m._SURFACE.reset(tok)
    assert out[0].text.startswith("That scan is taking longer")


# --- the effective answer gates read ------------------------------------------------

def test_effective_of():
    line = {"decision": "do_not_connect", "trust_score": 30, "lead_reason": "its skill bad: x"}
    assert psr.effective_of("safe", "ok", line) == ("do_not_connect", "its skill bad: x")
    assert psr.effective_of("do_not_connect", "own", line) == ("do_not_connect", "own")
    assert psr.effective_of("safe", "ok", None) == ("safe", "ok")


@pytest.mark.asyncio
async def test_scan_response_sets_effective_fields(repo_and_collection, monkeypatch):
    resp = psr.PublicScanResponse.model_construct(
        decision="safe", decision_reason="nothing found", skill_collection=None,
        effective_decision=None, effective_reason=None)
    monkeypatch.setattr(psr, "_public_scan_repo", AsyncMock(return_value=resp))
    out = await _PUBLIC_SCAN(owner="acme", repo="skills", request=None, force=False,
                             behavioral=False, wait=None, db=None)
    assert out.decision == "safe"  # the signed repo answer stays
    assert out.effective_decision == "do_not_connect"
    assert out.effective_reason.startswith("its skill bad: ")
    repo_and_collection["coll"] = None
    resp2 = psr.PublicScanResponse.model_construct(
        decision="review", decision_reason="r", skill_collection=None,
        effective_decision=None, effective_reason=None)
    monkeypatch.setattr(psr, "_public_scan_repo", AsyncMock(return_value=resp2))
    out = await _PUBLIC_SCAN(owner="acme", repo="skills", request=None, force=False,
                             behavioral=False, wait=None, db=None)
    assert (out.effective_decision, out.effective_reason) == ("review", "r")


@pytest.mark.asyncio
async def test_verdict_json_carries_the_effective_answer(repo_and_collection, monkeypatch):
    """verdict.json (site audit 2026-12-05, issue 3): the signed repo answer stays in
    ``decision`` and the JWS; the answer to gate on is ``effective_decision``."""
    import json

    signed = []

    def jws(payload):
        signed.append(payload)
        return "jws"
    monkeypatch.setattr(psr, "_build_scan_payload", lambda *a, **k: {"score": 90})
    monkeypatch.setattr(psr, "create_jws", jws)
    body = json.loads((await psr.scan_verdict("acme", "skills", db=None)).body)
    assert (body["decision"], body["effective_decision"]) == ("safe", "do_not_connect")
    assert body["effective_reason"].startswith("its skill bad: ")
    assert body["jws"] == "jws" and "effective" not in str(signed[0])  # unsigned
    # no collection: the effective answer is the repo's own
    repo_and_collection["coll"] = None
    body = json.loads((await psr.scan_verdict("acme", "skills", db=None)).body)
    assert (body["effective_decision"], body["effective_reason"]) == (
        body["decision"], body["decision_reason"])
    # a repo worse than its skills keeps its own answer
    repo_and_collection["repo"], repo_and_collection["coll"] = dict(_BAD_REPO), dict(_COLL)
    body = json.loads((await psr.scan_verdict("acme", "skills", db=None)).body)
    assert body["effective_decision"] == body["decision"] == "do_not_connect"
    assert body["effective_reason"] == body["decision_reason"]


@pytest.mark.asyncio
async def test_package_verdict_json_effective_is_its_own(repo_and_collection, monkeypatch):
    import json

    monkeypatch.setattr(psr, "_build_scan_payload", lambda *a, **k: {"score": 90})
    monkeypatch.setattr(psr, "create_jws", lambda p: "jws")
    lookup = AsyncMock(side_effect=AssertionError("no skill lookup for a package"))
    monkeypatch.setattr(psr, "skill_collection_line", lookup)
    body = json.loads((await psr.scan_verdict("npm", "chalk", db=None)).body)
    assert body["effective_decision"] == body["decision"] == "safe"


def test_preflight_effective_and_no_certified_beside_a_worse_skill(monkeypatch):
    from src.api import preflight_router as pr
    monkeypatch.setattr(pr, "_sign", lambda *a, **k: "jws")
    line = {"decision": "do_not_connect", "trust_score": 30, "lead_reason": "its skill bad: x"}
    data = {**_REPO, "trust_tier": "trusted"}
    out = pr._build_preflight("acme/skills", "repo", data, None, cached=True,
                              skill_line=line)
    assert out.decision == "safe" and out.effective_decision == "do_not_connect"
    assert out.effective_reason == "its skill bad: x" and out.certified is False
    out = pr._build_preflight("acme/skills", "repo", data, None, cached=True)
    assert out.effective_decision == "safe"


@pytest.mark.asyncio
async def test_registry_snippet_effective(monkeypatch):
    from src.api import preflight_router as pr
    monkeypatch.setattr(pr, "_sign", lambda *a, **k: "jws")
    monkeypatch.setattr(pr, "_cache_get", AsyncMock(return_value={"data": {
        **_REPO, "certified": {"eligible": True}}}))
    monkeypatch.setattr(pr, "_skill_line", AsyncMock(return_value={
        "decision": "do_not_connect", "trust_score": 30, "lead_reason": "its skill bad: x"}))
    out = await pr.registry_snippet("acme", "skills")
    assert out["effective_decision"] == "do_not_connect"
    subj = out["server_json_meta"]["_meta"][pr._META_KEY]["com.agentavow/trust"][
        "credentialSubject"]
    # The credential mirrors the signed eligibility, untouched; the skill-led
    # suppression is a separate unsigned field.
    assert subj["certified"] is True
    assert out["certified_shown"] is False


# --- Browse ------------------------------------------------------------------------

def _row(surface, full, score, critical=0, high=0):
    return CatalogRow(surface=surface, name=full, full_name=full, trust_score=score,
                      grade=None, critical=critical, high=high)


@pytest.mark.asyncio
async def test_browse_worse_skill_answer_leads_the_repo_row(monkeypatch):
    async def coll(owner, repo):
        return dict(_COLL) if f"{owner}/{repo}".lower() == "acme/skills" else None
    monkeypatch.setattr(psr, "_skill_collection_data", coll)
    monkeypatch.setattr(psr, "_cached_behavioral_for", AsyncMock(return_value=None))
    repo_row = _row("github", "acme/skills", 90)
    skill_row = _row("openclaw", "acme/skills", 64)
    rows = [repo_row, skill_row, _row("github", "solo/skill", 75),
            _row("openclaw", "solo/skill", 70), _row("openclaw", "only/skill", 50)]
    out = await scr._repo_leads_skill_collections(rows)
    acme = [r for r in out if (r.full_name or "").lower() == "acme/skills"]
    assert len(acme) == 1 and acme[0].surface == "github"
    lead = acme[0]
    assert (lead.decision, lead.trust_score, lead.critical) == ("do_not_connect", 30, 1)
    assert lead.decision_reason.startswith("its skill bad: ")
    assert lead.certified_mark is False
    assert lead.page_path == "/check/acme/skills"
    oa = lead.other_answer
    assert (oa.subject, oa.decision, oa.trust_score) == ("repository", "safe", 90)
    # Not a collection: both rows stay; a skill with no repo row stays.
    assert sum(1 for r in out if r.full_name == "solo/skill") == 2
    assert any(r.full_name == "only/skill" for r in out)
    assert all(r.other_answer is None for r in out if r.full_name != "acme/skills")
    # Cached rows are not mutated.
    assert repo_row.other_answer is None and repo_row.decision == "safe"
    assert skill_row.trust_score == 64


@pytest.mark.asyncio
async def test_browse_repo_answer_leads_when_worse_or_equal(monkeypatch):
    async def coll(owner, repo):
        return dict(_REVIEW_COLL)
    monkeypatch.setattr(psr, "_skill_collection_data", coll)
    out = await scr._repo_leads_skill_collections(
        [_row("github", "acme/skills", 20, critical=1), _row("openclaw", "acme/skills", 64)])
    assert len(out) == 1
    assert (out[0].decision, out[0].trust_score) == ("do_not_connect", 20)
    oa = out[0].other_answer
    assert (oa.subject, oa.decision, oa.trust_score, oa.page_path) == (
        "skill", "review", 67, "/check/skill/acme/skills")


@pytest.mark.asyncio
async def test_browse_view_serializes_the_other_answer(monkeypatch):
    async def coll(owner, repo):
        return dict(_COLL)
    monkeypatch.setattr(psr, "_skill_collection_data", coll)
    out = await scr._repo_leads_skill_collections(
        [_row("github", "acme/skills", 90), _row("openclaw", "acme/skills", 64)])
    dumped = scr.as_catalog_row(scr._compact(out[0])).model_dump()
    assert dumped["other_answer"] == {"subject": "repository", "decision": "safe",
                                      "trust_score": 90, "page_path": "/check/acme/skills"}


@pytest.fixture
def tabs(monkeypatch):
    """The launch corpus of test_catalog_one_row_per_page plus a live GitHub scan of
    ArcReel/ArcReel (Safe), whose cached skill collection is Do not connect."""
    from tests.test_catalog_one_row_per_page import LIVE, _corpus, _live
    monkeypatch.setattr(scr, "_CATALOG_CACHE", scr._build_catalog(_corpus()))
    scr._VIEW_CACHE.clear()
    community = [*LIVE, _live("github", "ArcReel/ArcReel", 92, decision="safe")]

    async def _rows(db):
        return list(community)
    monkeypatch.setattr(scr, "_community_rows", _rows)

    async def coll(owner, repo):
        return dict(_COLL) if f"{owner}/{repo}".lower() == "arcreel/arcreel" else None
    monkeypatch.setattr(psr, "_skill_collection_data", coll)

    async def cached(names):
        return {n.lower() for n in names if n.lower() == "arcreel/arcreel"}
    monkeypatch.setattr(psr, "cached_collection_repos", cached)

    async def _no_sandbox(rows):
        return rows
    monkeypatch.setattr(scr, "_attach_sandbox", _no_sandbox)
    yield community
    scr._VIEW_CACHE.clear()


async def _view(**kw):
    args = {"surface": None, "q": None, "severity": None, "grade": None, "category": None,
            "decision": None, "sort": "default", "limit": 500, "offset": 0}
    args.update(kw)
    return await scr._catalog_view(db=None, **args)


def _arc(view):
    return [r for r in view.rows if (r.full_name or "").lower() == "arcreel/arcreel"]


@pytest.mark.asyncio
@pytest.mark.parametrize("surface,want", [
    (None, ("github", "do_not_connect")),
    ("github", ("github", "do_not_connect")),
    ("openclaw", ("openclaw", None)),  # the Skills tab keeps the skill rows themselves
])
async def test_each_surface_tab(tabs, surface, want):
    v = await _view(surface=surface)
    rows = _arc(v)
    assert len(rows) == 1 and rows[0].surface == want[0]
    if want[1]:
        assert rows[0].decision == want[1] and rows[0].other_answer.subject == "repository"
    else:
        assert rows[0].other_answer is None
    if surface:
        assert v.total == len([r for r in v.rows if r.surface == surface])


@pytest.mark.asyncio
async def test_skills_tab_total_matches_its_count(tabs):
    v = await _view(surface="openclaw")
    assert v.total == v.summary.by_surface["openclaw"] > 0
    assert _arc(v)


@pytest.mark.asyncio
async def test_community_tab_leads_with_the_worse_answer_and_keeps_every_scan(tabs):
    v = await _view(surface="community")
    rows = _arc(v)
    gh = [r for r in rows if r.surface == "github"]
    assert len(gh) == 1 and gh[0].decision == "do_not_connect"
    assert gh[0].other_answer.subject == "repository"


@pytest.mark.asyncio
async def test_browse_finds_a_cache_only_collection(monkeypatch):
    """No skill row listed: the cached multi-skill result (the badge's helper) still
    makes the worse answer lead."""
    async def coll(owner, repo):
        return dict(_COLL) if f"{owner}/{repo}".lower() == "acme/skills" else None
    monkeypatch.setattr(psr, "_skill_collection_data", coll)
    seen = []

    async def cached(names):
        seen.append(sorted(names))
        return {"acme/skills"} & {n.lower() for n in names}
    monkeypatch.setattr(psr, "cached_collection_repos", cached)
    out = await scr._repo_leads_skill_collections(
        [_row("github", "Acme/Skills", 90), _row("github", "other/repo", 80)])
    assert seen == [["Acme/Skills", "other/repo"]]
    lead = next(r for r in out if r.full_name == "Acme/Skills")
    assert lead.decision == "do_not_connect" and lead.other_answer.subject == "repository"
    assert lead.other_answer.page_path == "/check/Acme/Skills"
    assert next(r for r in out if r.full_name == "other/repo").other_answer is None


class _FakeRedis:
    """An in-memory stand-in for the async Redis client (get / set / mget / delete), so
    the cache-key tests run without services (the unit job, #412)."""

    def __init__(self):
        self.store: dict[str, str] = {}

    async def get(self, k):
        return self.store.get(k)

    async def set(self, k, v, ex=None):
        self.store[k] = v

    async def mget(self, keys):
        return [self.store.get(k) for k in keys]

    async def delete(self, *keys):
        for k in keys:
            self.store.pop(k, None)


@pytest.fixture
def fake_redis(monkeypatch):
    fake = _FakeRedis()
    monkeypatch.setattr("src.redis_client.get_redis", lambda: fake)
    return fake


@pytest.mark.asyncio
async def test_cached_collection_repos_reads_the_real_cache_keys(fake_redis):
    from src import cache
    await cache.set("public_scan:skill/CacheOnly/Coll", {"surface_detail": {"collection": True}})
    await cache.set("public_scan_stale:skill/stale/coll", {"surface_detail": {"collection": True}})
    await cache.set("public_scan:skill/single/skill", {"surface_detail": {"collection": False}})
    try:
        # src.cache wrote the real keys (the ag:cache: prefix) that the MGET reads.
        assert "ag:cache:public_scan:skill/CacheOnly/Coll" in fake_redis.store
        assert "ag:cache:public_scan_stale:skill/stale/coll" in fake_redis.store
        got = await psr.cached_collection_repos(
            ["CacheOnly/Coll", "stale/coll", "single/skill", "none/here", "bad"])
    finally:
        for k in ("public_scan:skill/CacheOnly/Coll", "public_scan_stale:skill/stale/coll",
                  "public_scan:skill/single/skill"):
            await cache.invalidate(k)
    assert got == {"cacheonly/coll", "stale/coll"}


@pytest.mark.asyncio
async def test_collection_lookup_is_case_insensitive_for_badge_and_browse(monkeypatch,
                                                                         fake_redis):
    """A skill scan cached under the lower-case name is found for a row or badge that
    uses GitHub's own casing, through the same keys in both places."""
    from src import cache
    monkeypatch.setattr(psr, "_cached_behavioral_for", AsyncMock(return_value=None))
    await cache.set("public_scan:skill/mixed/case", dict(_COLL))
    try:
        assert await psr.cached_collection_repos(["Mixed/Case"]) == {"mixed/case"}
        data = await psr._skill_collection_data("Mixed", "Case")
        assert data is not None and data["trust_score"] == 30
        out = await scr._repo_leads_skill_collections([_row("github", "Mixed/Case", 90)])
        assert out[0].decision == "do_not_connect"
        assert out[0].other_answer.subject == "repository"
    finally:
        await cache.invalidate("public_scan:skill/mixed/case")
    assert psr.collection_cache_keys("A/B") == ["A/B", "a/b"]
    assert psr.collection_cache_keys("a/b") == ["a/b"]


@pytest.mark.asyncio
async def test_decision_and_severity_filters_follow_the_lead(tabs):
    assert _arc(await _view(decision="do_not_connect"))
    assert not _arc(await _view(decision="safe"))
    assert _arc(await _view(severity="critical"))
    assert not _arc(await _view(severity="clean"))


@pytest.mark.asyncio
async def test_answer_mix_counts_the_lead(tabs):
    rows = await scr.browse_listed_rows(None)
    arc = [r for r in rows if (r.full_name or "").lower() == "arcreel/arcreel"]
    assert len(arc) == 1 and arc[0].decision == "do_not_connect"
    mix = await scr._answer_mix(scr._get_catalog(), list(tabs))
    assert mix["do_not_connect"] == sum(1 for r in rows if r.decision == "do_not_connect")


# --- the ops count -----------------------------------------------------------------

def test_impact_script_counts_only_lead_changes():
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "sci", ROOT / "scripts/ops/skill_collection_impact.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    # The real keys: src.cache prefixes every key with "ag:cache:".
    keys = ["ag:cache:public_scan:skill/Acme/Skills", "ag:cache:public_scan_stale:skill/acme/skills",
            "ag:cache:public_scan:skill/acme/skills/skills/pdf",
            "ag:cache:public_scan:skill/solo/one", "ag:cache:public_scan:other/x/y",
            "public_scan:skill/no/prefix"]
    assert mod.collection_coords(keys) == [("Acme", "Skills"), ("solo", "one")]
    out = mod.tally([
        ("safe", "do_not_connect", True),       # skill leads: same as before
        ("do_not_connect", "review", True),     # repo worse: changes
        ("review", "review", True),             # tie: repo leads, same answer
        (None, "review", False),                # no repo answer: never a change
        ("safe", None, True),                   # not a collection
    ])
    assert out == {"collections": 4, "with_github_row": 3, "without_github_row": 1,
                   "lead_answer_changes": 1, "repo_answer_leads": 2,
                   "skill_answer_leads": 2, "no_repo_answer": 1}


# --- the web pages (static checks on the source) -----------------------------------

CHECK = (ROOT / "web/src/rebrand/pages/Check.tsx").read_text()
BROWSE = (ROOT / "web/src/rebrand/pages/Browse.tsx").read_text()
LINE = (ROOT / "web/src/rebrand/components/SkillAnswerLine.tsx").read_text() + (
    ROOT / "web/src/rebrand/lib/answerStyle.ts").read_text()
RESULT = (ROOT / "web/src/rebrand/components/ResultPage.tsx").read_text()


def _fn(name: str) -> str:
    """The source of one top-level function in Check.tsx."""
    i = CHECK.index(f"function {name}(")
    j = CHECK.find("\nfunction ", i + 10)
    return CHECK[i:j if j > 0 else len(CHECK)]


def test_repo_page_leads_with_the_worse_answer_and_never_redirects():
    body = _fn("Result")
    assert "Navigate" not in body
    assert "worseDecision(repoDecision, collection.decision) !== repoDecision" in body
    assert "answerScan={leadScan" in body
    assert "certified_mark: false" in body  # never Certified beside a worse skill
    assert 'subject="repository"' in body  # "The repository itself: ..."
    assert "<RepoSkillLine" in body  # "Its skill: ..."
    # The cached line also shows while the repo scan runs or failed.
    assert "fetchSkillCollectionLead" in body and "pendingLine" in body


def test_the_line_sits_right_under_the_answer_and_is_styled_by_its_answer():
    assert re.search(r"<AnswerCard scan=\{lead\}[^\n]*/>\n\s*\{props\.afterAnswer\}", RESULT)
    assert "ANSWER_STYLE[decision as AnswerDecision]" in LINE
    assert "do_not_connect: { fg: 'text-danger', icon: '✕'" in LINE
    assert "review: { fg: 'text-warning', icon: '!'" in LINE
    assert "text-[16px]" in LINE and "text-[14px]" in LINE  # at least body size
    assert "'Its skill'" in LINE and "'The repository itself'" in LINE


def test_skill_page_keeps_its_own_answer_and_no_repo_badge():
    body = _fn("SkillResult")
    assert "fetchSkillScan(owner, repo" in body
    assert "repoBadgeAssets" not in body  # the repo badge shows the repo's answer
    assert "/og-image`" not in body  # nor the repo's share image
    assert "skillOgImage(" in body


def test_browse_card_shows_the_other_answer_line():
    assert "row.other_answer" in BROWSE
    assert "<SkillAnswerLine compact" in BROWSE
