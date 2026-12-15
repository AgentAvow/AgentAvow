"""Which tool pages the sitemap lists first (src/tool_sitemap_selection.py, version 2).

MCP servers and other agent tools first, then npm and PyPI, then other repos and
images, then crates capped at 10% of the list. Each surface is read on its own (adoption
isn't comparable across surfaces), so tier-1 rows reach the list even when lower tiers
have far higher adoption. The quality gate, one page per tool and the Do not connect
rule are unchanged. Pages that leave the sitemap stay linked from the tool directory.
The preview script carries a byte-for-byte copy of the module.
"""
from __future__ import annotations

import ast
import importlib.util
import re
from datetime import datetime, timezone
from pathlib import Path

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, text

from src import tool_sitemap_selection as sel
from src.api import tool_pages_router as tp
from src.config import settings
from src.database import get_db
from src.main import app
from src.models import CommunityScan

ROOT = Path(__file__).resolve().parents[1]
RECENT = datetime(2026, 11, 20, 12, 0, tzinfo=timezone.utc)
SNAP = {"tool_description": "A tool.", "items": [], "files_scanned": 40,
        "is_mcp_server": False}
MCP_SNAP = {**SNAP, "is_mcp_server": True}
ENDPOINT = "/check/mcp?endpoint=https%3A%2F%2Fx.dev%2Fmcp"   # the page of https://x.dev/mcp


@pytest.fixture(autouse=True)
def _setup(monkeypatch):
    from src.scanner.behavioral import trigger

    async def _none(*a, **k):
        return None
    monkeypatch.setattr(trigger, "cached_scan_data", _none)
    monkeypatch.setattr("src.api.scan_catalog_router._get_catalog",
                        lambda: {"rows": [], "static_by_key": {}})
    # Package pages read their answer from the cached sandbox view; with no cache they
    # fail the gate. These tests are about ranking, so packages answer from the row.
    monkeypatch.setattr(tp, "SANDBOX_PAGE_SURFACES", ())
    monkeypatch.setattr(tp, "PRIORITY_PAGES", ())
    monkeypatch.setattr(settings, "tool_pages_sitemap_size", 150)
    tp.reset_index_cache()
    tp._directory_cache.clear()
    yield
    tp.reset_index_cache()
    tp._directory_cache.clear()


@pytest_asyncio.fixture
async def db(db):
    """The shared ``db`` session, starting from an empty ``community_scans``. Every test
    here counts the rows a selection returns, so a row another module left committed in
    this worker's database (seen in CI as a duplicate target and extra pages) would make
    it flaky. The delete runs inside the test's transaction and is rolled back with it."""
    await db.execute(text("DELETE FROM community_scans"))
    yield db


@pytest_asyncio.fixture
async def client(db):
    async def override_get_db():
        yield db
    app.dependency_overrides[get_db] = override_get_db
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac
    app.dependency_overrides.clear()


def _row(surface: str, name: str, *, adoption: int = 10, kind: str | None = None,
         snapshot: dict | None = SNAP, owner: str | None = None, decision: str = "safe",
         findings: int = 0) -> CommunityScan:
    if surface in ("github", "openclaw"):
        owner = owner or "o"
        full = f"{owner}/{name}"
    elif surface == "mcp":
        owner, full = "mcp", name
    else:
        owner, full = surface, f"{surface}:{name}"
    return CommunityScan(surface=surface, owner=owner, repo=name, full_name=full,
                         trust_score=90, decision=decision, decision_reason="ok",
                         critical=0, high=0, findings_count=findings,
                         page_snapshot=snapshot, adoption_count=adoption,
                         tool_kind=kind, first_scanned_at=RECENT, last_scanned_at=RECENT)


async def _add(db, *rows):
    db.add_all(rows)
    await db.flush()


# --- what kind of tool a row is ------------------------------------------------------

@pytest.mark.parametrize(("surface", "name", "snap", "want"), [
    ("mcp", "https://x.dev/mcp", None, "mcp"),
    ("github", "server", {"is_mcp_server": True}, "mcp"),
    ("github", "some-mcp", {}, None),                 # a repo is read by its scan, not name
    ("npm", "@playwright/mcp", None, "mcp"),
    ("pypi", "model_context_protocol_tools", None, "mcp"),
    ("docker", "mcp/github", None, "mcp"),
    ("crates", "rmcp", None, None),                   # crates stay in their own tier
    ("openclaw", "skill", None, "skill"),
    ("github", "skills", {"skill_repo": {"skill_mds": 3}}, "skill"),
    ("github", "langchain", {}, "framework"),
    ("pypi", "llama_index", None, "framework"),
    ("npm", "user-agent", None, None),                # no bare "agent"
    ("huggingface", "mcp-model", None, None),
    # Frameworks match whole name tokens; ambiguous words only as exact names.
    ("npm", "@langchain/core", None, "framework"),
    ("npm", "@mastra/core", None, "framework"),
    ("pypi", "Pydantic_AI-slim", None, "framework"),
    ("pypi", "langchainhub", None, None),             # not the token "langchain"
    ("npm", "swagger-autogen", None, None),           # codegen, not the framework
    ("pypi", "pyautogen", None, "framework"),
    ("github", "autogen", {}, "framework"),
    ("pypi", "django-haystack", None, None),          # a search library
    ("pypi", "haystack-ai", None, "framework"),
])
def test_tool_kind_rules(surface, name, snap, want):
    assert sel.tool_kind_of_snapshot(surface, name, snap) == want


def test_tool_kind_of_scan_reads_the_artifact_scan_and_coverage():
    assert sel.tool_kind_of_scan("npm", "server-x", {"artifact_scan": {"is_mcp_server": True}}) \
        == "mcp"
    assert sel.tool_kind_of_scan("github", "r", {"metadata": {"is_mcp_server": True}}) == "mcp"
    assert sel.tool_kind_of_scan("github", "r", {"coverage": {"skill_repo": {}}}) == "skill"
    assert sel.tool_kind_of_scan("github", "r", {"metadata": {}}) is None
    assert sel.tool_kind_of_scan("npm", "x", None) is None


def test_page_snapshot_keeps_a_package_scans_mcp_flag():
    from src.api.public_scan_router import page_snapshot
    snap = page_snapshot({"findings": {"items": []}, "metadata": {},
                          "artifact_scan": {"is_mcp_server": True}})
    assert snap["is_mcp_server"] is True


@pytest.mark.asyncio
async def test_capture_stores_the_tool_kind(db):
    from src.api.public_scan_router import _capture_community_scan
    data = {"trust_score": 90, "findings": {"critical": 0, "high": 0, "total": 0,
                                            "items": []},
            "metadata": {"files_scanned": 3, "is_mcp_server": True}}
    await _capture_community_scan("cap", "srv", data, db)
    row = (await db.execute(select(CommunityScan).where(CommunityScan.owner == "cap"))
           ).scalar_one()
    assert row.tool_kind == "mcp"
    await _capture_community_scan("cap", "srv", {**data, "metadata": {"files_scanned": 3}},
                                  db)
    await db.refresh(row)
    assert row.tool_kind is None


def _migration():
    path = ROOT / "migrations" / "versions" / "t52_community_scan_tool_kind.py"
    spec = importlib.util.spec_from_file_location("t52_tool_kind", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_migration_rule_matches_the_module():
    m = _migration()
    assert m.MCP_NAME_WORDS == sel.MCP_NAME_WORDS
    assert m.MCP_NAME_SURFACES == sel.MCP_NAME_SURFACES
    assert m.FRAMEWORK_WORDS == sel.FRAMEWORK_WORDS
    assert m.FRAMEWORK_EXACT == sel.FRAMEWORK_EXACT
    assert m.FRAMEWORK_SURFACES == sel.FRAMEWORK_SURFACES
    assert "lock_timeout" in (ROOT / "migrations" / "versions"
                              / "t52_community_scan_tool_kind.py").read_text()
    assert m.revision == "t52" and m.down_revision == "t51"


BACKFILL_ROWS = [
    ("mcp", "https://x.dev/mcp", None), ("github", "plain", SNAP),
    ("github", "server", MCP_SNAP), ("github", "skills", {**SNAP, "skill_repo": {"a": 1}}),
    ("github", "langgraph", SNAP), ("npm", "@acme/mcp-server", SNAP),
    ("npm", "left-pad", SNAP), ("pypi", "semantic_kernel", None),
    ("docker", "mcp/time", SNAP), ("crates", "rmcp", SNAP), ("openclaw", "sk", SNAP),
    ("huggingface", "org/model", None), ("github", "nosnap", None),
    ("npm", "@langchain/core", SNAP), ("npm", "swagger-autogen", SNAP),
    ("pypi", "pyautogen", SNAP), ("pypi", "django-haystack", SNAP),
    ("pypi", "Pydantic_AI-slim", SNAP), ("pypi", "langchainhub", SNAP),
    ("npm", "@-mastra-/./core", SNAP),
]


@pytest.mark.asyncio
async def test_backfill_and_fallback_sql_agree_with_the_python_rule(db):
    """The t52 backfill, the pre-t52 SQL fallback (the preview script on old code) and
    tool_kind_of_snapshot give every row the same kind."""
    await _add(db, *[_row(s, n, snapshot=snap, owner=f"bf{i}")
                     for i, (s, n, snap) in enumerate(BACKFILL_ROWS)])
    await db.execute(text(_migration().backfill_sql()))
    rows = (await db.execute(select(CommunityScan.surface, CommunityScan.repo,
                                    CommunityScan.tool_kind))).all()
    want = {(s, n): sel.tool_kind_of_snapshot(s, n, snap) for s, n, snap in BACKFILL_ROWS}
    assert {(s, n): k for s, n, k in rows} == want

    class OldModel:  # CommunityScan as deployed before t52: no tool_kind
        surface = CommunityScan.surface
        repo = CommunityScan.repo
        page_snapshot = CommunityScan.page_snapshot
    fallback = set((await db.execute(select(CommunityScan.repo).where(
        sel.agent_tool_sql(OldModel)))).scalars())
    column = set((await db.execute(select(CommunityScan.repo).where(
        sel.agent_tool_sql(CommunityScan)))).scalars())
    assert fallback == column == {n for (s, n), k in want.items()
                                  if k or s in sel.AGENT_SURFACES}


# --- the order ---------------------------------------------------------------------

def test_take_turns_and_crates_cap():
    assert sel.take_turns([[1, 2, 3], ["a"], [], ["x", "y"]]) == [1, "a", "x", 2, "y", 3]
    assert sel.take_turns([]) == []
    assert sel.crates_cap(150) == 15 and sel.crates_cap(1200) == 120
    assert sel.crates_cap(9) == 0 and sel.crates_cap(-1) == 0


def _mixed():
    return [
        *[_row("crates", f"crate{i}", adoption=10**9 - i) for i in range(20)],
        *[_row("npm", f"lib{i}", adoption=10**8 - i) for i in range(3)],
        _row("pypi", "pylib", adoption=10**7),
        *[_row("github", f"repo{i}", adoption=10**6 - i, owner="gh") for i in range(3)],
        _row("huggingface", "org/model", adoption=10**6),
        _row("github", "mcp-a", adoption=50, kind="mcp", snapshot=MCP_SNAP, owner="m"),
        _row("github", "mcp-b", adoption=40, kind="mcp", snapshot=MCP_SNAP, owner="m"),
        _row("npm", "@acme/mcp", adoption=5000, kind="mcp"),
        _row("mcp", "https://x.dev/mcp", adoption=1, kind="mcp"),
        _row("openclaw", "skill-one", adoption=7, kind="skill", owner="sk"),
        _row("pypi", "langchain", adoption=900, kind="framework"),
    ]


@pytest.mark.asyncio
async def test_tiers_in_order_surfaces_take_turns(db):
    await _add(db, *_mixed())
    got = await sel.select_pages(db, 30)
    tiers = [p.tier for p in got]
    assert tiers == sorted(tiers)
    tier1 = [p.path for p in got if p.tier == 1]
    # github, npm, pypi, mcp, openclaw take turns, each in adoption order.
    assert tier1 == ["/check/m/mcp-a", "/check/pkg/npm/@acme/mcp", ENDPOINT,
                     "/check/skill/sk/skill-one", "/check/m/mcp-b"]
    # Frameworks follow the MCP servers and skills (version 3).
    assert [p.path for p in got if p.tier == 2] == ["/check/pkg/pypi/langchain"]
    assert [p.surface for p in got if p.tier == 3] == ["npm", "pypi", "npm", "npm"]
    assert {p.surface for p in got if p.tier == 4} == {"github", "huggingface"}
    crates = [p for p in got if p.surface == "crates"]
    assert len(crates) == sel.crates_cap(30) == 3            # 10% of the size, no more
    assert [p.path for p in crates] == [f"/check/pkg/crates/crate{i}" for i in range(3)]
    kinds = {p.path: p.kind for p in got}
    assert kinds["/check/m/mcp-a"] == "mcp" and kinds["/check/pkg/npm/@acme/mcp"] == "mcp"
    assert kinds["/check/pkg/pypi/langchain"] == "framework"
    assert kinds["/check/gh/repo0"] == ""


@pytest.mark.asyncio
async def test_tier_one_reaches_the_list_under_far_more_adopted_rows(db):
    """Version 1 read the first size*4 rows by adoption: 60 crates and repos with more
    adoption hid every MCP server. Each surface is read on its own now."""
    await _add(db,
               *[_row("crates", f"c{i}", adoption=10**9 - i) for i in range(30)],
               *[_row("github", f"big{i}", adoption=10**8 - i, owner="b") for i in range(30)],
               *[_row("github", f"mcp{i}", adoption=i + 1, kind="mcp", snapshot=MCP_SNAP,
                      owner="m") for i in range(3)])
    got = await sel.select_pages(db, 3)
    assert [p.path for p in got] == ["/check/m/mcp2", "/check/m/mcp1", "/check/m/mcp0"]
    assert all(p.tier == 1 and p.kind == "mcp" for p in got)


@pytest.mark.asyncio
async def test_crates_never_pass_their_cap_even_alone(db):
    await _add(db, *[_row("crates", f"c{i}", adoption=100 - i) for i in range(30)])
    assert len(await sel.select_pages(db, 20)) == 2
    assert await sel.select_pages(db, 9) == []


@pytest.mark.asyncio
async def test_gate_and_dnc_rule_still_apply_in_tier_one(db):
    await _add(db,
               _row("github", "nofindings", kind="mcp", snapshot=MCP_SNAP, findings=3,
                    adoption=100, owner="m"),                      # findings not stored
               _row("github", "dnc", kind="mcp", snapshot=MCP_SNAP, adoption=90, owner="m",
                    decision="do_not_connect"),                    # never confirmed
               _row("github", "ok", kind="mcp", snapshot=MCP_SNAP, adoption=1, owner="m"))
    got = [p.path for p in await sel.select_pages(db, 10)]
    assert got == ["/check/m/ok"]


@pytest.mark.asyncio
async def test_one_build_gates_at_most_its_budget_across_tiers(db, monkeypatch):
    """Tier-1 rows that all fail the gate use up the shared budget: lower tiers are not
    gated past it, so a build never walks more than gate_budget(size) candidates."""
    await _add(db,
               *[_row("github", f"bad{i}", kind="mcp", snapshot=MCP_SNAP, findings=3,
                      adoption=100 - i, owner="m") for i in range(5)],
               *[_row("github", f"good{i}", adoption=2 - i, owner="g") for i in range(2)])
    assert sel.gate_budget(150) == 600 and sel.gate_budget(3) == 100
    assert [p.path for p in await sel.select_pages(db, 5)] == ["/check/g/good0",
                                                               "/check/g/good1"]
    gated: list[str] = []
    real = tp._page_from_row

    async def counting(row, coord, **kw):
        gated.append(coord.path)
        return await real(row, coord, **kw)
    monkeypatch.setattr(tp, "_page_from_row", counting)
    monkeypatch.setattr(sel, "gate_budget", lambda size: 4)
    assert await sel.select_pages(db, 5) == []          # 4 tier-1 rejects spent it
    assert len(gated) == 4


@pytest.mark.asyncio
async def test_one_page_per_tool_skill_yields_to_its_repo(db):
    await _add(db, _row("openclaw", "both", kind="skill", owner="x", adoption=99),
               _row("github", "both", owner="x", adoption=1))
    got = [p.path for p in await sel.select_pages(db, 10)]
    assert got == ["/check/x/both"]


@pytest.mark.asyncio
async def test_ranking_queries_read_light_columns_per_surface(db):
    from sqlalchemy import event
    await _add(db, *_mixed())
    seen: list[str] = []

    def _log(conn, cursor, statement, *a):
        if "community_scans" in statement and "adoption_count DESC" in statement:
            seen.append(statement)
    engine = db.bind.sync_engine if hasattr(db.bind, "sync_engine") \
        else db.bind.engine.sync_engine
    event.listen(engine, "before_cursor_execute", _log)
    try:
        await sel.select_pages(db, 3)
    finally:
        event.remove(engine, "before_cursor_execute", _log)
    # Tier 1 filled the list: six surface queries, no lower tier read, no snapshot.
    assert len(seen) == 6
    assert not [q for q in seen if "page_snapshot" in q]


@pytest.mark.asyncio
async def test_router_list_keeps_the_mcp_kind_for_similar_tools(db):
    await _add(db, *_mixed())
    pages = await tp.indexed_pages(db, 8)
    kinds = {p.path: p.kind for p in pages}
    assert kinds["/check/pkg/npm/@acme/mcp"] == "mcp"
    assert kinds["/check/pkg/pypi/langchain"] == ""       # IndexedPage.kind is mcp or ""
    idx = tp.SimilarIndex(pages)
    picks = [p.path for p in idx.pick("/check/pkg/npm/@acme/mcp", "npm", "mcp", n=3)]
    assert set(picks) == {"/check/m/mcp-a", "/check/m/mcp-b", ENDPOINT}


# --- pages outside the sitemap stay linked --------------------------------------------

def _hrefs(html: str) -> list[str]:
    return re.findall(r'href="([^"]+)"', html)


@pytest.mark.asyncio
async def test_dropped_pages_are_linked_from_the_directory(client, db, monkeypatch):
    monkeypatch.setattr(settings, "tool_pages_sitemap_size", 4)
    await _add(db, *_mixed())
    sitemap = (await client.get("/api/v1/toolpages/sitemap.xml")).text
    assert "/check/pkg/crates/" not in sitemap                 # 10% of 4 is 0 crates
    # A listed tool page links the directory for every surface.
    page = await client.get("/api/v1/toolpages/repo/m/mcp-a")
    dirs = [h for h in _hrefs(page.text) if "/scan-catalog/tool-pages/" in h]
    assert tp.directory_path("crates") in dirs and len(dirs) == len(tp.DIRECTORY_SURFACES)
    r = await client.get(tp.directory_path("crates"))
    assert r.status_code == 200
    assert r.headers["x-robots-tag"] == "noindex, follow"
    assert '<meta name="robots" content="noindex, follow">' in r.text
    links = [h for h in _hrefs(r.text) if h.startswith("/check/")]
    assert links == [f"/check/pkg/crates/crate{i}" for i in range(20)]


@pytest.mark.asyncio
async def test_directory_pages_and_what_it_leaves_out(client, db, monkeypatch):
    monkeypatch.setattr(tp, "DIRECTORY_PAGE_SIZE", 2)
    await _add(db,
               *[_row("github", f"r{i}", adoption=10 - i, owner="d") for i in range(3)],
               _row("github", "bad", owner="d", decision="do_not_connect", adoption=99),
               _row("openclaw", "r0", owner="d", kind="skill"),       # its repo leads
               _row("openclaw", "solo", owner="s", kind="skill"))
    p1 = await client.get(tp.directory_path("github"))
    assert [h for h in _hrefs(p1.text) if h.startswith("/check/")] == ["/check/d/r0",
                                                                      "/check/d/r1"]
    assert f'href="{tp.directory_path("github", 2)}" rel="next"' in p1.text
    p2 = await client.get(tp.directory_path("github", 2))
    assert [h for h in _hrefs(p2.text) if h.startswith("/check/")] == ["/check/d/r2"]
    assert 'rel="prev"' in p2.text and 'rel="next"' not in p2.text
    assert (await client.get(tp.directory_path("github", 3))).status_code == 404
    skills = await client.get(tp.directory_path("openclaw"))
    assert [h for h in _hrefs(skills.text) if h.startswith("/check/")] == \
        ["/check/skill/s/solo"]
    assert (await client.get("/api/v1/public/scan-catalog/tool-pages/nope")).status_code \
        == 404
    head = await client.head(tp.directory_path("github"))
    assert head.status_code == 200


@pytest.mark.asyncio
async def test_directory_cache_skips_empty_pages_and_is_capped(db, monkeypatch):
    await _add(db, _row("github", "r", owner="d"))
    assert (await tp.directory_rows(db, "crates", 1))[0] == []
    assert ("crates", 1) not in tp._directory_cache            # empty: never kept
    monkeypatch.setattr(tp, "_DIRECTORY_CACHE_MAX", 2)
    monkeypatch.setattr(tp, "DIRECTORY_PAGE_SIZE", 1)
    await _add(db, *[_row("github", f"x{i}", owner="d", adoption=100 - i) for i in range(3)])
    for page in (1, 2, 3):
        assert (await tp.directory_rows(db, "github", page))[0]
    assert list(tp._directory_cache) == [("github", 2), ("github", 3)]


@pytest.mark.asyncio
async def test_unconfirmed_do_not_connect_page_carries_noindex(client, db):
    """A Do not connect page reached through a link (the directory, say) is indexable
    only once a person confirmed that answer, as the sitemap lists it."""
    from src.models import DncReview
    crit = {"category": "code_execution", "name": "Shell command", "severity": "critical",
            "file_path": "src/server.ts", "line_number": 4}
    row = _row("github", "bad", owner="dnc", decision="do_not_connect", findings=1,
               snapshot={**SNAP, "items": [crit]})
    row.decision_reason = "r"
    await _add(db, row)
    r = await client.get("/api/v1/toolpages/repo/dnc/bad")
    assert r.status_code == 200
    assert r.headers["x-robots-tag"] == "noindex"
    assert "do-not-connect-unconfirmed" in r.headers["x-tool-page-gate"]
    assert '<meta name="robots" content="noindex">' in r.text
    # A review of another reason doesn't count; a confirmed one of this answer does.
    db.add(DncReview(page_key="/check/dnc/bad", page_path="/check/dnc/bad",
                     surface="github", name="dnc/bad", decision_at_review="do_not_connect",
                     reason_at_review="older reason", verdict="confirmed"))
    await db.flush()
    r = await client.get("/api/v1/toolpages/repo/dnc/bad")
    assert r.headers["x-robots-tag"] == "noindex"
    review = (await db.execute(select(DncReview))).scalar_one()
    review.reason_at_review = "r"
    await db.flush()
    r = await client.get("/api/v1/toolpages/repo/dnc/bad")
    assert "x-robots-tag" not in r.headers
    assert '<meta name="robots"' not in r.text


def test_directory_is_under_a_path_robots_allows():
    robots = (ROOT / "web" / "public" / "robots.txt").read_text()
    assert "Allow: /api/v1/public/scan-catalog\n" in robots
    assert tp.directory_path("npm").startswith("/api/v1/public/scan-catalog/")


# --- the preview script -----------------------------------------------------------------

PREVIEW = ROOT / "scripts" / "ops" / "tool_sitemap_preview.py"


def _embedded() -> str:
    tree = ast.parse(PREVIEW.read_text())
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == "_SELECTION_SOURCE" for t in node.targets):
            return ast.literal_eval(node.value)
    raise AssertionError("no _SELECTION_SOURCE in the preview script")


def test_preview_carries_the_module_byte_for_byte():
    assert _embedded() == (ROOT / "src" / "tool_sitemap_selection.py").read_text()


@pytest.mark.asyncio
async def test_preview_prints_the_new_list(db, capsys, monkeypatch):
    spec = importlib.util.spec_from_file_location("tool_sitemap_preview", PREVIEW)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    await _add(db, *_mixed())
    picked = await mod.preview(db, 5, 30)
    out = capsys.readouterr().out
    assert "selection version 3" in out
    assert "/check/m/mcp-a" in out and "mcp" in out
    assert "tier 1 (MCP servers and skills)" in out and "tier 5 (crates)" in out
    assert "tier 2 (frameworks and repos with an MCP server inside)" in out
    assert len(picked) <= 30
    assert [p.path for p in picked] == [p.path for p in await sel.select_pages(db, 30)]
    assert not db.new and not db.dirty                     # read-only


# --- version 3: a repo that IS an MCP server leads one that only contains one ---------

@pytest.mark.parametrize(("owner", "name", "kind", "want"), [
    ("facebook", "react", "mcp", True),                 # an MCP server somewhere inside
    ("microsoft", "vscode", "mcp", True),
    ("microsoft", "playwright-mcp", "mcp", False),      # the name says it is one
    ("modelcontextprotocol", "servers", "mcp", False),  # the owner does
    ("acme", "Model_Context_Protocol-kit", "mcp", False),
    ("kepano", "obsidian-skills", "mcp", False),        # a skills repo
    ("langchain-ai", "langchain", "mcp", True),         # a framework repo with MCP inside
    ("facebook", "react", None, False),                 # not read as MCP at all
    ("facebook", "react", "skill", False),
])
def test_repo_contains_mcp_only(owner, name, kind, want):
    assert sel.repo_contains_mcp_only("github", owner, name, kind) is want
    assert sel.repo_contains_mcp_only("npm", owner, name, kind) is False
    assert sel.tier_two("github", owner, name, kind) is want
    assert sel.tier_two("npm", owner, name, "framework") is True


INSIDE_ROWS = [  # (owner, repo, kind): adoption falls down the list
    ("facebook", "react", "mcp"),
    ("microsoft", "vscode", "mcp"),
    ("microsoft", "playwright-mcp", "mcp"),
    ("langchain-ai", "langchain", "mcp"),
    ("kepano", "obsidian-skills", "mcp"),
    ("plain", "lib", None),
]


@pytest.mark.asyncio
async def test_repos_that_are_mcp_servers_lead_repos_that_contain_one(db):
    await _add(db, *[_row("github", n, owner=o, kind=k, adoption=10**6 - i,
                          snapshot=MCP_SNAP if k else SNAP)
                     for i, (o, n, k) in enumerate(INSIDE_ROWS)])
    got = await sel.select_pages(db, 10)
    assert [(p.path, p.tier) for p in got] == [
        ("/check/microsoft/playwright-mcp", 1),
        ("/check/kepano/obsidian-skills", 1),
        ("/check/facebook/react", 2),
        ("/check/microsoft/vscode", 2),
        ("/check/langchain-ai/langchain", 2),
        ("/check/plain/lib", 4),
    ]


@pytest.mark.asyncio
async def test_contains_only_sql_agrees_with_the_python_rule_before_and_after_t52(db):
    await _add(db, *[_row("github", n, owner=o, kind=k, snapshot=MCP_SNAP if k else SNAP)
                     for o, n, k in INSIDE_ROWS])

    class OldModel:  # CommunityScan as deployed before t52: no tool_kind
        surface = CommunityScan.surface
        owner = CommunityScan.owner
        repo = CommunityScan.repo
        page_snapshot = CommunityScan.page_snapshot
    want = {n for o, n, k in INSIDE_ROWS if sel.repo_contains_mcp_only("github", o, n, k)}
    for model in (CommunityScan, OldModel):
        got = set((await db.execute(select(CommunityScan.repo).where(
            sel._contains_only_sql(model)))).scalars())
        assert got == want == {"react", "vscode", "langchain"}


@pytest.mark.asyncio
async def test_frameworks_follow_mcp_servers_and_skills(db):
    """bb's 12-15 check: 25 framework packages took tier-1 slots while official MCP
    servers (server-slack, mcp-server-supabase) missed the first 150."""
    await _add(db,
               _row("npm", "@langchain/core", adoption=10**8, kind="framework"),
               _row("pypi", "langgraph", adoption=10**7, kind="framework"),
               _row("npm", "@modelcontextprotocol/server-slack", adoption=241_000, kind="mcp"),
               _row("npm", "@supabase/mcp-server-supabase", adoption=225_000, kind="mcp"))
    got = await sel.select_pages(db, 3)
    assert [(p.path, p.tier) for p in got] == [
        ("/check/pkg/npm/@modelcontextprotocol/server-slack", 1),
        ("/check/pkg/npm/@supabase/mcp-server-supabase", 1),
        ("/check/pkg/npm/@langchain/core", 2),
    ]


@pytest.mark.asyncio
async def test_tier_two_sql_agrees_with_the_python_rule_before_and_after_t52(db):
    await _add(db, *[_row(s, n, snapshot=snap, owner=f"t2{i}")
                     for i, (s, n, snap) in enumerate(BACKFILL_ROWS)])
    await db.execute(text(_migration().backfill_sql()))
    rows = (await db.execute(select(CommunityScan.surface, CommunityScan.owner,
                                    CommunityScan.repo, CommunityScan.tool_kind))).all()
    want = {n for s, o, n, k in rows if sel.tier_two(s, o, n, k)}

    class OldModel:  # CommunityScan as deployed before t52: no tool_kind
        surface = CommunityScan.surface
        owner = CommunityScan.owner
        repo = CommunityScan.repo
        page_snapshot = CommunityScan.page_snapshot
    for model in (CommunityScan, OldModel):
        got = set((await db.execute(select(CommunityScan.repo).where(
            sel._tier_two_sql(model)))).scalars())
        assert got == want
