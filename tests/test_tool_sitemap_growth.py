"""The tool sitemap grows by itself as Google indexes it (src/tool_sitemap_growth.py).

The step rule (two complete runs in a row at >= 70% indexed, both at the size in use, at
most one step a week, up a fixed ladder), the floor setting against the stored step, the
split into numbered sitemap files with /sitemap.xml listing them, the separate Browse
cap, the thin-page guard, the light ranking query, and the admin API shape.
"""
from __future__ import annotations

import re
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import event, select

from src import gsc_report as g
from src import tool_sitemap_growth as grow
from src.api import tool_pages_router as tp
from src.config import settings
from src.database import get_db
from src.main import app
from src.models import CommunityScan, GscRun, ToolSitemapStep

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 12, 14, 9, 0, tzinfo=timezone.utc)
RECENT = datetime(2026, 11, 20, 12, 0, tzinfo=timezone.utc)
SNAP = {"tool_description": "A tool.", "items": [], "files_scanned": 40,
        "is_mcp_server": False}


def _run(ratio: float, size: int, *, inspected: int = 100, started: datetime = NOW,
         status: str = "ok") -> GscRun:
    indexed = round(ratio * inspected)
    counts = {"tools": {"listed": size, "inspected": inspected, "indexed": indexed,
                        "errors": 0},
              "pages": {"listed": 10, "inspected": 10, "indexed": 10, "errors": 0},
              grow.SIZE_KEY: size}
    return GscRun(id=uuid.uuid4(), started_at=started, status=status, trigger="scheduled",
                  property="sc-domain:agentavow.com", counts=counts)


@pytest.fixture(autouse=True)
def _floor(monkeypatch):
    monkeypatch.setattr(settings, "tool_pages_sitemap_size", 150)
    tp.reset_index_cache()
    yield
    tp.reset_index_cache()


# ── the step rule ────────────────────────────────────────────────────────────


def test_ladder_and_next_step():
    assert grow.LADDER == (150, 300, 600, 1200, 2500, 5000, 10000)
    assert grow.next_step(150) == 300 and grow.next_step(5000) == 10000
    assert grow.next_step(200) == 300          # a floor between rungs steps to the next
    assert grow.next_step(10000) is None and grow.next_step(20000) is None


def test_two_runs_at_threshold_and_same_size_step_up():
    runs = [_run(0.70, 150), _run(0.9, 150, started=NOW - timedelta(days=7))]
    assert grow.decide_step(runs, 150, None, NOW) == 300


@pytest.mark.parametrize("runs", [
    [_run(0.95, 150)],                                           # only one run
    [_run(0.69, 150), _run(0.95, 150)],                          # newest below
    [_run(0.95, 150), _run(0.60, 150)],                          # older below
    [_run(0.95, 150), _run(0.95, 50)],                           # older run, older size
    [_run(0.95, 300), _run(0.95, 300)],                          # runs at another size
    [_run(0.95, 150, inspected=5), _run(0.95, 150)],             # too few inspected
    [_run(0.95, 150, inspected=0), _run(0.95, 150)],             # nothing inspected
    [_run(0.95, 150, status="partial"), _run(0.95, 150)],        # not complete
])
def test_no_step_unless_every_condition_holds(runs):
    assert grow.decide_step(runs, 150, None, NOW) is None


def test_small_sitemap_counts_every_url_inspected():
    runs = [_run(1.0, 150, inspected=4), _run(1.0, 150, inspected=4)]
    for r in runs:
        r.counts["tools"]["listed"] = 4
    assert grow.decide_step(runs, 150, None, NOW) == 300


def test_one_step_a_week_and_top_of_ladder():
    runs = [_run(0.95, 300), _run(0.95, 300)]
    assert grow.decide_step(runs, 300, NOW - timedelta(days=6), NOW) is None
    assert grow.decide_step(runs, 300, NOW - timedelta(days=7), NOW) == 600
    top = [_run(1.0, 10000), _run(1.0, 10000)]
    assert grow.decide_step(top, 10000, None, NOW) is None


def test_sampled_run_counts_by_its_sample():
    """Above the URL Inspection budget a run inspects a sample: its ratio decides."""
    runs = [_run(0.8, 5000, inspected=1400), _run(0.75, 5000, inspected=1400)]
    for r in runs:
        r.sampled = True
    assert grow.decide_step(runs, 5000, None, NOW) == 10000


def test_floor_vs_stored(monkeypatch):
    assert grow.effective_size(None) == 150
    assert grow.effective_size(600) == 600
    monkeypatch.setattr(settings, "tool_pages_sitemap_size", 1000)
    assert grow.effective_size(600) == 1000


@pytest.mark.asyncio
async def test_maybe_step_stores_logs_and_waits_for_runs_at_the_new_size(db, caplog):
    db.add_all([_run(0.80, 150, started=NOW - timedelta(days=7)), _run(0.75, 150)])
    await db.flush()
    with caplog.at_level("INFO", logger="src.tool_sitemap_growth"):
        assert await grow.maybe_step(db, NOW) == 300
    assert "stepped up from 150 to 300" in caplog.text
    st = await grow.state(db)
    assert st.size == 300 and st.stepped_at == NOW
    step = (await db.execute(select(ToolSitemapStep))).scalar_one()
    assert step.previous_size == 150 and step.ratios == [0.75, 0.8]
    # A week on, the same two runs (taken at 150) never count for 300.
    assert await grow.maybe_step(db, NOW + timedelta(days=8)) is None
    # Two complete runs at 300; a partial run in between is skipped, not a break.
    db.add_all([_run(0.9, 300, started=NOW + timedelta(days=7)),
                _run(0.1, 300, started=NOW + timedelta(days=10), status="partial"),
                _run(0.9, 300, started=NOW + timedelta(days=14))])
    await db.flush()
    assert await grow.maybe_step(db, NOW + timedelta(days=14, hours=1)) == 600
    assert (await grow.summary(db))["next_size"] == 1200


@pytest.mark.asyncio
async def test_floor_above_stored_wins(db, monkeypatch):
    db.add(ToolSitemapStep(id=uuid.uuid4(), stepped_at=NOW, previous_size=150, size=300))
    await db.flush()
    assert await grow.current_size(db) == 300
    monkeypatch.setattr(settings, "tool_pages_sitemap_size", 2500)
    assert await grow.current_size(db) == 2500
    s = await grow.summary(db)
    assert s["size"] == 2500 and s["next_size"] == 5000 and s["last_step_at"] == NOW


@pytest.mark.asyncio
async def test_weekly_run_records_its_size_and_steps(db, monkeypatch):
    from tests.test_gsc_report import B64, TOOL_URLS, _google, _nosleep

    monkeypatch.setattr(settings, "gsc_service_account_json", B64)

    async def fake_tool_urls(db):
        return list(TOOL_URLS)
    monkeypatch.setattr(g, "tool_urls", fake_tool_urls)
    earlier = _run(1.0, 150, inspected=4, started=datetime.now(timezone.utc) - timedelta(days=7))
    earlier.counts["tools"]["listed"] = 4
    db.add(earlier)
    await db.flush()
    transport, _ = _google(set(TOOL_URLS))
    out = await g.run_report(db, transport=transport, sleep=_nosleep)
    assert out["status"] == "ok"
    run = await db.get(GscRun, uuid.UUID(out["run_id"]))
    assert run.counts[grow.SIZE_KEY] == 150
    assert await grow.current_size(db) == 300


# ── the sitemap files, the index and Browse ────────────────────────────────────


@pytest_asyncio.fixture
async def client(db, monkeypatch):
    from src.scanner.behavioral import trigger

    async def _none(*a, **k):
        return None
    monkeypatch.setattr(trigger, "cached_scan_data", _none)
    monkeypatch.setattr("src.api.scan_catalog_router._get_catalog",
                        lambda: {"rows": [], "static_by_key": {}})

    async def override_get_db():
        yield db
    app.dependency_overrides[get_db] = override_get_db
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac
    app.dependency_overrides.clear()


def _row(owner: str, *, adoption: int = 10, snapshot: dict | None = SNAP,
         surface: str = "github", repo: str = "tool") -> CommunityScan:
    full = repo if surface == "mcp" else f"{owner}/{repo}"
    return CommunityScan(surface=surface, owner=owner, repo=repo, full_name=full,
                         trust_score=90, decision="safe", decision_reason="ok", critical=0,
                         high=0, findings_count=0, page_snapshot=snapshot,
                         adoption_count=adoption, first_scanned_at=RECENT,
                         last_scanned_at=RECENT)


async def _seed(db, n: int) -> None:
    db.add_all([_row(f"o{i}", adoption=1000 - i) for i in range(n)])
    await db.flush()


def _locs(text: str) -> list[str]:
    return re.findall(r"<loc>([^<]+)</loc>", text)


@pytest.mark.asyncio
async def test_one_file_while_it_fits(client, db):
    await _seed(db, 3)
    r = await client.get("/api/v1/toolpages/sitemap.xml")
    assert "<urlset" in r.text and len(_locs(r.text)) == 3
    idx = await client.get("/api/v1/toolpages/sitemap-index.xml")
    assert "<sitemapindex" in idx.text
    assert _locs(idx.text) == ["https://agentavow.com/sitemap-pages.xml",
                               "https://agentavow.com/sitemap-tools.xml"]


@pytest.mark.asyncio
async def test_split_into_numbered_files_listed_in_the_index(client, db, monkeypatch):
    monkeypatch.setattr(settings, "tool_pages_sitemap_file_cap", 2)
    await _seed(db, 5)
    parts = [f"https://agentavow.com/sitemap-tools-{n}.xml" for n in (1, 2, 3)]
    r = await client.get("/api/v1/toolpages/sitemap.xml")
    assert r.status_code == 200 and "<sitemapindex" in r.text and "<urlset" not in r.text
    assert _locs(r.text) == parts
    got: list[str] = []
    for n in (1, 2, 3):
        part = await client.get(f"/api/v1/toolpages/sitemap-{n}.xml")
        assert part.status_code == 200 and "<urlset" in part.text
        got += _locs(part.text)
    assert len(got) == 5 == len(set(got))
    assert got[0] == "https://agentavow.com/check/o0/tool"
    for bad in (0, 4):
        assert (await client.get(f"/api/v1/toolpages/sitemap-{bad}.xml")).status_code == 404
    idx = await client.get("/api/v1/toolpages/sitemap-index.xml")
    assert _locs(idx.text) == ["https://agentavow.com/sitemap-pages.xml", *parts]


def test_file_cap_never_passes_the_protocol_limit(monkeypatch):
    monkeypatch.setattr(settings, "tool_pages_sitemap_file_cap", 90_000)
    assert len(tp.tool_sitemap_files(60_000)) == 2


@pytest.mark.asyncio
async def test_stored_step_lists_more_than_the_floor(client, db, monkeypatch):
    monkeypatch.setattr(settings, "tool_pages_sitemap_size", 2)
    await _seed(db, 4)
    assert len(_locs((await client.get("/api/v1/toolpages/sitemap.xml")).text)) == 2
    db.add(ToolSitemapStep(id=uuid.uuid4(), stepped_at=NOW, previous_size=2, size=300))
    await db.flush()
    tp.reset_index_cache()
    assert len(_locs((await client.get("/api/v1/toolpages/sitemap.xml")).text)) == 4


@pytest.mark.asyncio
async def test_browse_links_are_capped_apart_from_the_sitemap(client, db, monkeypatch):
    monkeypatch.setattr(settings, "tool_pages_browse_links", 2)
    await _seed(db, 3)
    links = (await client.get("/api/v1/public/scan-catalog/tool-pages")).json()["pages"]
    assert [p["path"] for p in links] == ["/check/o0/tool", "/check/o1/tool"]
    assert len(_locs((await client.get("/api/v1/toolpages/sitemap.xml")).text)) == 3


@pytest.mark.asyncio
async def test_thin_pages_are_not_listed_and_carry_noindex(client, db):
    db.add_all([
        _row("full"),
        _row("nosnap", snapshot=None),                                   # nothing stored
        _row("noread", snapshot={**SNAP, "files_scanned": 0}),           # read nothing
        _row("mcp", surface="mcp", repo="https://mcp.example.com/mcp",
             snapshot={**SNAP, "files_scanned": None}),                  # reads tools
    ])
    await db.flush()
    locs = _locs((await client.get("/api/v1/toolpages/sitemap.xml")).text)
    assert "https://agentavow.com/check/full/tool" in locs
    assert not [u for u in locs if "nosnap" in u or "noread" in u]
    assert any("mcp.example.com" in u for u in locs)
    r = await client.get("/api/v1/toolpages/repo/nosnap/tool")
    assert r.status_code == 200 and r.headers["x-robots-tag"] == "noindex"
    assert "nothing-read-on-record" in r.headers["x-tool-page-gate"]


@pytest.mark.asyncio
async def test_index_ranking_reads_light_columns(client, db, monkeypatch):
    """The ranking reads up to size*4 rows without page_snapshot; snapshots are read only
    for the chunks walked until the size is filled."""
    monkeypatch.setattr(settings, "tool_pages_sitemap_size", 3)
    await _seed(db, 12)
    seen: list[str] = []

    def _log(conn, cursor, statement, *a):
        if "community_scans" in statement:
            seen.append(statement)
    engine = db.bind.sync_engine if hasattr(db.bind, "sync_engine") else db.bind.engine.sync_engine
    event.listen(engine, "before_cursor_execute", _log)
    try:
        pages = await tp.indexed_pages(db)
    finally:
        event.remove(engine, "before_cursor_execute", _log)
    assert len(pages) == 3
    ranking = [q for q in seen if "adoption_count DESC" in q]
    assert ranking and not [q for q in ranking if "page_snapshot" in q]
    assert [q for q in seen if "page_snapshot" in q and "IN (" in q.upper()]


# ── the admin tile and nginx ──────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_admin_report_carries_the_tool_sitemap(db):
    db.add(ToolSitemapStep(id=uuid.uuid4(), stepped_at=NOW, previous_size=150, size=300))
    db.add(_row("o1"))
    await db.flush()
    from src.api.admin_gsc_router import GscReport
    rep = GscReport.model_validate(await g.report(db))
    assert rep.tool_sitemap is not None
    assert rep.tool_sitemap.model_dump() == {"size": 300, "listed": 1, "floor": 150,
                                             "next_size": 600, "threshold": 0.7,
                                             "last_step_at": NOW}


def test_tile_shows_listed_next_step_and_last_step():
    tsx = (ROOT / "web/src/rebrand/pages/AdminSearchConsole.tsx").read_text()
    assert "Tool pages listed: {fmt(s.listed)}" in tsx
    assert "indexed two weeks running" in tsx and "last step" in tsx


def test_nginx_serves_the_index_and_numbered_files_from_the_backend():
    conf = (ROOT / "nginx/nginx.conf").read_text()
    assert "proxy_pass $backend/api/v1/toolpages/sitemap-index.xml;" in conf
    assert "error_page 500 502 503 504 = @sitemap_static;" in conf
    assert 'location ~ "^/sitemap-tools-(?<tools_part>[0-9]{1,4})\\.xml$"' in conf
    assert "proxy_pass $backend/api/v1/toolpages/sitemap-$tools_part.xml;" in conf
    assert "proxy_pass $backend/api/v1/toolpages/sitemap.xml;" in conf
