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
         status: str = "ok", listed: int | None = None,
         selection: int | None = grow.SELECTION_VERSION) -> GscRun:
    """``selection=None``: a run saved before selection versions were recorded."""
    indexed = round(ratio * inspected)
    counts = {"tools": {"listed": size if listed is None else listed,
                        "inspected": inspected, "indexed": indexed, "errors": 0},
              "pages": {"listed": 10, "inspected": 10, "indexed": 10, "errors": 0},
              grow.SIZE_KEY: size}
    if selection is not None:
        counts[grow.SELECTION_KEY] = selection
    return GscRun(id=uuid.uuid4(), started_at=started, status=status, trigger="scheduled",
                  property="sc-domain:agentavow.com", counts=counts)


WEEK_AGO = NOW - timedelta(days=7)


def _pair(newer: GscRun, older: GscRun) -> list[GscRun]:
    """Two weekly runs, newest first."""
    older.started_at = newer.started_at - timedelta(days=7)
    return [newer, older]


@pytest.fixture(autouse=True)
def _floor(monkeypatch):
    monkeypatch.setattr(settings, "tool_pages_sitemap_size", 150)
    monkeypatch.setattr(settings, "tool_pages_sitemap_max", 1200)
    tp.reset_index_cache()
    yield
    tp.reset_index_cache()


# ── the step rule ────────────────────────────────────────────────────────────


def test_ladder_next_step_and_ceiling(monkeypatch):
    assert grow.LADDER == (150, 300, 600, 1200, 2500, 5000, 10000)
    assert grow.next_step(150) == 300 and grow.next_step(600) == 1200
    assert grow.next_step(200) == 300          # a floor between rungs steps to the next
    assert grow.next_step(1200) is None        # TOOL_PAGES_SITEMAP_MAX (1,200) is the top
    monkeypatch.setattr(settings, "tool_pages_sitemap_max", 10000)
    assert grow.next_step(5000) == 10000
    assert grow.next_step(10000) is None and grow.next_step(20000) is None
    monkeypatch.setattr(settings, "tool_pages_sitemap_max", 50000)
    assert grow.max_size() == 10000            # never past the ladder's top


def test_two_runs_a_week_apart_at_threshold_and_same_size_step_up():
    runs = _pair(_run(0.70, 150), _run(0.9, 150))
    assert grow.decide_step(runs, 150, None, NOW) == 300


@pytest.mark.parametrize("runs", [
    [_run(0.95, 150)],                                                # only one run
    _pair(_run(0.69, 150), _run(0.95, 150)),                          # newest below
    _pair(_run(0.95, 150), _run(0.60, 150)),                          # older below
    _pair(_run(0.95, 150), _run(0.95, 50)),                           # older size
    _pair(_run(0.95, 300), _run(0.95, 300)),                          # another size
    _pair(_run(0.95, 150, inspected=5), _run(0.95, 150)),             # too few inspected
    _pair(_run(0.95, 150, inspected=0), _run(0.95, 150)),             # nothing inspected
    _pair(_run(0.95, 150, status="partial"), _run(0.95, 150)),        # not complete
    _pair(_run(0.95, 150, listed=134), _run(0.95, 150)),              # < 90% of the size
    [_run(0.95, 150), _run(0.95, 150, started=NOW - timedelta(days=5))],  # same week
    _pair(_run(0.95, 150), _run(0.95, 150, selection=None)),          # older: version 1
    _pair(_run(0.95, 150, selection=1), _run(0.95, 150)),             # newer: version 1
    _pair(_run(0.95, 150, selection=None), _run(0.95, 150, selection=None)),  # both v1
    _pair(_run(0.95, 150, selection=2), _run(0.95, 150, selection=2)),  # an older version
    _pair(_run(0.95, 150, selection=2), _run(0.95, 150)),             # older: version 2
    _pair(_run(0.95, 150, selection=4), _run(0.95, 150, selection=4)),  # another version
])
def test_no_step_unless_every_condition_holds(runs):
    assert grow.decide_step(runs, 150, None, NOW) is None


def test_selection_version_is_read_from_the_run_and_defaults_to_one():
    assert grow.SELECTION_VERSION == 3
    assert grow.run_selection(_run(0.9, 150)) == 3
    assert grow.run_selection(_run(0.9, 150, selection=None)) == 1
    assert grow.run_selection(_run(0.9, 150, selection=True)) == 1   # never a bool


@pytest.mark.asyncio
async def test_runs_of_the_old_selection_never_count_toward_a_step(db):
    """Two old-selection runs, then one at version 2: no step until a second run at
    version 2 (a week later) compares like with like."""
    db.add_all([_run(0.95, 150, started=NOW - timedelta(days=14), selection=None),
                _run(0.95, 150, started=NOW - timedelta(days=7), selection=None),
                _run(0.95, 150, started=NOW)])
    await db.flush()
    assert await grow.maybe_step(db, NOW + timedelta(hours=1)) is None
    db.add(_run(0.95, 150, started=NOW + timedelta(days=7)))
    await db.flush()
    assert await grow.maybe_step(db, NOW + timedelta(days=7, hours=1)) == 300


def test_runs_six_days_apart_and_ninety_percent_full_are_enough():
    runs = [_run(0.95, 150, listed=135),
            _run(0.95, 150, started=NOW - timedelta(days=6))]
    assert grow.decide_step(runs, 150, None, NOW) == 300


def test_small_sitemap_counts_every_url_inspected(monkeypatch):
    monkeypatch.setattr(settings, "tool_pages_sitemap_size", 4)
    runs = _pair(_run(1.0, 4, inspected=4), _run(1.0, 4, inspected=4))
    assert grow.decide_step(runs, 4, None, NOW) == 150


def test_one_step_a_week_and_top_of_ladder(monkeypatch):
    runs = _pair(_run(0.95, 300), _run(0.95, 300))
    assert grow.decide_step(runs, 300, NOW - timedelta(days=6), NOW) is None
    assert grow.decide_step(runs, 300, NOW - timedelta(days=7), NOW) == 600
    assert grow.decide_step(_pair(_run(1.0, 1200), _run(1.0, 1200)), 1200, None, NOW) is None
    monkeypatch.setattr(settings, "tool_pages_sitemap_max", 10000)
    assert grow.decide_step(_pair(_run(1.0, 10000), _run(1.0, 10000)), 10000, None,
                            NOW) is None


def test_sampled_run_counts_by_its_sample(monkeypatch):
    """Above the URL Inspection budget a run inspects a sample: its ratio decides."""
    monkeypatch.setattr(settings, "tool_pages_sitemap_max", 10000)
    runs = _pair(_run(0.8, 5000, inspected=1400), _run(0.75, 5000, inspected=1400))
    for r in runs:
        r.sampled = True
    assert grow.decide_step(runs, 5000, None, NOW) == 10000


def test_floor_vs_stored_vs_ceiling(monkeypatch):
    assert grow.effective_size(None) == 150
    assert grow.effective_size(600) == 600
    monkeypatch.setattr(settings, "tool_pages_sitemap_size", 1000)
    assert grow.effective_size(600) == 1000
    assert grow.effective_size(2500) == 1200   # a stored step above the ceiling is capped
    monkeypatch.setattr(settings, "tool_pages_sitemap_size", 5000)
    assert grow.effective_size(None) == 1200


@pytest.mark.asyncio
async def test_maybe_step_stores_logs_and_waits_for_runs_at_the_new_size(db, caplog):
    db.add_all(_pair(_run(0.75, 150), _run(0.80, 150)))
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
    monkeypatch.setattr(settings, "tool_pages_sitemap_size", 600)
    assert await grow.current_size(db) == 600
    s = await grow.summary(db)
    assert s["size"] == 600 and s["next_size"] == 1200 and s["last_step_at"] == NOW
    assert s["max"] == 1200


@pytest.mark.asyncio
async def test_state_read_error_leaves_the_session_usable(db, monkeypatch):
    from sqlalchemy import literal_column

    from src import models

    class Broken:
        size = models.ToolSitemapStep.size
        stepped_at = literal_column("no_such_column")
    monkeypatch.setattr(models, "ToolSitemapStep", Broken)
    st = await grow.state(db)
    assert st.stored is None and st.size == 150
    # The failed read rolled back only its savepoint: the session still works.
    assert (await db.execute(select(GscRun))).scalars().all() == []


@pytest.mark.asyncio
async def test_weekly_run_records_its_size_and_steps(db, monkeypatch):
    from tests.test_gsc_report import B64, TOOL_URLS, _google, _nosleep

    monkeypatch.setattr(settings, "gsc_service_account_json", B64)
    monkeypatch.setattr(settings, "tool_pages_sitemap_size", 4)

    async def fake_tool_urls(db):
        return list(TOOL_URLS)
    monkeypatch.setattr(g, "tool_urls", fake_tool_urls)
    db.add(_run(1.0, 4, inspected=4, started=datetime.now(timezone.utc) - timedelta(days=7)))
    await db.flush()
    transport, _ = _google(set(TOOL_URLS))
    out = await g.run_report(db, transport=transport, sleep=_nosleep)
    assert out["status"] == "ok"
    run = await db.get(GscRun, uuid.UUID(out["run_id"]))
    assert run.counts[grow.SIZE_KEY] == 4
    assert run.counts[grow.SELECTION_KEY] == grow.SELECTION_VERSION == 3
    assert await grow.current_size(db) == 150


@pytest.mark.asyncio
async def test_run_records_the_size_its_url_list_was_built_at(db, monkeypatch):
    """The run rebuilds the index first, so a stale cached list at another size never
    gets recorded under the current size."""
    from tests.test_gsc_report import B64, _google, _nosleep

    monkeypatch.setattr(settings, "gsc_service_account_json", B64)
    stale = tp.IndexBuild([], 999, NOW, 0.0, 10**12)
    monkeypatch.setattr(tp, "_index_cache", stale)
    db.add(_row("o1"))
    await db.flush()
    transport, _ = _google(set())
    out = await g.run_report(db, transport=transport, sleep=_nosleep)
    run = await db.get(GscRun, uuid.UUID(out["run_id"]))
    assert run.counts[grow.SIZE_KEY] == 150
    assert run.counts["tools"]["listed"] == 1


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
async def test_only_an_explicit_zero_files_read_is_thin(client, db):
    """A clean page whose snapshot says it read 0 files is thin. A missing snapshot (rows
    scanned before t35) or a missing count is unknown, not thin (as verdict.py reads
    it), so those pages stay indexable and listed."""
    no_count = {k: v for k, v in SNAP.items() if k != "files_scanned"}
    db.add_all([
        _row("full"),
        _row("nosnap", snapshot=None),                                   # NULL snapshot
        _row("nofield", snapshot=no_count),                              # no files_scanned
        _row("noread", snapshot={**SNAP, "files_scanned": 0}),           # read nothing
        _row("mcp", surface="mcp", repo="https://mcp.example.com/mcp",
             snapshot={**SNAP, "files_scanned": 0}),                     # reads tools
    ])
    await db.flush()
    locs = _locs((await client.get("/api/v1/toolpages/sitemap.xml")).text)
    for owner in ("full", "nosnap", "nofield"):
        assert f"https://agentavow.com/check/{owner}/tool" in locs
    assert not [u for u in locs if "noread" in u]
    assert any("mcp.example.com" in u for u in locs)
    r = await client.get("/api/v1/toolpages/repo/noread/tool")
    assert r.status_code == 200 and r.headers["x-robots-tag"] == "noindex"
    assert "nothing-read-on-record" in r.headers["x-tool-page-gate"]
    for owner in ("nosnap", "nofield"):
        r = await client.get(f"/api/v1/toolpages/repo/{owner}/tool")
        assert "x-robots-tag" not in r.headers, owner


def test_read_nothing_needs_an_explicit_zero():
    assert tp._read_nothing({"files_scanned": 0})
    for snap in (None, {}, {"files_scanned": None}, {"files_scanned": 3},
                 {"files_scanned": False}, {"files_scanned": "0"}):
        assert not tp._read_nothing(snap), snap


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
    got = rep.tool_sitemap.model_dump()
    built_at, took = got.pop("index_built_at"), got.pop("index_build_seconds")
    assert got == {"size": 300, "listed": 1, "floor": 150, "max": 1200, "next_size": 600,
                   "threshold": 0.7, "last_step_at": NOW}
    assert built_at is not None and took is not None and took >= 0


# ── the index cache: stale-while-revalidate, build stats ─────────────────────────


@pytest.mark.asyncio
async def test_expired_list_is_served_while_one_rebuild_runs(db, monkeypatch, caplog):
    await _seed(db, 2)
    with caplog.at_level("INFO", logger="src.api.tool_pages_router"):
        first = await tp.index_build(db)
    assert len(first.pages) == 2 and first.size == 150
    assert "Tool page index built: 2 pages listed (size 150)" in caplog.text
    assert tp.index_stats()["index_build_seconds"] is not None
    spawned: list[int] = []
    monkeypatch.setattr(tp, "_spawn_rebuild", lambda: spawned.append(1))
    tp.expire_index_cache()
    db.add(_row("late", adoption=10**6))
    await db.flush()
    # Expired: the old list comes back at once and a rebuild is started behind it.
    assert [p.path for p in await tp.indexed_pages(db)] == [p.path for p in first.pages]
    assert spawned == [1]
    # The rebuild (here run in place) replaces the list.
    rebuilt = await tp._build(db)
    assert len(rebuilt.pages) == 3 and (await tp.indexed_pages(db))[0].path == "/check/late/tool"


@pytest.mark.asyncio
async def test_failed_rebuild_keeps_the_good_list_and_retries(db, monkeypatch):
    await _seed(db, 2)
    good = await tp.index_build(db)
    assert len(good.pages) == 2
    tp.expire_index_cache()

    async def broken(*a, **k):
        raise RuntimeError("db blip")
    real_execute = db.execute
    monkeypatch.setattr(db, "execute", broken)
    kept = await tp._build(db)                   # the rebuild's read fails
    assert kept is good and tp._index_cache is good
    assert len(kept.pages) == 2 and kept.expires <= 0  # still expired: next read retries
    spawned: list[int] = []
    monkeypatch.setattr(tp, "_spawn_rebuild", lambda: spawned.append(1))
    assert len(await tp.indexed_pages(db)) == 2 and spawned == [1]
    monkeypatch.setattr(db, "execute", real_execute)
    assert len((await tp._build(db)).pages) == 2 and tp._index_cache is not good


@pytest.mark.asyncio
async def test_first_build_failure_is_empty_and_uncached(db, monkeypatch):
    async def broken(*a, **k):
        raise RuntimeError("db blip")
    monkeypatch.setattr(db, "execute", broken)
    assert (await tp.index_build(db)).pages == []
    assert tp._index_cache is None


@pytest.mark.asyncio
async def test_one_background_rebuild_at_a_time(monkeypatch):
    import asyncio

    started: list[int] = []
    gate = asyncio.Event()

    async def slow():
        started.append(1)
        await gate.wait()
    monkeypatch.setattr(tp, "_rebuild_in_background", slow)
    monkeypatch.setattr(tp, "_rebuild_task", None)
    tp._spawn_rebuild()
    tp._spawn_rebuild()
    await asyncio.sleep(0)
    assert started == [1]
    gate.set()
    await tp._rebuild_task


def test_split_only_past_the_file_cap(monkeypatch):
    monkeypatch.setattr(settings, "tool_pages_sitemap_file_cap", 10000)
    assert not tp.tool_sitemap_split(10000)
    assert tp.tool_sitemap_files(10000) == ["https://agentavow.com/sitemap-tools.xml"]
    assert tp.tool_sitemap_split(10001)
    assert tp.tool_sitemap_files(10001)[-1] == "https://agentavow.com/sitemap-tools-2.xml"


def test_tile_shows_listed_next_step_and_last_step():
    tsx = (ROOT / "web/src/rebrand/pages/AdminSearchConsole.tsx").read_text()
    assert "Tool pages listed: {fmt(s.listed)}" in tsx
    assert "indexed two weeks running" in tsx and "last step" in tsx
    assert "index built in" in tsx and "TOOL_PAGES_SITEMAP_MAX" in tsx


def test_nginx_serves_the_index_and_numbered_files_from_the_backend():
    conf = (ROOT / "nginx/nginx.conf").read_text()
    assert "proxy_pass $backend/api/v1/toolpages/sitemap-index.xml;" in conf
    block = conf[conf.index("location = /sitemap.xml {"):]
    block = block[:block.index("}")]
    # A backend that errors OR doesn't have the route (404, e.g. a rollback) falls back
    # to the static index instead of sending Google a JSON error.
    assert "proxy_intercept_errors on;" in block
    assert "error_page 404 500 502 503 504 = @sitemap_static;" in block
    assert 'location ~ "^/sitemap-tools-(?<tools_part>[0-9]{1,4})\\.xml$"' in conf
    assert "proxy_pass $backend/api/v1/toolpages/sitemap-$tools_part.xml;" in conf
    assert "proxy_pass $backend/api/v1/toolpages/sitemap.xml;" in conf
