"""One PyPI project, one answer (site audit 2026-12-05, issue 5): typing_extensions read
Safe 74 and typing-extensions Review 74. Names are keyed by their PEP 503 form."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from uuid import uuid4

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from src.package_names import canonical_package_name, pypi_canonical


def test_pep503_form():
    for n in ("typing_extensions", "typing-extensions", "Typing.Extensions",
              "TYPING__-.extensions"):
        assert pypi_canonical(n) == "typing-extensions"
    assert canonical_package_name("pypi", "Typing_Extensions@4.12.2") == \
        "typing-extensions@4.12.2"
    assert canonical_package_name("python", "Foo_Bar") == "foo-bar"
    # other registries keep the name as given
    assert canonical_package_name("npm", "Left_Pad") == "Left_Pad"
    assert canonical_package_name("crates", "serde_json") == "serde_json"
    assert canonical_package_name(None, "a_b") == "a_b"


def test_cache_coords_and_page_path_use_one_spelling():
    from src.api.scan_catalog_router import page_path_for
    from src.scanner.behavioral.trigger import scan_cache_coords

    assert scan_cache_coords("pypi", "pypi", "typing_extensions") == (
        "pypi", "typing-extensions")
    assert scan_cache_coords("npm", "npm", "Left_Pad") == ("npm", "Left_Pad")
    assert page_path_for("pypi", "typing_extensions", "pypi:typing_extensions") == \
        "/check/pkg/pypi/typing-extensions"
    assert page_path_for("npm", "left_pad", None) == "/check/pkg/npm/left_pad"


def _row(repo, decision, score, at, **kw):
    base = {"id": uuid4(), "repo": repo, "decision": decision, "trust_score": score,
            "last_scanned_at": at, "first_scanned_at": at - timedelta(days=1),
            "scan_count": 1, "adoption_score": None, "adoption_count": None,
            "adoption_unit": None}
    base.update(kw)
    return SimpleNamespace(**base)


def test_merge_plan_keeps_the_strictest_answer_and_flags_conflicts():
    from scripts.merge_pypi_spellings import plan, rename_plan

    now = datetime(2026, 12, 5, tzinfo=timezone.utc)
    old = _row("typing_extensions", "review", 74, now - timedelta(days=3), scan_count=4,
               adoption_count=900, adoption_score=90, adoption_unit="downloads/wk")
    new = _row("typing-extensions", "safe", 74, now)
    lone = _row("Foo_Bar", "safe", 90, now)
    fine = _row("requests", "safe", 92, now)
    tie_a = _row("a_b", "safe", 90, now - timedelta(days=1))
    tie_b = _row("a.b", "safe", 91, now)
    merges = {m["name"]: m for m in plan([old, new, lone, fine, tie_a, tie_b])}
    assert set(merges) == {"typing-extensions", "foo-bar", "a-b"}
    m = merges["typing-extensions"]
    assert m["keep"] == old.id and m["drop"] == [new.id]  # Review beats a newer Safe
    assert m["conflict"] is True and merges["a-b"]["conflict"] is False
    assert merges["a-b"]["keep"] == tie_b.id  # same answer: the newest scan
    assert m["values"]["scan_count"] == 5 and m["values"]["repo"] == "typing-extensions"
    assert m["values"]["first_scanned_at"] == old.first_scanned_at
    assert merges["foo-bar"]["drop"] == [] and merges["foo-bar"]["values"]["repo"] == "foo-bar"
    # watches/claims: one per scope, a verified claim is kept
    w = lambda repo, scope, status=None, at=now: SimpleNamespace(  # noqa: E731
        id=uuid4(), repo=repo, watcher_id=scope, entity_id=scope, status=status,
        created_at=at)
    s1, s2 = uuid4(), uuid4()
    a, b, c = w("Foo_Bar", s1), w("foo-bar", s1), w("Foo_Bar", s2)
    ren, drop = rename_plan([a, b, c], "watcher_id")
    assert drop == [a] and ren == [(c.id, "foo-bar")]
    v, p = w("Foo_Bar", s1, "verified"), w("foo-bar", s1, "pending")
    ren, drop = rename_plan([v, p], "entity_id", prefer_verified=True)
    assert drop == [p] and ren == [(v.id, "foo-bar")]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_merge_dry_run_then_apply_with_backup(tmp_path):
    import json

    from sqlalchemy import delete, select
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
    from sqlalchemy.pool import NullPool

    from scripts.merge_pypi_spellings import run
    from src.config import settings
    from src.models import CommunityScan, Entity, RepoClaim, ScanHistory, ToolWatch

    engine = create_async_engine(settings.database_url, poolclass=NullPool)
    session = async_sessionmaker(engine, expire_on_commit=False)
    now = datetime(2026, 12, 5, tzinfo=timezone.utc)
    tag = uuid4().hex[:6]  # this test's own names, so it passes whatever else is stored
    a, b = f"zz_{tag}_ext", f"zz-{tag}-ext"
    canon = f"zz-{tag}-ext"
    eid = uuid4()
    async with session() as db:
        db.add(Entity(id=eid, email=f"merge-{tag}@test.com", display_name="m",
                      type="human", is_active=True, did_web=f"did:web:agentgraph.co:u:{eid}"))
        await db.flush()
        for repo, dec, at in ((a, "review", now - timedelta(days=2)), (b, "safe", now)):
            db.add(CommunityScan(surface="pypi", owner="pypi", repo=repo,
                                 full_name=f"pypi:{repo}", trust_score=74, decision=dec,
                                 last_scanned_at=at))
        db.add_all([ToolWatch(watcher_id=eid, surface="pypi", owner="pypi", repo=a),
                    ToolWatch(watcher_id=eid, surface="pypi", owner="pypi", repo=b),
                    RepoClaim(entity_id=eid, surface="pypi", owner="pypi", repo=a,
                              full_name=f"pypi:{a}", status="verified", verify_code="x"),
                    ScanHistory(surface="pypi", owner="pypi", repo=a, full_name=f"pypi:{a}",
                                trust_score=74)])
        await db.commit()

    def mine(r):
        return r["name"] == canon
    try:
        report = await run(False, session)
        assert [m["keep_spelling"] for m in report["community"] if mine(m)] == [a]
        with pytest.raises(SystemExit):
            await run(True, session)  # --apply needs a backup path
        backup = tmp_path / "backup.json"
        await run(True, session, backup=backup)
        saved = json.loads(backup.read_text())
        assert [r["repo"] for r in saved["community_scans"] if r["repo"] in (a, b)] == [b]
        assert len([r for r in saved["tool_watches"] if r["repo"] in (a, b)]) == 1
        async with session() as db:
            rows = (await db.execute(select(CommunityScan).where(
                CommunityScan.repo.in_([a, b])))).scalars().all()
            assert [(r.repo, r.decision, r.full_name) for r in rows] == [
                (canon, "review", f"pypi:{canon}")]  # the strictest answer kept
            assert [w.repo for w in (await db.execute(select(ToolWatch).where(
                ToolWatch.watcher_id == eid))).scalars()] == [canon]
            claim = (await db.execute(select(RepoClaim).where(
                RepoClaim.entity_id == eid))).scalar_one()
            assert (claim.repo, claim.full_name) == (canon, f"pypi:{canon}")
            hist = (await db.execute(select(ScanHistory).where(
                ScanHistory.full_name == f"pypi:{canon}"))).scalars().all()
            assert len(hist) == 1
        assert not [m for m in (await run(False, session))["community"] if mine(m)]
    finally:
        async with session() as db:
            for model, col in ((CommunityScan, CommunityScan.repo),
                               (ScanHistory, ScanHistory.repo)):
                await db.execute(delete(model).where(col.in_([a, b])))
            await db.execute(delete(ToolWatch).where(ToolWatch.watcher_id == eid))
            await db.execute(delete(RepoClaim).where(RepoClaim.entity_id == eid))
            await db.execute(delete(Entity).where(Entity.id == eid))
            await db.commit()
        await engine.dispose()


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
async def test_crawler_page_redirects_to_the_pep503_spelling(client):
    r = await client.get("/api/v1/toolpages/pkg/pypi/Typing_Extensions",
                         follow_redirects=False)
    assert r.status_code == 301
    assert r.headers["location"] == "/check/pkg/pypi/typing-extensions"
    r = await client.get("/api/v1/toolpages/pkg/pypi/Typing_Extensions?version=4.12.2",
                         follow_redirects=False)
    assert r.headers["location"] == "/check/pkg/pypi/typing-extensions?version=4.12.2"


@pytest.mark.asyncio
async def test_crawler_page_falls_back_to_an_old_spelling_row(client, db):
    """Before the merge script runs, a row stored only under an old spelling still opens
    its PEP 503 page, and the page names the PEP 503 URL."""
    from src.models import CommunityScan

    db.add(CommunityScan(surface="pypi", owner="pypi", repo="Old_Spell.Row",
                         full_name="pypi:Old_Spell.Row", trust_score=74, decision="review",
                         decision_reason="too little code to check: 1 file read",
                         last_scanned_at=datetime.now(timezone.utc)))
    await db.flush()
    r = await client.get("/api/v1/toolpages/pkg/pypi/old-spell-row")
    assert r.status_code == 200 and "Review before you connect" in r.text
    assert 'rel="canonical" href="https://agentavow.com/check/pkg/pypi/old-spell-row"' in r.text
    from src.api.tool_pages_router import _coord_of
    assert _coord_of(SimpleNamespace(surface="pypi", owner="pypi", repo="Old_Spell.Row")
                     ).path == "/check/pkg/pypi/old-spell-row"


@pytest.mark.asyncio
async def test_crawler_page_reads_the_pep503_row(client, db):
    from src.models import CommunityScan

    db.add(CommunityScan(surface="pypi", owner="pypi", repo="typing-extensions",
                         full_name="pypi:typing-extensions", trust_score=74,
                         decision="review",
                         decision_reason="too little code to check: 1 file read",
                         last_scanned_at=datetime.now(timezone.utc)))
    await db.flush()
    r = await client.get("/api/v1/toolpages/pkg/pypi/typing-extensions")
    assert r.status_code == 200 and "Review before you connect" in r.text


@pytest.mark.asyncio
async def test_capture_and_verdict_use_one_spelling(client, db):
    from sqlalchemy import select

    from src.api.public_scan_router import _capture_community_scan
    from src.models import CommunityScan

    data = {"trust_score": 74, "findings": {"critical": 0, "high": 0, "total": 0},
            "metadata": {"files_scanned": 1}}
    await _capture_community_scan("pypi", "Typing_Extensions", data, db, surface="pypi")
    rows = (await db.execute(select(CommunityScan).where(
        CommunityScan.surface == "pypi",
        CommunityScan.repo.in_(["Typing_Extensions", "typing-extensions"])))).scalars().all()
    assert [r.repo for r in rows] == ["typing-extensions"]


def _full_scan(score=90):
    return {"trust_score": score, "trust_tier": "trusted", "scan_result": "clean",
            "recommended_limits": {"requests_per_minute": 60, "max_tokens_per_call": 4000,
                                   "require_user_confirmation": False},
            "findings": {"critical": 0, "high": 0, "medium": 0, "total": 0,
                         "categories": {}, "suppressed_lines": 0, "items": []},
            "positive_signals": [], "category_scores": {}, "package_version": "4.12.2",
            "metadata": {"files_scanned": 40, "primary_language": "python",
                         "has_readme": True, "has_license": True, "has_tests": False,
                         "is_mcp_server": False},
            "scanned_at": "2026-12-04T16:40:00+00:00"}


def _gate_same_subject(signed: str, asked: str) -> bool:
    """sdk/js/src/gate.ts verifyGrade: sameSubject(subject.id, subjectId(server)), which
    trims, drops trailing slashes and lower-cases, nothing more."""
    def norm(x: str) -> str:
        return x.strip().rstrip("/").lower()
    return norm(signed) == norm(asked)


@pytest.mark.asyncio
async def test_signed_subject_is_the_spelling_asked_for(client, monkeypatch):
    """The npm gate compares the signed subject to the coordinate it asked for, so the
    subject keeps the caller's spelling; only the cache key is PEP 503."""
    import base64
    import json

    from src.api import public_scan_router as psr

    monkeypatch.setattr(psr, "_behavioral_block", _no_block)
    await psr._set_cached("pypi", "typing_extensions", _full_scan())
    try:
        for asked in ("typing_extensions", "Typing.Extensions", "typing-extensions"):
            r = await client.get(f"/api/v1/public/scan/package/pypi/{asked}")
            assert r.status_code == 200, r.text
            payload = r.json()["jws"].split(".")[1]
            claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
            subject = claims["subject"]["id"]
            assert _gate_same_subject(subject, f"pypi:{asked}"), (asked, subject)
        # verdict.json signs the asked spelling too, reading the PEP 503 cache entry
        v = (await client.get(
            "/api/v1/public/scan/package/pypi/typing_extensions/verdict.json")).json()
        assert v["coordinate"] == "pypi/typing_extensions" and v["jws"]
    finally:
        from src import cache
        for prefix in (psr._CACHE_PREFIX, psr._STALE_CACHE_PREFIX):
            await cache.invalidate(f"{prefix}pypi/typing-extensions")


async def _no_block(*a, **k):
    return None


class _MemRedis:
    """In-memory stand-in for the async Redis client (get / set), so this runs in the
    unit job with no services and leaves nothing behind."""

    def __init__(self):
        self.store: dict[str, str] = {}

    async def get(self, k):
        return self.store.get(k)

    async def set(self, k, v, ex=None):
        self.store[k] = v


@pytest.mark.asyncio
async def test_cache_reads_fall_back_to_an_old_spelling_key(monkeypatch):
    from src import cache
    from src.api import public_scan_router as psr

    mem = _MemRedis()
    monkeypatch.setattr("src.redis_client.get_redis", lambda: mem)

    # written before keys were PEP 503: under the spelling the caller used
    await cache.set(f"{psr._CACHE_PREFIX}pypi/Old_Spelling.Pkg", {"trust_score": 61})
    await cache.set(f"{psr._STALE_CACHE_PREFIX}pypi/Old_Spelling.Pkg", {"trust_score": 61})
    assert (await psr._get_cached("pypi", "Old_Spelling.Pkg"))["trust_score"] == 61
    assert (await psr._get_stale_cached("pypi", "Old_Spelling.Pkg"))["trust_score"] == 61
    # a new write goes to the PEP 503 key, which is read first
    await psr._set_cached("pypi", "Old_Spelling.Pkg", {"trust_score": 70})
    assert await cache.get(f"{psr._CACHE_PREFIX}pypi/old-spelling-pkg") == {"trust_score": 70}
    assert (await psr._get_cached("pypi", "old_spelling_pkg"))["trust_score"] == 70
    assert psr._cache_keys("npm", "Left_Pad") == ["Left_Pad"]


@pytest.mark.asyncio
async def test_watch_claim_and_drift_use_the_pep503_name():
    from src.api.account_claims_router import _claim_coord

    assert _claim_coord("pypi", "pypi", "Typing_Extensions") == (
        "pypi", "typing-extensions", "pypi:typing-extensions")
    assert _claim_coord("npm", "npm", "Left_Pad") == ("npm", "Left_Pad", "npm:Left_Pad")


@pytest.mark.asyncio
async def test_drift_reads_the_pep503_timeline_under_any_spelling(client, db):
    from src.models import ScanHistory

    db.add(ScanHistory(surface="pypi", owner="pypi", repo="drift-spell-x",
                       full_name="pypi:drift-spell-x", trust_score=70))
    await db.flush()
    for asked in ("drift_spell_x", "Drift.Spell.X", "drift-spell-x"):
        r = await client.get(f"/api/v1/public/drift/pkg/pypi/{asked}")
        assert r.status_code == 200, (asked, r.text)
        assert len(r.json()["history"]) == 1


def test_email_watches_of_different_people_are_never_merged():
    """A watch by email has no watcher_id: grouping on watcher_id alone would put two
    people's watches of the same project in one group and delete one of them."""
    from scripts.merge_pypi_spellings import rename_plan

    now = datetime(2026, 12, 10, tzinfo=timezone.utc)
    w = lambda repo, watcher, ew: SimpleNamespace(  # noqa: E731
        id=uuid4(), repo=repo, watcher_id=watcher, email_watch_id=ew, created_at=now)
    one, two = w("Foo_Bar", None, uuid4()), w("foo-bar", None, uuid4())
    acct = uuid4()
    a, b = w("Foo_Bar", acct, None), w("foo-bar", acct, None)
    ren, drop = rename_plan([one, two, a, b], ("watcher_id", "email_watch_id"))
    assert drop == [a]  # only the account's own duplicate
    assert ren == [(one.id, "foo-bar")]
