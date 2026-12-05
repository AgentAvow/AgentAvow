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


def test_merge_plan_keeps_the_newest_answer():
    from scripts.merge_pypi_spellings import plan

    now = datetime(2026, 12, 5, tzinfo=timezone.utc)
    old = _row("typing_extensions", "safe", 74, now - timedelta(days=3), scan_count=4,
               adoption_count=900, adoption_score=90, adoption_unit="downloads/wk")
    new = _row("typing-extensions", "review", 74, now)
    lone = _row("Foo_Bar", "safe", 90, now)
    fine = _row("requests", "safe", 92, now)
    merges = {m["name"]: m for m in plan([old, new, lone, fine])}
    assert set(merges) == {"typing-extensions", "foo-bar"}
    m = merges["typing-extensions"]
    assert m["keep"] == new.id and m["drop"] == [old.id]
    assert m["values"]["scan_count"] == 5
    assert m["values"]["first_scanned_at"] == old.first_scanned_at
    assert m["values"]["adoption_count"] == 900
    assert merges["foo-bar"]["drop"] == [] and merges["foo-bar"]["values"]["repo"] == "foo-bar"


@pytest.mark.integration
@pytest.mark.asyncio
async def test_merge_dry_run_then_apply():
    from sqlalchemy import delete, select
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
    from sqlalchemy.pool import NullPool

    from scripts.merge_pypi_spellings import run
    from src.config import settings
    from src.models import CommunityScan

    engine = create_async_engine(settings.database_url, poolclass=NullPool)
    session = async_sessionmaker(engine, expire_on_commit=False)
    now = datetime(2026, 12, 5, tzinfo=timezone.utc)
    async with session() as db:
        for repo, dec, at in (("typing_extensions", "safe", now - timedelta(days=2)),
                              ("typing-extensions", "review", now),
                              ("Foo_Bar", "safe", now)):
            db.add(CommunityScan(surface="pypi", owner="pypi", repo=repo,
                                 full_name=f"pypi:{repo}", trust_score=74, decision=dec,
                                 last_scanned_at=at))
        await db.commit()
    assert len(await run(False, session)) == 2
    async with session() as db:
        assert len((await db.execute(select(CommunityScan))).scalars().all()) == 3
    await run(True, session)
    async with session() as db:
        got = {r.repo: r for r in (await db.execute(select(CommunityScan))).scalars()}
    assert set(got) == {"typing-extensions", "foo-bar"}
    assert got["typing-extensions"].decision == "review"
    assert got["typing-extensions"].full_name == "pypi:typing-extensions"
    assert await run(False, session) == []
    async with session() as db:
        await db.execute(delete(CommunityScan))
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


@pytest.mark.asyncio
async def test_crawler_page_finds_a_row_stored_under_another_spelling(client, db):
    from src.models import CommunityScan

    db.add(CommunityScan(surface="pypi", owner="pypi", repo="typing_extensions",
                         full_name="pypi:typing_extensions", trust_score=74,
                         decision="review",
                         decision_reason="too little code to check: 1 file read",
                         last_scanned_at=datetime.now(timezone.utc)))
    await db.flush()
    r = await client.get("/api/v1/toolpages/pkg/pypi/typing-extensions")
    assert r.status_code == 200 and "Review before you connect" in r.text


@pytest.mark.asyncio
async def test_capture_and_verdict_use_one_spelling(client, db):
    from sqlalchemy import select

    from src.api.public_scan_router import _capture_community_scan, _set_cached
    from src.models import CommunityScan

    data = {"trust_score": 74, "findings": {"critical": 0, "high": 0, "total": 0},
            "metadata": {"files_scanned": 1}}
    await _capture_community_scan("pypi", "Typing_Extensions", data, db, surface="pypi")
    rows = (await db.execute(select(CommunityScan).where(
        CommunityScan.surface == "pypi"))).scalars().all()
    assert [r.repo for r in rows] == ["typing-extensions"]
    await _set_cached("pypi", "zz-spell-test", {"trust_score": 74})
    a = (await client.get("/api/v1/public/scan/package/pypi/ZZ_spell.test/verdict.json"))
    b = (await client.get("/api/v1/public/scan/package/pypi/zz-spell-test/verdict.json"))
    assert a.json()["coordinate"] == b.json()["coordinate"] == "pypi/zz-spell-test"
