"""Follow-ups to the automatic catalog listing (src/api/account_claims_router.py):

- Unlist always wins over the automatic listing, queued or running
  (``owner_unlisted``), and only an owner's Unlist or a claim gone private makes a
  listing remove a catalog row.
- A listing stuck in ``listing`` is retried by the drain after a while; one its owner
  unlisted never is.
- A listing whose public scan is still checking goes back in the queue for a day
  from its first attempt; other errors end it.
- A repo GitHub reports private loses its catalog row, its drift history and (after
  the commit) its cached public copies. Making a private report non-public, or
  removing a private claim, purges cached copies only when GitHub says the repo
  isn't public, and never deletes history.
- An owner's published private report keeps the listing, whichever account owns it.

No network: scans and GitHub are stubbed."""
from __future__ import annotations

import asyncio
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock

import pytest
import pytest_asyncio
from fastapi import HTTPException
from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select, update

import src.api.account_claims_router as cr
import src.api.public_scan_router as psr
import src.database
from src import cache
from src.api.auth_service import create_access_token
from src.database import get_db
from src.main import app
from src.models import (
    AuditLog,
    CommunityScan,
    Entity,
    EntityType,
    PrivateScanResult,
    RepoClaim,
    ScanHistory,
)
from src.redis_client import get_redis


@pytest_asyncio.fixture
async def client(db):
    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac
    app.dependency_overrides.clear()


@pytest.fixture
def same_session(db, monkeypatch):
    """auto_list_claim opens sessions of its own; in tests they are the test's."""

    @asynccontextmanager
    async def _session():
        yield db

    monkeypatch.setattr(src.database, "async_session", _session)


async def _commit_and_purge(db) -> None:
    """Commit, as get_db does after a request, and wait for the purges it starts."""
    await db.commit()
    await asyncio.sleep(0)
    if cr._PENDING_PURGES:
        await asyncio.gather(*list(cr._PENDING_PURGES))


async def _catalog_row(db, surface: str, owner: str, repo: str) -> None:
    full = f"{owner}/{repo}" if surface in ("github", "openclaw") else (
        repo if surface == "mcp" else f"{surface}:{repo}")
    if (await db.execute(select(CommunityScan.id).where(
            CommunityScan.surface == surface, CommunityScan.owner == owner,
            CommunityScan.repo == repo))).first() is not None:
        return
    db.add(CommunityScan(surface=surface, owner=owner, repo=repo, full_name=full,
                         trust_score=90))
    await db.flush()


async def _rows(db, repo: str) -> int:
    return (await db.execute(select(func.count()).select_from(CommunityScan).where(
        CommunityScan.repo == repo))).scalar_one()


@pytest.fixture
def scans(db, monkeypatch):
    """Stub every scan a listing could run; each writes the catalog row, as the real
    capture does. ``during`` runs inside the scan, before the row is written."""
    during: list = []

    async def _surface(surface, owner, repo):
        for f in during:
            await f()
        return {"trust_score": 90, "findings": {}}

    async def _capture(owner, repo, data, db_, surface="github"):
        await _catalog_row(db, surface, owner, repo)

    async def _public(owner, repo, **kw):
        for f in during:
            await f()
        await _catalog_row(db, "github", owner, repo)
        return {"trust_score": 90}

    stubs = {"surface": AsyncMock(side_effect=_surface),
             "capture": AsyncMock(side_effect=_capture),
             "repo": AsyncMock(side_effect=_public),
             "during": during}
    monkeypatch.setattr(cr, "_scan_surface_for_publish", stubs["surface"])
    monkeypatch.setattr(psr, "_capture_community_scan", stubs["capture"])
    monkeypatch.setattr(psr, "public_scan", stubs["repo"])
    return stubs


async def _person(db) -> Entity:
    eid = uuid.uuid4()
    e = Entity(id=eid, type=EntityType.HUMAN, display_name="P",
               email=f"alfu-{eid.hex[:8]}@example.com", email_verified=True,
               did_web=f"did:web:agentgraph.co:users:{eid}")
    db.add(e)
    await db.flush()
    return e


def _auth(e: Entity) -> dict:
    return {"Authorization": f"Bearer {create_access_token(e.id, 'human')}"}


async def _claim(db, who: Entity, surface: str, owner: str, repo: str, *,
                 private: bool = False, auto_list: str | None = "pending",
                 auto_list_at: datetime | None = None,
                 first_at: datetime | None = None,
                 verified_at: datetime | None = None) -> RepoClaim:
    full = f"{owner}/{repo}" if surface in ("github", "openclaw") else (
        repo if surface == "mcp" else f"{surface}:{repo}")
    c = RepoClaim(entity_id=who.id, surface=surface, owner=owner, repo=repo,
                  full_name=full, status="verified", verify_code="v" * 16,
                  proof_method="app" if surface == "github" else "keyword",
                  is_private=private, auto_list=auto_list, auto_list_at=auto_list_at,
                  auto_list_first_at=first_at, verified_at=verified_at or func.now())
    db.add(c)
    await db.flush()
    await db.refresh(c)
    return c


async def _state(db, c: RepoClaim) -> str | None:
    await db.refresh(c)
    return c.auto_list


async def _audits(db, action: str) -> list[AuditLog]:
    return list((await db.execute(
        select(AuditLog).where(AuditLog.action == action))).scalars().all())


def _set(db, claim_id, **values):
    async def _f():
        await db.execute(update(RepoClaim).where(RepoClaim.id == claim_id).values(**values))
    return _f


# --- N1: Unlist always wins ---------------------------------------------------------


@pytest.mark.asyncio
async def test_unlist_cancels_a_queued_listing(client, db, same_session, scans):
    me = await _person(db)
    # Someone scanned the package earlier, so the owner sees Unlist while the claim's
    # own listing is still queued.
    await _catalog_row(db, "npm", "npm", "left-pad")
    c = await _claim(db, me, "npm", "npm", "left-pad")
    r = await client.post(f"/api/v1/account/claims/{c.id}/unpublish", headers=_auth(me))
    assert r.status_code == 200, r.text
    assert await _state(db, c) == "owner_unlisted"
    assert await cr.auto_list_claim(c.id) is False
    assert await cr.drain_auto_list() == 0
    scans["surface"].assert_not_awaited()
    assert await _rows(db, "left-pad") == 0


@pytest.mark.asyncio
async def test_unlist_while_listing_removes_the_row_it_added(db, same_session, scans):
    me = await _person(db)
    c = await _claim(db, me, "npm", "npm", "is-odd")
    # The owner presses Unlist while the scan runs.
    scans["during"].append(_set(db, c.id, auto_list="owner_unlisted"))
    assert await cr.auto_list_claim(c.id) is False
    assert await _rows(db, "is-odd") == 0
    assert await _state(db, c) == "owner_unlisted"
    assert await _audits(db, "claim.publish") == []


@pytest.mark.asyncio
async def test_unlist_while_listing_also_removes_a_row_that_was_there_before(
        db, same_session, scans):
    me = await _person(db)
    await _catalog_row(db, "github", "acme", "was-there")
    c = await _claim(db, me, "github", "acme", "was-there")

    async def _unlist():
        # Unlist deletes the row; the scan then writes it again.
        await _set(db, c.id, auto_list="owner_unlisted")()
        await db.execute(CommunityScan.__table__.delete().where(
            CommunityScan.repo == "was-there"))

    scans["during"].append(_unlist)
    assert await cr.auto_list_claim(c.id) is False
    assert await _rows(db, "was-there") == 0
    assert await _state(db, c) == "owner_unlisted"


@pytest.mark.asyncio
async def test_a_claim_made_private_while_listing_keeps_out_of_the_catalog(
        db, same_session, scans):
    me = await _person(db)
    c = await _claim(db, me, "github", "acme", "turned")
    scans["during"].append(_set(db, c.id, is_private=True))
    assert await cr.auto_list_claim(c.id) is False
    assert await _rows(db, "turned") == 0
    assert await _state(db, c) == "not_listed"


@pytest.mark.parametrize("other_end", ["not_listed", "listed"])
@pytest.mark.asyncio
async def test_a_second_run_of_a_stale_listing_never_removes_a_row(
        db, same_session, scans, other_end):
    me = await _person(db)
    c = await _claim(db, me, "npm", "npm", f"twice-{other_end}", auto_list="listing",
                     auto_list_at=datetime.now(timezone.utc) - timedelta(hours=1))
    # The first run finishes while this one scans.
    scans["during"].append(_set(db, c.id, auto_list=other_end))
    assert await cr.auto_list_claim(c.id) is False
    assert await _rows(db, f"twice-{other_end}") == 1
    assert await _state(db, c) == other_end


@pytest.mark.asyncio
async def test_a_claim_removed_while_listing_leaves_the_row(db, same_session, scans):
    me = await _person(db)
    c = await _claim(db, me, "github", "acme", "removed")

    async def _remove():
        await db.execute(RepoClaim.__table__.delete().where(RepoClaim.id == c.id))

    scans["during"].append(_remove)
    assert await cr.auto_list_claim(c.id) is False
    assert await _rows(db, "removed") == 1


# --- N2: stuck listings are retried -------------------------------------------------


@pytest.mark.asyncio
async def test_drain_retries_a_listing_stuck_for_a_while(db, same_session, scans):
    me = await _person(db)
    long_ago = datetime.now(timezone.utc) - timedelta(hours=1)
    stuck = await _claim(db, me, "npm", "npm", "stuck", auto_list="listing",
                         auto_list_at=long_ago)
    legacy = await _claim(db, me, "npm", "npm", "legacy", auto_list="listing")
    running = await _claim(db, me, "npm", "npm", "running", auto_list="listing",
                           auto_list_at=datetime.now(timezone.utc))
    unlisted = await _claim(db, me, "npm", "npm", "unlisted", auto_list="owner_unlisted",
                            auto_list_at=long_ago)
    failed = await _claim(db, me, "npm", "npm", "failed", auto_list="not_listed",
                          auto_list_at=long_ago)
    assert await cr.drain_auto_list() == 2
    assert await _state(db, stuck) == "listed"
    assert await _state(db, legacy) == "listed"  # no start time: counts as stuck
    assert await _state(db, running) == "listing"  # just started: left alone
    assert await _state(db, unlisted) == "owner_unlisted"
    assert await _state(db, failed) == "not_listed"
    for name in ("running", "unlisted", "failed"):
        assert await _rows(db, name) == 0


@pytest.mark.asyncio
async def test_a_stuck_listing_the_owner_unlisted_is_never_retried(
        client, db, same_session, scans):
    me = await _person(db)
    c = await _claim(db, me, "npm", "npm", "crashed", auto_list="listing",
                     auto_list_at=datetime.now(timezone.utc) - timedelta(hours=2))
    r = await client.post(f"/api/v1/account/claims/{c.id}/unpublish", headers=_auth(me))
    assert r.status_code == 200, r.text
    assert await cr.drain_auto_list() == 0
    scans["surface"].assert_not_awaited()
    assert await _state(db, c) == "owner_unlisted"


@pytest.mark.asyncio
async def test_taking_a_listing_records_when_it_started(db, same_session, scans):
    me = await _person(db)
    earlier = datetime.now(timezone.utc) - timedelta(hours=3)
    c = await _claim(db, me, "npm", "npm", "timed", first_at=earlier)
    seen: dict = {}

    async def _look():
        seen.update((await db.execute(
            select(RepoClaim.auto_list, RepoClaim.auto_list_at, RepoClaim.auto_list_first_at)
            .where(RepoClaim.id == c.id))).one()._asdict())

    scans["during"].append(_look)
    assert await cr.auto_list_claim(c.id) is True
    assert seen["auto_list"] == "listing" and seen["auto_list_at"] > earlier
    assert seen["auto_list_first_at"] == earlier  # the first attempt is kept


# --- N3: still checking goes back in the queue --------------------------------------


@pytest.mark.asyncio
async def test_still_checking_stays_queued_and_the_drain_lists_it_later(
        db, same_session, scans):
    me = await _person(db)
    c = await _claim(db, me, "github", "acme", "slow")
    scans["repo"].side_effect = HTTPException(503, psr._STILL_RUNNING)
    assert await cr.auto_list_claim(c.id) is False
    assert await _state(db, c) == "pending"
    assert c.auto_list_first_at is not None
    assert await _audits(db, "claim.publish") == []

    # A newer claim is tried before the one already tried.
    fresh = await _claim(db, me, "github", "acme", "fresh")

    async def _public(owner, repo, **kw):
        await _catalog_row(db, "github", owner, repo)
        return {"trust_score": 90}

    scans["repo"].side_effect = _public
    assert await cr.drain_auto_list(limit=1) == 1
    assert await _state(db, fresh) == "listed"
    assert await cr.drain_auto_list(limit=1) == 1
    assert await _state(db, c) == "listed"
    (entry,) = [a for a in await _audits(db, "claim.publish") if a.resource_id == c.id]
    assert entry.details["reason"] == "auto"


@pytest.mark.asyncio
async def test_a_202_answer_also_counts_as_still_checking(db, same_session, scans):
    me = await _person(db)
    c = await _claim(db, me, "github", "acme", "slow-http")

    class _Accepted:
        status_code = 202

    scans["repo"].side_effect = None
    scans["repo"].return_value = _Accepted()
    assert await cr.auto_list_claim(c.id) is False
    assert await _state(db, c) == "pending"


@pytest.mark.asyncio
async def test_the_retry_window_counts_from_the_first_attempt(db, same_session, scans):
    me = await _person(db)
    scans["repo"].side_effect = HTTPException(503, psr._STILL_RUNNING)
    # Verified long ago (e.g. before a reconnect), first tried just now: retried.
    recent = await _claim(db, me, "github", "acme", "recent",
                          verified_at=datetime.now(timezone.utc) - timedelta(days=5))
    assert await cr.auto_list_claim(recent.id) is False
    assert await _state(db, recent) == "pending"
    # First tried two days ago: given up, whatever verified_at says.
    old = await _claim(db, me, "github", "acme", "never-done",
                       first_at=datetime.now(timezone.utc) - timedelta(days=2))
    assert await cr.auto_list_claim(old.id) is False
    assert await _state(db, old) == "not_listed"


@pytest.mark.parametrize("error", [
    HTTPException(404, "not found"),
    HTTPException(503, "AgentAvow is temporarily rate-limited by GitHub"),
])
@pytest.mark.asyncio
async def test_other_errors_are_not_retried(db, same_session, scans, error):
    me = await _person(db)
    c = await _claim(db, me, "github", "acme", f"err-{error.status_code}")
    scans["repo"].side_effect = error
    assert await cr.auto_list_claim(c.id) is False
    assert await _state(db, c) == "not_listed"


# --- N4: a repo going private loses its cached public copies ------------------------


def _spellings(owner: str, repo: str) -> list[str]:
    return [f"{owner}/{repo}", f"{owner}/{repo}".upper(), f"{owner.capitalize()}/{repo}"]


_CACHED = (psr._CACHE_PREFIX, psr._STALE_CACHE_PREFIX, psr._HISTORY_CACHE_PREFIX,
           "preflight:repo:")


async def _seed_public_copies(db, owner: str, repo: str) -> None:
    for spelling in _spellings(owner, repo):
        for prefix in _CACHED:
            await cache.set(f"{prefix}{spelling}", {"trust_score": 90}, ttl=600)
        await get_redis().rpush(f"scorehist:{spelling}", '{"score": 90}')
    db.add(ScanHistory(surface="github", owner=owner, repo=repo,
                       full_name=f"{owner}/{repo}", trust_score=90))
    await db.flush()


async def _cached_copies(owner: str, repo: str) -> int:
    r = get_redis()
    n = 0
    for spelling in _spellings(owner, repo):
        for prefix in _CACHED:
            n += await cache.get(f"{prefix}{spelling}") is not None
        n += await r.exists(f"scorehist:{spelling}")
    return n


async def _history(db, owner: str, repo: str) -> int:
    return (await db.execute(select(func.count()).select_from(ScanHistory).where(
        func.lower(ScanHistory.full_name) == f"{owner}/{repo}".lower()))).scalar_one()


@pytest.mark.asyncio
async def test_withdraw_clears_cached_public_copies_and_drift_history(client, db):
    await _catalog_row(db, "github", "acme", "went-private")
    await _seed_public_copies(db, "acme", "went-private")
    await _seed_public_copies(db, "acme", "still-public")
    r = await client.get("/api/v1/public/drift/acme/went-private")
    assert r.status_code == 200, r.text

    assert await cr.withdraw_public_listing(db, "ACME", "Went-Private") == 1
    # The Redis purge waits for the commit.
    assert await _cached_copies("acme", "went-private") == 15
    await _commit_and_purge(db)
    assert await _cached_copies("acme", "went-private") == 0
    assert await _history(db, "acme", "went-private") == 0
    r = await client.get("/api/v1/public/drift/acme/went-private")
    assert r.status_code == 404
    # Another repo's copies are untouched.
    assert await _cached_copies("acme", "still-public") == 15
    assert await _history(db, "acme", "still-public") == 1


@pytest.mark.asyncio
async def test_withdraw_keeps_everything_when_the_report_was_published(db):
    me = await _person(db)
    await _catalog_row(db, "github", "acme", "on-purpose")
    await _seed_public_copies(db, "acme", "on-purpose")
    db.add(PrivateScanResult(entity_id=me.id, owner="acme", repo="on-purpose",
                             full_name="acme/on-purpose", trust_score=80,
                             result_json={}, source="app", published=True))
    await db.flush()
    assert await cr.withdraw_public_listing(db, "acme", "on-purpose") == 0
    await _commit_and_purge(db)
    assert await _cached_copies("acme", "on-purpose") == 15
    assert await _history(db, "acme", "on-purpose") == 1


@pytest.mark.asyncio
async def test_an_org_named_like_a_package_surface_never_clears_package_keys(db):
    await _catalog_row(db, "github", "npm", "left-pad")
    await cache.set(f"{psr._CACHE_PREFIX}npm/left-pad", {"trust_score": 90}, ttl=600)
    await get_redis().rpush("scorehist:npm/left-pad", '{"score": 90}')
    assert await cr.withdraw_public_listing(db, "npm", "left-pad") == 1
    await _commit_and_purge(db)
    assert await cache.get(f"{psr._CACHE_PREFIX}npm/left-pad") is not None
    assert await get_redis().exists("scorehist:npm/left-pad")


async def _private_report(db, who: Entity, repo: str, *, published: bool) -> None:
    await _claim(db, who, "github", "acme", repo, private=True, auto_list=None)
    db.add(PrivateScanResult(entity_id=who.id, owner="acme", repo=repo,
                             full_name=f"acme/{repo}", trust_score=80,
                             result_json={"trust_score": 80}, source="app",
                             published=published))
    await _catalog_row(db, "github", "acme", repo)
    await _seed_public_copies(db, "acme", repo)


@pytest.mark.parametrize("github_private", [True, False])
@pytest.mark.asyncio
async def test_making_a_private_report_non_public(client, db, monkeypatch, github_private):
    me = await _person(db)
    looked = AsyncMock(return_value=github_private)
    monkeypatch.setattr(cr, "_github_says_not_public", looked)
    await _private_report(db, me, "secret", published=True)
    r = await client.post("/api/v1/account/private-report/acme/secret/unpublish",
                          headers=_auth(me))
    assert r.status_code == 200, r.text
    looked.assert_not_awaited()  # not before the commit
    await _commit_and_purge(db)
    looked.assert_awaited()
    assert await _rows(db, "secret") == 0
    # Cached copies go only when GitHub says the repo isn't public; history stays.
    assert await _cached_copies("acme", "secret") == (0 if github_private else 15)
    assert await _history(db, "acme", "secret") == 1


@pytest.mark.parametrize("github_private", [True, False])
@pytest.mark.asyncio
async def test_removing_a_private_claim(client, db, monkeypatch, github_private):
    me = await _person(db)
    monkeypatch.setattr(cr, "_github_says_not_public", AsyncMock(return_value=github_private))
    await _private_report(db, me, "gone", published=False)
    claim = (await db.execute(select(RepoClaim).where(
        RepoClaim.entity_id == me.id, RepoClaim.repo == "gone"))).scalar_one()
    r = await client.delete(f"/api/v1/account/claims/{claim.id}", headers=_auth(me))
    assert r.status_code == 204, r.text
    await _commit_and_purge(db)
    assert await _cached_copies("acme", "gone") == (0 if github_private else 15)
    assert await _history(db, "acme", "gone") == 1


def test_any_case_glob():
    assert cr._any_case_glob("Ab/c-1.d_e") == "[aA][bB]/[cC]-1.[dD]_[eE]"


# --- N5: any account's published report counts --------------------------------------


@pytest.mark.asyncio
async def test_withdraw_respects_another_accounts_published_report(db):
    first, second = await _person(db), await _person(db)
    for who in (first, second):
        await _claim(db, who, "github", "org", "shared", auto_list=None)
    await _catalog_row(db, "github", "org", "shared")
    # Only the second account pressed "Make this report public".
    db.add(PrivateScanResult(entity_id=first.id, owner="org", repo="shared",
                             full_name="org/shared", trust_score=80,
                             result_json={}, source="app"))
    db.add(PrivateScanResult(entity_id=second.id, owner="Org", repo="Shared",
                             full_name="Org/Shared", trust_score=80,
                             result_json={}, source="app", published=True))
    await db.flush()
    assert await cr.withdraw_public_listing(db, "org", "shared") == 0
    assert await _rows(db, "shared") == 1
