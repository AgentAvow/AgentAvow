"""A claim of a PUBLIC tool lists itself in the public catalog once, on its first
verification (``mark_for_auto_list`` / ``auto_list_claim`` in
src/api/account_claims_router.py); a PRIVATE repo's report is never listed by
itself, only by its owner's "Make this report public". Listing changes are
audited, ``auto`` (only when something was listed) or ``owner``. No network:
scans are stubbed."""
from __future__ import annotations

import uuid
from contextlib import asynccontextmanager
from unittest.mock import AsyncMock

import pytest
import pytest_asyncio
from fastapi import HTTPException
from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select

import src.api.account_claims_router as cr
import src.api.public_scan_router as psr
import src.database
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
)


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


async def _catalog_row(db, surface: str, owner: str, repo: str) -> None:
    """One catalog row per tool, as the real capture's upsert keeps it."""
    full = f"{owner}/{repo}" if surface in ("github", "openclaw") else (
        repo if surface == "mcp" else f"{surface}:{repo}")
    if (await db.execute(select(CommunityScan.id).where(
            CommunityScan.surface == surface, CommunityScan.owner == owner,
            CommunityScan.repo == repo))).first() is not None:
        return
    db.add(CommunityScan(surface=surface, owner=owner, repo=repo, full_name=full,
                         trust_score=90))
    await db.flush()


@pytest.fixture
def scans(db, monkeypatch):
    """Stub every scan a listing could run. Each stub writes the catalog row, as the
    real capture does, and records its calls."""

    async def _surface(surface, owner, repo):
        return {"trust_score": 90, "findings": {}}

    async def _capture(owner, repo, data, db_, surface="github"):
        await _catalog_row(db, surface, owner, repo)

    async def _public(owner, repo, **kw):
        await _catalog_row(db, "github", owner, repo)
        return {"trust_score": 90}

    stubs = {"surface": AsyncMock(side_effect=_surface),
             "capture": AsyncMock(side_effect=_capture),
             "repo": AsyncMock(side_effect=_public)}
    monkeypatch.setattr(cr, "_scan_surface_for_publish", stubs["surface"])
    monkeypatch.setattr(psr, "_capture_community_scan", stubs["capture"])
    monkeypatch.setattr(psr, "public_scan", stubs["repo"])
    return stubs


async def _person(db) -> Entity:
    eid = uuid.uuid4()
    e = Entity(id=eid, type=EntityType.HUMAN, display_name="P",
               email=f"autolist-{eid.hex[:8]}@example.com", email_verified=True,
               did_web=f"did:web:agentgraph.co:users:{eid}")
    db.add(e)
    await db.flush()
    return e


def _auth(e: Entity) -> dict:
    return {"Authorization": f"Bearer {create_access_token(e.id, 'human')}"}


async def _claim(db, who: Entity, surface: str, owner: str, repo: str, *,
                 status: str = "verified", private: bool = False,
                 proof: str | None = "app", auto_list: str | None = "pending",
                 verified_before: bool | None = None) -> RepoClaim:
    full = f"{owner}/{repo}" if surface in ("github", "openclaw") else (
        repo if surface == "mcp" else f"{surface}:{repo}")
    was_verified = status == "verified" if verified_before is None else verified_before
    c = RepoClaim(entity_id=who.id, surface=surface, owner=owner, repo=repo,
                  full_name=full, status=status, verify_code="v" * 16,
                  proof_method=proof, is_private=private, auto_list=auto_list,
                  verified_at=func.now() if was_verified else None)
    db.add(c)
    await db.flush()
    await db.refresh(c)  # load the server-set verified_at, as a request's db.get would
    return c


async def _audits(db, action: str) -> list[AuditLog]:
    return list((await db.execute(
        select(AuditLog).where(AuditLog.action == action))).scalars().all())


async def _state(db, c: RepoClaim) -> str | None:
    await db.refresh(c)
    return c.auto_list


# --- the rule ------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_private_claim_is_never_listed_by_itself(db, same_session, scans):
    me = await _person(db)
    # Even if one were somehow queued, the listing re-checks and refuses it.
    c = await _claim(db, me, "github", "acme", "secret-sauce", private=True)
    db.add(PrivateScanResult(entity_id=me.id, owner="acme", repo="secret-sauce",
                             full_name="acme/secret-sauce", trust_score=80,
                             result_json={"trust_score": 80}, source="app"))
    await db.flush()

    assert cr.auto_listable(c) is False
    fresh = RepoClaim(surface="github", status="verified", is_private=True, proof_method="app")
    assert cr.mark_for_auto_list(fresh, True) is False and fresh.auto_list is None
    assert await cr.auto_list_claim(c.id) is False
    for stub in scans.values():
        stub.assert_not_awaited()
    assert await _state(db, c) == "not_listed"
    row = (await db.execute(select(PrivateScanResult).where(
        PrivateScanResult.entity_id == me.id))).scalar_one()
    assert row.published is False
    assert (await db.execute(select(func.count()).select_from(CommunityScan).where(
        CommunityScan.repo == "secret-sauce"))).scalar_one() == 0
    assert await _audits(db, "claim.publish") == []


@pytest.mark.asyncio
async def test_a_github_claim_proven_by_a_token_is_not_listed(db, same_session, scans):
    me = await _person(db)
    c = await _claim(db, me, "github", "acme", "maybe-private", proof="token")
    assert await cr.auto_list_claim(c.id) is False
    scans["repo"].assert_not_awaited()


@pytest.mark.asyncio
async def test_only_a_queued_claim_is_listed(db, same_session, scans):
    me = await _person(db)
    never = await _claim(db, me, "npm", "npm", "left-pad", auto_list=None)
    done = await _claim(db, me, "npm", "npm", "is-odd", auto_list="listed")
    for c in (never, done):
        assert await cr.auto_list_claim(c.id) is False
    scans["surface"].assert_not_awaited()


@pytest.mark.asyncio
async def test_a_public_package_claim_lists_itself_and_is_audited(db, same_session, scans):
    me = await _person(db)
    c = await _claim(db, me, "npm", "npm", "left-pad", proof="keyword")
    assert await cr.auto_list_claim(c.id) is True
    scans["surface"].assert_awaited_once_with("npm", "npm", "left-pad")
    assert await _state(db, c) == "listed"
    (entry,) = await _audits(db, "claim.publish")
    assert entry.entity_id == me.id and entry.resource_id == c.id
    assert entry.details == {"surface": "npm", "full_name": "npm:left-pad", "reason": "auto"}
    # Once only: a second run finds nothing queued.
    assert await cr.auto_list_claim(c.id) is False
    scans["surface"].assert_awaited_once()


@pytest.mark.asyncio
async def test_a_public_github_claim_lists_through_the_public_scan(db, same_session, scans):
    me = await _person(db)
    c = await _claim(db, me, "github", "acme", "open-tool")
    assert await cr.auto_list_claim(c.id) is True
    assert scans["repo"].await_args.kwargs["owner"] == "acme"
    assert scans["repo"].await_args.kwargs["behavioral"] is False
    (entry,) = await _audits(db, "claim.publish")
    assert entry.details["reason"] == "auto"


@pytest.mark.asyncio
async def test_no_audit_when_nothing_was_listed(db, same_session, scans):
    me = await _person(db)
    # Already in the catalog (e.g. a cache hit): in the catalog, but nothing new listed.
    await _catalog_row(db, "github", "acme", "already")
    there = await _claim(db, me, "github", "acme", "already")
    assert await cr.auto_list_claim(there.id) is True
    assert await _state(db, there) == "listed"
    # Still checking (a 202; 503 when called without a request): no row yet, so the
    # claim goes back in the queue (tests/test_claim_auto_list_followups.py).
    scans["repo"].side_effect = HTTPException(503, psr._STILL_RUNNING)
    checking = await _claim(db, me, "github", "acme", "slow")
    assert await cr.auto_list_claim(checking.id) is False
    assert await _state(db, checking) == "pending"
    # A scan that fails.
    scans["surface"].side_effect = RuntimeError("registry down")
    failed = await _claim(db, me, "pypi", "pypi", "requests", proof="keyword")
    assert await cr.auto_list_claim(failed.id) is False
    assert await _state(db, failed) == "not_listed"
    assert await _audits(db, "claim.publish") == []


@pytest.mark.asyncio
async def test_drain_lists_queued_claims_a_few_at_a_time(db, same_session, scans):
    me = await _person(db)
    queued = [await _claim(db, me, "npm", "npm", f"pkg-{i}") for i in range(3)]
    assert await cr.drain_auto_list(limit=2) == 2
    assert await cr.drain_auto_list(limit=2) == 1
    assert [await _state(db, c) for c in queued] == ["listed"] * 3
    assert await cr.drain_auto_list(limit=2) == 0


@pytest.mark.asyncio
async def test_withdraw_drops_the_public_row_unless_the_owner_published(db):
    me = await _person(db)
    await _catalog_row(db, "github", "acme", "went-private")
    assert await cr.withdraw_public_listing(db, "Acme", "went-private") == 1
    await _catalog_row(db, "github", "acme", "on-purpose")
    db.add(PrivateScanResult(entity_id=me.id, owner="acme", repo="on-purpose",
                             full_name="acme/on-purpose", trust_score=80,
                             result_json={}, source="app", published=True))
    await db.flush()
    assert await cr.withdraw_public_listing(db, "acme", "on-purpose") == 0


# --- the routes ----------------------------------------------------------------------


@pytest.mark.asyncio
async def test_first_verification_queues_one_listing_and_reverifying_never_does(
        client, db, monkeypatch):
    me = await _person(db)
    c = await _claim(db, me, "npm", "npm", "left-pad", status="pending", proof=None,
                     auto_list=None)
    listed = AsyncMock(return_value=True)
    monkeypatch.setattr(cr, "auto_list_claim", listed)
    monkeypatch.setattr(cr, "_package_grant", AsyncMock(return_value=(True, "provenance")))
    r = await client.post(f"/api/v1/account/claims/{c.id}/verify", headers=_auth(me), json={})
    assert r.status_code == 200 and r.json()["verified"] is True, r.text
    listed.assert_awaited_once_with(c.id)
    assert await _state(db, c) == "pending"  # the stub didn't run the listing
    # Verified again: no new listing.
    r = await client.post(f"/api/v1/account/claims/{c.id}/verify", headers=_auth(me), json={})
    assert r.status_code == 200, r.text
    listed.assert_awaited_once()

    # A claim verified once before (then pending again), e.g. after its owner
    # unlisted it: verifying it again doesn't list it again.
    old = await _claim(db, me, "npm", "npm", "was-mine", status="pending", proof=None,
                       auto_list=None, verified_before=True)
    r = await client.post(f"/api/v1/account/claims/{old.id}/verify", headers=_auth(me),
                          json={})
    assert r.status_code == 200 and r.json()["verified"] is True, r.text
    listed.assert_awaited_once()
    assert await _state(db, old) is None


@pytest.mark.asyncio
async def test_owner_unlist_and_relist_are_audited(client, db, scans):
    me = await _person(db)
    c = await _claim(db, me, "npm", "npm", "left-pad", proof="keyword", auto_list="listed")
    r = await client.post(f"/api/v1/account/claims/{c.id}/unpublish", headers=_auth(me))
    assert r.status_code == 200, r.text
    r = await client.post(f"/api/v1/account/claims/{c.id}/publish", headers=_auth(me))
    assert r.status_code == 200, r.text
    (off,) = await _audits(db, "claim.unpublish")
    (on,) = await _audits(db, "claim.publish")
    assert off.details["reason"] == "owner" and on.details["reason"] == "owner"


@pytest.mark.asyncio
async def test_making_a_private_report_public_is_the_owners_choice_and_audited(
        client, db, scans):
    me = await _person(db)
    await _claim(db, me, "github", "acme", "secret-sauce", private=True, auto_list=None)
    db.add(PrivateScanResult(entity_id=me.id, owner="acme", repo="secret-sauce",
                             full_name="acme/secret-sauce", trust_score=80,
                             result_json={"trust_score": 80}, source="app"))
    await db.flush()
    r = await client.post("/api/v1/account/private-report/acme/secret-sauce/publish",
                          headers=_auth(me))
    assert r.status_code == 200 and r.json()["published"] is True, r.text
    (entry,) = await _audits(db, "claim.publish")
    assert entry.resource_type == "private_scan_result"
    assert entry.details == {"surface": "github", "full_name": "acme/secret-sauce",
                             "reason": "owner"}
    r = await client.post("/api/v1/account/private-report/acme/secret-sauce/unpublish",
                          headers=_auth(me))
    assert r.status_code == 200, r.text
    (entry,) = await _audits(db, "claim.unpublish")
    assert entry.details["reason"] == "owner"
