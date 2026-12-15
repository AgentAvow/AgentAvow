"""A verified claim of a PUBLIC tool lists itself in the public catalog
(``auto_list_claim`` in src/api/account_claims_router.py); a PRIVATE repo's report
is never listed by itself, only by its owner's "Make this report public". Listing
changes are audited, ``auto`` or ``owner``. No network: scans are stubbed."""
from __future__ import annotations

import uuid
from contextlib import asynccontextmanager
from unittest.mock import AsyncMock

import pytest
import pytest_asyncio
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
    """auto_list_claim opens a session of its own; in tests it gets the test's."""

    @asynccontextmanager
    async def _session():
        yield db

    monkeypatch.setattr(src.database, "async_session", _session)


@pytest.fixture
def scans(monkeypatch):
    """Stub every scan a listing could run, recording the calls."""
    surface_scan = AsyncMock(return_value={"trust_score": 90, "findings": {}})
    capture = AsyncMock(return_value=None)
    repo_scan = AsyncMock(return_value={"trust_score": 90})
    monkeypatch.setattr(cr, "_scan_surface_for_publish", surface_scan)
    monkeypatch.setattr(psr, "_capture_community_scan", capture)
    monkeypatch.setattr(psr, "public_scan", repo_scan)
    return {"surface": surface_scan, "capture": capture, "repo": repo_scan}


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
                 proof: str | None = "app") -> RepoClaim:
    full = f"{owner}/{repo}" if surface in ("github", "openclaw") else (
        repo if surface == "mcp" else f"{surface}:{repo}")
    c = RepoClaim(entity_id=who.id, surface=surface, owner=owner, repo=repo,
                  full_name=full, status=status, verify_code="v" * 16,
                  proof_method=proof, is_private=private,
                  verified_at=func.now() if status == "verified" else None)
    db.add(c)
    await db.flush()
    return c


async def _audits(db, action: str) -> list[AuditLog]:
    return list((await db.execute(
        select(AuditLog).where(AuditLog.action == action))).scalars().all())


# --- the rule ------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_private_claim_is_never_listed_by_itself(db, same_session, scans):
    me = await _person(db)
    c = await _claim(db, me, "github", "acme", "secret-sauce", private=True)
    db.add(PrivateScanResult(entity_id=me.id, owner="acme", repo="secret-sauce",
                             full_name="acme/secret-sauce", trust_score=80,
                             result_json={"trust_score": 80}, source="app"))
    await db.flush()

    assert cr.auto_listable(c) is False
    assert await cr.auto_list_claim(c.id) is False
    for stub in scans.values():
        stub.assert_not_awaited()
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
async def test_a_pending_claim_is_not_listed(db, same_session, scans):
    me = await _person(db)
    c = await _claim(db, me, "npm", "npm", "left-pad", status="pending", proof=None)
    assert await cr.auto_list_claim(c.id) is False
    scans["surface"].assert_not_awaited()


@pytest.mark.asyncio
async def test_a_public_package_claim_lists_itself_and_is_audited(db, same_session, scans):
    me = await _person(db)
    c = await _claim(db, me, "npm", "npm", "left-pad", proof="keyword")
    assert await cr.auto_list_claim(c.id) is True
    scans["surface"].assert_awaited_once_with("npm", "npm", "left-pad")
    scans["capture"].assert_awaited_once()
    assert scans["capture"].await_args.kwargs["surface"] == "npm"
    (entry,) = await _audits(db, "claim.publish")
    assert entry.entity_id == me.id and entry.resource_id == c.id
    assert entry.details == {"surface": "npm", "full_name": "npm:left-pad", "reason": "auto"}


@pytest.mark.asyncio
async def test_a_public_github_claim_lists_through_the_public_scan(db, same_session, scans):
    me = await _person(db)
    c = await _claim(db, me, "github", "acme", "open-tool")
    assert await cr.auto_list_claim(c.id) is True
    scans["repo"].assert_awaited_once()
    assert scans["repo"].await_args.kwargs["owner"] == "acme"
    assert scans["repo"].await_args.kwargs["behavioral"] is False
    (entry,) = await _audits(db, "claim.publish")
    assert entry.details["reason"] == "auto"


@pytest.mark.asyncio
async def test_a_failed_listing_scan_is_swallowed_and_not_audited(db, same_session, scans):
    me = await _person(db)
    c = await _claim(db, me, "pypi", "pypi", "requests", proof="keyword")
    scans["surface"].side_effect = RuntimeError("registry down")
    assert await cr.auto_list_claim(c.id) is False
    assert await _audits(db, "claim.publish") == []


# --- the routes ----------------------------------------------------------------------


@pytest.mark.asyncio
async def test_verifying_a_public_claim_queues_its_listing_once(client, db, monkeypatch):
    me = await _person(db)
    c = await _claim(db, me, "npm", "npm", "left-pad", status="pending", proof=None)
    listed = AsyncMock(return_value=True)
    monkeypatch.setattr(cr, "auto_list_claim", listed)
    monkeypatch.setattr(cr, "_package_grant", AsyncMock(return_value=(True, "provenance")))
    r = await client.post(f"/api/v1/account/claims/{c.id}/verify", headers=_auth(me), json={})
    assert r.status_code == 200 and r.json()["verified"] is True, r.text
    listed.assert_awaited_once_with(c.id)
    # Verifying again (already verified) doesn't list it again: an owner who
    # unlisted it keeps it unlisted.
    r = await client.post(f"/api/v1/account/claims/{c.id}/verify", headers=_auth(me), json={})
    assert r.status_code == 200 and r.json()["verified"] is True, r.text
    listed.assert_awaited_once()


@pytest.mark.asyncio
async def test_owner_unlist_and_relist_are_audited(client, db, scans):
    me = await _person(db)
    c = await _claim(db, me, "npm", "npm", "left-pad", proof="keyword")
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
    await _claim(db, me, "github", "acme", "secret-sauce", private=True)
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
