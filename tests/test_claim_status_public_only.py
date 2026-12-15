"""GET /api/v1/account/claim-status only reports claims on public tools: the claim
must be public and the tool must have a public catalog listing. Any other claim
answers exactly as an unclaimed tool does."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from src.api import tool_summary as ts
from src.database import get_db
from src.main import app
from src.models import CommunityScan, RepoClaim

NOW = datetime.now(timezone.utc)


@pytest_asyncio.fixture
async def client(db):
    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac
    app.dependency_overrides.clear()


@pytest.fixture(autouse=True)
def _no_launch_catalog(monkeypatch):
    monkeypatch.setattr(ts, "_static_index", lambda: {})


async def _entity(client: AsyncClient, email: str) -> uuid.UUID:
    user = {"email": email, "password": "Str0ngP@ss", "display_name": "ClaimStatus"}
    await client.post("/api/v1/auth/register", json=user)
    tok = (await client.post("/api/v1/auth/login", json={
        "email": email, "password": user["password"]})).json()["access_token"]
    me = (await client.get(
        "/api/v1/auth/me", headers={"Authorization": f"Bearer {tok}"})).json()
    return uuid.UUID(me["id"])


def _claim(eid, owner, repo, *, private=False, status="verified", surface="github"):
    return RepoClaim(
        entity_id=eid, surface=surface, owner=owner, repo=repo,
        full_name=f"{owner}/{repo}", status=status,
        verify_code=uuid.uuid4().hex[:12], is_private=private,
    )


def _listing(owner, repo, surface="github"):
    return CommunityScan(
        surface=surface, owner=owner, repo=repo, full_name=f"{owner}/{repo}",
        trust_score=88, last_scanned_at=NOW,
    )


async def _status(client: AsyncClient, owner: str, repo: str, surface="github"):
    r = await client.get("/api/v1/account/claim-status",
                         params={"surface": surface, "owner": owner, "repo": repo})
    assert r.status_code == 200
    return r.json()


@pytest.mark.asyncio
async def test_public_verified_claim_with_listing_is_claimed(client, db):
    eid = await _entity(client, "cs-public@example.com")
    db.add_all([_claim(eid, "acme", "tool"), _listing("Acme", "Tool")])
    await db.flush()
    assert await _status(client, "acme", "tool") == {"claimed": True, "surface": "github"}


@pytest.mark.asyncio
async def test_private_claim_looks_unclaimed(client, db):
    eid = await _entity(client, "cs-private@example.com")
    db.add(_claim(eid, "acme", "secret", private=True))
    await db.flush()
    unclaimed = await _status(client, "acme", "never-claimed")
    got = await _status(client, "acme", "secret")
    assert got == {"claimed": False, "surface": "github"}
    assert got == unclaimed


@pytest.mark.asyncio
async def test_private_claim_with_listing_still_unclaimed(client, db):
    eid = await _entity(client, "cs-private-listed@example.com")
    db.add_all([_claim(eid, "acme", "shown", private=True), _listing("acme", "shown")])
    await db.flush()
    assert await _status(client, "acme", "shown") == {"claimed": False, "surface": "github"}


@pytest.mark.asyncio
async def test_stale_public_flag_without_listing_is_unclaimed(client, db):
    # is_private says public, but nothing public is listed for the coordinate.
    eid = await _entity(client, "cs-stale@example.com")
    db.add(_claim(eid, "acme", "stale", private=False))
    await db.flush()
    assert await _status(client, "acme", "stale") == {"claimed": False, "surface": "github"}


@pytest.mark.asyncio
async def test_pending_claim_is_unclaimed(client, db):
    eid = await _entity(client, "cs-pending@example.com")
    db.add_all([_claim(eid, "acme", "pend", status="pending"), _listing("acme", "pend")])
    await db.flush()
    assert await _status(client, "acme", "pend") == {"claimed": False, "surface": "github"}


@pytest.mark.asyncio
async def test_launch_catalog_listing_counts_as_public(client, db, monkeypatch):
    eid = await _entity(client, "cs-launch@example.com")
    db.add(_claim(eid, "acme", "launch"))
    await db.flush()
    monkeypatch.setattr(ts, "_static_index",
                        lambda: {ts.coord_key("github", "acme", "launch"): object()})
    assert await _status(client, "acme", "launch") == {"claimed": True, "surface": "github"}
