"""Organizations: members are added only with consent; fleet actions apply only to
the org's agents."""
from __future__ import annotations

import uuid

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import event, select

from src.database import get_db
from src.main import app
from src.models import Entity, OrganizationMembership
from tests.test_fleet_management import (
    PREFIX,
    _create_agent,
    _create_org,
    _create_user,
    _join_org,
)


@pytest_asyncio.fixture
async def client(db):
    async def override_get_db():
        yield db
    app.dependency_overrides[get_db] = override_get_db
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac
    app.dependency_overrides.clear()


def _h(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


async def _membership(db, org_id, entity_id):
    return await db.scalar(
        select(OrganizationMembership).where(
            OrganizationMembership.organization_id == uuid.UUID(org_id),
            OrganizationMembership.entity_id == uuid.UUID(entity_id),
        )
    )


@pytest.mark.asyncio
async def test_owner_cannot_add_another_person(client, db):
    owner_token, _ = await _create_user(client, "consent1@test.com", "Owner")
    _, person_id = await _create_user(client, "consent1b@test.com", "Person")
    org_id = await _create_org(client, owner_token, "consent-person")
    for role in ("member", "admin", "owner"):
        resp = await client.post(
            f"{PREFIX}/{org_id}/members",
            json={"entity_id": person_id, "role": role},
            headers=_h(owner_token),
        )
        assert resp.status_code == 403
    assert await _membership(db, org_id, person_id) is None


@pytest.mark.asyncio
async def test_owner_cannot_add_an_agent_someone_else_operates(client, db):
    owner_token, _ = await _create_user(client, "consent2@test.com", "Owner")
    other_token, _ = await _create_user(client, "consent2b@test.com", "Other")
    org_id = await _create_org(client, owner_token, "consent-agent")
    resp = await client.post(
        "/api/v1/agents",
        json={"display_name": "NotYours", "capabilities": ["test"]},
        headers=_h(other_token),
    )
    agent_id = resp.json()["agent"]["id"]
    resp = await client.post(
        f"{PREFIX}/{org_id}/members", json={"entity_id": agent_id}, headers=_h(owner_token),
    )
    assert resp.status_code == 403
    assert await _membership(db, org_id, agent_id) is None


@pytest.mark.asyncio
async def test_owner_adds_an_agent_they_operate(client, db):
    owner_token, _ = await _create_user(client, "consent3@test.com", "Owner")
    org_id = await _create_org(client, owner_token, "consent-own-agent")
    agent_id = await _create_agent(client, owner_token, org_id, "Mine")
    assert await _membership(db, org_id, agent_id) is not None


@pytest.mark.asyncio
async def test_fleet_actions_skip_people_already_in_the_org(client, db):
    """A person who is a member (however they got there) is never fleet-disabled."""
    owner_token, _ = await _create_user(client, "consent4@test.com", "Owner")
    person_token, person_id = await _create_user(client, "consent4b@test.com", "Person")
    org_id = await _create_org(client, owner_token, "consent-fleet-person")
    await _join_org(db, org_id, person_id)
    person = await db.get(Entity, uuid.UUID(person_id))
    version = person.token_version

    for action in ("disable", "enable"):
        resp = await client.post(
            f"{PREFIX}/{org_id}/fleet/bulk-action",
            json={"entity_ids": [person_id], "action": action},
            headers=_h(owner_token),
        )
        assert resp.status_code == 200
        assert resp.json()["affected"] == 0
        assert resp.json()["results"] == [{"id": person_id, "status": "not_allowed"}]

    await db.refresh(person)
    assert person.is_active is True
    assert person.token_version == version
    me = await client.get("/api/v1/auth/me", headers=_h(person_token))
    assert me.status_code == 200


@pytest.mark.asyncio
async def test_fleet_actions_skip_platform_admins(client, db):
    owner_token, _ = await _create_user(client, "consent5@test.com", "Owner")
    _, admin_id = await _create_user(client, "consent5b@test.com", "Admin")
    org_id = await _create_org(client, owner_token, "consent-fleet-admin")
    admin = await db.get(Entity, uuid.UUID(admin_id))
    admin.is_admin = True
    await db.flush()
    await _join_org(db, org_id, admin_id)
    # An agent flagged admin, even one the owner operates, is skipped too.
    agent_id = await _create_agent(client, owner_token, org_id, "AdminAgent")
    agent = await db.get(Entity, uuid.UUID(agent_id))
    agent.is_admin = True
    await db.flush()

    resp = await client.post(
        f"{PREFIX}/{org_id}/fleet/bulk-action",
        json={"entity_ids": [admin_id, agent_id], "action": "disable"},
        headers=_h(owner_token),
    )
    assert resp.status_code == 200
    assert resp.json()["affected"] == 0
    assert {r["status"] for r in resp.json()["results"]} == {"not_allowed"}
    await db.refresh(admin)
    await db.refresh(agent)
    assert admin.is_active is True
    assert agent.is_active is True


@pytest.mark.asyncio
async def test_fleet_actions_skip_agents_the_org_does_not_operate(client, db):
    """An agent in the org whose operator runs no part of it is left alone, so one
    org can't switch another operator's agent on or off."""
    owner_token, _ = await _create_user(client, "consent6@test.com", "Owner")
    other_token, _ = await _create_user(client, "consent6b@test.com", "Other")
    org_id = await _create_org(client, owner_token, "consent-fleet-foreign")
    resp = await client.post(
        "/api/v1/agents",
        json={"display_name": "Foreign", "capabilities": ["test"]},
        headers=_h(other_token),
    )
    agent_id = resp.json()["agent"]["id"]
    await _join_org(db, org_id, agent_id)
    agent = await db.get(Entity, uuid.UUID(agent_id))
    agent.is_active = False
    await db.flush()

    for action in ("enable", "disable"):
        resp = await client.post(
            f"{PREFIX}/{org_id}/fleet/bulk-action",
            json={"entity_ids": [agent_id], "action": action},
            headers=_h(owner_token),
        )
        assert resp.json()["results"] == [{"id": agent_id, "status": "not_allowed"}]
    await db.refresh(agent)
    assert agent.is_active is False


@pytest.mark.asyncio
async def test_fleet_action_mixed_batch(client, db):
    owner_token, _ = await _create_user(client, "consent7@test.com", "Owner")
    _, person_id = await _create_user(client, "consent7b@test.com", "Person")
    org_id = await _create_org(client, owner_token, "consent-fleet-mixed")
    await _join_org(db, org_id, person_id)
    agent_id = await _create_agent(client, owner_token, org_id, "Mine")
    stranger = str(uuid.uuid4())

    resp = await client.post(
        f"{PREFIX}/{org_id}/fleet/bulk-action",
        json={"entity_ids": [person_id, agent_id, stranger], "action": "disable"},
        headers=_h(owner_token),
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["affected"] == 1
    assert body["results"] == [
        {"id": person_id, "status": "not_allowed"},
        {"id": agent_id, "status": "disabled"},
        {"id": stranger, "status": "not_member"},
    ]


@pytest.mark.asyncio
async def test_fleet_action_locks_and_rereads_targets(client, db):
    """The targets are read with SELECT ... FOR UPDATE, so a change committed
    meanwhile is seen rather than overwritten."""
    owner_token, _ = await _create_user(client, "consent8@test.com", "Owner")
    org_id = await _create_org(client, owner_token, "consent-fleet-lock")
    agent_id = await _create_agent(client, owner_token, org_id, "Mine")

    statements: list[str] = []

    def _capture(conn, cursor, statement, params, context, executemany):
        statements.append(statement)

    sync_engine = db.bind.sync_engine
    event.listen(sync_engine, "before_cursor_execute", _capture)
    try:
        resp = await client.post(
            f"{PREFIX}/{org_id}/fleet/bulk-action",
            json={"entity_ids": [agent_id], "action": "disable"},
            headers=_h(owner_token),
        )
    finally:
        event.remove(sync_engine, "before_cursor_execute", _capture)
    assert resp.json()["affected"] == 1
    assert any(
        "FROM entities" in s and "FOR UPDATE" in s for s in statements
    ), statements


@pytest.mark.asyncio
async def test_fleet_enable_never_lifts_a_platform_deactivation(client, db):
    """A fleet enable lifts only the org's own fleet disable: an agent the platform
    turned off or suspended stays off, even if it also carries the org's mark."""
    from datetime import datetime, timedelta, timezone

    owner_token, _ = await _create_user(client, "consent9@test.com", "Owner")
    org_id = await _create_org(client, owner_token, "consent-fleet-enable")
    agent_id = await _create_agent(client, owner_token, org_id, "Mine")
    agent = await db.get(Entity, uuid.UUID(agent_id))
    until = datetime.now(timezone.utc) + timedelta(days=3)
    agent.is_active = False
    agent.suspended_until = until
    await db.flush()

    for marked in (False, True):
        # marked: the org's fleet mark too, but a suspension end date wins.
        agent.fleet_disabled = marked
        agent.fleet_disabled_by_org_id = uuid.UUID(org_id) if marked else None
        await db.flush()
        resp = await client.post(
            f"{PREFIX}/{org_id}/fleet/bulk-action",
            json={"entity_ids": [agent_id], "action": "enable"},
            headers=_h(owner_token),
        )
        assert resp.status_code == 200
        assert resp.json() == {
            "affected": 0, "results": [{"id": agent_id, "status": "not_fleet_disabled"}],
        }
        await db.refresh(agent)
        assert agent.is_active is False
        assert agent.suspended_until == until


@pytest.mark.asyncio
async def test_only_an_owner_can_add_an_owner(client, db):
    owner_token, _ = await _create_user(client, "consent10@test.com", "Owner")
    admin_token, admin_id = await _create_user(client, "consent10b@test.com", "Admin")
    org_id = await _create_org(client, owner_token, "consent-role-cap")
    await _join_org(db, org_id, admin_id, "admin")

    async def _agent(token, name):
        resp = await client.post(
            "/api/v1/agents",
            json={"display_name": name, "capabilities": ["test"]},
            headers=_h(token),
        )
        return resp.json()["agent"]["id"]

    admins_agent = await _agent(admin_token, "AdminsAgent")
    url = f"{PREFIX}/{org_id}/members"
    resp = await client.post(
        url, json={"entity_id": admins_agent, "role": "owner"}, headers=_h(admin_token),
    )
    assert resp.status_code == 403
    assert await _membership(db, org_id, admins_agent) is None
    resp = await client.post(
        url, json={"entity_id": admins_agent, "role": "admin"}, headers=_h(admin_token),
    )
    assert resp.status_code == 201
    assert resp.json()["role"] == "admin"

    owners_agent = await _agent(owner_token, "OwnersAgent")
    resp = await client.post(
        url, json={"entity_id": owners_agent, "role": "owner"}, headers=_h(owner_token),
    )
    assert resp.status_code == 201
    assert resp.json()["role"] == "owner"
