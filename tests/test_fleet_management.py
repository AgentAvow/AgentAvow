"""Tests for fleet management endpoints."""
from __future__ import annotations

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from src.database import get_db
from src.main import app

PREFIX = "/api/v1/organizations"


@pytest_asyncio.fixture
async def client(db):
    async def override_get_db():
        yield db
    app.dependency_overrides[get_db] = override_get_db
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac
    app.dependency_overrides.clear()


async def _create_user(client, email, name):
    body = {"email": email, "password": "Str0ngP@ss1", "display_name": name}
    await client.post("/api/v1/auth/register", json=body)
    resp = await client.post("/api/v1/auth/login", json={"email": email, "password": "Str0ngP@ss1"})
    token = resp.json()["access_token"]
    me = await client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    return token, me.json()["id"]


async def _create_org(client, token, name):
    h = {"Authorization": f"Bearer {token}"}
    resp = await client.post(PREFIX, json={"name": name, "display_name": name.title()}, headers=h)
    return resp.json()["id"]


async def _create_agent(client, token, org_id, name):
    """Register an agent and add it to the org."""
    h = {"Authorization": f"Bearer {token}"}
    resp = await client.post("/api/v1/agents", json={
        "display_name": name, "capabilities": ["test"],
    }, headers=h)
    agent_id = resp.json()["agent"]["id"]
    await client.post(f"{PREFIX}/{org_id}/members", json={"entity_id": agent_id}, headers=h)
    return agent_id


async def _join_org(db, org_id, entity_id, role="member"):
    """Make an account a member directly, as a consented join (e.g. SSO) would.

    The members endpoint adds only agents the caller operates.
    """
    import uuid as _uuid

    from src.models import OrganizationMembership, OrgRole

    db.add(OrganizationMembership(
        organization_id=_uuid.UUID(str(org_id)),
        entity_id=_uuid.UUID(str(entity_id)),
        role=OrgRole(role),
    ))
    await db.flush()


@pytest.mark.asyncio
async def test_fleet_dashboard_empty(client, db):
    token, _ = await _create_user(client, "fleet1@test.com", "Fleet1")
    org_id = await _create_org(client, token, "fleet-empty")
    h = {"Authorization": f"Bearer {token}"}
    resp = await client.get(f"{PREFIX}/{org_id}/fleet", headers=h)
    assert resp.status_code == 200
    data = resp.json()
    assert data["total_agents"] == 0
    assert data["agents"] == []


@pytest.mark.asyncio
async def test_fleet_dashboard_with_agents(client, db):
    token, _ = await _create_user(client, "fleet2@test.com", "Fleet2")
    org_id = await _create_org(client, token, "fleet-agents")
    h = {"Authorization": f"Bearer {token}"}
    await _create_agent(client, token, org_id, "Agent1")
    resp = await client.get(f"{PREFIX}/{org_id}/fleet", headers=h)
    assert resp.status_code == 200
    data = resp.json()
    assert data["total_agents"] >= 1
    assert len(data["agents"]) >= 1


@pytest.mark.asyncio
async def test_fleet_dashboard_unauthorized(client, db):
    token1, _ = await _create_user(client, "fleet3@test.com", "Fleet3")
    token2, _ = await _create_user(client, "fleet3b@test.com", "NonMem3")
    org_id = await _create_org(client, token1, "fleet-unauth")
    h2 = {"Authorization": f"Bearer {token2}"}
    resp = await client.get(f"{PREFIX}/{org_id}/fleet", headers=h2)
    assert resp.status_code == 403


@pytest.mark.asyncio
async def test_bulk_enable_agents(client, db):
    token, _ = await _create_user(client, "fleet4@test.com", "Fleet4")
    org_id = await _create_org(client, token, "fleet-enable")
    h = {"Authorization": f"Bearer {token}"}
    agent_id = await _create_agent(client, token, org_id, "Agent4")
    # The org's own fleet disable is the one thing its enable lifts.
    ba_url = f"{PREFIX}/{org_id}/fleet/bulk-action"
    await client.post(ba_url, json={"entity_ids": [agent_id], "action": "disable"}, headers=h)
    resp = await client.post(ba_url, json={"entity_ids": [agent_id], "action": "enable"}, headers=h)
    assert resp.status_code == 200
    assert resp.json()["affected"] == 1
    assert resp.json()["results"] == [{"id": agent_id, "status": "enabled"}]
    import uuid as _uuid

    from src.models import Entity

    agent = await db.get(Entity, _uuid.UUID(agent_id))
    await db.refresh(agent)
    assert agent.is_active is True


@pytest.mark.asyncio
async def test_bulk_disable_agents(client, db):
    token, _ = await _create_user(client, "fleet5@test.com", "Fleet5")
    org_id = await _create_org(client, token, "fleet-disable")
    h = {"Authorization": f"Bearer {token}"}
    agent_id = await _create_agent(client, token, org_id, "Agent5")
    ba_url = f"{PREFIX}/{org_id}/fleet/bulk-action"
    import uuid as _uuid
    from datetime import datetime, timedelta, timezone

    from src.models import Entity

    agent = await db.get(Entity, _uuid.UUID(agent_id))
    agent.suspended_until = datetime.now(timezone.utc) - timedelta(hours=1)
    await db.flush()
    before = agent.token_version
    payload = {"entity_ids": [agent_id], "action": "disable"}
    resp = await client.post(ba_url, json=payload, headers=h)
    assert resp.status_code == 200
    assert resp.json()["affected"] == 1
    # The disable ends the agent's sessions and drops any old suspension end date.
    await db.refresh(agent)
    assert agent.is_active is False
    assert agent.suspended_until is None
    assert agent.token_version == before + 1


@pytest.mark.asyncio
async def test_bulk_action_unauthorized(client, db):
    token1, _ = await _create_user(client, "fleet6@test.com", "Fleet6")
    token2, uid2 = await _create_user(client, "fleet6b@test.com", "Mem6")
    org_id = await _create_org(client, token1, "fleet-bulkunauth")
    h2 = {"Authorization": f"Bearer {token2}"}
    # Add as regular member (not admin)
    await _join_org(db, org_id, uid2, "member")
    ba_url = f"{PREFIX}/{org_id}/fleet/bulk-action"
    resp = await client.post(ba_url, json={"entity_ids": [], "action": "enable"}, headers=h2)
    assert resp.status_code == 403


@pytest.mark.asyncio
async def test_bulk_action_empty_list(client, db):
    token, _ = await _create_user(client, "fleet7@test.com", "Fleet7")
    org_id = await _create_org(client, token, "fleet-emptylist")
    h = {"Authorization": f"Bearer {token}"}
    ba_url = f"{PREFIX}/{org_id}/fleet/bulk-action"
    resp = await client.post(ba_url, json={"entity_ids": [], "action": "enable"}, headers=h)
    assert resp.status_code == 200
    assert resp.json()["affected"] == 0


@pytest.mark.asyncio
async def test_fleet_trust_averages(client, db):
    token, _ = await _create_user(client, "fleet8@test.com", "Fleet8")
    org_id = await _create_org(client, token, "fleet-trust")
    h = {"Authorization": f"Bearer {token}"}
    resp = await client.get(f"{PREFIX}/{org_id}/fleet", headers=h)
    assert resp.status_code == 200
    assert "total_trust_avg" in resp.json()


@pytest.mark.asyncio
async def test_fleet_includes_framework_source(client, db):
    token, _ = await _create_user(client, "fleet9@test.com", "Fleet9")
    org_id = await _create_org(client, token, "fleet-fw")
    h = {"Authorization": f"Bearer {token}"}
    await _create_agent(client, token, org_id, "FWAgent")
    resp = await client.get(f"{PREFIX}/{org_id}/fleet", headers=h)
    assert resp.status_code == 200
    agents = resp.json()["agents"]
    if agents:
        assert "framework_source" in agents[0]


@pytest.mark.asyncio
async def test_fleet_endpoint_requires_membership(client, db):
    token1, _ = await _create_user(client, "fleet10@test.com", "Fleet10")
    token2, _ = await _create_user(client, "fleet10b@test.com", "Non10")
    org_id = await _create_org(client, token1, "fleet-membership")
    h2 = {"Authorization": f"Bearer {token2}"}
    resp = await client.get(f"{PREFIX}/{org_id}/fleet", headers=h2)
    assert resp.status_code == 403


@pytest.mark.asyncio
async def test_bulk_enable_refuses_platform_banned_member(client, db):
    """A fleet enable must not revive a member a platform admin deactivated."""
    import uuid as _uuid

    from src.api.deactivation import cascade_deactivate
    from src.models import Entity

    token, _ = await _create_user(client, "fleet-ban@test.com", "FleetBan")
    org_id = await _create_org(client, token, "fleet-ban")
    h = {"Authorization": f"Bearer {token}"}
    agent_id = await _create_agent(client, token, org_id, "AgentBan")
    ba_url = f"{PREFIX}/{org_id}/fleet/bulk-action"

    agent = await db.get(Entity, _uuid.UUID(agent_id))
    agent.is_active = False
    await db.flush()
    await cascade_deactivate(db, agent.id)

    resp = await client.post(ba_url, json={"entity_ids": [agent_id], "action": "enable"}, headers=h)
    assert resp.status_code == 200
    assert resp.json()["affected"] == 0
    assert resp.json()["results"][0]["status"] == "not_fleet_disabled"
    await db.refresh(agent)
    assert agent.is_active is False


@pytest.mark.asyncio
async def test_bulk_disable_then_ban_then_enable_stays_banned(client, db):
    """A ban after a fleet disable clears the fleet mark; a disable of an account that
    is already off does not set it."""
    import uuid as _uuid

    from src.api.deactivation import cascade_deactivate
    from src.models import Entity

    token, _ = await _create_user(client, "fleet-ban2@test.com", "FleetBan2")
    org_id = await _create_org(client, token, "fleet-ban2")
    h = {"Authorization": f"Bearer {token}"}
    agent_id = await _create_agent(client, token, org_id, "AgentBan2")
    ba_url = f"{PREFIX}/{org_id}/fleet/bulk-action"
    agent = await db.get(Entity, _uuid.UUID(agent_id))

    # Fleet disable, then a platform ban on top.
    resp = await client.post(ba_url, json={"entity_ids": [agent_id], "action": "disable"}, headers=h)
    assert resp.json()["affected"] == 1
    await db.refresh(agent)
    assert agent.fleet_disabled is True
    await cascade_deactivate(db, agent.id)
    resp = await client.post(ba_url, json={"entity_ids": [agent_id], "action": "enable"}, headers=h)
    assert resp.json()["results"][0]["status"] == "not_fleet_disabled"

    # A fleet disable of the banned account leaves it banned, unmarked.
    resp = await client.post(ba_url, json={"entity_ids": [agent_id], "action": "disable"}, headers=h)
    assert resp.json()["results"][0]["status"] == "already_inactive"
    await db.refresh(agent)
    assert agent.fleet_disabled is False
    resp = await client.post(ba_url, json={"entity_ids": [agent_id], "action": "enable"}, headers=h)
    assert resp.json()["affected"] == 0
    await db.refresh(agent)
    assert agent.is_active is False


@pytest.mark.asyncio
async def test_bulk_enable_after_fleet_disable_clears_mark(client, db):
    import uuid as _uuid

    from src.models import Entity

    token, _ = await _create_user(client, "fleet-re@test.com", "FleetRe")
    org_id = await _create_org(client, token, "fleet-re")
    h = {"Authorization": f"Bearer {token}"}
    agent_id = await _create_agent(client, token, org_id, "AgentRe")
    ba_url = f"{PREFIX}/{org_id}/fleet/bulk-action"
    await client.post(ba_url, json={"entity_ids": [agent_id], "action": "disable"}, headers=h)
    resp = await client.post(ba_url, json={"entity_ids": [agent_id], "action": "enable"}, headers=h)
    assert resp.json()["results"][0]["status"] == "enabled"
    agent = await db.get(Entity, _uuid.UUID(agent_id))
    await db.refresh(agent)
    assert agent.is_active is True
    assert agent.fleet_disabled is False


@pytest.mark.asyncio
async def test_only_the_org_that_disabled_a_member_can_enable_it(client, db):
    import uuid as _uuid

    from src.models import Entity

    token, _ = await _create_user(client, "fleet-two@test.com", "FleetTwo")
    h = {"Authorization": f"Bearer {token}"}
    org_a = await _create_org(client, token, "fleet-two-a")
    org_b = await _create_org(client, token, "fleet-two-b")
    agent_id = await _create_agent(client, token, org_a, "AgentTwo")
    await client.post(f"{PREFIX}/{org_b}/members", json={"entity_id": agent_id}, headers=h)

    url_a = f"{PREFIX}/{org_a}/fleet/bulk-action"
    url_b = f"{PREFIX}/{org_b}/fleet/bulk-action"
    resp = await client.post(url_a, json={"entity_ids": [agent_id], "action": "disable"}, headers=h)
    assert resp.json()["affected"] == 1
    agent = await db.get(Entity, _uuid.UUID(agent_id))
    await db.refresh(agent)
    assert agent.fleet_disabled_by_org_id == _uuid.UUID(org_a)

    resp = await client.post(url_b, json={"entity_ids": [agent_id], "action": "enable"}, headers=h)
    assert resp.json()["results"][0]["status"] == "not_fleet_disabled"
    await db.refresh(agent)
    assert agent.is_active is False

    resp = await client.post(url_a, json={"entity_ids": [agent_id], "action": "enable"}, headers=h)
    assert resp.json()["results"][0]["status"] == "enabled"
    await db.refresh(agent)
    assert agent.is_active is True and agent.fleet_disabled_by_org_id is None


@pytest.mark.asyncio
async def test_cascade_clears_the_fleet_mark_in_the_row_even_with_a_stale_copy(db):
    """cascade_deactivate writes the row itself: a loaded copy that still reads
    fleet_disabled=False must not leave the column set."""
    import uuid as _uuid

    from sqlalchemy import text

    from src.api.deactivation import cascade_deactivate
    from src.models import Entity, EntityType

    eid = _uuid.uuid4()
    db.add(Entity(id=eid, type=EntityType.AGENT, display_name="Stale",
                  did_web=f"did:web:agentgraph.co:{eid}"))
    await db.flush()
    loaded = await db.get(Entity, eid)
    assert loaded.fleet_disabled is False
    # The row changes behind the session's back; the loaded copy is now stale.
    await db.execute(text("UPDATE entities SET fleet_disabled = true WHERE id = :id"),
                     {"id": eid})
    await cascade_deactivate(db, eid)
    row = (await db.execute(text(
        "SELECT fleet_disabled, fleet_disabled_by_org_id FROM entities WHERE id = :id"),
        {"id": eid})).one()
    assert row == (False, None)
    assert loaded.fleet_disabled is False


@pytest.mark.asyncio
async def test_appeal_overturn_clears_the_fleet_mark(client, db):
    import uuid as _uuid

    from src.models import (
        Entity,
        EntityType,
        ModerationAppeal,
        ModerationFlag,
        ModerationReason,
        ModerationStatus,
    )

    token, admin_id = await _create_user(client, "fleet-appeal@test.com", "FleetAppeal")
    admin = await db.get(Entity, _uuid.UUID(admin_id))
    admin.is_admin = True
    eid = _uuid.uuid4()
    target = Entity(id=eid, type=EntityType.HUMAN, display_name="Banned",
                    did_web=f"did:web:agentgraph.co:{eid}", is_active=False,
                    fleet_disabled=True)
    db.add(target)
    await db.flush()
    flag = ModerationFlag(reporter_entity_id=admin.id, target_type="entity", target_id=eid,
                          reason=list(ModerationReason)[0], status=ModerationStatus.BANNED)
    db.add(flag)
    await db.flush()
    appeal = ModerationAppeal(flag_id=flag.id, appellant_id=eid, reason="please")
    db.add(appeal)
    await db.flush()

    resp = await client.patch(f"/api/v1/moderation/appeals/{appeal.id}",
                              json={"action": "overturn", "note": "ok"},
                              headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 200, resp.text
    await db.refresh(target)
    assert target.is_active is True
    assert target.fleet_disabled is False and target.fleet_disabled_by_org_id is None


@pytest.mark.asyncio
async def test_admin_deactivated_agent_cannot_be_fleet_enabled(client, db):
    """A platform admin's deactivation (the admin route) is never lifted by a fleet
    enable, even when the org had fleet-disabled the agent first."""
    import uuid as _uuid

    from src.models import Entity

    token, _ = await _create_user(client, "fleet-admdeact@test.com", "FleetAdm")
    org_id = await _create_org(client, token, "fleet-admdeact")
    h = {"Authorization": f"Bearer {token}"}
    agent_id = await _create_agent(client, token, org_id, "AgentAdm")
    ba_url = f"{PREFIX}/{org_id}/fleet/bulk-action"

    admin_token, admin_id = await _create_user(client, "platform-adm@test.com", "PlatAdm")
    admin = await db.get(Entity, _uuid.UUID(admin_id))
    admin.is_admin = True
    await db.flush()
    ah = {"Authorization": f"Bearer {admin_token}"}

    for fleet_first in (False, True):
        agent = await db.get(Entity, _uuid.UUID(agent_id))
        agent.is_active = True
        agent.fleet_disabled = False
        agent.fleet_disabled_by_org_id = None
        await db.flush()
        if fleet_first:
            resp = await client.post(
                ba_url, json={"entity_ids": [agent_id], "action": "disable"}, headers=h)
            assert resp.json()["affected"] == 1
        resp = await client.patch(f"/api/v1/admin/entities/{agent_id}/deactivate", headers=ah)
        assert resp.status_code == 200, resp.text
        resp = await client.post(
            ba_url, json={"entity_ids": [agent_id], "action": "enable"}, headers=h)
        assert resp.json() == {
            "affected": 0, "results": [{"id": agent_id, "status": "not_fleet_disabled"}],
        }
        await db.refresh(agent)
        assert agent.is_active is False
