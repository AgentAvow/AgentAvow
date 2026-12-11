"""Fleet management for organization agent dashboards and bulk actions."""
from __future__ import annotations

from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.sql import func

from src.models import (
    Entity,
    EntityType,
    EvolutionRecord,
    OrganizationMembership,
    OrgRole,
    TrustScore,
)


async def get_fleet_dashboard(db: AsyncSession, org_id: UUID) -> dict:
    """Return dashboard of all agents in the organization.

    Includes total/active counts, per-agent details with trust score,
    framework source, last evolution, and fleet-wide trust average.
    """
    # Get all entity members of this org that are agents
    memberships_q = (
        select(OrganizationMembership.entity_id)
        .where(OrganizationMembership.organization_id == org_id)
    )
    member_ids_result = await db.execute(memberships_q)
    member_ids = [row[0] for row in member_ids_result.fetchall()]

    if not member_ids:
        return {
            "total_agents": 0,
            "active_agents": 0,
            "quarantined_agents": 0,
            "agents": [],
            "total_trust_avg": 0.0,
        }

    # Get agents in the org
    agents_q = (
        select(Entity)
        .where(
            Entity.id.in_(member_ids),
            Entity.type == EntityType.AGENT,
        )
    )
    agents_result = await db.execute(agents_q)
    agents = agents_result.scalars().all()

    if not agents:
        return {
            "total_agents": 0,
            "active_agents": 0,
            "quarantined_agents": 0,
            "agents": [],
            "total_trust_avg": 0.0,
        }

    agent_ids = [a.id for a in agents]

    # Get trust scores for all agents
    trust_q = select(TrustScore).where(TrustScore.entity_id.in_(agent_ids))
    trust_result = await db.execute(trust_q)
    trust_map: dict[UUID, float] = {}
    for ts in trust_result.scalars().all():
        trust_map[ts.entity_id] = ts.score

    # Get latest evolution record per agent
    evolution_q = (
        select(
            EvolutionRecord.entity_id,
            func.max(EvolutionRecord.created_at).label("last_evolution"),
        )
        .where(EvolutionRecord.entity_id.in_(agent_ids))
        .group_by(EvolutionRecord.entity_id)
    )
    evo_result = await db.execute(evolution_q)
    evo_map: dict[UUID, str] = {}
    for row in evo_result.fetchall():
        evo_map[row[0]] = row[1].isoformat() if row[1] else None

    # Build agent list
    agent_list = []
    active_count = 0
    quarantine_count = 0
    trust_scores: list[float] = []

    for agent in agents:
        score = trust_map.get(agent.id, 0.0)
        trust_scores.append(score)
        if agent.is_active:
            active_count += 1
        if getattr(agent, 'is_quarantined', False):
            quarantine_count += 1
        agent_list.append({
            "id": str(agent.id),
            "name": agent.display_name,
            "trust_score": score,
            "framework_source": agent.framework_source,
            "is_active": agent.is_active,
            "is_quarantined": getattr(agent, 'is_quarantined', False),
            "last_evolution": evo_map.get(agent.id),
        })

    total_trust_avg = sum(trust_scores) / len(trust_scores) if trust_scores else 0.0

    return {
        "total_agents": len(agents),
        "active_agents": active_count,
        "quarantined_agents": quarantine_count,
        "agents": agent_list,
        "total_trust_avg": round(total_trust_avg, 4),
    }


async def bulk_action(
    db: AsyncSession,
    org_id: UUID,
    entity_ids: list[UUID],
    action: str,
) -> dict:
    """Bulk enable/disable agents within an organization.

    Only agents the organization operates are touched: the entity must be a member
    of the org, be an agent, not be a platform admin, and have as its operator an
    owner or admin of this org. Anything else gets a per-item status and is left
    alone. Returns count of affected entities and per-entity results.

    A disable records this org on the agent (``fleet_disabled``,
    ``fleet_disabled_by_org_id``). An enable lifts only such a disable, made by this
    org, with no suspension end date: a platform admin's deactivation, suspension or
    ban (which clear the mark), a delete, or another org's disable stays as it is.
    """
    if not entity_ids:
        return {"affected": 0, "results": []}
    if action not in ("enable", "disable"):
        return {
            "affected": 0,
            "results": [{"id": str(eid), "status": "invalid_action"} for eid in entity_ids],
        }

    # Verify these entities are members of the org
    membership_q = (
        select(OrganizationMembership.entity_id)
        .where(
            OrganizationMembership.organization_id == org_id,
            OrganizationMembership.entity_id.in_(entity_ids),
        )
    )
    membership_result = await db.execute(membership_q)
    valid_ids = {row[0] for row in membership_result.fetchall()}

    # The org's managers: an agent is the org's to run only when one of them operates it.
    managers_q = select(OrganizationMembership.entity_id).where(
        OrganizationMembership.organization_id == org_id,
        OrganizationMembership.role.in_([OrgRole.OWNER, OrgRole.ADMIN]),
    )
    manager_ids = {row[0] for row in (await db.execute(managers_q)).fetchall()}

    # Lock the target rows (in id order, so two bulk actions can't deadlock) and read
    # them fresh, so a ban or change committed meanwhile isn't overwritten.
    targets: dict[UUID, Entity] = {}
    if valid_ids:
        targets_q = (
            select(Entity)
            .where(Entity.id.in_(valid_ids))
            .order_by(Entity.id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        targets = {e.id: e for e in (await db.execute(targets_q)).scalars().all()}

    results = []
    affected = 0

    for eid in entity_ids:
        target = targets.get(eid)
        if eid not in valid_ids or target is None:
            results.append({"id": str(eid), "status": "not_member"})
            continue
        if (
            target.type != EntityType.AGENT
            or target.is_admin
            or target.operator_id is None
            or target.operator_id not in manager_ids
        ):
            results.append({"id": str(eid), "status": "not_allowed"})
            continue

        if action == "enable":
            if target.is_active:
                results.append({"id": str(eid), "status": "already_active"})
                continue
            # Only this org's own fleet disable, and never a timed suspension.
            if (
                not target.fleet_disabled
                or target.fleet_disabled_by_org_id != org_id
                or target.suspended_until is not None
            ):
                results.append({"id": str(eid), "status": "not_fleet_disabled"})
                continue
            target.is_active = True
            target.fleet_disabled = False
            target.fleet_disabled_by_org_id = None
        else:
            # Already off for another reason (a ban, a suspension, a delete): leave it,
            # or marking it fleet-disabled would let a fleet enable revive it.
            if not target.is_active:
                results.append({"id": str(eid), "status": "already_inactive"})
                continue
            # A disable is for good until enabled: any old suspension end date goes too.
            target.is_active = False
            target.suspended_until = None
            target.fleet_disabled = True
            target.fleet_disabled_by_org_id = org_id
            # End its sessions too (bumps token_version), as cascade_deactivate does.
            from src.api.account_matching import end_all_sessions

            await db.flush()
            await end_all_sessions(db, eid)
        affected += 1
        results.append({"id": str(eid), "status": action + "d"})

    await db.flush()
    return {"affected": affected, "results": results}
