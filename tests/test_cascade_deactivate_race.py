"""cascade_deactivate writes is_active=False on the row itself.

An admin route loads the account (already inactive: the org had fleet-disabled it),
an org's fleet enable commits meanwhile, then the route sets ``is_active = False`` on
its stale copy. That is no change to SQLAlchemy and never reaches the row, so before
the fix the account ended active despite the ban. Uses its own engine and commits,
so it cleans up after itself."""
from __future__ import annotations

import os
import uuid

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

from src.api.deactivation import cascade_deactivate
from src.models import Entity


@pytest.mark.asyncio
async def test_ban_wins_over_a_fleet_enable_committed_in_between():
    eng = create_async_engine(os.environ["DATABASE_URL"])
    eid = uuid.uuid4()
    try:
        async with eng.begin() as c:
            await c.execute(text(
                "INSERT INTO entities (id, type, display_name, did_web, is_active, "
                "fleet_disabled) VALUES (:i, 'AGENT', 'Race', :d, false, true)"),
                {"i": eid, "d": f"did:web:agentgraph.co:race:{eid}"})
        async with AsyncSession(eng, expire_on_commit=False) as admin:
            ent = await admin.get(Entity, eid)  # the admin route loads the row
            async with eng.begin() as c:  # an org's fleet enable commits meanwhile
                await c.execute(text(
                    "UPDATE entities SET is_active = true, fleet_disabled = false, "
                    "fleet_disabled_by_org_id = NULL WHERE id = :i"), {"i": eid})
            ent.is_active = False  # admin deactivate / ban, on the stale copy
            await admin.flush()
            await cascade_deactivate(admin, eid)
            await admin.commit()
        async with eng.connect() as c:
            row = (await c.execute(text(
                "SELECT is_active, fleet_disabled FROM entities WHERE id = :i"),
                {"i": eid})).one()
        assert tuple(row) == (False, False)
    finally:
        async with eng.begin() as c:
            await c.execute(text("DELETE FROM entities WHERE id = :i"), {"i": eid})
        await eng.dispose()
