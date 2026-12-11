"""Add entities.fleet_disabled: a fleet enable undoes only a fleet disable.

An org owner or admin can disable and enable the org's members in bulk
(``/organizations/{id}/fleet/bulk-action``). The enable used to set ``is_active`` back
on for any member, so it could revive an account a platform admin had banned or
suspended. The fleet disable now sets this flag and records the org
(fleet_disabled_by_org_id), every other deactivation clears both, and the fleet enable
re-enables only accounts that same org disabled. Accounts a fleet disabled before
this migration read false and need a platform admin to come back.

Revision ID: t44
Revises: t43
Create Date: 2026-12-11
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "t44"
down_revision = "t43"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # entities is read on every request: give up rather than queue behind a long
    # reader while holding the ACCESS EXCLUSIVE lock (the adds themselves are instant).
    # LOCAL: lasts until the migration transaction commits. env.py runs a whole
    # upgrade in one transaction, so later migrations in the same run share it until
    # then; t45 commits it (autocommit_block) before its concurrent index build, so
    # that build is not cut short by it.
    op.execute("SET LOCAL lock_timeout = '5s'")
    op.add_column(
        "entities",
        sa.Column("fleet_disabled", sa.Boolean(), server_default="false", nullable=False),
    )
    op.add_column(
        "entities",
        sa.Column(
            "fleet_disabled_by_org_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="SET NULL",
                          name="fk_entities_fleet_disabled_by_org_id"),
            nullable=True,
        ),
    )


def downgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '5s'")
    op.drop_column("entities", "fleet_disabled_by_org_id")
    op.drop_column("entities", "fleet_disabled")
