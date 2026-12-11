"""Add entities.fleet_disabled: a fleet enable undoes only a fleet disable.

An org owner or admin can disable and enable the org's members in bulk
(``/organizations/{id}/fleet/bulk-action``). The enable used to set ``is_active`` back
on for any member, so it could revive an account a platform admin had banned or
suspended. The fleet disable now sets this flag, every other deactivation clears it,
and the fleet enable re-enables only flagged accounts. Accounts a fleet disabled before
this migration read false and need a platform admin to come back.

Revision ID: t44
Revises: t43
Create Date: 2026-12-11
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "t44"
down_revision = "t43"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "entities",
        sa.Column("fleet_disabled", sa.Boolean(), server_default="false", nullable=False),
    )


def downgrade() -> None:
    op.drop_column("entities", "fleet_disabled")
