"""Add ad_platform_connections.granted_scope: which OAuth scopes the token carries.

The admin dashboard can now edit Reddit campaigns (daily budget, spend cap, pause and
resume), which needs Reddit's ``adsedit`` scope. Connections made before this read
NULL and stay read-only (spend sync only) until the admin selects "Reconnect to allow
edits", which asks Reddit for ``adsread adsedit`` and records what Reddit granted.

Revision ID: t46
Revises: t45
Create Date: 2026-12-11
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "t46"
down_revision = "t45"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "ad_platform_connections",
        sa.Column("granted_scope", sa.String(length=200), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("ad_platform_connections", "granted_scope")
