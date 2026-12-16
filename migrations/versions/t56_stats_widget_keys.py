"""stats_widget_keys: read-only keys for the private phone-widget stats.

One row per key an admin created in the admin dashboard. Only the sha256 of the
token and a short display prefix are stored; the plaintext is shown once.

Revision ID: t56
Revises: t55
Create Date: 2026-12-15
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "t56"
down_revision = "t55"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "stats_widget_keys",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("entity_id", postgresql.UUID(as_uuid=True),
                  sa.ForeignKey("entities.id", ondelete="CASCADE"), nullable=False),
        sa.Column("label", sa.String(60), nullable=False),
        sa.Column("key_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("key_prefix", sa.String(16), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True),
                  server_default=sa.func.now(), nullable=False),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_stats_widget_keys_entity_id", "stats_widget_keys", ["entity_id"])


def downgrade() -> None:
    op.drop_index("ix_stats_widget_keys_entity_id", table_name="stats_widget_keys")
    op.drop_table("stats_widget_keys")
