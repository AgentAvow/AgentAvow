"""The tool sitemap's size steps (src/tool_sitemap_growth.py): one row per step up.

Revision ID: t49
Revises: t48
Create Date: 2026-12-14
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "t49"
down_revision = "t48"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "tool_sitemap_steps",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("stepped_at", sa.DateTime(timezone=True), server_default=sa.func.now(),
                  nullable=False),
        sa.Column("previous_size", sa.Integer(), nullable=False),
        sa.Column("size", sa.Integer(), nullable=False),
        sa.Column("run_ids", postgresql.JSONB(), nullable=False,
                  server_default=sa.text("'[]'::jsonb")),
        sa.Column("ratios", postgresql.JSONB(), nullable=False,
                  server_default=sa.text("'[]'::jsonb")),
    )
    op.create_index("ix_tool_sitemap_steps_at", "tool_sitemap_steps", ["stepped_at"])


def downgrade() -> None:
    op.drop_index("ix_tool_sitemap_steps_at", table_name="tool_sitemap_steps")
    op.drop_table("tool_sitemap_steps")
