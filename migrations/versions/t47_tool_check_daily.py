"""Add tool_check_daily: checks per tool, per app, per UTC day, kept in Postgres.

The per-tool check counts live in Redis for 14 days and can be evicted. A nightly job
(src/jobs/tool_check_daily.py) copies each finished day here: one row per day, app
(plugin, connector, chatgpt, web, cli_api, other) and tool page, with the check count
and an approximate count of distinct callers. Counts only; no IP, User-Agent, install
ID, session or account. No end date. No public route reads it.

Additive: a new table, nothing existing is touched.

Revision ID: t47
Revises: t46
Create Date: 2026-12-14
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import UUID

revision = "t47"
down_revision = "t46"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "tool_check_daily",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("day", sa.Date(), nullable=False),
        sa.Column("page_key", sa.String(1024), nullable=False),
        sa.Column("client", sa.String(16), nullable=False),
        sa.Column("surface", sa.String(16), nullable=False),
        sa.Column("owner", sa.String(255), nullable=False),
        sa.Column("repo", sa.String(1024), nullable=False),
        sa.Column("checks", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("approx_uniques", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("updated_at", sa.DateTime(timezone=True),
                  server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint("day", "client", "page_key",
                            name="uq_tool_check_daily_day_client_key"),
    )
    op.create_index("ix_tool_check_daily_tool", "tool_check_daily",
                    ["surface", "owner", "repo", "day"])


def downgrade() -> None:
    op.drop_index("ix_tool_check_daily_tool", table_name="tool_check_daily")
    op.drop_table("tool_check_daily")
