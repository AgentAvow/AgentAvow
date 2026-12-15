"""Weekly Google Search Console report: one row per run and one per inspected URL.

Revision ID: t48
Revises: t47
Create Date: 2026-12-14
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "t48"
down_revision = "t47"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "gsc_runs",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("started_at", sa.DateTime(timezone=True), server_default=sa.func.now(),
                  nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("status", sa.String(16), nullable=False, server_default="running"),
        sa.Column("trigger", sa.String(16), nullable=False, server_default="scheduled"),
        sa.Column("property", sa.String(200), nullable=False),
        sa.Column("sampled", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("counts", postgresql.JSONB(), nullable=False,
                  server_default=sa.text("'{}'::jsonb")),
        sa.Column("top_queries", postgresql.JSONB(), nullable=True),
        sa.Column("top_pages", postgresql.JSONB(), nullable=True),
        sa.Column("error", sa.String(300), nullable=True),
    )
    op.create_index("ix_gsc_runs_started", "gsc_runs", ["started_at"])
    op.create_table(
        "gsc_url_results",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("run_id", postgresql.UUID(as_uuid=True),
                  sa.ForeignKey("gsc_runs.id", ondelete="CASCADE"), nullable=False),
        sa.Column("url", sa.String(2048), nullable=False),
        sa.Column("sitemap", sa.String(16), nullable=False),
        sa.Column("verdict", sa.String(32), nullable=True),
        sa.Column("coverage_state", sa.String(200), nullable=True),
        sa.Column("indexing_state", sa.String(64), nullable=True),
        sa.Column("robots_txt_state", sa.String(64), nullable=True),
        sa.Column("page_fetch_state", sa.String(64), nullable=True),
        sa.Column("last_crawl_time", sa.DateTime(timezone=True), nullable=True),
        sa.Column("error", sa.String(200), nullable=True),
    )
    op.create_index("ix_gsc_url_results_run", "gsc_url_results", ["run_id", "sitemap"])


def downgrade() -> None:
    op.drop_index("ix_gsc_url_results_run", table_name="gsc_url_results")
    op.drop_table("gsc_url_results")
    op.drop_index("ix_gsc_runs_started", table_name="gsc_runs")
    op.drop_table("gsc_runs")
