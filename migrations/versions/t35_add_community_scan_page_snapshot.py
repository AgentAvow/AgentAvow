"""Add page_snapshot to community_scans.

The server-rendered tool pages (/check/... for crawlers, src/api/tool_pages_router.py)
show a tool's top findings with file and line. Until now those lived only in the Redis
scan cache (7-day stale copy), so a page lost its evidence whenever the catalog loop
had not re-scanned the tool that week. The capture now stores a small snapshot beside
the score: the one-line description, the top findings (no code snippets) and the file
count. Nullable and additive: older rows fill in on their next scan.

Revision ID: t35
Revises: t34
Create Date: 2026-12-04
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "t35"
down_revision = "t34"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # community_scans is read on every Browse refill: give up rather than queue behind
    # a long reader while holding the ACCESS EXCLUSIVE lock (the add itself is instant).
    op.execute("SET lock_timeout = '5s'")
    op.add_column(
        "community_scans",
        sa.Column("page_snapshot", postgresql.JSONB(), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("community_scans", "page_snapshot")
