"""community_scans.answer_changed_at: when a tool page's answer last changed.

The tool sitemap's <lastmod> reads it, so a re-scan with the same answer, score and
reason no longer moves the date. Nullable, no backfill: a NULL row reads
last_scanned_at until its next scan sets it.

Revision ID: t51
Revises: t50
Create Date: 2026-12-14
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "t51"
down_revision = "t50"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("community_scans",
                  sa.Column("answer_changed_at", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    op.drop_column("community_scans", "answer_changed_at")
