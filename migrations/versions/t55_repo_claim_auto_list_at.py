"""repo_claims.auto_list_at and auto_list_first_at: when the automatic catalog
listing last started, and when it first started.

A listing that started and never finished (a crash or a database error between its
two sessions) is left in ``listing``. The drain retries one once auto_list_at is
older than about 30 minutes. A listing whose scan is still checking goes back in the
queue for a day counted from auto_list_first_at. NULL for every existing row: an
existing ``listing`` row counts as stuck.

Revision ID: t55
Revises: t54
Create Date: 2026-12-15
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "t55"
down_revision = "t54"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("repo_claims",
                  sa.Column("auto_list_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("repo_claims",
                  sa.Column("auto_list_first_at", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    op.drop_column("repo_claims", "auto_list_first_at")
    op.drop_column("repo_claims", "auto_list_at")
