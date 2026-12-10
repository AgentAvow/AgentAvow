"""Add email_watches, and let a tool watch belong to one.

"Watch this tool" by email, with no account (src/api/watch_email_router.py). A row
exists only once the address confirmed (double opt-in); it holds the address, the tool,
the monthly-digest opt-in and the one-click unsubscribe token. The re-scan loop keeps
using tool_watches for the baselines, so a confirmed email watch gets a tool_watches row
with email_watch_id set and watcher_id NULL. Existing rows are unchanged: they all have
a watcher_id, which the new check constraint requires unless email_watch_id is set.
Also adds tool_watches.last_attempt_at, which orders the re-scan loop.

Revision ID: t36
Revises: t35
Create Date: 2026-12-10
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "t36"
down_revision = "t35"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "email_watches",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("email", sa.String(254), nullable=False),
        sa.Column("surface", sa.String(16), nullable=False),
        sa.Column("owner", sa.String(255), nullable=False),
        sa.Column("repo", sa.String(512), nullable=False),
        sa.Column("digest", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("unsubscribe_token", sa.String(64), nullable=False),
        sa.Column("confirmed_at", sa.DateTime(timezone=True),
                  server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint("email", "surface", "owner", "repo",
                            name="uq_email_watch_target"),
        sa.UniqueConstraint("unsubscribe_token", name="uq_email_watches_unsubscribe_token"),
    )
    op.create_index("ix_email_watches_email", "email_watches", ["email"])

    # tool_watches is read by the re-scan loop: don't queue behind a long reader while
    # holding the ACCESS EXCLUSIVE lock.
    op.execute("SET LOCAL lock_timeout = '5s'")
    op.add_column(
        "tool_watches",
        sa.Column("email_watch_id", postgresql.UUID(as_uuid=True), nullable=True),
    )
    # When the re-scan loop last tried the watch (failed scans included): the loop
    # takes the least recently tried first, so failing watches can't hold the front.
    op.add_column(
        "tool_watches",
        sa.Column("last_attempt_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_foreign_key(
        "fk_tool_watches_email_watch_id", "tool_watches", "email_watches",
        ["email_watch_id"], ["id"], ondelete="CASCADE",
    )
    op.create_unique_constraint(
        "uq_tool_watches_email_watch_id", "tool_watches", ["email_watch_id"])
    op.alter_column("tool_watches", "watcher_id", nullable=True)
    op.create_check_constraint(
        "ck_tool_watch_owner", "tool_watches",
        "(watcher_id IS NULL) <> (email_watch_id IS NULL)",
    )


def downgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '5s'")
    op.execute("DELETE FROM tool_watches WHERE watcher_id IS NULL")
    op.drop_constraint("ck_tool_watch_owner", "tool_watches", type_="check")
    op.alter_column("tool_watches", "watcher_id", nullable=False)
    op.drop_constraint("uq_tool_watches_email_watch_id", "tool_watches", type_="unique")
    op.drop_constraint("fk_tool_watches_email_watch_id", "tool_watches", type_="foreignkey")
    op.drop_column("tool_watches", "last_attempt_at")
    op.drop_column("tool_watches", "email_watch_id")
    op.drop_index("ix_email_watches_email", table_name="email_watches")
    op.drop_table("email_watches")
