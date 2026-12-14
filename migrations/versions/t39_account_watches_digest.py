"""Watches belong to accounts: the digest switch and a one-click unsubscribe per watch.

* entities.digest_opt_out: the monthly digest is on for every account; this turns it off.
* tool_watches.unsubscribe_token: the code in an account watch's alert emails for the
  one-click unsubscribe (no sign-in). Watches made by email move into accounts when the
  address signs in, and keep their old code, so links in emails already sent still work.

Revision ID: t39
Revises: t38
Create Date: 2026-12-10
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "t39"
down_revision = "t38"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("entities", sa.Column("digest_opt_out", sa.Boolean(), nullable=False,
                                        server_default=sa.false()))
    op.add_column("tool_watches", sa.Column("unsubscribe_token", sa.String(64),
                                            nullable=True))
    op.create_unique_constraint("uq_tool_watches_unsubscribe_token", "tool_watches",
                                ["unsubscribe_token"])


def downgrade() -> None:
    op.drop_constraint("uq_tool_watches_unsubscribe_token", "tool_watches", type_="unique")
    op.drop_column("tool_watches", "unsubscribe_token")
    op.drop_column("entities", "digest_opt_out")
