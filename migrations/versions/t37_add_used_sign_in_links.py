"""Add used_sign_in_links: one-time emailed sign-in links that were already used.

"Email me a link" sign-in (src/api/email_link_router.py). The link carries the address
encrypted, so nothing is stored when one is sent; this table only remembers a SHA-256
of each link that was used, until it would have expired, so it works once.

Revision ID: t37
Revises: t36
Create Date: 2026-12-10
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "t37"
down_revision = "t36"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "used_sign_in_links",
        sa.Column("token_hash", sa.String(64), primary_key=True),
        sa.Column("purpose", sa.String(32), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True),
                  server_default=sa.func.now(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_used_sign_in_links_expires", "used_sign_in_links", ["expires_at"])


def downgrade() -> None:
    op.drop_index("ix_used_sign_in_links_expires", table_name="used_sign_in_links")
    op.drop_table("used_sign_in_links")
