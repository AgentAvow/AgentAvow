"""The monthly digest: footer sign-ups (no account) and one send per address per month.

* digest_subscribers: an address that confirmed the footer sign-up and has no account.
* digest_sends: one row per (month, address hash), so the monthly job never sends twice,
  holding a SHA-256 of that email's one-click "Turn off" code.

Revision ID: t42
Revises: t41
Create Date: 2026-12-10
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import UUID

revision = "t42"
down_revision = "t41"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "digest_subscribers",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("email", sa.String(254), nullable=False),
        sa.Column("confirmed_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        sa.UniqueConstraint("email", name="uq_digest_subscribers_email"),
    )
    op.create_table(
        "digest_sends",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("period", sa.String(16), nullable=False),
        sa.Column("recipient_hash", sa.String(64), nullable=False),
        sa.Column("entity_id", UUID(as_uuid=True),
                  sa.ForeignKey("entities.id", ondelete="SET NULL"), nullable=True),
        sa.Column("subscriber_id", UUID(as_uuid=True),
                  sa.ForeignKey("digest_subscribers.id", ondelete="SET NULL"),
                  nullable=True),
        sa.Column("email_watch_id", UUID(as_uuid=True),
                  sa.ForeignKey("email_watches.id", ondelete="SET NULL"), nullable=True),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("unsubscribe_token_hash", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        sa.Column("sent_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("period", "recipient_hash",
                            name="uq_digest_sends_period_recipient"),
        sa.UniqueConstraint("unsubscribe_token_hash", name="uq_digest_sends_unsubscribe"),
    )
    op.create_index("ix_digest_sends_recipient", "digest_sends", ["recipient_hash"])


def downgrade() -> None:
    op.drop_index("ix_digest_sends_recipient", table_name="digest_sends")
    op.drop_table("digest_sends")
    op.drop_table("digest_subscribers")
