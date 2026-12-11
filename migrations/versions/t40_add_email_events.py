"""Add email_events and email_address_health: the admin email dashboard and the bounce
pause.

email_events records each email we send (sent, failed, or suppressed because sending to
the address is paused) and what Resend later reports for it (delivered, delayed,
bounced, complained, failed). No email body, and never the address: a keyed hash of it
and its domain, and not even those for the emails people ask for before they have an
account or after it's gone (sign-in links, watch confirms, "Email me the setup", the
account-deleted note). email_address_health counts bounces and complaints per hashed address
and records when sending to it was paused.

Revision ID: t40
Revises: t39
Create Date: 2026-12-10
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "t40"
down_revision = "t39"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "email_events",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("created_at", sa.DateTime(timezone=True),
                  server_default=sa.func.now(), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("event", sa.String(16), nullable=False),
        sa.Column("recipient_hash", sa.String(64), nullable=True),
        sa.Column("recipient_domain", sa.String(253), nullable=True),
        sa.Column("provider_id", sa.String(64), nullable=True),
        sa.Column("webhook_id", sa.String(64), nullable=True),
        sa.Column("error", sa.String(300), nullable=True),
        sa.UniqueConstraint("webhook_id", name="uq_email_events_webhook_id"),
    )
    op.create_index("ix_email_events_created", "email_events", ["created_at"])
    op.create_index("ix_email_events_provider_id", "email_events", ["provider_id"])
    op.create_index("ix_email_events_recipient", "email_events", ["recipient_hash"])
    op.create_table(
        "email_address_health",
        sa.Column("recipient_hash", sa.String(64), primary_key=True),
        sa.Column("bounces", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("complaints", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("paused_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True),
                  server_default=sa.func.now(), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("email_address_health")
    op.drop_index("ix_email_events_recipient", table_name="email_events")
    op.drop_index("ix_email_events_provider_id", table_name="email_events")
    op.drop_index("ix_email_events_created", table_name="email_events")
    op.drop_table("email_events")
