"""Ad platform connections made from the admin dashboard (Reddit Ads first).

* ad_platform_connections: one row per platform holding the app id, app secret,
  refresh token and chosen ad account, each as Fernet ciphertext (WEBHOOK_ENCRYPTION_KEY).

Revision ID: t43
Revises: t42
Create Date: 2026-12-10
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import UUID

revision = "t43"
down_revision = "t42"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "ad_platform_connections",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("platform", sa.String(32), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("client_id_enc", sa.Text(), nullable=False),
        sa.Column("client_secret_enc", sa.Text(), nullable=False),
        sa.Column("refresh_token_enc", sa.Text(), nullable=True),
        sa.Column("account_id_enc", sa.Text(), nullable=True),
        sa.Column("account_choices_enc", sa.Text(), nullable=True),
        sa.Column("account_name", sa.String(200), nullable=True),
        sa.Column("connected_by", UUID(as_uuid=True),
                  sa.ForeignKey("entities.id", ondelete="SET NULL"), nullable=True),
        sa.Column("connected_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_sync_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.String(200), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        sa.UniqueConstraint("platform", name="uq_ad_platform_connections_platform"),
    )


def downgrade() -> None:
    op.drop_table("ad_platform_connections")
