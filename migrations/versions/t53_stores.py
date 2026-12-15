"""Add stores and store_catalog_entries: stores send us their whole catalog.

A store (a directory, registry or AI app store) is owned by one account and syncs its
catalog with a store key (only the SHA-256 is kept). Each catalog entry is one tool,
keyed per store by the lookup's match key; ``queued_at`` marks entries in the
low-priority store lane of the catalog-growth scan queue and ``checked_at`` entries
that have an answer. See src/api/store_router.py and src/stores.py.

Additive: two new tables, nothing existing is touched.

Revision ID: t53
Revises: t52
Create Date: 2026-12-15
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import UUID

revision = "t53"
down_revision = "t52"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "stores",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("owner_entity_id", UUID(as_uuid=True),
                  sa.ForeignKey("entities.id", ondelete="CASCADE"), nullable=False),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("website", sa.String(512), nullable=False),
        sa.Column("key_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("feed_url", sa.String(2048), nullable=True),
        sa.Column("last_sync_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_feed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_feed_error", sa.String(200), nullable=True),
        # The daily queue budget: entries this store queued on queue_day (UTC). Kept on
        # the store so dropping entries never frees the day's share.
        sa.Column("queue_day", sa.Date(), nullable=True),
        sa.Column("queue_day_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("created_at", sa.DateTime(timezone=True),
                  server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_stores_owner", "stores", ["owner_entity_id"])
    op.create_table(
        "store_catalog_entries",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("store_id", UUID(as_uuid=True),
                  sa.ForeignKey("stores.id", ondelete="CASCADE"), nullable=False),
        sa.Column("match_key", sa.String(1100), nullable=False),
        # The order the store first sent the entry in.
        sa.Column("seq", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("raw_id", sa.String(512), nullable=False),
        sa.Column("kind", sa.String(16), nullable=True),
        sa.Column("coordinate", sa.String(1100), nullable=True),
        sa.Column("page_key", sa.String(1100), nullable=True),
        sa.Column("scan_surface", sa.String(16), nullable=True),
        sa.Column("scan_owner", sa.String(255), nullable=True),
        sa.Column("scan_repo", sa.String(1024), nullable=True),
        sa.Column("queued_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=True),
        # Last handed to the catalog-growth queue; the lane serves the oldest first.
        sa.Column("lane_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True),
                  server_default=sa.func.now(), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True),
                  server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint("store_id", "match_key", name="uq_store_catalog_store_key"),
    )
    op.create_index("ix_store_catalog_queued", "store_catalog_entries",
                    ["store_id", "queued_at"])
    op.create_index("ix_store_catalog_seq", "store_catalog_entries", ["store_id", "seq"])


def downgrade() -> None:
    op.drop_index("ix_store_catalog_seq", table_name="store_catalog_entries")
    op.drop_index("ix_store_catalog_queued", table_name="store_catalog_entries")
    op.drop_table("store_catalog_entries")
    op.drop_index("ix_stores_owner", table_name="stores")
    op.drop_table("stores")
