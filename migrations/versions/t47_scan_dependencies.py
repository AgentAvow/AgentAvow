"""Add scan_dependencies: the name@version each stored scan's lockfiles pin.

The vulnerability watch (#689) matches each new OSV / GHSA / KEV advisory against the
answers already stored. Package rows match by their own name; a repo's dependencies
need this index. Replaced per ``full_name`` each time a scan is stored.

Revision ID: t47
Revises: t46
Create Date: 2026-12-14
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "t47"
down_revision = "t46"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "scan_dependencies",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("full_name", sa.String(length=512), nullable=False),
        sa.Column("surface", sa.String(length=16), nullable=False),
        sa.Column("ecosystem", sa.String(length=32), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("version", sa.String(length=128), nullable=False),
        sa.Column("dev", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("recorded_at", sa.DateTime(timezone=True),
                  server_default=sa.text("now()"), nullable=False),
        sa.UniqueConstraint("full_name", "ecosystem", "name", "version",
                            name="uq_scan_dependency"),
    )
    op.create_index("ix_scan_dependencies_package", "scan_dependencies",
                    ["ecosystem", "name"])
    op.create_index("ix_scan_dependencies_full_name", "scan_dependencies", ["full_name"])


def downgrade() -> None:
    op.drop_index("ix_scan_dependencies_full_name", table_name="scan_dependencies")
    op.drop_index("ix_scan_dependencies_package", table_name="scan_dependencies")
    op.drop_table("scan_dependencies")
