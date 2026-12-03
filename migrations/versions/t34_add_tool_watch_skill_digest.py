"""Add last_skill_digest to tool_watches.

A live MCP server can ship skills (extension io.modelcontextprotocol/skills). The
scan now signs a digest over the server's own skill manifest
(scan.skillManifestDigest, profile agentavow.mcp-skill-manifest.v1), separate from
the tool-manifest digest, which is unchanged. The watch re-scan loop keeps the last
one here ("skills:none" when the server shipped no skills) and alerts "skills
changed" when it moves. Nullable and purely additive: existing watches set the
baseline silently on their next re-scan and alert only from the change after that.

Revision ID: t34
Revises: t33
Create Date: 2026-12-02
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "t34"
down_revision = "t33"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "tool_watches", sa.Column("last_skill_digest", sa.String(128), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("tool_watches", "last_skill_digest")
