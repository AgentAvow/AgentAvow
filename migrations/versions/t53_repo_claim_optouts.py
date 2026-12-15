"""repo_claim_optouts: GitHub repos whose claim the owner removed.

Connecting the GitHub App and the daily App re-scan claim every repo an installation
covers. A row here (written when the owner removes a GitHub claim) makes both skip
that repo, so a removal sticks; claiming it again by hand clears the row.

Revision ID: t53
Revises: t52
Create Date: 2026-12-15
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "t53"
down_revision = "t52"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "repo_claim_optouts",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "entity_id", postgresql.UUID(as_uuid=True),
            sa.ForeignKey("entities.id", ondelete="CASCADE"), nullable=False,
        ),
        sa.Column("full_name_lc", sa.String(512), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(),
                  nullable=False),
        sa.UniqueConstraint("entity_id", "full_name_lc", name="uq_repo_claim_optout"),
    )
    op.create_index("ix_repo_claim_optouts_entity_id", "repo_claim_optouts", ["entity_id"])


def downgrade() -> None:
    op.drop_index("ix_repo_claim_optouts_entity_id", table_name="repo_claim_optouts")
    op.drop_table("repo_claim_optouts")
