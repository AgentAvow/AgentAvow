"""repo_claim_optouts, and two repo_claims columns for automatic claiming and listing.

Connecting the GitHub App (and, for a personal account, the daily App re-scan) claims
the repos an installation covers, and a claim of a public tool lists itself in the
catalog once.

- repo_claim_optouts: a GitHub repo whose claim the owner removed. Automatic claiming
  skips it; claiming it again by hand clears the row. Matched by GitHub's numeric
  repo id when known (survives a rename), else by the lower-cased name.
- repo_claims.github_repo_id: GitHub's numeric repo id, when an App path saw it.
- repo_claims.auto_list: the one automatic catalog listing's state (NULL, pending,
  listing, listed, not_listed). NULL for every existing row: nothing is listed by
  this migration.

Revision ID: t54
Revises: t53
Create Date: 2026-12-15
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "t54"
down_revision = "t53"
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
        sa.Column("github_repo_id", sa.BigInteger(), nullable=True),
        sa.Column("full_name_lc", sa.String(512), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(),
                  nullable=False),
        sa.UniqueConstraint("entity_id", "full_name_lc", name="uq_repo_claim_optout"),
    )
    op.create_index("ix_repo_claim_optouts_entity_id", "repo_claim_optouts", ["entity_id"])
    op.add_column("repo_claims", sa.Column("github_repo_id", sa.BigInteger(), nullable=True))
    op.add_column("repo_claims", sa.Column("auto_list", sa.String(16), nullable=True))


def downgrade() -> None:
    op.drop_column("repo_claims", "auto_list")
    op.drop_column("repo_claims", "github_repo_id")
    op.drop_index("ix_repo_claim_optouts_entity_id", table_name="repo_claim_optouts")
    op.drop_table("repo_claim_optouts")
