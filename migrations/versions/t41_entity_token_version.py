"""Add entities.token_version: ending every session is stored in Postgres.

Every access and refresh token carries the account's token_version as ``tv``; a token
whose ``tv`` no longer matches is refused. Ending every session (an unconfirmed account
confirmed by a proven sign-in, account delete, a password reset) bumps the column in
the same transaction. Before this the only record was a Redis key, which prod Redis can
evict under allkeys-lru, and whose whole-second timestamp let a token issued in the same
second survive. Tokens issued before this migration carry no ``tv`` and count as 0, so
existing sessions keep working until the first bump.

Revision ID: t41
Revises: t40
Create Date: 2026-12-10
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "t41"
down_revision = "t40"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "entities",
        sa.Column("token_version", sa.Integer(), server_default="0", nullable=False),
    )


def downgrade() -> None:
    op.drop_column("entities", "token_version")
