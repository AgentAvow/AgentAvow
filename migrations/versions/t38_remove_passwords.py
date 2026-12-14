"""Remove every stored password: accounts sign in with an emailed link, GitHub or Google.

The owner decided (12-10) to move every account, admins included, off passwords at once.
This clears entities.password_hash and deletes outstanding password reset tokens. The
first emailed sign-in link to an account whose email was never confirmed confirms it.
Sessions already open keep working until they expire.

Downgrade can't bring the hashes back; it does nothing.

Revision ID: t38
Revises: t37
Create Date: 2026-12-10
"""
from __future__ import annotations

from alembic import op

revision = "t38"
down_revision = "t37"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("UPDATE entities SET password_hash = NULL WHERE password_hash IS NOT NULL")
    op.execute("DELETE FROM password_reset_tokens")


def downgrade() -> None:
    # The hashes are gone for good.
    pass
