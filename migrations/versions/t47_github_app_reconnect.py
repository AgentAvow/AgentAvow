"""Mark GitHub App installations linked before the stricter connect as revoked.

Connecting an installation now needs GitHub's user authorization during
installation, and the installer must be the account itself or an admin of the
organization. Connections made before that are marked revoked, so their owners
reconnect once through the new flow. Repo claims are left as they are.

Revision ID: t47
Revises: t46
Create Date: 2026-12-14
"""
from __future__ import annotations

from alembic import op

revision = "t47"
down_revision = "t46"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        "UPDATE github_app_installations SET revoked_at = now() WHERE revoked_at IS NULL"
    )


def downgrade() -> None:
    # Which rows this revoked isn't recorded, so there is nothing safe to undo.
    pass
