"""GitHub App connections and App-made repo claims made before the stricter connect
need to reconnect once.

Connecting an installation now needs GitHub's user authorization during
installation, and the installer must be the account itself or an admin of the
organization. This migration changes rows made before that, and deletes nothing:

* every live ``github_app_installations`` row is marked revoked;
* verified GitHub repo claims made through the App go back to ``pending``. They
  become verified again by themselves when the owner reconnects and claims the
  repo through the new flow (src/jobs/app_scan.py ``_ensure_verified_claim``).
  While pending, their stored private scan results are not shown
  (src/api/account_claims_router.py reads them for verified claims only).

The App claim path did not record ``proof_method`` before this change (it was
left NULL), so an App-made claim is recognised as a verified github claim whose
``proof_method`` is 'app', or is NULL and either sits on the account an
installation of the same AgentAvow account was on, or has an App-sourced private
scan result. Topic and token proofs always record their method.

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

APP_CLAIMS_TO_PENDING = """
UPDATE repo_claims c
SET status = 'pending'  -- verified_at is kept as a record of the earlier claim
WHERE c.status = 'verified'
  AND c.surface = 'github'
  AND (
    c.proof_method = 'app'
    OR (
      c.proof_method IS NULL
      AND (
        EXISTS (
          SELECT 1 FROM github_app_installations i
          WHERE i.entity_id = c.entity_id
            AND lower(i.account_login) = lower(c.owner)
        )
        OR EXISTS (
          SELECT 1 FROM private_scan_results p
          WHERE p.entity_id = c.entity_id
            AND p.owner = c.owner AND p.repo = c.repo
            AND p.source = 'app'
        )
      )
    )
  )
"""

REVOKE_INSTALLATIONS = (
    "UPDATE github_app_installations SET revoked_at = now() WHERE revoked_at IS NULL"
)


def upgrade() -> None:
    op.execute(APP_CLAIMS_TO_PENDING)
    op.execute(REVOKE_INSTALLATIONS)


def downgrade() -> None:
    # Deliberately a no-op: which rows this changed isn't recorded, and turning
    # connections or claims back on would skip the access check they now need.
    pass
