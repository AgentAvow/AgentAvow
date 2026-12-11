"""Unique index on lower(email) for entities: one account per address, whatever its case.

Every sign-in path looks an account up by ``lower(email)`` (auth_service.
get_entity_by_email), but the only unique index, ``ix_entities_email``, is on the raw
column, so "Ann@x.com" and "ann@x.com" could both exist and a lookup would then raise
MultipleResultsFound. New sign-ups already store the address lower-cased
(account_matching), so case-only duplicates can come only from older rows.

This migration never merges accounts. It first looks for addresses held by more than
one row once lower-cased, and if there are any it stops with an error that says how
many and how to list them; an operator must resolve them by hand and deploy again.
Migrations run in the prod container entrypoint (scripts/docker-entrypoint.sh, set -e),
so a stop here keeps the new backend from starting: run the check below on prod before
deploying. It must return no rows:

    SELECT lower(email), count(*) FROM entities WHERE email IS NOT NULL
    GROUP BY lower(email) HAVING count(*) > 1;

The index is built CONCURRENTLY (outside the migration transaction, in an autocommit
block) so sign-ups and sign-ins keep writing while it builds. A failed concurrent build
leaves an INVALID index behind; one left by an earlier attempt is dropped first.
``ix_entities_email`` stays: it still serves exact-match lookups.

Revision ID: t45
Revises: t44
Create Date: 2026-12-11
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "t45"
down_revision = "t44"
branch_labels = None
depends_on = None

INDEX = "ix_entities_email_lower"

DUPLICATES_SQL = (
    "SELECT count(*) FROM ("
    " SELECT lower(email) FROM entities WHERE email IS NOT NULL"
    " GROUP BY lower(email) HAVING count(*) > 1"
    ") AS dup"
)


def duplicate_count(bind) -> int:
    return int(bind.execute(sa.text(DUPLICATES_SQL)).scalar() or 0)


def upgrade() -> None:
    bind = op.get_bind()
    dups = duplicate_count(bind)
    if dups:
        raise RuntimeError(
            f"t45: {dups} email address(es) belong to more than one entity when "
            "compared case-insensitively, so the unique index on lower(email) cannot be "
            "built. Nothing was changed and no accounts were merged. List them with: "
            "SELECT lower(email), array_agg(id) FROM entities WHERE email IS NOT NULL "
            "GROUP BY lower(email) HAVING count(*) > 1; resolve each by hand, then run "
            "the migration again."
        )
    with op.get_context().autocommit_block():
        # A previous concurrent build that failed leaves an INVALID index of this name,
        # and CREATE ... IF NOT EXISTS would then skip it: drop that one first.
        invalid = bind.execute(sa.text(
            "SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid "
            "WHERE c.relname = :name AND NOT i.indisvalid"
        ), {"name": INDEX}).scalar()
        if invalid:
            op.execute(f"DROP INDEX CONCURRENTLY IF EXISTS {INDEX}")
        op.execute(
            f"CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS {INDEX} "
            "ON entities (lower(email)) WHERE email IS NOT NULL"
        )


def downgrade() -> None:
    with op.get_context().autocommit_block():
        op.execute(f"DROP INDEX CONCURRENTLY IF EXISTS {INDEX}")
