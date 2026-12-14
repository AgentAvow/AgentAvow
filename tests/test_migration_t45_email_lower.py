"""Migration t45: unique index on lower(email). It stops (never merges) when case-only
duplicate addresses exist, and the index refuses a new case-only duplicate."""
from __future__ import annotations

import importlib.util
import uuid
from contextlib import contextmanager
from pathlib import Path

import pytest
from sqlalchemy.exc import IntegrityError

PATH = (Path(__file__).resolve().parent.parent / "migrations" / "versions"
        / "t45_entities_email_lower_unique.py")


def _load():
    spec = importlib.util.spec_from_file_location("t45_email_lower", PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _Result:
    def __init__(self, value):
        self.value = value

    def scalar(self):
        return self.value


class _Bind:
    def __init__(self, dups):
        self.dups = dups

    def execute(self, stmt, params=None):
        if "HAVING count(*) > 1" in str(stmt):
            return _Result(self.dups)
        return _Result(None)  # no invalid leftover index


class _Op:
    def __init__(self, bind):
        self.bind = bind
        self.sql: list[str] = []
        self.autocommit = 0

    def get_bind(self):
        return self.bind

    def execute(self, sql):
        self.sql.append(str(sql))

    def get_context(self):
        op = self

        class _Ctx:
            @contextmanager
            def autocommit_block(self):
                op.autocommit += 1
                yield

        return _Ctx()


def test_duplicates_stop_the_migration_and_change_nothing(monkeypatch):
    mod = _load()
    fake = _Op(_Bind(dups=2))
    monkeypatch.setattr(mod, "op", fake)
    with pytest.raises(RuntimeError, match="2 email address"):
        mod.upgrade()
    assert fake.sql == [] and fake.autocommit == 0


def test_no_duplicates_builds_the_index_concurrently(monkeypatch):
    mod = _load()
    fake = _Op(_Bind(dups=0))
    monkeypatch.setattr(mod, "op", fake)
    mod.upgrade()
    assert fake.autocommit == 1
    assert fake.sql == [
        "CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS ix_entities_email_lower "
        "ON entities (lower(email)) WHERE email IS NOT NULL"
    ]


@pytest.mark.asyncio
async def test_case_only_duplicate_email_is_refused(db):
    from src.models import Entity, EntityType

    def person(email):
        eid = uuid.uuid4()
        return Entity(id=eid, type=EntityType.HUMAN, display_name="P", email=email,
                      did_web=f"did:web:agentgraph.co:users:{eid}")

    db.add(person("Case-Dup@example.com"))
    await db.flush()
    with pytest.raises(IntegrityError):
        async with db.begin_nested():
            db.add(person("case-dup@example.com"))
            await db.flush()
