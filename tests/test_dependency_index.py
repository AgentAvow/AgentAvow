"""Vulnerability watch lane 1, step 1: the per-repo dependency index (#689)."""
from __future__ import annotations

import pytest

from src.scanner import dependency_index as di
from src.scanner.lockfiles import Dep
from src.scanner.supply_chain import MAX_INDEXED_DEPS, dependency_keys


def test_keys_dedupe_and_prod_wins():
    keys = dependency_keys([Dep("npm", "a", "1", dev=True), Dep("npm", "a", "1"),
                            Dep("npm", "b", "2", dev=True), Dep("npm", "", "3")])
    assert keys == ["npm|a|1|0", "npm|b|2|1"]


def test_keys_capped():
    deps = [Dep("npm", f"p{i}", "1") for i in range(MAX_INDEXED_DEPS + 5)]
    assert len(dependency_keys(deps)) == MAX_INDEXED_DEPS


def test_stash_take_is_case_insensitive_and_one_shot():
    di.stash("Owner", "Repo", ["npm|a|1|0"])
    assert di.take("owner", "repo") == ["npm|a|1|0"]
    assert di.take("owner", "repo") is None


def test_stash_is_bounded():
    for i in range(di._MAX_PENDING + 10):
        di.stash("o", f"r{i}", [])
    assert len(di._pending) == di._MAX_PENDING
    assert di.take("o", "r0") is None  # oldest evicted


def test_index_names_are_normalized():
    assert di.index_name("PyPI", "Zope_Interface") == "zope-interface"
    assert di.index_name("PyPI", "zope.interface") == "zope-interface"
    assert di.index_name("npm", "React") == "react"
    assert di.index_name("Go", "github.com/A/b") == "github.com/A/b"


def test_rows_skip_malformed():
    rows = di.rows("o/r", "github", ["npm|vite|7.3.1|1", "bad", "npm||1|0"])
    assert rows == [{"full_name": "o/r", "surface": "github", "ecosystem": "npm",
                     "name": "vite", "version": "7.3.1", "dev": True}]


@pytest.mark.asyncio
async def test_capture_writes_and_replaces_the_index(db):
    from sqlalchemy import select

    from src.api.public_scan_router import _capture_community_scan
    from src.models import ScanDependency

    data = {"trust_score": 80, "findings": {"critical": 0, "high": 0, "total": 0},
            "metadata": {"files_scanned": 1}}

    async def stored():
        return sorted((r.name, r.version, r.dev) for r in (await db.execute(
            select(ScanDependency).where(ScanDependency.full_name == "depo/idx")
        )).scalars().all())

    di.stash("depo", "idx", ["npm|react|19.0.0|0", "npm|vite|7.3.1|1"])
    await _capture_community_scan("depo", "idx", data, db)
    assert await stored() == [("react", "19.0.0", False), ("vite", "7.3.1", True)]

    di.stash("depo", "idx", ["npm|vite|7.3.2|1"])
    await _capture_community_scan("depo", "idx", data, db)
    assert await stored() == [("vite", "7.3.2", True)]

    # A capture with nothing stashed (a cached re-capture) leaves the index alone.
    await _capture_community_scan("depo", "idx", data, db)
    assert await stored() == [("vite", "7.3.2", True)]
