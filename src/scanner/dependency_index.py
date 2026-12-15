"""Hand-off of a repo scan's dependency list to where the scan is stored (#689).

The vulnerability watch needs each stored repo's ``name@version`` set, but the scan's
``supply_chain`` block is signed and returned publicly, so the list (up to
``supply_chain.MAX_INDEXED_DEPS`` entries) must not ride in it. Instead ``scan_repo``
stashes the list here and ``_capture_community_scan``, which runs in the same request
and process right after the scan, takes it and writes ``scan_dependencies``.

Bounded and in-process on purpose: a capture that finds nothing here (a re-capture of
a cached result, another worker) leaves the stored index as it was; the next real scan
refreshes it. Never raises.
"""
from __future__ import annotations

from collections import OrderedDict
from threading import Lock

_MAX_PENDING = 256
_pending: OrderedDict[tuple[str, str], list[str]] = OrderedDict()
_lock = Lock()


def _key(owner: str, repo: str) -> tuple[str, str]:
    return (owner or "").lower(), (repo or "").lower()


def stash(owner: str, repo: str, keys: list[str]) -> None:
    """Remember a scan's ``eco|name|version|dev`` list until its capture takes it."""
    with _lock:
        k = _key(owner, repo)
        _pending.pop(k, None)
        _pending[k] = list(keys)
        while len(_pending) > _MAX_PENDING:
            _pending.popitem(last=False)


def take(owner: str, repo: str) -> list[str] | None:
    """The stashed list for this repo (removed), or None when there is none."""
    with _lock:
        return _pending.pop(_key(owner, repo), None)


def index_name(ecosystem: str, name: str) -> str:
    """The spelling stored and matched on: PyPI names in PEP 503 form (lowercase, runs of
    ``-_.`` as ``-``), so a lockfile's ``Zope_Interface`` meets OSV's ``zope.interface``;
    npm names lowercased; others as given."""
    if ecosystem == "PyPI":
        from src.package_names import canonical_package_name
        return canonical_package_name("pypi", name)
    if ecosystem == "npm":
        return name.lower()
    return name


def rows(full_name: str, surface: str, keys: list[str]) -> list[dict]:
    """``scan_dependencies`` insert rows for one stored scan."""
    out: list[dict] = []
    for k in keys:
        parts = k.split("|")
        if len(parts) != 4 or not all(parts[:3]):
            continue
        eco, name, version, dev = parts
        out.append({"full_name": full_name, "surface": surface, "ecosystem": eco[:32],
                    "name": index_name(eco, name)[:255], "version": version[:128],
                    "dev": dev == "1"})
    return out
