"""One spelling per published package name, so a package has one page and one answer.

PyPI treats ``typing_extensions``, ``typing-extensions`` and ``Typing.Extensions`` as one
project (PEP 503: case-insensitive, runs of ``-``, ``_`` and ``.`` are one ``-``). We
used to key the scan cache, the stored catalog row and the tool page by the spelling a
caller typed, so two spellings could carry two answers (site audit 2026-12-05). Every
PyPI name is now keyed by its PEP 503 form. Other registries keep the name as given:
npm names are case-sensitive for old packages, and crates.io names are matched by the
registry itself.
"""
from __future__ import annotations

import re

_PEP503 = re.compile(r"[-_.]+")


def pypi_canonical(name: str) -> str:
    """PEP 503 normal form of a PyPI project name."""
    return _PEP503.sub("-", (name or "").strip()).lower()


def canonical_package_name(surface: str | None, name: str) -> str:
    """The key spelling of a package name on ``surface`` (our surface id). PyPI names
    get their PEP 503 form; a ``name@version`` coordinate keeps its version as given.
    Every other surface is returned unchanged."""
    if (surface or "").strip().lower() not in ("pypi", "python") or not name:
        return name
    base, at, version = name.partition("@")
    return pypi_canonical(base) + (at + version if at else "")
