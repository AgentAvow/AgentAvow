"""Tests that run the site's TypeScript with node type stripping (Node 22.6+). Locally
they skip without such a node; in CI (CI=true, set by GitHub Actions) they fail
instead, so they can't quietly stop running. ci.yml sets up Node 22 for the backend
test jobs."""
from __future__ import annotations

import os
import shutil

import pytest


def no_node(why: str) -> None:
    """Skip locally; fail in CI."""
    if os.environ.get("CI", "").lower() == "true":
        pytest.fail(f"{why}: CI must run this test (ci.yml sets up Node 22)")
    pytest.skip(why)


def require_node() -> None:
    if shutil.which("node") is None:
        no_node("node not installed")


def lacks_type_stripping(stderr: str) -> bool:
    return "strip-types" in stderr or "Unknown file extension" in stderr
