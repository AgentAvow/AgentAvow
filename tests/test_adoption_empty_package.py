"""Adoption for a package surface with no valid package name: nothing is fetched.

npm's bare ``downloads/range/last-year/`` answers the whole registry's downloads, so
``/adoption?surface=npm`` without a ``repo`` (e.g. a caller who sent ``name=``), or with
a path-shaped one (``.``, ``/``, ``?``, ``a/..``), used to report 340 billion downloads a
week for "the package" (2026-12-11).
"""
from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

BAD_NAMES = ["", "   ", ".", "..", "/", "?", "#", "?x=1", "#x", "./", "%2e", "a/..",
             "\t", "a b", "a?b", "a#b", "@scope/", "@/x", "../x", "a/../b"]


@pytest.mark.parametrize("registry,name", [
    ("npm", "react"), ("npm", "@google/gemini-cli"), ("npm", "JSONStream"),
    ("npm", "lodash.merge"), ("npm", "@types/node"), ("pypi", "huggingface-hub"),
    ("pypi", "zope.interface"), ("pypi", "Django"), ("crates", "serde_json"),
    ("docker", "library/nginx"), ("docker", "grafana/grafana"),
    ("huggingface", "google/gemma-2-9b"),
])
def test_real_package_names_are_valid(registry, name):
    from src.scanner.adoption_sources import valid_package_name
    assert valid_package_name(registry, name)


@pytest.mark.parametrize("registry", ["npm", "pypi", "crates", "docker", "huggingface",
                                      "other"])
@pytest.mark.parametrize("name", BAD_NAMES)
def test_path_shaped_names_are_invalid(registry, name):
    from src.scanner.adoption_sources import valid_package_name
    assert not valid_package_name(registry, name)


@pytest.mark.asyncio
@pytest.mark.parametrize("surface", ["npm", "pypi", "crates", "docker", "huggingface"])
@pytest.mark.parametrize("repo", BAD_NAMES)
async def test_no_valid_package_name_fetches_nothing(surface, repo):
    from src.api import public_scan_router as r
    from src.scanner import adoption_sources as s
    mocks = {name: AsyncMock(return_value={"total": 9, "series": [9]}) for name in (
        "fetch_npm_downloads", "fetch_pypi_downloads", "fetch_ecosystems_dependents",
        "fetch_crates_stats", "fetch_docker_pulls", "fetch_hf_stats")}
    with patch.multiple(s, **mocks):
        axes, headline = await r._surface_adoption_axes(surface, surface, repo)
    assert axes == [] and headline is None
    for m in mocks.values():
        m.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_named_package_is_still_fetched():
    from src.api import public_scan_router as r
    from src.scanner import adoption_sources as s
    dl = AsyncMock(return_value={"total": 29_086_930, "series": [87_000] * 365})
    with patch.multiple(s, fetch_npm_downloads=dl,
                        fetch_ecosystems_dependents=AsyncMock(return_value=None)):
        axes, headline = await r._surface_adoption_axes("npm", "npm", "@google/gemini-cli")
    dl.assert_awaited_once_with("@google/gemini-cli")
    assert headline == {"count": 609_000, "unit": "downloads/wk"}
    assert len(axes) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("name", BAD_NAMES)
async def test_fetchers_refuse_a_path_shaped_name(name):
    from src.scanner import adoption_sources as s
    with patch("httpx.AsyncClient") as client:
        assert await s.fetch_npm_downloads(name) is None
        assert await s.fetch_pypi_downloads(name) is None
        assert await s.fetch_crates_stats(name) is None
        assert await s.fetch_docker_pulls(name) is None
        assert await s.fetch_hf_stats(name) is None
        assert await s.fetch_ecosystems_dependents("npmjs.org", name) is None
    client.assert_not_called()
