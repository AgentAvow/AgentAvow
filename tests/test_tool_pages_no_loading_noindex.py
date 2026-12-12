"""A tool page never says noindex while its answer loads (Search Console, 2026-12-11).

Google's live test of https://agentavow.com/check/microsoft/playwright-mcp (listed in
/sitemap-tools.xml) reported "Excluded by 'noindex' tag". The server-rendered page has no
robots tag; the noindex came from the SPA: the scanning loader and the "Still checking"
state both rendered ``<SEOHead ... noindex />``, and a rendering crawler whose /api fetch
robots.txt blocks lands in the "Couldn't scan" state, which did too.

Rules pinned here (static checks on the web source, like tests/test_tool_pages_web.py):

* The loader and "Still checking" render the tool page's own head tags, no noindex
  (except a ?version= package pin, noindex on the server page too), with the
  unversioned, encoded canonical.
* Every loader on a tool route says which page it loads; only the wallet lookup (a
  redirect, never an answer of its own) keeps noindex.
* A "couldn't check" state on a tool route (repo, package, skill, MCP) is noindex only
  when the API answered with a 4xx (``isDefinitiveMiss``), never on a network error, a
  blocked fetch, a timeout or a 5xx.
"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CHECK = (ROOT / "web/src/rebrand/pages/Check.tsx").read_text()
MISS = (ROOT / "web/src/rebrand/lib/noAnswerSeo.ts").read_text()


def _function(name: str) -> str:
    m = re.search(rf"\nfunction {name}\(.*?\n}}\n", CHECK, re.S)
    assert m, name
    return m.group(0)


def test_pending_head_tags_are_noindex_only_for_a_pinned_version() -> None:
    body = _function("PendingSeo")
    assert "pinned = false" in body
    heads = re.findall(r"<SEOHead[^\n]*/>", body)
    assert len(heads) == 1
    # The only noindex is the pin (default false): loading itself never adds one.
    assert re.findall(r"noindex[^ /]*", heads[0]) == ["noindex={pinned}"]


def _pkg_seo() -> str:
    m = re.search(r"const pkgSeo = (\{[^\n]*\})\n", CHECK)
    assert m
    return m.group(1)


def test_package_pending_canonical_is_unversioned_and_encoded() -> None:
    seo = _pkg_seo()
    assert "path: `/check/pkg/${surface}/${encPath(name)}`" in seo
    assert "versionQs" not in seo and "version=" not in seo


def test_package_pinned_version_is_noindex_while_loading() -> None:
    # Matches the server page: a ?version= page is always noindex.
    assert "pinned: !!version" in _pkg_seo()
    for tag in ("<ScanningLoader owner={surface} repo={name} seo={pkgSeo} />",
                "<StillChecking what={`${surface}:${name}`} seo={pkgSeo} />",
                "<PendingSeo {...pkgSeo} />"):
        assert tag in CHECK, tag


def test_package_couldnt_scan_uses_the_same_canonical() -> None:
    assert re.search(r"<SEOHead title=\{`Couldn't scan \$\{surface\}:\$\{name\}`\}[^\n]*"
                     r"path=\{pkgSeo\.path\} noindex />", CHECK)


def test_still_checking_is_not_noindex() -> None:
    body = _function("StillChecking")
    assert "<PendingSeo {...seo} />" in body
    assert "noindex" not in body


def test_loader_is_noindex_only_without_a_tool_page() -> None:
    body = _function("ScanningLoader")
    m = re.search(r"\{seo\s*\?\s*<PendingSeo \{\.\.\.seo\} />\s*:\s*(<SEOHead[^\n]*/>)\}", body)
    assert m, "the loader renders PendingSeo for a tool page"
    # The only other SEOHead in the loader is the seo={null} branch.
    assert body.count("<SEOHead") == 1
    assert "noindex />" in m.group(1)
    assert len(re.findall(r"\bnoindex\s*/>", body)) == 1


def test_every_loader_on_a_tool_route_names_its_page() -> None:
    loaders = re.findall(r"<ScanningLoader [^\n]*?/>", CHECK)
    assert len(loaders) >= 8
    for tag in loaders:
        assert " seo=" in tag, tag
    nulls = [t for t in loaders if "seo={null}" in t]
    assert nulls == ['<ScanningLoader owner="wallet" repo={addr} seo={null} />']
    for tag in re.findall(r"<StillChecking [^\n]*?/>", CHECK):
        assert " seo=" in tag and "seo={null}" not in tag, tag


def _noindex_heads(prefix: str) -> list[int]:
    """Line indexes of noindex SEOHead tags whose path is under ``prefix``."""
    lines = CHECK.splitlines()
    return [i for i, line in enumerate(lines)
            if "<SEOHead" in line and re.search(r"\bnoindex\s*/>", line) and prefix in line]


def test_couldnt_check_on_a_tool_route_is_noindex_only_on_a_definitive_miss() -> None:
    lines = CHECK.splitlines()
    guarded = 0
    for prefix in ("path={repoSeo.path}", "path={pkgSeo.path}", "path={skillSeo.path}",
                   "/check/mcp?endpoint="):
        hits = _noindex_heads(prefix)
        assert hits, prefix
        for i in hits:
            before = "\n".join(lines[max(0, i - 3):i + 1])
            assert re.search(r"isDefinitiveMiss\(|\{definitive\s*$", before, re.M), lines[i]
            guarded += 1
    assert guarded == 4
    assert "definitive={isDefinitiveMiss(error)}" in CHECK


def test_definitive_miss_is_an_api_4xx_only() -> None:
    assert "isAxiosError(err)" in MISS
    assert "s >= 400 && s < 500" in MISS
    for transient in ("408", "425", "429"):
        assert f"s !== {transient}" in MISS
    # No response at all (network error, blocked fetch, timeout) is not a miss.
    assert "s !== undefined" in MISS
