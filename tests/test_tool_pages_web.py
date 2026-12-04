"""Browse links the tool pages, and result pages carry no self-made rating markup.

SEO audit 2026-12-04: crawlers need plain links to the tool pages (the
/sitemap-tools.xml set, GET /api/v1/public/scan-catalog/tool-pages), baked into the
prerendered /browse; and a machine score of someone else's product is not a schema.org
Review (fix 5). Static checks on the web source.
"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BROWSE = (ROOT / "web/src/rebrand/pages/Browse.tsx").read_text()
CATALOG = (ROOT / "web/src/rebrand/catalog.ts").read_text()
PRERENDER = (ROOT / "web/src/prerender-entry.tsx").read_text()
CHECK = (ROOT / "web/src/rebrand/pages/Check.tsx").read_text()


def test_browse_renders_plain_links_to_the_tool_pages() -> None:
    assert "'/public/scan-catalog/tool-pages'" in CATALOG
    assert "queryKey: ['tool-pages']" in BROWSE
    assert "<ToolPageLinks />" in BROWSE
    assert re.search(r"<Link to=\{rp\(`/rebrand\$\{p\.path\}`\)\}", BROWSE)


def test_prerender_bakes_the_tool_page_links_into_browse() -> None:
    build = re.search(r"const BUILD_QUERIES = new Set\(\[(.*?)\]\)", PRERENDER)
    totals = re.search(r"const TOTALS_ONLY_QUERIES = new Set\(\[(.*?)\]\)", PRERENDER)
    assert build and "'tool-pages'" in build.group(1)
    assert totals and "'tool-pages'" not in totals.group(1)


def test_result_pages_emit_software_application_without_a_rating() -> None:
    assert "'@type': 'SoftwareApplication'" in CHECK
    for word in ("'@type': 'Review'", "reviewRating", "ratingValue", "aggregateRating"):
        assert word not in CHECK, word


def test_json_ld_names_match_the_server_page() -> None:
    # tool_pages_router.Coord.short: the bare package name and the MCP host label.
    assert "scanAppJsonLd(name)" in CHECK
    assert "scanAppJsonLd(mcpHostLabel(endpoint))" in CHECK
    assert "scanAppJsonLd(`${surface}:${name}`)" not in CHECK


def test_tool_page_links_carry_no_answer() -> None:
    m = re.search(r"export interface ToolPageLink \{(.*?)\}", CATALOG)
    assert m and "decision" not in m.group(1)
