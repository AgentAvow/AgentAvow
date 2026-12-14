"""The May 2026 report is titled for its own numbers (SEO audit 2026-12-04): searches for
"state of ai agent security 2026" are for another company's report, while our MCP server
and agent skill statistics are what people can only get here.

Paused while the report is updated (2026-12-14): its old PDF still says AgentGraph,
carries an embargo banner and uses letter grades. Nothing links to the page or the PDF,
both are noindex, and the page says it is being updated. The PDF file stays on disk.
"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PAGE = (ROOT / "web/src/rebrand/pages/StateOfAgentSecurity2026.tsx").read_text()
TITLE = "MCP server and agent skill security statistics 2026 (May report)"
PDF = "state-of-agent-security-2026-v1.pdf"


def test_seo_title_and_h1_lead_with_our_statistics() -> None:
    assert f'title="{TITLE}"' in PAGE
    h1 = re.search(r"<h1[^>]*>\s*(.*?)\s*</h1>", PAGE, re.S).group(1)
    assert h1.startswith("MCP server and agent skill security statistics")
    desc = re.search(r'description="([^"]+)"', PAGE).group(1)
    assert len(desc) <= 160 and "55.3%" in desc


def test_numbers_in_the_title_copy_match_the_report_table() -> None:
    for fact in ("1,058 fully scanned", "55.3% have crit/high (6.5% critical)",
                 "46 fully scanned", "82.6% have crit/high", "98 across 20 repos"):
        assert fact in PAGE, fact


def test_paused_page_is_noindex_and_says_it_is_being_updated() -> None:
    head = re.search(r"<SEOHead([\s\S]*?)/>", PAGE).group(1)
    assert re.search(r"^\s*noindex\s*$", head, re.M)
    assert "This report is being updated." in PAGE


def test_nothing_links_to_the_old_pdf_or_the_paused_page() -> None:
    assert (ROOT / "web/public" / PDF).exists()  # kept on disk on purpose
    scanned = [p for p in (ROOT / "web/src").rglob("*.tsx")]
    scanned += [ROOT / "web/src/lib/adPixels.ts", ROOT / "web/public/llms.txt",
                ROOT / "web/sitemap-pages.json", ROOT / "README.md"]
    assert not [str(p) for p in scanned if PDF in p.read_text()]
    rebrand_links = [
        p.name for p in (ROOT / "web/src/rebrand").rglob("*.tsx")
        if p.name != "StateOfAgentSecurity2026.tsx"
        and "state-of-agent-security-2026" in p.read_text()
    ]
    assert not rebrand_links
    # Legacy pages still routed at cutover (/scans) must not link it either.
    link_forms = re.compile(r"""(?:to|href)=["'{]+(?:rp\(')?(?:/rebrand)?/state-of-agent-security-2026['"]""")
    assert not [p.name for p in (ROOT / "web/src").rglob("*.tsx")
                if link_forms.search(p.read_text())]
    research = (ROOT / "web/src/rebrand/pages/Research.tsx").read_text()
    assert TITLE not in research
    llms = (ROOT / "web/public/llms.txt").read_text()
    assert "/state-of-agent-security-2026" not in llms
    assert "/state-of-agent-security-q3-2026" in llms


def test_nginx_sends_noindex_for_the_page_and_the_pdf() -> None:
    nginx = (ROOT / "nginx/nginx.conf").read_text()
    block = re.search(r"map \$request_uri \$nothing_to_index_robots \{(.*?)\n    \}",
                      nginx, re.S).group(1)
    patterns = [re.compile(m.group(1)) for line in block.splitlines()
                if (m := re.match(r'\s*~(\S+)\s+"noindex";', line))]

    def noindex(uri: str) -> bool:
        return any(p.search(uri) for p in patterns)

    for uri in ("/state-of-agent-security-2026", "/state-of-agent-security-2026/",
                "/state-of-agent-security-2026?utm_source=x", f"/{PDF}"):
        assert noindex(uri), uri
    for uri in ("/state-of-agent-security-q3-2026", "/research"):
        assert not noindex(uri), uri
