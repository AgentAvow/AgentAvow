"""The May 2026 report is titled for its own numbers (SEO audit 2026-12-04): searches for
"state of ai agent security 2026" are for another company's report, while our MCP server
and agent skill statistics are what people can only get here. Linked from /research and
listed in llms.txt.
"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PAGE = (ROOT / "web/src/rebrand/pages/StateOfAgentSecurity2026.tsx").read_text()
TITLE = "MCP server and agent skill security statistics 2026 (May report)"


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


def test_linked_from_research_and_llms_txt() -> None:
    research = (ROOT / "web/src/rebrand/pages/Research.tsx").read_text()
    assert f"title: '{TITLE}'" in research
    assert "href: '/state-of-agent-security-2026'" in research
    llms = (ROOT / "web/public/llms.txt").read_text()
    assert f"[{TITLE}](https://agentavow.com/state-of-agent-security-2026)" in llms
