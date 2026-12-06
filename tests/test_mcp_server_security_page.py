"""/mcp-server-security: the page for "MCP server security scanner" (SEO audit
2026-12-04, opportunity 4). Routed, prerendered, in the sitemap and llms.txt, linked from
the footer, with a check box, the links the audit asked for, and the copy rules.
"""
from __future__ import annotations

import re
from pathlib import Path

from tests._sitemap_pages import pages_sitemap_text

ROOT = Path(__file__).resolve().parents[1]
WEB = ROOT / "web"
PAGE = (WEB / "src/rebrand/pages/McpServerSecurity.tsx").read_text()
URL = "https://agentavow.com/mcp-server-security"


def test_routed_prerendered_and_in_the_nginx_route_map() -> None:
    assert '<Route path="mcp-server-security" element={<RebrandMcpServerSecurity />} />' in (
        WEB / "src/App.tsx").read_text()
    assert "'/mcp-server-security': <McpServerSecurity />," in (
        WEB / "src/prerender-entry.tsx").read_text()
    assert "~^/mcp-server-security/?$ 1;" in (ROOT / "nginx/nginx.conf").read_text()


def test_in_sitemap_llms_txt_and_footer() -> None:
    assert f"<loc>{URL}</loc>" in pages_sitemap_text()
    assert f"]({URL})" in (WEB / "public/llms.txt").read_text()
    assert "['MCP server security', '/rebrand/mcp-server-security']" in (
        WEB / "src/rebrand/RebrandLayout.tsx").read_text()


def test_head_tags_are_unique_and_target_the_search() -> None:
    m = re.search(r'title="([^"]+)"\s+description="([^"]+)"\s+path="([^"]+)"', PAGE)
    assert m
    title, description, path = m.groups()
    assert "MCP server security scanner" in title
    assert 50 <= len(description) <= 160
    assert path == "/mcp-server-security"
    others = "\n".join(p.read_text() for p in (WEB / "src/rebrand/pages").glob("*.tsx")
                       if p.name != "McpServerSecurity.tsx")
    assert f'title="{title}"' not in others and f'description="{description}"' not in others


def test_check_box_and_links() -> None:
    assert '<InlineCheck placement="mcp_security_hero" />' in PAGE
    assert "'mcp_security_hero'" in (WEB / "src/lib/analytics.ts").read_text()
    for to in ("/rebrand/docs/codex-mcp-add", "/rebrand/docs/claude-mcp-add",
               "/rebrand/claude-code", "/rebrand/codex"):
        assert f"rp('{to}')" in PAGE, to


def test_covers_each_risk_and_compares_honestly() -> None:
    for risk in ("Tool poisoning", "Hidden instructions", "Rug-pull changes after approval",
                 "Credential theft", "Malicious packages"):
        assert f"title: '{risk}'" in PAGE, risk
    for name in ("Cisco mcp-scanner", "Snyk Agent Scan", "mcp-scan", "Socket"):
        assert name in PAGE
    assert "const NS = 'Not stated'" in PAGE
    for src in ("github.com/cisco-ai-defense/mcp-scanner", "github.com/snyk/agent-scan",
                "github.com/SocketDev/socket-mcp"):
        assert src in PAGE


def test_copy_rules() -> None:
    lower = PAGE.lower()
    for phrase in ("Safe to connect", "Review before you connect", "Do not connect"):
        assert phrase in PAGE
    assert "letter grade" not in lower and "reputation" not in lower
    assert "claude.com/plugins" not in lower and "plugin directory" not in lower
