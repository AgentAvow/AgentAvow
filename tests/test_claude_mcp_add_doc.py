"""The /docs/claude-mcp-add guide: reachable from /claude-code, the sitemap and llms.txt,
and it only uses `claude mcp` subcommands and flags that Anthropic's Claude Code docs
document. It never points at the plugin directory.
"""
from __future__ import annotations

import re
from pathlib import Path

from src.api import docs_content_router as docs
from tests._sitemap_pages import pages_sitemap_text

ROOT = Path(__file__).resolve().parent.parent
DOC = (ROOT / "web/src/rebrand/docs/claude-mcp-add.md").read_text()
URL = "https://agentavow.com/docs/claude-mcp-add"

# From code.claude.com/docs/en/mcp, December 2026.
SUBCOMMANDS = {"add", "add-json", "list", "get", "remove", "logout",
               "reset-project-choices", "--help"}
ADD_FLAGS = {"--transport", "--env", "-e", "--header", "-H", "--scope", "-s"}


def test_doc_is_registered_with_its_seo_title() -> None:
    assert docs._TITLES["claude-mcp-add"] == (
        "claude mcp add: add an MCP server to Claude Code, and check it first"
    )


def test_only_documented_claude_mcp_commands() -> None:
    uses = re.findall(r"claude mcp ([a-z-]+)([^`\n]*)", DOC)
    assert uses
    for sub, rest in uses:
        assert sub in SUBCOMMANDS, sub
        if sub == "add":
            flags = set(re.findall(r"(?<!\S)(--?[a-zA-Z-]+)", rest.split(" -- ")[0]))
            assert flags <= ADD_FLAGS, flags


def test_has_a_check_before_you_add_section_and_no_directory_link() -> None:
    assert "## Check the server first" in DOC
    assert "https://agentavow.com/check" in DOC
    low = DOC.lower()
    assert "letter grade" not in low
    assert "directory" not in low and "claude.com/plugins" not in low


def test_linked_from_claude_code_page_sitemap_and_llms_txt() -> None:
    page = (ROOT / "web/src/rebrand/pages/ClaudeCode.tsx").read_text()
    assert "rp('/rebrand/docs/claude-mcp-add')" in page
    assert f"<loc>{URL}</loc>" in pages_sitemap_text()
    assert f"]({URL})" in (ROOT / "web/public/llms.txt").read_text()
