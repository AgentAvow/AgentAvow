"""The /docs/codex-mcp-add guide: reachable from /codex, the sitemap and llms.txt, and it
only uses `codex mcp` subcommands and flags that OpenAI's Codex CLI reference documents.
"""
from __future__ import annotations

import re
from pathlib import Path

from src.api import docs_content_router as docs
from tests._sitemap_pages import pages_sitemap_text

ROOT = Path(__file__).resolve().parent.parent
DOC = (ROOT / "web/src/rebrand/docs/codex-mcp-add.md").read_text()
URL = "https://agentavow.com/docs/codex-mcp-add"

# From the Codex CLI reference (learn.chatgpt.com/docs/cli/reference), December 2026.
SUBCOMMANDS = {"add", "list", "get", "login", "logout", "remove", "--help"}
ADD_FLAGS = {"--env", "--url", "--bearer-token-env-var", "--oauth-client-id",
             "--oauth-resource"}


def test_doc_is_registered_with_its_seo_title() -> None:
    assert docs._TITLES["codex-mcp-add"] == (
        "Codex MCP setup: codex mcp add, config.toml, and checking a server first"
    )


def test_only_documented_codex_mcp_commands() -> None:
    uses = re.findall(r"codex mcp ([a-z-]+)([^`\n]*)", DOC)
    assert uses
    for sub, rest in uses:
        assert sub in SUBCOMMANDS, sub
        if sub == "add":
            flags = set(re.findall(r"(?<!\S)(--[a-z-]+)", rest.split(" -- ")[0]))
            assert flags <= ADD_FLAGS, flags


def test_has_a_check_before_you_add_section() -> None:
    assert "## Check the server first" in DOC
    assert "https://agentavow.com/check" in DOC
    assert "letter grade" not in DOC.lower()


def test_linked_from_codex_page_sitemap_and_llms_txt() -> None:
    page = (ROOT / "web/src/rebrand/pages/Codex.tsx").read_text()
    assert "rp('/rebrand/docs/codex-mcp-add')" in page
    assert f"<loc>{URL}</loc>" in pages_sitemap_text()
    assert f"]({URL})" in (ROOT / "web/public/llms.txt").read_text()
