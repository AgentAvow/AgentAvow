"""The /claude-code hero (landing-conversion proposal 2026-11-30, Option 3, mockup 3b):
install lines first, then a check that answers on the page.

The check box router (web/src/rebrand/lib/checkRoute.ts) runs under node, the way
test_ask_assistant_links.py runs its helper: the homepage and /claude-code share it, and
each example chip must reach a real package check. The rest are source checks on the web
files (the web package has no test runner of its own).
"""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
REBRAND = ROOT / "web" / "src" / "rebrand"
LIB = REBRAND / "lib" / "checkRoute.ts"

SCRIPT = (
    "const m = await import(process.argv[1]);"
    "let s='';process.stdin.on('data',d=>s+=d);process.stdin.on('end',()=>{"
    "const q=JSON.parse(s);"
    "const out={chips:m.CLAUDE_CODE_CHIPS.map(c=>({...c,route:m.routeCheckInput(c.input)})),"
    "routes:q.map(i=>m.routeCheckInput(i))};"
    "process.stdout.write(JSON.stringify(out));});"
)


def _run(inputs: list[str]) -> dict:
    if shutil.which("node") is None:
        pytest.skip("node not installed")
    proc = subprocess.run(
        ["node", "--no-warnings", "--experimental-strip-types", "--input-type=module",
         "-e", SCRIPT, str(LIB)],
        input=json.dumps(inputs), capture_output=True, text=True, timeout=60)
    if proc.returncode != 0 and "strip-types" in proc.stderr:
        pytest.skip("node lacks type stripping")
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout)


def test_each_chip_routes_to_a_package_check():
    chips = _run([])["chips"]
    assert [c["label"] for c in chips] == ["context7", "Playwright MCP", "Filesystem"]
    expected = {
        "context7": "@upstash/context7-mcp",
        "Playwright MCP": "@playwright/mcp",
        "Filesystem": "@modelcontextprotocol/server-filesystem",
    }
    for c in chips:
        route = c["route"]
        assert "notice" not in route, c
        assert route["target"] == {"kind": "package", "surface": "npm",
                                   "name": expected[c["label"]]}, c
        assert route["path"] == f"/rebrand/check/pkg/npm/{expected[c['label']]}"


def test_a_bare_name_is_not_a_check():
    """"context7" alone names nothing we can check: the chips must send the full form."""
    [route] = _run(["context7"])["routes"]
    assert route == {"path": "/rebrand/check", "target": None}


def test_router_keeps_the_homepage_routes():
    inputs = [
        "npm:chalk", "pypi:requests", "python: requests", "cargo:serde", "hf:org/model",
        "oci:library/nginx",
        "https://www.npmjs.com/package/@scope/pkg", "pypi.org/project/httpx",
        "https://crates.io/crates/serde", "https://huggingface.co/openai-community/gpt2",
        "https://hub.docker.com/_/nginx", "https://hub.docker.com/r/acme/tool",
        "https://ghcr.io/acme/tool",
        "https://mcp.deepwiki.com/mcp", "mcp.deepwiki.com/mcp", "mcp: https://x.example/mcp",
        "a2a:https://agent.example", "https://agent.example/.well-known/agent-card.json",
        "skill:acme/skills", "github.com/makenotion/notion-mcp-server", "owner/repo.git",
        "erc8004:base:1234", "https://gitlab.com/a/b",
    ]
    routes = _run(inputs)["routes"]
    paths = [r.get("path") for r in routes]
    assert paths == [
        "/rebrand/check/pkg/npm/chalk",
        "/rebrand/check/pkg/pypi/requests",
        "/rebrand/check/pkg/pypi/requests",
        "/rebrand/check/pkg/crates/serde",
        "/rebrand/check/pkg/huggingface/org/model",
        "/rebrand/check/pkg/docker/library/nginx",
        "/rebrand/check/pkg/npm/@scope/pkg",
        "/rebrand/check/pkg/pypi/httpx",
        "/rebrand/check/pkg/crates/serde",
        "/rebrand/check/pkg/huggingface/openai-community/gpt2",
        "/rebrand/check/pkg/docker/nginx",
        "/rebrand/check/pkg/docker/acme/tool",
        "/rebrand/check/pkg/docker/ghcr.io/acme/tool",
        "/rebrand/check/mcp?endpoint=https%3A%2F%2Fmcp.deepwiki.com%2Fmcp",
        "/rebrand/check/mcp?endpoint=https%3A%2F%2Fmcp.deepwiki.com%2Fmcp",
        "/rebrand/check/mcp?endpoint=https%3A%2F%2Fx.example%2Fmcp",
        "/rebrand/check/a2a?card=https%3A%2F%2Fagent.example",
        "/rebrand/check/a2a?card=https%3A%2F%2Fagent.example%2F.well-known%2Fagent-card.json",
        "/rebrand/check/skill/acme/skills",
        "/rebrand/check/makenotion/notion-mcp-server",
        "/rebrand/check/owner/repo",
        "/rebrand/check/erc8004/base/1234",
        None,
    ]
    assert routes[-1]["notice"].startswith("GitLab repos can't be checked here yet")
    assert routes[13]["target"] == {"kind": "mcp", "endpoint": "https://mcp.deepwiki.com/mcp"}
    assert routes[19]["target"] == {"kind": "repo", "owner": "makenotion",
                                    "repo": "notion-mcp-server"}


def test_home_uses_the_shared_router():
    home = (REBRAND / "pages" / "Home.tsx").read_text()
    assert "routeCheckInput(" in home
    assert "function withScheme" not in home
    assert "npmjs\\.com\\/package" not in home


def test_hero_order_and_wording():
    page = (REBRAND / "pages" / "ClaudeCode.tsx").read_text()
    hero = page[page.index("{/* HERO */}"):page.index("{/* THE THREE ANSWERS")]
    # Desktop: lines, facts, check, panels; phone: email, then the same check.
    assert hero.index('id="plugin-lines-hero"') < hero.index("<Facts />") < hero.index("<InlineCheck ")
    assert hero.index("<EmailSetup ") < hero.index("<InlineCheck ") < hero.index("STEPS.map(")
    # The results card is the first section under the hero.
    assert hero.index("STEPS.map(") < hero.index("<WalletAdExamples compact />")
    assert "plugins/agentavow-trust" in page and "read the code" in page
    assert ("asks before you install it, and stops calls to a server that&apos;s "
            "already connected.") in page
    check = (REBRAND / "components" / "InlineCheck.tsx").read_text()
    assert "See it work on a server you use" in check
    for f in (page, check):
        assert "Not ready to install" not in f
        assert "letter grade" not in f.lower() and "reputation" not in f.lower()


def test_inline_check_counts_with_its_placement_and_keeps_certified():
    check = (REBRAND / "components" / "InlineCheck.tsx").read_text()
    # The placement is a prop (/codex passes codex_hero); /claude-code keeps the default.
    assert "placement = 'claude_code_hero'" in check
    assert "chips = CLAUDE_CODE_CHIPS" in check and "app = 'claude_code'" in check
    assert "trackCheckSubmit(placement)" in check
    assert "trackResultView(placement)" in check
    assert check.count("inSnapshot()") >= 2
    assert "placement={placement} app={app}" in check and "<InstallOffer " in check
    page = (REBRAND / "pages" / "ClaudeCode.tsx").read_text()
    tag = page[page.index("<InlineCheck "):]
    tag = tag[:tag.index("/>")]
    assert "placement=" not in tag and "chips=" not in tag and "app=" not in tag
    assert "isCertified(scan)" in check
    assert "Checking, this can take about a minute." in check
    # No in-app navigation from the ad page: report links are full page loads.
    assert "useNavigate" not in check and "<Link " not in check
    assert "fetchTargetScan(" in check
    assert "'claude_code_hero'" in (ROOT / "web" / "src" / "lib" / "analytics.ts").read_text()


def test_claude_code_page_sends_no_one_to_chatgpt():
    """A Claude Code landing page doesn't push people to ChatGPT (Kenne, 2026-12-03):
    the phone block had an "Add to ChatGPT" button beside "Share the link instead"."""
    page = (REBRAND / "pages" / "ClaudeCode.tsx").read_text()
    code = "\n".join(line for line in page.splitlines()
                     if not line.lstrip().startswith(("*", "/*", "//")))
    assert "ChatGptLink" not in code
    assert "CHATGPT_LISTING" not in code
    assert "Add to ChatGPT" not in code
    hero = page[page.index("{/* HERO */}"):page.index("{/* REAL RESULTS")]
    phone = hero[hero.index("{/* Phone: more to do right now"):]
    assert "<ShareSetupLink search={search} />" in phone


def test_inline_check_offer_does_not_repeat_the_hero_phone_buttons():
    """/claude-code and /codex phones already show "Email me the setup" / "Share the link"
    in the hero, so the offer under an inline answer leaves its own out (2026-12-03).
    Result pages render InstallOffer with the default and keep theirs."""
    check = (REBRAND / "components" / "InlineCheck.tsx").read_text()
    assert "phoneSetup={false}" in check
    offer = (REBRAND / "components" / "InstallOffer.tsx").read_text()
    assert "phoneSetup = true" in offer
    assert offer.count("{phoneSetup ? (") == 3  # codex hero, result pages, claude-code hero
    result = (REBRAND / "components" / "ResultPage.tsx").read_text()
    tag = result[result.index("<InstallOffer "):]
    tag = tag[:tag.index("/>")]
    assert "phoneSetup" not in tag
    # The buttons the offer points at are really in each hero's phone block.
    cc = (REBRAND / "pages" / "ClaudeCode.tsx").read_text()
    assert "<EmailSetup search={search} share={false} />" in cc
    codex = (REBRAND / "pages" / "Codex.tsx").read_text()
    hero = codex[codex.index("{/* HERO */}"):codex.index("{/* THE THREE ANSWERS")]
    assert hero.index("<InlineCheck ") < hero.index("<ShareSetupLink search={search} target={CODEX_SETUP} />")
