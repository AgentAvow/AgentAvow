"""The /codex landing page: its commands come from the site's own source, its wording
is the Codex wording, and the route is wired everywhere /claude-code is.

Codex hooks can't ask, so on Do not connect the plugin stops the step and says why.
The page must not use the Claude Code wording ("asks before you install it") or claim
anything about calls to a server that's already connected.
"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WEB = ROOT / "web"
REBRAND = WEB / "src" / "rebrand"
PAGE = (REBRAND / "pages" / "Codex.tsx").read_text()


def _codex_plugin_cmds() -> list[str]:
    links = (REBRAND / "lib" / "installLinks.ts").read_text()
    m = re.search(r"export const CODEX_PLUGIN_COMMANDS = \[([^\]]+)\]", links)
    assert m, "CODEX_PLUGIN_COMMANDS not found in installLinks.ts"
    return re.findall(r"'([^']+)'", m.group(1))


def _visible_text() -> str:
    """The page's copy, roughly: JSX text and string literals, without the doc comments."""
    body = re.sub(r"/\*.*?\*/", " ", PAGE, flags=re.S)
    body = re.sub(r"(?m)^\s*//.*$", " ", body)
    return body


def test_install_box_uses_the_site_commands() -> None:
    cmds = _codex_plugin_cmds()
    assert cmds == ["codex plugin marketplace add AgentAvow/AgentAvow",
                    "codex plugin add agentavow-trust@agentavow"]
    # The commands are rendered from the shared constant (components/PluginLines),
    # never retyped.
    lines = (REBRAND / "components" / "PluginLines.tsx").read_text()
    assert "codex: CODEX_PLUGIN_COMMANDS" in lines
    assert "lines.join('\\n')" in lines and "lines.map(" in lines
    assert '<PluginLines app="codex"' in PAGE
    for cmd in cmds:
        assert cmd not in PAGE, f"retyped command: {cmd}"
    # The connector-only line for the IDE extension comes from codexCmd() too.
    assert "codexCmd(AGENTAVOW_MCP)" in PAGE
    assert "codex mcp add agentavow --url" not in PAGE


def test_wording_is_the_codex_wording() -> None:
    text = _visible_text()
    # The one directory this page names is OpenAI's (the ChatGPT listing); any other
    # "plugin directory" (the Claude one) stays banned.
    low = text.lower().replace("openai&apos;s plugin directory", "")
    assert "CHATGPT_LISTING" in PAGE
    for banned in ("letter grade", "reputation", "open source", "open-source",
                   "plugin directory", "claude.ai/directory", "CLAUDE_LISTING".lower(),
                   "asks before you install", "already connected", "every day",
                   "machines connect", "rug-pull", "rug pull", "metapixel", "meta pixel"):
        assert banned not in low, banned
    for phrase in ("Safe to connect", "Review before you connect", "Do not connect"):
        assert phrase in text, phrase
    assert "Stops the step and says why" in text
    assert "run it yourself outside Codex" in text
    assert "again after each plugin update" in text
    assert "The IDE extension doesn&apos;t run plugins" in text
    assert "Knostic" in text


def test_no_pixel_and_no_claude_code_email() -> None:
    assert "metaPixel" not in PAGE and "startMetaPixel" not in PAGE
    # The emailed setup carries the Claude Code commands, so this page doesn't offer it.
    assert "EmailSetup" not in PAGE
    assert "target={CODEX_SETUP}" in PAGE
    assert "page: '/codex'" in (REBRAND / "lib" / "adLanding.ts").read_text()


def test_links_are_full_page_loads_and_point_at_the_docs() -> None:
    assert "<Link" not in PAGE and "from 'react-router-dom'" in PAGE
    assert "rp('/rebrand/docs/codex')" in PAGE
    assert (REBRAND / "docs" / "codex.md").exists()


def test_route_is_wired() -> None:
    app = (WEB / "src" / "App.tsx").read_text()
    assert "import('./rebrand/pages/Codex')" in app
    assert '<Route path="codex" element={<RebrandCodex />} />' in app
    entry = (WEB / "src" / "prerender-entry.tsx").read_text()
    assert "'/codex': <Codex />," in entry
    sitemap = (WEB / "public" / "sitemap.xml").read_text()
    assert "<loc>https://agentavow.com/codex</loc>" in sitemap
    llms = (WEB / "public" / "llms.txt").read_text()
    assert "(https://agentavow.com/codex)" in llms
    nginx = (ROOT / "nginx" / "nginx.conf").read_text()
    assert "~^/codex/?$ 1;" in nginx


def test_seo_is_about_codex() -> None:
    m = re.search(r'title="([^"]+)"\s+description="([^"]+)"\s+path="/codex"', PAGE)
    assert m, "SEOHead for /codex not found"
    title, desc = m.groups()
    assert "Codex" in title and "MCP servers" in title and "packages" in title
    assert "Codex" in desc and "MCP servers" in desc


HERO = PAGE[PAGE.index("{/* HERO */}"):PAGE.index("{/* THE THREE ANSWERS")]
OFFER = (REBRAND / "components" / "InstallOffer.tsx").read_text()


LISTING_LINK = ('<a href={CHATGPT_LISTING} target="_blank" rel="noopener noreferrer" '
                'onClick={() => trackListing(CHATGPT_LISTING)} className={`${BTN_CLASS} w-full`}>'
                "Add it from OpenAI&apos;s plugin directory ↗</a>")


def _desktop_options() -> str:
    start = HERO.index("{/* Computer: two ways to add it")
    return HERO[start:HERO.index("<Facts />", start)]


def test_hero_order_options_then_check() -> None:
    """Computers: H1, the two ways to add it (directory button, then the two lines), a
    line of facts, then the check. Phones: the check right under the H1, then the button
    to OpenAI's plugin directory, then Share the link, then the lines for later."""
    assert HERO.index("{H1}") < HERO.index("{/* Computer: two ways to add it") \
        < HERO.index('id="codex-lines-hero"') < HERO.index("<Facts />") \
        < HERO.index("<InlineCheck ")
    # Phone order, unchanged since #515.
    phone_check = HERO.index("{/* Phone: the plugin needs a computer")
    assert HERO.index("<Facts />") < phone_check < HERO.index("<InlineCheck ") \
        < HERO.index("{/* Phone: the quickest real step") \
        < HERO.index("<ShareSetupLink ") < HERO.index('id="codex-lines-phone"')


def test_desktop_two_options() -> None:
    """On computers, two options side by side (stacked below lg): A, the primary button to
    OpenAI's plugin directory; B, the two Codex CLI lines for automatic checks."""
    block = _desktop_options()
    assert '<div className="hidden md:block">' in block
    assert "lg:grid-cols-[minmax(0,1fr)_auto]" in block
    # Option A first, a primary button counted with trackListing, then its muted line.
    assert block.count(LISTING_LINK) == 1
    assert "One click. Works in ChatGPT and in Codex. Answers when you ask about a tool." \
        in block
    # Option B: the label, its muted line, then the shared lines block.
    assert block.index(LISTING_LINK) < block.index("Automatic checks in the Codex CLI") \
        < block.index("Checks every new MCP server and package before Codex adds it.") \
        < block.index('<Install id="codex-lines-hero" side />')


def test_phone_directory_button() -> None:
    """On phones, a primary button to the OpenAI listing sits right under the check:
    phones only, a new tab with noopener, counted with trackListing."""
    start = HERO.index("{/* Phone: the quickest real step")
    block = HERO[start:HERO.index("<ShareSetupLink ")]
    assert '<div className="md:hidden mt-4">' in block
    assert LISTING_LINK in block
    assert "Works in ChatGPT and in Codex. Free." in block
    # One link for computers, one for phones; the lower section doesn't repeat it.
    assert HERO.count("href={CHATGPT_LISTING}") == 2
    assert PAGE.count("href={CHATGPT_LISTING}") == 2
    low = PAGE.lower()
    for banned in ("partner", "endorse", "official openai", "openai logo", "openai.svg",
                   "openai.png"):
        assert banned not in low, banned
    assert "STEPS.map(" in HERO
    # Positive tone: nothing red leads, and no link off the page in place of the check.
    assert "danger" not in HERO and "CodexVersionExample" not in HERO
    assert "Check a server" not in PAGE and "rp('/rebrand/check')" not in PAGE


def test_inline_check_is_tagged_for_codex() -> None:
    assert '<InlineCheck placement="codex_hero" chips={CODEX_CHIPS} app="codex" />' in HERO
    assert "'codex_hero'" in (WEB / "src" / "lib" / "analytics.ts").read_text()
    route = (REBRAND / "lib" / "checkRoute.ts").read_text()
    # The same three verified chips as /claude-code (test_claude_code_hero_check.py
    # routes each one to a package check).
    assert "export const CODEX_CHIPS: { label: string; input: string }[] = CLAUDE_CODE_CHIPS" \
        in route


def test_install_offer_shows_the_codex_lines_on_codex() -> None:
    codex = OFFER[OFFER.index("if (app === 'codex') {"):OFFER.index(
        'aria-label="Next step: AgentAvow in Claude Code"')]
    assert '<PluginLines app="codex"' in codex
    assert "target={CODEX_SETUP}" in codex and "EmailSetup" not in codex
    assert "Codex" in codex and "Claude Code adds" not in codex
    low = codex.lower()
    for banned in ("asks before you install", "already connected", "letter grade",
                   "reputation", "plugin directory"):
        assert banned not in low, banned
    assert "On Do not connect, it stops the step and says why." in OFFER
    # /claude-code's offer stays the default.
    assert "app = 'claude_code'" in OFFER


def test_version_example_is_live() -> None:
    """The gadgethumans answers and scores are read live, not typed in."""
    assert "<CodexVersionExample />" in PAGE
    assert PAGE.index("{/* HOW IT WORKS */}") < PAGE.index("<CodexVersionExample />")
    for stale in ("1.2.4", "· 45<", "· 82", "82/100", "November 2026</div>"):
        assert stale not in PAGE, stale
    ad = (REBRAND / "components" / "AdLanding.tsx").read_text()
    card = ad[ad.index("export function CodexVersionExample"):]
    assert card.count("useLiveExample(") == 2
    assert "codex mcp add" in card and "already connected" not in card
