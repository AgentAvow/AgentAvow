"""The /codex landing page: its commands come from the site's own source, its wording
is the Codex wording, and the route is wired everywhere /claude-code is.

Codex hooks can't ask, so on Do not connect the plugin stops the step and says why.
The page must not use the Claude Code wording ("asks before you install it") or claim
anything about calls to a server that's already connected.
"""
from __future__ import annotations

import re
from pathlib import Path

from tests._sitemap_pages import pages_sitemap_text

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
    top = (REBRAND / "components" / "LandingTop.tsx").read_text()
    assert '<PluginLines app="codex"' in top
    for cmd in cmds:
        assert cmd not in PAGE, f"retyped command: {cmd}"
    # The connector-only line for the IDE extension comes from codexCmd() too.
    assert "codexCmd(AGENTAVOW_MCP)" in PAGE
    assert "codex mcp add agentavow --url" not in PAGE


def _top_codex_text() -> str:
    """What the shared top renders on /codex that isn't the Claude group: the card note
    for app="codex", the ChatGPT group and the install section around it. The Claude group
    (shared by every landing page, owner's rule 2026-12-10) is left out."""
    top = (REBRAND / "components" / "LandingTop.tsx").read_text()
    top = re.sub(r"/\*.*?\*/", " ", top, flags=re.S)
    top = re.sub(r"(?m)^\s*//.*$", " ", top)
    start = top.index("function ClaudeGroup(")
    end = top.index("function ChatGptGroup(")
    note = top[top.index("function pluginNote("):top.index("function Eyebrow(")]
    codex_note = note.replace("'The plugin asks before you install it.'", "")
    return codex_note + top[end:] + top[:start].replace(note, "")


def test_wording_is_the_codex_wording() -> None:
    text = _visible_text()
    # The one directory this page names is OpenAI's (the ChatGPT listing); any other
    # "plugin directory" (the Claude one) stays banned.
    low = text.lower()
    for banned in ("letter grade", "reputation", "open source", "open-source",
                   "plugin directory", "claude.ai/directory", "CLAUDE_LISTING".lower(),
                   "asks before you install", "already connected", "every day",
                   "machines connect", "rug-pull", "rug pull", "metapixel", "meta pixel"):
        assert banned not in low, banned
    # The same words stay out of what the shared top renders for app="codex" (bar the
    # Claude group, and the Claude Code note it only shows on the other pages).
    top_low = _top_codex_text().lower()
    for banned in ("letter grade", "reputation", "already connected", "every day",
                   "machines connect", "rug-pull", "rug pull", "meta pixel",
                   "one click", "plugin directory", "asks before you install"):
        assert banned not in top_low, banned
    assert "in codex, the plugin stops the install and says why." in top_low
    for phrase in ("Safe to connect", "Review before you connect", "Do not connect"):
        assert phrase in text, phrase
    assert "Stops the step and says why" in text
    assert "run it yourself outside Codex" in text
    assert "again after each plugin update" in text
    assert "The IDE extension doesn&apos;t run plugins" in text
    assert "Knostic" in text


def test_no_pixel() -> None:
    top = (REBRAND / "components" / "LandingTop.tsx").read_text()
    for src in (PAGE, top):
        assert "metaPixel" not in src and "startMetaPixel" not in src
        assert "trackMetaInstallCopy" not in src
    # /codex passes no copy hook, so nothing pixel-shaped rides on its copies.
    tag = PAGE[PAGE.index("<LandingTop "):]
    assert "onCopied" not in tag[:tag.index("/>")]
    # The Codex CLI's "Get the link" (in the shared top) sends this page, not /claude-code.
    assert "target={CODEX_SETUP}" in top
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
    sitemap = pages_sitemap_text()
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


HERO = PAGE[PAGE.index("{/* HERO"):PAGE.index("{/* THE THREE ANSWERS")]
OFFER = (REBRAND / "components" / "InstallOffer.tsx").read_text()
TOP = (REBRAND / "components" / "LandingTop.tsx").read_text()


def test_hero_is_the_shared_landing_top() -> None:
    """Since 2026-12-10 the hero is the landing pages' shared top: the result first, a
    check box, then one install section. On /codex the ChatGPT group leads and carries
    the Codex CLI lines (test_landing_pages.py has the rest)."""
    assert '<LandingTop app="codex" placement="codex_hero" first="chatgpt"' in HERO
    assert "codexHere={app === 'codex'}" in TOP
    assert '<PluginLines app="codex" id={`codex-lines-${placement}`} placement={placement} />' \
        in TOP
    # Codex hooks can't ask: the card's note has Codex wording on this page.
    assert "app === 'codex' ? 'In Codex, the plugin stops the install and says why.'" in TOP
    low = PAGE.lower()
    for banned in ("partner", "endorse", "official openai", "openai logo", "openai.svg",
                   "openai.png"):
        assert banned not in low, banned
    assert "'codex_hero'" in (WEB / "src" / "lib" / "analytics.ts").read_text()


def test_install_offer_shows_the_codex_lines_on_codex() -> None:
    codex = OFFER[OFFER.index("if (app === 'codex') {"):OFFER.index("  if (codexLink) {")]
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
