"""The ad landing pages (approved mockups A, A-safe and A2, 2026-12-10): /claude-code,
/chatgpt, /codex and the X wallet-key ad's homepage share one top
(web/src/rebrand/components/LandingTop.tsx).

The owner's rules, checked on the sources (the web package has no test runner):
the result first (a compact phone card with two rings, the result page's own card on
computers), a "Check another server or package" box, one install section with two
matching groups (Claude first except on /chatgpt), and the brand words.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from tests._sitemap_pages import pages_sitemap_text

ROOT = Path(__file__).resolve().parents[1]
WEB = ROOT / "web"
REBRAND = WEB / "src" / "rebrand"
TOP = (REBRAND / "components" / "LandingTop.tsx").read_text()
PAGES = {name: (REBRAND / "pages" / f"{name}.tsx").read_text()
         for name in ("ClaudeCode", "ChatGpt", "Codex", "Home")}


def _code(src: str) -> str:
    """The source without comments."""
    src = re.sub(r"/\*.*?\*/", " ", src, flags=re.S)
    return re.sub(r"(?m)^\s*//.*$", " ", src)


def _fn(name: str) -> str:
    start = TOP.index(f"function {name}(")
    nxt = re.search(r"\n(?:export )?function |\ninterface |\nconst ", TOP[start + 10:])
    return TOP[start: start + 10 + nxt.start()] if nxt else TOP[start:]


def test_every_landing_page_uses_the_shared_top():
    assert '<LandingTop app="claude_code" placement="claude_code_hero" first="claude"' \
        in PAGES["ClaudeCode"]
    assert '<LandingTop app="chatgpt" placement="chatgpt_hero" first="chatgpt" checkLast' \
        in PAGES["ChatGpt"]
    assert '<LandingTop app="codex" placement="codex_hero" first="chatgpt"' in PAGES["Codex"]
    assert '<LandingTop app="claude_code" placement="home_ad_hero" first="claude" />' \
        in PAGES["Home"]
    for p in ("ClaudeCode", "ChatGpt", "Codex"):
        assert "example={leadFromSearch(search)}" in PAGES[p], p
    analytics = (WEB / "src" / "lib" / "analytics.ts").read_text()
    assert "'chatgpt_hero'" in analytics and "'home_ad_hero'" in analytics


def test_result_first_compact_on_phones_full_card_on_computers():
    lead = _fn("LeadResult")
    assert '<div className="md:hidden"><CompactCard ' in lead
    assert '<div className="hidden md:block">' in lead and "<AnswerCard " in lead
    compact = _fn("CompactCard")
    assert "<TrustRing " in compact and "<AdoptionRing " in compact
    # Certified is the rosette in the ring's place, never a text tag.
    assert "<CertifiedBadge " in compact
    assert "Certified" not in re.sub(r"<CertifiedBadge[^>]*>|isCertified|certified", "", compact)
    result = (REBRAND / "components" / "ResultPage.tsx").read_text()
    assert "export function AnswerCard(" in result


def test_plugin_note_only_on_do_not_connect_package_examples():
    assert "const noteText = dnc ? pluginNote(app) : null" in TOP
    examples = TOP[TOP.index("const EXAMPLES"):TOP.index("const cap")]
    assert re.findall(r"surface: '(\w+)'", examples) == ["npm", "pypi"]
    assert "'The plugin asks before you install it.'" in TOP
    # Codex hooks can't ask: its own wording.
    assert "In Codex, the plugin stops the install and says why." in TOP


def test_chatgpt_page_makes_no_plugin_claim():
    """The ChatGPT app answers when asked; it never asks before an install. So /chatgpt's
    card carries no plugin note at all."""
    fn = TOP[TOP.index("function pluginNote("):]
    fn = fn[:fn.index("\n}\n")]
    assert "if (app === 'chatgpt') return null" in fn
    assert fn.index("return null") < fn.index("asks before you install")
    assert "asks before you install" not in PAGES["ChatGpt"]


def test_lead_is_selectable_for_ad_links():
    lib = (REBRAND / "lib" / "adLanding.ts").read_text()
    assert "get('lead') === 'safe' ? 'safe' : 'dnc'" in lib
    assert "safe: 'Know which MCP servers are safe.'" in lib
    assert "dnc: 'Is this MCP server safe?'" in lib
    hero = (WEB / "public" / "ad-hero.js").read_text()
    assert "claude-code|chatgpt|codex" in hero and "data-lead" in hero
    css = (WEB / "src" / "index.css").read_text()
    assert 'html[data-lead="safe"] #prerender [data-lead="dnc"]' in css


def test_check_another_box_on_every_page():
    assert "<InlineCheck bare placement={placement}" in TOP
    top = _fn("LandingTop")
    assert top.count("{check}") == 2  # under the result, or under the install section
    check = (REBRAND / "components" / "InlineCheck.tsx").read_text()
    assert "'Check another server or package'" in check
    # An answer in the bare box still gets the install offer, so a copy there counts.
    assert "{!bare && (" not in check and "<InstallOffer " in check


def test_two_matching_groups_and_their_order():
    groups = _fn("InstallGroups")
    assert "first === 'claude' ? [claude, gpt] : [gpt, claude]" in groups
    assert "md:grid-cols-2" in groups
    claude, gpt = _fn("ClaudeGroup"), _fn("ChatGptGroup")
    assert claude.count("className={GROUP}") == 1 and gpt.count("className={GROUP}") == 1
    assert '<GroupHead title="Claude" tag="Claude · Claude Code" />' in claude
    assert '<GroupHead title="ChatGPT" tag="ChatGPT · Codex" />' in gpt
    phone = claude[claude.index("{/* Phone"):claude.index("{/* Computer")]
    desk = claude[claude.index("{/* Computer"):]
    # Phone: Add to Claude first, then Claude Code by email or link.
    assert phone.index("CLAUDE_LISTING") < phone.index("It installs on your computer.") \
        < phone.index("<EmailSetup ")
    assert "collapsed" in phone
    # Phones keep a counted copy: the lines, folded, under the email and link buttons.
    assert phone.index("<EmailSetup ") < phone.index("On a computer? Copy the two lines") \
        < phone.index("<PluginLines ")
    assert "onCopied={onCopied} onSelectionCopy={onSelectionCopy}" in phone
    # Computer: the two lines first, then Claude.
    assert desk.index("<PluginLines ") < desk.index("CLAUDE_LISTING")
    # One "Claude" heading only.
    assert claude.count('title="Claude"') == 1 and ">Claude<" not in claude
    assert "Add it once. It answers in ChatGPT and in Codex on the same account." in gpt
    assert "Automatic checks in the Codex CLI →" in gpt and "rp('/rebrand/codex')" in gpt


def test_wording_rules():
    sources = [TOP, *PAGES.values()]
    for src in sources:
        code = _code(src)
        low = code.lower()
        for banned in ("letter grade", "reputation", "one click, both apps", "one-click",
                       "one click"):
            assert banned not in low, banned
        # The assistant is "Claude", never "claude.ai", in anything a person reads.
        assert not re.search(r">[^<{]*claude\.ai", code), "claude.ai label"
    assert "Ask Claude about any tool." in TOP and "Add to Claude ↗" in TOP
    assert "Add to ChatGPT ↗" in TOP
    # Both scores named on the cards.
    assert "Trust score" in TOP and "Adoption score" in TOP


def test_every_cta_counts_with_its_placement():
    assert "onClick={() => trackListing(href, placement)}" in TOP
    listings = (REBRAND / "lib" / "listings.ts").read_text()
    assert "trackCta(cta, placement)" in listings
    assert "placement={placement} onCopied={onCopied} onSelectionCopy={onSelectionCopy}" in TOP
    assert "<EmailSetup search={search} placement={placement} collapsed />" in TOP
    assert "target={CODEX_SETUP} placement={placement}" in TOP
    # The /claude-code ad pixel's copy event rides on the copy button.
    assert "onCopied={trackMetaInstallCopy}" in PAGES["ClaudeCode"]
    # On /codex, codex_hero keeps meaning the Codex CLI lines; the Claude group counts apart.
    assert "placement={codexHere ? 'codex_hero_claude' : props.placement}" in TOP
    assert "'codex_hero_claude'" in (WEB / "src" / "lib" / "analytics.ts").read_text()


def test_chatgpt_route_is_wired():
    app = (WEB / "src" / "App.tsx").read_text()
    assert "import('./rebrand/pages/ChatGpt')" in app
    assert '<Route path="chatgpt" element={<RebrandChatGpt />} />' in app
    entry = (WEB / "src" / "prerender-entry.tsx").read_text()
    assert "'/chatgpt': <ChatGpt />," in entry
    assert "<loc>https://agentavow.com/chatgpt</loc>" in pages_sitemap_text()
    assert "~^/chatgpt/?$ 1;" in (ROOT / "nginx" / "nginx.conf").read_text()
    assert "(https://agentavow.com/chatgpt)" in (WEB / "public" / "llms.txt").read_text()
    assert "metaPixel" not in PAGES["ChatGpt"]
    json.loads((WEB / "sitemap-pages.json").read_text())


def test_chatgpt_check_answer_offers_chatgpt_not_claude_code():
    """On /chatgpt an answer in the check box offers the ChatGPT group (owner, 2026-12-10);
    every other page keeps the Claude Code install offer."""
    top = _code(_fn("LandingTop"))
    assert "const offer = app === 'chatgpt'" in top
    assert "<ChatGptGroup placement={placement} codexHere={false} />" in top
    assert ": undefined" in top and "offer={offer}" in top
    gpt = _fn("ChatGptGroup")
    assert "Add it once. It answers in ChatGPT and in Codex on the same account." in gpt
    assert "<ListingButton href={CHATGPT_LISTING} primary placement={placement}>" in gpt
    assert "Automatic checks in the Codex CLI →" in gpt
    assert "asks before you install" not in gpt
    check = _code((REBRAND / "components" / "InlineCheck.tsx").read_text())
    assert "{offer ?? (" in check
    assert check.index("{offer ?? (") < check.index("<InstallOffer kind=")
    # /chatgpt passes chatgpt_hero as the placement its listing clicks count with.
    assert 'app="chatgpt" placement="chatgpt_hero"' in PAGES["ChatGpt"]
