"""The Claude Code offer under every check answer, and the live /claude-code example card
(landing-conversion proposal 2026-11-30, Option 1 and the live-scores fix).

Source checks on the web files, like test_result_page.py: the web package has no test
runner of its own.
"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REBRAND = ROOT / "web" / "src" / "rebrand"


def _read(rel: str) -> str:
    return (ROOT / rel).read_text()


def test_offer_sits_directly_under_the_answer_on_every_result():
    page = (REBRAND / "components" / "ResultPage.tsx").read_text()
    body = page[page.index("export function ResultPage("):]
    answer = body.index("<AnswerCard ")
    offer = body.index("<InstallOffer ")
    # Nothing but a comment between the answer card and the offer, except the one slot
    # that belongs to the answer itself: a skill collection's other answer
    # (``afterAnswer``, PR #560), which reads as part of the answer and must sit right
    # under it. It renders nothing on every other result.
    between = body[body.index("\n", answer) + 1: offer]
    assert re.fullmatch(r"\s*(\{props\.afterAnswer\}\s*)?\{/\*[^*]*\*/\}\s*", between), between
    # The chooser further down stays.
    assert body.index("<NextSteps ") > offer
    assert "<AgentAvowChooser " in page


def test_offer_copies_and_emails_count_as_the_claude_code_ctas():
    offer = (REBRAND / "components" / "InstallOffer.tsx").read_text()
    assert "placement = 'answer_offer'" in offer
    assert "<PluginLines " in offer and "<EmailSetup " in offer
    assert "Get this answer every time Claude Code adds a server." in offer
    # Wording per answer: Review doesn't claim to stay quiet.
    assert "review: 'On Review before you connect" in offer
    assert "Copy both lines" in (REBRAND / "components" / "PluginLines.tsx").read_text()
    lines = (REBRAND / "components" / "PluginLines.tsx").read_text()
    assert "trackCta('copy_plugin_cmd', placement)" in lines
    analytics = _read("web/src/lib/analytics.ts")
    assert "{ placement }" in analytics
    # The untagged onCopy tracker takes no argument: it is passed straight to onCopy.
    assert "export function trackPluginCommandCopy(): void" in analytics


def test_chooser_copy_counts_as_copy_plugin_cmd():
    chooser = (REBRAND / "components" / "AgentAvowChooser.tsx").read_text()
    assert "trackCta('copy_plugin_cmd', 'next_steps')" in chooser
    assert "PLUGIN_PATHS = new Set(['claude-code', 'codex'])" in chooser


def test_placement_tags_are_allowed_metadata_not_first_touch_tags():
    """The backend stores metadata as sent; only utm_* keys become first-touch tags."""
    from src.api.analytics_router import _first_touch_tags

    assert _first_touch_tags({"placement": "answer_offer"}) == {}
    assert _first_touch_tags({"placement": "answer_offer", "utm_source": "x"}) == {
        "utm_source": "x"}


def test_example_card_has_no_typed_in_scores():
    src = (REBRAND / "components" / "AdLanding.tsx").read_text()
    card = src[src.index("type Answer ="):]
    rows = card[card.index("const EXAMPLE_ROWS"):card.index("const WALLET_PKG")]
    assert not re.search(r"\b(score|answer)\s*:", rows), rows
    # No number typed into the wallet row either: its scores come from the same reads.
    wallet = card[card.index("function WalletRow"):card.index("export function WalletAdExamples")]
    assert not re.search(r"\(\d{2}\)|score=\{\d", wallet), wallet
    assert "fetchExamplePackageScan(" in card
    assert "isCertified(data)" in card
    # The wallet finding is about one fixed release: static, so it is in the prerendered HTML.
    assert "Sends your wallet private key over the network (index.js:215)." in wallet
    # Until the live result loads, a row shows no answer and no score.
    assert "Loading the current result" in card


def test_example_reads_send_the_uncounted_marker_with_a_short_budget():
    api = _read("web/src/lib/scanApi.ts")
    fn = api[api.index("export async function fetchExamplePackageScan"):]
    fn = fn[:fn.index("\n}\n")]
    assert "stored: true, example: true" in fn
    assert "timeout: 8_000" in fn and "attempt >= 1" in fn
    assert "if (flags.example) q.set('example', '1')" in api


def test_prerender_does_not_bake_example_results_into_html():
    entry = _read("web/src/prerender-entry.tsx")
    build = re.search(r"BUILD_QUERIES = new Set\(\[([^\]]*)\]\)", entry).group(1)
    assert "example-scan" not in build
