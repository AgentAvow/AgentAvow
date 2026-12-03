"""Result pages put Claude Code and Codex side by side as equal next steps under one
agent-neutral headline (Kenne, 2026-12-03). The /claude-code hero's offer stays about
Claude Code only, with no OpenAI link."""

from __future__ import annotations

from pathlib import Path

OFFER = (Path(__file__).resolve().parents[1] / "web" / "src" / "rebrand" / "components"
         / "InstallOffer.tsx").read_text()


def _result_branch() -> str:
    start = OFFER.index("  if (codexLink) {")
    return OFFER[start:OFFER.index("\n  }\n", start)]


def test_result_pages_get_two_equal_cards() -> None:
    assert "const codexLink = placement === 'answer_offer'" in OFFER
    branch = _result_branch()
    assert "AGENT_HEADLINE[kind]" in branch
    assert 'data-testid="offer-claude-code"' in branch and 'data-testid="offer-codex"' in branch
    assert branch.index('data-testid="offer-claude-code"') < branch.index('data-testid="offer-codex"')
    assert "lg:grid-cols-2" in branch
    # Both cards use the same card class, and each has its own h3.
    assert branch.count("className={card}") == 2
    assert '>Claude Code</h3>' in branch and '>Codex</h3>' in branch


def test_headlines_name_no_single_agent() -> None:
    block = OFFER[OFFER.index("const AGENT_HEADLINE"):OFFER.index("}", OFFER.index("const AGENT_HEADLINE"))]
    assert "your AI agent" in block
    assert "Claude Code" not in block and "Codex" not in block


def test_codex_card_links() -> None:
    branch = _result_branch()
    assert 'href={CHATGPT_LISTING} target="_blank" rel="noopener noreferrer" onClick={() => trackListing(CHATGPT_LISTING)}' in branch
    assert "href={rp('/rebrand/codex')}" in branch


def test_claude_code_hero_offer_has_no_openai_link() -> None:
    rest = OFFER.replace(_result_branch(), "")
    cc = rest[rest.index('aria-label="Next step: AgentAvow in Claude Code"'):]
    assert "CHATGPT_LISTING" not in cc


def test_no_partnership_wording() -> None:
    low = OFFER.lower()
    for banned in ("partner", "endorse", "official openai"):
        assert banned not in low
