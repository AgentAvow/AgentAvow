"""Result pages offer Codex users a quick way in right under the Claude Code setup
(Kenne, 2026-12-03); the /claude-code hero's offer stays about Claude Code only."""

from __future__ import annotations

from pathlib import Path

OFFER = (Path(__file__).resolve().parents[1] / "web" / "src" / "rebrand" / "components"
         / "InstallOffer.tsx").read_text()


def test_codex_link_only_on_result_pages() -> None:
    assert "const codexLink = placement === 'answer_offer'" in OFFER
    # Desktop (side by side from lg) and phone (stacked) blocks are both gated on it.
    assert "lg:grid-cols-[minmax(0,1.7fr)_minmax(0,1fr)]" in OFFER
    assert OFFER.count("{codexLink && (") == 1
    assert OFFER.count("{codexLink && <div") == 1


def test_codex_link_targets() -> None:
    assert OFFER.count("href={CHATGPT_LISTING}") == 2
    assert OFFER.count('rel="noopener noreferrer" onClick={() => trackListing(CHATGPT_LISTING)}') == 2
    assert "href={rp('/rebrand/codex')}" in OFFER
    assert "Automatic checks in the Codex CLI" in OFFER
    assert "Using Codex?" in OFFER


def test_no_partnership_wording() -> None:
    low = OFFER.lower()
    for banned in ("partner", "endorse", "official openai"):
        assert banned not in low
