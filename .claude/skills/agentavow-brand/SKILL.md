---
name: agentavow-brand
description: Apply AgentAvow's locked brand rules (docs/brand, v1, 15 Dec 2026) to anything user-facing. Use before writing or editing site copy, UI, page layouts, store or package listings, plugin text, emails, posts, ads, docs, badges or the widget, and when reviewing such a change.
---

AgentAvow's brand rules live in `docs/brand/`. They override older pages, mockups and
copy. Follow them for anything a person outside the company will read or see.

## Before you write or design

Read the pages that apply, in full:

- `docs/brand/README.md`: the index, tagline, mission, lede and principles.
- `docs/brand/voice-and-words.md`: the three answers, the Do not connect line, the two
  scores, words to use and avoid, the no-AI-slop checklist, security talk, error and
  empty-state copy, other companies' names, surface limits.
- `docs/brand/visual.md`: colors, type, buttons, the Certified rosette, trust bars,
  background art, motion, accessibility, share images, emails, ads.
- `docs/brand/widgets-and-badges.md`: the six widget sizes and the README badge.
- `docs/brand/mobile-patterns.md`: phone rules (every page must work on phones).
- `docs/brand/decisions-2026-12-15.md`: the decided list.

For UI, use the shipped components (`web/src/rebrand/components/TrustMark.tsx`,
`PageBits.tsx`) instead of drawing answers, bars, gauges or rosettes by hand.

## Checks every draft must pass

1. The answer phrase is exact and in full: Safe to connect, Review before you connect,
   Do not connect. No "Safe" alone, "Don't connect", "Blocked" or "Caution".
2. Both scores are named: trust score and adoption score (adoption as score, then
   count). No letter grade, no single score.
3. "Check", not "grade". "Verify offline", not "recompute". No "reputation",
   "rainbow", "bulletproof", "builders", "publishers" or "creators".
4. The Do not connect line, where the plugin's behavior is described: "On Do not
   connect, Claude Code asks before you install it, and stops calls to a server that's
   already connected, unless you allow that server."
5. Certified is the rosette in place of the trust bars, never a chip beside the answer.
6. No competitor names, brand analogies, internal numbers, pricing or bypass details.
7. Product names as their makers write them; text, not logos.

## Then run the slop pass

Run the `no-ai-slop` skill on the draft, then the checklist in
`docs/brand/voice-and-words.md` (hype words, throat-clearing, "not just X but Y",
groups of three, stacked em dashes, intensifiers, fake questions, hedging, emoji
bullets). Fix what it finds, keeping the meaning.

## Before you open the PR

Run `python3 scripts/ci/brand_copy_lint.py --changed` (CI runs it too). A new hit in a
file you changed fails CI. If a hit is a real exception (a quote, an API field name),
add it to `scripts/ci/brand_copy_allowlist.txt` with a reason, or mark the line with
`brand-lint: allow`.

Anything new, anything that spends money and anything that makes a promise goes to the
owner first (new pages as a mockup). Copy fixes inside an approved page ship on review
and green CI.
