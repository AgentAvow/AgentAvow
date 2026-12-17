# AgentAvow brand rules

**Version v1, locked 2026-12-15.** These pages override anything older: earlier
design notes, `docs/design-system-rules.md`, the files under `docs/rebrand/`, old
mockups and old copy on the site. When a page in this repo and these rules disagree,
these rules win. Fix the other page in the same PR.

Every word and pixel AgentAvow ships follows these rules: the site, the plugins,
emails, store and package listings, the hosted MCP server's text, badges, the widget,
ads, posts and docs. People and agents read them before any copy or design work.

| Page | What it covers |
|---|---|
| [voice-and-words.md](voice-and-words.md) | The tagline and lede, the three answers, the Do not connect line, the two scores, words to use and avoid, the no-AI-slop checklist, how we talk about security, error and empty-state copy, other companies' names and logos |
| [visual.md](visual.md) | Colors (answers, the six tier colors, section hues), type, spacing, buttons, the Certified rosette, trust bars and the adoption gauge, background art, motion, accessibility, share images, emails |
| [widgets-and-badges.md](widgets-and-badges.md) | The six widget sizes, what each must show, placement rules, the README badge |
| [mobile-patterns.md](mobile-patterns.md) | One phone rule per recurring element |
| [decisions-2026-12-15.md](decisions-2026-12-15.md) | The decided list, in short |

## Tagline, mission and lede

- **Tagline (one, everywhere):** Trust for the tools your agents connect to.
- **Mission:** Make trust in AI tools something anyone can check, and anyone can earn.
- **Lede (locked, word for word):** AgentAvow checks MCP servers, packages and skills
  before your AI agent connects to them. You get a clear answer (Safe to connect,
  Review before you connect or Do not connect), the reason, and two scores: trust and
  adoption.

## Principles every surface keeps

1. No one can pay for a better score. Payment never changes a score, an answer, or how
   fast a tool is checked.
2. Anyone can check it without us. Every answer is signed, per version, and verifiable
   offline.
3. Every answer has its reason, and we say what we don't check. When we're not sure,
   the answer is Review before you connect.
4. Every maker gets a fair path: see why, fix it, dispute it, get re-checked. Findings
   describe code, never people.
5. Adoption has to be earned. Public sources, checked for gaming. We never buy or
   reward stars or installs.

## How agents use these rules

- Load the `agentavow-brand` skill (`.claude/skills/agentavow-brand/SKILL.md`) before
  writing site copy, listings, emails, posts, docs or UI.
- Run every draft through the no-AI-slop checklist in
  [voice-and-words.md](voice-and-words.md).
- CI runs `scripts/ci/brand_copy_lint.py` on the site's pages, the public docs and
  `llms.txt`. Existing hits are a warning; a new banned word in a changed file fails
  the PR. See the script's header for how to allow a real exception.
- Use the shipped components (`web/src/rebrand/components/TrustMark.tsx`,
  `PageBits.tsx`). Never redraw the answer, the bars, the gauge or the rosette by hand.

## Changing these rules

The owner approves any change to these pages. Bump the version at the top of this
file and add a line to the decisions page.
