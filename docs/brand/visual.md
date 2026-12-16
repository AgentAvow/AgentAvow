# Visual rules

Brand v1, 2026-12-15. Part of [docs/brand](README.md).

One palette, one type scale, lots of space. The source of truth in code is
`web/src/index.css`; emails, badges, the widget and the app tile move to it. The tier
colors live in `src/trust_tiers.py` and its twin `web/src/components/trust/gradeSystem.ts`.

## Logo

One mark: a check inside a ring. The ring carries the brand gradient, the check stays
teal, and the name sits beside it in Geist 800.

- Clear space: half the mark's height on every side.
- Smallest: a 16px mark; the logo with its name at least 96px wide. At 24px and under,
  use the small mark (no inner ring).
- App and plugin tile: the mark on #0A0F0F, not navy.
- One-color version for print, embossing and badges that are not Safe to connect.
- Don't stretch it, put it in an answer color, recolor the check, set it on a busy
  background, use a gradient name or gradient check, or use the old network-node mark.

## Color

### Base palette (dark)

| Token | Value |
|---|---|
| Background / surface / raised / hover | #0A0F0F / #111B1B / #162222 / #1E2E2E |
| Border / strong border | #2A4040 / #4F7373 |
| Text / muted | #CDD6F4 / #9399B2 |
| Teal (primary / dark / on-dark text) | #0D9488 / #0F766E / #2DD4BF |
| Brand gradient (the mark, adoption, the Certified rosette) | #2DD4BF → #E879F9 |

Light mode (artifacts, widget, badges): background #F8FAFC, surface #FFFFFF, text
#1E293B, muted #64748B, teal #0F766E.

### The three answers

| Answer | On dark | On light |
|---|---|---|
| Safe to connect | #22C55E | #15803D |
| Review before you connect | #F59E0B | #B45309 |
| Do not connect | #EF4444 | #B91C1C |

Green, amber and red text, pills and edges mean the answers, and only the answers. The
pastel answer colors and the navy darks are retired. "Not checked yet" and
"Checking…" use the muted gray, never an answer color.

### The six tier colors (trust bars only)

The live ramp, locked 2026-12-15. Same values as `src/trust_tiers.py` and
`gradeSystem.ts`.

| Tier | On dark | On light |
|---|---|---|
| Verified | #16A34A | #166534 |
| Trusted | #22C55E | #15803D |
| Standard | #5BBF3A | #3F7D1F |
| Minimal | #F59E0B | #B45309 |
| Restricted | #F97316 | #C2410C |
| Blocked | #EF4444 | #B91C1C |

Tier colors may share a hue with an answer color (Trusted, Minimal and Blocked do).
They appear only on trust bars; the answer color comes only from the answer. So a
Review before you connect answer can sit beside a green bar, and that is correct. The
tier names are internal: the word under the trust number is never "Blocked" (below 11
the bars show color only), and on cards the tier word shows only from Standard up.

### Section hues

Each section takes one hue for its eyebrow, its key words, its link and its top
hairline, cycling down the page: teal #2DD4BF · violet #A78BFA · sky #38BDF8 · fuchsia
#E879F9. Body text, numbers and buttons stay as they are. Never green, amber or red
as a section hue.

### Where the gradient goes

The teal-to-fuchsia gradient is for the mark, the adoption gauge and the Certified
rosette. Gradient key words appear only in named special places (the Trust Index
headline, and on Certified, Principles, Verify and the /watch band). Never on everyday
headlines, an answer or a button. Never a rainbow or full-spectrum gradient: red and
yellow read as Review before you connect and Do not connect. The colored highlight
that sweeps behind a key word (from the "check runs" motion) is an approved treatment.

## Type

Geist on every surface that can load it (the site self-hosts
`/fonts/Geist-Variable.woff2`). Email uses the system font; the classic shields-style
badge uses Verdana so it lines up with other badges.

| Role | Size | Weight |
|---|---|---|
| Hero H1 | clamp(44px, 7.4vw, 88px), line-height .98, −0.045em | 800 |
| H2 | clamp(34px, 4.6vw, 48px), line-height 1.04, −0.035em | 700 |
| H3 | 22px, line-height 1.25, −0.015em | 600 |
| Lede | 20px, line-height 1.5, muted, 58 characters a line at most | 400 |
| Body | 17px, line-height 1.6 (16px floor on phones) | 400 |
| Eyebrow and labels | 12px mono, uppercase, +0.12em, in the section's hue | 600 |

Sans: Geist, system-ui, -apple-system, "Segoe UI", sans-serif. Mono: ui-monospace,
SFMono-Regular, Menlo, Consolas, monospace.

## Spacing, corners and layout

- A 4px base: 4, 8, 12, 16, 24, 32, 48, 64, 96, 128. Sections get 96–128px of vertical
  space on desktop and 64px on phones.
- Corners: 4 for tags and segments, 10 for small tiles, 16 for cards and inputs, 20 for
  the answer card, fully round for buttons, chips and the Check box.
- Content width 1080px; text columns no wider than 640px.
- Hero: a big headline beside a live answer card. On landing pages the hero shows a
  short list of real answers (two Safe to connect, one Review before you connect, one
  Do not connect with its remedy); a red Do not connect never leads a hero on its own.
- Landing pages (Home, /claude-code, /codex, /chatgpt, /for-agents, /stores,
  /mcp-server-security): 4–6 sections, then one closing call-to-action band. Each
  section has a headline, 40 words of copy at most, one visual and one button at most.
  Text left with the visual right, then the reverse. No walls of text: past three
  lines, split it or cut it.
- Working pages (Check, the tool report, Browse, My tools, Watch, docs) keep every live
  feature, in their own layout. Login, Settings and the email-link pages are one card
  or one form.
- The Check box sits near the top of every page and is never behind a sign-up.

## Components

Use the shipped components in `web/src/rebrand/components/TrustMark.tsx` and
`PageBits.tsx`. Never redraw them by hand.

### The answer card

The signature object: the answer first, in its color, with its icon and the reason;
both scores underneath at equal weight; then the next step. Badges, the widget, emails
and ads are crops of this card.

Answer icons: one set on the site and badges, ✓ ! ✕ cut out of a filled circle in the
answer color. The plugin keeps ✅ ⚠️ ⛔ in the terminal.

### Trust bars and the adoption gauge, in every view

The trust bars and the adoption gauge always travel as a matched pair: same frame,
same height, same baseline, side by side.

- **Trust bars:** 10 rising bars at large and medium sizes, 6 at small. Lit bars =
  score ÷ 10 (or score × 6 ÷ 100 at small), rounded, in the tier color. Unlit bars take
  the divider color. Never in an answer color, and never shown instead of the answer.
- **Adoption gauge:** a gradient arc with a solid teal needle, score first, then the
  count ("59/100 · 697.6M downloads/wk"). Never a safety color.
- **Numbers:** both in the text color at the same size. The tier word under the trust
  number carries the tier color; the level word under adoption carries the gradient.
- In answer rows on phones both scores go on one line under the reason
  ("Trust 93 · Adoption 46").

### The Certified rosette

Earned when all six checks pass, the answer is Safe to connect and the trust score is
81 or more. The rosette, its outline ring, its ribbon and the trust score inside take
the brand gradient, teal to fuchsia (#2DD4BF → #E879F9; light #0F766E → #A21CAF).

- It replaces the trust bars, once, wherever the tool appears: the README badge, the
  store widget, lists and Browse rows, cards, tool pages, emails. The CERTIFIED ribbon
  shows at card size; lists use the small rosette. Adoption stays as it is.
- Never a check mark or a "Certified" chip beside the answer, never instead of the
  answer, never shown twice, and never next to Review before you connect or Do not
  connect.
- We celebrate Certified tools: emails and the monthly digest call them out.
- Never a rainbow or full-spectrum rosette.

### Buttons (capsule)

- One primary per section: a solid #2DD4BF capsule with a #06231f label (8.9:1) and an
  arrow; hover #5EEAD4, pressed #14B8A6. Light mode: #0F766E with a white label.
- Secondary: an outlined capsule with a #4A6B6B edge. Links are teal text.
- Sizes 44, 40 and 32px; the 40 and 32px buttons keep a 44px hit area.
- Focus: a two-tone ring (2px #0A0F0F, then 2px #CDD6F4).
- Never three buttons in a row, never an answer color or a gradient on a button.
- Store buttons are equal-weight outlines, Claude first.

### Install section

Two matching groups: Claude (Claude Code and Add to Claude), then ChatGPT (Add to
ChatGPT and Codex). ChatGPT leads only on a page about ChatGPT. Text, not logos.

## Background art

One artwork leads each page, behind the hero, and never competes with the answer.

- One per page in the hero. A landing page may show a second lower down only on the
  opposite side, and never two on one screen.
- Placed left or right of the hero (mirrored on the left, under a light shield so the
  text stays readable). Centered only on Certified.
- Every art layer moves only by parallax: it drifts about 20% slower than the page and
  fades out past the next section edge. No slow bounce or breathe loops on any art.
- The hero face with its network pulse appears on Home only. Every other page has its
  own art. The Wave keeps its animated dots, at most one per page.
- Working pages keep art to the hero or a slim header, never behind a list, a form or
  a report.
- Watermark: at most one per page, at alternating edges from page to page, 4.5–6%
  opacity, in the section's hue. Never an answer color, never on a screen with the
  hero face.
- No blur effects, glow orbs or other heavy effects; no `backdrop-filter` on anything
  that stays on screen.

| Art | Where |
|---|---|
| The face, with the network pulse | Home (hero) |
| Threshold | /claude-code, /codex, /mcp-server-security, /preflight (hero); Home section 2 |
| Ocean of dots / Wave | /certified (hero, centered); Home section 5 |
| Iris | /check and the tool report (hero), /chatgpt, /skills-security, 404 |
| Constellation | /get, /for-agents, /companies (hero); /browse (slim header only) |
| Seal | /verify, Trust Index, /principles (hero); /how-it-works #verify; /stores section 3 |
| Roots | /how-it-works (hero, left, mirrored) |
| Fingerprint | /makers (hero), sign-in (faint, behind the form), maker pages |
| Bridge | /stores (hero) |
| Heartbeat | The Safety report (hero); /get section 2; maker history |
| None | /watch, FAQ, API, account pages, docs, legal |

## Motion

Motion shows what a check does, then stops.

- CSS only: animate transform and opacity. No blur, no script loops; never animate
  width, top, border-color or filter.
- Each motion plays once when it scrolls into view (the hero on load).
- Reduced motion shows the finished state, and the art holds still.
- At most one always-running effect per screen, paused off screen: the hero face, the
  seal rim on Verify or the Certified field. Never two, and never beside the hero face.
- Answer colors move only with answers. Trust bars fill in their tier color.
- Entrance animations go on landing and proof sections, never on working sections
  (lists, forms, reports, reference tables) unless the owner asks.
- On phones entrances rise 10px over 0.4s, no sideways arrivals, stagger capped at four
  steps.
- The README badge SVG is static: no animation plays when a README loads.
- A scanning animation shows real progress from the API, not a timer.

Approved motions and where they go:

| Motion | Where |
|---|---|
| The check runs (a colored highlight scans the files) | /check loading state, /how-it-works, Home |
| The two scores arrive | Tool report header, /browse rows, Home cards |
| The seal signs itself | /verify, /how-it-works "Sign" |
| One node earns the rosette (wave version) | /certified hero, the Certified section on Home |
| Sections arrive, words light up | /how-it-works, the Safety report, Trust Index, long docs |
| "Checking…", then the answer | /check result, Home hero card |
| A new release changes the answer | /watch and the Watching tab, /how-it-works "Watch", tool report history |
| The badge builds itself | /makers#badge, badge docs |
| A list sorts into the three answers | /browse filters, My tools |
| Signed, check it yourself | /verify, "check it yourself" links |
| Quiet when it's safe, it asks when it's not | Install section, /claude-code, /how-it-works |

## Accessibility

WCAG 2.2 AA on every page, badge, widget and email.

- Contrast: body text at least 4.5:1, large text and UI edges at least 3:1. Text
  #CDD6F4 is 13.3:1 on #0A0F0F, muted #9399B2 is 6.8:1. On light grounds, answers and
  tiers use their deeper set (all 5:1 or more on white).
- Never color alone: an answer always has its phrase and icon, trust bars always have
  the number, Certified always has the score inside the rosette.
- Focus: the two-tone ring on everything you can tab to, never removed, never hidden
  under a sticky header.
- Tap targets 44px or more, chips, filters and tabs included.
- Keyboard: the Check box submits on Enter; filters, tabs and menus work with Tab and
  the arrow keys; a skip link comes first on every page.
- Screen readers: badges and widgets carry one label that reads in full, for example
  "AgentAvow: Review before you connect, trust 61/100, adoption 22/100 (3.1k GitHub
  stars)". Bars and the gauge are images with their number in the label.

## Share images

- **Per-tool (og:image):** 1200×630 PNG on #0A0F0F, under 300 KB, cached an hour at
  most. Top left the mark and name, then the tool's kind and name in mono
  ("npm · zod"). The full answer phrase in its color with its icon (about 72px, 800),
  one reason line (32px, text color), both scores (or the rosette for Certified), and
  "Checked [date] · signed" in muted text. Keep 60px clear on every side.
  og:title "Is [tool] safe to connect? [Answer]"; og:description the reason, then
  "Trust NN/100 · adoption NN/100". Not checked yet: use the site image, never a blank
  answer.
- **Landing pages:** one fixed image each, the page's H1 and the three answers, same
  canvas.
- **Site:** "Is this tool safe to connect?" and the three answers, 1200×630 on #0A0F0F.

## Emails

- The site's teal-black shell, 600px wide, tables and inline styles, system font, logo
  as a PNG.
- A 4px top edge in the answer color (the brand gradient for Certified).
- Subject 60 characters or less, with the answer in it.
- One teal capsule button (with a VML roundrect for classic Outlook); the answer color
  stays on the top edge and the headline, not the button.
- Both scores and one reason line; the rosette PNG in place of the trust bars for
  Certified tools.

## Ads

- Canvases 1080×1350, 1080×1080, 1200×628, 1200×1200.
- Two or three short lines: a gray kicker, the answer phrase large in its color, white
  "Trust NN/100". No logo, no screenshots, no paragraphs. Check it at feed size.
