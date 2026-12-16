# Widgets and badges

Brand v1, 2026-12-15. Part of [docs/brand](README.md).

Every AgentAvow widget is a crop of the answer card. Where there's room it carries the
trust score and the adoption score side by side. Where there isn't, it links to a page
that shows the full answer.

## Three things stay true at every size

1. **The answer leads.** Safe to connect, Review before you connect or Do not connect,
   in full, in its color, with its icon. Only the smallest size (the Mark) moves the
   phrase into its label and tooltip.
2. **Two scores travel together.** Trust and adoption side by side, same size, same
   baseline. A score never appears without its answer. On a Certified tool the
   rosette, with the trust score inside, takes the trust bars' place.
3. **Live, linked, unaltered.** Each widget is drawn from the signed result, links to
   the full report and keeps our colors and wording. A tool without an answer shows
   "Not checked yet" in gray. It is never hidden.

## The six sizes

| Size | Use it for | Smallest | Answer | Trust + adoption | Reason | Signed + date | Mark | Link |
|---|---|---|---|---|---|---|---|---|
| Card | Tool pages, sidebars, install pages | 280px wide | Full phrase | Bars + gauge, with numbers | Always | Yes, with Verify offline | Yes | Yes |
| Row | List views with a column to spare | 320px wide | Full phrase | Mini bars + mini gauge | From 480px | In the report | Yes | Yes |
| Tile | Square grid cards, dashboards | 128 × 128px | Full phrase, may wrap | Mini bars + mini gauge | From 184px | In the report | Yes | Yes |
| Pill | Inline in text, headers, next to Install | 28px tall | Full phrase | Mini bars + mini gauge | Never | In the report | Yes | Yes |
| Mark | Dense lists, search results, tables | 46 × 46px | Label and tooltip only | Stacked mini bars + mini gauge, with numbers | Never | Tooltip date | Tooltip; the list header names AgentAvow | Yes |
| README badge | READMEs, docs, anywhere scripts can't run | 20px tall | Full phrase | Mini bars + mini gauge | Never | In the report | Yes | Wrap it in the link |

| Size | Smallest | Default | Largest | Clear space | Tap target |
|---|---|---|---|---|---|
| Card | 280px wide | 310px | 360px | 16px | Report and Verify offline links, 24px+ |
| Row | 320px wide | Fills the list | Fills the list | 8px above and below | 44px row |
| Tile | 128 × 128px | 144px | 240px | 12px | The whole tile |
| Pill | 28px tall | 30px | 384px wide | A quarter of its height | The whole pill |
| Mark | 46 × 46px | 46px | 56px | 4px | The whole square |
| README badge | 20px tall | 20px | 384px wide | Normal badge spacing | The linked image |

Each size has five states: Safe to connect, Certified, Review before you connect, Do
not connect and Not checked yet, on dark and on light.

### Card

Required: tool name and source; the answer phrase with its icon, in its color; the
reason; trust bars and score (or the rosette); the adoption gauge, score and count;
the signed date and Verify offline; "by AgentAvow", linking to the report. Not checked
yet: the tool name, the gray state and a link to check it. No scores.

### Row

Required: the answer phrase with icon; mini trust bars and score (or the small rosette
with CERTIFIED); mini adoption gauge and score; the AgentAvow mark, linking to the
report. The reason shows once the row is 480px wide. At least 44px tall. On narrow
screens it wraps; it never shortens the phrase.

### Tile

Required: the answer icon and the full phrase (may wrap to two lines); mini trust bars
and score (or the small rosette); mini adoption gauge and score; the AgentAvow mark.
The whole tile links to the report and stays square.

### Pill

Required: the answer phrase with icon; mini trust bars and score (or the small
rosette); mini adoption gauge and score; the AgentAvow mark. Never a reason, a
shortened phrase or a dropped score. If it doesn't fit, use the Mark there and the
Card on the tool's page.

### Mark

Mini trust bars and score stacked over the mini adoption gauge and score; an
accessible name with the full phrase and both scores; a tooltip on hover and focus
(phrase, both scores, date, "by AgentAvow"); a link to the report. Use it only in a
list whose header says "AgentAvow", and only when the tool's own page shows the Card
or the Row. Certified: the trust score inside a gradient ring. Not checked yet: a
dashed gray ring, no scores.

### README badge

- Served as an SVG we redraw on every request, so it stays current. **The SVG is
  static: no animation.**
- **The AgentAvow mark is always shown; the AgentAvow name is opt-in.** The hover
  title and alt text always start "AgentAvow:".
- Required: the answer phrase with icon, in its color; trust bars and score (or the
  rosette); the adoption gauge and score; wrapped in a link to the report.
- 20px tall, so it lines up with other README badges. Aim for 340px wide or less;
  never past 384px, for every style.
- If a badge runs long: drop the adoption unit, then round the count, then drop the
  count. Never drop the answer, either score, "partial", or the bar (or the rosette in
  its place). The hover title keeps the full count.
- URL options: `?style=compact|classic&theme=dark|light|auto`. The README snippet
  offers a `<picture>` pair so the badge follows GitHub's theme.
- The classic shields-style badge uses Verdana and darker fills so white words stay
  readable.
- No short labels: the badge widens to fit the full phrase. No logos of other
  companies on badges.

## Placement rules

### For stores and registries

- **Compact in the list, whole on the page.** If a list view shows only the Mark or
  the Pill, or no answer at all, the tool's own page must show the Card or the Row,
  above the Install or Connect button.
- **Same answer, same version.** The list and the tool page show the answer for the
  version you're offering. If the version changes, both update.
- **Every tool, or none.** If you show AgentAvow answers, show them on every tool in
  that list, with "Not checked yet" where there isn't one. Never show only the Safe to
  connect ones, and never hide Do not connect.
- **Name the source once in a Mark list.** The column header or legend says
  "AgentAvow", so the icon isn't mistaken for the store's own approval.
- **Close to the decision.** Put the answer beside the button that installs or
  connects, not in a footer or behind a tab.

### For everyone, makers included

- **Never a score without its answer.** In the Mark it's in the label and tooltip.
- **Keep it live.** Embed the widget or the served badge. No screenshots or copies.
  Results refresh at least hourly, and each answer is signed per version.
- **Keep the link.** Every size links to the full report, where anyone can verify the
  signature offline.
- **Don't redraw, recolor or crop.** Light, dark and auto are the only themes.
- **Show the state, don't hide it.** "Not checked yet" is gray, never an answer color,
  and never reads as a warning.

## What we don't offer, on purpose

- Custom colors. Light, dark and auto only.
- A floating corner badge. An answer is about one tool; a site-wide seal would read as
  a verdict on the store.
- Score-only or "safe only" versions. A number alone hides the answer, and a widget
  that only appears when the answer is good misleads.
- Carousels and review walls. There is one signed answer per version.

## Accessibility and freshness

- Every size but the Mark writes the phrase beside an icon with its own shape
  (✓ ! ✕). The Mark puts the phrase in its label and tooltip.
- Every size carries a label such as "AgentAvow: Review before you connect, trust score
  61, adoption score 22". Bars, gauge and rosette are labeled images.
- Each widget is one link, reachable by Tab, with a visible focus ring. The Mark's
  tooltip opens on focus as well as hover.
- The bars and gauge fill once when they scroll into view; with reduced motion they're
  drawn complete. (The README badge never animates.)
- Auto follows the reader's system setting. On light grounds answers and tiers switch
  to their deeper shades (see [visual.md](visual.md)).
- Widgets draw from the latest signed result, cached an hour at most. The Card and the
  Mark's tooltip show the date it was signed. If AgentAvow can't be reached, the widget
  shows a link to the report, never an old answer.
- On phones a widget row is one tap target that opens the report. Badges are shown at
  their real size and never wrap; they scale down as a whole if needed.

## Snippets

One script per page, one tag per tool. Choose the size with `data-style` (card, row,
tile, pill, mark) and the theme with `data-theme` (auto, light or dark). The tool is
`npm/name`, `pypi/name` or `owner/repo`. Today `widget.js` draws the Card; the other
sizes ship with the widget update that follows these rules.
