# Mobile patterns

Brand v1, 2026-12-15. Part of [docs/brand](README.md).

Phones matter as much as desktops: every page must work well at 360, 390 and 430px.
These rules apply on every page at 760px and under.

## Every page

- No page scrolls sideways.
- Every standalone link and button is 44px or more. Body text 16px or more. Form
  fields 16px (no zoom on focus).
- Every hero shows its H1, one line and its main action without scrolling (at
  390×844).
- Background art is smaller and fainter, fades out before the body copy, and moves
  half as far by parallax. Reduced motion holds it still.
- Entrances rise 10px over 0.4s, no sideways arrivals, stagger capped at four steps.

## One phone rule per recurring element

| Element | The phone solution |
|---|---|
| Nav and menu | Logo, the page's one header button, and a 44px menu button on the right; the links open in a sheet under a 56px header (Escape and an outside tap close it). Landing pages from ads keep a slim header. The header is not sticky. |
| Hero with the Check box | H1, one line, then the box full width with the Check button inside it. The box is 16px, opens the URL keyboard, has no autocorrect or capitals, and shows Go on the return key. All of it above the fold at 390×844. |
| Tables | Reference tables scroll inside their own box with a fade on the right edge and a small "Swipe the table" label. Comparison and data tables of three columns or fewer become stacked cards (label above value). The page itself never scrolls sideways. |
| Tool report header and findings | Banner, the tool line, the H1, then the answer card full width with the two scores side by side inside it. Each finding is a card: severity and file:line on one line, the finding in 16px, the fix under it. The jump bar is a swipe row with a fade. |
| Browse rows and filters | Each row: the answer and reason full width, the name under it, trust bars and adoption dial on the right in a fixed 92px column so they never clip. Search is full width; kinds are a swipe row; the other filters sit behind one Filters button that opens a sheet. |
| Trust bars and scores | Never smaller than 5px bars in a 50px box; the number stays beside them. In answer rows both scores go on one line under the reason ("Trust 93 · Adoption 46") so the answer gets the full width. |
| Widgets and badges | Shown at their real size, never restyled by the page. A badge never wraps; it scales down as a whole if needed. A widget row is one tap target that opens the report. |
| Code blocks and install commands | Wrap long lines (no sideways scroll) at 13px mono, with a 44px Copy button. On phones the plugin commands are not the action: the primary is "Email me the two lines", and the commands stay one tap away. |
| Store buttons | Add to Claude and Add to ChatGPT as two equal halves of one row, Claude first, always under the one primary button (a page about ChatGPT leads with ChatGPT). |
| Sticky install bar | Install pages only: one full-width primary in a slim bar fixed to the bottom, shown after the hero's button scrolls away and hidden over the closing band. Solid background (no blur), safe-area padding, the page padded so it covers nothing. |
| Forms | Fields full width, 44px or taller, 16px text; the right input type (email, url) with autocomplete; labels above fields; one primary button, full width. |
| Footer | Columns stack into two-column link lists with 44px rows; social icons get 44px boxes; the tagline comes last. |
| Background art | Smaller and fainter, faded out before the body copy, parallax half as far, held still with reduced motion. The face is on Home only. The Wave keeps its swell (every other dot moves on phones, a little slower). |
| Entrances | Rise 10px over 0.4s, no sideways arrivals, stagger capped at four steps; reduced motion shows the page finished. |
| Notched phones | `viewport-fit=cover`; every fixed or sticky bar pads itself with the safe-area insets. |
| Tabs in account pages | Section tabs scroll inside their own row; long package names wrap; pills are 44px. |

Inline links inside sentences and legal-page footers may stay at text size, as the
WCAG inline exception allows.
