"""One rule for how every surface shows the adoption score.

The adoption score (``src/scanner/adoption.py``) sets ``insufficient_data`` when too few
usage signals back it (one axis, say GitHub stars alone). Every surface (the report page
and its structured data, the public API, the hosted MCP answer and its card, the badges
and the plugin) then shows the number with the same plain note, never "not measured":

    Adoption 41/100 (29 GitHub stars), not enough usage data yet

and no adoption level word ("Established", "Rising" ...). A Do not connect answer never
shows a level word either: a word like "Established" beside it reads as reassurance.

The site's TypeScript side (``web/src/rebrand/components/TrustMark.tsx`` ``adoptionWord``
and ``web/src/rebrand/pages/Check.tsx``) and the MCP card (``src/bridges/mcp_app_view.py``)
follow the same rule; ``tests/test_adoption_display.py`` keeps them in step.
"""

from __future__ import annotations

# The note, word for word, on every surface.
THIN_DATA_NOTE = "not enough usage data yet"
# The same note where a card has room for a few words only (badge cards, the MCP card).
THIN_DATA_SHORT = "not enough data yet"

# The public API's ``note`` field on an adoption answer with insufficient_data.
THIN_DATA_SENTENCE = (
    "Not enough usage data yet: this adoption score rests on too few usage signals, so "
    "read it as a first look. It is a separate score from safety."
)


def show_adoption_level(*, insufficient: bool = False, decision: str | None = None) -> bool:
    """True when a surface may show an adoption level word next to the score."""
    return not insufficient and decision != "do_not_connect"
