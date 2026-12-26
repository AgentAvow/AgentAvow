"""Text quoted from a checked tool, as one line of plain text (a copy of ``plain_text`` in
the MIT ``agentavow-gates`` package; the hosted connector applies the same rules)."""
from __future__ import annotations

import re
import unicodedata

# Markdown marks and characters that show as nothing go, in this order.
_MARKS = (
    (re.compile(  # <https://...>, <me@host>, comments, the HTML tags Markdown lets through
        r"(?<!<)<+(?=[a-z][a-z0-9+.-]{1,31}:|[\w.+-]{1,64}@|/?[a-z][a-z0-9-]*\s+[\w:-]+\s*="
        r"|/?(?:a|b|blockquote|br|em|h[1-6]|hr|i|img|li|ol|p|strong|table|td|th|tr|u|ul)\s*/?>"
        r"|!--)", re.IGNORECASE), ""),
    (re.compile(r"(`|~)\1{2,}"), r"\1"),
    (re.compile(r"(?<![^\W_])(?<![/*])\*{2,}(?=[^\s*/])([^*]+)(?<=[^\s*/])\*{2,}"
                r"(?![^\W_])(?![/*])"), r"\1"),
    (re.compile(r"(?<!\w)__(?=[^\s_])([^\s_]*\s[^_]*)(?<=[^\s_])__(?!\w)"), r"\1"),
    (re.compile(r"\](?=\()"), "] "),
    (re.compile(r"^(?:(?:#{1,6}|>+|[-*+|]|\d{1,9}[.)])\s+)+"), ""),
)
_UNSEEN = frozenset(map(chr, (0x034F, 0x115F, 0x1160, 0x2800, 0x3164, 0xFFA0,
                              *range(0xFE00, 0xFE0F), *range(0xE0100, 0xE01F0))))


def plain_text(value: object, limit: int = 400) -> str:
    """``value`` as one line of plain text of at most ``limit`` characters. Ordinary text
    comes back unchanged."""
    s = str(value if value is not None else "")[:4 * limit + 200]
    s = " ".join("".join(ch for ch in " ".join(s.split()) if ch not in _UNSEEN
                         and unicodedata.category(ch)[0] != "C").split())
    for _ in range(5):  # taking one mark away can bring two parts of another together
        before = s
        for mark, instead in _MARKS:
            s = mark.sub(instead, s)
        if s == before:
            break
    return s if len(s) <= limit else s[:limit - 1].rstrip() + "…"


def plain_values(value: object, limit: int = 400) -> object:
    """``value`` with every string in it made plain; keys and other values stay."""
    if isinstance(value, str):
        return plain_text(value, limit)
    if isinstance(value, dict):
        return {k: plain_values(v, limit) for k, v in value.items()}
    if isinstance(value, list):
        return [plain_values(v, limit) for v in value]
    return value
