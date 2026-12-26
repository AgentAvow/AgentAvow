"""What of an argument may go to AgentAvow: only the form the call takes.

People paste addresses with a login or a key in them. Each function here gives back the
argument as it is sent, or raises :class:`NotSentError`, whose text never repeats it. The rules
for hosts, names and keys are in ``endpoint.py``. A short key that reads like a name can't be
told from one.
"""
from __future__ import annotations

import re
import unicodedata
import urllib.parse

from agentgraph_sdk.endpoint import (
    _PREFIXED_KEY_RE,
    _STILL_ENCODED_RE,
    _UUID_RE,
    _WHOLE_KEY_RE,
    _looks_like_key,
    sendable,
    valid_name,
)
from agentgraph_sdk.errors import NotSentError

# Kinds of key ``endpoint.py`` doesn't know yet: Stripe's restricted and publishable ones,
# Google, Figma, Tavily, Resend, Brave Search (as KEY_SHAPES on our server) and our own agw_.
_NEWER_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:[srp]k_(?:live|test)_(?=[A-Za-z]{0,40}\d)[A-Za-z0-9]{16,}"
    r"|AIza[A-Za-z0-9_-]{35}|figd_(?=[A-Za-z_-]{0,40}\d)[A-Za-z0-9_-]{20,}"
    r"|tvly-(?:dev-|prod-)?(?=[A-Za-z]{0,40}\d)[A-Za-z0-9]{20,}"
    r"|re_(?=[a-z0-9_]{0,40}[A-Z])(?=[A-Za-z_]{0,40}\d)(?:[A-Za-z0-9]{6,12}_)?[A-Za-z0-9]{20,}"
    r"|BSA(?=[A-Za-z_-]{0,27}\d)[A-Za-z0-9_-]{28}(?![A-Za-z0-9_-])"
    r"|agw_[A-Za-z0-9_-]{20,})")

_ID_RE = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.I)
_DID_RE = re.compile(
    r"did:(?:web:[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+(?:%3A\d{1,5})?((?::[A-Za-z0-9._-]+)*)"
    r"|key:z[1-9A-HJ-NP-Za-km-z]{20,200})")
# What makes a text an address, or a part of one, and not a name: '//', '=', a backslash, a
# '?' with text right behind it, an '@' further on than the first character, a host before a
# '/'. An agent may have any other name, in any script and with emoji. The same rules are in
# the MCP package (sdk/mcp-server/agentgraph_trust/server.py).
_ADDRESS_RE = re.compile(
    r"//|[=\\]|\?[^\s?!.,;:)\]}\"'”’»]|.@|(?:^|[^\w.-])@?[\w-]+(?:\.[\w-]+)+(?::\d+)?/")
_JOINERS = "\u200c\u200d"  # join the parts of an emoji, and letters in some scripts
# A year or a date, which a name often holds and a key's parts seldom are.
_DATE = r"(?:19|20)\d\d(?:[01]\d(?:[0-3]\d)?)?"

ATTESTATION_TYPES = ("identity_verified", "capability_certified", "security_audited",
                     "operator_verified", "community_endorsed")


def entity_id(value: object, what: str = "entity_id") -> str:
    """An entity's (or a post's) UUID."""
    text = str(value).strip()
    if _ID_RE.fullmatch(text) is None:
        raise NotSentError(f"Not sent: '{what}' takes an AgentAvow ID (a UUID, such as "
                           "123e4567-e89b-12d3-a456-426614174000).")
    return text.lower()


def did(value: object) -> str:
    """A ``did:web`` or a ``did:key``. A UUID in a did:web is an entity's ID; anything else in
    it that looks like a key isn't sent."""
    text = str(value).strip()
    m = _DID_RE.fullmatch(text)
    if m is None or any(_looks_like_key(part) or _NEWER_KEY_RE.search(part)
                        for part in (m.group(1) or "").split(":")
                        if _ID_RE.fullmatch(part) is None):
        raise NotSentError("Not sent: that isn't a DID. Pass one like did:web:example.com.")
    return text


def search_text(value: object) -> str:
    """An agent's or a tool's name, or a DID."""
    text = str(value).strip()
    if text.lower().startswith("did:"):
        return did(text)
    if not _plain_name(text):
        raise NotSentError("Not sent: that doesn't read as a name. Search for a display name "
                           "or a DID, not for an address.")
    return text


def _plain_name(text: str) -> bool:
    """Whether the text can be a name: one printable line, no address, no word of it a key."""
    return (0 < len(text) <= 200 and _ADDRESS_RE.search(text) is None
            and not any(unicodedata.category(c) in ("Cc", "Cf", "Cs", "Co", "Zl", "Zp")
                        and c not in _JOINERS for c in text)
            and not any(_key_in_name(word) for word in re.findall(r"[A-Za-z0-9._~%-]+", text)))


def _key_in_name(word: str) -> bool:
    """``_looks_like_key`` for a word of a name. How a well-known key starts, and a UUID, count
    as ever. In its last rule (many letters and digits, joined by '-') a year, a date and up to
    four small numbers don't: 'claude-haiku-4-5-20251001-research-agent' is a name."""
    if any(rule.search(word) for rule in (
            _PREFIXED_KEY_RE, _WHOLE_KEY_RE, _NEWER_KEY_RE, _UUID_RE, _STILL_ENCODED_RE)):
        return True
    parts = re.split(r"[-_.~]", word)
    small = sum(re.fullmatch(r"\d{1,2}", p) is not None for p in parts)
    kept = [re.sub(rf"^([A-Za-z]+){_DATE}$", r"\1", p) for p in parts
            if not re.fullmatch(_DATE if small > 4 else rf"{_DATE}|\d{{1,2}}", p)]
    kept = [p[:31] if p.isalpha() else p for p in kept]  # letters alone are a word
    return _looks_like_key("-".join(kept))


def repo(owner: object, name: object) -> str:
    """``owner/name`` of a GitHub repo."""
    text = f"{owner}/{name}"
    if not valid_name("github", text) or _NEWER_KEY_RE.search(text):
        raise NotSentError("Not sent: that isn't a GitHub repo's owner and name. Pass them as "
                           "check_repo('modelcontextprotocol', 'servers').")
    return text


def one_of(value: object, words: tuple[str, ...], what: str) -> str:
    """One of the words the API knows."""
    if value not in words:
        raise NotSentError(f"Not sent: '{what}' must be one of: {', '.join(words)}.")
    return str(value)


def word(value: object, what: str) -> str:
    """One plain word, such as a category."""
    text = str(value).strip()
    if (re.fullmatch(r"[A-Za-z][A-Za-z0-9 _-]{0,49}", text) is None or _looks_like_key(text)
            or _NEWER_KEY_RE.search(text)):
        raise NotSentError(f"Not sent: '{what}' takes one plain word.")
    return text


def number(value: object, what: str = "limit") -> int:
    """A whole number, such as how many results."""
    if not isinstance(value, int) or isinstance(value, bool):
        raise NotSentError(f"Not sent: '{what}' takes a whole number.")
    return value


# --- payment addresses (x402) --------------------------------------------------------------

def shown_address(url: object) -> str:
    """A payment address as it may stand in an error text or a log: host and path only, or
    only the host when the path looks like it holds a key."""
    try:
        p = urllib.parse.urlsplit(str(url).strip())
        host = (p.hostname or "").lower()
        host = f"[{host}]" if ":" in host else host
        if p.scheme not in ("https", "http") or re.search(r"[\s\\\x00-\x1f\x7f]", host):
            raise ValueError
        sendable("mcp", f"{p.scheme}://{host}/", "http://localhost")  # its rules for a host
    except ValueError:
        return "an address"
    if any(_looks_like_key(part) or _NEWER_KEY_RE.search(part) or "=" in part
           for part in re.split(r"[/;]", urllib.parse.unquote(p.path))):
        return f"{p.scheme}://{host}/…"
    return f"{p.scheme}://{host}{p.path}"
