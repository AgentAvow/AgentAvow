"""Cut an MCP endpoint URL down to the part that is safe to send to AgentAvow.

Copied from ``public_endpoint`` in the MIT package ``agentavow-gates``
(sdk/python-gates/src/agentavow_gates/core.py in the AgentAvow repo), so this package
needs nothing from it at install time. Keep the two in step: a fix to one belongs in
the other.

People paste MCP URLs with a key in them (``?api_key=``, ``user:pass@``, a token as a
path segment). Only scheme, host and path say which server it is; the rest never
leaves this machine, and a URL whose path itself looks like a key is not sent at all.
"""
from __future__ import annotations

import re
import urllib.parse


class CredentialedURLError(ValueError):
    """An MCP endpoint whose path or host looks like a key: it is not sent."""


class UnparseableURLError(ValueError):
    """An MCP endpoint that cannot be read safely (a malformed port or IPv6 host, a
    backslash, no host). It is never sent."""


_UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
# Well-known key shapes: Stripe / OpenAI / Anthropic style sk- and sk_ (20+ characters
# after the prefix, at least one a digit, so names like sk-learn pass), Slack xox?-,
# GitHub ghp_ / gho_ / ghs_ / ghu_ / ghr_ / github_pat_, Hugging Face hf_, AWS access
# key ids, and JWTs (three base64url parts, the first a JSON object: eyJ...).
_PREFIXED_KEY_RE = re.compile(
    r"(?:^|[^A-Za-z0-9])(?:"
    r"sk[-_](?=[A-Za-z0-9_-]*\d)[A-Za-z0-9_-]{20,}"
    r"|(?:xox[abpr]-|gh[posur]_|github_pat_)[A-Za-z0-9_-]{8,}"
    r"|hf_[A-Za-z0-9]{20,}"
    r"|eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)"
    r"|AKIA[0-9A-Z]{12,}")
# A segment that names its own secret: key=..., api_key=..., token=..., secret=...
_NAMED_SECRET_RE = re.compile(
    r"(?:^|[^A-Za-z0-9])(?:[A-Za-z0-9]*[-_])?"
    r"(?:key|apikey|token|secret|password|passwd|pwd|auth|sig|signature|credential)s?"
    r"\s*=\s*[^/]+", re.I)
# Still percent-encoded after one decode: double encoding, which hides what's there.
_STILL_ENCODED_RE = re.compile(r"%[0-9A-Fa-f]{2}")
_JOINED_RUN_RE = re.compile(r"[A-Za-z0-9]+(?:[-_][A-Za-z0-9]+)+")


def _looks_like_key(segment: str) -> bool:
    """A path segment that reads as a credential rather than a name."""
    if (_UUID_RE.search(segment) or _PREFIXED_KEY_RE.search(segment)
            or _NAMED_SECRET_RE.search(segment) or _STILL_ENCODED_RE.search(segment)):
        return True
    for run in re.split(r"[-_.~]", segment):
        if len(run) >= 32 and run.isalnum():
            return True
        if len(run) >= 16 and re.search(r"[A-Za-z]", run) and len(re.findall(r"\d", run)) >= 3:
            return True
    # a long key split by - or _ (abcd12-ef34gh-...): judge the joined run
    for m in _JOINED_RUN_RE.finditer(segment):
        joined = re.sub(r"[-_]", "", m.group(0))
        if (len(joined) >= 24 and len(re.findall(r"\d", joined)) >= 6
                and len(re.findall(r"[A-Za-z]", joined)) >= 6):
            return True
    return False


def _host_looks_like_key(hostname: str) -> bool:
    """A host that carries a known key shape (a prefixed key or a JWT) or a named
    secret in a label. The long-run rules don't apply to hosts: opaque ids such as AWS
    Lambda function URLs are names, not keys."""
    if ":" in hostname or hostname.replace(".", "").isdigit():
        return False  # an IP address
    if _PREFIXED_KEY_RE.search(hostname):
        return True
    return any(_NAMED_SECRET_RE.search(label) for label in hostname.split("."))


def public_endpoint(url: str) -> str:
    """The form of an MCP endpoint that is safe to send to AgentAvow: scheme,
    lowercased host[:port] (an IPv6 host in brackets) and path.

    A ``user:pass@``, the query string, the fragment and any ``;params`` on the path
    are dropped (they are not part of which server it is). The path is percent-decoded
    once before that cut, so an encoded ``;``, ``?`` or ``#`` is cut too.

    A path segment that looks like a key cannot be dropped without changing the
    server, so :class:`CredentialedURLError` is raised and nothing is sent. Key-like
    means: a UUID; a prefixed key (``sk-``/``sk_`` with 20+ characters including a
    digit, ``xoxb-`` and the other Slack prefixes, ``ghp_``, ``github_pat_``, ``hf_``,
    ``AKIA``); a JWT (``eyJ…`` in three dot-separated parts); a ``key=…``, ``token=…``
    or ``secret=…`` style segment; anything still percent-encoded after one decode; a
    32+ character alphanumeric run; a 16+ character run mixing letters with three or
    more digits; or a long run of letters and digits joined by ``-`` or ``_``.

    A host that carries a prefixed key, a JWT or a named secret raises
    :class:`CredentialedURLError` too (the long-run rules are not applied to hosts).

    A URL that cannot be read safely raises :class:`UnparseableURLError`: a backslash,
    a malformed port or IPv6 host, or no host.
    """
    if "\\" in url:
        raise UnparseableURLError("endpoint contains a backslash; not sent")
    try:
        p = urllib.parse.urlsplit(url)
        hostname = p.hostname
        port = p.port
    except ValueError:
        raise UnparseableURLError("endpoint is not a readable URL; not sent") from None
    if not hostname:
        raise UnparseableURLError("endpoint has no host; not sent")
    host = hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    if port:
        host = f"{host}:{port}"
    if _host_looks_like_key(hostname):
        raise CredentialedURLError("endpoint host looks like a credential; not sent")
    # Decode once, then cut: an encoded ; ? or # (%3B %3F %23) is cut like a plain one,
    # and anything still encoded after that one decode counts as key-like.
    path = re.split(r"[;?#]", urllib.parse.unquote(p.path or ""), maxsplit=1)[0]
    for segment in path.split("/"):
        if _looks_like_key(segment):
            raise CredentialedURLError("endpoint path looks like a credential; not sent")
    path = urllib.parse.quote(path, safe="/:@!$&'()*+,=-._~")
    return urllib.parse.urlunsplit((p.scheme.lower(), host, path, "", ""))
