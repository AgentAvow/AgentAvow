"""What may be sent to AgentAvow about a server, a package or a repo, and nothing else.

People paste MCP URLs with a key in them (``?api_key=``, ``user:pass@``, a token as a
path segment), and a config can hold a path, a git address or a placeholder where a
package name goes. Only the public coordinate ever leaves this machine:

* an MCP endpoint is cut to scheme, host and path (:func:`public_endpoint`);
* an endpoint whose path or host holds what looks like a key is not sent, nor is one
  inside a private network (to a public AgentAvow);
* a package is sent only by a name its registry would take, a repo by ``owner/repo``.

What isn't sent raises a ``ValueError`` whose text never repeats the value. The caller
treats that as "not checked".

This file is one text in three places, for packages that need nothing from each other:
``sdk/python-gates/src/agentavow_gates/endpoint.py`` (MIT, the one to edit),
``sdk/mcp-server/agentgraph_trust/endpoint.py`` and ``src/bridges/gate_endpoint.py``.
Only the standard library.
"""
from __future__ import annotations

import ipaddress
import re
import socket
import urllib.parse


class CredentialedURLError(ValueError):
    """An MCP endpoint whose path or host looks like a key: it is not sent."""


class UnparseableURLError(ValueError):
    """An MCP endpoint that cannot be read safely (a malformed port or IPv6 host, a
    backslash, no host). It is never sent."""


class PrivateURLError(ValueError):
    """An MCP endpoint inside a private network: a public AgentAvow can't reach it."""


class NotANameError(ValueError):
    """Something in the place of a package or repo name that isn't one: not sent."""


# ── keys ─────────────────────────────────────────────────────────────────────

_UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
# Well-known key shapes: Stripe / OpenAI / Anthropic style sk- and sk_ (20+ characters
# after the prefix, at least one a digit, so names like sk-learn pass), Slack xox?-,
# GitHub ghp_ / gho_ / ghs_ / ghu_ / ghr_ / github_pat_, GitLab glpat-, Hugging Face hf_,
# AWS access key ids, and JWTs (three base64url parts, the first a JSON object: eyJ...).
_PREFIXED_KEY_RE = re.compile(
    r"(?:^|[^A-Za-z0-9])(?:"
    r"sk[-_](?=[A-Za-z0-9_-]*\d)[A-Za-z0-9_-]{20,}"
    r"|(?:xox[abposr]-|gh[posur]_|github_pat_|glpat-)[A-Za-z0-9_-]{3,}"
    r"|hf_[A-Za-z0-9]{20,}"
    r"|eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)"
    r"|A[KS]IA[0-9A-Z]{12,}")
# A host label that names its own secret: token=..., secret=...
_NAMED_SECRET_RE = re.compile(
    r"(?:^|[^A-Za-z0-9])(?:[A-Za-z0-9]*[-_])?"
    r"(?:key|apikey|token|secret|password|passwd|pwd|auth|sig|signature|credential)s?"
    r"\s*=\s*[^/]+", re.I)
# Still percent-encoded after one decode: double encoding, which hides what's there.
_STILL_ENCODED_RE = re.compile(r"%[0-9A-Fa-f]{2}")
_JOINED_RUN_RE = re.compile(r"[A-Za-z0-9]+(?:[-_][A-Za-z0-9]+)+")
# A whole key, for a name: a real package can start like one ("sk-tools-2024"), so the
# full length counts here.
_WHOLE_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"
    r"|glpat-[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{30,}|pypi-AgE[A-Za-z0-9_-]{30,}"
    r"|hf_[A-Za-z0-9]{30,}"
    r"|sk-(?:proj-|ant-(?:[a-z0-9]{1,8}-)?)?(?=[A-Za-z0-9_]*\d)[A-Za-z0-9_]{20,}"
    r"|xox[abposr]-[A-Za-z0-9-]{10,}|A[KS]IA[0-9A-Z]{16}"
    r"|eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]+)")
# Hosting services that give every app a random name: a long one or a UUID there is no key.
_RANDOM_HOSTS = (".on.aws", ".amazonaws.com", ".azurewebsites.net", ".cloudfront.net",
                 ".run.app", ".azurecontainerapps.io", ".vercel.app", ".workers.dev",
                 ".replit.dev", ".lovable.app")


def _looks_like_key(segment: str) -> bool:
    """A path segment that reads as a credential rather than a name."""
    if ("=" in segment or _UUID_RE.search(segment) or _PREFIXED_KEY_RE.search(segment)
            or _STILL_ENCODED_RE.search(segment)):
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
    """A host that carries a known key shape or a named secret, or a UUID or a long
    unbroken label that isn't an app's random name at a hosting service."""
    if ":" in hostname or hostname.replace(".", "").isdigit():
        return False  # an IP address
    hostname = hostname.lower()
    if _PREFIXED_KEY_RE.search(hostname):
        return True
    random = hostname.endswith(_RANDOM_HOSTS)
    return any(_NAMED_SECRET_RE.search(label)
               or (not random and (_UUID_RE.search(label)
                                   or (len(label) >= 32 and label.isalnum())))
               for label in hostname.split("."))


# ── MCP endpoints ────────────────────────────────────────────────────────────


def public_endpoint(url: str) -> str:
    """The form of an MCP endpoint that is safe to send to AgentAvow: scheme,
    lowercased host[:port] (an IPv6 host in brackets) and path.

    A ``user:pass@``, the query string, the fragment and any ``;params`` on the path
    are dropped (they are not part of which server it is). The path is percent-decoded
    once before that cut, so an encoded ``;``, ``?`` or ``#`` is cut too.

    A path segment that looks like a key cannot be dropped without changing the
    server, so :class:`CredentialedURLError` is raised and nothing is sent. Key-like
    means: a UUID; how a well-known key starts (``sk-``/``sk_`` with 20+ characters
    including a digit, the Slack prefixes, ``ghp_``, ``github_pat_``, ``glpat-``,
    ``hf_``, ``AKIA``); a JWT (``eyJ…`` in three dot-separated parts); a ``name=value``;
    anything still percent-encoded after one decode; a 32+ character alphanumeric run; a
    16+ character run mixing letters with three or more digits; or a long run of letters
    and digits joined by ``-`` or ``_``. A host that carries one of the first three, a
    named secret or a 32+ character label raises it too. A UUID or a long label is fine
    in the random names of hosting services (``….lambda-url.us-east-1.on.aws``).

    A URL that cannot be read safely raises :class:`UnparseableURLError`: a backslash,
    a malformed port or IPv6 host, a percent-encoded host, or no host.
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
    if "%" in hostname:  # an encoded host hides what it holds
        raise UnparseableURLError("endpoint host is percent-encoded; not sent")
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


# Last parts of names used only inside a network: reserved ones, and those offices, homes
# and clusters use though nobody registers them.
_LOCAL_ENDINGS = frozenset("""localhost local internal lan corp home intranet localdomain private
    test example invalid corpnet domain workgroup priv lab dmz cluster consul k8s svc vpn
    server router gateway loc intern extranet""".split())
# Names that often lead back into a network: *.10.0.0.5.nip.io, a tailnet, a home router.
_UNCLEAR_HOSTS = (".home.arpa", ".nip.io", ".sslip.io", ".xip.io", ".localtest.me", ".lvh.me",
                  ".vcap.me", ".lacolhost.com", ".ts.net", ".fritz.box", ".onion")
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
# Kept for protocols, tunnels (6to4 holds an IPv4 address) and documentation; not every
# Python version's is_global knows them all.
_NOT_PUBLIC = [ipaddress.ip_network(n) for n in ("2001::/23", "2002::/16", "3fff::/20")]


def is_public_url(url: str) -> bool:
    """Whether the URL's host is clearly one on the public internet. A single-label name,
    one used only inside a network, a private IP and an IP spelled another way
    (``127.1``, ``0x7f.0.0.1``) are not."""
    try:
        host = (urllib.parse.urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return False
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        try:
            socket.inet_aton(host)
            return False
        except (OSError, ValueError):
            pass
        labels = host.split(".")
        return (len(labels) > 1 and all(labels) and labels[-1] not in _LOCAL_ENDINGS
                and not f".{host}".endswith(_UNCLEAR_HOSTS)
                # A name in another script is public; full-width letters and dots, which can
                # spell an IP, aren't read.
                and re.search(r"[。＀-￯]", host) is None
                and re.fullmatch(r"[a-z]{2,24}|xn--[a-z0-9-]+|[^\x00-\x7f]+",
                                 labels[-1]) is not None)
    if ip.version == 6 and (ip.ipv4_mapped or ip in _NAT64):
        ip = ip.ipv4_mapped or ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return ip.is_global and not any(ip in block for block in _NOT_PUBLIC)


# ── packages and repos ───────────────────────────────────────────────────────

_IMAGE = r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"
_NAMES = {
    "npm": re.compile(r"(?:@[a-z0-9~_-][a-z0-9._~-]*/)?[a-z0-9~_-][a-z0-9._~-]*", re.I | re.A),
    "pypi": re.compile(r"[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?", re.I | re.A),
    "crates": re.compile(r"[a-z0-9][a-z0-9_-]{0,63}", re.I | re.A),
    "docker": re.compile(
        rf"(?:ghcr\.io(?:/{_IMAGE})+|(?!(?:ghcr|docker)\.io(?:[/:@]|$))(?:{_IMAGE}/)?{_IMAGE})"
        r"(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?(?:@sha256:[0-9a-f]{64})?"),
    "huggingface": re.compile(r"[a-z0-9][a-z0-9._-]*/[a-z0-9][a-z0-9._-]*", re.I | re.A),
    "github": re.compile(r"(?!\.+/)[a-z0-9._-]{1,100}/(?!\.+$)[a-z0-9._-]{1,100}", re.I | re.A),
}
_FILE_ENDINGS = (".tgz", ".tar", ".tar.gz", ".tar.bz2", ".tar.xz", ".whl", ".zip", ".egg")
_WHAT = {"npm": "an npm package", "pypi": "a PyPI package", "crates": "a crates.io package",
         "docker": "a container image", "huggingface": "a Hugging Face model",
         "github": "a GitHub repo"}
_VERSION_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+!~:@-]{0,199}")


def tidy_name(kind: str, name: str) -> str:
    """A container image without Docker Hub's own address in front; any other name as it is."""
    if kind != "docker":
        return name
    return re.sub(r"^(?:(?:index\.|registry-1\.)?docker\.io)/", "", name)


def valid_name(kind: str, name: str) -> bool:
    """Whether ``name`` can be a package on this registry (``kind`` is also "github", for
    ``owner/repo``). A path, an address, a file, a placeholder or a key can't."""
    rule = _NAMES.get(kind)
    return (rule is not None and len(name) <= (300 if kind == "docker" else 214)
            and rule.fullmatch(name) is not None and ".." not in name
            and (kind in ("github", "docker") or not name.lower().endswith(_FILE_ENDINGS))
            and _WHOLE_KEY_RE.search(name) is None)


def valid_version(version: str) -> bool:
    """Whether ``version`` can name a release: ``1.2.3``, ``2.0.0-rc.1+build``, a tag."""
    return (_VERSION_RE.fullmatch(version) is not None and ".." not in version
            and _WHOLE_KEY_RE.search(version) is None)


# ── what goes out, and what is shown ─────────────────────────────────────────


def sendable(kind: str, target: str, base_url: str = "https://agentavow.com") -> str:
    """``target`` as it may be sent to the AgentAvow at ``base_url``: an endpoint's public
    form (``kind`` "mcp"), or the name as it is. A ``ValueError`` when it isn't sent."""
    if kind != "mcp":
        target = tidy_name(kind, target)
        if not valid_name(kind, target):
            raise NotANameError(f"that isn't the name of {_WHAT.get(kind, 'a package')}; not sent")
        return target
    # An AgentAvow someone runs inside their own network can check servers there.
    private = is_public_url(base_url) and not is_public_url(target)
    try:
        endpoint = public_endpoint(target)
    except CredentialedURLError:  # a key in a private address changes nothing
        if not private:
            raise
    if private:
        raise PrivateURLError("endpoint is inside a private network; not sent")
    return endpoint


def shown(kind: str, target: str) -> str:
    """``target`` as it may be shown to a model, a log or a payload: a name, an endpoint
    in its public form, ``https://<host>/… (path withheld)`` when its path looks like a
    key, or only what it is. Never raises."""
    if kind != "mcp":
        return target if valid_name(kind, tidy_name(kind, target)) else _WHAT.get(kind, "a package")
    try:
        return public_endpoint(target)
    except CredentialedURLError:
        try:
            host = (urllib.parse.urlsplit(target).hostname or "").lower()
        except ValueError:
            host = ""
        if not host or _host_looks_like_key(host):
            return "an MCP server"
        return f"https://{f'[{host}]' if ':' in host else host}/… (path withheld)"
    except ValueError:
        return "an MCP server"
