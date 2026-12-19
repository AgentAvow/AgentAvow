"""The framework-agnostic core of the AgentAvow tool-call gates.

Before an agent runs a tool from an MCP server (or a package / repo it maps to),
look up the server's signed answer on AgentAvow's free public API and decide:

* **allow**: the tool's answer is Safe to connect (``fail_on="review"``, the
  default; ``fail_on="do_not_connect"`` also allows Review before you connect),
  the score is at or above ``min_score`` (default 51, the floor of Safe to
  connect), no finding carries a ``block_on`` severity (default critical / high),
  and, for a live MCP server, the definition the agent was served for this tool
  recomputes to the per-tool digest signed into the attestation.
* **fail**: anything else: an answer at or past ``fail_on``, a low score, a
  blocking finding, a definition that drifted since the scan (the rug-pull), a
  tool the scan never saw, or, when ``fail_closed`` is on (the default), an
  AgentAvow API that could not answer.
* A response with no answer (no ``decision``) fails whenever ``fail_on`` is not
  ``"none"`` (outcome ``no_decision``, with a warning): the gate never guesses one.
* An MCP endpoint the gate cannot read safely (a backslash, a malformed port or IPv6
  host) is never sent and always refused
  (outcome ``bad_endpoint``), whatever ``fail_closed`` or ``on_fail`` say: ``warn``
  and ``confirm`` do not let it run, and ``raise`` raises.

Every message leads with the tool's answer ("Safe to connect", "Review before you
connect" or "Do not connect") and its one reason, read from the API's
``decision`` / ``decision_reason``; the score and tier follow as evidence, and
``GateDecision.decision`` carries the value.

What a *fail* does is the framework adapter's job (``on_fail``: block, confirm,
warn or raise); this module only produces the :class:`GateDecision`.

What leaves the machine: one HTTPS GET per server (cached for ``cache_ttl``) to
``https://agentavow.com/api/v1/public/scan/...``, carrying only the server's public
coordinate. An MCP endpoint is reduced to scheme, host and path first: a
``user:pass@``, the query string and the fragment are never sent, and an endpoint
whose path looks like a key is not sent at all (the gate treats it as an API
error, so ``fail_closed`` decides). An endpoint the gate cannot read safely is not
sent either, and the call is refused. No caller-supplied header except ``Accept`` is
sent to AgentAvow; the gate's own User-Agent always stands. For the drift check the
gate may also call the MCP server's own ``tools/list``; ``server_headers`` go only to
that server.

The only dependency is ``httpx``. The per-tool digest is derived exactly as the
attestation signs it (``docs/standards/tool-manifest-digest-vectors-v1`` in the
AgentAvow repository).
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import time
import urllib.parse
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass, field
from typing import Any

import httpx

__version__ = "0.1.0"  # keep in step with pyproject.toml

logger = logging.getLogger(__name__)

DEFAULT_BASE_URL = "https://agentavow.com/api/v1"
DEFAULT_MIN_SCORE = 51  # the floor of Safe to connect (81, Trusted, is the strict choice)
DEFAULT_FAIL_ON = "review"  # fail on Review before you connect or worse
FAIL_ON_MODES = ("review", "do_not_connect", "none")
DEFAULT_BLOCK_ON = ("critical", "high")
DEFAULT_CACHE_TTL = 3600.0  # the API caches a verdict for an hour
DEFAULT_TIMEOUT = 10.0
MAX_REDIRECTS = 3
WEB = "https://agentavow.com"
ON_FAIL_MODES = ("block", "confirm", "warn", "raise")
PACKAGE_SURFACES = ("npm", "pypi", "crates", "docker", "huggingface")

# Score floor of each tier, as the public API assigns them.
TIER_FLOORS = {
    "blocked": 0, "restricted": 11, "minimal": 31, "standard": 51, "trusted": 81, "verified": 96,
}


# ── the per-tool digest, exactly as the attestation signs it ──────────────────

PROFILE = "agentavow.mcp-tool-definition.v1"
DIGEST_FIELDS = ("name", "title", "description", "inputSchema", "outputSchema", "annotations")
_MAX_SAFE_INT = 2**53 - 1
_MAX_KEY_NAME = 128
_MAX_TOOL_DIGESTS = 500  # beyond this the signed map is folded; the gate cannot compare


class UnhashableError(Exception):
    """A value RFC 8785 cannot represent: NaN or Infinity, an integer beyond 2^53
    handed to jcs() directly, a lone surrogate, a non-string key, a value that is not
    JSON. tool_digest() never raises it: such a definition gets the issuer's
    distinct-label digest instead."""


# ── RFC 8785 (JCS), byte-identical to the issuer's (rfc8785 + _as_ijson) ─────


def _ijson(value: object) -> object:
    """Read numbers the way ECMAScript JSON.parse does: every number is an IEEE 754
    double. An integer outside the safe range becomes its double (2^53 + 1 reads as
    2^53), as src.scanner.mcp_scan._as_ijson does before it signs."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value if -_MAX_SAFE_INT <= value <= _MAX_SAFE_INT else float(value)
    if isinstance(value, dict):
        return {str(k): _ijson(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_ijson(v) for v in value]
    return value


def _es_number(value: float) -> str:
    """ECMAScript Number::toString of a double, as RFC 8785 section 3.2.2.3 requires:
    the shortest digits that round-trip (Python's repr has the same digits), laid out
    as integer, decimal or exponent form by ES rules. -0 prints as 0."""
    if value != value or value in (float("inf"), float("-inf")):
        raise UnhashableError("NaN or Infinity")
    if value == 0:
        return "0"
    if value < 0:
        return "-" + _es_number(-value)
    mantissa, _, exp = repr(value).partition("e")
    whole, _, frac = mantissa.partition(".")
    raw = whole + frac
    significant = raw.lstrip("0")
    point = len(whole) - (len(raw) - len(significant)) + int(exp or 0)
    digits = significant.rstrip("0")
    k = len(digits)
    if k <= point <= 21:
        return digits + "0" * (point - k)
    if 0 < point <= 21:
        return digits[:point] + "." + digits[point:]
    if -6 < point <= 0:
        return "0." + "0" * -point + digits
    e = point - 1
    return (digits[0] + ("." + digits[1:] if k > 1 else "")
            + "e" + ("+" if e > 0 else "-") + str(abs(e)))


def _jcs_str(value: str) -> str:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise UnhashableError("lone surrogate") from None
    return json.dumps(value, ensure_ascii=False)


def jcs(value: object) -> str:
    """Canonical JSON per RFC 8785: keys sorted by UTF-16 code units, no whitespace,
    strings escaped as JSON.stringify does, non-ASCII kept literal, numbers as
    ECMAScript prints them. Accepts and refuses exactly what the issuer's rfc8785
    library does: an integer beyond 2^53 raises (tool_digest reads it as a double
    first), as do NaN, Infinity, lone surrogates and non-JSON values."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        if abs(value) > _MAX_SAFE_INT:
            raise UnhashableError("integer beyond 2^53")
        return str(int(value))
    if isinstance(value, str):
        return _jcs_str(value)
    if isinstance(value, float):
        return _es_number(float(value))
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(jcs(v) for v in value) + "]"
    if isinstance(value, dict):
        if not all(isinstance(k, str) for k in value):
            raise UnhashableError("non-string key")
        try:
            keys = sorted(value, key=lambda k: k.encode("utf-16-be"))
        except UnicodeEncodeError:
            raise UnhashableError("lone surrogate") from None
        return "{" + ",".join(_jcs_str(k) + ":" + jcs(value[k]) for k in keys) + "}"
    raise UnhashableError(type(value).__name__)


def _sha256(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def tool_key(name: str) -> str:
    """`tool:<name>`: everything outside printable ASCII, plus % and =, is
    percent-encoded as UTF-8 bytes; an overlong key is cut and suffixed."""
    out = []
    for ch in name:
        if "\x21" <= ch <= "\x7e" and ch not in "%=":
            out.append(ch)
        else:
            out.extend(f"%{b:02X}" for b in ch.encode("utf-8", "surrogatepass"))
    enc = "".join(out)
    if len(enc) > _MAX_KEY_NAME:
        enc = enc[:96] + "~" + hashlib.sha256(
            name.encode("utf-8", "surrogatepass")).hexdigest()[:16]
    return "tool:" + enc


def tool_digest(tool: dict) -> str:
    """`sha256:<hex>` over JCS({"profile": PROFILE, "tool": <restricted definition>}),
    exactly as src.scanner.mcp_scan.tool_definition_digest signs it. A missing or
    null field is omitted; _meta and unknown fields are never hashed. Never raises: a
    definition JCS cannot represent (NaN or Infinity, a number too large for a double,
    a lone surrogate) gets the issuer's digest under a distinct label, which no
    portable digest can equal; lone surrogates are passed through into that text, so
    it still carries every character of the definition."""
    body = {f: tool[f] for f in DIGEST_FIELDS if tool.get(f) is not None}
    try:
        return _sha256(jcs({"profile": PROFILE, "tool": _ijson(body)}))
    except Exception:
        pass
    try:
        text = PROFILE + ".noncanonical\n" + json.dumps(
            body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
        return "sha256:" + hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()
    except Exception:
        return _sha256(PROFILE + ".unhashable")


# The issuer's digest for a definition that neither JCS nor the fallback can encode
# (json.dumps refuses it; a parsed tools/list never does, and before 2026-11 a lone
# surrogate did). It carries none of the definition, so two such definitions share
# it: equal digests here prove nothing, and a gate never binds to it.
UNBOUND_DIGEST = _sha256(PROFILE + ".unhashable")


def served_tool_digest(definition: dict) -> str | None:
    """Digest of a served tool definition, or None when it cannot be hashed the
    way the issuer hashes it (then drift is not evaluated, and the gate says so)."""
    try:
        return tool_digest(definition)
    except Exception:  # pragma: no cover - tool_digest never raises
        return None


def served_tool_key(name: str) -> str:
    return tool_key(name)


# ── coordinates ───────────────────────────────────────────────────────────────


class CredentialedURLError(ValueError):
    """An MCP endpoint whose path looks like a key: the gate will not send it."""


class UnparseableURLError(ValueError):
    """An MCP endpoint the gate cannot read safely (a malformed port or IPv6 host, a
    backslash, no host). It is never sent, and the gate refuses the call."""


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
    """A path segment (or host label) that reads as a credential rather than a name."""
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


def safe_api_headers(headers: dict[str, str] | None) -> dict[str, str]:
    """What of ``headers`` may go to AgentAvow: an ``Accept`` at most, under its
    canonical name. Everything else, a caller ``User-Agent`` included (in any case), is
    dropped: the public API needs no caller headers, so no credential can leak that way
    and the gate's own User-Agent always stands."""
    out: dict[str, str] = {}
    for k, v in (headers or {}).items():
        if str(k).lower() == "accept":
            out["Accept"] = v
    return out


def parse_coordinate(server: str) -> tuple[str, str]:
    """``(kind, target)`` for a server coordinate.

    Accepted: an ``https://`` (or ``http://``) MCP endpoint, ``mcp:<url>``,
    ``owner/repo`` or ``github:owner/repo``, and ``<surface>:<name>`` for
    npm / pypi / crates / docker / huggingface packages.
    """
    s = (server or "").strip()
    if not s:
        raise ValueError("empty server coordinate")
    low = s.lower()
    if low.startswith(("https://", "http://")):
        return "mcp", s
    if low.startswith("mcp:"):
        return "mcp", s[4:].strip()
    if low.startswith("github:"):
        return "github", s[7:].strip().strip("/")
    for surface in PACKAGE_SURFACES:
        if low.startswith(surface + ":"):
            return surface, s[len(surface) + 1:].strip()
    if s.count("/") == 1 and ":" not in s:
        return "github", s.strip("/")
    raise ValueError("unrecognized server coordinate (expected an https:// MCP URL, "
                     "owner/repo, or <registry>:<name>)")


def grade_url(base_url: str, server: str) -> str:
    """The public scan URL that grades ``server`` (no auth needed)."""
    kind, target = parse_coordinate(server)
    base = base_url.rstrip("/")
    if kind == "mcp":
        endpoint = public_endpoint(target)  # raises CredentialedURLError: nothing is sent
        return f"{base}/public/scan/mcp?endpoint={urllib.parse.quote(endpoint, safe='')}"
    if kind == "github":
        return f"{base}/public/scan/{target}"
    return f"{base}/public/scan/package/{kind}/{urllib.parse.quote(target, safe='/@')}"


def report_url(server: str) -> str:
    try:
        kind, target = parse_coordinate(server)
        if kind == "mcp":
            target = public_endpoint(target)
    except ValueError:
        return f"{WEB}/check"
    if kind == "mcp":
        return f"{WEB}/check/mcp?endpoint={urllib.parse.quote(target, safe='')}"
    if kind == "github":
        return f"{WEB}/check/{target}"
    return f"{WEB}/check/pkg/{kind}/{target}"


def display_server(server: str) -> str:
    """``server`` as it may be shown to a model, a log or a payload: an MCP endpoint in
    its :func:`public_endpoint` form, ``https://<host>/… (path withheld)`` when its path
    looks like a key, or "an MCP server" when it cannot be read safely. Never raises."""
    try:
        kind, target = parse_coordinate(server)
    except ValueError:
        return "an unrecognized server"
    if kind != "mcp":
        return server
    try:
        return public_endpoint(target)
    except CredentialedURLError:
        try:
            host = (urllib.parse.urlsplit(target).hostname or "").lower()
        except ValueError:
            host = ""
        if _host_looks_like_key(host):
            return "an MCP server"
        if ":" in host:
            host = f"[{host}]"
        return f"https://{host}/… (path withheld)" if host else "an MCP server"
    except ValueError:
        return "an MCP server"


def is_mcp(server: str) -> bool:
    try:
        return parse_coordinate(server)[0] == "mcp"
    except ValueError:
        return False


# ── grade and decision ────────────────────────────────────────────────────────


def _is_blocking_item(i: dict) -> bool:
    """Whether a finding counts toward the answer, by the public API's rule. A
    dependency advisory is never blocking."""
    name = str(i.get("name") or "").lower()
    if i.get("kind") != "capability" and name.startswith("known-malicious"):
        return True
    if i.get("kind") == "capability" or i.get("installed") is False:
        return False
    cat = i.get("category")
    if cat == "install_hook":
        return True
    if cat == "dependency":
        return False
    return i.get("shipped") is not False


def _decision_counts(findings: dict, items: list[dict]) -> tuple[int, int]:
    """(critical, high) as the API's own rule reads them: the headline counts are the
    SHIPPED (blocking) ones. ``critical_all`` / ``high_all`` add dependency advisories
    and never feed a decision. A shape without headline counts falls back to the
    blocking items."""
    def headline(key: str) -> int | None:
        v = findings.get(key)
        if isinstance(v, bool) or not isinstance(v, (int, float)):
            return None
        return max(int(v), 0)

    def from_items(sev: str) -> int:
        return sum(1 for i in items
                   if str(i.get("severity", "")).lower() == sev and _is_blocking_item(i))

    crit = headline("critical")
    high = headline("high")
    return (from_items("critical") if crit is None else crit,
            from_items("high") if high is None else high)


@dataclass
class Grade:
    """What the gate needs from one public scan response."""

    server: str
    score: int | None = None
    tier: str = ""
    critical: int = 0
    high: int = 0
    findings: list[dict] = field(default_factory=list)
    tool_digests: dict[str, str] = field(default_factory=dict)
    report_url: str = ""
    jws: str | None = None
    fetched_at: float = 0.0
    error: str | None = None  # set when AgentAvow could not answer
    # The endpoint could not be read safely, so it was never sent: always a fail.
    bad_endpoint: bool = False
    # The three-phrase decision: safe | review | do_not_connect (+ reason, final).
    decision: str = ""
    decision_reason: str = ""
    decision_final: bool = True
    certified: bool = False

    @classmethod
    def from_response(cls, server: str, data: dict) -> Grade:
        findings = data.get("findings") or {}
        items = findings.get("items") if isinstance(findings, dict) else findings
        items = [f for f in (items or []) if isinstance(f, dict)]
        crit, high = _decision_counts(findings if isinstance(findings, dict) else {}, items)
        score = data.get("trust_score")
        dec, dec_reason, dec_final = _decision_of(data)
        return cls(
            decision=dec, decision_reason=dec_reason, decision_final=dec_final,
            certified=_certified_mark_of(data),
            server=server,
            score=int(score) if isinstance(score, (int, float)) else None,
            tier=str(data.get("trust_tier") or ""),
            critical=crit,
            high=high,
            findings=items,
            tool_digests={
                str(k): str(v) for k, v in (data.get("tool_digests") or {}).items()},
            report_url=report_url(server),
            jws=data.get("jws"),
            fetched_at=time.time(),
        )

    def blocking_findings(self, block_on: Iterable[str]) -> list[str]:
        """The severities in ``block_on`` that the grade carries, in that order."""
        counts = {"critical": self.critical, "high": self.high}
        for f in self.findings:
            if not _is_blocking_item(f):  # a dependency advisory never blocks
                continue
            s = str(f.get("severity", "")).lower()
            if s not in counts:
                counts[s] = counts.get(s, 0) + 1
        return [s for s in block_on if counts.get(str(s).lower(), 0) > 0]


@dataclass
class GateDecision:
    """The gate's verdict for one tool call."""

    allow: bool
    # allow | low_score | finding | decision | no_decision | drift | unknown_tool
    # | api_error | bad_endpoint | unmapped
    outcome: str
    reason: str
    tool_name: str
    server: str | None
    grade: Grade | None = None
    served_digest: str | None = None
    signed_digest: str | None = None
    # ``warnings`` carries what the gate could not evaluate (e.g. no served
    # definition to compare) and, for a fail-open API error, why it still allowed.
    warnings: list[str] = field(default_factory=list)

    @property
    def decision(self) -> str:
        """The tool's three-phrase decision (safe | review | do_not_connect), or ""
        when there is no grade to read it from."""
        return self.grade.decision if self.grade is not None else ""

    def as_dict(self) -> dict:
        """JSON-ready, with every server named by :func:`display_server` (this feeds
        confirmation and interrupt payloads, which can reach the model)."""
        d = asdict(self)
        d["decision"] = self.decision
        d["server"] = display_server(self.server) if self.server else self.server
        if self.grade is not None:
            d["grade"] = {
                "server": display_server(self.grade.server), "score": self.grade.score,
                "tier": self.grade.tier, "critical": self.grade.critical,
                "high": self.grade.high, "report_url": self.grade.report_url,
                "error": self.grade.error, "decision": self.grade.decision,
                "decision_reason": self.grade.decision_reason,
                "decision_final": self.grade.decision_final,
                "certified": self.grade.certified,
            }
        return d


class ToolGateBlockedError(Exception):
    """Raised instead of returning a block message when ``on_fail="raise"``."""

    def __init__(self, decision: GateDecision) -> None:
        super().__init__(decision.reason)
        self.decision = decision


# The three headline phrases, as every AgentAvow surface writes them.
DECISION_PHRASES = {
    "safe": "Safe to connect",
    "review": "Review before you connect",
    "do_not_connect": "Do not connect",
}


def _certified_mark_of(data: dict) -> bool:
    """The Certified MARK from a public scan response: the API's ``certified_mark``,
    else no mark (fail closed). Never the raw ``certified.eligible`` provenance gate,
    which can sit beside Review."""
    mark = data.get("certified_mark")
    return mark if isinstance(mark, bool) else False


_DECISION_RANK = {"safe": 1, "review": 2, "do_not_connect": 3}


def _decision_of(data: dict) -> tuple[str, str, bool]:
    """(decision, reason, final) from a public scan response, or ("", "", True) when
    the response carries no answer (then the score and findings floors decide).

    A repo that holds agent skills also carries ``effective_decision`` /
    ``effective_reason``: the worse of its own answer and its skills' answer (the
    reason names the skill). It is unsigned, so it is read tighten-only: it replaces
    ``decision`` only when it is worse."""
    dec = data.get("decision")
    if not (isinstance(dec, str) and dec in DECISION_PHRASES):
        return "", "", True
    reason = str(data.get("decision_reason") or "")
    eff = data.get("effective_decision")
    if isinstance(eff, str) and _DECISION_RANK.get(eff, 0) > _DECISION_RANK.get(dec, 0):
        dec, reason = eff, str(data.get("effective_reason") or reason)
    return dec, reason, data.get("decision_final") is not False


def _score_text(grade: Grade) -> str:
    """"Review before you connect (one high finding: …) · 85/100, tier trusted"."""
    if grade.score is None:
        return "no score"
    tier = f", tier {grade.tier}" if grade.tier else ""
    lead = ""
    if grade.decision in DECISION_PHRASES:
        lead = DECISION_PHRASES[grade.decision] + (" · Certified" if grade.certified else "")
        if grade.decision_reason:
            lead += f" ({grade.decision_reason})"
        lead += " · "
    return f"{lead}{grade.score}/100{tier}"


def evaluate(
    tool_name: str,
    server: str,
    grade: Grade,
    *,
    min_score: int = DEFAULT_MIN_SCORE,
    block_on: Iterable[str] = DEFAULT_BLOCK_ON,
    fail_closed: bool = True,
    served_definition: dict | None = None,
    fail_on: str = DEFAULT_FAIL_ON,
) -> GateDecision:
    """Pure policy: grade + optional served definition -> decision. No I/O.

    Reasons name the server by :func:`display_server`, never by a URL that carries
    a credential, since an adapter hands the reason to the model."""
    report = grade.report_url or report_url(server)
    label = display_server(server)
    if grade.bad_endpoint:
        return GateDecision(
            False, "bad_endpoint",
            f"AgentAvow blocked '{tool_name}' on {label}: the server's URL could not be read "
            f"safely ({grade.error}), so it was not checked. Not run.",
            tool_name, server, grade)
    if grade.error:
        reason = (f"AgentAvow could not check {label} ({grade.error}); "
                  f"'{tool_name}' was {'not run' if fail_closed else 'run unchecked'}. "
                  f"Report: {report}")
        d = GateDecision(not fail_closed, "api_error", reason, tool_name, server, grade)
        if not fail_closed:
            d.warnings.append(reason)
        return d
    if grade.score is None or grade.score < min_score:
        return GateDecision(
            False, "low_score",
            f"AgentAvow blocked '{tool_name}' on {label}: its trust score is below the floor "
            f"of {min_score} ({_score_text(grade)}). Not run. Report: {report}",
            tool_name, server, grade)
    hits = grade.blocking_findings(block_on)
    if hits:
        return GateDecision(
            False, "finding",
            f"AgentAvow blocked '{tool_name}' on {label}: the answer "
            f"({_score_text(grade)}) carries {' and '.join(hits)} findings. Not run. "
            f"Report: {report}",
            tool_name, server, grade)
    failing = {"review": ("review", "do_not_connect"),
               "do_not_connect": ("do_not_connect",)}.get(fail_on, ())
    if failing and grade.decision not in DECISION_PHRASES:
        reason = (f"AgentAvow blocked '{tool_name}' on {label}: the response carried no "
                  f"answer (decision), so the gate cannot apply fail_on={fail_on!r} "
                  f"({_score_text(grade)}). Not run. Report: {report}")
        d = GateDecision(False, "no_decision", reason, tool_name, server, grade)
        d.warnings.append(reason)
        return d
    if grade.decision in failing:
        return GateDecision(
            False, "decision",
            f"AgentAvow blocked '{tool_name}' on {label}: {_score_text(grade)}. "
            f"Not run. Report: {report}",
            tool_name, server, grade)

    decision = GateDecision(True, "allow", f"AgentAvow checked {label} ({_score_text(grade)}); "
                            f"'{tool_name}' allowed.", tool_name, server, grade)
    signed_map = grade.tool_digests
    if served_definition is None:
        if signed_map:
            decision.warnings.append(
                f"no served definition for '{tool_name}' was available; drift not checked")
        return decision
    if not signed_map:
        decision.warnings.append(
            f"the answer for {label} carries no signed tool digests; drift not checked")
        return decision
    if len(signed_map) > _MAX_TOOL_DIGESTS:
        decision.warnings.append("the signed digest map is folded (too many tools); "
                                 "drift not checked")
        return decision
    served = served_tool_digest(served_definition)
    decision.served_digest = served
    if served is None:
        decision.warnings.append(
            f"the definition of '{tool_name}' uses a number form the gate cannot "
            "canonicalize; drift not checked")
        return decision
    key = served_tool_key(str(served_definition.get("name") or tool_name))
    signed = signed_map.get(key)
    decision.signed_digest = signed
    if signed is None:
        return GateDecision(
            False, "unknown_tool",
            f"AgentAvow blocked '{tool_name}' on {label}: it was not among the tools "
            f"AgentAvow checked ({_score_text(grade)}); the server added it since. Not run. "
            f"Report: {report}",
            tool_name, server, grade, served, None)
    if served == UNBOUND_DIGEST:
        return GateDecision(
            False, "drift",
            f"AgentAvow blocked '{tool_name}' on {label}: its definition holds text the "
            "signed digest cannot carry, so a change to it would not "
            f"show ({_score_text(grade)}). Not run. Report: {report}",
            tool_name, server, grade, served, signed)
    if signed != served:
        return GateDecision(
            False, "drift",
            f"AgentAvow blocked '{tool_name}' on {label}: its definition changed since "
            f"AgentAvow checked this server ({_score_text(grade)}) — signed {signed[:19]}…, "
            f"served {served[:19]}…. Not run. Report: {report}",
            tool_name, server, grade, served, signed)
    decision.reason += " Definition matches the signed digest."
    return decision


# ── HTTP: the grade, and a server's own tools/list ────────────────────────────


def _user_agent() -> str:
    # The agentavow-tool-gate/ prefix is how AgentAvow counts gate traffic as its own
    # clients (not automation); keep it.
    return f"agentavow-tool-gate/{__version__} (python; agentavow-gates)"


def _redirect_target(resp: httpx.Response) -> str | None:
    """Where a redirect points, if the gate may follow it: https only."""
    if resp.status_code not in (301, 302, 303, 307, 308):
        return None
    loc = resp.headers.get("location")
    if not loc:
        raise httpx.HTTPStatusError("redirect without Location", request=resp.request,
                                    response=resp)
    target = urllib.parse.urljoin(str(resp.request.url), loc)
    if not target.lower().startswith("https://"):
        raise httpx.HTTPStatusError(
            f"refusing redirect to non-https URL {target}", request=resp.request, response=resp)
    return target


def _parse_rpc_text(text: str, want_id: int) -> dict | None:
    """The JSON-RPC reply to ``want_id`` from a JSON body or an SSE body."""
    text = text.strip()
    if text.startswith("{"):
        try:
            doc = json.loads(text)
        except ValueError:
            return None
        return doc if isinstance(doc, dict) else None
    return _rpc_lines_reply(text.splitlines(), want_id)


def _rpc_lines_reply(lines: Iterable[str], want_id: int) -> dict | None:
    """The JSON-RPC reply to ``want_id`` from SSE lines, left as soon as it arrives
    so a server that keeps the stream open cannot hold the gate past its timeout."""
    for raw in lines:
        line = raw.strip()
        if not line.startswith("data:"):
            continue
        payload = line[5:].strip()
        if not payload.startswith("{"):
            continue
        try:
            doc = json.loads(payload)
        except ValueError:
            continue
        if isinstance(doc, dict) and ("result" in doc or "error" in doc) and (
                doc.get("id") in (want_id, None)):
            return doc
    return None


_MCP_HEADERS = {
    "Content-Type": "application/json",
    "Accept": "application/json, text/event-stream",
}
_INIT_BODY = {
    "jsonrpc": "2.0", "id": 1, "method": "initialize",
    "params": {"protocolVersion": "2025-06-18", "capabilities": {},
               "clientInfo": {"name": "agentavow-gates", "version": __version__}},
}
_LIST_BODY = {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}


class TrustGateClient:
    """Fetches grades (and, for drift, a server's own ``tools/list``) with a TTL cache.

    Sync and async paths share the cache. ``transport`` is for tests
    (``httpx.MockTransport``); redirects are followed only to ``https://``.
    """

    def __init__(
        self,
        base_url: str = DEFAULT_BASE_URL,
        *,
        timeout: float = DEFAULT_TIMEOUT,
        cache_ttl: float = DEFAULT_CACHE_TTL,
        transport: Any = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.cache_ttl = cache_ttl
        self._transport = transport
        self._headers = {"User-Agent": _user_agent(), "Accept": "application/json"}
        self._headers.update(safe_api_headers(headers))
        self._grades: dict[str, tuple[float, Grade]] = {}
        self._served: dict[str, tuple[float, list[dict] | None]] = {}

    # cache ---------------------------------------------------------------

    def _cached_grade(self, server: str) -> Grade | None:
        hit = self._grades.get(server)
        if hit and hit[0] > time.monotonic():
            return hit[1]
        return None

    def _store_grade(self, server: str, grade: Grade) -> Grade:
        ttl = self.cache_ttl if grade.error is None else min(self.cache_ttl, 30.0)
        self._grades[server] = (time.monotonic() + ttl, grade)
        return grade

    def clear_cache(self) -> None:
        self._grades.clear()
        self._served.clear()

    # clients -------------------------------------------------------------

    def _client_kwargs(self) -> dict:
        kw: dict[str, Any] = {"timeout": self.timeout, "follow_redirects": False,
                              "headers": self._headers}
        if self._transport is not None:
            kw["transport"] = self._transport
        return kw

    def _get(self, client: httpx.Client, url: str) -> httpx.Response:
        for _ in range(MAX_REDIRECTS + 1):
            resp = client.get(url)
            nxt = _redirect_target(resp)
            if nxt is None:
                return resp
            url = nxt
        raise httpx.HTTPStatusError("too many redirects", request=resp.request, response=resp)

    async def _aget(self, client: httpx.AsyncClient, url: str) -> httpx.Response:
        for _ in range(MAX_REDIRECTS + 1):
            resp = await client.get(url)
            nxt = _redirect_target(resp)
            if nxt is None:
                return resp
            url = nxt
        raise httpx.HTTPStatusError("too many redirects", request=resp.request, response=resp)

    @staticmethod
    def _grade_from(server: str, resp: httpx.Response) -> Grade:
        if resp.status_code != 200:
            detail = ""
            try:
                body = resp.json()
                detail = str(body.get("detail") or body.get("error") or "")[:160]
            except Exception:
                pass
            return Grade(server=server, report_url=report_url(server), fetched_at=time.time(),
                         error=f"HTTP {resp.status_code}" + (f": {detail}" if detail else ""))
        try:
            data = resp.json()
        except ValueError:
            return Grade(server=server, report_url=report_url(server), fetched_at=time.time(),
                         error="non-JSON response")
        if not isinstance(data, dict):
            return Grade(server=server, report_url=report_url(server), fetched_at=time.time(),
                         error="unexpected response shape")
        return Grade.from_response(server, data)

    # grades --------------------------------------------------------------

    def grade(self, server: str, *, force: bool = False) -> Grade:
        if not force:
            hit = self._cached_grade(server)
            if hit is not None:
                return hit
        try:
            url = grade_url(self.base_url, server)
        except ValueError as e:
            return self._store_grade(server, Grade(
                server=server, report_url=report_url(server), error=str(e),
                bad_endpoint=isinstance(e, UnparseableURLError)))
        try:
            with httpx.Client(**self._client_kwargs()) as client:
                resp = self._get(client, url)
            grade = self._grade_from(server, resp)
        except Exception as e:  # network, TLS, redirect policy, timeout
            grade = Grade(server=server, report_url=report_url(server), fetched_at=time.time(),
                          error=f"{type(e).__name__}: {str(e)[:160]}")
        return self._store_grade(server, grade)

    async def agrade(self, server: str, *, force: bool = False) -> Grade:
        if not force:
            hit = self._cached_grade(server)
            if hit is not None:
                return hit
        try:
            url = grade_url(self.base_url, server)
        except ValueError as e:
            return self._store_grade(server, Grade(
                server=server, report_url=report_url(server), error=str(e),
                bad_endpoint=isinstance(e, UnparseableURLError)))
        try:
            async with httpx.AsyncClient(**self._client_kwargs()) as client:
                resp = await self._aget(client, url)
            grade = self._grade_from(server, resp)
        except Exception as e:
            grade = Grade(server=server, report_url=report_url(server), fetched_at=time.time(),
                          error=f"{type(e).__name__}: {str(e)[:160]}")
        return self._store_grade(server, grade)

    # the server's own tools/list ------------------------------------------

    def _cached_served(self, endpoint: str) -> tuple[bool, list[dict] | None]:
        hit = self._served.get(endpoint)
        if hit and hit[0] > time.monotonic():
            return True, hit[1]
        return False, None

    def _store_served(self, endpoint: str, tools: list[dict] | None) -> list[dict] | None:
        ttl = self.cache_ttl if tools is not None else min(self.cache_ttl, 30.0)
        self._served[endpoint] = (time.monotonic() + ttl, tools)
        return tools

    @staticmethod
    def _mcp_headers(extra: dict[str, str] | None) -> dict[str, str]:
        h = dict(_MCP_HEADERS)
        h["User-Agent"] = _user_agent()
        if extra:
            h.update(extra)
        return h

    def served_tools(self, endpoint: str, *, headers: dict[str, str] | None = None,
                     force: bool = False) -> list[dict] | None:
        """``tools/list`` as the server serves it now (Streamable HTTP). None on failure."""
        if not force:
            hit, tools = self._cached_served(endpoint)
            if hit:
                return tools
        if not endpoint.lower().startswith("https://"):
            return self._store_served(endpoint, None)
        h = self._mcp_headers(headers)
        try:
            kw = self._client_kwargs()
            kw.pop("headers", None)
            with httpx.Client(**kw) as client:
                with client.stream("POST", endpoint, json=_INIT_BODY, headers=h) as resp:
                    init = _rpc_lines_reply(resp.iter_lines(), 1) if "text/event-stream" in (
                        resp.headers.get("content-type") or "") else _parse_rpc_text(
                            resp.read().decode("utf-8", "replace"), 1)
                    session = resp.headers.get("mcp-session-id")
                if not init or "result" not in init:
                    return self._store_served(endpoint, None)
                if session:
                    h["Mcp-Session-Id"] = session
                h["MCP-Protocol-Version"] = "2025-06-18"
                try:
                    client.post(endpoint, json={"jsonrpc": "2.0",
                                                "method": "notifications/initialized"},
                                headers=h)
                except Exception:
                    pass  # a notification; some servers answer 202, some 4xx. Either is fine.
                with client.stream("POST", endpoint, json=_LIST_BODY, headers=h) as resp:
                    listing = _rpc_lines_reply(resp.iter_lines(), 2) if "text/event-stream" in (
                        resp.headers.get("content-type") or "") else _parse_rpc_text(
                            resp.read().decode("utf-8", "replace"), 2)
            tools = ((listing or {}).get("result") or {}).get("tools")
            return self._store_served(endpoint, tools if isinstance(tools, list) else None)
        except Exception as e:
            logger.debug("tools/list from %s failed: %s", endpoint, e)
            return self._store_served(endpoint, None)

    async def aserved_tools(self, endpoint: str, *, headers: dict[str, str] | None = None,
                            force: bool = False) -> list[dict] | None:
        if not force:
            hit, tools = self._cached_served(endpoint)
            if hit:
                return tools
        if not endpoint.lower().startswith("https://"):
            return self._store_served(endpoint, None)
        h = self._mcp_headers(headers)
        try:
            kw = self._client_kwargs()
            kw.pop("headers", None)
            async with httpx.AsyncClient(**kw) as client:
                async with client.stream("POST", endpoint, json=_INIT_BODY, headers=h) as resp:
                    if "text/event-stream" in (resp.headers.get("content-type") or ""):
                        init = _rpc_lines_reply([ln async for ln in resp.aiter_lines()], 1)
                    else:
                        init = _parse_rpc_text((await resp.aread()).decode("utf-8", "replace"), 1)
                    session = resp.headers.get("mcp-session-id")
                if not init or "result" not in init:
                    return self._store_served(endpoint, None)
                if session:
                    h["Mcp-Session-Id"] = session
                h["MCP-Protocol-Version"] = "2025-06-18"
                try:
                    await client.post(endpoint, json={"jsonrpc": "2.0",
                                                      "method": "notifications/initialized"},
                                      headers=h)
                except Exception:
                    pass
                async with client.stream("POST", endpoint, json=_LIST_BODY, headers=h) as resp:
                    if "text/event-stream" in (resp.headers.get("content-type") or ""):
                        listing = _rpc_lines_reply([ln async for ln in resp.aiter_lines()], 2)
                    else:
                        listing = _parse_rpc_text(
                            (await resp.aread()).decode("utf-8", "replace"), 2)
            tools = ((listing or {}).get("result") or {}).get("tools")
            return self._store_served(endpoint, tools if isinstance(tools, list) else None)
        except Exception as e:
            logger.debug("tools/list from %s failed: %s", endpoint, e)
            return self._store_served(endpoint, None)


# ── the gate ──────────────────────────────────────────────────────────────────


class ToolGate:
    """Policy + lookups for one agent. Framework adapters wrap this.

    Args:
        base_url: AgentAvow API root (``/api/v1``).
        min_score: allow at or above this score (default 51, the floor of Safe
            to connect; 81, Trusted, is stricter).
        block_on: finding severities that fail the gate (default critical, high).
        fail_on: the answer that fails the gate — ``review`` (default: Review
            before you connect or Do not connect), ``do_not_connect``, or ``none``.
        on_fail: what a fail does — ``block`` (return a message in place of the
            tool result), ``confirm`` (ask before running), ``warn`` (run, log a
            warning), ``raise`` (raise :class:`ToolGateBlockedError`).
        cache_ttl: seconds a grade (and a served ``tools/list``) is reused.
        fail_closed: an AgentAvow API error is a fail (True) or an allow with a
            warning (False).
        tool_to_server: ``{tool name: server coordinate}`` — the explicit map.
        servers: ``{server name: server coordinate}`` — matched against the
            framework's notion of the serving server (a ``<name>_`` tool-name
            prefix, or ``metadata["mcp"]["server"]["name"]``).
        resolve_server: ``(tool_name, hint) -> coordinate | None`` for anything
            the two maps cannot express. ``hint`` carries what the adapter knows.
        served_tools: the ``tools/list`` each server served the agent, keyed by
            coordinate, or a callable returning it; used for the drift check.
        fetch_served: when no served definition is supplied, fetch ``tools/list``
            from the (https) server itself — the same definition the agent was
            served moments earlier (default True).
        unmapped: ``allow`` (default) or ``block`` a tool that maps to no server
            (a local function tool has no grade to check).
        confirm: ``(decision) -> bool`` used by ``on_fail="confirm"``; adapters
            fall back to their framework's own approval mechanism when None.
        on_warn: called with each warning string (default: ``logger.warning``).
    """

    def __init__(
        self,
        *,
        base_url: str = DEFAULT_BASE_URL,
        min_score: int = DEFAULT_MIN_SCORE,
        block_on: Iterable[str] = DEFAULT_BLOCK_ON,
        fail_on: str = DEFAULT_FAIL_ON,
        on_fail: str = "block",
        cache_ttl: float = DEFAULT_CACHE_TTL,
        fail_closed: bool = True,
        tool_to_server: dict[str, str] | None = None,
        servers: dict[str, str] | None = None,
        resolve_server: Callable[[str, dict], str | None] | None = None,
        served_tools: Any = None,
        fetch_served: bool = True,
        unmapped: str = "allow",
        confirm: Callable[[GateDecision], bool] | None = None,
        on_warn: Callable[[str], Any] | None = None,
        timeout: float = DEFAULT_TIMEOUT,
        transport: Any = None,
        headers: dict[str, str] | None = None,
        server_headers: dict[str, dict[str, str]] | None = None,
    ) -> None:
        if on_fail not in ON_FAIL_MODES:
            raise ValueError(f"on_fail must be one of {ON_FAIL_MODES}, got {on_fail!r}")
        if unmapped not in ("allow", "block"):
            raise ValueError("unmapped must be 'allow' or 'block'")
        if fail_on not in FAIL_ON_MODES:
            raise ValueError(f"fail_on must be one of {FAIL_ON_MODES}, got {fail_on!r}")
        self.fail_on = fail_on
        self.min_score = int(min_score)
        self.block_on = tuple(str(s).lower() for s in block_on)
        self.on_fail = on_fail
        self.fail_closed = bool(fail_closed)
        self.tool_to_server = dict(tool_to_server or {})
        self.servers = dict(servers or {})
        self.resolve_server = resolve_server
        self.served_tools = served_tools
        self.fetch_served = bool(fetch_served)
        self.unmapped = unmapped
        self.confirm = confirm
        self.on_warn = on_warn or (lambda msg: logger.warning("%s", msg))
        self.server_headers = dict(server_headers or {})
        self.client = TrustGateClient(base_url, timeout=timeout, cache_ttl=cache_ttl,
                                      transport=transport, headers=headers)

    # mapping -------------------------------------------------------------

    def resolve(self, tool_name: str, hint: dict | None = None) -> tuple[str | None, str]:
        """``(server coordinate or None, the tool's name on that server)``.

        ``hint`` may carry ``server_name`` (the framework's name for the serving
        server), ``endpoint`` (its URL) and ``mcp_name`` (the tool's unprefixed
        name).
        """
        hint = hint or {}
        mcp_name = str(hint.get("mcp_name") or tool_name)
        if tool_name in self.tool_to_server:
            return self.tool_to_server[tool_name], mcp_name
        endpoint = hint.get("endpoint")
        if isinstance(endpoint, str) and endpoint:
            return endpoint, mcp_name
        name = hint.get("server_name")
        if isinstance(name, str) and name in self.servers:
            return self.servers[name], mcp_name
        for sname, coord in self.servers.items():  # langchain-mcp-adapters' tool_name_prefix
            prefix = f"{sname}_"
            if tool_name.startswith(prefix) and len(tool_name) > len(prefix):
                return coord, tool_name[len(prefix):]
        if self.resolve_server is not None:
            coord = self.resolve_server(tool_name, dict(hint))
            if coord:
                return coord, mcp_name
        return None, mcp_name

    def unmapped_decision(self, tool_name: str) -> GateDecision:
        if self.unmapped == "block":
            return GateDecision(False, "unmapped",
                                f"AgentAvow blocked '{tool_name}': it maps to no server for "
                                "AgentAvow to check (unmapped='block'). Not run.", tool_name, None)
        return GateDecision(True, "unmapped",
                            f"'{tool_name}' maps to no server; not gated.", tool_name, None)

    # served definitions --------------------------------------------------

    def _explicit_served(self, server: str) -> tuple[bool, list[dict] | None]:
        src = self.served_tools
        if src is None:
            return False, None
        if callable(src):
            return True, src(server)
        return (True, src.get(server)) if isinstance(src, dict) else (False, None)

    @staticmethod
    def _pick(tools: list[dict] | None, mcp_name: str) -> dict | None:
        for t in tools or []:
            if isinstance(t, dict) and t.get("name") == mcp_name:
                return t
        return None

    def served_definition(self, server: str, mcp_name: str) -> dict | None:
        explicit, tools = self._explicit_served(server)
        if explicit:
            return self._pick(tools, mcp_name)
        if self.fetch_served and is_mcp(server):
            endpoint = parse_coordinate(server)[1]
            return self._pick(self.client.served_tools(
                endpoint, headers=self.server_headers.get(server)), mcp_name)
        return None

    async def aserved_definition(self, server: str, mcp_name: str) -> dict | None:
        explicit, tools = self._explicit_served(server)
        if explicit:
            return self._pick(tools, mcp_name)
        if self.fetch_served and is_mcp(server):
            endpoint = parse_coordinate(server)[1]
            return self._pick(await self.client.aserved_tools(
                endpoint, headers=self.server_headers.get(server)), mcp_name)
        return None

    # decisions -----------------------------------------------------------

    def _finish(self, decision: GateDecision) -> GateDecision:
        for w in decision.warnings:
            self.on_warn(w)
        return decision

    def check(self, tool_name: str, server: str, *, mcp_name: str | None = None,
              served_definition: dict | None = None) -> GateDecision:
        """Sync: grade the server and evaluate this call."""
        mcp_name = mcp_name or tool_name
        grade = self.client.grade(server)
        if served_definition is None and grade.error is None and grade.tool_digests:
            served_definition = self.served_definition(server, mcp_name)
        return self._finish(evaluate(
            tool_name, server, grade, min_score=self.min_score, block_on=self.block_on,
            fail_closed=self.fail_closed, served_definition=served_definition,
            fail_on=self.fail_on))

    async def acheck(self, tool_name: str, server: str, *, mcp_name: str | None = None,
                     served_definition: dict | None = None) -> GateDecision:
        """Async: grade the server and evaluate this call."""
        mcp_name = mcp_name or tool_name
        grade = await self.client.agrade(server)
        if served_definition is None and grade.error is None and grade.tool_digests:
            served_definition = await self.aserved_definition(server, mcp_name)
        return self._finish(evaluate(
            tool_name, server, grade, min_score=self.min_score, block_on=self.block_on,
            fail_closed=self.fail_closed, served_definition=served_definition,
            fail_on=self.fail_on))

    def action(self, decision: GateDecision) -> str:
        """``allow`` | ``block`` | ``confirm`` for a decision under ``on_fail``.

        ``warn`` resolves to ``allow`` after reporting; ``raise`` raises. A
        ``bad_endpoint`` decision is always ``block`` (or raises under ``raise``).
        """
        if decision.allow:
            return "allow"
        if self.on_fail == "raise":
            raise ToolGateBlockedError(decision)
        if decision.outcome == "bad_endpoint":
            return "block"  # never sent, never checked: no warn or confirm lets it run
        if self.on_fail == "warn":
            self.on_warn(decision.reason)
            return "allow"
        if self.on_fail == "confirm":
            if self.confirm is not None:
                return "allow" if self.confirm(decision) else "block"
            return "confirm"
        return "block"


__all__ = [
    "CredentialedURLError", "DECISION_PHRASES", "DEFAULT_BASE_URL", "DEFAULT_BLOCK_ON",
    "DEFAULT_CACHE_TTL", "DEFAULT_FAIL_ON", "DEFAULT_MIN_SCORE", "DEFAULT_TIMEOUT",
    "GateDecision", "Grade", "UnparseableURLError", "display_server", "public_endpoint",
    "safe_api_headers",
    "ToolGate", "ToolGateBlockedError", "TrustGateClient", "UnhashableError", "evaluate",
    "grade_url", "jcs", "parse_coordinate", "report_url", "served_tool_digest",
    "UNBOUND_DIGEST", "served_tool_key", "tool_digest", "tool_key",
]
