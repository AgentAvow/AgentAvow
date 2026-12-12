"""Shared safe / needs-review verdict derivation.

ONE source of truth for the binary verdict and its machine-readable reason, so the
public API JSON (`PublicScanResponse`) and the MCP connector (`mcp_streamable`) can
never disagree about whether a target is "safe to connect" or why.

Pure functions over a scan-result dict — no I/O, no side effects (one setting,
``scanner_review_high_dependency_advisories``, is read lazily by ``decide()``). The dict
shape is the same whether it comes straight from the scanner (API) or round-trips
through the public JSON (MCP), so both callers get identical answers.

Hard rule: adoption/popularity is NEVER a verdict input (popular != safe). The verdict
is code-analysis only, matching the signed trust_score.
"""
from __future__ import annotations

import math

# The old binary rule's score bar, kept for ``is_safe_legacy`` and the MCP connector's
# legacy fields; the answer itself is ``decide()`` (Safe can read from 51).
SAFE_BAR = 81


def is_safe(data: dict) -> bool:
    """True iff the three-way decision is Safe to connect (``decide(data)``).

    Since 2026-10-08 the binary ``verdict`` follows ``decide()`` on every surface (Kenne:
    "make everything the same across the board"), so a result never reads ``safe`` in
    one field and Review in another (e.g. a deprecated package scoring 84, or a clean
    thin-coverage 74). The old score-bar rule survives as ``is_safe_legacy``.
    """
    return decide(data).decision == DECISION_SAFE


def is_safe_legacy(data: dict) -> bool:
    """The pre-2026-10-08 binary rule: trust_score >= SAFE_BAR AND no critical/high finding.

    Prefers the authoritative ``certified.checks.no_critical_or_high`` flag; falls back
    to scanning the (severity-sorted) findings items when that flag is absent.
    """
    score = int(data.get("trust_score") or 0)
    items = (data.get("findings") or {}).get("items") or []
    checks = (data.get("certified") or {}).get("checks") or {}
    no_blocking = checks.get("no_critical_or_high")
    if not isinstance(no_blocking, bool):
        no_blocking = not any(i.get("severity") in ("critical", "high") for i in items)
    return score >= SAFE_BAR and bool(no_blocking) and not sandbox_alarm(data)


def sandbox_alarm(data: dict) -> bool:
    """True when the behavioral sandbox caught something that must block a 'safe' call:
    a leaked canary credential, or a high/critical behavioral finding. Reads the public
    ``behavioral`` block (absent/pending → False)."""
    b = data.get("behavioral")
    if not isinstance(b, dict) or not b.get("ran"):
        return False
    if is_advisory_block(b):
        return False
    if b.get("canary_exfil"):
        return True
    return any(str(f.get("severity")) in ("critical", "high")
               for f in (b.get("findings") or []) if isinstance(f, dict))


def certified_with_sandbox(certified: dict | None, behavioral: dict | None) -> dict:
    """The ``certified`` block as served: check 4 (``no_critical_or_high``) also counts a
    live sandbox run, by the same rule as ``decide()`` (``sandbox_alarm``: the run ran,
    is not pending, is not the advisory live probe, and caught a critical/high finding
    or a leaked canary credential). The scanner computes the block before the sandbox
    answers, so without this the check read True beside an answer citing a sandbox high
    (server-puppeteer, 2026-11-11). Unsigned response field; never touches the JWS.
    Returns a new dict; the input is not modified."""
    cert = dict(certified or {})
    checks = dict(cert.get("checks") or {})
    b = behavioral if isinstance(behavioral, dict) else None
    if (not checks or b is None or b.get("pending") is True
            or not sandbox_alarm({"behavioral": b})):
        return cert
    checks["no_critical_or_high"] = False
    cert["checks"] = checks
    cert["eligible"] = False
    return cert


def _version_key(v: str) -> tuple:
    """A loose sort key for release strings ("1.10.0" > "1.9.2"); never raises."""
    parts = []
    for p in str(v).lstrip("v").split("."):
        num = "".join(ch for ch in p if ch.isdigit())
        parts.append((int(num) if num else 0, p))
    return tuple(parts)


def _is_date_version(v: str) -> bool:
    """A date-numbered release: its first part is a year (2025.9.24, 2026.8.31)."""
    head = str(v).lstrip("v").split(".", 1)[0]
    return len(head) == 4 and head.isdigit() and 1990 <= int(head) <= 2100


def _highest_fix(advisories: list[dict]) -> str | None:
    """The release that fixes ALL the listed advisories = the highest ``fixed_in``
    (Kenne, 2026-10-19: an own advisory reads Review and names the fixed version).
    When the fixes mix date-numbered releases (2026.8.31) with ordinary ones (2.0.1),
    names none: a year sorts above any 2.x, so "the highest" would point users of one
    release line at the other line (server-everything, GHSA-mvf5-2qqv-rg3c)."""
    fixes = [str(a.get("fixed_in")) for a in advisories if a.get("fixed_in")]
    if not fixes:
        return None
    if len({_is_date_version(f) for f in fixes}) > 1:
        return None
    return max(fixes, key=_version_key)


# A published advisory against the scanned version with a CVSS base score of 9.0 or more
# (critical) answers Do not connect (Kenne, 2026-11-18); below that it reads Review. When
# the advisory carries no CVSS score, its own "critical" severity label stands in.
CRITICAL_CVSS = 9.0
_ADVISORY_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "moderate": 2, "low": 1}


def _advisory_cvss(a: dict) -> float | None:
    """The advisory's CVSS base score (0-10), or None when it carries none."""
    v = a.get("cvss")
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not 0 < v <= 10:
        return None
    return float(v)


def _advisory_label(a: dict) -> str:
    """The advisory's own severity label, lowercased; anything but a string is missing."""
    v = a.get("severity")
    return v.lower() if isinstance(v, str) else ""


def advisory_is_critical(a: dict) -> bool:
    """CVSS 9.0 or more; without a score, the advisory's own "critical" label."""
    c = _advisory_cvss(a)
    if c is not None:
        return c >= CRITICAL_CVSS
    return _advisory_label(a) == "critical"


def _advisory_rank(a: dict) -> tuple:
    c = _advisory_cvss(a)
    return (advisory_is_critical(a),
            _ADVISORY_SEV_RANK.get(_advisory_label(a), 0),
            c if c is not None else -1.0)


def _lead_advisory(advisories: list[dict]) -> dict | None:
    """The most severe advisory (critical first, then the severity label, then CVSS);
    the first one wins a tie."""
    best = None
    for a in advisories:
        if best is None or _advisory_rank(a) > _advisory_rank(best):
            best = a
    return best


def _advisory_name(a: dict) -> str:
    """The id a reader looks up: the CVE when the advisory has one, else its own id."""
    aliases = a.get("aliases")
    ids = [a.get("id")] + (aliases if isinstance(aliases, list) else [])
    ids = [str(i) for i in ids if isinstance(i, str) and i.strip()]
    return next((i for i in ids if i.upper().startswith("CVE-")), ids[0] if ids else "")


def known_vulnerability_phrase(advisories: list[dict], critical: bool = False) -> str:
    """``known vulnerability CVE-2026-1 affects this version (fixed in 2.0.1)``: the
    published advisories that affect the scanned version, by name, for the reason line.
    ``critical`` leads with the critical one and its CVSS score."""
    lead = _lead_advisory(advisories)
    if lead is None:
        return ""
    name = _advisory_name(lead)
    more = len(advisories) - 1
    details = []
    c = _advisory_cvss(lead)
    if critical and c is not None:
        details.append(f"CVSS {math.floor(c * 10 + 0.5) / 10:.1f}")
    fix = _highest_fix(advisories)
    if fix:
        details.append(f"fixed in {fix}")
    tail = f" ({'; '.join(details)})" if details else ""
    noun = "critical known vulnerability" if critical else "known vulnerability"
    if not name:
        return ("a published advisory affects this version" if more <= 0
                else f"{more + 1} published advisories affect this version") + tail
    if more > 0:
        return (f"{noun} {name} and {more} more "
                f"{'advisory' if more == 1 else 'advisories'} affect this version{tail}")
    return f"{noun} {name} affects this version{tail}"


def is_advisory_block(b: dict) -> bool:
    """True for a ``behavioral`` block that is advisory only — the opt-in live probe of a
    remote MCP server (``plan == "live-probe"``). Its findings are reported, never a
    verdict input: nobody can reproduce a live server's answers."""
    return isinstance(b, dict) and (b.get("plan") == "live-probe" or b.get("advisory") is True)


def verdict_reason(data: dict, safe: bool | None = None) -> str:
    """Machine-readable 'why' behind the verdict:

    - ``clean``             — safe.
    - ``blocking_findings`` — held back by a critical/high finding (real risk).
    - ``sandbox_finding``   — the behavioral sandbox caught it (undeclared egress,
                              a read-only tool that wrote, a leaked canary credential).
    - ``known_vulnerability`` — a published advisory (GHSA/CVE) affects this version.
    - ``deprecated``        — no risk found; the maintainer retired the package.
    - ``thin_coverage``     — no risk found, but too little code to inspect (0-7 files),
                              or a package whose code ships as a few large
                              bundled files not read in full (``bundled_reason``).
    - ``low_signals``       — no risk found, held down by non-finding signals
                              (maintainer/provenance/adoption), not detected risk.

    Pass ``safe`` if already computed to avoid recomputing it.
    """
    if safe is None:
        safe = is_safe(data)
    if safe:
        return "clean"
    items = (data.get("findings") or {}).get("items") or []
    if any(i.get("severity") in ("critical", "high") for i in items):
        return "blocking_findings"
    if sandbox_alarm(data):
        return "sandbox_finding"
    if any(i.get("category") == "known_vulnerability" for i in items) or any(
            a.get("affects_scanned_version") for a in (data.get("advisories") or [])
            if isinstance(a, dict)):
        return "known_vulnerability"
    dep = data.get("deprecation")
    if isinstance(dep, str) and dep.strip():
        return "deprecated"
    files = (data.get("metadata") or {}).get("files_scanned")
    thin = isinstance(files, int) and not isinstance(files, bool) and 0 <= files < 8
    return "thin_coverage" if thin else "low_signals"


def verdict_label(safe: bool) -> str:
    """The stable public string for the binary state."""
    return "safe" if safe else "needs_review"


# ── The three-phrase decision ─────────────────────────────────────────────────────
# ONE rule for what every surface leads with (enterprise plan, LOCKED 2026-10-07):
#
#   do_not_connect  "Do not connect"            a blocking critical defect (static) other
#                                               than a hardcoded credential, a
#                                               planted credential leaving the sandbox or
#                                               any other critical sandbox finding, a
#                                               known-malicious dependency / OpenSSF MAL
#                                               advisory on this version, a published
#                                               advisory on this version with CVSS 9.0 or
#                                               more (or labelled critical when it has no
#                                               score; Kenne, 2026-11-18)
#   review          "Review before you connect" a blocking critical hardcoded
#                                               credential (category ``secret``) alone, a
#                                               blocking high defect (static or
#                                               sandbox), any other published advisory
#                                               affecting the scanned version (every
#                                               reason names one by id), deprecation, a score
#                                               under 51, or a scan that could not read
#                                               what it exists to read (an MCP tool list,
#                                               no code at all after a tree / fetch
#                                               failure, an agent-instruction file over
#                                               the cap, a file a skill links, a model's
#                                               custom code)
#                                               , a critical known vulnerability in a
#                                               runtime dependency it ships (dev-only
#                                               dependencies are never queried; a high one
#                                               only with
#                                               ``scanner_review_high_dependency_advisories``);
#                                               too little code to check (fewer than 8
#                                               files read; Kenne, 2026-12-04)
#   safe            "Safe to connect"           otherwise. A live MCP server, an A2A card
#                                               and an x402 listing are read in full by what
#                                               they are (tool definitions, the card, the
#                                               listing), so a small file count there is not
#                                               thin coverage; their reasons say what was
#                                               not seen.
#
# Derived from the APPLIED data (after ``_apply_behavioral_score``; ``behavioral`` is the
# block as returned to users) so the phrase and the score agree. Adoption is never an
# input. Advisory sandbox results never count: a live probe of a remote server
# (``is_advisory_block``), a run that did not happen, needed credentials or timed out
# contributes no finding. A capability (``kind == "capability"``) is never a defect.
# While ``behavioral.pending`` is true the decision is provisional (``final=False``) and
# the reason says the sandbox is still running (or, ``state == "queued"``, waiting for a
# slot). The API stops saying pending after a while (``slots.PENDING_MAX_AGE``), so a
# busy or down sandbox can't keep a decision provisional for hours.
#
# UNSIGNED: the decision rides beside the signed verdict; it is not in the JWS.
# TS twin: ``decide()`` in ``web/src/components/trust/gradeSystem.ts`` — the two must
# produce byte-identical output (``tests/test_decision.py`` runs both on one table).

DECISION_SAFE = "safe"
DECISION_REVIEW = "review"
DECISION_DO_NOT_CONNECT = "do_not_connect"
DECISION_VALUES = (DECISION_SAFE, DECISION_REVIEW, DECISION_DO_NOT_CONNECT)
# How severe each answer is: Do not connect > Review > Safe. No answer (None, or an
# unknown value) ranks below Safe. TS twin: DECISION_SEVERITY in gradeSystem.ts.
DECISION_SEVERITY = {DECISION_SAFE: 1, DECISION_REVIEW: 2, DECISION_DO_NOT_CONNECT: 3}


def worse_decision(a: str | None, b: str | None) -> str | None:
    """The worse of two stored answers (a max over DECISION_SEVERITY, no new logic).
    On a tie, or when neither is an answer, ``a`` wins. A skill collection's answer
    leads its repo's when ``worse_decision(repo, skill)`` is not ``repo`` (owner
    decision 2026-12-04). TS twin: ``worseDecision`` in gradeSystem.ts."""
    sa, sb = DECISION_SEVERITY.get(a or "", 0), DECISION_SEVERITY.get(b or "", 0)
    return b if sb > sa else a

REVIEW_SCORE_FLOOR = 51  # below this, accumulated findings alone mean "review"
THIN_COVERAGE_FILES = 8  # fewer static files than this = too little code to check
PENDING_SUFFIX = "; sandbox still running"
# Pending because every sandbox slot is busy (``behavioral.state == "queued"``), not
# because a run is going. Past the pending age limit the API stops saying pending.
QUEUED_SUFFIX = "; waiting for a sandbox slot"
# Thin coverage reads Review (Kenne, 2026-12-04; before that it read Safe with
# "nothing found; little code to inspect", #19): a few files read is not enough to call a
# tool safe. ``thin_reason(files)`` names the count.
THIN_REASON_PREFIX = "too little code to check"
# ``Decision.kind`` / the API's ``review_kind`` for that Review.
REVIEW_KIND_THIN = "thin_coverage"
# Thin coverage at zero files: the package was read and held no code to scan (a
# metapackage whose code ships in a dependency, an image read only to its config).
THIN_REASON_NO_CODE = "too little code to check: no files read"
# The same Review for a published package read from its artifact (``coverage.scan_depth``
# "artifact"; not a GitHub repo) when fewer than 8 files were read
# and the scan also met files over 500 KB (``coverage_gaps.oversized_files``: source read
# only at its head and tail, or skipped at unpack): the code ships as a few large bundled
# files (npm/mcp-remote's dist/ chunks), not as too little code. Same decision and
# ``review_kind``; only the words differ. A repo's big blobs are often specs or docs, so
# a repo keeps the plain thin reason.
BUNDLED_REASON_PREFIX = "code ships as a few large bundled files"
# A container image whose layers gave no app files to read: only its config was read.
THIN_REASON_IMAGE_CONFIG = "too little code to check: only the image config was read"
# A live MCP server scan reads the served tool definitions only (files = tools).
THIN_REASON_REMOTE_MCP = "tool definitions clean; server code not inspected"
# A remote MCP server whose tools/list could not be read (error, timeout, transport
# failure) reads Review: the tool definitions are what we exist to read (Kenne, 10-20).
TOOL_LIST_UNREAD_REASON = "the server's tool list could not be read"
# The same rule for a tool list read only in part: a later page failed or was too
# large, a cursor repeated, or the page cap was reached (``tool_list_paged``).
TOOL_LIST_PAGED_REASON = "only part of the server's tool list could be read"
# An advertised resources/ or prompts/list that could not be read, or was too large to
# read: prompt and resource text is injection surface an agent reads (Kenne, 10-20).
RESOURCE_LIST_UNREAD_REASON = "the server's resource list could not be read"
PROMPT_LIST_UNREAD_REASON = "the server's prompt list could not be read"
RESOURCE_PROMPT_LISTS_UNREAD_REASON = "the server's resource and prompt lists could not be read"
# Skills a live MCP server ships (io.modelcontextprotocol/skills, src/scanner/mcp_skills.py):
# a skill is instructions an agent follows, so one not read in full reads Review, and so
# does a skill with nothing to pin the checked version to (generated on request, or a
# manifest file without a sha256 digest and size).
SKILL_LIST_UNREAD_REASON = "the server's skill list could not be read"
SERVER_SKILL_UNREAD_REASON = "a skill the server ships could not be read"
SERVER_SKILL_FILE_UNREAD_REASON = "a file in a skill the server ships could not be read"
DYNAMIC_SKILL_REASON = ("a skill the server ships has no digest to pin it, so an agent may get "
                        "a different version than the one checked")
# The same principle for the other things we exist to read (partial-coverage audit,
# 2026-10-20). Each reads Review with its own reason; disclosure-only gaps stay Safe.
# No file read because the tree or every fetch failed (an outage, not an empty
# metapackage: THIN_REASON_NO_CODE stays Safe for one).
CODE_UNREAD_REASON = "the scan could not read the code"
# A published package over the download cap (pymupdf's 65 MB wheels, 11-12): nothing was
# read, so it reads Review with the size, never an error page. Padding past the cap is cheap.
PACKAGE_TOO_LARGE_REASON = "the package is over our 50 MB download limit, so its code was not read"


def thin_reason(files: int) -> str:
    """``too little code to check: 3 files read`` (``no files read`` at zero)."""
    if files <= 0:
        return THIN_REASON_NO_CODE
    return f"{THIN_REASON_PREFIX}: {files:,} file{'' if files == 1 else 's'} read"


def bundled_reason(files: int, oversized: int) -> str:
    """``code ships as a few large bundled files: 6 files read, 2 over 500 KB not fully
    read``."""
    return (f"{BUNDLED_REASON_PREFIX}: {files:,} file{'' if files == 1 else 's'} read, "
            f"{oversized:,} over 500 KB not fully read")


def _read_from_package(data: dict) -> bool:
    """The scan read a published package's artifact (``coverage.scan_depth`` "artifact"),
    not a GitHub repo, a live server or a listing."""
    cov = data.get("coverage")
    return isinstance(cov, dict) and cov.get("scan_depth") == "artifact"


def is_thin_reason(reason: str) -> bool:
    """True for either wording of the thin-coverage Review reason."""
    return reason.startswith(THIN_REASON_PREFIX) or reason.startswith(BUNDLED_REASON_PREFIX)


# A known vulnerability in a runtime dependency the tool ships reads Review (Kenne,
# 2026-12-04). Critical always; high only when the setting
# ``scanner_review_high_dependency_advisories`` is on (off by default). Only the
# supply-chain pass's findings count (``Vulnerable dependency: <name>@<version> (<id>)``):
# they come from production lockfiles with dev-only dependencies left out, and an
# advisory whose fix the pinned version already has is dropped there. The legacy regex
# check names no version or advisory and is never a decision input.
DEP_VULN_PREFIX = "Vulnerable dependency: "


def review_high_dependency_advisories() -> bool:
    """The ``scanner_review_high_dependency_advisories`` setting (False when settings
    cannot be read: a CLI or test without the app config)."""
    try:
        from src.config import settings
        return bool(getattr(settings, "scanner_review_high_dependency_advisories", False))
    except Exception:  # noqa: BLE001 — a missing config never makes the answer stricter
        return False


def _dep_vuln_parts(i: dict) -> tuple[str, str, str] | None:
    """(name, version, advisory id) of a supply-chain dependency advisory, else None."""
    name = str(i.get("name") or "")
    if not name.startswith(DEP_VULN_PREFIX):
        return None
    try:
        coord, vid = name[len(DEP_VULN_PREFIX):].rsplit(" (", 1)
        pkg, version = coord.rsplit("@", 1)
    except ValueError:
        return None
    vid = vid[:-1] if vid.endswith(")") else vid
    pkg, version, vid = pkg.strip(), version.strip(), vid.strip()
    if not (pkg and version and vid):
        return None
    return pkg, version, vid


def is_shipped_dependency_vuln(i: dict, severities: tuple[str, ...] = ("critical",)) -> bool:
    """A known vulnerability at ``severities`` in a runtime dependency the tool ships:
    a supply-chain dependency advisory (named with version and advisory id), not a
    capability, not known-malicious (that is Do not connect), not tagged as outside what
    the consumer installs (``shipped`` / ``installed`` False)."""
    if not isinstance(i, dict) or i.get("category") != "dependency":
        return False
    if i.get("kind") == "capability" or _is_malicious_item(i):
        return False
    if i.get("shipped") is False or i.get("installed") is False:
        return False
    if str(i.get("severity") or "").lower() not in severities:
        return False
    return _dep_vuln_parts(i) is not None


def _dep_vuln_severities(high: bool | None = None) -> tuple[str, ...]:
    if high is None:
        high = review_high_dependency_advisories()
    return ("critical", "high") if high else ("critical",)


def dependency_vuln_reason(items: list, severity: str) -> str:
    """``a dependency it ships has a critical known vulnerability: lodash 4.17.20
    (GHSA-…)`` for the listed advisories at ``severity`` (one dependency named, with up
    to two advisory ids; the rest counted)."""
    groups: dict[tuple[str, str], list[str]] = {}
    for i in items:
        parts = _dep_vuln_parts(i)
        if parts is None:
            continue
        ids = groups.setdefault((parts[0], parts[1]), [])
        if parts[2] not in ids:
            ids.append(parts[2])
    if not groups:
        return ""
    (pkg, version), ids = next(iter(groups.items()))
    shown = ", ".join(ids[:2]) + (f" and {len(ids) - 2} more" if len(ids) > 2 else "")
    lead = f"{pkg} {version} ({shown})"
    if len(groups) == 1:
        noun = (f"a {severity} known vulnerability" if len(ids) == 1
                else f"{severity} known vulnerabilities")
        return f"a dependency it ships has {noun}: {lead}"
    return (f"{len(groups):,} dependencies it ships have {severity} known vulnerabilities, "
            f"including {lead}")


def package_too_large_reason(mb: int) -> str:
    if mb > 0:
        return (f"the package is {mb:,} MB, over our 50 MB download limit, so its code was "
                "not read")
    return PACKAGE_TOO_LARGE_REASON
# An agent-instruction file (SKILL.md, AGENTS.md, CLAUDE.md, mcp.json, server.json) over
# the 500 KB read cap: padding it is the published evasion, and it is what agents read.
AGENT_FILE_UNREAD_REASON = "an agent instruction file was too large to read"
# A file SKILL.md links (too large, past the file cap, or not fetched).
SKILL_REF_UNREAD_REASON = "a file the skill's instructions use could not be read"
# A Hugging Face model's custom .py (too large, past the file cap, or not fetched):
# custom code runs on load with trust_remote_code.
CUSTOM_CODE_UNREAD_REASON = "the model's custom code could not be read"
# Encoded text in an agent-facing file or description past the scan's decode budget
# (src/scanner/encoded_instructions.py): padding past the cap is the cheap evasion.
ENCODED_TEXT_UNREAD_REASON = "encoded text the agent reads could not all be decoded"
# An A2A Agent Card that carries a signature we could not verify (src/scanner/a2a_scan.py
# ``card_signature_unverified``). Review, never Do not connect: A2A 1.0 §8.4 contradicts
# itself on which default-valued fields are signed, so honest verifiers disagree.
CARD_SIGNATURE_UNVERIFIED_REASON = "the agent card's signature could not be verified"
# An A2A Agent Card scan reads the card only (files = skills); the agent's code is not
# seen, whatever the skill count.
A2A_CLEAN_REASON = "agent card clean; agent code not inspected"
A2A_FOUND_REASON = "no critical or high findings in its agent card"
# An x402 endpoint read from its public Bazaar listing (src/scanner/x402_scan.py): the
# reason says what was read, so a Safe never reads as an audit of the backend (design
# review 2026-11-11).
# The "code isn't visible" clause is the x402_code_unread coverage note, so it shows on
# every x402 result (Safe reason suffix, and the coverage notes on Review results).
X402_CLEAN_REASON = "nothing found in the listing"
X402_FOUND_REASON = "no critical or high findings in the listing"
X402_CODE_UNREAD_NOTE = "the endpoint's code isn't visible"

# A hardcoded credential shipped in a tool (category ``secret``, e.g. an AWS key in
# yt-dlp's extractors) exposes the vendor whose key leaked, not the person installing
# the tool, so on its own it caps at Review, never Do not connect (Kenne, 2026-10-19).
# A secret alongside any other blocking critical is still Do not connect.
# Category ``secret`` is ONLY for a hardcoded credential value. A rule that reads or
# sends the user's credentials (exfiltration) must never use it, or it would inherit
# this cap; tests/test_secret_category_guard.py pins every emitter.
SECRET_CATEGORY = "secret"
SECRET_REASON_ONE = "a hardcoded credential{where} (it exposes the vendor's key, not yours)"
SECRET_REASON_MANY = "{n} hardcoded credentials{where} (they expose the vendor's keys, not yours)"

# Human names for the sandbox rules a reason can cite.
_BEHAVIORAL_LABELS = {
    "behavioral_undeclared_egress": "undeclared network call",
    "ssrf_internal_fetch": "fetched an internal network address",
    "annotation_readonly_violated": "a read-only tool wrote files",
    "credential_canary_exfiltrated": "a planted credential left the sandbox",
}


class Decision:
    """The three-phrase decision: ``decision`` (safe | review | do_not_connect),
    ``final`` (False while the sandbox is still running), ``reason`` (one short
    sentence naming the single triggering condition)."""

    __slots__ = ("decision", "final", "reason", "kind")

    def __init__(self, decision: str, final: bool, reason: str, kind: str = "") -> None:
        self.decision = decision
        self.final = final
        self.reason = reason
        # A machine-readable class for a Review that rests on coverage rather than a
        # finding: ``thin_coverage`` (too little code to check), else "". The API
        # returns it as ``review_kind``; it is not part of ``as_dict`` or equality.
        self.kind = kind

    def as_dict(self) -> dict:
        """The three unsigned API fields."""
        return {"decision": self.decision, "decision_final": self.final,
                "decision_reason": self.reason}

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Decision) and self.as_dict() == other.as_dict()

    def __repr__(self) -> str:
        return f"Decision({self.decision!r}, final={self.final!r}, reason={self.reason!r})"


def _int(v: object) -> int:
    if isinstance(v, bool):
        return int(v)
    if isinstance(v, (int, float)):
        try:
            return int(v)
        except (ValueError, OverflowError):
            return 0
    if isinstance(v, str):
        try:
            return int(float(v.strip()))
        except (ValueError, OverflowError):
            return 0
    return 0


def _label(name: object) -> str:
    """A finding name as reason text: trimmed to 70 chars, first letter lowered unless
    it starts an acronym (``API key`` stays, ``Hardcoded`` -> ``hardcoded``)."""
    s = " ".join(str(name or "").split())
    if not s:
        return "unnamed finding"
    if len(s) > 70:
        s = s[:69].rstrip() + "…"
    if len(s) > 1 and s[0].isupper() and not s[1].isupper():
        s = s[0].lower() + s[1:]
    return s


def _strip_mal_prefix(name: object) -> str:
    """``Known-malicious package: evil@1.0 (MAL-1)`` -> ``evil@1.0 (MAL-1)``."""
    s = str(name or "")
    if s.lower().startswith("known-malicious package:"):
        s = s.split(":", 1)[1]
    return s


def _is_malicious_item(i: dict) -> bool:
    return (i.get("kind") != "capability"
            and "malicious" in str(i.get("name") or "").lower())


def _is_blocking_item(i: dict) -> bool:
    """Item-level mirror of ``scan._finding_is_blocking`` for shapes that carry only
    the public items (the authoritative headline counts are preferred when present)."""
    if _is_malicious_item(i):
        return True
    if i.get("kind") == "capability" or i.get("installed") is False:
        return False
    cat = i.get("category")
    if cat == "install_hook":
        return True
    if cat == "dependency":
        return False
    return i.get("shipped") is not False


def _surface_is(data: dict, surface: str) -> bool:
    for key in ("coverage", "surface_detail"):
        block = data.get(key)
        if isinstance(block, dict) and block.get("surface") == surface:
            return True
    return False


def _exact_int(v: object) -> int | None:
    return v if isinstance(v, int) and not isinstance(v, bool) else None


# ``coverage.skill_repo`` counts that must all be 0 for the exemption
# (``scan.repo_skill_layout``): nothing but housekeeping outside the skill's folder,
# every file of the skill and every file SKILL.md names read, no symlink, no submodule,
# no path the repo's own scan config excludes, and the whole skill graded as the skill
# scan grades it (SKILL.md and every member, scripts included).
SKILL_REPO_ZERO_KEYS = ("files_outside", "skill_files_unread", "symlinks", "submodules",
                        "owner_excludes", "skill_ungraded")


def single_skill_repo_read_in_full(data: dict) -> bool:
    """A GitHub repo scan of a repo that is ONE Agent Skill, read in full, with nothing
    found at medium or above (Kenne, 2026-12-05): like a skill checked on its own
    (surface ``openclaw``), its small file count is not thin coverage. Strict: any
    missing or odd field reads False. All of:

    * ``coverage.surface`` is ``github`` (a repo scan, not a package it maps to);
    * ``coverage.skill_repo`` (``scan.repo_skill_layout``, signed with ``coverage``)
      says the tree holds exactly one SKILL.md, nothing but repo housekeeping sits
      outside the skill's folder (read or not), every file of the skill and every file
      SKILL.md names was read, and the tree has no symlink, no submodule and no path
      the repo's own scan config excludes (``SKILL_REPO_ZERO_KEYS``);
    * that SKILL.md was read (it is in ``tool_digests``) and no other SKILL.md was;
    * every selected file was read: ``files_scanned`` is at least 1 and equals
      ``total_scannable_files``, the scan is not ``sampled`` and ``coverage_gaps`` is
      empty;
    * nothing at medium or above: the findings counts are all zero and no listed
      finding is medium or above (capabilities aside).

    The TS twin is ``singleSkillRepoReadInFull`` in gradeSystem.ts."""
    if not isinstance(data, dict):
        return False
    cov = data.get("coverage")
    if not isinstance(cov, dict) or cov.get("surface") != "github":
        return False
    sd = data.get("surface_detail")
    if isinstance(sd, dict) and sd.get("surface") not in (None, "github"):
        return False
    lay = cov.get("skill_repo")
    if not isinstance(lay, dict):
        return False
    md = lay.get("skill_md")
    if not isinstance(md, str) or not md:
        return False
    if _exact_int(lay.get("skill_mds")) != 1:
        return False
    if any(_exact_int(lay.get(k)) != 0 for k in SKILL_REPO_ZERO_KEYS):
        return False
    digests = data.get("tool_digests")
    if not isinstance(digests, dict) or md not in digests:
        return False
    # Another file named SKILL.md (any case) was read: a collection, not one skill.
    if any(isinstance(k, str) and k != md and k.rsplit("/", 1)[-1].lower() == "skill.md"
           for k in digests):
        return False
    meta = data.get("metadata")
    if not isinstance(meta, dict):
        return False
    files = _exact_int(meta.get("files_scanned"))
    if files is None or files < 1 or _exact_int(meta.get("total_scannable_files")) != files:
        return False
    if meta.get("sampled") is not False:
        return False
    gaps = data.get("coverage_gaps")
    if gaps is not None and gaps != {}:
        return False
    findings = data.get("findings")
    if not isinstance(findings, dict):
        return False
    for k in ("critical", "critical_all", "high", "high_all", "medium"):
        if k in findings and _exact_int(findings.get(k)) != 0:
            return False
    items = findings.get("items")
    if items is not None and not isinstance(items, list):
        return False
    for i in items or []:
        if not isinstance(i, dict):
            return False
        if (str(i.get("severity") or "").lower() in ("critical", "high", "medium")
                and i.get("kind") != "capability"):
            return False
    return True


def _is_remote_mcp(data: dict) -> bool:
    """A live MCP server scan (``scan_mcp``): only the served tool definitions were
    read, no server code. Marked ``coverage.surface == "mcp"`` (or the same in
    ``surface_detail``); a stdio MCP package scanned from npm/PyPI is not this."""
    for key in ("coverage", "surface_detail"):
        block = data.get(key)
        if isinstance(block, dict) and block.get("surface") == "mcp":
            return True
    return False


# ── Where the leading finding sits (wording only) ─────────────────────────────────
# "3 critical findings, including curl/wget piped to shell" read as "this package runs
# curl|bash when installed" even when the command ships in instructions it hands an
# agent. The reason names the leading finding's place. Path rules only (pure; the TS
# twin ``findingWhere`` in gradeSystem.ts must match).
WHERE_CODE = " in its code"
WHERE_INSTALL = " in its install script"
WHERE_AGENTS = " in instructions it gives agents"
WHERE_TOOLS = " in its tool definitions"
WHERE_DEPENDENCY = " in a dependency"
WHERE_CARD = " in its agent card"
WHERE_LISTING = " in its listing"  # an x402 endpoint's Bazaar listing
WHERE_LIVE_PAYMENT = " in its live payment request"  # x402 phase 2: the live 402 reply
WHERE_DEVCONTAINER = " in its dev container setup"

# Files an agent is handed as instructions (mirrors src.scanner.package_context).
_AGENT_FILE_NAMES = frozenset({
    "skill.md", "agents.md", "agent.md", "claude.md", "gemini.md", "copilot-instructions.md",
    ".cursorrules", ".windsurfrules", ".clinerules", "llms.txt", "llms-full.txt",
    "mcp.json", ".mcp.json", "server.json", "ai-plugin.json", "manifest.json",
    "plugin.json", "marketplace.json", "tools.json", "smithery.yaml", "smithery.yml",
    "agents.yaml", "agents.yml", "tasks.yaml", "tasks.yml",
})
_AGENT_DIRS = frozenset({
    "skills", "skill", ".claude", ".claude-plugin", ".cursor", ".windsurf", ".agents",
    ".codex", ".gemini", "agents", "prompts", "instructions", "commands",
})
_TEXT_EXTS = (".md", ".mdc", ".txt", ".yaml", ".yml", ".json", ".toml")
WHERE_DATA = " in a data file it ships"
_DATA_EXTS = (".yaml", ".yml", ".json", ".jsonl", ".toml", ".xml", ".txt", ".csv", ".tsv")
# Data-format files a tool executes (lifecycle scripts, CI, compose): read as code.
_EXECUTED_DATA_NAMES = frozenset({
    "package.json", "pyproject.toml", "setup.cfg", "docker-compose.yml",
    "docker-compose.yaml", "compose.yml", "compose.yaml", "action.yml", "action.yaml",
    ".gitlab-ci.yml", ".travis.yml", "azure-pipelines.yml", ".pre-commit-config.yaml",
})
_CI_DIRS = frozenset({".github", ".gitlab", ".circleci", ".buildkite", "workflows"})


def finding_where(i: dict) -> str:
    """`` in its code`` / `` in its install script`` / `` in instructions it gives
    agents`` / `` in its tool definitions`` / `` in a data file it ships`` /
    `` in a dependency`` for a listed finding."""
    cat = i.get("category")
    if cat == "install_hook":
        return WHERE_INSTALL
    if cat == "dependency":
        return WHERE_DEPENDENCY
    path = str(i.get("file_path") or "").replace("\\", "/").lower()
    if path.startswith(("tool:", "prompt:", "resource:", "server:")):
        return WHERE_TOOLS
    if path.startswith("card:"):
        return WHERE_CARD
    if path.startswith("x402:live"):
        return WHERE_LIVE_PAYMENT
    if path.startswith("x402:"):
        return WHERE_LISTING
    parts = [p for p in path.split("/") if p]
    name = parts[-1] if parts else ""
    # A deciding finding in package.json sits in its scripts: a maintainer-only script
    # is low and never decides, so what is left runs from an install lifecycle script.
    if name == "package.json":
        return WHERE_INSTALL
    # A dev container's postCreateCommand runs when the repo is opened in one: not a
    # data file (colinhacks/zod, 2026-11-11).
    if ".devcontainer" in parts[:-1] or name in ("devcontainer.json", ".devcontainer.json"):
        return WHERE_DEVCONTAINER
    if name in _AGENT_FILE_NAMES or name.endswith(".mdc") or (
            name.endswith(_TEXT_EXTS) and (name.startswith("readme")
                                           or any(p in _AGENT_DIRS for p in parts[:-1]))):
        return WHERE_AGENTS
    if (name.endswith(_DATA_EXTS) and name not in _EXECUTED_DATA_NAMES
            and not any(p in _CI_DIRS for p in parts[:-1])):
        return WHERE_DATA
    return WHERE_CODE


def _count_phrase(n: int, severity: str, label: str | None, where: str = "") -> str:
    if n == 1:
        return f"one {severity} finding{where}" + (f": {label}" if label else "")
    return f"{n} {severity} findings{where}" + (f", including {label}" if label else "")


def finding_decides(i: dict) -> bool:
    """Whether a listed finding is an input to the decision: a blocking critical/high
    (static code, install hook, known-malicious dependency, own advisory) or a sandbox
    critical/high (``sandbox: True``). Dependency advisories, mediums, lows and
    capabilities are not. Used to list the findings that decided the answer first.
    A critical advisory on a dependency it ships can decide Review once nothing above
    it does; it is left out here so the list still leads with a finding in the tool's
    own code, and it sorts right after them anyway (shipped, critical)."""
    if not isinstance(i, dict):
        return False
    if str(i.get("severity") or "").lower() not in ("critical", "high"):
        return False
    return bool(i.get("sandbox")) or _is_blocking_item(i)


def _is_dependency_advisory(i: dict) -> bool:
    """A vulnerable-dependency finding (``category == "dependency"``): reported and
    counted in the totals, never a decision input (a known-malicious one is)."""
    return (i.get("category") == "dependency" and i.get("kind") != "capability"
            and not _is_malicious_item(i))


def _dependency_counts(data: dict, items: list) -> tuple[int, int]:
    """(critical, high) dependency advisories, as the totals beside the reason count
    them: the larger of the listed items and the scored supply-chain counts (the item
    list is capped)."""
    crit = sum(1 for i in items if _is_dependency_advisory(i)
               and str(i.get("severity") or "").lower() == "critical")
    high = sum(1 for i in items if _is_dependency_advisory(i)
               and str(i.get("severity") or "").lower() == "high")
    sc = data.get("supply_chain") if isinstance(data.get("supply_chain"), dict) else {}
    counts = sc.get("counts")
    if sc.get("scored") is True and isinstance(counts, dict):
        crit = max(crit, _int(counts.get("critical")))
        high = max(high, _int(counts.get("high")))
    return crit, high


def _dependency_phrase(crit: int, high: int) -> str:
    """``6 critical and 43 high`` (empty when neither)."""
    parts = []
    if crit > 0:
        parts.append(f"{crit} critical")
    if high > 0:
        parts.append(f"{high} high")
    return " and ".join(parts)


# ── What the scan could not check (wording only) ─────────────────────────────────
# A "nothing found" answer covers only what was read. ``coverage_gaps`` (public JSON,
# signed as ``scan.coverageGaps``) counts what the scan selected but could not read;
# every surface states it next to the answer, and a Safe reason ends with it, so a
# result with unread files never reads as a clean bill for the whole tool. Disclosure
# only: nothing here changes the decision or the score (the MCP list gaps that read
# Review are decided in decide(), not here). TS twin: ``coverageGapNotes``
# in gradeSystem.ts (byte-identical; tests/test_decision.py runs both).
COVERAGE_GAP_REASON_MAX = 2  # notes named in a Safe reason; the rest are counted
DEFAULT_FILE_CAP = 200


def _files_phrase(n: int, noun: str = "file") -> str:
    return f"{n:,} {noun}" + ("" if n == 1 else "s")


def _was(n: int) -> str:
    return "was" if n == 1 else "were"


def coverage_gap_notes(data: dict) -> list[str]:
    """Plain-English notes for what the scan could not check, from ``coverage_gaps``
    (empty when the scan read everything it selected, or for older cached shapes)."""
    data = data if isinstance(data, dict) else {}
    g = data.get("coverage_gaps")
    if not isinstance(g, dict):
        return []
    notes: list[str] = []
    # An x402 endpoint: only its public listing was read. First, on every x402 result.
    if g.get("x402_code_unread") is True:
        notes.append(X402_CODE_UNREAD_NOTE)
    # What an agent is handed to read comes first: these are the cheap ways to hide
    # an instruction from the scan.
    n = _int(g.get("oversized_agent_files"))
    if n > 0:
        notes.append(f"{_files_phrase(n, 'agent instruction file')} over 500 KB {_was(n)} "
                     "not read")
    n = _int(g.get("skill_refs_unread"))
    if n > 0:
        notes.append(f"{_files_phrase(n)} the skill's instructions link to {_was(n)} not read")
    n = _int(g.get("custom_code_unread"))
    if n > 0:
        notes.append(f"{_files_phrase(n, 'custom code file')} in the model {_was(n)} not read")
    n = _int(g.get("encoded_text_unread"))
    if n > 0:
        notes.append(f"{_files_phrase(n, 'agent-facing text')} {_was(n)} not fully decoded")
    n = _int(g.get("bytecode_unread"))
    if n > 0:
        notes.append(f"{_files_phrase(n, 'Python bytecode file')} {_was(n)} not read")
    n = _int(g.get("native_binary_unread")) + _int(g.get("native_binary_unread_other"))
    if n > 0:
        notes.append(f"{_files_phrase(n, 'compiled program file')} {_was(n)} not read")
    n = _int(g.get("oversized_files"))
    if n > 0:
        notes.append(f"{_files_phrase(n)} over 500 KB {_was(n)} not fully read")
    n = _int(g.get("fetch_failed"))
    if n > 0:
        notes.append(f"{_files_phrase(n)} could not be fetched")
    n = _int(g.get("scan_errors"))
    if n > 0:
        notes.append(f"{_files_phrase(n)} could not be scanned")
    n = _int(g.get("time_limit_unread"))
    if n > 0:
        notes.append(f"{_files_phrase(n)} {_was(n)} not read before the time limit")
    n = _int(g.get("over_file_cap"))
    if n > 0:
        cap = _int(g.get("file_cap")) or DEFAULT_FILE_CAP
        notes.append(f"{_files_phrase(n)} past the {cap:,}-file limit {_was(n)} not read")
    if g.get("tree_truncated") is True:
        notes.append("GitHub returned only part of the file tree")
    if g.get("tree_unavailable") is True:
        notes.append("the file list could not be read")
    if g.get("package_too_large") is True:
        mb = _int(g.get("package_size_mb"))
        notes.append(f"the package ({mb:,} MB) is over the 50 MB download limit; its code "
                     "was not read" if mb > 0 else
                     "the package is over the 50 MB download limit; its code was not read")
    n = _int(g.get("package_skipped"))
    if n > 0:
        notes.append(f"{_files_phrase(n)} in the package {_was(n)} skipped for size")
    n = _int(g.get("dependency_files_unread"))
    if n > 0:
        notes.append(f"{_files_phrase(n, 'dependency file')} could not be read")
    if g.get("advisory_lookup") == "failed":
        notes.append("the vulnerability database lookup failed")
    if g.get("repo_advisory_lookup") == "failed":
        notes.append("the source repository's security advisories could not be read")
    n = _int(g.get("advisory_range_unparsed"))
    if n > 0:
        notes.append(f"{n:,} critical security "
                     f"{'advisory' if n == 1 else 'advisories'} had a version range "
                     "that could not be read")
    n = _int(g.get("repo_advisory_range_unparsed"))
    if n > 0:
        notes.append(f"{n:,} repository security "
                     f"{'advisory' if n == 1 else 'advisories'} had a version range "
                     "that could not be read")
    n = _int(g.get("repo_advisory_unmatched"))
    if n > 0:
        notes.append(f"{n:,} repository security "
                     f"{'advisory' if n == 1 else 'advisories'} could not be matched "
                     "to this image's version")
    if g.get("tool_list_unread") is True:
        notes.append("the server's tool list could not be read")
    if g.get("tool_list_paged") is True:
        n = _int(g.get("pages_read"))
        if n > 1:
            notes.append(f"only the first {n:,} pages of the server's tool list were read")
        elif n == 1:
            notes.append("only the first page of the server's tool list was read")
        else:
            notes.append("only part of the server's tool list was read")
    for kind in ("resource", "prompt"):
        if g.get(f"{kind}_list_too_large") is True:
            notes.append(f"the server's {kind} list was too large to read")
        elif g.get(f"{kind}_list_unread") is True:
            notes.append(f"the server's {kind} list could not be read")
    if g.get("skill_list_unread") is True:
        notes.append("the server's skill list could not be read")
    n = _int(g.get("server_skills_unread"))
    if n > 0:
        notes.append(f"{_files_phrase(n, 'skill')} the server ships {_was(n)} not read")
    n = _int(g.get("server_skill_files_unread"))
    if n > 0:
        notes.append(f"{_files_phrase(n, 'file')} in the server's skills {_was(n)} not read")
    n = _int(g.get("dynamic_skills"))
    if n > 0:
        notes.append(f"{_files_phrase(n, 'skill')} the server ships could not be pinned to a "
                     "digest")
    if _int(g.get("card_signature_unverified")) > 0:
        notes.append("the agent card's signature could not be verified")
    n = _int(g.get("image_layers_unread"))
    if n > 0:
        why = g.get("image_layers_reason")
        why = f" ({why})" if isinstance(why, str) and why else ""
        notes.append(f"{_files_phrase(n, 'image layer')} {_was(n)} not read{why}")
    n = _int(g.get("skills_ungraded"))
    if n > 0:
        notes.append(f"{_files_phrase(n, 'skill')} in the repo {_was(n)} not graded")
    why = g.get("sandbox_not_observed")
    if why == "other_version":
        notes.append("the sandbox has not run this version")
    elif isinstance(why, str) and why:
        notes.append(f"the sandbox could not start the tool ({why}), so its behavior was "
                     "not observed")
    return notes


def coverage_gap_suffix(data: dict) -> str:
    """``; <note>; <note>; and N more coverage gaps`` for a Safe reason ("" when
    none)."""
    notes = coverage_gap_notes(data)
    if not notes:
        return ""
    head = notes[:COVERAGE_GAP_REASON_MAX]
    rest = len(notes) - len(head)
    more = f"; and {_files_phrase(rest, 'more coverage gap')}" if rest > 0 else ""
    return "; " + "; ".join(head) + more


def _first(items: list, pred) -> dict | None:
    for i in items:
        if pred(i):
            return i
    return None


def decide(data: dict, review_high_deps: bool | None = None) -> Decision:
    """The three-phrase decision for a scan result (see the table above). Pure apart
    from one setting; never raises on odd shapes (an unreadable field reads as absent).

    ``review_high_deps``: whether a high known vulnerability in a shipped dependency
    reads Review (critical always does). None reads the
    ``scanner_review_high_dependency_advisories`` setting (off by default)."""
    data = data if isinstance(data, dict) else {}
    score = _int(data.get("trust_score"))
    findings = data.get("findings") if isinstance(data.get("findings"), dict) else {}
    items = [i for i in (findings.get("items") or []) if isinstance(i, dict)]
    meta = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}
    files = meta.get("files_scanned")
    # An explicit 0 (we read the package and it held no code) is thin coverage; a result
    # with no files_scanned at all (older cached shapes) is unknown, not thin.
    files_known = isinstance(files, int) and not isinstance(files, bool)
    files = files if files_known else 0

    b = data.get("behavioral")
    b = b if isinstance(b, dict) else None
    pending = bool(b and b.get("pending"))
    b_live = bool(b and b.get("ran") and not b.get("pending") and not is_advisory_block(b))
    b_findings = [f for f in ((b or {}).get("findings") or []) if isinstance(f, dict)] \
        if b_live else []

    inc = data.get("incident_history") if isinstance(data.get("incident_history"), dict) \
        else {}
    suffix = "" if not pending else (
        QUEUED_SUFFIX if b and b.get("state") == "queued" else PENDING_SUFFIX)

    # Published advisories against the scanned version. Every reason names them: they
    # lead when one decides, and are appended to any other reason.
    raw_adv = data.get("advisories")
    if not (isinstance(raw_adv, list) and raw_adv):
        raw_adv = inc.get("advisories")
    advisories = [a for a in (raw_adv if isinstance(raw_adv, list) else [])
                  if isinstance(a, dict) and a.get("affects_scanned_version") is True]
    affecting = data.get("advisories_affecting_version")
    if isinstance(affecting, list):
        advisories += [a for a in affecting if isinstance(a, dict)]
    adv_note = ("; " + known_vulnerability_phrase(advisories)) if advisories else ""

    def done(decision: str, reason: str, names_advisory: bool = False,
             kind: str = "") -> Decision:
        return Decision(decision, not pending,
                        reason + ("" if names_advisory else adv_note) + suffix, kind)

    # Dependency advisories are never decision inputs, but the totals beside the reason
    # count them; a reason that counts findings names them too, so the two never seem
    # to disagree ("5 high findings in its code; plus 6 critical and 43 high in
    # dependencies"). Wording only: nothing here changes the decision.
    dep_c, dep_h = _dependency_counts(data, items)
    deps = _dependency_phrase(dep_c, dep_h)
    in_code = " in its code" if deps else ""
    in_sandbox = " in the sandbox" if deps else ""
    plus_deps = f"; plus {deps} in dependencies" if deps else ""

    def sev(i: dict) -> str:
        return str(i.get("severity") or "").lower()

    # ── do_not_connect ────────────────────────────────────────────────────────────
    canary = b_live and (bool(b.get("canary_exfil")) or any(
        f.get("rule") == "credential_canary_exfiltrated" for f in b_findings))
    if canary:
        return done(DECISION_DO_NOT_CONNECT, "a planted credential left the sandbox")
    if inc.get("current_version_affected") is True:
        return done(DECISION_DO_NOT_CONNECT,
                    "this version is a known-malicious package (malware advisory)",
                    names_advisory=True)
    mal = _first(items, _is_malicious_item)
    sc = data.get("supply_chain") if isinstance(data.get("supply_chain"), dict) else {}
    sc_mal = sc.get("malicious")
    if mal is not None or (isinstance(sc_mal, list) and sc_mal):
        what = _label(_strip_mal_prefix(mal.get("name"))) if mal is not None \
            else str(sc_mal[0])
        return done(DECISION_DO_NOT_CONNECT, f"a known-malicious dependency: {what}")

    def is_advisory(i: dict) -> bool:
        return i.get("category") == "known_vulnerability" and i.get("kind") != "capability"

    def is_secret(i: dict) -> bool:
        return (i.get("category") == SECRET_CATEGORY and i.get("kind") != "capability"
                and not _is_malicious_item(i))

    # Blocking critical hardcoded credentials: reviewed below, never Do not connect.
    secrets = [i for i in items if sev(i) == "critical" and _is_blocking_item(i)
               and is_secret(i)]

    def defect(severity: str):
        """(count, first item) of blocking static defects at ``severity``; an own
        advisory is not a defect here (it reads as review below), and neither is a
        critical hardcoded credential (``secrets``, also reviewed below)."""
        crit = severity == "critical"
        hits = [i for i in items if sev(i) == severity and _is_blocking_item(i)
                and not is_advisory(i) and not (crit and is_secret(i))]
        headline = findings.get(severity)
        if isinstance(headline, int) and not isinstance(headline, bool):
            adv = sum(1 for i in items if sev(i) == severity and is_advisory(i))
            n = max(headline - adv - (len(secrets) if crit else 0), 0)
        else:
            n = len(hits)
        if n and not hits:
            hits = [i for i in items if sev(i) == severity and i.get("kind") != "capability"
                    and i.get("installed") is not False and not is_advisory(i)
                    and not (crit and is_secret(i))]
        return n, (hits[0] if hits else None)

    def where(item: dict | None) -> str:
        """The leading finding's place; without an item, " in its code" only when the
        dependency clause needs the contrast (as before)."""
        return finding_where(item) if item is not None else in_code

    n_crit, crit = defect("critical")
    if n_crit:
        return done(DECISION_DO_NOT_CONNECT, _count_phrase(
            n_crit, "critical", _label(crit.get("name")) if crit else None, where(crit))
            + plus_deps)
    b_crit = [f for f in b_findings if sev(f) == "critical"]
    if b_crit:
        f = b_crit[0]
        label = _BEHAVIORAL_LABELS.get(str(f.get("rule") or "")) or _label(f.get("name"))
        return done(DECISION_DO_NOT_CONNECT,
                    f"the sandbox caught a critical behavior: {label}" + plus_deps)
    if any(advisory_is_critical(a) for a in advisories):
        return done(DECISION_DO_NOT_CONNECT,
                    known_vulnerability_phrase(advisories, critical=True) + plus_deps,
                    names_advisory=True)

    # ── review ────────────────────────────────────────────────────────────────────
    if secrets:
        w = finding_where(secrets[0])
        reason = (SECRET_REASON_ONE.format(where=w) if len(secrets) == 1
                  else SECRET_REASON_MANY.format(n=len(secrets), where=w))
        return done(DECISION_REVIEW, reason + plus_deps)
    n_high, high = defect("high")
    if n_high:
        return done(DECISION_REVIEW, _count_phrase(
            n_high, "high", _label(high.get("name")) if high else None, where(high))
            + plus_deps)
    b_high = [f for f in b_findings if sev(f) == "high"]
    if b_high:
        f = b_high[0]
        label = _BEHAVIORAL_LABELS.get(str(f.get("rule") or "")) or _label(f.get("name"))
        return done(DECISION_REVIEW,
                    _count_phrase(len(b_high), "high", label, in_sandbox) + plus_deps)

    adv_item = _first(items, is_advisory)
    if advisories:
        return done(DECISION_REVIEW, known_vulnerability_phrase(advisories),
                    names_advisory=True)
    if adv_item is not None:
        return done(DECISION_REVIEW, "a published advisory affects this version")
    dep = data.get("deprecation")
    if isinstance(dep, str) and dep.strip():
        return done(DECISION_REVIEW, "the maintainer has deprecated this package")
    if score < REVIEW_SCORE_FLOOR:
        return done(DECISION_REVIEW, f"trust score {score}/100 is under {REVIEW_SCORE_FLOOR}")
    gap = data.get("coverage_gaps")
    gap = gap if isinstance(gap, dict) else {}
    if gap.get("tool_list_unread") is True:
        return done(DECISION_REVIEW, TOOL_LIST_UNREAD_REASON)
    if gap.get("tool_list_paged") is True:
        return done(DECISION_REVIEW, TOOL_LIST_PAGED_REASON)
    res_gap = gap.get("resource_list_unread") is True or gap.get("resource_list_too_large") is True
    pr_gap = gap.get("prompt_list_unread") is True or gap.get("prompt_list_too_large") is True
    if res_gap or pr_gap:
        return done(DECISION_REVIEW, RESOURCE_PROMPT_LISTS_UNREAD_REASON if res_gap and pr_gap
                    else RESOURCE_LIST_UNREAD_REASON if res_gap else PROMPT_LIST_UNREAD_REASON)
    if gap.get("skill_list_unread") is True:
        return done(DECISION_REVIEW, SKILL_LIST_UNREAD_REASON)
    if _int(gap.get("server_skills_unread")) > 0:
        return done(DECISION_REVIEW, SERVER_SKILL_UNREAD_REASON)
    if _int(gap.get("server_skill_files_unread")) > 0:
        return done(DECISION_REVIEW, SERVER_SKILL_FILE_UNREAD_REASON)
    if _int(gap.get("dynamic_skills")) > 0:
        return done(DECISION_REVIEW, DYNAMIC_SKILL_REASON)
    if files_known and files == 0 and (
            gap.get("tree_truncated") is True or gap.get("tree_unavailable") is True
            or _int(gap.get("fetch_failed")) > 0
            or _int(gap.get("time_limit_unread")) > 0):
        return done(DECISION_REVIEW, CODE_UNREAD_REASON)
    if gap.get("package_too_large") is True:
        return done(DECISION_REVIEW, package_too_large_reason(_int(gap.get("package_size_mb"))))
    if _int(gap.get("oversized_agent_files")) > 0:
        return done(DECISION_REVIEW, AGENT_FILE_UNREAD_REASON)
    if _int(gap.get("skill_refs_unread")) > 0:
        return done(DECISION_REVIEW, SKILL_REF_UNREAD_REASON)
    if _int(gap.get("custom_code_unread")) > 0:
        return done(DECISION_REVIEW, CUSTOM_CODE_UNREAD_REASON)
    if _int(gap.get("encoded_text_unread")) > 0:
        return done(DECISION_REVIEW, ENCODED_TEXT_UNREAD_REASON)
    if _int(gap.get("card_signature_unverified")) > 0:
        return done(DECISION_REVIEW, CARD_SIGNATURE_UNVERIFIED_REASON)

    # A known vulnerability in a runtime dependency the tool ships (Kenne, 2026-12-04):
    # critical always, high only with the setting on. Named by dependency and id.
    for level in _dep_vuln_severities(review_high_deps):
        hits = [i for i in items if is_shipped_dependency_vuln(i, (level,))]
        if hits:
            return done(DECISION_REVIEW, dependency_vuln_reason(hits, level))

    found = any(sev(i) in ("critical", "high", "medium") and i.get("kind") != "capability"
                and i.get("installed") is not False for i in items)
    a2a, x402 = _surface_is(data, "a2a"), _surface_is(data, "x402")
    remote_mcp = _is_remote_mcp(data)
    # An Agent Skill (surface ``openclaw``) is read in full: SKILL.md, every file it
    # links and its scripts. Like an A2A card, a small file count is not thin coverage
    # (an instruction-only skill is one or two files by design).
    skill = _surface_is(data, "openclaw")
    # A GitHub repo that is one skill, read in full, with nothing found at medium or
    # above, is the same (Kenne, 2026-12-05): see ``single_skill_repo_read_in_full``.
    skill_repo = not found and single_skill_repo_read_in_full(data)

    # Too little code to check (0 <= files < 8) reads Review, whatever was found below
    # high (Kenne, 2026-12-04; it read Safe from 2026-10-08, #19). Zero files (a
    # metapackage whose code ships in a dependency, an image read only to its config)
    # says no files were read. A live MCP server (its tool definitions are what we read;
    # an unread or partly read tool list is Review above), an A2A card and an x402
    # listing are not code scans, and a skill is read in full, so their file counts are
    # not thin coverage. So is a GitHub repo that is one skill, read in full, with
    # nothing found at medium or above. An image with no app files says only its config
    # was read. A package (not a repo) whose scan also met files over 500 KB not read in
    # full (``oversized_files``) ships its code as a few large bundled files: same Review
    # and kind, but the reason says so instead of "too little code".
    if (files_known and 0 <= files < THIN_COVERAGE_FILES
            and not (a2a or x402 or remote_mcp or skill or skill_repo)):
        if files == 0 and _surface_is(data, "docker"):
            return done(DECISION_REVIEW, THIN_REASON_IMAGE_CONFIG, kind=REVIEW_KIND_THIN)
        oversized = _int(gap.get("oversized_files"))
        if files > 0 and oversized > 0 and _read_from_package(data):
            return done(DECISION_REVIEW, bundled_reason(files, oversized),
                        kind=REVIEW_KIND_THIN)
        return done(DECISION_REVIEW, thin_reason(files), kind=REVIEW_KIND_THIN)

    # ── safe ──────────────────────────────────────────────────────────────────────
    # A Safe reason ends with what the scan could not check (wording only).
    gaps = coverage_gap_suffix(data)

    def safe(reason: str) -> Decision:
        return done(DECISION_SAFE, reason + gaps)

    if deps:
        noun = "advisory" if dep_c + dep_h == 1 else "advisories"
        return safe(f"no critical or high findings in its code (dependencies: {deps} {noun})")
    if a2a:
        return safe(A2A_FOUND_REASON if found else A2A_CLEAN_REASON)
    if x402:
        return safe(X402_FOUND_REASON if found else X402_CLEAN_REASON)
    # A live MCP server with few tools and nothing found: the reason says the server's
    # code was not inspected.
    if files_known and 0 <= files < THIN_COVERAGE_FILES and remote_mcp and not found:
        return safe(THIN_REASON_REMOTE_MCP)
    # A critical / high that does not decide (tests, CI, docs, a file the artifact does
    # not ship) is still listed with that severity: say where it is, so the reason never
    # reads "no critical or high findings" beside a listed high. Wording only.
    aside = _unshipped_phrase(items)
    if files > 0:
        n = f"{files:,}"
        unit = "file" if files == 1 else "files"
        if aside:
            reason = (f"no critical or high findings in shipped code ({n} {unit}); "
                      f"{aside} only in tests or other files it does not ship")
        else:
            reason = (f"no critical or high findings in {n} {unit}" if found
                      else f"nothing found in {n} {unit}")
    elif aside:
        reason = (f"no critical or high findings in shipped code; "
                  f"{aside} only in tests or other files it does not ship")
    else:
        reason = "no critical or high findings" if found else "nothing found"
    return safe(reason)


def _unshipped_phrase(items: list) -> str:
    """``1 critical and 2 high`` for listed first-party critical / high defects that do
    not decide (not shipped, not installed); "" when there are none. Dependency
    advisories and capabilities are not counted (they have their own wording)."""
    counts = {"critical": 0, "high": 0}
    for i in items:
        s = str(i.get("severity") or "").lower()
        if (s in counts and i.get("kind") != "capability"
                and i.get("category") not in ("dependency", "known_vulnerability")
                and not _is_blocking_item(i)):
            counts[s] += 1
    parts = [f"{n} {s}" for s, n in counts.items() if n]
    return " and ".join(parts)


# ── The Certified mark (display rule) ─────────────────────────────────────────────
# ``certified.eligible`` is the signed six-check provenance gate (safety model §8) and
# never changes here. The MARK ("✓ Certified <score>") is a display rule on top of it
# (§10, Kenne 2026-10-08): it sits only beside Safe to connect, once the sandbox result
# is final, at a score of 81 or above, never on thin coverage, and never beside a
# coverage gap that is cheap for an attacker to cause (``cheap_coverage_gap``; a plain
# oversized bundle keeps it). Every surface reads
# this one function (or the API's ``certified_mark`` field); fail closed on anything
# missing. TS twin: ``certifiedMarkStatus()`` in gradeSystem.ts (byte-identical; the
# equivalence table is in tests/test_decision.py).

CERTIFIED_MARK_MIN_SCORE = 81

MARK_NOT_SAFE = "not_safe"
MARK_PENDING = "sandbox_pending"
MARK_SCORE = "score_below_81"
MARK_THIN = "thin_coverage"
MARK_GAPS = "coverage_gaps"

# The disclosure finding ``scan._scan_oversized_text`` emits when an oversized file's
# head is filler (the published padding evasion).
PADDED_FINDING = "Oversized source file padded with filler"


def cheap_coverage_gap(data: dict) -> bool:
    """Whether ``coverage_gaps`` holds a gap that is cheap for an attacker to cause: a
    fetch that failed, a sandbox run that never started the tool (or a pinned version
    the sandbox has not run), an MCP tool list unread or only partly read, a skill file not
    read (any gap on a skill scan, or a collection skill not graded), an
    agent-instruction file over the read cap, or an oversized file the padding rule
    fired on. A plain big file (a bundled ``.js``) is not one: its head and tail were
    read and nothing says it was padded. Display rule only (the Certified mark)."""
    data = data if isinstance(data, dict) else {}
    g = data.get("coverage_gaps")
    if not isinstance(g, dict):
        return False
    if _int(g.get("fetch_failed")) > 0:
        return True
    # The sandbox was meant to start the tool and observed nothing: a pinned version
    # with no run of its own (``other_version``), or a tool that never started, for any
    # start reason (crashed, install failed, timeout, needs credentials, ...). Crashing on
    # purpose under the sandbox is cheap, and the mark promises a finished, clean run
    # (Kenne, 2026-11-07). ``unavailable`` (our sandbox did not run) is not one.
    why = g.get("sandbox_not_observed")
    if isinstance(why, str) and why and why != "unavailable":
        return True
    if g.get("tool_list_unread") is True or g.get("tool_list_paged") is True:
        return True
    if _int(g.get("oversized_agent_files")) > 0 or _int(g.get("skill_refs_unread")) > 0:
        return True
    if _int(g.get("encoded_text_unread")) > 0:
        return True
    # Shipped bytecode is code nobody read, and it costs an attacker nothing to add.
    if _int(g.get("bytecode_unread")) > 0:
        return True
    # So is a compiled program a skill or plugin ships (.exe, .dll, ELF, Mach-O): never
    # read. One in an ordinary repo or package (``native_binary_unread_other``) is not.
    if _int(g.get("native_binary_unread")) > 0:
        return True
    if _int(g.get("skills_ungraded")) > 0:
        return True
    # A skill a live MCP server ships, not read in full or generated on request.
    if (g.get("skill_list_unread") is True or _int(g.get("server_skills_unread")) > 0
            or _int(g.get("server_skill_files_unread")) > 0
            or _int(g.get("dynamic_skills")) > 0):
        return True
    # An x402 endpoint: only its listing was read, never the code behind it.
    if g.get("x402_code_unread") is True:
        return True
    # A published advisory names this package and we could not tell if it covers
    # this version: never Certified on that.
    if _int(g.get("repo_advisory_range_unparsed")) > 0:
        return True
    # A critical advisory from the vulnerability database whose range we could not read
    # against this version (Kenne, 2026-11-19).
    if _int(g.get("advisory_range_unparsed")) > 0:
        return True
    # Same for an image tag we could not match to the advisory's version.
    if _int(g.get("repo_advisory_unmatched")) > 0:
        return True
    if _surface_is(data, "openclaw") and (
            _int(g.get("oversized_files")) > 0 or _int(g.get("over_file_cap")) > 0
            or g.get("tree_truncated") is True):
        return True
    if _int(g.get("oversized_files")) > 0:
        findings = data.get("findings") if isinstance(data.get("findings"), dict) else {}
        items = findings.get("items") if isinstance(findings.get("items"), list) else []
        if any(isinstance(i, dict) and i.get("name") == PADDED_FINDING for i in items):
            return True
    return False


def certified_mark_status(data: dict, decision: Decision | None = None) -> tuple[bool, str]:
    """(mark, why_not). ``why_not`` is "" when the mark shows or when the tool is not
    eligible at all (nothing to explain); otherwise the one condition that suppressed
    an earned eligibility. ``decision`` defaults to ``decide(data)``; pass the applied
    one (sandbox block + adjusted score) when the caller already has it."""
    data = data if isinstance(data, dict) else {}
    cert = data.get("certified")
    if not (isinstance(cert, dict) and cert.get("eligible") is True):
        return False, ""
    d = decision if isinstance(decision, Decision) else decide(data)
    if d.decision != DECISION_SAFE:
        return False, MARK_NOT_SAFE
    if not d.final:
        return False, MARK_PENDING
    if _int(data.get("trust_score")) < CERTIFIED_MARK_MIN_SCORE:
        return False, MARK_SCORE
    meta = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}
    files = meta.get("files_scanned")
    files = files if isinstance(files, int) and not isinstance(files, bool) else 0
    if files < THIN_COVERAGE_FILES:
        return False, MARK_THIN
    if cheap_coverage_gap(data):
        return False, MARK_GAPS
    return True, ""


def certified_mark(data: dict, decision: Decision | None = None) -> bool:
    """Whether a result shows the Certified mark (see ``certified_mark_status``)."""
    return certified_mark_status(data, decision)[0]
