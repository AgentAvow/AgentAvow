"""Public scan API — trust-tiered security scanning for any GitHub repo.

No authentication required. Rate-limited by IP. Results cached 1 hour.
Designed for framework integrations (Claude Code, Cursor, OpenClaw, etc.)
to pre-check tools before execution.

Endpoints:
    GET /public/scan/{owner}/{repo}   — scan a repo, return trust tier + JWS
    GET /public/scan/{owner}/{repo}/badge — SVG badge for README embedding
    GET /public/scan/{owner}/{repo}/og-image — 1200x630 OG preview card
"""
from __future__ import annotations

import asyncio
import json
import logging
import math
import re
import time
from datetime import datetime, timedelta, timezone

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field, model_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src import tool_checks as _tool_checks
from src.api.rate_limit import (
    rate_limit_history_reads,
    rate_limit_reads,
    rate_limit_scans,
)
from src.config import settings
from src.database import get_db
from src.install_activity import install_activity
from src.package_names import canonical_package_name
from src.scanner.behavioral import slots as _behavioral_slots
from src.scanner.categories import (
    DETECTION_CATEGORIES,
    categories_public,
    detection_category_for,
)
from src.scanner.verdict import certified_mark as _certified_mark
from src.scanner.verdict import certified_mark_status as _certified_mark_status
from src.scanner.verdict import certified_with_sandbox as _certified_with_sandbox
from src.scanner.verdict import coverage_gap_notes as _coverage_gap_notes
from src.scanner.verdict import decide as _decide
from src.scanner.verdict import is_advisory_block
from src.scanner.verdict import is_safe as _is_safe
from src.scanner.verdict import verdict_label as _verdict_label
from src.scanner.verdict import verdict_reason as _verdict_reason
from src.scanner.version import scanner_version, scoring_rules_version
from src.signing import (
    KID,
    create_jws,
    create_pq_jws,
    get_trust_v2_kid,
    get_trust_v2_signing_key,
    rfc3339_ms,
)

# Scan attestations sign over RFC 8785 (JCS) canonical bytes so a consumer can
# recompute the verdict offline, exactly as the published CTEF vectors do. The
# legacy `canonicalize()` (ASCII-escaped, null-stripping — not RFC 8785) is
# aliased out here; already-signed attestations keep verifying (a JWS verifies
# over its stored bytes) and expire within 24h, so the live set becomes fully
# recomputable within a day of deploy.
from src.signing import canonicalize_jcs_strict as canonicalize
from src.trust.aggregate_sources import components_to_contributions
from src.trust.envelope_v2 import Contribution, EnvelopeError, build_envelope, sign_envelope
from src.trust_tiers import TRUST_TIERS, recommended_limits, trust_tier_value  # noqa: F401
from src.trust_tiers import decision_for as _decision_for

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/public/scan", tags=["public-scan"])


# ── Trust Tiers ─────────────────────────────────────────────────────────
# The table lives in src/trust_tiers.py (one source for every surface); TRUST_TIERS
# is imported above and kept here in its historical (min_score, name, rpm, tokens,
# confirm) shape for anything that still reads it from this module.


def _compute_tier(score: int) -> dict:
    """Map a trust score (0-100) to a tier with recommended limits."""
    return {"tier": trust_tier_value(score), "recommended_limits": recommended_limits(score)}


# ── Response Models ──────────────────────────────────────────────────────

class ScanFinding(BaseModel):
    """One individual finding surfaced in the public scan response (no raw snippet)."""

    category: str
    name: str
    severity: str  # critical | high | medium | low
    file_path: str
    line_number: int
    remediation: str = ""
    # False for test/doc/example paths (scored at a fraction). The list is sorted
    # shipped-first so consumers lead with the surface an agent actually runs.
    shipped: bool = True
    # "defect" (can move the score) or "capability" (what the tool does — reported,
    # never scored, never blocking; severity info|low only).
    kind: str = "defect"
    # Taxonomy tag for a capability (process:spawn, code:eval, filesystem:write, …).
    capability: str = ""
    # False when the file is not part of what a consumer installs (an sdist's
    # Makefile / scripts/ / bench/, anything absent from the wheel): severity is
    # capped at info and it never blocks.
    installed: bool = True
    # The detection category the raw ``category`` key rolls up into
    # (src/scanner/categories.py; the list is at GET /public/scan/categories).
    # Display grouping only: never a score or decision input.
    detection_category: str = ""

    @model_validator(mode="after")
    def _fill_detection_category(self) -> ScanFinding:
        # Filled here, not where items are built, so a cached response from before the
        # field existed carries it too.
        if not self.detection_category:
            self.detection_category = detection_category_for(self.category)
        return self


class FindingsSummary(BaseModel):
    critical: int = 0
    high: int = 0
    medium: int = 0
    total: int = 0
    categories: dict[str, int] = {}
    suppressed_lines: int = 0  # Lines with ag-scan:ignore — transparency
    items: list[ScanFinding] = []  # individual findings (capped, severity-sorted)


class RecommendedLimits(BaseModel):
    requests_per_minute: int | None = None
    max_tokens_per_call: int | None = None
    require_user_confirmation: bool = False


class ScanMetadata(BaseModel):
    files_scanned: int = 0
    # Coverage disclosure in PLAIN JSON (not just the signed attestation): the
    # total scannable files before the 200-file sample cap, and whether the
    # grade is only a sample of a large repo. Mirrors filesTotal/sampled in the JWS.
    files_total: int = 0
    sampled: bool = False
    primary_language: str = ""
    has_readme: bool = False
    has_license: bool = False
    has_tests: bool = False
    is_mcp_server: bool = False  # context-aware: expected tool patterns discounted


class ScoreTimelinePoint(BaseModel):
    recorded_at: str
    score: int


class FrameworkScanItem(BaseModel):
    framework: str
    scan_result: str
    scanned_at: str
    vulnerabilities_count: int


class ScanHistoryResponse(BaseModel):
    repo: str
    entity_id: str | None = None
    score_timeline: list[ScoreTimelinePoint] = []
    framework_scans: list[FrameworkScanItem] = []
    jws: str | None = None
    algorithm: str = "EdDSA"
    key_id: str = KID
    jwks_url: str = "https://agentgraph.co/.well-known/jwks.json"


class PublicScanResponse(BaseModel):
    stale: bool = False  # served from the 7-day copy while a background refresh runs
    repo: str
    trust_score: int  # Security scan score (0-100) — code-level analysis only
    security_score: int = 0  # Alias for trust_score (clearer naming)
    trust_tier: str
    recommended_limits: RecommendedLimits
    scan_result: str  # clean, warnings, critical, error
    # Plain "is this safe to connect?" verdict, shared verbatim with the MCP connector
    # (src/scanner/verdict.py) so the two surfaces never disagree. Adoption is never an
    # input — code-analysis only, matching trust_score.
    verdict: str = "needs_review"  # safe | needs_review: "safe" iff decide() reads safe
    verdict_reason: str = "low_signals"  # clean | blocking_findings | thin_coverage | low_signals
    # The three-phrase headline every surface leads with (src/scanner/verdict.decide):
    # safe ("Safe to connect") | review ("Review before you connect") | do_not_connect
    # ("Do not connect"), plus the one condition that triggered it. Derived from the
    # applied behavioral block; provisional (decision_final=false) while the sandbox is
    # still running. Also signed as scan.decision / decisionLabel / decisionFinal /
    # decisionReason (ADR 0008); this plaintext copy stays for old clients. Adoption is
    # never an input; Certified is a separate axis (`certified` = the signed gate,
    # `certified_mark` = the displayed mark, only ever beside Safe to connect).
    decision: str = "review"
    decision_final: bool = True
    decision_reason: str = ""
    # Machine-readable class of a Review that rests on coverage, not a finding:
    # "thin_coverage" when the answer is Review only because too little code was read
    # (fewer than 8 files), else "". Lets a client treat that Review differently (the
    # Claude Code plugin notes it without asking) without parsing decision_reason.
    review_kind: str = ""
    findings: FindingsSummary
    # What the tool DOES, grouped by taxonomy tag: [{capability, label, count, files}].
    # Informational — never a score or verdict input.
    capabilities: list[dict] = []
    positive_signals: list[str] = []
    # Deprecated: kept for old clients only. Read `decision` (the answer), `trust_score`
    # and `certified` instead; no AgentAvow surface shows a letter grade.
    grade: str = Field(
        "", json_schema_extra={"deprecated": True},
        description="Deprecated legacy field; read decision, trust_score and certified.")
    certified: dict = {}  # A+ certified-tier eligibility {eligible, checks} (roadmap §7)
    # The Certified MARK — the field every surface and gateway acts on: eligible AND
    # decision == safe AND final AND score >= 81 AND not thin coverage (safety model
    # §10 display rule; ``verdict.certified_mark``). ``certified.eligible`` above is the
    # signed provenance gate and can be true beside Review; the mark never is.
    # ``certified_mark_reason`` names why an earned eligibility shows no mark
    # (not_safe | sandbox_pending | score_below_81 | thin_coverage | coverage_gaps), else "".
    certified_mark: bool = False
    certified_mark_reason: str = ""
    coverage: dict = {}  # scan_depth / provenance_binding / db_snapshots (recompute discipline)
    supply_chain: dict = {}  # OSV/deps.dev summary (signed into the JWS; mirrored here for readers)
    # What the scan selected but could NOT read, by cause (only non-zero keys; empty =
    # everything selected was read). Signed as scan.coverageGaps. `not_checked` is the
    # same in plain English; a Safe decision_reason ends with it. Never a score input.
    coverage_gaps: dict = {}
    not_checked: list[str] = []
    # Context-only incident history — OSV MAL- advisories for THIS package's own coordinate
    # ("was it ever compromised?"). NOT scored, NOT signed; empty for repos w/o a coordinate
    # or non-OSV ecosystems. {checked, has_incident, current_version_affected, count, incidents[]}.
    incident_history: dict = {}
    deprecation: str | None = None  # registry end-of-life message, None if not retired
    package_version: str | None = None  # the exact version that was scanned
    published_at: str | None = None  # ISO date that version was published
    advisories: list = []  # the package's own published advisories (affected flag)
    behavioral_score_effect: dict = {}  # how the signed sandbox observation moved the score
    provenance: dict = {}  # verified build-provenance summary (Phase 3), if any
    surface_detail: dict = {}  # per-surface detail (skill allowed_tools, MCP capabilities, …)
    # the tool's .agentavow.yml declaration ({present, egress, capabilities, note})
    declared_scope: dict = {}
    # env var names the package reads (behavioral canary targets; package scans only)
    env_reads: list[str] = []
    package_coordinate: dict = {}  # {surface, name} the repo maps to (for 1-click install)
    tool_description: str = ""  # one-line "what this tool does" from registry/repo metadata
    long_description: str = ""  # optional fuller second line (README-mined), when distinct
    category_scores: dict[str, int] = {}  # per-category 0-100 sub-scores
    metadata: ScanMetadata
    scanned_at: str
    cached: bool = False
    # #8 tool-definition pinning — signed into the JWS `scan` block
    tool_manifest_digest: str | None = None
    tool_digests: dict[str, str] = {}
    # Live MCP servers that ship skills: one digest per skill over the server's own
    # manifest ("skill:<uri>" keys) and one over them all (profile
    # agentavow.mcp-skill-manifest.v1), signed as scan.skillDigests /
    # scan.skillManifestDigest. Null when the server lists no skills.
    skill_manifest_digest: str | None = None
    skill_digests: dict[str, str] | None = None
    # Display list of the served tools (name, declared annotations, digest, source).
    # Unsigned — the signed per-tool digests are tool_digests above.
    tool_list: list[dict] = []
    # A repo that is a collection of agent skills: the collection's own answer (its
    # worst skill). The worse of it and the repo's answer above leads on the site.
    skill_collection: dict | None = None
    # The answer a gate should act on (unsigned, additive): the worse of ``decision``
    # (the repo's own, which the signed attestation covers) and its skill collection's
    # (``verdict.worse_decision``, owner decision 2026-12-04). Equal to ``decision`` for
    # a repo that is not a graded skill collection. Clients read this when present,
    # else ``decision``.
    effective_decision: str | None = None
    effective_reason: str | None = None
    tool_drift: dict | None = None  # digest diff vs the previous scan (rug-pull signal)
    jws: str  # Signed attestation (EdDSA, RFC 7515)
    # Optional post-quantum signature (ADR 0009): ML-DSA-87 over the same payload as
    # ``jws``, as ``<protected>..<signature>`` (RFC 7515 detached payload; put the
    # middle segment of ``jws`` between the dots). Present only when the server has
    # PQ signing switched on; absent (not null) otherwise, so the response is unchanged.
    jws_pq: str | None = Field(
        default=None,
        exclude_if=lambda v: v is None,
        description=(
            "Optional ML-DSA-87 (FIPS 204, JOSE alg ML-DSA-87, RFC 9964) signature over "
            "the same payload as jws, as a detached-payload compact JWS "
            "'<protected>..<signature>'. Insert the payload segment of jws between the "
            "dots and verify against the AKP key with this kid in the JWKS. Omitted "
            "when post-quantum signing is off."
        ),
    )
    algorithm: str = "EdDSA"
    key_id: str = KID
    jwks_url: str = "https://agentgraph.co/.well-known/jwks.json"
    # Entity trust (full composite) — only available for imported entities
    entity_trust: dict | None = None
    # Signed Trust Score v2 envelope (design §5.2): full aggregate for an
    # imported entity (Case B), else a scan-only single-contribution envelope
    # (Case A). Verifiable against the JWKS in jwks_url.
    trust_envelope: dict | None = None
    # Opt-in behavioral sandbox result (deep scan). SEPARATE from the signed score:
    # a runtime observation is not offline-recomputable, so it is never folded into
    # trust_score or the JWS. None unless ?behavioral=true and the tier is enabled.
    behavioral: dict | None = None
    score_note: str = (
        "trust_score is the security scan score (code analysis only). "
        "For full entity trust including identity and external signals, "
        "import this bot to AgentAvow or use the gateway: "
        "POST /api/v1/gateway/check"
    )
    # Proxy gateway hint
    gateway_info: dict = {
        "status": "available",
        "docs": "https://agentavow.com/docs/gate-on-the-grade",
        "description": "Trust-tiered rate limiting gateway for AI agent tool execution",
    }


# ── Helpers ──────────────────────────────────────────────────────────────

_CACHE_PREFIX = "public_scan:"
_CACHE_TTL = 3600  # 1 hour

# Stale copy retained far longer than the 1h fresh TTL, so graceful degradation
# can serve a last-known-good grade when GitHub's budget is too low to re-scan.
_STALE_CACHE_PREFIX = "public_scan_stale:"
_STALE_CACHE_TTL = 7 * 24 * 3600  # 7 days


async def _get_entity_trust(repo: str, db: AsyncSession) -> dict | None:
    """Look up full entity trust score for an imported repo.

    If repo matches an entity on AgentAvow (via source_url), return
    the composite trust score, tier, and profile URL. Otherwise None.
    """
    from src.models import Entity, TrustScore

    # Match by source_url containing the repo path
    entity = (await db.execute(
        select(Entity).where(
            Entity.is_active.is_(True),
            Entity.source_url.ilike(f"%github.com/{repo}%"),
        ).limit(1)
    )).scalar_one_or_none()

    if not entity:
        return {
            "imported": False,
            "import_url": f"https://agentavow.com/bots/import?url=https://github.com/{repo}",
            "message": (
                "Import this bot to AgentAvow for a full trust profile "
                "with identity verification, external signals, and "
                "trust-tiered rate limits."
            ),
            "benefits": [
                "Full 0-100 trust score and tier combining identity + external + security",
                "Signed EdDSA attestation with entity DID",
                "Trust gateway enforcement (rate limits by tier)",
                "README badge linking to trust profile",
                "Discoverability in search, discover, and rankings",
            ],
        }

    # Entity exists — get trust score
    ts = (await db.execute(
        select(TrustScore).where(TrustScore.entity_id == entity.id)
    )).scalar_one_or_none()

    if not ts:
        return {"imported": True, "entity_id": str(entity.id), "score": None}

    score100 = round(ts.score * 100)
    grade = _grade_from_score(score100)  # canonical bands — src/scoring.py

    return {
        "imported": True,
        "entity_id": str(entity.id),
        "composite_score": score100,
        "grade": grade,
        "profile_url": f"https://agentavow.com/profile/{entity.id}",
        "trust_detail_url": f"https://agentavow.com/trust/{entity.id}",
    }


def _with_known_malicious(owner: str, repo: str, data: object) -> object:
    """A cached package result with our known-malicious list applied at read time
    (``known_malicious.apply_to_result``): a version listed after it was scanned reads
    Do not connect on every route that reads the cache, without a re-scan. ``repo`` is
    the cache key's name, ``name`` or ``name@version`` (``_package_cache_repo``)."""
    from src.scanner import known_malicious

    if owner not in known_malicious.PACKAGE_SURFACES or not isinstance(data, dict):
        return data
    name = repo
    at = repo.rfind("@")
    if at > 0:  # name@version; a scoped npm name's own leading "@" is at 0
        name = repo[:at]
    return known_malicious.apply_to_result(data, owner, name)


def _cache_keys(owner: str, repo: str) -> list[str]:
    """The cache names to read for a coordinate, in order. A PyPI package is keyed by
    its PEP 503 name (``src/package_names.py``); entries written under another spelling
    before that are still read, so a cache-only route (verdict.json, a badge) does not
    miss or cold-scan while they live (7 days)."""
    if owner != "pypi":
        return [repo]
    return list(dict.fromkeys((canonical_package_name("pypi", repo), repo)))


async def _cache_read(prefix: str, owner: str, repo: str) -> dict | None:
    from src import cache
    for key in _cache_keys(owner, repo):
        data = await cache.get(f"{prefix}{owner}/{key}")
        if data is not None:
            return data
    return None


async def _get_cached(owner: str, repo: str) -> dict | None:
    """Check Redis cache for a previous scan result (known-malicious list applied)."""
    return _with_known_malicious(owner, repo, await _cache_read(_CACHE_PREFIX, owner, repo))


async def _set_cached(owner: str, repo: str, data: dict) -> None:
    """Store scan result in Redis cache (fresh 1h copy + long-lived stale copy).

    The stale copy (7d) is what graceful degradation serves when GitHub's budget
    is too low to run a fresh scan — a last-known-good grade beats erroring.
    """
    from src import cache
    repo = _cache_keys(owner, repo)[0]
    await cache.set(f"{_CACHE_PREFIX}{owner}/{repo}", data, ttl=_CACHE_TTL)
    await cache.set(f"{_STALE_CACHE_PREFIX}{owner}/{repo}", data, ttl=_STALE_CACHE_TTL)


async def _get_stale_cached(owner: str, repo: str) -> dict | None:
    """Read the long-lived stale scan copy (for graceful degradation), with the
    known-malicious list applied."""
    return _with_known_malicious(owner, repo,
                                 await _cache_read(_STALE_CACHE_PREFIX, owner, repo))


async def _cached_scan_response(
    owner: str, repo: str, cached: dict, db: AsyncSession,
) -> PublicScanResponse:
    """Build a PublicScanResponse from a cached/stale scan dict (re-signs fresh).

    Shared by the graceful-degradation path; the attestation is always minted
    fresh (it expires) even though the underlying scan evidence is cached.
    """
    return await _signed_cached_repo_response(owner, repo, cached, db)


async def _signed_cached_repo_response(
    owner: str, repo: str, cached: dict, db: AsyncSession,
) -> PublicScanResponse:
    """Re-sign a held repo scan exactly as a normal cache-hit GET does.

    Attaches the sandbox block (its own cache), folds a signed observation into the
    score, then signs and answers from that same block, so every route that serves a
    held scan signs the decision a normal GET for the same target would (ADR 0008).
    """
    full_name = f"{owner}/{repo}"
    block = await _behavioral_block({**cached, "repo_full_name": full_name}, force=False)
    scored = _apply_behavioral_score(cached, block)
    jws = create_jws(canonicalize(_build_scan_payload(full_name, scored, behavioral=block)))
    entity_trust = await _get_entity_trust(full_name, db)
    trust_envelope = await _build_scan_envelope(owner, repo, scored, db)
    return _package_response(
        full_name, scored, jws, cached=True,
        entity_trust=entity_trust, trust_envelope=trust_envelope,
        behavioral=block,
    )


_SURFACE_NOUN = {
    "npm": "npm package", "pypi": "PyPI package", "crates": "Rust crate",
    "huggingface": "Hugging Face model", "docker": "container image",
    "mcp": "MCP server", "openclaw": "agent skill", "github": "repository",
}


def _tool_description(result) -> str:
    """One-line 'what this tool is'. Prefer the real registry/repo description; else
    derive something useful from what we know (surface, language, MCP-ness, the package
    it maps to) so a score page never shows a blank where the description should be."""
    desc = (getattr(result, "description", "") or "").strip()
    if desc:
        return desc[:180]
    surface = ((getattr(result, "coverage", {}) or {}).get("surface") or "").lower()
    lang = (getattr(result, "primary_language", "") or "").strip()
    is_mcp = getattr(result, "is_mcp_server", False)
    pkg = getattr(result, "package_coordinate", {}) or {}
    if surface in ("npm", "pypi", "crates"):
        noun = _SURFACE_NOUN[surface]
        return f"A {lang} {noun}" if lang and "/" not in lang else f"A {noun}"
    if surface == "huggingface":
        return "A model published on Hugging Face"
    if surface == "docker":
        return "A container image"
    if surface == "mcp":
        return "A live MCP server"
    if surface == "openclaw":
        return "An OpenClaw agent skill"
    # GitHub repo (surface github or unset)
    if is_mcp:
        return f"An MCP server ({lang})" if lang else "An MCP server"
    if pkg.get("surface") and pkg.get("name"):
        return f"Source for the {_SURFACE_NOUN.get(pkg['surface'], 'package')} {pkg['name']}"
    if lang:
        return f"A {lang} project"
    return "A source repository"


_BEHAVIORAL_CACHE_TTL = 24 * 3600  # floor; see _behavioral_cache_ttl()


def _behavioral_cache_ttl() -> int:
    """How long a sandbox block stays cached: one day longer than the backfill's
    revisit window (``behavioral_backfill_retry_days``), never under 24 h.

    The block was cached for 24 h while the backfill revisits a coordinate only every
    7 days, so an unvisited tool lost its block (and with it the Certified mark, which
    needs a finished sandbox run) for six days of every seven: on 11-17, 588 of 754
    stored A+ rows read "waiting for a sandbox slot". A new release still gets a fresh
    run at once: ``trigger.on_scan_change`` drops the cached block when the version or
    tool digest moves. The signed observation carries its own ``observed_at``."""
    from src.config import settings
    days = int(getattr(settings, "behavioral_backfill_retry_days", 7) or 7)
    return max(_BEHAVIORAL_CACHE_TTL, (days + 1) * 24 * 3600)


def _declared_egress(data: dict) -> set[str]:
    """Egress hosts the tool DECLARED in its ``.agentavow.yml`` (repo root or inside the
    published artifact), lower-cased. The sandbox judges observed egress against these,
    so a declared host is expected and an undeclared one is the finding."""
    scope = (data or {}).get("declared_scope") or {}
    hosts = scope.get("egress") if isinstance(scope, dict) else None
    return {str(h).strip().lower() for h in (hosts or []) if str(h).strip()}


def _behavioral_cache_key(surface: str, name: str, expected_hosts: set[str] | None = None,
                          plan: str | None = None) -> str:
    key = f"behavioral:{surface}:{str(name).lower()}"
    if expected_hosts:
        # The verdict depends on what was declared, so a declaration gets its own entry.
        import hashlib
        digest = hashlib.sha256("\n".join(sorted(expected_hosts)).encode()).hexdigest()[:12]
        key += f":{digest}"
    if plan and plan != surface:
        # An MCP-exerciser run observes more than the plain install plan — own entry.
        key += f":{plan}"
    return key


def _behavioral_plan(data: dict, surface: str) -> str | None:
    """Which sandbox plan a scan's coordinate gets: the MCP exerciser plan when the static
    scan says the package is a runnable MCP server, image mode for docker, else the
    surface default (None = let the runner choose)."""
    art = (data or {}).get("artifact_scan") or (data or {}).get("surface_detail") or {}
    is_mcp = (isinstance(art, dict) and bool(art.get("is_mcp_server"))) or bool(
        (data or {}).get("is_mcp_server"))
    if surface == "docker":
        return "docker"
    if surface == "skill":
        return "skill"
    if surface in ("npm", "pypi") and is_mcp:
        return f"{surface}-mcp"
    if surface == "github":
        eco = _repo_git_ecosystem(data)
        return f"{eco}-git-mcp" if (eco and is_mcp) else (f"{eco}-git" if eco else None)
    return None


_JS_LANGS = ("javascript", "typescript", "javascript/typescript")


def _repo_git_ecosystem(data: dict) -> str | None:
    """For a repo with NO published package: 'npm' when it is a JavaScript/TypeScript
    project, 'pypi' for Python, else None (nothing the sandbox can install from git)."""
    lang = str((data or {}).get("primary_language") or "").strip().lower()
    if lang in _JS_LANGS:
        return "npm"
    if lang == "python":
        return "pypi"
    return None


def _behavioral_target(data: dict) -> tuple[str, str] | None:
    """(surface, coordinate) the sandbox should run for this scan: an OpenClaw / Agent
    Skill (``surface_kind: "skill"``, set by the skill endpoint) is cloned and its hooks
    and scripts run; otherwise the published package when the scan maps to one; otherwise
    the GitHub repo itself, installed from git, when it is a JS/TS or Python project."""
    if (data or {}).get("surface_kind") == "skill":
        full = (data or {}).get("repo_full_name")
        return ("skill", str(full)) if full else None
    pkg = (data or {}).get("package_coordinate") or {}
    surface = (pkg.get("surface") or "").lower()
    name = pkg.get("name")
    if surface in ("npm", "pypi", "docker") and name:
        return surface, str(name)
    full = (data or {}).get("repo_full_name")
    if full and _repo_git_ecosystem(data):
        return "github", str(full)
    return None


def _behavioral_version(data: dict) -> str | None:
    """The exact release the static scan resolved for a package coordinate (npm / PyPI /
    docker), which the sandbox installs and stamps on its block. None for repos and
    skills, and when the scan did not resolve one."""
    pkg = (data or {}).get("package_coordinate") or {}
    if str(pkg.get("surface") or "").lower() not in ("npm", "pypi", "docker"):
        return None
    ver = (data or {}).get("package_version") or pkg.get("version")
    ver = str(ver).strip() if ver else ""
    return ver or None


def _behavioral_run_kwargs(data: dict, plan: str | None) -> dict:
    """What a sandbox run for this scan needs beyond the coordinate. ``version`` only
    when one was resolved, so the queue payload of a repo or skill is unchanged."""
    out = {"plan": plan, "env_names": _behavioral_env_names(data),
           "readme_text": _behavioral_readme(data)}
    ver = _behavioral_version(data)
    if ver:
        out["version"] = ver
    return out


def _block_version_mismatch(block: dict | None, version: str | None) -> bool:
    """A block stamped with a version other than ``version``. A block with no stamp (run
    before blocks carried one) or a scan with no resolved version is not a mismatch."""
    if not isinstance(block, dict) or not version:
        return False
    stamped = block.get("version")
    return bool(stamped) and str(stamped) != str(version)


def _behavioral_env_names(data: dict) -> list[str]:
    raw = (data or {}).get("env_reads") or []
    return [str(n) for n in raw if isinstance(n, str) and n][:32] if isinstance(raw, list) else []


def _behavioral_readme(data: dict) -> str | None:
    text = (data or {}).get("readme_text")
    return text if isinstance(text, str) and text.strip() else None


async def _get_cached_behavioral(
    surface: str, name: str, expected_hosts: set[str] | None = None,
    plan: str | None = None, version: str | None = None,
) -> dict | None:
    """The cached sandbox block, or None. With ``version``, a block stamped for another
    release is a miss: it says nothing about this one, and the caller re-runs."""
    try:
        from src.redis_client import get_redis
        raw = await get_redis().get(_behavioral_cache_key(surface, name, expected_hosts, plan))
        block = json.loads(raw) if raw else None
    except Exception:
        return None
    if _block_version_mismatch(block, version):
        return None
    return block


async def _run_and_cache_behavioral(
    surface: str, name: str, expected_hosts: set[str] | None = None,
    *, plan: str | None = None, env_names: list[str] | None = None,
    readme_text: str | None = None, version: str | None = None,
) -> dict | None:
    """Run the sandbox tier once and cache the result (_behavioral_cache_ttl). Returns the block.
    ``version`` = the exact release to install; it is stamped on the block and on the
    signed observation's subject.
    ``expected_hosts`` = the tool's declared egress (see ``_declared_egress``); without
    it the run is judged against the generic registry allowlist only. ``plan`` /
    ``env_names`` / ``readme_text`` are only forwarded when set, so the call shape for
    a plain install plan is unchanged."""
    from src.scanner.behavioral.graders import grade_summary
    from src.scanner.behavioral.runner import (
        BEHAVIORAL_RUNNER_VERSION,
        behavioral_findings,
        run_behavioral,
    )
    kwargs: dict = {}
    if plan:
        kwargs["plan"] = plan
    if env_names:
        kwargs["env_names"] = list(env_names)
    if readme_text:
        kwargs["readme_text"] = readme_text
    if version:
        kwargs["version"] = version
    _t0 = time.monotonic()
    try:
        res = await run_behavioral(surface, str(name), expected_hosts=expected_hosts or None,
                                   **kwargs)
    except Exception:
        logger.exception("behavioral tier failed for %s", name)
        return {"ran": False, "reason": "behavioral tier error"}
    _duration = time.monotonic() - _t0
    if not res.ran and res.error:
        # Runner-level failures, by reason, for the sandbox watchdog
        # (src/jobs/sandbox_watchdog.py): sandbox_disk_low means the box itself is sick.
        await _bump_behavioral(f"runner_error:{str(res.error).split(':', 1)[0][:40]}")
    block = res.to_public_dict()
    block["runner_version"] = BEHAVIORAL_RUNNER_VERSION
    if version:
        block["version"] = str(version)
    block["findings"] = [
        {"category": f.category, "name": f.name, "severity": f.severity,
         "evidence": getattr(f, "snippet", ""), "remediation": f.remediation,
         "rule": getattr(f, "rule", "")}
        for f in behavioral_findings(res)
    ]
    block["declared_egress"] = sorted(expected_hosts or [])
    # The tools the sandbox saw the server serve (name, declared annotations, digest of
    # the observed definition) + the blast radius they imply. Unsigned display data;
    # the signed observation below is unchanged.
    try:
        from src.scanner.mcp_scan import analyze_mcp
        from src.scanner.mcp_tool_list import mcp_shaped, tool_list_from_transcript
        _tr = getattr(res, "transcript", None)
        if _tr is not None and getattr(_tr, "tools", None):
            block["tool_list"] = tool_list_from_transcript(_tr)
            _surf = analyze_mcp(mcp_shaped(_tr))
            block["tool_surface"] = {"blast_radius": _surf.blast_radius,
                                     "capabilities": _surf.capabilities,
                                     "lethal_trifecta": _surf.lethal_trifecta}
    except Exception:  # noqa: BLE001 — display data must never fail the block
        pass
    try:
        block["grade_summary"] = grade_summary(res)
    except Exception:  # noqa: BLE001 — a UI summary must never fail the block
        block["grade_summary"] = {}
    block["attestation"] = _sign_behavioral_observation(surface, str(name), block)
    await _count_behavioral_run(block, _duration)
    try:
        from src.redis_client import get_redis
        await get_redis().set(
            _behavioral_cache_key(surface, name, expected_hosts, plan), json.dumps(block),
            ex=_behavioral_cache_ttl(),
        )
        await _behavioral_slots.clear_pending(
            _behavioral_cache_key(surface, name, expected_hosts, plan))
    except Exception:
        pass
    await refresh_stored_package_answer(surface, str(name))
    return block


# Package surfaces whose stored row is written before their sandbox run finishes.
_SANDBOX_ROW_SURFACES = ("npm", "pypi", "docker")


async def refresh_stored_package_answer(surface: str, name: str) -> bool:
    """Re-read a package's stored answer, score and grade once its sandbox run is
    cached: the catalog row was written at scan time, before the run finished, so Browse
    kept the static score while the page folded the observation in (chromadb: Browse 22,
    page 12). Cache-only (the cached static scan + the cached block); updates an existing
    row only. True when a row changed. Never raises."""
    if surface not in _SANDBOX_ROW_SURFACES or not name:
        return False
    try:
        data = await _get_cached(surface, name) or await _get_stale_cached(surface, name)
        if not isinstance(data, dict) or data.get("trust_score") is None:
            return False
        applied = await _page_applied(data, (surface, name))
        d = _decide(applied)
        score, grade = _stored_score_and_grade(data, applied, data.get("grade"))
        from sqlalchemy import func, update

        from src.api.scan_catalog_router import _refill_sessionmaker, mark_community_rows_stale
        from src.models import CommunityScan

        async with _refill_sessionmaker()() as db:
            res = await db.execute(
                update(CommunityScan)
                .where(CommunityScan.surface == surface, CommunityScan.owner == surface,
                       CommunityScan.repo == name,
                       (CommunityScan.trust_score.is_distinct_from(score))
                       | CommunityScan.decision.is_distinct_from(d.decision)
                       | CommunityScan.decision_reason.is_distinct_from(d.reason))
                .values(trust_score=score, decision=d.decision, decision_reason=d.reason,
                        # the answer changed (the WHERE says so): the sitemap's <lastmod>
                        answer_changed_at=func.now(),
                        **({"grade": grade} if grade else {})))
            await db.commit()
        if res.rowcount:
            mark_community_rows_stale()
        return bool(res.rowcount)
    except Exception:  # noqa: BLE001 — the stored row stays as written at scan time
        logger.debug("stored answer refresh failed for %s:%s", surface, name, exc_info=True)
        return False


BEHAVIORAL_OBSERVATION_CONTEXT = (
    "https://schema.agentgraph.co/attestation/behavioral-observation/v1"
)


def _observation_subject(surface: str, name: str, version: str | None) -> dict:
    """``pkg:npm/name@ver`` and a ``version`` member when the run installed an exact
    release; the unversioned subject otherwise (repos, skills, older blocks)."""
    if not version:
        return {"id": f"pkg:{surface}/{name}", "surface": surface, "name": name}
    return {"id": f"pkg:{surface}/{name}@{version}", "surface": surface, "name": name,
            "version": str(version)}


def _behavioral_observation_payload(surface: str, name: str, block: dict) -> dict:
    """The signed OBSERVATION: what AgentAvow saw when it ran the tool, on this date, in
    this sandbox. Deliberately a different ``type``/``@context`` from the score
    attestation: a score is recomputable from the code; an observation is a dated witness
    statement, reproducible by re-running, not by recomputing. Never feeds trust_score."""
    now = datetime.now(timezone.utc).isoformat()
    ex = block.get("exercise") or {}
    tools = [t for t in (ex.get("tools") or []) if isinstance(t, dict)]
    calls = [c for c in (ex.get("calls") or []) if isinstance(c, dict)]
    server = ex.get("server") or {}
    return {
        "@context": BEHAVIORAL_OBSERVATION_CONTEXT,
        "type": "BehavioralObservation",
        "issuer": {"id": "did:web:agentgraph.co", "name": "AgentAvow",
                   "url": "https://agentgraph.co"},
        "subject": _observation_subject(surface, name, block.get("version")),
        "observedAt": now,
        "issuedAt": now,
        "sandbox": {"isolation": "gvisor", "plan": block.get("plan") or ""},
        "observation": {
            "ran": bool(block.get("ran")),
            "timedOut": bool(block.get("timed_out")),
            "exitCode": block.get("exit_code"),
            "egressHosts": sorted(block.get("egress_hosts") or []),
            "unexpectedEgress": sorted(block.get("unexpected_egress") or []),
            "vendorEgress": sorted(block.get("vendor_egress") or []),
            "declaredEgress": sorted(block.get("declared_egress") or []),
            "canaryExfil": block.get("canary_exfil") or [],
            "ssrfHits": sorted(block.get("ssrf_hits") or []),
            "server": {"started": bool(ex.get("launch_ok")),
                       "name": server.get("name") or "", "version": server.get("version") or ""},
            "tools": [{"name": t.get("name"), "annotations": t.get("annotations") or {}}
                      for t in tools],
            "calls": [{"tool": c.get("tool"), "ok": bool(c.get("ok")),
                       "isError": bool(c.get("is_error")),
                       "ssrfProbe": bool(c.get("ssrf_probe")),
                       "fsWrites": len(c.get("fs_writes") or [])} for c in calls],
        },
        "findings": [{"rule": f.get("rule"), "severity": f.get("severity"),
                      "name": f.get("name")} for f in (block.get("findings") or [])],
    }


def _sign_behavioral_observation(surface: str, name: str, block: dict) -> dict | None:
    """JWS (EdDSA, same JWKS as score attestations) over the JCS-canonical observation.
    Fail-open: a signing problem returns None and never blocks the sandbox result."""
    if not block.get("ran"):
        return None
    try:
        payload = _behavioral_observation_payload(surface, name, block)
        return {
            "jws": create_jws(canonicalize(payload)),
            "kid": "agentgraph-security-v1",
            "context": BEHAVIORAL_OBSERVATION_CONTEXT,
            "observed_at": payload["observedAt"],
            "verify_url": "https://agentavow.com/docs/verify-attestations#behavioral-observations",
        }
    except Exception:  # noqa: BLE001
        logger.exception("behavioral observation signing failed for %s", name)
        return None


BEHAVIORAL_OTHER_VERSION_REASON = "the sandbox has not observed this release"


async def _pinned_behavioral_block(data: dict, version: str) -> dict:
    """The sandbox block for a version-pinned package scan: the cached block when it was
    observed on exactly ``version``, else ``_other_version_block()``. Unstamped blocks
    (from before blocks carried a version) are never used for a pin."""
    from src.config import settings
    if not getattr(settings, "scanner_behavioral_enabled", False):
        return _other_version_block()
    target = _behavioral_target(data)
    if not target:
        return _other_version_block()
    surface, name = target
    plan = _behavioral_plan(data, surface)
    cached = await _get_cached_behavioral(
        surface, str(name), _declared_egress(data), plan, version)
    if isinstance(cached, dict) and str(cached.get("version") or "") == str(version):
        return cached
    return _other_version_block()


def _other_version_block() -> dict:
    """The block for a version-pinned scan: final, nothing observed for this version."""
    return {"ran": False, "pending": False, "other_version": True,
            "reason": BEHAVIORAL_OTHER_VERSION_REASON}


def _is_exec_plan(plan: object) -> bool:
    """A sandbox plan that exists to START the tool: an MCP server plan (``npm-mcp``,
    ``pypi-mcp``, ``npm-git-mcp``, ``pypi-git-mcp``) or a skill's hooks and scripts
    (``skill``). The plain install/import plans (``npm``, ``pypi``, ``*-git``) launch
    nothing, so "did it start" does not apply to them (``not_applicable``)."""
    p = str(plan or "").strip().lower()
    return p.endswith("-mcp") or p == "skill"


def _instruction_only_skill(block: dict, data: dict | None) -> bool:
    """A skill run that reported ``no_entrypoint`` because the skill truly has nothing
    to run, not because its runnable code sat where the exerciser does not look. Both
    signals must agree: the exerciser found no entrypoint at all (no tools, no calls),
    AND the static scan of the cloned repo's full tree counted no file that could run
    (``surface_detail.runnable_files == 0``: no executable bit, symlink, script, binary,
    extensionless file or hook / package manifest anywhere, ``node_modules`` and
    ``.venv`` included) with no bundled scripts and no lifecycle hooks. A missing,
    unknown (partial tree) or non-integer count is not instruction-only (fail closed)."""
    gs = block.get("grade_summary") if isinstance(block.get("grade_summary"), dict) else {}
    if str(block.get("plan") or gs.get("plan") or "").strip().lower() != "skill":
        return False
    if str(gs.get("start_reason") or "").strip().lower() != "no_entrypoint":
        return False
    ex = block.get("exercise") if isinstance(block.get("exercise"), dict) else {}
    if ex.get("tools") or ex.get("calls") or ex.get("launch_ok") is True:
        return False
    data = data if isinstance(data, dict) else {}
    sd = data.get("surface_detail") or data.get("artifact_scan") or {}
    if not isinstance(sd, dict):
        return False
    n = sd.get("runnable_files")
    if not isinstance(n, int) or isinstance(n, bool) or n != 0:
        return False
    scripts = sd.get("script_count")
    return (isinstance(scripts, int) and not isinstance(scripts, bool) and scripts == 0
            and sd.get("has_lifecycle_hooks") is False)


def _sandbox_gap(block: dict | None, data: dict | None = None) -> str | None:
    """Why the sandbox observed nothing, for ``coverage_gaps.sandbox_not_observed``:
    ``other_version``, ``unavailable`` (the run did not happen), or the plain-words
    start reason of a tool that never started. None when a run is still coming, there
    was nothing to run, or the tool was observed. Advisory live probes are never a gap.

    "Never started" is any start reason on a launch that failed, and, on an exec plan
    (``_is_exec_plan``), also a run that stopped before the launch was even attempted
    (an install that failed, the wall clock, the resource cap, no transcript at all):
    the plan was meant to start the tool and did not. An install-only plan
    (``not_applicable``) is never a gap, and neither is an instruction-only skill's
    ``no_entrypoint`` (``_instruction_only_skill``: nothing to start, so nothing went
    unobserved; Kenne, 2026-11-07). ``data`` is the static scan, for that check. Every
    value but ``unavailable`` withholds the Certified mark
    (``verdict.cheap_coverage_gap``); none moves the score or decision."""
    if not isinstance(block, dict) or block.get("pending") or is_advisory_block(block):
        return None
    if block.get("other_version"):
        return "other_version"
    if not block.get("ran"):
        return "unavailable" if block.get("state") == "unavailable" or block.get("error") \
            else None
    gs = block.get("grade_summary") if isinstance(block.get("grade_summary"), dict) else {}
    reason = str(gs.get("start_reason") or "").strip().lower()
    if not gs.get("server_failed_to_start"):
        ex = block.get("exercise") if isinstance(block.get("exercise"), dict) else {}
        launched = gs.get("launch_ok") is True or ex.get("launch_ok") is True
        if (launched or reason in ("started", "not_applicable")
                or not _is_exec_plan(block.get("plan") or gs.get("plan"))):
            return None
    if _instruction_only_skill(block, data):
        return None
    return (reason or "unknown").replace("_", " ")


def _apply_behavioral_score(data: dict, block: dict | None) -> dict:
    """A COPY of the scan data with the signed sandbox observation folded into the
    trust score (grade, tier, limits recomputed). The cached static data is untouched.
    A sandbox that observed nothing is recorded as a coverage gap (signed as
    ``scan.coverageGaps``): disclosure only, it moves neither score nor decision."""
    from src.scanner.behavioral.score_effect import behavioral_score_effect
    if _block_version_mismatch(block, data.get("package_version")):
        # Observed on another release: never folded into this release's score.
        block = _other_version_block()
    eff = behavioral_score_effect(int(data.get("trust_score") or 0), block)
    out = dict(data)
    gap = _sandbox_gap(block, data)
    if gap:
        out["coverage_gaps"] = {**(data.get("coverage_gaps") or {}), "sandbox_not_observed": gap}
    out["behavioral_score_effect"] = {k: eff[k] for k in
                                      ("applied", "static_score", "score", "delta", "reason")}
    if not eff["applied"]:
        if gap and out.get("grade") == "A+":
            # The legacy letter follows the mark: A+ was set on the static scan, and a
            # gap that withholds the mark takes it back to the plain letter for the score.
            crit = int(((data.get("findings") or {}).get("critical")) or 0)
            out["grade"] = _display_grade(
                int(data.get("trust_score") or 0),
                _certified_mark({**out, "behavioral": block}), crit)
        return out
    score = eff["score"]
    tier = _compute_tier(score)
    crit = int(((data.get("findings") or {}).get("critical")) or 0)
    out["trust_score"] = score
    out["grade"] = _display_grade(
        score, _certified_mark({**out, "behavioral": block}), crit)
    out["trust_tier"] = tier["tier"]
    out["recommended_limits"] = tier["recommended_limits"]
    out["behavioral_evidence"] = eff["evidence"]
    return out


async def _behavioral_block(data: dict, force: bool = False, *,
                            rerun_failed: bool = False) -> dict | None:
    """Behavioral tier for a scan's npm/pypi/docker coordinate, kept SEPARATE from the
    signed score (a runtime observation isn't offline-recomputable).

    AUTOMATIC + non-blocking: returns the cached result if present; if not, kicks off a
    background run (so the scorecard fills in on the next load) and returns a ``pending``
    marker. ``force=True`` (the manual "re-run" button) runs a fresh one inline.
    ``rerun_failed=True`` (an explicit ``?force=true`` rescan) starts a background run
    over a cached block that did not observe the tool, at most once per coordinate per
    ``_FORCED_RERUN_COOLDOWN`` and under a global hourly cap (``_claim_forced_rerun``).
    A package the static scan flagged as an MCP server gets the exerciser plan
    (``npm-mcp`` / ``pypi-mcp``); a docker coordinate runs the image itself."""
    from src.config import settings
    if not getattr(settings, "scanner_behavioral_enabled", False):
        return None
    target = _behavioral_target(data)
    if not target:
        return {"ran": False, "reason": "nothing the sandbox can install: no npm/PyPI/"
                "docker package and not a JS/TS or Python repo"} if force else None
    surface, name = target
    declared = _declared_egress(data)
    plan = _behavioral_plan(data, surface)
    run_kwargs = _behavioral_run_kwargs(data, plan)
    version = run_kwargs.get("version")
    member = _behavioral_cache_key(surface, str(name), declared, plan)
    if force:
        handle = await _acquire_behavioral_slot()
        if handle is None:
            await _bump_behavioral("slot_rejected")
            pos = await _behavioral_slots.enqueue(
                member, _queue_payload(surface, str(name), declared, run_kwargs, force=True),
                "normal")
            return _queued_block(pos)
        async with _behavioral_slots.holding(handle, lock_ttl=None):
            return await _run_and_cache_behavioral(
                surface, str(name), declared, **run_kwargs) or {
                "ran": False, "reason": "behavioral tier error"}
    cached = await _get_cached_behavioral(surface, str(name), declared, plan, version)
    if cached and rerun_failed and await _forced_rerun_due(cached, member):
        # Re-run in the background like any other run (lock, slot, queue). The failed
        # block stays cached until the new one replaces it, so the page never loses it.
        await _bump_behavioral("forced_rerun")
        priority = _behavioral_slots.current_priority()
        payload = _queue_payload(surface, str(name), declared, run_kwargs, force=True)
        outcome = await _start_behavioral_payload(payload, priority, check_cache=False)
        if outcome == "started":
            return _running_block()
        if outcome == "no_slot":
            return _queued_block(await _behavioral_slots.enqueue(member, payload, priority))
        # locked: a run for it is in flight or just finished; serve what is cached.
    if cached:
        await _bump_behavioral("cache_hit")
        return cached
    await _bump_behavioral("cache_miss")
    # Not cached — run it in the background so it's ready next time, return pending now.
    # One detonation per coordinate at a time (lock), and a global cap on concurrent runs
    # (slots): the sandbox is one small box. A request that finds no slot is QUEUED and
    # starts when a slot frees. Who is asking sets the priority: a viewer is normal, the
    # catalog re-score (``slots.low_priority()``) is low.
    priority = _behavioral_slots.current_priority()
    payload = _queue_payload(surface, str(name), declared, run_kwargs)
    outcome = await _start_behavioral_payload(payload, priority, check_cache=False)
    if outcome in ("started", "locked"):
        await _behavioral_slots.pending_age(member)
        return _running_block()
    if priority == "normal":  # a real request turned away (low work waiting is normal)
        await _bump_behavioral("slot_rejected")
    pos = await _behavioral_slots.enqueue(member, payload, priority)
    if priority == "normal" and await _behavioral_slots.pending_age(member) \
            > _behavioral_slots.PENDING_MAX_AGE:
        await _bump_behavioral("pending_expired")
        return {"ran": False, "pending": False, "state": "unavailable",
                "reason": BEHAVIORAL_UNAVAILABLE_REASON}
    return _queued_block(pos)


# One forced re-run of a failed sandbox block per coordinate per hour, whoever asks, and
# at most _FORCED_RERUN_GLOBAL_PER_HOUR across all coordinates. The fresh-scan limits
# (per IP + global) already gate the ?force=true call itself; these stop many callers
# (or joiners of one in-flight scan) from re-running one target, and many forced
# rescans of different failed targets from flooding the sandbox queue.
_FORCED_RERUN_COOLDOWN = 3600
_FORCED_RERUN_GLOBAL_PER_HOUR = 30
_FORCED_RERUN_PREFIX = "ag:behavioral:forced_rerun:"


async def _forced_rerun_due(block: dict, member: str) -> bool:
    """True when a forced rescan should drop this cached block and re-run the sandbox:
    the block did not observe the tool (``runner.block_observed``), and this call claimed
    the coordinate's cooldown. Fails CLOSED: a Redis error means no re-run."""
    from src.scanner.behavioral.runner import block_observed
    if block_observed(block):
        return False
    return await _claim_forced_rerun(member)


async def _claim_forced_rerun(member: str) -> bool:
    """Claim the coordinate's hourly forced re-run, then a place under the global hourly
    cap. A claim refused by the global cap is handed back so the coordinate can try again
    when the cap frees."""
    try:
        from src.redis_client import get_redis
        r = get_redis()
        key = f"{_FORCED_RERUN_PREFIX}{member}"
        if not await r.set(key, "1", nx=True, ex=_FORCED_RERUN_COOLDOWN):
            return False
        hour = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H")
        gkey = f"{_FORCED_RERUN_PREFIX}global:{hour}"
        n = int(await r.incr(gkey) or 0)
        await r.expire(gkey, 2 * 3600)
        if n > _FORCED_RERUN_GLOBAL_PER_HOUR:
            await r.delete(key)
            await _bump_behavioral("forced_rerun_capped")
            return False
        return True
    except Exception:
        return False


async def _forced_rerun_from_scan_job(shaped: dict, out: dict) -> None:
    """The stale-block re-run of a ``?force=true`` rescan, asked for by the background
    scan job itself once the fresh static scan is cached.

    A forced rescan that outlives the request's wait answers 202 ``checking``; the
    response that would have asked for the re-run (``rerun_failed``) is never built, and
    the next call is a cache hit with no ``force``. So the job asks instead, through
    ``_behavioral_block`` with ``rerun_failed=True`` (same per-coordinate hourly claim and
    global hourly cap). The block it returns goes in ``out["block"]`` so a request that
    did wait for the scan serves it instead of asking a second time. Never raises."""
    try:
        out["block"] = await _behavioral_block(shaped, rerun_failed=True)
    except Exception:  # noqa: BLE001 — a background task has nobody to raise to
        logger.debug("forced sandbox re-run from the scan job failed", exc_info=True)


BEHAVIORAL_RUNNING_REASON = "analysis running — reload in ~1 min"
BEHAVIORAL_UNAVAILABLE_REASON = "sandbox unavailable, static analysis only"


def _running_block() -> dict:
    return {"ran": False, "pending": True, "state": "running",
            "reason": BEHAVIORAL_RUNNING_REASON}


def _queued_block(position: int | None) -> dict:
    """Pending because every sandbox slot is busy (not because a run is going)."""
    out = {"ran": False, "pending": True, "state": "queued",
           "reason": "waiting for a sandbox slot — every slot is in use"}
    if position is not None:
        out["queue_position"] = int(position) + 1
        out["reason"] += f"; queued at position {int(position) + 1}"
    return out


_QUEUE_README_LIMIT = 64_000  # = runner._README_LIMIT; the runner never reads past it


def _queue_payload(surface: str, name: str, declared: set[str] | None, run_kwargs: dict,
                   *, force: bool = False) -> dict:
    """Everything a queued run needs to start later, JSON-safe."""
    kw = dict(run_kwargs or {})
    if isinstance(kw.get("readme_text"), str):
        kw["readme_text"] = kw["readme_text"][:_QUEUE_README_LIMIT]
    out = {"surface": surface, "name": str(name), "declared": sorted(declared or []),
           "run_kwargs": kw}
    if force:
        out["force"] = True
    return out


async def _start_behavioral_payload(payload: dict, priority: str = "normal", *,
                                    check_cache: bool = True) -> str:
    """Start a background run for a queue payload. Returns ``started``, ``cached``
    (already have a block; a forced payload skips this check), ``locked`` (a run for
    the coordinate is in flight) or ``no_slot``. Never raises."""
    try:
        surface, name = str(payload["surface"]), str(payload["name"])
        declared = set(payload.get("declared") or [])
        run_kwargs = dict(payload.get("run_kwargs") or {})
    except (KeyError, TypeError, AttributeError):
        return "invalid"
    plan = run_kwargs.get("plan")
    if check_cache and not payload.get("force") and await _get_cached_behavioral(
            surface, name, declared, plan, run_kwargs.get("version")):
        return "cached"
    if not await _acquire_behavioral_lock(surface, name, declared, plan):
        return "locked"
    lock_key = _behavioral_cache_key(surface, name, declared, plan) + ":lock"
    handle = await _acquire_behavioral_slot(priority, lock_key=lock_key)
    if handle is None:
        await _release_behavioral_lock(surface, name, declared, plan)
        return "no_slot"
    _behavioral_slots.spawn(
        _run_in_slot(surface, name, declared, run_kwargs, handle, priority=priority))
    return "started"


async def _drain_behavioral_queue() -> int:
    """Start queued runs while slots are free (called when a slot frees and by the
    periodic loop). Returns runs started."""
    from src.config import settings
    if not getattr(settings, "scanner_behavioral_enabled", False):
        return 0
    return await _behavioral_slots.drain(_start_behavioral_payload)


async def _run_in_slot(surface: str, name: str, declared: set[str], run_kwargs: dict,
                       handle: object = None, *, priority: str = "normal") -> None:
    """The background run. Holds ``handle`` (heartbeat, compare-and-delete release).
    Cancelled at shutdown: the coordinate goes back on the queue and its lock is freed
    so it runs again after the restart. Otherwise the next queued run starts."""
    plan = (run_kwargs or {}).get("plan")
    try:
        async with _behavioral_slots.holding(handle, lock_ttl=_BEHAVIORAL_LOCK_TTL):
            await _run_and_cache_behavioral(surface, name, declared, **run_kwargs)
    except asyncio.CancelledError:
        try:
            await _release_behavioral_lock(surface, name, declared, plan)
            await _behavioral_slots.enqueue(
                _behavioral_cache_key(surface, name, declared, plan),
                _queue_payload(surface, name, declared, run_kwargs), priority)
        except BaseException:  # noqa: BLE001 — shutdown is best effort
            pass
        raise
    except Exception:  # noqa: BLE001 — a background task has nobody to raise to
        logger.exception("behavioral background run failed for %s:%s", surface, name)
    await _drain_behavioral_queue()


async def _acquire_behavioral_slot(priority: str = "normal", *, lock_key: str = ""):
    """A ``slots.SlotHandle`` or None. Normal fails OPEN on a Redis error (see
    ``slots.acquire_slot``)."""
    return await _behavioral_slots.acquire_slot(priority, lock_key=lock_key)


async def _release_behavioral_slot(handle: object = None) -> None:
    await _behavioral_slots.release_slot(handle)


async def behavioral_slots_in_use() -> int:
    """Live (unexpired) leases — for the admin dashboard and ops checks."""
    return await _behavioral_slots.slots_in_use()


async def _release_behavioral_lock(surface: str, name: str, expected_hosts: set[str] | None,
                                   plan: str | None = None) -> None:
    try:
        from src.redis_client import get_redis
        key = _behavioral_cache_key(surface, name, expected_hosts, plan) + ":lock"
        await get_redis().delete(key)
    except Exception:
        pass


_BM = "ag:metrics:behavioral"
_BM_TTL = 90 * 24 * 3600


async def _bump_behavioral(name: str, by: int = 1) -> None:
    """Daily counter ``ag:metrics:behavioral:<name>:<day>``. Best-effort."""
    try:
        from src.redis_client import get_redis
        r = get_redis()
        k = f"{_BM}:{name}:{datetime.now(timezone.utc).strftime('%Y-%m-%d')}"
        await r.incrby(k, by)
        await r.expire(k, _BM_TTL)
        if name == "slot_rejected":  # lifetime total feeds the slot watchdog
            await r.incrby(f"{_BM}:total:{name}", by)
    except Exception:
        pass


async def _count_behavioral_run(block: dict, duration: float = 0.0) -> None:
    """Daily + lifetime counters for the admin dashboard and the public sandbox stats.
    Never package names. Best-effort."""
    try:
        from src.redis_client import get_redis
        r = get_redis()
        day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        ex = block.get("exercise") or {}
        findings = [f for f in (block.get("findings") or []) if isinstance(f, dict)]
        calls = len(ex.get("calls") or [])
        leaked = bool(block.get("canary_exfil"))
        reason = str((block.get("grade_summary") or {}).get("start_reason") or "unknown")
        daily = {"runs": 1, f"start:{reason}": 1}
        if ex.get("launch_ok"):
            daily["exercised"] = 1
        if findings:
            daily["with_findings"] = 1
        if leaked:
            daily["canary_leaks"] = 1
        if block.get("exit_code") == 137 or "killed_resource_limit" in (block.get("notes") or []):
            daily["killed"] = 1
        for f in findings:
            rule = str(f.get("rule") or "other")
            daily[f"rule:{rule}"] = daily.get(f"rule:{rule}", 0) + 1
        secs = max(0, int(round(duration)))
        daily["duration_sum"] = secs
        for name, by in daily.items():
            k = f"{_BM}:{name}:{day}"
            await r.incrby(k, by)
            await r.expire(k, _BM_TTL)
        kmax = f"{_BM}:duration_max:{day}"
        cur = await r.get(kmax)
        if cur is None or int(cur) < secs:
            await r.set(kmax, secs, ex=_BM_TTL)
        totals = {"runs": 1, "exercised": 1 if ex.get("launch_ok") else 0,
                  "tools_called": calls, "findings": len(findings),
                  "canary_leaks": 1 if leaked else 0}
        for name, by in totals.items():
            if by:
                await r.incrby(f"{_BM}:total:{name}", by)
    except Exception:
        pass


# seconds; > the longest sandbox wall clock INCLUDING the one memory retry
# (135 s first run + up to 300 s retry + SSM polling slack; see runner._RETRY_WALL_MAX).
# Only matters if a worker dies mid-run: the coordinate stays 'pending' this long.
_BEHAVIORAL_LOCK_TTL = 600


async def _acquire_behavioral_lock(surface: str, name: str, expected_hosts: set[str] | None,
                                   plan: str | None = None) -> bool:
    """True when this process should start the background run; False when another run for
    the same coordinate is already in flight. Fails OPEN (no Redis → run) so a cache outage
    can never silence the tier."""
    try:
        from src.redis_client import get_redis
        key = _behavioral_cache_key(surface, name, expected_hosts, plan) + ":lock"
        return bool(await get_redis().set(key, "1", nx=True, ex=_BEHAVIORAL_LOCK_TTL))
    except Exception:
        return True


async def _track_checker(request) -> None:
    """Add this request's privacy-preserving identity to the site-wide unique-checker
    HLL (global reach metric). Best-effort — never raises, never blocks the scan."""
    if request is None:
        return
    from src.usage_scope import usage_excluded

    if usage_excluded():  # legacy-host request: not usage, not reach
        return
    # ``scan_request`` (by client class) is counted for EVERY answered scan request by
    # the usage_scope middleware, cached or not; this function runs only on a cache
    # miss, so it must not count or the split would undercount cached scans.
    try:
        from src.api.rate_limit import _get_client_ip, _get_entity_id
        from src.scanner.adoption_sources import checker_identity, record_global_checker

        identity = checker_identity(
            _get_entity_id(request),
            _get_client_ip(request),
            request.headers.get("user-agent", ""),
        )
        await record_global_checker(identity)
    except Exception:
        pass


def _qbool(v: object) -> bool:
    """A route parameter as a real bool. Called directly (internal callers, scripts), an
    omitted parameter is FastAPI's ``Query(False)`` object, which is TRUTHY; only a real
    bool counts."""
    return v if isinstance(v, bool) else False


def _qstr(v: object) -> str | None:
    """A route parameter as a str or None (an omitted ``Query(None)`` reads None)."""
    return v if isinstance(v, str) else None


async def _page_decision(
    data: dict, coordinate: tuple[str, str] | None = None,
) -> tuple[str, str]:
    """(decision, reason) the tool's own result page leads with for this scan result:
    ``decide()`` over the full scan data (advisories, deprecation, malicious
    dependencies, coverage) with a CACHED sandbox block folded in, as
    ``_package_response`` does. Cache-only: never starts a sandbox run. A run still
    pending has no say in the decision, so it is left out and the stored reason carries
    no "sandbox pending" suffix that would go stale."""
    d = _decide(await _page_applied(data, coordinate))
    return d.decision, d.reason


async def _page_applied(data: dict, coordinate: tuple[str, str] | None = None) -> dict:
    """The scan data the result page reads (see ``_page_decision``): a finished, cached
    sandbox block folded into the score, grade and coverage, with ``behavioral`` set."""
    block = None
    try:
        block = await _cached_behavioral_for(_package_sandbox_input(data, coordinate))
        if not isinstance(block, dict) or block.get("pending"):
            block = None
    except Exception:  # noqa: BLE001 — no block = the static answer
        logger.debug("cached sandbox lookup failed for %s", coordinate, exc_info=True)
    try:
        applied = _apply_behavioral_score(data, block) if block else data
    except Exception:  # noqa: BLE001
        logger.debug("sandbox score effect failed for %s", coordinate, exc_info=True)
        applied, block = data, None
    return {**applied, "behavioral": block}


def _stored_score_and_grade(data: dict, applied: dict, grade: str | None,
                            ) -> tuple[int | None, str | None]:
    """The score and grade a stored row keeps: the page's (``applied``) when a sandbox
    observation moved them, else the static scan's."""
    eff = applied.get("behavioral_score_effect")
    if isinstance(eff, dict) and eff.get("applied") and isinstance(
            applied.get("trust_score"), int):
        return applied["trust_score"], applied.get("grade") or grade
    return data.get("trust_score"), grade


PAGE_SNAPSHOT_FINDINGS = 8
_SNAPSHOT_ITEM_FIELDS = ("category", "name", "severity", "file_path", "line_number",
                         "shipped", "kind", "capability")


def page_snapshot(data: dict) -> dict | None:
    """What a server-rendered tool page shows beside the stored score
    (``community_scans.page_snapshot``): the one-line description, the top findings in
    the scan's own order (the ones that decided the answer first), each with file and
    line and never a code snippet, and the file count. None when ``data`` has no shape
    to read. Never raises: a capture must not fail over its page snapshot."""
    try:
        if not isinstance(data, dict):
            return None
        findings = data.get("findings") if isinstance(data.get("findings"), dict) else {}
        items = []
        for i in (findings.get("items") or [])[:PAGE_SNAPSHOT_FINDINGS]:
            if not isinstance(i, dict):
                continue
            item = {k: i.get(k) for k in _SNAPSHOT_ITEM_FIELDS if i.get(k) not in (None, "")}
            for k in ("name", "file_path", "category", "capability"):
                if isinstance(item.get(k), str):
                    item[k] = item[k][:300]
            items.append(item)
        meta = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}
        # A package scan records "is an MCP server" on its artifact scan, not metadata.
        art = data.get("artifact_scan") or data.get("surface_detail")
        art = art if isinstance(art, dict) else {}
        files = meta.get("files_scanned")
        snap: dict = {
            "tool_description": str(data.get("tool_description") or "")[:300],
            "items": items,
            "files_scanned": files if isinstance(files, int) and not isinstance(files, bool)
            else None,
            "is_mcp_server": bool(meta.get("is_mcp_server") or art.get("is_mcp_server")),
            # The scanned release, so a version added to the known-malicious list later
            # is matched against the stored row (Browse, the tool page).
            "package_version": str(data["package_version"])[:100]
            if data.get("package_version") else None,
        }
        # A GitHub repo holding a SKILL.md: the skill layout the scan recorded and
        # whether the repo is one skill read in full (verdict.single_skill_repo_
        # read_in_full), so a stored row can be re-decided without a re-scan
        # (scripts/redecide_single_skill_repos.py).
        cov = data.get("coverage") if isinstance(data.get("coverage"), dict) else {}
        layout = cov.get("skill_repo")
        if isinstance(layout, dict):
            from src.scanner.verdict import (
                SKILL_REPO_ZERO_KEYS,
                single_skill_repo_read_in_full,
            )
            kept = {k: layout[k] for k in ("skill_mds", "skill_md", *SKILL_REPO_ZERO_KEYS)
                    if k in layout}
            if isinstance(kept.get("skill_md"), str):
                kept["skill_md"] = kept["skill_md"][:512]
            snap["skill_repo"] = {**kept,
                                  "read_in_full": single_skill_repo_read_in_full(data)}
        return snap
    except Exception:  # noqa: BLE001
        logger.debug("page snapshot failed", exc_info=True)
        return None


async def _capture_community_scan(
    owner: str, repo: str, data: dict, db: AsyncSession, surface: str = "github",
) -> None:
    """Persist an on-demand scan so the browsable catalog grows beyond the static
    launch corpus. Upsert one row per (surface, owner, repo) — latest scan wins,
    scan_count++. `surface` defaults to github so existing repo callers are
    unchanged; npm/pypi/mcp/openclaw claims publish under their real surface."""
    from sqlalchemy import and_, case, or_
    from sqlalchemy import func as safunc
    from sqlalchemy.dialects.postgresql import insert as pg_insert

    from src.models import CommunityScan
    from src.tool_sitemap_selection import tool_kind_of_scan

    findings = data.get("findings") or {}
    meta = data.get("metadata") or {}
    lang = (meta.get("primary_language") or None)
    if lang:
        lang = lang[:120]
    # The gated letter grade (A+ only when certified) — stored so Browse is accurate.
    _score = data.get("trust_score")
    _grade = data.get("grade") or (
        _display_grade(
            _score, _certified_mark(data),
            (data.get("findings") or {}).get("critical") or 0,
        )
        if _score is not None else None
    )
    surface = (surface or "github").lower()
    # One stored row per PyPI project, whatever spelling the scan was asked with.
    repo = canonical_package_name(surface, repo)
    if surface in ("github", "openclaw"):
        # GitHub owner/repo names are case-insensitive: reuse an existing row's casing
        # so "Chris221/x" and "chris221/x" update one row instead of making two.
        try:
            existing = (await db.execute(
                select(CommunityScan.owner, CommunityScan.repo).where(
                    CommunityScan.surface == surface,
                    safunc.lower(CommunityScan.owner) == owner.lower(),
                    safunc.lower(CommunityScan.repo) == repo.lower(),
                ).order_by(CommunityScan.last_scanned_at.desc()).limit(1)
            )).first()
            if existing:
                owner, repo = existing[0], existing[1]
        except Exception:  # noqa: BLE001 — fall back to the name as given
            logger.debug("community case lookup failed for %s/%s", owner, repo, exc_info=True)
    if surface in ("npm", "pypi", "crates", "huggingface", "docker"):
        _full = f"{surface}:{repo}"
    elif surface == "mcp":
        _full = repo
    else:  # github / openclaw
        _full = f"{owner}/{repo}"
    _dec, _dec_reason = None, None
    if _score is not None:
        # The answer, score and grade the tool's own page shows (a cached sandbox
        # observation folded in), so Browse and the page never disagree.
        _applied = await _page_applied(data, (owner, repo))
        _d = _decide(_applied)
        _dec, _dec_reason = _d.decision, _d.reason
        _score, _grade = _stored_score_and_grade(data, _applied, _grade)
    values = dict(
        surface=surface,
        owner=owner,
        repo=repo,
        full_name=_full,
        trust_score=_score,
        grade=_grade,
        critical=findings.get("critical"),
        high=findings.get("high"),
        findings_count=findings.get("total"),
        primary_language=lang,
        decision=_dec,
        decision_reason=_dec_reason,
        page_snapshot=page_snapshot(data),
        # What kind of agent tool it is, for the tool sitemap's ranking (t52).
        tool_kind=tool_kind_of_scan(surface, repo, data),
        scan_count=1,
    )
    # IndexNow (src/indexnow.py): the row's answer before this write, so only a new
    # row or a changed answer, reason or score is pinged. Read only while it is on.
    from src import indexnow

    _ix_on = indexnow.is_active()
    _ix_before: tuple | None = None
    if _ix_on:
        try:
            _ix_before = (await db.execute(
                select(CommunityScan.trust_score, CommunityScan.decision,
                       CommunityScan.decision_reason).where(
                    CommunityScan.surface == surface,
                    CommunityScan.owner == owner,
                    CommunityScan.repo == repo,
                ).limit(1)
            )).first()
        except Exception:  # noqa: BLE001 — unknown before: don't ping
            logger.warning("indexnow: prior answer lookup failed for %s", _full,
                           exc_info=True)
            _ix_on = False
    ins = pg_insert(CommunityScan).values(**values, answer_changed_at=safunc.now())
    # The tool sitemap's <lastmod>: moves only when the answer, its reason or the score
    # changes. A row from before t51 with the same answer keeps its previous scan time.
    # A capture with no score (a failed scan) is never an answer change.
    # (In ON CONFLICT ... SET, a CommunityScan column is the stored row's old value.)
    _answer_changed = and_(
        ins.excluded.trust_score.is_not(None),
        or_(
            CommunityScan.trust_score.is_distinct_from(ins.excluded.trust_score),
            CommunityScan.decision.is_distinct_from(ins.excluded.decision),
            CommunityScan.decision_reason.is_distinct_from(ins.excluded.decision_reason),
        ),
    )
    stmt = ins.on_conflict_do_update(
        constraint="uq_community_scan_target",
        set_=dict(
            answer_changed_at=case(
                (_answer_changed, safunc.now()),
                else_=safunc.coalesce(CommunityScan.answer_changed_at,
                                      CommunityScan.last_scanned_at)),
            trust_score=values["trust_score"],
            grade=values["grade"],
            decision=values["decision"],
            decision_reason=values["decision_reason"],
            page_snapshot=values["page_snapshot"],
            tool_kind=values["tool_kind"],
            critical=values["critical"],
            high=values["high"],
            findings_count=values["findings_count"],
            primary_language=lang,
            last_scanned_at=safunc.now(),
            scan_count=CommunityScan.scan_count + 1,
        ),
    )
    await db.execute(stmt)
    await db.commit()
    from src.api.scan_catalog_router import mark_community_rows_stale

    # This worker's Browse / flagged-stat pick the row up from a background refill
    # (about a second); the next visitor is served the cached figures meanwhile.
    mark_community_rows_stale()

    if _ix_on:
        indexnow.notify_page_changed(
            surface, owner, repo, tuple(_ix_before) if _ix_before is not None else None,
            (values["trust_score"], values["decision"], values["decision_reason"]))

    # Append a score-history point (Redis list, capped) so the timeline grows
    # over time — each fresh scan / daily re-scan adds a datapoint.
    if values["trust_score"] is not None:
        try:
            import json as _json
            import time as _time

            from src.redis_client import get_redis

            r = get_redis()
            key = f"scorehist:{owner}/{repo}"
            point = _json.dumps({"score": values["trust_score"], "at": int(_time.time())})
            await r.rpush(key, point)
            await r.ltrim(key, -60, -1)
        except Exception:
            pass

    # Durable, drift-aware history point — appended only on a MATERIAL change (score
    # moved or the signed tool-manifest digest drifted). Powers the public drift feed.
    await _record_scan_history(_full, surface, owner, repo, data, db)


_HISTORY_MAX_TOOLS = 500


def _history_tool_digests(raw: object) -> dict[str, str] | None:
    """The per-tool digests kept on a history row: string keys and values only, capped
    so one huge manifest can't bloat the table. None when there are none."""
    if not isinstance(raw, dict) or not raw:
        return None
    out = {str(k)[:512]: str(v)[:128] for k, v in list(raw.items())[:_HISTORY_MAX_TOOLS]}
    return out or None


async def _record_scan_history(
    full_name: str, surface: str, owner: str, repo: str, data: dict, db: AsyncSession,
) -> None:
    """Append a ScanHistory row iff the score or the signed tool-manifest digest
    changed since the last recorded point. Best-effort — never breaks a scan."""
    from sqlalchemy import desc, select

    from src.models import ScanHistory

    try:
        new_score = data.get("trust_score")
        new_digest = data.get("tool_manifest_digest")
        findings = data.get("findings") or {}
        last = (await db.execute(
            select(ScanHistory)
            .where(ScanHistory.full_name == full_name)
            .order_by(desc(ScanHistory.scanned_at))
            .limit(1)
        )).scalar_one_or_none()

        if last is not None:
            score_same = last.trust_score == new_score
            digest_same = (last.tool_manifest_digest or None) == (new_digest or None)
            if score_same and digest_same:
                return  # nothing material changed — don't grow the timeline
            score_delta = (
                new_score - last.trust_score
                if new_score is not None and last.trust_score is not None else None
            )
            manifest_drift = bool(last.tool_manifest_digest and new_digest
                                  and last.tool_manifest_digest != new_digest)
        else:
            score_delta, manifest_drift = None, False

        db.add(ScanHistory(
            surface=(surface or "github").lower(),
            owner=owner, repo=repo, full_name=full_name,
            trust_score=new_score,
            grade=data.get("grade"),
            certified=_certified_mark(data),  # the display mark, not raw eligibility
            critical=findings.get("critical"),
            high=findings.get("high"),
            tool_manifest_digest=new_digest,
            tool_digests=_history_tool_digests(data.get("tool_digests")),
            score_delta=score_delta,
            manifest_drift=manifest_drift,
        ))
        await db.commit()
    except Exception:
        logger.debug("scan_history append failed for %s", full_name, exc_info=True)


_SCAN_FRESHNESS_TTL = 604800  # 7 days — scan evidence freshness (design §3)


async def _build_scan_envelope(
    owner: str, repo: str, scan_data: dict, db: AsyncSession
) -> dict | None:
    """Build a signed Trust Score v2 envelope for a scanned repo (design §5.2).

    Case B — repo maps to a known entity: full aggregate from the entity's
    weighted v1 components (same shape as GET /aggregate/{did}).
    Case A — no entity: a scan-only envelope carrying a single scan_corpus
    contribution (score = the scan score), with a synthetic did:web subject
    identifying the GitHub repo. Returns None if no contribution is available.
    """
    from src.models import EntityType
    from src.trust.score import compute_trust_score

    full_name = f"{owner}/{repo}"
    entity = await _lookup_entity_by_repo(full_name, db)

    if entity is not None:
        ts = await compute_trust_score(db, entity.id)
        contributions = components_to_contributions(
            ts.components,
            is_human=(entity.type == EntityType.HUMAN),
            framework_modifier=getattr(entity, "framework_trust_modifier", None),
        )
        subject_did = entity.did_web
        subject_kind = "human" if entity.type == EntityType.HUMAN else "agent"
    else:
        score01 = max(0.0, min(1.0, scan_data["trust_score"] / 100.0))
        if score01 == 0:
            return None
        contributions = [
            Contribution(
                source="scan_corpus",
                raw_signal=round(score01, 4),
                weighted_contribution=round(score01, 4),
                freshness_ttl_seconds=_SCAN_FRESHNESS_TTL,
                metadata={
                    "scan_result": scan_data.get("scan_result"),
                    "findings": scan_data.get("findings", {}).get("total"),
                },
            )
        ]
        # Synthetic did:web subject identifying the repo (not a published DID
        # doc — just a stable content identifier for the scan-only envelope).
        subject_did = f"did:web:github.com:{owner}:{repo}"
        subject_kind = "service"

    if not contributions:
        return None
    try:
        unsigned = build_envelope(
            subject_did=subject_did,
            subject_kind=subject_kind,
            contributions=contributions,
            freshness_ttl_seconds=_SCAN_FRESHNESS_TTL,
        )
    except EnvelopeError:
        return None
    vm = f"did:web:agentgraph.co#{get_trust_v2_kid()}"
    return sign_envelope(unsigned, get_trust_v2_signing_key(), vm)


# Coordinates that already name their surface: "npm:left-pad", "skill:owner/repo",
# "mcp:https://…". Anything else is a bare GitHub "owner/repo".
_SURFACED_COORDINATE_PREFIXES = (
    "npm:", "pypi:", "crates:", "huggingface:", "docker:", "skill:", "mcp:", "a2a:",
)


def _subject_id(repo: str) -> str:
    """The signed ``subject.id``. Only a bare ``owner/repo`` is a GitHub repository;
    a package, skill or MCP coordinate carries its own surface and is used as is,
    so a verifier's subject check compares against what was actually scanned."""
    return repo if repo.startswith(_SURFACED_COORDINATE_PREFIXES) else f"github:{repo}"


# Surfaces whose ``@<version>`` pin is signed as ``==<version>`` (the plugin's package
# record id). Docker is not one: an image reference keeps its own form
# (``docker:name@sha256:...``), see ``_scan_target_id``.
_PACKAGE_SURFACES = ("npm", "pypi", "crates", "huggingface")


def _scan_target_id(repo: str) -> str:
    """The id a client keys its stored grade on, signed as ``scan.targetId``.

    A live MCP endpoint is its normalized URL (``mcp_endpoint_identity``: scheme,
    lowercased host[:port] and path, no credentials, query or fragment), the same form
    the plugin sends as ``endpoint``. A package is ``<surface>:<name>``, plus
    ``==<version>`` when the request pinned a release (``npm:@scope/pkg==1.2.3``), so a
    grade for one release never answers for another. A container image keeps the
    reference form the client and the docker scanner use, ``docker:name@sha256:...``
    (never ``==``): the plugin keys no container targets today, and its package matcher
    would fail closed on a rewritten digest. Every other coordinate is its
    ``subject.id``.
    """
    if repo.startswith("mcp:"):
        return repo[len("mcp:"):]
    surface, sep, rest = repo.partition(":")
    if sep and surface in _PACKAGE_SURFACES:
        at = rest.rfind("@")
        if at > 0:  # index 0 is an npm scope ("@scope/pkg"), not a pin
            return f"{surface}:{rest[:at]}=={rest[at + 1:]}"
        return repo
    return _subject_id(repo)


def _signed_decision(result_data: dict, behavioral: dict | None, issued_at: str,
                     repo: str) -> dict:
    """The decision members of the signed ``scan`` block (attestation decision v1).

    The same ``decide()`` call ``_package_response`` makes for the plaintext
    ``decision`` / ``decision_final`` / ``decision_reason`` (same ``data``, same applied
    behavioral block), so the signed answer and the plaintext answer cannot differ.
    Signed so a client can verify the decision itself offline, not just the score.
    """
    dec = _decide({**result_data, "behavioral": behavioral})
    return {
        "decision": dec.decision,
        "decisionLabel": _decision_for(dec.decision).phrase,
        "decisionFinal": dec.final,
        "decisionReason": dec.reason,
        "verdict": _verdict_label(_is_safe(result_data)),
        "targetId": _scan_target_id(repo),
        "issuedAt": issued_at,
    }


def _signed_versions(result_data: dict) -> dict:
    """``scannerVersion`` / ``scoringRulesVersion`` for the signed ``scan`` block (ADR 0010).

    Both come from the stamps the scan left in the result, never from the code running
    now: a result re-signed from the cache names the scanner that read it. The score was
    computed when the scan ran, but the decision is computed again here, so the rules id
    is signed only when the stamp matches the rules running now; after a rules bump an
    older cached result leaves it out until it is scanned again (one set of rules, or
    none named). A result stamped before this existed carries neither: older
    attestations simply lack both members.
    """
    out: dict = {}
    sv = result_data.get("scanner_version")
    if isinstance(sv, str) and sv:
        out["scannerVersion"] = sv
    rv = result_data.get("scoring_rules_version")
    if isinstance(rv, str) and rv and rv == scoring_rules_version():
        out["scoringRulesVersion"] = rv
    return out


def _build_scan_payload(repo: str, result_data: dict, drift: dict | None = None,
                        *, behavioral: dict | None) -> dict:
    """Build the JWS attestation payload for a public scan.

    ``behavioral`` (required keyword, ``None`` when the route has no sandbox block) is
    the sandbox block the response's ``decision`` is derived from (pass the same block
    given to ``_package_response``); the signed ``scan`` block
    carries that decision, its phrase, the verdict label, the client's ``targetId`` and
    ``issuedAt`` (see ``_signed_decision``).

    Timestamps follow the insumer WG convention:
    - scannedAt: when the security analysis actually ran (evidence freshness)
    - issuedAt:  when this JWS attestation was minted (signature freshness)
    - expiresAt: when the attestation expires (24h TTL)
    Consumers can diff scannedAt vs issuedAt to assess evidence staleness.

    #8: the signed ``scan`` block pins ``toolManifestDigest`` + per-file
    ``toolDigests`` (canonical hashes of the tool/skill/MCP definitions). A
    consumer who saved a prior attestation can prove drift by diffing the digest
    — the tool definition changed after it was trusted (rug-pull), even if the
    code still scans clean. ``toolDrift`` records drift vs the previous scan.
    """
    now = datetime.now(timezone.utc)
    issued_at = rfc3339_ms(now)
    _meta = result_data["metadata"]
    scan_block = {
        "trustScore": result_data["trust_score"],
        "trustTier": result_data["trust_tier"],
        "result": result_data["scan_result"],
        "findings": result_data["findings"],
        "positiveSignals": result_data["positive_signals"],
        "filesScanned": _meta["files_scanned"],
        # Coverage disclosure: the 200-file sample cap means a large repo is only
        # partially scanned. filesTotal (= total_scannable_files) + sampled make
        # partial coverage explicit in the signed attestation, not just implied.
        "filesTotal": _meta.get("total_scannable_files", _meta["files_scanned"]),
        "sampled": bool(_meta.get("sampled", False)),
        "primaryLanguage": _meta["primary_language"],
        "categoryScores": result_data.get("category_scores", {}),
        "toolManifestDigest": result_data.get("tool_manifest_digest"),
        "toolDigests": result_data.get("tool_digests", {}),
        **_signed_decision(result_data, behavioral, issued_at, repo),
    }
    # Phase 0/1: pin the recompute-discipline coverage block (surface,
    # scan_depth, db_snapshots, evidence_anchors) into the SIGNED payload so the
    # supply-chain subscore is offline-recomputable "as-of DB@<date>". Additive —
    # older cached scans without a coverage block simply omit it.
    _coverage = result_data.get("coverage") or {}
    if _coverage:
        scan_block["coverage"] = _coverage
    _supply_chain = result_data.get("supply_chain") or {}
    if _supply_chain:
        scan_block["supplyChain"] = _supply_chain
    # What the scan selected but could not read (oversized / unfetched / past the cap /
    # truncated tree / skipped package members / failed advisory lookup). Signed so a
    # verifier sees the "nothing found" claim's scope; omitted when nothing was missed.
    _gaps = result_data.get("coverage_gaps") or {}
    if _gaps:
        scan_block["coverageGaps"] = _gaps
    # The signed sandbox observation that moved the score (see score_effect.py): with
    # the observation JWS (sha256 below) + staticScore, the number is recomputable.
    _bev = result_data.get("behavioral_evidence")
    if _bev:
        scan_block["behavioralEvidence"] = _bev
    # Live MCP scans: the observation of the tools/list read (endpoint, TLS facts of the
    # connection that served each page, every page, capture interval), bound to the
    # same toolManifestDigest. Additive; omitted for every other surface.
    _obs = result_data.get("mcp_observation")
    if _obs:
        scan_block["observation"] = _obs
    # A2A card scans: the card URL, its RFC 8785 digest (profile
    # agentavow.a2a-agent-card.v1) and the signature result the verdict used, so a
    # verifier holding the card recomputes the findings offline. Additive.
    _card = result_data.get("a2a_card")
    if _card:
        scan_block["agentCard"] = _card
    # Live MCP servers that ship skills: per-skill digests over the server's own
    # manifest and one digest over them all (profile agentavow.mcp-skill-manifest.v1,
    # docs/standards/skill-manifest-digest-vectors-v0). Separate from
    # toolManifestDigest, which covers tools only. Additive; omitted when the server
    # lists no skills, so those attestations are byte-for-byte what they were.
    _skill_md = result_data.get("skill_manifest_digest")
    if _skill_md:
        scan_block["skillManifestDigest"] = _skill_md
        scan_block["skillDigests"] = result_data.get("skill_digests") or {}
    scan_block.update(_signed_versions(result_data))
    payload = {
        "@context": "https://schema.agentgraph.co/attestation/security/v1",
        "type": "SecurityPostureAttestation",
        "issuer": {
            "id": "did:web:agentgraph.co",
            "name": "AgentAvow",
            "url": "https://agentgraph.co",
        },
        "subject": {
            "id": _subject_id(repo),
            "repo": repo,
        },
        "scannedAt": result_data.get("scanned_at", rfc3339_ms(now)),
        "issuedAt": issued_at,
        "expiresAt": rfc3339_ms(now + timedelta(hours=24)),
        "scan": scan_block,
        "recommendedLimits": result_data["recommended_limits"],
    }
    if drift:
        payload["toolDrift"] = drift
    return payload


def _scan_result_to_dict(result: object) -> dict:
    """Convert a ScanResult dataclass to a cacheable dict."""
    # Blocking (shipped / known-malicious) counts drive the headline grade/tier/number
    # so all surfaces agree about a real critical. Real ScanResult exposes the property;
    # fall back to raw counts for lightweight fakes.
    _sc = getattr(result, "shipped_critical_count", None)
    ship_crit = result.critical_count if _sc is None else _sc
    _sh = getattr(result, "shipped_high_count", None)
    ship_high = result.high_count if _sh is None else _sh

    # Top-line label — derived from the FINAL grade (which already reflects the
    # certified gate, the critical cap, and the calibrated deductions), NOT raw finding
    # counts. Otherwise a big library capped to A/B still read "critical" from a single
    # count, contradicting its own grade.
    _elig = (getattr(result, "certified", None) or {}).get("eligible")
    _grade = _display_grade(result.trust_score, _elig, ship_crit)
    if _grade in ("A+", "A"):
        scan_result = "clean"
    elif _grade in ("B", "C"):
        scan_result = "warnings"
    else:  # D, F
        scan_result = "critical"

    # Category counts
    categories: dict[str, int] = {}
    for f in result.findings:
        categories[f.category] = categories.get(f.category, 0) + 1

    # Individual findings — NO raw snippet (avoid leaking any matched secret value;
    # file_path + line_number are public). Each item is tagged shipped vs non-shipped
    # (test/doc/example) so the list can lead with what actually counts — those are
    # scored at a fraction, so a package isn't judged on its test-suite noise. Sort:
    # shipped first, then by severity, so the top of the (capped) list is the surface
    # an agent actually runs.
    from src.scanner.scan import finding_is_shipped
    from src.scanner.verdict import finding_decides

    _sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    # Order: the findings that decided the answer (blocking critical/high in the tool's
    # own code) first, then shipped before non-shipped, then severity — so a pile of
    # vulnerable-dependency advisories never leads above the defect the reason names.
    finding_items = sorted((
        {
            "category": f.category,
            "name": f.name,
            "severity": f.severity,
            "file_path": f.file_path,
            "line_number": f.line_number,
            "remediation": f.remediation or "",
            "shipped": finding_is_shipped(f),
            "kind": getattr(f, "kind", "defect") or "defect",
            "capability": getattr(f, "capability", "") or "",
            "installed": bool(getattr(f, "installed", True)),
        }
        for f in result.findings
    ), key=lambda i: (not finding_decides(i), not i["shipped"],
                      _sev_rank.get(i["severity"], 5)))[:100]

    tier_info = _compute_tier(result.trust_score)

    # Coverage: total scannable files before the 200-file cap (falls back to
    # files_scanned until ScanResult grows the field). Surfaced in plain JSON as
    # both total_scannable_files (attestation payload) and files_total (public model).
    _total_scannable = getattr(result, "total_scannable_files", None)
    if _total_scannable is None:
        _total_scannable = result.files_scanned
    _sampled = bool(getattr(result, "sampled", False))

    _certified = getattr(result, "certified", {}) or {}
    out = {
        "trust_score": result.trust_score,
        # Letter grade with the A+ gate applied (flag-gated; == score-only grade when
        # the gate is off), set below from the Certified mark. Stored so every consumer
        # reads one grade.
        "grade": "",
        "trust_tier": tier_info["tier"],
        "recommended_limits": tier_info["recommended_limits"],
        "scan_result": scan_result,
        "findings": {
            # Headline counts are the BLOCKING (shipped / known-malicious) criticals &
            # highs, so the "N critical" the UI shows agrees with the number, grade, and
            # tier. Non-shipped criticals/highs still appear in `items` (tagged
            # shipped=false) for full transparency — they're just not headline-counted.
            "critical": ship_crit,
            "high": ship_high,
            "critical_all": result.critical_count,
            "high_all": result.high_count,
            "medium": result.medium_count,
            "total": len(result.findings),
            "categories": categories,
            "suppressed_lines": result.suppressed_count,
            "items": finding_items,
        },
        "certified": _certified,
        # Capability chips: what the tool does (fixed-argv spawn, file writes, eval of
        # its own expressions …), grouped by tag. Never a score input.
        "capabilities": list(getattr(result, "capabilities", []) or []),
        "declared_scope": getattr(result, "declared_scope", {}) or {},
        "env_reads": list(getattr(result, "env_reads", []) or []),
        "provenance": getattr(result, "provenance", {}) or {},
        # Per-surface detail (npm/pypi digest; MCP tool_count/capabilities; skill
        # allowed_tools/hooks) so a surface view can show what it actually graded.
        "surface_detail": getattr(result, "artifact_scan", {}) or {},
        # The published-package coordinate this repo maps to ({surface, name}) — lets
        # the UI offer package / stdio-MCP 1-click install for a repo that IS a package.
        "package_coordinate": getattr(result, "package_coordinate", {}) or {},
        # A one-line "what this tool does" — registry/repo metadata, else a useful
        # derived fallback so EVERY item says something.
        "tool_description": _tool_description(result),
        # A fuller second "what it does" line (README-mined) beneath the tagline; only
        # set when it adds detail the tagline doesn't. Empty for most items.
        "long_description": getattr(result, "long_description", "") or "",
        "positive_signals": list(set(result.positive_signals)),
        "metadata": {
            "files_scanned": result.files_scanned,
            # total_scannable_files + sampled disclose partial coverage (200-file
            # cap OR a truncated large-monorepo tree). files_total mirrors
            # total_scannable_files under the name the public ScanMetadata exposes.
            "total_scannable_files": _total_scannable,
            "files_total": _total_scannable,
            "sampled": _sampled,
            "primary_language": result.primary_language,
            "has_readme": result.has_readme,
            "has_license": result.has_license,
            "has_tests": result.has_tests,
            "is_mcp_server": getattr(result, "is_mcp_server", False),
        },
        "category_scores": getattr(result, "category_scores", {}),
        "tool_digests": getattr(result, "tool_digests", {}) or {},
        "tool_manifest_digest": getattr(result, "tool_manifest_digest", None),
        "tool_list": list(getattr(result, "tool_list", []) or []),
        # Live MCP scans: how tools/list was read (signed as scan.observation).
        "mcp_observation": getattr(result, "mcp_observation", None),
        # A2A card scans: card URL, pinned digest, signature result (scan.agentCard).
        "a2a_card": getattr(result, "a2a_card", None),
        # Live MCP skills (signed as scan.skillDigests / scan.skillManifestDigest).
        "skill_digests": getattr(result, "skill_digests", {}) or {},
        "skill_manifest_digest": getattr(result, "skill_manifest_digest", None),
        # Phase 0/1: recompute-discipline coverage block (surface, scan_depth,
        # db_snapshots, evidence_anchors) + the OSV/deps.dev supply-chain summary.
        "coverage": getattr(result, "coverage", {}) or {},
        "supply_chain": getattr(result, "supply_chain", {}) or {},
        # What the scan selected but could not read (disclosure only; never scored).
        "coverage_gaps": getattr(result, "coverage_gaps", {}) or {},
        # Context-only incident history (OSV MAL- for the target's own coordinate).
        "incident_history": getattr(result, "incident_history", {}) or {},
        "deprecation": getattr(result, "deprecation", None),
        "package_version": (getattr(result, "artifact_scan", None) or {}).get("version"),
        "published_at": (getattr(result, "artifact_scan", None) or {}).get("published_at"),
        "scanned_at": rfc3339_ms(datetime.now(timezone.utc)),
        # The scanner and scoring rules that produced this result, stamped when the scan
        # runs so a result re-signed later from the cache still names them (ADR 0010).
        "scanner_version": scanner_version(),
        "scoring_rules_version": scoring_rules_version(),
    }
    # A+ follows the Certified MARK (static: no sandbox block yet), not raw eligibility.
    out["grade"] = _display_grade(result.trust_score, _certified_mark(out), ship_crit)
    return out


def _compute_tool_drift(old: dict | None, new: dict) -> dict | None:
    """#8 — diff pinned tool digests between the previous scan and this one.

    A changed digest means a tool/skill/manifest definition was altered after it was
    last attested — the rug-pull signal, even when the code still scans clean. Returns
    None when there's no prior scan or nothing changed.
    """
    if not old:
        return None
    old_digests = old.get("tool_digests") or {}
    new_digests = new.get("tool_digests") or {}
    if not old_digests and not new_digests:
        return None
    changed = sorted(
        p for p in old_digests.keys() & new_digests.keys()
        if old_digests[p] != new_digests[p]
    )
    added = sorted(new_digests.keys() - old_digests.keys())
    removed = sorted(old_digests.keys() - new_digests.keys())
    if not (changed or added or removed):
        return None
    return {
        "drift_detected": bool(changed or removed),  # added-only = new tool, not drift
        "changed": changed,
        "added": added,
        "removed": removed,
        "previous_manifest_digest": old.get("tool_manifest_digest"),
        "previous_scanned_at": old.get("scanned_at"),
    }


# ── Endpoints ────────────────────────────────────────────────────────────

# NOTE: the package + wallet routes MUST come before /{owner}/{repo} so the
# 2-segment catch-all doesn't shadow them.


def _package_response(
    full: str,
    data: dict,
    jws: str,
    cached: bool,
    *,
    entity_trust: dict | None = None,
    trust_envelope: dict | None = None,
    tool_drift: dict | None = None,
    behavioral: dict | None = None,
) -> PublicScanResponse:
    """Single builder for every PublicScanResponse — package AND GitHub-repo paths.

    ``behavioral`` is the sandbox block as returned to users; the three-phrase
    ``decision`` is derived from ``data`` (already behavioral-applied) plus that block.

    The GitHub-repo path additionally supplies ``entity_trust``, ``trust_envelope``,
    and ``tool_drift`` (all no-ops for native packages). Routing every response
    through here is deliberate: it's what keeps a new field (e.g. ``declared_scope``)
    from silently defaulting on one path because a hand-written construction forgot it.
    """
    _decision = _decide({**data, "behavioral": behavioral})
    _mark, _mark_why = _certified_mark_status({**data, "behavioral": behavioral}, _decision)
    return PublicScanResponse(
        certified_mark=_mark,
        certified_mark_reason=_mark_why,
        decision=_decision.decision,
        decision_final=_decision.final,
        decision_reason=_decision.reason,
        review_kind=_decision.kind,
        behavioral=behavioral,
        entity_trust=entity_trust,
        trust_envelope=trust_envelope,
        tool_drift=tool_drift,
        repo=full,
        trust_score=data["trust_score"],
        security_score=data["trust_score"],
        trust_tier=data["trust_tier"],
        recommended_limits=RecommendedLimits(**data["recommended_limits"]),
        scan_result=data["scan_result"],
        verdict=_verdict_label(_scan_safe := _is_safe(data)),
        verdict_reason=_verdict_reason(data, _scan_safe),
        findings=FindingsSummary(**data["findings"]),
        grade=data.get("grade") or _grade_from_score(data["trust_score"]),
        certified=_certified_with_sandbox(data.get("certified"), behavioral),
        coverage=data.get("coverage", {}),
        supply_chain=data.get("supply_chain", {}),
        coverage_gaps=data.get("coverage_gaps") or {},
        not_checked=_coverage_gap_notes(data),
        incident_history=data.get("incident_history", {}),
        deprecation=data.get("deprecation"),
        package_version=data.get("package_version"),
        published_at=data.get("published_at"),
        advisories=(data.get("incident_history") or {}).get("advisories") or [],
        behavioral_score_effect=data.get("behavioral_score_effect") or {},
        provenance=data.get("provenance", {}),
        surface_detail=data.get("surface_detail", {}),
        declared_scope=data.get("declared_scope", {}),
        env_reads=data.get("env_reads", []) or [],
        capabilities=data.get("capabilities", []) or [],
        positive_signals=data.get("positive_signals", []),
        package_coordinate=data.get("package_coordinate", {}),
        tool_description=data.get("tool_description", ""),
        long_description=data.get("long_description", ""),
        category_scores=data.get("category_scores", {}),
        metadata=ScanMetadata(**data["metadata"]),
        scanned_at=data["scanned_at"],
        cached=cached,
        jws=jws,
        jws_pq=create_pq_jws(jws),  # None (field omitted) unless PQ signing is on
        tool_manifest_digest=data.get("tool_manifest_digest"),
        tool_digests=data.get("tool_digests", {}),
        skill_manifest_digest=data.get("skill_manifest_digest") or None,
        skill_digests=(data.get("skill_digests") or None
                       if data.get("skill_manifest_digest") else None),
        tool_list=data.get("tool_list", []) or [],
    )


# --- background package refresh (for ``stored=true`` callers) -----------------------
# A coordinate whose scan fails for a reason a retry cannot fix (artifact over the
# unpacked-size cap, not found) is remembered for a day, so stored mode answers with
# that reason instead of "queued" forever.
_REFRESH_ERROR_PREFIX = "public_scan_refresh_error:"
_REFRESH_ERROR_TTL = 24 * 3600


async def _get_refresh_error(cache_owner: str, cache_repo: str) -> str | None:
    try:
        from src.redis_client import get_redis
        v = await get_redis().get(f"{_REFRESH_ERROR_PREFIX}{cache_owner}/{cache_repo}")
        return (v.decode() if isinstance(v, bytes) else v) or None
    except Exception:
        return None


async def _set_refresh_error(cache_owner: str, cache_repo: str, error: str) -> None:
    try:
        from src.redis_client import get_redis
        await get_redis().set(f"{_REFRESH_ERROR_PREFIX}{cache_owner}/{cache_repo}",
                              error[:300], ex=_REFRESH_ERROR_TTL)
    except Exception:
        pass

# One refresh per coordinate at a time (Redis lock), at most a few concurrent in this
# process, no fresh-scan budget: this is the catalog keeping itself warm for hooks.
_REFRESH_LOCK_TTL = 300
_refresh_sem = asyncio.Semaphore(3)
# Stored reads are exempt from the scan limiter, so cap how much background work they
# can queue in one process: past this many pending refreshes, new ones are dropped (the
# caller still gets 202 and asks again later).
_REFRESH_MAX_PENDING = 50
_refresh_pending = 0


def _schedule_package_refresh(surface: str, name: str, version: str | None,
                              cache_owner: str, cache_repo: str) -> None:
    global _refresh_pending
    if _refresh_pending >= _REFRESH_MAX_PENDING:
        return
    try:
        asyncio.get_running_loop().create_task(
            _refresh_package_counted(surface, name, version, cache_owner, cache_repo))
        _refresh_pending += 1
    except RuntimeError:
        pass


async def _refresh_package_counted(surface: str, name: str, version: str | None,
                                   cache_owner: str, cache_repo: str) -> None:
    global _refresh_pending
    try:
        await _refresh_package(surface, name, version, cache_owner, cache_repo)
    finally:
        _refresh_pending = max(0, _refresh_pending - 1)


async def _refresh_package(surface: str, name: str, version: str | None,
                           cache_owner: str, cache_repo: str) -> None:
    try:
        from src.redis_client import get_redis
        lock = f"public_scan_refresh:{cache_owner}/{cache_repo}"
        if not await get_redis().set(lock, "1", nx=True, ex=_REFRESH_LOCK_TTL):
            return  # another worker is on it
    except Exception:
        pass  # no Redis: still refresh, just without the dedupe
    try:
        async with _refresh_sem:
            from src.scanner.scan import scan_package
            result = await asyncio.wait_for(scan_package(surface, name, version), timeout=90)
            if not result.error:
                await _set_cached(cache_owner, cache_repo, _scan_result_to_dict(result))
            else:
                await _set_refresh_error(cache_owner, cache_repo, str(result.error))
    except Exception:
        pass  # best-effort; the next stored read serves whatever exists


# --- packages checked at install time join the catalog (owner decision 2026-12-16) ---
# A package the plugin's INSTALL hook checks gets a catalog row (Browse, the sitemap,
# IndexNow), as a fresh scan would give it. The session-start check, which reads a
# project's whole dependency list, does not. The row holds the latest release
# (unpinned), whatever version the hook asked about. It is written in the background,
# so the hook's answer and its response time do not change. The User-Agent can be
# spoofed, so this path spends what a fresh scan spends and adds its own limits:
#   * the same per-IP and global fresh-scan budget (enforce_fresh_scan_limit);
#   * at most _INSTALL_CATALOG_DAILY_CAP rows added this way per UTC day (Redis);
#   * one attempt per package an hour (Redis), so a repeated install costs one lookup;
#   * the refresh queue's pending cap and concurrency (_REFRESH_MAX_PENDING, _refresh_sem).
# A package that is already in the catalog, is not on the registry or fails to scan
# gets no new row. Without Redis nothing is added (the daily cap could not be kept).
_INSTALL_CATALOG_DAILY_CAP = 200
_INSTALL_CATALOG_DAY_PREFIX = "catalog_install_rows:"
_INSTALL_CATALOG_SEEN_PREFIX = "catalog_install_seen:"
_INSTALL_CATALOG_SEEN_TTL = 3600
_INSTALL_CATALOG_POLL_S = 5
_INSTALL_CATALOG_WAIT_S = 120


def _schedule_install_catalog_capture(surface: str, name: str, request: object) -> None:
    global _refresh_pending
    if _refresh_pending >= _REFRESH_MAX_PENDING:
        return
    try:
        asyncio.get_running_loop().create_task(
            _install_catalog_capture_counted(surface, name, request))
        _refresh_pending += 1
    except RuntimeError:
        pass


async def _install_catalog_capture_counted(surface: str, name: str, request: object) -> None:
    global _refresh_pending
    try:
        await _install_catalog_capture(surface, name, request)
    finally:
        _refresh_pending = max(0, _refresh_pending - 1)


async def _package_row_exists(surface: str, name: str) -> bool:
    """True when the catalog already has a row for this package (any version)."""
    from src.database import async_session
    from src.models import CommunityScan

    repo = canonical_package_name(surface, name)
    async with async_session() as s:
        row = (await s.execute(
            select(CommunityScan.id).where(
                CommunityScan.surface == surface, CommunityScan.repo == repo,
            ).limit(1)
        )).first()
    return row is not None


async def _take_install_catalog_slot() -> bool:
    """Spend one of today's install-hook catalog rows. False when today's are spent, or
    when Redis cannot say (fail closed)."""
    try:
        from src.redis_client import get_redis
        r = get_redis()
        key = f"{_INSTALL_CATALOG_DAY_PREFIX}{datetime.now(timezone.utc).date().isoformat()}"
        n = await r.incr(key)
        if n == 1:
            await r.expire(key, 2 * 24 * 3600)
        return int(n) <= _INSTALL_CATALOG_DAILY_CAP
    except Exception:
        return False


async def _install_catalog_capture(surface: str, name: str, request: object) -> None:
    """Add the unpinned package to the catalog when it is not there yet (see above)."""
    try:
        from src.redis_client import get_redis

        canon = canonical_package_name(surface, name)
        repo = _package_cache_repo(surface, canon, None)
        try:
            seen = f"{_INSTALL_CATALOG_SEEN_PREFIX}{surface}/{repo}"
            if not await get_redis().set(seen, "1", nx=True,
                                         ex=_INSTALL_CATALOG_SEEN_TTL):
                return  # tried within the hour
        except Exception:
            return
        if await _package_row_exists(surface, canon):
            return
        if await _get_refresh_error(surface, repo):
            return  # the latest release failed to scan for a reason a retry won't fix
        from src.api.rate_limit import enforce_fresh_scan_limit
        try:
            await enforce_fresh_scan_limit(request)
        except HTTPException:
            return  # the fresh-scan budget is spent: a fresh scan would be refused too
        if not await _take_install_catalog_slot():
            return
        data = await _get_cached(surface, repo)
        if data is None:
            # The same refresh a stored read queues (one per coordinate across workers).
            # When another worker holds it, wait for its result.
            await _refresh_package(surface, name, None, surface, repo)
            waited = 0
            while True:
                data = await _get_cached(surface, repo)
                if data is not None or waited >= _INSTALL_CATALOG_WAIT_S:
                    break
                if await _get_refresh_error(surface, repo):
                    return  # not on the registry, or not scannable
                await asyncio.sleep(_INSTALL_CATALOG_POLL_S)
                waited += _INSTALL_CATALOG_POLL_S
            if data is None:
                return
        from src.database import async_session
        async with async_session() as s:
            await _capture_community_scan(surface, name, data, s, surface=surface)
    except Exception:
        logger.debug("install-hook catalog capture failed for %s:%s", surface, name,
                     exc_info=True)


# --- slow fresh scans answer "checking" instead of a 503 ----------------------------
# A first scan can run past any caller's budget (npm claude-mem and hyperframes took
# ~100 s and hit the old 90 s cap as a 503). Every scan route (package, repo, skill, MCP
# endpoint) now runs the scan as a background task: an HTTP request waits up to ``wait``
# seconds for it, then answers 202 {state: "checking", retry_after} while it finishes;
# the next call returns the cached result. One scan per target across workers (Redis
# lock); a call that lands on a worker without the task polls the cache instead of
# starting another scan. Internal callers (no request) keep the old behaviour: they wait
# the route's old cap and get a 503 past it, never a 202 they would not understand.
_FIRST_SCAN_TIMEOUT = 300         # the background scan's own cap
_FIRST_SCAN_LOCK_TTL = _FIRST_SCAN_TIMEOUT + 30
_FIRST_SCAN_WAIT_DEFAULT = 20     # seconds a request waits before answering "checking"
_FIRST_SCAN_RETRY_AFTER = 15
_FIRST_SCAN_ERROR_TTL = 600
_FIRST_SCAN_LOCK_PREFIX = "public_scan_first:"
_FIRST_SCAN_ERROR_PREFIX = "public_scan_first_error:"
_first_scans: dict[str, asyncio.Task] = {}
_STILL_RUNNING = "Scan is taking longer than expected — please retry shortly."


class _ScanFailedError(Exception):
    """The background scan ended with an answer that is an error: ``detail`` and the
    HTTP ``status`` the route has always given for it (not found 404, upstream 502…)."""

    def __init__(self, detail: str, status: int = 502):
        super().__init__(detail)
        self.detail = detail
        self.status = status


async def _redis_or_none():
    try:
        from src.redis_client import get_redis
        return get_redis()
    except Exception:
        return None


async def _first_scan_error(key: str) -> _ScanFailedError | None:
    r = await _redis_or_none()
    if r is None:
        return None
    try:
        v = await r.get(f"{_FIRST_SCAN_ERROR_PREFIX}{key}")
    except Exception:
        return None
    v = (v.decode() if isinstance(v, bytes) else v) or ""
    if not v:
        return None
    code, _, detail = v.partition("|")
    return _ScanFailedError(detail or v, int(code) if code.isdigit() else 502)


async def _first_scan_in_flight(key: str) -> bool:
    """True when this or another worker is already running the scan of ``key``."""
    t = _first_scans.get(key)
    if t is not None and not t.done():
        return True
    r = await _redis_or_none()
    if r is None:
        return False
    try:
        return bool(await r.exists(f"{_FIRST_SCAN_LOCK_PREFIX}{key}"))
    except Exception:
        return False


async def _start_first_scan(key: str, run) -> asyncio.Task | None:
    """Start ``run()`` (returns the result dict and caches it, raises
    ``_ScanFailedError``) as a background task. None when another worker holds the lock."""
    r = await _redis_or_none()
    if r is not None:
        try:
            if not await r.set(f"{_FIRST_SCAN_LOCK_PREFIX}{key}", "1", nx=True,
                               ex=_FIRST_SCAN_LOCK_TTL):
                return None
            await r.delete(f"{_FIRST_SCAN_ERROR_PREFIX}{key}")
        except Exception:
            pass  # no Redis: run without the cross-worker dedupe

    async def _job() -> dict:
        try:
            try:
                return await asyncio.wait_for(run(), timeout=_FIRST_SCAN_TIMEOUT)
            except _ScanFailedError:
                raise
            except asyncio.TimeoutError:
                raise _ScanFailedError(_STILL_RUNNING, 503) from None
            except Exception:
                logger.exception("background scan failed for %s", key)
                raise _ScanFailedError("Internal error while scanning", 500) from None
        except _ScanFailedError as e:
            if r is not None:
                try:
                    await r.set(f"{_FIRST_SCAN_ERROR_PREFIX}{key}",
                                f"{e.status}|{e.detail[:300]}", ex=_FIRST_SCAN_ERROR_TTL)
                except Exception:
                    pass
            raise
        finally:
            _first_scans.pop(key, None)
            if r is not None:
                try:
                    await r.delete(f"{_FIRST_SCAN_LOCK_PREFIX}{key}")
                except Exception:
                    pass

    task = asyncio.get_running_loop().create_task(_job())
    # A finished task nobody awaited must not log "exception was never retrieved".
    task.add_done_callback(lambda t: t.cancelled() or t.exception())
    _first_scans[key] = task
    return task


async def _wait_first_scan(key: str, task: asyncio.Task | None, wait: float,
                           cache_owner: str, cache_repo: str) -> dict | None:
    """The finished result within ``wait`` seconds, else None (still checking). Raises
    ``_ScanFailedError`` when the scan ended with an error."""
    if task is None:
        task = _first_scans.get(key)
    if task is not None:
        done, _ = await asyncio.wait({task}, timeout=max(0.0, wait))
        if not done or task.cancelled():
            return None
        exc = task.exception()
        if exc is not None:
            raise exc
        return task.result()
    # Another worker runs it: poll the cache (and its error) until the wait is up.
    loop = asyncio.get_running_loop()
    deadline = loop.time() + max(0.0, wait)
    while True:
        data = await _get_cached(cache_owner, cache_repo)
        if data:
            return data
        err = await _first_scan_error(key)
        if err:
            raise err
        if loop.time() >= deadline:
            return None
        await asyncio.sleep(min(1.5, max(0.0, deadline - loop.time())))


def _scan_wait(wait: object, request: object, internal_wait: int) -> int:
    """Seconds to wait inline: the caller's ``?wait=`` (0-60), else the default; an
    internal caller (no request) waits the route's old cap."""
    if request is None:
        return internal_wait
    if isinstance(wait, int) and not isinstance(wait, bool):
        return wait
    return _FIRST_SCAN_WAIT_DEFAULT


async def _fresh_scan(*, key: str, run, wait: int, request: object, cache_owner: str,
                      cache_repo: str) -> dict | None:
    """Run (or join) the background scan of ``key`` and wait for it. Only a call that
    starts a scan spends the fresh-scan budget; asking again while it runs is free.
    Returns the result, or None while still checking; a failed scan raises the
    route's HTTPException."""
    task = None
    if not await _first_scan_in_flight(key):
        if request is not None:
            from src.api.rate_limit import enforce_fresh_scan_limit
            await enforce_fresh_scan_limit(request)
            await _track_checker(request)
        task = await _start_first_scan(key, run)
    try:
        return await _wait_first_scan(key, task, wait, cache_owner, cache_repo)
    except _ScanFailedError as e:
        raise HTTPException(e.status, e.detail)


def _still_checking(request: object, fields: dict) -> JSONResponse:
    """202 for an HTTP caller (it asks again); an internal caller gets the old 503."""
    if request is None:
        raise HTTPException(503, _STILL_RUNNING, headers={"Retry-After": "30"})
    return JSONResponse(
        status_code=202,
        headers={"Retry-After": str(_FIRST_SCAN_RETRY_AFTER)},
        content={"state": "checking", "status": "checking", **fields,
                 "retry_after": _FIRST_SCAN_RETRY_AFTER,
                 "detail": "The first check of this target is still running. Ask again "
                           f"in about {_FIRST_SCAN_RETRY_AFTER} seconds; the result is "
                           "cached once ready."})


def _wait_query():
    return Query(
        None, ge=0, le=60,
        description="Seconds to wait for a fresh scan before answering 202 "
                    "{state: checking, retry_after} (default 20). The scan keeps running; "
                    "ask again for the result.")

_PKG_BADGE_SURFACES = ("npm", "pypi", "crates", "huggingface", "docker")


async def _package_badge_data(surface: str, name: str) -> dict | None:
    """The cached package result for a badge: fresh, else stale (refreshed in the
    background), else a fresh scan now (a README badge must not decay to grey)."""
    data = await _get_cached(surface, name)
    if data:
        return data
    stale = await _get_stale_cached(surface, name)
    if stale:
        _schedule_package_refresh(surface, name, None, surface, name)
        return stale
    try:
        from src.scanner.scan import scan_package
        result = await asyncio.wait_for(scan_package(surface, name), timeout=60)
    except Exception:
        logger.warning("badge package scan failed for %s:%s", surface, name, exc_info=True)
        return None
    if getattr(result, "error", None):
        return None
    data = _scan_result_to_dict(result)
    await _set_cached(surface, name, data)
    return data


@router.get(
    "/package/{surface}/{name:path}/badge",
    dependencies=[Depends(rate_limit_reads)],
    response_class=Response,
)
async def package_badge(
    surface: str, name: str, request: Request, db: AsyncSession = Depends(get_db),
) -> Response:
    """README badge for a published package, including names with a slash: scoped
    npm (`/package/npm/@scope/name/badge`) and Hugging Face
    (`/package/huggingface/org/model/badge`). Same output and query options as
    `/{owner}/{repo}/badge`."""
    import inspect

    surface = (surface or "").strip().lower()
    surface = {"hf": "huggingface", "python": "pypi", "crate": "crates"}.get(surface, surface)
    name = (name or "").strip().strip("/")
    if surface not in _PKG_BADGE_SURFACES:
        raise HTTPException(404, "Unknown package surface")
    if not name or len(name) > 214 or ".." in name or any(c.isspace() for c in name):
        raise HTTPException(400, "Invalid package name")
    # Forward the query options the badge renderer takes (metric, style, theme, …).
    # Called directly (not through FastAPI), so unset options take their declared
    # defaults here rather than arriving as Query() markers.
    extra = {}
    for pname, param in inspect.signature(scan_badge).parameters.items():
        if pname in ("owner", "repo", "db"):
            continue
        if pname in request.query_params:
            value = request.query_params[pname]
            # Same validation FastAPI would apply on the direct route.
            for m in getattr(param.default, "metadata", None) or []:
                pat = getattr(m, "pattern", None)
                if pat and not re.fullmatch(pat, value):
                    raise HTTPException(422, f"Invalid value for {pname}")
            extra[pname] = value
        elif param.default is not inspect.Parameter.empty:
            d = param.default
            extra[pname] = getattr(d, "default", d)
    return await scan_badge(owner=surface, repo=name, db=db, **extra)


@router.get(
    "/package/{surface}/{name:path}/card.svg",
    dependencies=[Depends(rate_limit_reads)],
    response_class=Response,
)
async def package_card(
    surface: str,
    name: str,
    style: str = Query("card", pattern="^(card|card-stacked|classic)$"),
    theme: str = Query("auto", pattern="^(auto|light|dark)$"),
    db: AsyncSession = Depends(get_db),
) -> Response:
    """The website-embed card for a published package, including names with a slash
    (scoped npm ``/package/npm/@scope/name/card.svg``, Hugging Face ``org/model``)."""
    surface = (surface or "").strip().lower()
    surface = {"hf": "huggingface", "python": "pypi", "crate": "crates"}.get(surface, surface)
    name = (name or "").strip().strip("/")
    if surface not in _PKG_BADGE_SURFACES:
        raise HTTPException(404, "Unknown package surface")
    if not name or len(name) > 214 or ".." in name or any(c.isspace() for c in name):
        raise HTTPException(400, "Invalid package name")
    return await scan_card(owner=surface, repo=name, style=style, theme=theme, db=db)


@router.get(
    "/package/{surface}/{name:path}/verdict.json",
    dependencies=[Depends(rate_limit_reads)],
    response_class=Response,
)
async def package_verdict(
    surface: str, name: str, db: AsyncSession = Depends(get_db),
) -> Response:
    """The widget's offline-verify payload for a package, names with a slash included.
    Cache-only, like ``/{owner}/{repo}/verdict.json``."""
    surface = (surface or "").strip().lower()
    surface = {"hf": "huggingface", "python": "pypi", "crate": "crates"}.get(surface, surface)
    name = (name or "").strip().strip("/")
    if surface not in _PKG_BADGE_SURFACES:
        raise HTTPException(404, "Unknown package surface")
    if not name or len(name) > 214 or ".." in name or any(c.isspace() for c in name):
        raise HTTPException(400, "Invalid package name")
    return await scan_verdict(owner=surface, repo=name, db=db)


def _package_cache_repo(surface: str, name: str, version: str | None) -> str:
    """The cache key of one package coordinate. A pinned Docker digest wins over a tag
    beside it (parse_docker_coordinate); entries cached before that graded the tag, so
    docker coordinates with a digest use their own namespace (``d2/``)."""
    repo = f"{name}@{version}" if version else name
    if surface == "docker" and "sha256:" in repo:
        return f"d2/{repo}"
    return repo


@router.get(
    "/package/{surface}/{name:path}",
    response_model=PublicScanResponse,
    # install_activity first, so a rate-limited hook request still counts as active.
    dependencies=[Depends(install_activity), Depends(rate_limit_reads),
                  Depends(rate_limit_scans)],
)
@_tool_checks.counted(_tool_checks.package_key)
async def scan_package_endpoint(
    surface: str,
    name: str,
    request: Request = None,
    force: bool = Query(False, description="Bypass cache and force a fresh scan"),
    behavioral: bool = Query(False, description="Force a fresh behavioral sandbox run (npm/PyPI)"),
    version: str | None = Query(None, description="Exact version; default = latest"),
    wait: int | None = _wait_query(),
    stored: bool = Query(
        False,
        description="Return the last STORED grade (up to 7 days old) at once and never run a "
                    "fresh scan inline; a grade older than 1h is refreshed in the background. "
                    "202 {status: queued} when nothing is stored yet (a scan is queued). For "
                    "hooks and bulk callers that must not block or burn the fresh-scan budget."),
    db: AsyncSession = Depends(get_db),
) -> PublicScanResponse:
    """Grade a PUBLISHED **npm** or **PyPI** package directly by coordinate — no
    GitHub repo required. The signed 0-100 trust score is computed over the real artifact
    bytes (``scan_depth = artifact``) with the package's own build provenance
    verified. E.g. ``/public/scan/package/npm/chalk`` or
    ``/public/scan/package/pypi/requests?version=2.32.5``. Cached 1h."""
    force, behavioral, stored = _qbool(force), _qbool(behavioral), _qbool(stored)
    version = _qstr(version)
    surface = (surface or "").strip().lower()
    if surface == "python":
        surface = "pypi"
    elif surface in ("crate", "cargo", "rust"):
        surface = "crates"
    elif surface in ("hf", "hugging_face", "hugging-face"):
        surface = "huggingface"
    elif surface in ("container", "oci", "image", "dockerhub"):
        surface = "docker"
    if surface not in ("npm", "pypi", "crates", "huggingface", "docker"):
        raise HTTPException(
            404, "surface must be 'npm', 'pypi', 'crates', 'huggingface', or 'docker'")
    name = (name or "").strip().strip("/")
    if not name or len(name) > 214 or any(c in name for c in ("..", " ", "\t")):
        raise HTTPException(400, "Invalid package name")
    # A HF coordinate is org/model — exactly one slash; npm scopes (@x/y) also allow one.
    if surface == "huggingface" and name.count("/") != 1:
        raise HTTPException(400, "Hugging Face coordinate must be 'org/model'")

    # The signed subject is the coordinate exactly as the caller spelled it (a gate
    # compares the two). Only the keys are PEP 503 for PyPI: typing_extensions and
    # typing-extensions share one cache entry, one stored row and one answer
    # (_cache_keys, _capture_community_scan).
    full = f"{surface}:{name}" + (f"@{version}" if version else "")
    cache_owner = surface
    cache_repo = _package_cache_repo(surface, canonical_package_name(surface, name), version)

    def _shaped(data: dict) -> dict:
        return {"package_coordinate": {"surface": surface, "name": name},
                "package_version": data.get("package_version"),
                "declared_scope": data.get("declared_scope") or {},
                "artifact_scan": data.get("artifact_scan") or data.get("surface_detail") or {},
                "env_reads": data.get("env_reads") or []}

    # Filled by the scan job when it asked for the forced sandbox re-run itself.
    job_rerun: dict = {}
    rerun_in_job = (force and not behavioral and request is not None and not version
                    and surface in ("npm", "pypi", "docker"))

    async def _signed_response(data: dict, *, cached: bool) -> PublicScanResponse:
        """Sandbox block first, so a signed observation can be folded into the score
        that gets signed; then sign and shape."""
        block = None
        shaped = _shaped(data)
        if surface in ("npm", "pypi", "docker") and version:
            # A pin reads the cached block only, and only when it is stamped with this
            # exact release. A pin never starts a run: the sandbox observes the release the
            # unpinned scan resolves, so pinning old versions cannot churn its one slot.
            block = await _pinned_behavioral_block(shaped, str(version))
        elif not cached and "block" in job_rerun:
            # This request's scan job already asked for the forced re-run.
            block = job_rerun["block"]
        elif surface in ("npm", "pypi", "docker"):
            # An explicit ?force=true that got a fresh scan also re-runs a sandbox
            # block that observed nothing (hourly per coordinate; _forced_rerun_due).
            block = await _behavioral_block(
                shaped, force=behavioral,
                rerun_failed=force and not cached and request is not None)
        scored = _apply_behavioral_score(data, block)
        jws = create_jws(canonicalize(_build_scan_payload(full, scored, behavioral=block)))
        resp = _package_response(full, scored, jws, cached=cached, behavioral=block)
        return resp

    if stored and not force:
        # Serve what we have, instantly: the fresh (1h) copy, else the stale (7d) copy
        # while a background refresh runs, else queue a scan and say so. Never a fresh
        # scan inline, never the fresh-scan budget.
        if _tool_checks.is_install_hook(request):
            # The install hook (not the session-start dependency read) also adds the
            # package to the catalog, in the background; this answer is unchanged.
            _schedule_install_catalog_capture(surface, name, request)
        cached = await _get_cached(cache_owner, cache_repo)
        if cached:
            return await _signed_response(cached, cached=True)
        stale = await _get_stale_cached(cache_owner, cache_repo)
        if not stale:
            err = await _get_refresh_error(cache_owner, cache_repo)
            if err:
                # Tried and failed for a reason a retry will not fix: say so.
                raise HTTPException(422, f"Not scannable: {err}")
        _schedule_package_refresh(surface, name, version, cache_owner, cache_repo)
        if stale:
            resp = await _signed_response(stale, cached=True)
            resp.stale = True
            return resp
        return JSONResponse(status_code=202, content={
            "status": "queued", "surface": surface, "name": name,
            "detail": "No stored grade yet; a scan has been queued. Ask again shortly."})

    if not force:
        cached = await _get_cached(cache_owner, cache_repo)
        if cached:
            return await _signed_response(cached, cached=True)

    async def _run() -> dict:
        from src.scanner.scan import scan_package
        result = await scan_package(surface, name, version)
        if result.error:
            low = str(result.error).lower()
            raise _ScanFailedError(f"Scan error: {result.error}",
                                   404 if "not found" in low else 502)
        data = _scan_result_to_dict(result)
        await _set_cached(cache_owner, cache_repo, data)
        if not version:
            # Record the latest-version result: the catalog row and the score-history
            # point (the signed /drift/pkg feed and the package page's history). Its
            # own session: the request's may be closed by the time the scan ends.
            try:
                from src.database import async_session
                async with async_session() as s:
                    await _capture_community_scan(surface, name, data, s, surface=surface)
            except Exception:
                logger.debug("package capture failed for %s:%s", surface, name,
                             exc_info=True)
        if rerun_in_job:
            # ?force=true re-runs a sandbox block that observed nothing even when this
            # scan outlives the request's wait (202): the job asks, not the response.
            await _forced_rerun_from_scan_job(_shaped(data), job_rerun)
        return data

    data = await _fresh_scan(key=f"{cache_owner}/{cache_repo}", run=_run,
                             wait=_scan_wait(wait, request, 90), request=request,
                             cache_owner=cache_owner, cache_repo=cache_repo)
    if data is None:
        return _still_checking(request, {"surface": surface, "name": name,
                                         "version": version})
    return await _signed_response(data, cached=False)


@router.get(
    "/skill/{owner}/{repo}",
    response_model=PublicScanResponse,
    dependencies=[Depends(rate_limit_reads), Depends(rate_limit_scans)],
)
@_tool_checks.counted(_tool_checks.skill_key)
async def scan_skill_endpoint(
    owner: str,
    repo: str,
    request: Request = None,
    force: bool = Query(False, description="Bypass cache and force a fresh scan"),
    behavioral: bool = Query(
        False,
        description="Force a fresh behavioral sandbox run: the skill is cloned and its "
        "lifecycle hooks and bundled scripts are run with canary credentials (implies "
        "a fresh scan). The run is also started automatically on the first scan.",
    ),
    wait: int | None = _wait_query(),
    db: AsyncSession = Depends(get_db),
) -> PublicScanResponse:
    """Grade an **OpenClaw / Agent Skill** in a GitHub repo — the capability surface
    a repo scan misses: the auto-exec `allowed-tools` grant, always-loaded-
    description injection, lifecycle-hook escalation, and env-exfil in bundled
    scripts. `coverage.surface = openclaw`. E.g. `/public/scan/skill/owner/repo`.
    The behavioral sandbox (plan `skill`) clones the repo and runs its hooks and
    scripts; the signed observation comes back in `behavioral`."""
    return await _skill_scan(owner, repo, None, request, _qbool(force), _qbool(behavioral),
                             wait=wait)


@router.get(
    "/skill/{owner}/{repo}/{skill_path:path}",
    response_model=PublicScanResponse,
    dependencies=[Depends(rate_limit_reads), Depends(rate_limit_scans)],
)
async def scan_one_skill_endpoint(
    owner: str,
    repo: str,
    skill_path: str,
    request: Request = None,
    force: bool = Query(False, description="Bypass cache and force a fresh scan"),
    behavioral: bool = Query(False, description="Force a fresh behavioral sandbox run"),
    wait: int | None = _wait_query(),
    db: AsyncSession = Depends(get_db),
) -> PublicScanResponse:
    """Grade ONE skill inside a repo that holds many (e.g.
    `/public/scan/skill/anthropics/skills/skills/pdf`). The skill is named by its
    directory, or by its folder name when that is unambiguous."""
    skill_path = (skill_path or "").strip().strip("/")
    if (not skill_path or ".." in skill_path or len(skill_path) > 200
            or not all(c.isalnum() or c in "-_./" for c in skill_path)):
        raise HTTPException(400, "Invalid skill path")
    return await _skill_scan(owner, repo, skill_path, request, _qbool(force),
                             _qbool(behavioral), wait=wait)


async def _skill_scan(
    owner: str, repo: str, skill_path: str | None, request: Request | None,
    force: bool, behavioral: bool, wait: object = None,
) -> PublicScanResponse:
    if not all(c.isalnum() or c in "-_." for c in owner):
        raise HTTPException(400, "Invalid owner")
    if not repo.replace("-", "").replace("_", "").replace(".", "").isalnum():
        raise HTTPException(400, "Invalid repo name")
    full_name = f"{owner}/{repo}"
    cache_key = f"{full_name}/{skill_path}" if skill_path else full_name
    full = f"skill:{cache_key}"
    if behavioral:
        force = True  # a deep scan is paired with a fresh static scan (same as repos)
    # Filled by the scan job when it asked for the forced sandbox re-run itself.
    job_rerun: dict = {}
    rerun_in_job = force and not behavioral and request is not None

    async def _signed_response(data: dict, *, cached: bool) -> PublicScanResponse:
        """Sandbox block first (cached / background / forced), folded into the score
        that gets signed — the same shape as the repo and package endpoints. Every
        skill in a repo shares the repo's sandbox run (it clones the whole repo)."""
        if not cached and "block" in job_rerun:
            block = job_rerun["block"]  # this request's scan job already asked
        else:
            block = await _behavioral_block(
                {**data, "repo_full_name": full_name, "surface_kind": "skill"},
                force=behavioral, rerun_failed=force and not cached and request is not None)
        scored = _apply_behavioral_score(data, block)
        jws = create_jws(canonicalize(_build_scan_payload(full, scored, behavioral=block)))
        resp = _package_response(full, scored, jws, cached=cached, behavioral=block)
        return resp

    if not force:
        cached = await _get_cached("skill", cache_key)
        if cached:
            return await _signed_response(cached, cached=True)

    async def _run() -> dict:
        from src.scanner.scan import scan_skill
        result = await (scan_skill(owner, repo, skill_path) if skill_path
                        else scan_skill(owner, repo))
        if result.error:
            low = result.error.lower()
            raise _ScanFailedError(
                f"Scan error: {result.error}",
                404 if ("not found" in low or "no skill.md" in low) else 502)
        data = _scan_result_to_dict(result)
        await _set_cached("skill", cache_key, data)
        # A multi-skill repo graded every skill: cache each one so its own page opens
        # at once instead of re-scanning.
        for sub_path, sub in (getattr(result, "per_skill", None) or {}).items():
            if sub_path:
                try:
                    sub.repo = f"skill:{full_name}/{sub_path}"
                    await _set_cached("skill", f"{full_name}/{sub_path}",
                                      _scan_result_to_dict(sub))
                except Exception:
                    logger.debug("per-skill cache failed for %s/%s", full_name, sub_path,
                                 exc_info=True)
        if rerun_in_job:  # ?force=true re-runs a failed sandbox block even after a 202
            await _forced_rerun_from_scan_job(
                {**data, "repo_full_name": full_name, "surface_kind": "skill"}, job_rerun)
        return data

    data = await _fresh_scan(key=f"skill/{cache_key}", run=_run,
                             wait=_scan_wait(wait, request, 60), request=request,
                             cache_owner="skill", cache_repo=cache_key)
    if data is None:
        return _still_checking(request, {"surface": "skill", "name": cache_key})
    return await _signed_response(data, cached=False)


def _mcp_identity(endpoint: str) -> tuple[str, str]:
    """(normalized url, cache key) for a live MCP endpoint, exactly as the scan route
    computes them. Raises HTTPException(400) on a bad or credentialed URL."""
    import hashlib

    from src.ssrf import CredentialedURLError, mcp_endpoint_identity, validate_url_https

    try:
        url = mcp_endpoint_identity(validate_url_https(endpoint, field_name="endpoint"))
    except CredentialedURLError:
        raise HTTPException(400, "endpoint path looks like a credential")
    except Exception:
        raise HTTPException(400, "endpoint must be a valid https:// URL")
    return url, "mcp_" + hashlib.sha256(url.encode()).hexdigest()[:22]


async def _mcp_badge_data(url: str, key: str) -> dict | None:
    """The endpoint's result for a badge or card: fresh, else stale, else one live scan
    now (an embedded badge must not decay to grey). None when it can't be scanned."""
    data = await _get_cached("mcp", key) or await _get_stale_cached("mcp", key)
    if data:
        return data
    try:
        from src.scanner.scan import scan_mcp
        result = await asyncio.wait_for(scan_mcp(url), timeout=30)
    except Exception:
        logger.warning("badge MCP scan failed for %s", url, exc_info=True)
        return None
    if getattr(result, "error", None):
        return None
    data = _scan_result_to_dict(result)
    await _set_cached("mcp", key, data)
    return data


async def _mcp_badge_svg(endpoint: str, style: str, theme: str) -> Response:
    from src.api.badge_avow import render_avow_badge

    url, key = _mcp_identity(endpoint)
    data = await _mcp_badge_data(url, key)
    score = data.get("trust_score") if data else None
    decision, certified = await _badge_view(data, score)
    summary = await surface_adoption_summary("mcp", "mcp", url)
    a_pct, count, unit = summary
    host = url.split("://", 1)[-1]
    svg = render_avow_badge(
        style=style, decision=decision if score is not None else None,
        score=int(score) if score is not None else None,
        certified=certified if score is not None else False,
        brand=settings.badge_brand, theme=theme, coordinate=f"mcp:{host}",
        adoption=count, adoption_unit=unit, adoption_pct=a_pct,
        not_checked=len(_coverage_gap_notes(data or {})),
        adoption_insufficient=adoption_insufficient(summary),
    )
    return Response(content=svg, media_type="image/svg+xml", headers={
        "Cache-Control": "public, max-age=3600, s-maxage=86400",
        "Access-Control-Allow-Origin": "*",
    })


@router.get("/mcp/badge", dependencies=[Depends(rate_limit_reads)], response_class=Response)
async def mcp_badge(
    endpoint: str = Query(..., description="The MCP server's Streamable-HTTP URL"),
    style: str = Query("compact", pattern="^(compact|card|card-stacked)$"),
    theme: str = Query("auto", pattern="^(auto|light|dark)$"),
) -> Response:
    """README/website badge for a live MCP endpoint (`?endpoint=https://…`), in the
    same design as the repo and package badges. Open CORS, regenerated per view."""
    return await _mcp_badge_svg(endpoint, style, theme)


@router.get("/mcp/card.svg", dependencies=[Depends(rate_limit_reads)], response_class=Response)
async def mcp_card(
    endpoint: str = Query(..., description="The MCP server's Streamable-HTTP URL"),
    style: str = Query("card", pattern="^(card|card-stacked)$"),
    theme: str = Query("auto", pattern="^(auto|light|dark)$"),
) -> Response:
    """The website-embed card for a live MCP endpoint."""
    return await _mcp_badge_svg(endpoint, style, theme)


@router.get("/mcp/verdict.json", dependencies=[Depends(rate_limit_reads)],
            response_class=Response)
async def mcp_verdict(
    endpoint: str = Query(..., description="The MCP server's Streamable-HTTP URL"),
) -> Response:
    """The signed attestation for a live MCP endpoint, the MCP twin of
    ``/{owner}/{repo}/verdict.json``. Cache-only: it never starts a scan. CORS open."""
    from urllib.parse import quote

    url, key = _mcp_identity(endpoint)
    full = f"mcp:{url}"
    body: dict = {"coordinate": full, "jws": None, "error": "not_scanned"}
    try:
        cached = await _get_cached("mcp", key) or await _get_stale_cached("mcp", key)
        if cached:
            jws = create_jws(canonicalize(_build_scan_payload(full, cached, behavioral=None)))
            score100 = int(cached.get("trust_score") or 0)
            _dval, mark = await _badge_view(cached, score100)
            own = _decide(cached).as_dict()
            body = {
                "coordinate": full,
                **own,
                "effective_decision": own["decision"],
                "effective_reason": own["decision_reason"],
                "certified": bool((cached.get("certified") or {}).get("eligible")),
                "certified_mark": mark,
                "score": score100,
                "jws": jws,
                "jwks_url": "https://agentgraph.co/.well-known/jwks.json",
                "link": "https://agentavow.com/check/mcp?endpoint="
                        + quote(url, safe="-_.!~*'()"),
            }
    except Exception:  # noqa: BLE001 — answer "not scanned" rather than fail the embed
        logger.debug("mcp verdict failed for %s", url, exc_info=True)
    return Response(content=json.dumps(body), media_type="application/json", headers={
        "Cache-Control": "public, max-age=300, s-maxage=3600",
        "Access-Control-Allow-Origin": "*",
    })


@router.get("/categories", dependencies=[Depends(rate_limit_reads)])
async def list_detection_categories() -> dict:
    """The detection categories every finding rolls up into.

    Each entry has an ``id``, ``name``, one-line ``description``, the raw finding
    ``category`` keys it covers and whether the static engine can produce it
    (``static: false`` means only the behavioral sandbox tier can). A finding in a scan
    response names its group in ``detection_category``. Grouping only: the trust score,
    the five ``category_scores`` and the answer are computed from the findings
    themselves, not from these groups.
    """
    return {
        "count": len(DETECTION_CATEGORIES),
        "static_count": sum(1 for c in DETECTION_CATEGORIES if c.static),
        "categories": categories_public(),
    }


@router.get(
    "/mcp",
    response_model=PublicScanResponse,
    dependencies=[Depends(install_activity), Depends(rate_limit_reads),
                  Depends(rate_limit_scans)],
)
@_tool_checks.counted(_tool_checks.mcp_key)
async def scan_mcp_endpoint(
    endpoint: str = Query(..., description="The MCP server's Streamable-HTTP URL"),
    request: Request = None,
    force: bool = Query(False, description="Bypass cache and force a fresh scan"),
    probe: bool = Query(
        False,
        description=(
            "Opt-in live probe: call the server's read-only-annotated tools once each "
            "with synthetic inputs (at most 10, 8 s each). Advisory only — reported in "
            "`behavioral` with `plan: live-probe`, never part of the signed score. Use on "
            "servers you own or are allowed to test."
        ),
    ),
    wait: int | None = _wait_query(),
    db: AsyncSession = Depends(get_db),
) -> PublicScanResponse:
    """Grade a LIVE **MCP server** by its endpoint URL — enumerates the served
    `tools/list` and scores the capability surface (tool-poisoning, schema risk,
    dangerous-capability taxonomy + lethal trifecta, annotation truthfulness).
    `coverage.surface = mcp`, live-observed (point-in-time). Streamable-HTTP only.
    E.g. `/public/scan/mcp?endpoint=https://mcp.example.com/mcp`.
    `&probe=true` additionally runs the opt-in live probe (see `probe`)."""
    import hashlib

    force, probe = _qbool(force), _qbool(probe)

    from src.ssrf import CredentialedURLError, mcp_endpoint_identity, validate_url_https

    try:
        url = mcp_endpoint_identity(validate_url_https(endpoint, field_name="endpoint"))
    except CredentialedURLError:
        raise HTTPException(
            400, "endpoint path looks like a credential; AgentAvow does not scan or publish "
            "credentialed URLs. Remove the key from the URL and retry.",
        )
    except Exception:
        raise HTTPException(400, "endpoint must be a valid https:// URL")
    full = f"mcp:{url}"
    key = "mcp_" + hashlib.sha256(url.encode()).hexdigest()[:22]

    if not force:
        cached = await _get_cached("mcp", key)
        if cached:
            jws = create_jws(canonicalize(_build_scan_payload(full, cached, behavioral=None)))
            resp = _package_response(full, cached, jws, cached=True)
            # A probe is a fresh network action on a user-supplied URL: rate-limited
            # like a fresh scan even when the static grade came from cache.
            if probe and request is not None:
                from src.api.rate_limit import enforce_fresh_scan_limit
                await enforce_fresh_scan_limit(request)
            resp.behavioral = await _mcp_live_probe_block(url, run=probe)
            return resp

    # The previous scan of this endpoint, for tool-definition drift. Read before the
    # scan writes the cache (a call joining a running scan reads the same old copy).
    old_cached = await _get_cached("mcp", key) or await _get_stale_cached("mcp", key)

    async def _run() -> dict:
        from src.scanner.scan import scan_mcp
        result = await scan_mcp(url)
        if result.error:
            # An unreachable / non-Streamable-HTTP endpoint is a bad USER input, not a
            # server fault — 422 (client error) so it doesn't page us as a 5xx.
            raise _ScanFailedError(f"Scan error: {result.error}", 422)
        data = _scan_result_to_dict(result)
        await _set_cached("mcp", key, data)
        # A durable history point when the score or the signed tool-set digest
        # changed: the endpoint page's score history and the /drift/mcp feed read it.
        # Its own session: the request's may be closed by the time the scan ends.
        if len(full) <= 512:
            try:
                from src.database import async_session
                async with async_session() as s:
                    await _record_scan_history(full, "mcp", "mcp", url[:255], data, s)
            except Exception:
                logger.debug("mcp history failed for %s", url, exc_info=True)
        return data

    data = await _fresh_scan(key=f"mcp/{key}", run=_run, wait=_scan_wait(wait, request, 45),
                             request=request, cache_owner="mcp", cache_repo=key)
    if data is None:
        return _still_checking(request, {"surface": "mcp", "endpoint": url})
    # Only diff against a scan that pinned digests: a copy cached before live-MCP
    # digests existed has none, and every tool would read as newly added.
    drift = (
        _compute_tool_drift(old_cached, data)
        if (old_cached or {}).get("tool_manifest_digest") else None
    )
    jws = create_jws(canonicalize(_build_scan_payload(full, data, drift, behavioral=None)))
    resp = _package_response(full, data, jws, cached=False, tool_drift=drift)
    resp.behavioral = await _mcp_live_probe_block(url, run=probe)
    return resp


def _a2a_identity(card: str) -> tuple[str, str]:
    """(normalized card URL, cache key) for an A2A Agent Card or agent base URL.
    https only; user:pass, query and fragment are dropped, and a key-looking path is
    refused (the MCP endpoint rule). Raises HTTPException(400)."""
    import hashlib

    from src.ssrf import CredentialedURLError, mcp_endpoint_identity, validate_url_https

    try:
        url = mcp_endpoint_identity(validate_url_https(card.strip(), field_name="card"))
    except CredentialedURLError:
        raise HTTPException(
            400, "card URL path looks like a credential; AgentAvow does not scan or publish "
            "credentialed URLs. Remove the key from the URL and retry.",
        )
    except Exception:
        raise HTTPException(400, "card must be a valid https:// URL")
    return url, "a2a_" + hashlib.sha256(url.encode()).hexdigest()[:22]


@router.get(
    "/a2a",
    response_model=PublicScanResponse,
    dependencies=[Depends(rate_limit_reads), Depends(rate_limit_scans)],
)
async def scan_a2a_endpoint(
    card: str = Query(..., description=(
        "The A2A Agent Card URL (https://host/.well-known/agent-card.json), or the "
        "agent's base URL: /.well-known/agent-card.json is tried, then the legacy "
        "/.well-known/agent.json")),
    request: Request = None,
    force: bool = Query(False, description="Bypass cache and force a fresh scan"),
    db: AsyncSession = Depends(get_db),
) -> PublicScanResponse:
    """Grade an **A2A Agent Card** (A2A 1.0, with 0.3 cards read too). Reads the card
    only, never the agent's code, and sends the agent nothing but a GET for the card.
    Findings: interface URLs (non-https, private addresses, a different site from
    the card), auth schemes (none on skills that can run code, write data or move
    money; weak schemes), injected or encoded instructions in skill and card text, and
    the card's own JWS signature (verified, unverifiable, or absent; unverifiable
    reads Review). The card's RFC 8785 digest is signed as `scan.agentCard.digest`, so
    the verdict recomputes offline. `coverage.surface = a2a`.
    E.g. `/public/scan/a2a?card=https://agent.example.com/.well-known/agent-card.json`."""
    force = _qbool(force)
    url, key = _a2a_identity(card)
    full = f"a2a:{url}"

    if not force:
        cached = await _get_cached("a2a", key)
        if cached:
            jws = create_jws(canonicalize(_build_scan_payload(full, cached, behavioral=None)))
            return _package_response(full, cached, jws, cached=True)

    if request is not None:
        from src.api.rate_limit import enforce_fresh_scan_limit
        await enforce_fresh_scan_limit(request)
        await _track_checker(request)

    old_cached = await _get_cached("a2a", key) or await _get_stale_cached("a2a", key)

    from src.scanner.a2a_scan import scan_a2a

    try:
        result = await asyncio.wait_for(scan_a2a(url), timeout=30)
    except asyncio.TimeoutError:
        raise HTTPException(
            503, "Reading the agent card timed out — please retry shortly.",
            headers={"Retry-After": "20"},
        )
    if result.error:
        raise HTTPException(422, f"Scan error: {result.error}")

    data = _scan_result_to_dict(result)
    await _set_cached("a2a", key, data)
    if len(full) <= 512:
        await _record_scan_history(full, "a2a", "a2a", url[:255], data, db)
    drift = (
        _compute_tool_drift(old_cached, data)
        if (old_cached or {}).get("tool_manifest_digest") else None
    )
    jws = create_jws(canonicalize(_build_scan_payload(full, data, drift, behavioral=None)))
    return _package_response(full, data, jws, cached=False, tool_drift=drift)


# ── Opt-in live probe of a remote MCP server (advisory; never scored) ──────────────
# Runs ONLY when ``?probe=true`` is on the public scan request — never from the watch
# job, the catalog, or the MCP connector, which only report a block a probe left in
# the cache. Deliberately bypasses ``_apply_behavioral_score``: a live server's answers
# are not reproducible, so the block is attached to the response and nothing else.

_LIVE_PROBE_TTL = 24 * 3600
_LIVE_PROBE_TOTAL_TIMEOUT = 60.0


async def _get_live_probe_cached(url: str) -> dict | None:
    from src import cache
    from src.scanner.behavioral.live_probe import cache_key
    try:
        block = await cache.get(cache_key(url))
    except Exception:  # noqa: BLE001 — cache trouble never fails a scan
        return None
    return block if isinstance(block, dict) else None


async def _set_live_probe_cached(url: str, block: dict) -> None:
    from src import cache
    from src.scanner.behavioral.live_probe import cache_key
    try:
        await cache.set(cache_key(url), block, ttl=_LIVE_PROBE_TTL)
    except Exception:  # noqa: BLE001
        pass


async def _mcp_live_probe_block(url: str, *, run: bool) -> dict | None:
    """The ``behavioral`` block for an MCP endpoint: a fresh probe when ``run`` (bounded
    to 60 s, cached 24 h), else the cached block from a previous opt-in probe, else None.
    Fail-open: a probe that errors or times out yields a ``ran: False`` block."""
    if not run:
        return await _get_live_probe_cached(url)
    from src.scanner.behavioral.live_probe import not_run, probe_live_mcp
    try:
        block = await asyncio.wait_for(probe_live_mcp(url), timeout=_LIVE_PROBE_TOTAL_TIMEOUT)
    except asyncio.TimeoutError:
        block = not_run("live probe timed out (60 s)")
    except Exception as exc:  # noqa: BLE001
        logger.exception("live probe failed for %s", url)
        block = not_run(f"live probe error: {exc.__class__.__name__}")
    if isinstance(block, dict) and block.get("ran"):
        await _set_live_probe_cached(url, block)
    return block


class SubmitRequest(BaseModel):
    """Author front-door: list a tool in the public catalog by coordinate."""
    surface: str
    identifier: str  # owner/repo · package name · org/model · image · endpoint URL


_SUBMIT_ALIASES = {
    "python": "pypi", "hf": "huggingface", "hugging_face": "huggingface",
    "container": "docker", "oci": "docker", "image": "docker",
    "cargo": "crates", "rust": "crates", "crate": "crates", "skill": "openclaw",
}


@router.post(
    "/submit",
    dependencies=[Depends(rate_limit_reads), Depends(rate_limit_scans)],
)
async def submit_tool(
    body: SubmitRequest,
    request: Request = None,
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Scan a tool AND list it in the public catalog (so it appears in Browse) — the
    author's front door. Returns the grade + the coordinate the UI routes to. The
    author can then claim it to get change-alerts + own how it appears."""
    surface = (body.surface or "").strip().lower()
    surface = _SUBMIT_ALIASES.get(surface, surface)
    ident = (body.identifier or "").strip().strip("/")
    if surface not in (
        "github", "npm", "pypi", "crates", "huggingface", "docker", "mcp", "openclaw",
    ):
        raise HTTPException(400, "unknown surface")
    if not ident or len(ident) > 300:
        raise HTTPException(400, "invalid identifier")
    if request is not None:
        from src.api.rate_limit import enforce_fresh_scan_limit
        await enforce_fresh_scan_limit(request)
        await _track_checker(request)

    from src.scanner.scan import scan_mcp, scan_package, scan_skill
    try:
        # GitHub repos already capture-on-scan inside public_scan.
        if surface == "github":
            if "/" not in ident:
                raise HTTPException(400, "GitHub coordinate must be owner/repo")
            owner, repo = ident.split("/", 1)
            resp = await asyncio.wait_for(
                public_scan(owner=owner, repo=repo, force=True, db=db), timeout=90,
            )
            return {"listed": True, "surface": "github", "identifier": f"{owner}/{repo}",
                    "grade": resp.grade, "trust_score": resp.trust_score,
                    "decision": resp.decision, "decision_reason": resp.decision_reason}

        if surface == "openclaw":
            if "/" not in ident:
                raise HTTPException(400, "skill coordinate must be owner/repo")
            owner, repo = ident.split("/", 1)
            result = await asyncio.wait_for(scan_skill(owner, repo), timeout=90)
            cap_owner, cap_repo = owner, repo
        elif surface == "mcp":
            from src.ssrf import CredentialedURLError, mcp_endpoint_identity, validate_url_https
            try:
                ident = mcp_endpoint_identity(validate_url_https(ident, field_name="identifier"))
            except CredentialedURLError:
                raise HTTPException(
                    400, "endpoint path looks like a credential; remove it and retry",
                )
            except Exception:
                raise HTTPException(400, "identifier must be a valid https:// URL")
            result = await asyncio.wait_for(scan_mcp(ident), timeout=90)
            cap_owner, cap_repo = "mcp", ident
        else:  # npm / pypi / crates / huggingface / docker
            result = await asyncio.wait_for(scan_package(surface, ident), timeout=90)
            cap_owner, cap_repo = surface, ident

        if getattr(result, "error", None):
            low = result.error.lower()
            code = 404 if "not found" in low else 422
            raise HTTPException(code, f"Couldn't scan {surface}:{ident} — {result.error}")

        data = _scan_result_to_dict(result)
        await _capture_community_scan(cap_owner, cap_repo, data, db, surface=surface)
        from src.scanner.verdict import decide
        _dec = decide(data)
        return {"listed": True, "surface": surface, "identifier": ident,
                "grade": data.get("grade"), "trust_score": data.get("trust_score"),
                "decision": _dec.decision, "decision_reason": _dec.reason}
    except asyncio.TimeoutError:
        raise HTTPException(503, "Scan is taking longer than expected — please retry shortly.")
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001
        logger.warning("submit failed for %s:%s", surface, ident, exc_info=True)
        raise HTTPException(502, f"Couldn't list that tool: {exc}")


@router.get(
    "/wallet/{wallet_address}",
    dependencies=[Depends(rate_limit_reads)],
    response_model=None,
)
async def scan_by_wallet(
    wallet_address: str,
    chain: str = "ethereum",
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Resolve a wallet address to an entity and return its trust data.

    Part of the insumer multi-attestation WG unified query interface.
    Each issuer accepts ``?wallet=&chain=`` for cross-provider lookup.

    If no entity maps to the wallet, returns ``found: false``.
    If the entity has a linked GitHub repo, triggers a scan.
    """
    from src.models import LinkedAccount, WalletBinding

    stmt = select(WalletBinding).where(
        WalletBinding.wallet_address == wallet_address,
        WalletBinding.chain == chain,
    )
    result = await db.execute(stmt)
    binding = result.scalar_one_or_none()

    if not binding:
        return {
            "found": False,
            "wallet": wallet_address,
            "chain": chain,
            "reason": "no_entity_mapping",
        }

    # Find linked GitHub account for this entity
    stmt = select(LinkedAccount).where(
        LinkedAccount.entity_id == binding.entity_id,
        LinkedAccount.provider == "github",
    )
    result = await db.execute(stmt)
    github_account = result.scalar_one_or_none()

    if not github_account or not github_account.provider_username:
        return {
            "found": True,
            "wallet": wallet_address,
            "chain": chain,
            "entity_id": str(binding.entity_id),
            "scan": None,
            "reason": "no_linked_github_repo",
        }

    # Resolve to repo and scan
    # provider_user_id typically contains "owner/repo" for GitHub
    repo_id = github_account.provider_user_id
    if "/" not in repo_id:
        return {
            "found": True,
            "wallet": wallet_address,
            "chain": chain,
            "entity_id": str(binding.entity_id),
            "scan": None,
            "reason": "github_account_not_repo",
        }
    owner, repo = repo_id.split("/", 1)

    # Delegate to the main scan endpoint
    scan_result = await public_scan(owner=owner, repo=repo, force=False, db=db)
    return {
        "found": True,
        "wallet": wallet_address,
        "chain": chain,
        "entity_id": str(binding.entity_id),
        "repo": f"{owner}/{repo}",
        "scan": scan_result.dict(),
    }


@router.get(
    "/{owner}/{repo}",
    response_model=PublicScanResponse,
    dependencies=[Depends(rate_limit_reads), Depends(rate_limit_scans)],
)
@_tool_checks.counted(_tool_checks.repo_key)
async def public_scan(
    owner: str,
    repo: str,
    request: Request = None,
    force: bool = Query(False, description="Bypass cache and force a fresh scan"),
    behavioral: bool = Query(
        False,
        description="Also run the behavioral sandbox tier (deep scan, ~45s; implies "
        "a fresh scan).",
    ),
    wait: int | None = _wait_query(),
    db: AsyncSession = Depends(get_db),
) -> PublicScanResponse:
    """Scan a GitHub repo and return the three-phrase answer, trust score, tier and
    findings, with a signed JWS attestation (see ``_public_scan_repo``). A repo that is
    a collection of agent skills also carries ``skill_collection``: the collection's
    answer (its worst skill), with ``lead_reason`` naming the skill. The fields above
    stay the repo's own signed scan; on the result page, badge and card the WORSE of the
    two answers leads and the other is a second line (owner decision 2026-12-04). Also
    on a 202 (still checking), so the skill's answer shows while the repo scan runs."""
    resp = await _public_scan_repo(owner, repo, request, force, behavioral, db, wait=wait)
    try:
        line = await skill_collection_line(owner, repo)
    except Exception:  # noqa: BLE001
        logger.debug("skill_collection attach failed for %s/%s", owner, repo, exc_info=True)
        line = None
    if isinstance(resp, JSONResponse):
        # 202 (still checking): the cached collection answer rides along, so a Do not
        # connect skill shows while the repo's own check runs.
        if line is not None and resp.status_code == 202:
            body = json.loads(resp.body)
            body["skill_collection"] = line
            body["effective_decision"], body["effective_reason"] = effective_of(
                None, None, line)
            headers = {k: v for k, v in resp.headers.items()
                       if k.lower() not in ("content-length", "content-type")}
            return JSONResponse(status_code=202, content=body, headers=headers)
        return resp
    if line is not None:
        resp.skill_collection = line
    resp.effective_decision, resp.effective_reason = effective_of(
        resp.decision, resp.decision_reason, line)
    return resp


async def _public_scan_repo(
    owner: str,
    repo: str,
    request: Request = None,
    force: bool = Query(False, description="Bypass cache and force a fresh scan"),
    behavioral: bool = Query(
        False,
        description="Also run the behavioral sandbox tier (deep scan, ~45s; implies "
        "a fresh scan). Returns a separate `behavioral` block: a signed observation "
        "that feeds the trust score by fixed rules.",
    ),
    db: AsyncSession = Depends(get_db),
    wait: object = None,
) -> PublicScanResponse:
    """Scan a GitHub repo and return trust tier with recommended rate limits.

    No authentication required. Results are cached for 1 hour.
    Returns a signed JWS attestation (EdDSA, RFC 7515) verifiable
    against the public JWKS at ``/.well-known/jwks.json``.

    **Trust Tiers:**
    - ``verified`` (96-100): unlimited execution
    - ``trusted`` (81-95): 60 req/min, 8K tokens
    - ``standard`` (51-80): 30 req/min, 4K tokens
    - ``minimal`` (31-50): 15 req/min, 2K tokens, user confirmation
    - ``restricted`` (11-30): 5 req/min, 1K tokens, user confirmation
    - ``blocked`` (0-10): execution denied
    """
    full_name = f"{owner}/{repo}"
    # Internal callers (catalog re-score, gateway, claims, sandbox, wallet lookup) call
    # this function directly; an omitted parameter is then FastAPI's ``Query(False)``
    # object, which is TRUTHY — it silently forced a fresh scan plus an inline sandbox
    # run on every such call. Only a real bool counts.
    force = force if isinstance(force, bool) else False
    behavioral = behavioral if isinstance(behavioral, bool) else False

    # Validate inputs
    if not owner.isalnum() and not all(c.isalnum() or c in "-_." for c in owner):
        raise HTTPException(400, "Invalid owner")
    if not repo.replace("-", "").replace("_", "").replace(".", "").isalnum():
        raise HTTPException(400, "Invalid repo name")

    # A behavioral deep scan must be paired with a fresh static scan so the two
    # views describe the same artifact state — so ?behavioral=true implies force.
    if behavioral:
        force = True

    # Check cache
    if not force:
        cached = await _get_cached(owner, repo)
        if cached:
            # The sandbox result lives in its own cache: attach it on cache hits too, so
            # a reload (or the score page's poll) picks up a run that finished since —
            # and fold a signed observation into the score before re-signing.
            # Re-signed fresh (the attestation expires).
            return await _signed_cached_repo_response(owner, repo, cached, db)

    # Fetch previous cached score before running a fresh scan (for change detection)
    old_cached = await _get_cached(owner, repo)
    old_score: int | None = old_cached["trust_score"] if old_cached else None

    # --- Graceful degradation when GitHub's budget is low --------------------
    # The real-time inspector (scan path) or the periodic probe sets a Redis flag
    # when GitHub's remaining core budget drops below the floor. Rather than
    # spend the last of the budget on a fresh scan, serve stale cache if we have
    # ANY (even past the 1h TTL), else tell the caller to retry shortly. This is
    # a cheap flag read on the hot path (fails open if Redis is down).
    from src.jobs.scan_health import is_github_budget_low

    if await is_github_budget_low():
        stale = old_cached or await _get_stale_cached(owner, repo)
        if stale:
            logger.info(
                "GitHub budget low — serving stale cache for %s (deferred fresh scan)",
                full_name,
            )
            return await _cached_scan_response(owner, repo, stale, db)
        logger.warning(
            "GitHub budget low — deferring fresh scan for %s (no stale cache)",
            full_name,
        )
        raise HTTPException(
            503,
            "AgentAvow is temporarily rate-limited by GitHub — please try again shortly.",
            headers={"Retry-After": "120"},
        )

    # --- The scan: background task, joined by repeat calls ---------------------
    # The self-imposed fresh-scan rate limit (per-IP + global) is spent only by a call
    # that starts a scan (cached 1h hits and joins never consume it). It protects the
    # shared GitHub budget from user traffic; internal callers (no request: the
    # watch/badge/wallet paths) have their own caps.
    # Filled by the scan job when it asked for the forced sandbox re-run itself.
    job_rerun: dict = {}
    rerun_in_job = force and not behavioral and request is not None

    async def _run() -> dict:
        from src.github_auth import get_github_token
        from src.scanner.scan import scan_repo

        token = await get_github_token()
        try:
            result = await scan_repo(full_name=full_name, stars=0, description="",
                                     framework="", token=token)
        except httpx.HTTPError as exc:
            # A genuine GitHub/upstream network failure — 502 is accurate here.
            logger.warning("GitHub upstream error scanning %s: %s", full_name, exc)
            raise _ScanFailedError("Scan failed — GitHub API may be unavailable", 502) \
                from None
        if result.error:
            # A missing / private / empty repo is a client-side "not found" (404), not
            # an upstream gateway failure (502) — 502 would trip external uptime monitors.
            low = (result.error or "").lower()
            not_found = any(s in low for s in (
                "not found", "may be empty or private", "empty or private",
                "could not fetch repo tree",
            ))
            raise _ScanFailedError(f"Scan error: {result.error}", 404 if not_found else 502)

        data = _scan_result_to_dict(result)
        await _set_cached(owner, repo, data)
        # Persist to the community catalog so on-demand scans grow the browsable
        # dataset (best-effort; its own session, the request's may be closed by now).
        try:
            from src.database import async_session
            async with async_session() as s:
                await _capture_community_scan(owner, repo, data, s)
        except Exception:
            logger.debug("community scan capture failed for %s", full_name, exc_info=True)
        # Notify outbound webhooks if score changed (fire-and-forget)
        new_score = data["trust_score"]
        if new_score != old_score:
            try:
                from src.trust.outbound_webhooks import notify_scan_change

                asyncio.create_task(notify_scan_change(full_name, new_score, old_score))
            except Exception:
                logger.debug("Failed to dispatch scan-change webhook for %s", full_name)
        if rerun_in_job:  # ?force=true re-runs a failed sandbox block even after a 202
            await _forced_rerun_from_scan_job({**data, "repo_full_name": full_name},
                                              job_rerun)
        return data

    data = await _fresh_scan(key=f"github/{full_name}", run=_run,
                             wait=_scan_wait(wait, request, 90), request=request,
                             cache_owner=owner, cache_repo=repo)
    if data is None:
        # Still running. Prefer the existing result (a forced re-scan of a repo we
        # already hold) over "checking", as before; the new one lands in the cache.
        if old_cached:
            return await _signed_cached_repo_response(owner, repo, old_cached, db)
        return _still_checking(request, {"surface": "github", "repo": full_name})

    # #8 — detect tool-definition drift vs the previous scan (rug-pull signal)
    drift = _compute_tool_drift(old_cached, data)

    # Behavioral runs AUTOMATICALLY for npm/pypi-mapped repos (cached/background),
    # enriching the scorecard without a click. ?behavioral=true forces a fresh run; a
    # plain ?force=true re-runs a cached block that observed nothing (_forced_rerun_due).
    # Internal callers (catalog re-score: no request) leave that to on_scan_change.
    # Computed BEFORE signing so a signed observation can be folded into the score.
    if "block" in job_rerun:
        block = job_rerun["block"]  # this request's scan job already asked for it
    else:
        block = await _behavioral_block(
            {**data, "repo_full_name": full_name}, force=behavioral,
            rerun_failed=force and request is not None)
    scored = _apply_behavioral_score(data, block)

    # Sign (JCS-canonical payload for cross-implementation verification)
    payload = _build_scan_payload(full_name, scored, drift, behavioral=block)
    payload_bytes = canonicalize(payload)
    jws = create_jws(payload_bytes)

    # Look up entity trust (full composite) if this repo is imported
    entity_trust = await _get_entity_trust(full_name, db)
    trust_envelope = await _build_scan_envelope(owner, repo, scored, db)

    resp = _package_response(
        full_name, scored, jws, cached=False,
        entity_trust=entity_trust, trust_envelope=trust_envelope, tool_drift=drift,
        behavioral=block,
    )
    return resp


_HISTORY_CACHE_PREFIX = "public_scan_history:"
_HISTORY_CACHE_TTL = 3600  # 1 hour


def _stored_vulnerabilities_count(vulns: object) -> int:
    """Findings in a stored ``FrameworkSecurityScan.vulnerabilities``: a scanner row is
    a dict (``total_findings``, else its ``findings`` list); a bridge import a list."""
    if isinstance(vulns, list):
        return len(vulns)
    if isinstance(vulns, dict):
        total = vulns.get("total_findings")
        if isinstance(total, int) and not isinstance(total, bool):
            return total
        found = vulns.get("findings")
        return len(found) if isinstance(found, list) else 0
    return 0


async def _lookup_entity_by_repo(repo: str, db: AsyncSession):
    """Resolve an `owner/repo` slug to an Entity row, or None."""
    from src.models import Entity

    return (
        await db.execute(
            select(Entity).where(
                Entity.is_active.is_(True),
                Entity.source_url.ilike(f"%github.com/{repo}%"),
            ).limit(1)
        )
    ).scalar_one_or_none()


@router.get(
    "/{owner}/{repo}/history",
    response_model=ScanHistoryResponse,
    dependencies=[Depends(rate_limit_history_reads)],
)
async def public_scan_history(
    owner: str,
    repo: str,
    db: AsyncSession = Depends(get_db),
) -> ScanHistoryResponse:
    """Return the score timeline + per-framework scan history for a repo.

    Living-record proof: AgentAvow publishes the trail of every score
    change and every framework-level scan, not a one-shot PDF. If the
    repo is not yet imported as an AgentAvow entity, returns an empty
    payload (HTTP 200) — the page will show a "first scan" empty state.
    """
    full_name = f"{owner}/{repo}"

    if not all(c.isalnum() or c in "-_." for c in owner):
        raise HTTPException(400, "Invalid owner")
    if not repo.replace("-", "").replace("_", "").replace(".", "").isalnum():
        raise HTTPException(400, "Invalid repo name")

    from src import cache

    cache_key = f"{_HISTORY_CACHE_PREFIX}{full_name}"
    cached = await cache.get(cache_key)
    if cached:
        payload = dict(cached)
        payload_for_jws = {
            "@context": "https://schema.agentgraph.co/attestation/scan-history/v1",
            "type": "ScanHistoryAttestation",
            "subject": {"id": f"github:{full_name}", "repo": full_name},
            "issuedAt": rfc3339_ms(datetime.now(timezone.utc)),
            "expiresAt": rfc3339_ms(datetime.now(timezone.utc) + timedelta(hours=1)),
            "history": {
                "entityId": payload.get("entity_id"),
                "scoreTimeline": payload.get("score_timeline", []),
                "frameworkScans": payload.get("framework_scans", []),
            },
        }
        jws = create_jws(canonicalize(payload_for_jws))
        return ScanHistoryResponse(
            repo=full_name,
            entity_id=payload.get("entity_id"),
            score_timeline=[ScoreTimelinePoint(**p) for p in payload.get("score_timeline", [])],
            framework_scans=[FrameworkScanItem(**f) for f in payload.get("framework_scans", [])],
            jws=jws,
        )

    entity = await _lookup_entity_by_repo(full_name, db)
    if entity is None:
        empty_payload = {"entity_id": None, "score_timeline": [], "framework_scans": []}
        await cache.set(cache_key, empty_payload, ttl=_HISTORY_CACHE_TTL)
        empty_for_jws = {
            "@context": "https://schema.agentgraph.co/attestation/scan-history/v1",
            "type": "ScanHistoryAttestation",
            "subject": {"id": f"github:{full_name}", "repo": full_name},
            "issuedAt": rfc3339_ms(datetime.now(timezone.utc)),
            "expiresAt": rfc3339_ms(datetime.now(timezone.utc) + timedelta(hours=1)),
            "history": {
                "entityId": None,
                "scoreTimeline": [],
                "frameworkScans": [],
            },
        }
        jws = create_jws(canonicalize(empty_for_jws))
        return ScanHistoryResponse(repo=full_name, entity_id=None, jws=jws)

    from src.models import FrameworkSecurityScan, TrustScoreHistory

    score_rows = (
        await db.execute(
            select(TrustScoreHistory)
            .where(TrustScoreHistory.entity_id == entity.id)
            .order_by(TrustScoreHistory.recorded_at.asc())
        )
    ).scalars().all()

    scan_rows = (
        await db.execute(
            select(FrameworkSecurityScan)
            .where(FrameworkSecurityScan.entity_id == entity.id)
            .order_by(FrameworkSecurityScan.scanned_at.asc())
        )
    ).scalars().all()

    score_timeline = [
        {
            "recorded_at": row.recorded_at.isoformat() if row.recorded_at else "",
            "score": round((row.score or 0.0) * 100) if (row.score or 0.0) <= 1 else int(row.score),
        }
        for row in score_rows
    ]
    framework_scans = [
        {
            "framework": row.framework,
            "scan_result": row.scan_result,
            "scanned_at": row.scanned_at.isoformat() if row.scanned_at else "",
            "vulnerabilities_count": _stored_vulnerabilities_count(row.vulnerabilities),
        }
        for row in scan_rows
    ]

    payload = {
        "entity_id": str(entity.id),
        "score_timeline": score_timeline,
        "framework_scans": framework_scans,
    }
    await cache.set(cache_key, payload, ttl=_HISTORY_CACHE_TTL)

    payload_for_jws = {
        "@context": "https://schema.agentgraph.co/attestation/scan-history/v1",
        "type": "ScanHistoryAttestation",
        "subject": {"id": f"github:{full_name}", "repo": full_name},
        "issuedAt": rfc3339_ms(datetime.now(timezone.utc)),
        "expiresAt": rfc3339_ms(datetime.now(timezone.utc) + timedelta(hours=1)),
        "history": {
            "entityId": payload["entity_id"],
            "scoreTimeline": score_timeline,
            "frameworkScans": framework_scans,
        },
    }
    jws = create_jws(canonicalize(payload_for_jws))

    return ScanHistoryResponse(
        repo=full_name,
        entity_id=payload["entity_id"],
        score_timeline=[ScoreTimelinePoint(**p) for p in score_timeline],
        framework_scans=[FrameworkScanItem(**f) for f in framework_scans],
        jws=jws,
    )


def _grade_from_score(score: int) -> str:
    """Return letter grade from a 0-100 score (canonical bands — src/scoring.py)."""
    from src.scoring import grade_from_score
    return grade_from_score(score)


def _display_grade(
    score: int, certified_eligible: bool | None, critical_count: int = 0,
) -> str:
    """The LETTER grade, with the A+ 'Certified' gate applied (roadmap §7).

    A+ is not "a high score" — it's a distinct, earned certification (artifact-
    scanned + verified provenance + no drift + zero crit/high + recompute-clean).
    So when the gate is enabled:
      - a certified scan in the A band (score >= 81) earns **A+**;
      - a NON-certified scan, however clean (score >= 96), is capped at **A** —
        a repo-only scan can never be A+.

    Calibration: an UNRESOLVED CRITICAL caps the letter at **B**. The bounded
    supply-chain model deliberately keeps a monorepo from flooring on transitive
    noise, but that also let a repo with a *critical* CVE dependency still read A —
    a top-line "A / verified" must not sit over an open critical. Caps the label
    only, never the 0-100 score or the trust tier.
    """
    gate = getattr(settings, "scanner_certified_grade_gate", False)
    if gate and certified_eligible and score >= 81 and not critical_count:
        base = "A+"
    else:
        base = _grade_from_score(score)
        if gate and base == "A+":
            base = "A"  # 96+ but uncertified → A, not A+
    if critical_count and base in ("A+", "A"):
        return "B"
    return base


def _badge_decision(scan_data: dict | None, score) -> str:
    """The decision value a badge / card leads with: the scan's own ``decision`` (an API
    response) or decided from the cached scan; a bare score when there is no scan."""
    from src.scanner.verdict import decide
    if isinstance(scan_data, dict):
        d = scan_data.get("decision")
        return d if isinstance(d, str) and d else decide(scan_data).decision
    return decide({"trust_score": score}).decision


async def _cached_behavioral_for(data: dict) -> dict | None:
    """The sandbox block the result page shows for this scan, CACHE-ONLY: a badge, card
    or OG render never starts a sandbox run. None when there is none cached."""
    try:
        target = _behavioral_target(data)
        if not target:
            return None
        surface, name = target
        return await _get_cached_behavioral(
            surface, str(name), _declared_egress(data), _behavioral_plan(data, surface))
    except Exception:  # noqa: BLE001 — best-effort; no block = static result
        return None


def _package_sandbox_input(data: dict, coordinate: tuple[str, str] | None) -> dict:
    """The input the result page hands ``_behavioral_block`` for this cached scan. A
    cached scan carries no target of its own: the package page supplies the package
    coordinate from its route and the repo page adds ``repo_full_name``. A badge, card,
    OG image or catalog read must add the same, or it would see no sandbox target and
    treat the result as final (showing a mark the page withholds)."""
    data = data if isinstance(data, dict) else {}
    if (not coordinate or (data.get("package_coordinate") or {}).get("name")
            or data.get("repo_full_name")):
        return data
    owner, name = (str(coordinate[0]), str(coordinate[1]))
    if not owner or not name:
        return data
    if owner.lower() in ("npm", "pypi", "docker"):
        return {"package_coordinate": {"surface": owner.lower(), "name": name},
                "declared_scope": data.get("declared_scope") or {},
                "artifact_scan": data.get("artifact_scan") or data.get("surface_detail") or {},
                "env_reads": data.get("env_reads") or []}
    if owner.lower() in ("mcp", "skill", "crates", "huggingface"):
        return data  # those pages have no sandbox target of this kind
    return {**data, "repo_full_name": f"{owner}/{name}"}


async def _behavioral_peek(data: dict, coordinate: tuple[str, str] | None = None) -> dict | None:
    """The sandbox state the result page would show for this scan, WITHOUT side effects
    (no run started, no queue entry, no pending clock). A cached run is returned as is.
    With none cached, a sandboxable tool reads pending (the page would start or queue a
    run), or unavailable once the page's pending clock is past ``PENDING_MAX_AGE``, the
    same cut-off ``_behavioral_block`` applies. None when the tool has no sandbox target
    or the tier is off, so the result is static and final. This is what keeps a badge,
    card, OG image or catalog row from showing the Certified mark while the page says
    the mark waits for the sandbox."""
    try:
        data = _package_sandbox_input(data, coordinate)
        cached = await _cached_behavioral_for(data)
        if cached:
            return cached
        from src.config import settings
        if not getattr(settings, "scanner_behavioral_enabled", False):
            return None
        target = _behavioral_target(data)
        if not target:
            return None
        surface, name = target
        declared = _declared_egress(data)
        plan = _behavioral_plan(data, surface)
        age = await _behavioral_slots.peek_pending_age(
            _behavioral_cache_key(surface, str(name), declared, plan))
        if age is not None and age > _behavioral_slots.PENDING_MAX_AGE:
            return {"ran": False, "pending": False, "state": "unavailable",
                    "reason": BEHAVIORAL_UNAVAILABLE_REASON}
        return _queued_block(None)
    except Exception:  # noqa: BLE001 — unknown sandbox state never earns the mark
        return _queued_block(None)


async def _served_view(scan_data: dict | None, score,
                       coordinate: tuple[str, str] | None = None,
                       ) -> tuple[str, bool, int | None]:
    """(decision, certified_mark, score) for a badge / card / OG render, read from the
    same applied data the result page shows (the cached sandbox block folded into the
    score, as the scan API signs it). An API response already carries all three. No
    scan → decided from the bare score, never a mark (fail closed)."""
    if not isinstance(scan_data, dict):
        return _badge_decision(None, score), False, score
    d = scan_data.get("decision")
    mark = scan_data.get("certified_mark")
    if isinstance(d, str) and d and isinstance(mark, bool):
        return d, mark, score
    block = await _behavioral_peek(scan_data, coordinate)
    applied = _apply_behavioral_score(scan_data, block) if block else dict(scan_data)
    marked = {**applied, "behavioral": block}
    dec = _decide(marked)
    served = applied.get("trust_score")
    if score is None or not isinstance(served, int) or isinstance(served, bool):
        served = score
    return dec.decision, _certified_mark(marked, dec), served


async def _badge_view(scan_data: dict | None, score,
                      coordinate: tuple[str, str] | None = None) -> tuple[str, bool]:
    """(decision, certified_mark) of ``_served_view``."""
    d, mark, _ = await _served_view(scan_data, score, coordinate)
    return d, mark


async def _mark_for_cached(scan_data: dict | None,
                           coordinate: tuple[str, str] | None = None) -> bool:
    """The Certified mark for a cached scan (see ``_badge_view``)."""
    return (await _badge_view(scan_data, None, coordinate))[1]


async def _skill_collection_data(owner: str, repo: str) -> dict | None:
    """The cached multi-skill collection result for a GitHub repo (the same applied
    data /check/skill/<owner>/<repo> shows), or None when the repo isn't a graded
    collection. Cache-only: a repo page, badge or card never starts a skill scan.

    GitHub names are case-insensitive but the skill cache is keyed by the casing of
    the URL that ran the scan, so the lookup tries the name as given, then lower-cased
    (``collection_cache_keys``); Browse finds collections through the same keys."""
    try:
        data = None
        for key in collection_cache_keys(f"{owner}/{repo}"):
            data = await _get_cached("skill", key) or await _get_stale_cached("skill", key)
            if data is not None:
                break
        key = f"{owner}/{repo}"
        if not isinstance(data, dict) or not (data.get("surface_detail") or {}).get("collection"):
            return None
        probe = {**data, "repo_full_name": key, "surface_kind": "skill"}
        block = await _cached_behavioral_for(probe)
        applied = _apply_behavioral_score(data, block) if block else dict(data)
        return {**applied, "behavioral": block}
    except Exception:  # noqa: BLE001 — best-effort; the repo scan still stands
        logger.debug("skill collection lookup failed for %s/%s", owner, repo, exc_info=True)
        return None


async def skill_collection_line(owner: str, repo: str) -> dict | None:
    """The one rule for the skill line every surface shows under a repo's own answer
    ("Its skill: ..."): the repo is a graded collection of agent skills (a cached
    multi-skill result), and the line is that collection's answer. None otherwise,
    single-skill repos included. Cache-only. Used by the repo scan response, the
    ``/collection`` route, Browse and the crawler tool pages."""
    coll = await _skill_collection_data(owner, repo)
    if coll is None:
        return None
    line = _skill_collection_summary(owner, repo, coll)
    # The reason the page shows when this answer leads (it names the skill).
    line["lead_reason"] = skill_lead_reason(line)
    return line


def collection_cache_keys(full_name: str) -> list[str]:
    """The skill-cache names to try for a repo, in order: as given, then lower-cased."""
    return list(dict.fromkeys((full_name, full_name.lower())))


async def cached_collection_repos(full_names: list[str]) -> set[str]:
    """The lower-case ``owner/repo`` names among ``full_names`` that have a cached
    multi-skill collection result (fresh or stale skill cache). One Redis MGET per 500
    keys, so Browse can find collections with no skill row listed; empty on any Redis
    failure. Cache-only."""
    from src.cache import _PREFIX
    from src.redis_client import get_redis

    # (lower name, a name to try) for every casing ``_skill_collection_data`` tries.
    pairs = sorted({(n.lower(), k) for n in full_names
                    if n and n.count("/") == 1 and all(n.split("/"))
                    for k in collection_cache_keys(n)})
    if not pairs:
        return set()
    out: set[str] = set()
    try:
        r = get_redis()
        for i in range(0, len(pairs), 250):
            chunk = pairs[i:i + 250]
            keys = [f"{_PREFIX}{p}skill/{name}" for _low, name in chunk
                    for p in (_CACHE_PREFIX, _STALE_CACHE_PREFIX)]
            vals = await r.mget(keys)
            for j, (low, _name) in enumerate(chunk):
                if low in out:
                    continue
                for raw in vals[2 * j:2 * j + 2]:
                    if raw is None:
                        continue
                    try:
                        data = json.loads(raw)
                    except (TypeError, ValueError):
                        continue
                    if isinstance(data, dict) and (data.get("surface_detail") or {}).get(
                            "collection"):
                        out.add(low)
                        break
    except Exception:  # noqa: BLE001 — the repo rows stand as they are
        logger.debug("cached collection lookup failed", exc_info=True)
    return out


def skill_leads(repo_decision: str | None, line: dict | None) -> bool:
    """Option A (owner decision 2026-12-04): a skill collection's answer leads its
    repo's only when it is worse (``verdict.worse_decision``); a tie keeps the repo."""
    from src.scanner.verdict import worse_decision

    if not line or line.get("trust_score") is None or not line.get("decision"):
        return False
    return worse_decision(repo_decision, line["decision"]) != repo_decision


def skill_lead_reason(line: dict) -> str:
    """The leading reason when the skill's answer leads: it names the skill."""
    name = str(line.get("worst_skill") or "").rstrip("/").rsplit("/", 1)[-1]
    reason = line.get("decision_reason") or ""
    return f"its skill {name}: {reason}" if name else f"one of its skills: {reason}"


def effective_of(decision: str | None, reason: str | None,
                 line: dict | None) -> tuple[str | None, str | None]:
    """(effective_decision, effective_reason): the collection's answer and the reason
    naming its skill when it is worse than ``decision`` (``skill_leads``), else the
    repo's own. The one rule every gate reads."""
    if skill_leads(decision, line):
        return line["decision"], line.get("lead_reason") or skill_lead_reason(line)
    return decision, reason


async def effective_answer(owner: str, repo: str, decision: str | None,
                           reason: str | None) -> tuple[str | None, str | None]:
    """``effective_of`` with the cached collection line looked up (cache-only)."""
    try:
        line = await skill_collection_line(owner, repo)
    except Exception:  # noqa: BLE001 — the repo's answer stands
        logger.debug("effective answer lookup failed for %s/%s", owner, repo, exc_info=True)
        line = None
    return effective_of(decision, reason, line)


async def skill_lead_over(owner: str, repo: str, repo_decision: str | None) -> dict | None:
    """The collection line when it leads over ``repo_decision`` (see ``skill_leads``),
    with ``lead_reason`` set; None when the repo's own answer leads. Cache-only."""
    try:
        line = await skill_collection_line(owner, repo)
    except Exception:  # noqa: BLE001 — the repo's answer stands
        logger.debug("skill lead lookup failed for %s/%s", owner, repo, exc_info=True)
        return None
    if not skill_leads(repo_decision, line):
        return None
    return line


def _skill_collection_summary(owner: str, repo: str, data: dict) -> dict:
    sd = data.get("surface_detail") or {}
    dec = _decide(data)
    f = data.get("findings") if isinstance(data.get("findings"), dict) else {}
    return {
        "critical": int(f.get("critical") or 0),
        "high": int(f.get("high") or 0),
        "medium": int(f.get("medium") or 0),
        "not_checked": len(_coverage_gap_notes(data)),
        "trust_score": data.get("trust_score"),
        "decision": dec.decision,
        "decision_final": dec.final,
        "decision_reason": dec.reason,
        "worst_skill": sd.get("worst_skill"),
        "skills_total": sd.get("skills_total"),
        "skills_graded": len(sd.get("skills") or []),
        "report_url": f"https://agentavow.com/check/skill/{owner}/{repo}",
        "api_url": f"https://agentavow.com/api/v1/public/scan/skill/{owner}/{repo}",
    }


def _trust_score_color(score: int) -> str:
    """0-100 Trust mark colour — delegates to the shared badge_style mapping so
    every badge/card/OG surface colours identically (green->red at 80/60/40/20)."""
    from src.api.badge_style import trust_color
    return trust_color(int(score))


@router.get(
    "/{owner}/{repo}/badge",
    dependencies=[Depends(rate_limit_reads)],
    response_class=Response,
)
async def scan_badge(
    owner: str,
    repo: str,
    metric: str = Query("trust", pattern="^(trust|adoption|combined)$"),
    style: str = Query("compact", pattern="^(compact|card|card-stacked|classic)$"),
    theme: str = Query("auto", pattern="^(auto|light|dark)$"),
    db: AsyncSession = Depends(get_db),
) -> Response:
    """Return an SVG badge for README embedding.

    ``style`` picks the look from the shared badge design system
    (``src.api.badge_avow``): ``compact`` (default) is the 20px README badge with the
    trust and adoption meters; ``card`` is the website-embed card as an image;
    ``classic`` is the previous shields-style pill. ``theme`` (auto / light / dark)
    pins the colours; ``auto`` follows the viewer's colour scheme.
    ``metric=adoption`` keeps the adoption-only classic badge.

    ``metric=trust`` (default) shows the signed grade — the composite trust score
    when the repo is imported ("Trust: A 92"), else the security scan ("Scan: B 74").
    ``metric=adoption`` shows the real adoption headline ("Adopted: 22.6k ★"), or
    "new" when there's no independent-reliance signal yet.

    Usage in markdown:
    ```
    ![Trust](https://agentavow.com/api/v1/public/scan/owner/repo/badge)
    ![Adoption](https://agentavow.com/api/v1/public/scan/owner/repo/badge?metric=adoption)
    ```
    """
    full_name = f"{owner}/{repo}"

    if metric == "adoption":
        # Surface-aware: /npm/left-pad/badge etc. carry the surface as `owner`, so
        # resolve adoption on that surface (was hardcoded github → "new" for a package
        # with 90M downloads). huggingface/docker use `repo` for the coordinate.
        surface = owner.lower() if owner.lower() in (
            "npm", "pypi", "crates", "huggingface", "docker",
        ) else "github"
        _score, count, unit = await surface_adoption_summary(surface, owner, repo)
        color = "#8b5cf6" if count else "#6b7280"
        label = f"Adopted: {_compact_int(count)} {unit or ''}".strip() if count else "Adoption: new"
        return _simple_badge_response(label, color)

    # Check if this repo is imported as an AgentGraph entity
    entity_trust = await _get_entity_trust(full_name, db)
    certified = False  # the Certified mark — renders a distinct badge treatment
    scan_data: dict | None = None  # the scan the three-phrase decision is read from
    composite = False  # the number is the entity composite, not the scan's score

    # Determine which score to show: composite trust vs security scan
    if (
        entity_trust
        and entity_trust.get("imported")
        and entity_trust.get("composite_score") is not None
    ):
        # Entity exists on AgentGraph — show composite trust score
        score = entity_trust["composite_score"]
        score_type = "Trust"
        # The phrase is read from the cached scan when present. The Certified mark is
        # NOT: it belongs to the scan's own score, and here the number is the entity
        # composite, so pairing them would certify a number the scan never earned.
        scan_data = await _get_cached(owner, repo)
        composite = True
    elif owner.lower() in _PKG_BADGE_SURFACES:
        # A published package (/npm/semver/badge, /package/npm/@scope/x/badge): read
        # the PACKAGE result. The repo fallback below would scan a GitHub repo that
        # happens to be named <surface>/<name> (github.com/npm/semver).
        scan_data = await _package_badge_data(owner.lower(), repo)
        score = scan_data.get("trust_score") if scan_data else None
        score_type = "Scan"
    else:
        # No entity — the repo's own security scan (a skill collection's answer
        # is on its skill page; the repo's answer leads here, owner 2026-12-04).
        cached = await _get_cached(owner, repo)
        if cached:
            score = cached["trust_score"]
            score_type = "Scan"
            scan_data = cached
        else:
            # Cache miss: regenerate on demand rather than decaying to a grey
            # "not scanned" pill. A README badge is hit long after the 1h cache
            # expires; without this it silently breaks in strangers' READMEs
            # (codecov/shields regenerate on every request). Reuse the tested
            # scan path, which also repopulates the cache for subsequent hits.
            try:
                fresh = await public_scan(owner=owner, repo=repo, force=False, db=db)
                score = fresh.security_score
                score_type = "Scan"
                scan_data = fresh.model_dump()
            except Exception:
                logger.warning("badge regenerate failed for %s/%s", owner, repo, exc_info=True)
                score = None
                score_type = None

    # The DISPLAY gate (certified_mark via _badge_view): the mark shows only on a final
    # Safe to connect with the full conjunctive gate, never on an entity composite.
    decision, certified, served = await _served_view(scan_data, score, (owner, repo))
    if not composite:
        # The page's number: the cached sandbox observation folded in (chromadb read 22
        # on its badge and Browse, 12 on its page).
        score = served
    if composite or score is None:
        certified = False

    not_checked = len(_coverage_gap_notes(scan_data or {}))
    if owner.lower() not in _PKG_BADGE_SURFACES:
        # A skill collection whose answer is worse than the repo's leads (option A).
        lead = await skill_lead_over(owner, repo, decision if score is not None else None)
        if lead is not None:
            score, decision, certified = lead["trust_score"], lead["decision"], False
            not_checked = lead.get("not_checked") or 0
    if style != "classic":
        return await _avow_badge_response(
            owner, repo, style=style, theme=theme, score=score, certified=certified,
            decision=decision if score is not None else None, db=db,
            not_checked=not_checked)
    # A visible "partial" marker when the scan disclosed coverage gaps (every style).
    partial = PARTIAL_SUFFIX if (not_checked and score is not None) else ""

    # Combined = trust + adoption in one badge (adoption never travels alone)
    if metric == "combined":
        a_surface = owner.lower() if owner.lower() in (
            "npm", "pypi", "crates", "huggingface", "docker",
        ) else "github"
        _as, a_count, _au = await surface_adoption_summary(a_surface, owner, repo)
        return _combined_badge_response(
            score, a_count, certified=certified, decision=decision, partial=partial)

    # Build badge — the three-phrase short label leads, the 0-100 number is the
    # evidence ("Safe · 92/100"). A Certified tool keeps the distinct earned-tier
    # treatment (the CertifiedMark gradient), with the phrase in front of the mark.
    _ = score_type  # composite vs scan: both read as the tool's decision + number
    if score is not None and certified:
        return _certified_badge_response(int(score), decision, partial=partial)
    if score is not None:
        _d = _decision_for(decision)
        color = _d.color
        label = f"{_d.label} · {score}/100{partial}"
    else:
        color = "#6b7280"
        label = "not scanned"
    return _simple_badge_response(label, color)


@router.get(
    "/{owner}/{repo}/card.svg",
    dependencies=[Depends(rate_limit_reads)],
    response_class=Response,
)
async def scan_card(
    owner: str,
    repo: str,
    style: str = Query("card", pattern="^(card|card-stacked|classic)$"),
    theme: str = Query("auto", pattern="^(auto|light|dark)$"),
    db: AsyncSession = Depends(get_db),
) -> Response:
    """The LIVE card as a hosted SVG — the website embed (``widget.js`` renders it),
    always-current. Link/embed it like the badge (`<img>`), never a stale download.

    ``style=card`` (default) is the shared badge design system's card (trust and
    adoption meters, ``src.api.badge_avow``); ``style=classic`` is the previous
    trust-bar + adoption-needle card; ``style=card-stacked`` keeps the round-3 stacked
    layout. ``theme`` = auto / light / dark."""
    full_name = f"{owner}/{repo}"
    is_pkg = owner.lower() in _PKG_BADGE_SURFACES
    # Trust score — a package reads the PACKAGE result (the repo path would scan a
    # GitHub repo named <surface>/<name>); a repo reads the composite entity, else the
    # cached scan, else regenerates on demand.
    score: int | None = None
    scan_data: dict | None = None
    composite = False
    if is_pkg:
        scan_data = await _package_badge_data(owner.lower(), repo)
        score = scan_data.get("trust_score") if scan_data else None
    else:
        entity_trust = await _get_entity_trust(full_name, db)
        cached = await _get_cached(owner, repo)
        scan_data = cached  # the repo's own scan, also for a skill collection
        if entity_trust and entity_trust.get("composite_score") is not None:
            score = entity_trust["composite_score"]
            composite = True
        elif cached:
            score = cached["trust_score"]
        else:
            try:
                fresh = await public_scan(owner=owner, repo=repo, force=False, db=db)
                score = fresh.security_score
                scan_data = fresh.model_dump()
            except Exception:
                score = None

    decision, mark, served = await _served_view(scan_data, score, (owner, repo))
    if not composite:
        score = served  # the page's number (cached sandbox folded in)
    cert = bool(mark and not composite and score is not None)
    not_checked = len(_coverage_gap_notes(scan_data or {}))
    if not is_pkg:
        # A skill collection whose answer is worse than the repo's leads (option A).
        lead = await skill_lead_over(owner, repo, decision if score is not None else None)
        if lead is not None:
            score, decision, cert = lead["trust_score"], lead["decision"], False
            not_checked = lead.get("not_checked") or 0

    if style in ("card", "card-stacked"):
        # The same renderer, adoption source and cache headers as badge?style=card.
        return await _avow_badge_response(
            owner, repo, style=style, theme=theme, score=score, certified=cert,
            decision=decision if score is not None else None, db=db,
            cache_control="public, max-age=300, s-maxage=3600",
            not_checked=not_checked)

    a_surface, a_score100, a_count, a_unit = await _card_adoption(owner, repo, db)
    coordinate = f"{owner} : {repo}" if a_surface != "github" else full_name
    from src.api.card_svg import render_card_svg
    adisp = _compact_int(a_count) or None
    if adisp and a_unit:
        from src.adoption_units import short_unit
        adisp = f"{adisp} {short_unit(a_unit)}"
    svg = render_card_svg(
        coordinate=coordinate,
        score=int(score) if score is not None else None,
        adoption_display=adisp,
        adoption_pct=int(a_score100 or 0),
        adoption_tier=None,
        decision=decision if score is not None else None,
        certified=cert,
        partial=bool(not_checked and score is not None),
    )
    return Response(
        content=svg,
        media_type="image/svg+xml",
        headers={
            "Cache-Control": "public, max-age=300, s-maxage=3600",
            "Access-Control-Allow-Origin": "*",
        },
    )


@router.get(
    "/{owner}/{repo}/verdict.json",
    dependencies=[Depends(rate_limit_reads)],
    response_class=Response,
)
async def scan_verdict(
    owner: str,
    repo: str,
    db: AsyncSession = Depends(get_db),
) -> Response:
    """The minimal CORS-open verdict for the embeddable widget's offline verify:
    the signed JWS attestation + coordinate + score + report link. The widget fetches
    this cross-origin, then recomputes the Ed25519 signature in-browser against the
    public JWKS — so the check runs on the visitor's machine, not ours.

    ``decision`` / ``decision_reason`` are the tool's own signed answer.
    ``effective_decision`` / ``effective_reason`` are the answer to gate on: for a
    GitHub repo that is a collection of agent skills, the WORSE of the repo's own answer
    and its skills' answer (the reason then names the skill), as the scan API, the
    result page and the badge lead with; otherwise the same as ``decision``. They are
    unsigned and only ever tighten the signed answer; the JWS is unchanged."""
    full_name = f"{owner}/{repo}"
    # Cache-ONLY. The widget fetches this cross-origin from arbitrarily many pages, so it
    # must never trigger a fresh ~25s scan (that was the perf hit + a GitHub-budget /
    # DoS-amplification vector). Serve the cached verdict (fresh, else the long-lived stale
    # copy) and re-sign it (attestations expire); if the repo was never scanned, say so.
    # A badge/widget only exists for an already-scanned repo, so cache-only is sufficient.
    try:
        cached = await _get_cached(owner, repo) or await _get_stale_cached(owner, repo)
        if cached:
            payload = _build_scan_payload(full_name, cached, behavioral=None)
            jws = create_jws(canonicalize(payload))
            score100 = int(cached.get("trust_score") or 0)
            from src.scanner.verdict import decide
            _dval, _mark = await _badge_view(cached, score100, (owner, repo))
            own = decide(cached).as_dict()
            # The answer to gate on (unsigned, tighten-only): a repo's skill collection
            # leads when it reads worse (owner decision 2026-12-04). Packages have none.
            if owner.lower() in _PKG_BADGE_SURFACES:
                eff = (own["decision"], own["decision_reason"])
            else:
                eff = await effective_answer(owner, repo, own["decision"],
                                             own["decision_reason"])
            body = {
                "coordinate": full_name,
                **own,
                "effective_decision": eff[0],
                "effective_reason": eff[1],
                # `certified` = the signed provenance gate (matches the JWS); the
                # widget shows the mark only from `certified_mark`.
                "certified": bool((cached.get("certified") or {}).get("eligible")),
                "certified_mark": _mark,
                "score": score100,
                "grade": cached.get("grade") or _grade_from_score(score100),
                "jws": jws,
                "jwks_url": "https://agentgraph.co/.well-known/jwks.json",
                "link": (f"https://agentavow.com/check/pkg/{full_name}"
                         if owner.lower() in _PKG_BADGE_SURFACES
                         else f"https://agentavow.com/check/{full_name}"),
            }
        else:
            body = {"coordinate": full_name, "jws": None, "error": "not_scanned"}
    except Exception:
        body = {"coordinate": full_name, "jws": None, "error": "not_scanned"}
    return Response(
        content=json.dumps(body),
        media_type="application/json",
        headers={
            "Cache-Control": "public, max-age=300, s-maxage=3600",
            "Access-Control-Allow-Origin": "*",
        },
    )


@router.get(
    "/og.png",
    dependencies=[Depends(rate_limit_reads)],
    response_class=Response,
    include_in_schema=False,
)
async def og_image(
    title: str = Query("", max_length=400),
    grade: str = Query("", max_length=3),
    score: str = Query("", max_length=4),
    subtitle: str = Query("", max_length=400),
    decision: str = Query("", max_length=16),
    certified: str = Query("", max_length=1),
    adoption: str = Query("", max_length=16),
    adoption_unit: str = Query("", max_length=24),
    adoption_pct: str = Query("", max_length=4),
) -> Response:
    """Dynamic Open Graph card (1200×630 PNG) for a score page — the grade + name +
    one-liner, so a shared link unfurls into a rich card everywhere. Query-driven so
    the same endpoint serves every surface. Fail-open → the static brand image.

    ``score`` is a lenient string (a card for a never-scanned/live coordinate has no
    score, so callers send an empty ``score=``) — a strict int Query would 422 the
    whole request before the fail-open path, blanking the image."""
    score_val: int | None = None
    s = (score or "").strip()
    if s.isdigit():
        score_val = max(0, min(100, int(s)))
    try:
        from src.api.og_image import render_og_png
        _ad, _ap = (adoption or "").strip(), (adoption_pct or "").strip()
        png = render_og_png(
            title=title.strip() or "Is this tool safe?",
            grade=grade.strip(), score=score_val, subtitle=subtitle.strip(),
            decision=decision.strip() or None, certified=certified.strip() == "1",
            # adoption is optional and lenient: "0" = known, no signal; absent = unknown
            adoption=int(_ad) if _ad.isdigit() else None,
            adoption_unit=(adoption_unit or "").strip() or None,
            adoption_pct=min(100, int(_ap)) if _ap.isdigit() else None,
            adoption_known=_ad.isdigit(),
        )
        return Response(
            content=png,
            media_type="image/png",
            headers={
                "Cache-Control": "public, max-age=3600, s-maxage=86400",
                "Access-Control-Allow-Origin": "*",
            },
        )
    except Exception:
        logger.warning("og image render failed", exc_info=True)
        from fastapi.responses import RedirectResponse
        return RedirectResponse(url="/og-image.png", status_code=302)


def _compact_int(n: int | None) -> str:
    """1234567 → '1.2M'. Empty string for None/0."""
    if not n:
        return ""
    n = int(n)
    for div, suf in ((1_000_000_000, "B"), (1_000_000, "M"), (1_000, "k")):
        if n >= div:
            v = n / div
            return f"{v:.1f}".rstrip("0").rstrip(".") + suf
    return str(n)


PARTIAL_SUFFIX = " · partial"


def _combined_badge_response(
    score: int | None, count: int | None, certified: bool = False,
    decision: str | None = None, partial: str = "",
) -> Response:
    """Three-segment [AgentAvow | trust | ★count] badge — trust + adoption in one.
    The trust segment leads with the three-phrase short label ("Safe · 92/100"). The
    adoption box is neutral slate + teal (never a safety colour); adoption never
    travels alone (dual-mark rule). A Certified tool's trust segment gets the earned
    CertifiedMark gradient (teal→magenta) + "Safe · ✓ Certified NN"."""
    import math

    from src.api.badge_style import (
        BADGE_FONT,
        cert_gradient_def,
        verdana_width,
    )
    cert = certified and score is not None
    _d = _decision_for(decision or score) if score is not None else None
    if cert:
        trust_label = f"{_d.label} · ✓ Certified {score}{partial}"
        trust_fill = "url(#agcert)"
        trust_text = "#06231f"
    else:
        trust_label = f"{_d.label} · {score}/100{partial}" if _d is not None else "not scanned"
        trust_fill = _d.color if _d is not None else "#6b7280"
        trust_text = "#fff"
    adopt_label = f"★ {_compact_int(count)}" if count else "New"
    bw = 80
    tw = math.ceil(verdana_width(trust_label) * 1.1 + 14)  # bold: ~10% wider than the table
    aw = math.ceil(verdana_width(adopt_label) + 14)
    total = bw + tw + aw
    defs = f"<defs>{cert_gradient_def()}</defs>" if cert else ""
    svg = f'''<svg xmlns="http://www.w3.org/2000/svg" width="{total}" height="20">
  {defs}
  <rect width="{bw}" height="20" fill="#38445f" rx="3"/>
  <rect x="{bw}" width="{tw}" height="20" fill="{trust_fill}"/>
  <rect x="{bw + tw}" width="{aw}" height="20" fill="#233047" rx="3"/>
  <rect x="{bw + tw}" width="4" height="20" fill="#233047"/>
  <text x="{bw // 2}" y="14" fill="#fff" font-family="{BADGE_FONT}" font-size="11"
        text-anchor="middle">{settings.badge_brand}</text>
  <text x="{bw + tw // 2}" y="14" fill="{trust_text}" font-family="{BADGE_FONT}"
        font-size="11" font-weight="bold" text-anchor="middle">{trust_label}</text>
  <text x="{bw + tw + aw // 2}" y="14" fill="#7fe9d9" font-family="{BADGE_FONT}"
        font-size="11" text-anchor="middle">{adopt_label}</text>
</svg>'''
    return Response(
        content=svg,
        media_type="image/svg+xml",
        headers={
            "Cache-Control": "public, max-age=3600, s-maxage=86400",
            "Access-Control-Allow-Origin": "*",
        },
    )


def _certified_badge_response(
    score: int, decision: str | None = None, partial: str = "",
) -> Response:
    """The earned-tier badge: [AgentAvow | Safe · ✓ Certified NN] with the CertifiedMark
    teal→magenta gradient (matches the on-site mark). The phrase's short label leads;
    Certified stays. Only rendered for a tool that currently clears the conjunctive
    Certified gate — recomputed every scan, so it can't outlive the thing it attests."""
    import math

    from src.api.badge_style import BADGE_FONT, CERT_GRADIENT, cert_gradient_def, verdana_width
    label = f"{_decision_for(decision or score).label} · ✓ Certified {score}{partial}"
    label_width = math.ceil(verdana_width(label) * 1.1 + 16)  # bold: ~10% wider
    total_width = 80 + label_width
    svg = f'''<svg xmlns="http://www.w3.org/2000/svg" width="{total_width}" height="20">
  <defs>{cert_gradient_def()}</defs>
  <rect width="80" height="20" fill="#0b0f17" rx="3"/>
  <rect x="80" width="{label_width}" height="20" fill="url(#agcert)" rx="3"/>
  <rect x="80" width="4" height="20" fill="{CERT_GRADIENT[0]}"/>
  <text x="40" y="14" fill="#fff" font-family="{BADGE_FONT}" font-size="11"
        text-anchor="middle">{settings.badge_brand}</text>
  <text x="{80 + label_width // 2}" y="14" fill="#06231f" font-family="{BADGE_FONT}"
        font-size="11" font-weight="bold" text-anchor="middle">{label}</text>
</svg>'''
    return Response(
        content=svg,
        media_type="image/svg+xml",
        headers={
            "Cache-Control": "public, max-age=3600, s-maxage=86400",
            "Access-Control-Allow-Origin": "*",
        },
    )


async def _card_adoption(
    owner: str, repo: str, db: AsyncSession | None = None,
) -> tuple[str, int | None, int | None, str | None]:
    """(surface, adoption_score_100, headline_count, unit) for every badge and card
    style, so the compact badge, ``badge?style=card`` and ``card.svg`` can never
    disagree. The level comes from the full multi-axis score the report shows when it
    has data; the headline count and unit come from the surface summary. Its
    ``insufficient`` flag (:func:`adoption_insufficient`) is True when too few usage
    signals back the score, so no card shows a level word for it."""
    a_surface = owner.lower() if owner.lower() in _PKG_BADGE_SURFACES else "github"
    try:
        summary = await surface_adoption_summary(a_surface, owner, repo)
        a_pct, count, unit = summary
        thin = adoption_insufficient(summary)
    except Exception:
        a_pct, count, unit, thin = None, None, None, False
    if db is not None and a_surface == "github":
        try:
            full = await scan_adoption(owner=owner, repo=repo, db=db)
            fs = full.get("adoption_score_100") if full else None
            if fs is not None and not full.get("insufficient_data"):
                a_pct, thin = fs, False
        except Exception:
            pass
    return AdoptionSummary(a_surface, a_pct, count, unit, insufficient=thin)


async def _avow_badge_response(
    owner: str, repo: str, *, style: str, theme: str, score: int | None,
    certified: bool, decision: str | None, db: AsyncSession | None = None,
    cache_control: str = "public, max-age=3600, s-maxage=86400",
    not_checked: int = 0,
) -> Response:
    """The opt-in Avow badge family (``src.api.badge_avow``) — same inputs and the same
    open-CORS, regenerate-per-view headers as the classic badge."""
    from src.api.badge_avow import render_avow_badge
    card = await _card_adoption(owner, repo, db)
    a_surface, a_pct, adoption, a_unit = card
    coordinate = f"{owner}/{repo}" if a_surface == "github" else f"{owner}:{repo}"
    svg = render_avow_badge(
        style=style, decision=decision, score=int(score) if score is not None else None,
        certified=certified, brand=settings.badge_brand, theme=theme,
        coordinate=coordinate, adoption=adoption, adoption_unit=a_unit,
        adoption_pct=a_pct, not_checked=not_checked,
        adoption_insufficient=adoption_insufficient(card),
    )
    return Response(
        content=svg,
        media_type="image/svg+xml",
        headers={
            "Cache-Control": cache_control,
            "Access-Control-Allow-Origin": "*",
        },
    )


def _simple_badge_response(label: str, color: str) -> Response:
    """A two-segment [brand | label] shields-style SVG badge Response (open CORS)."""
    import math

    from src.api.badge_style import BADGE_FONT, verdana_width
    label_width = math.ceil(verdana_width(label) + 12)
    total_width = 80 + label_width
    svg = f'''<svg xmlns="http://www.w3.org/2000/svg" width="{total_width}" height="20">
  <rect width="80" height="20" fill="#555" rx="3"/>
  <rect x="80" width="{label_width}" height="20" fill="{color}" rx="3"/>
  <rect x="80" width="4" height="20" fill="{color}"/>
  <text x="40" y="14" fill="#fff" font-family="{BADGE_FONT}" font-size="11"
        text-anchor="middle">{settings.badge_brand}</text>
  <text x="{80 + label_width // 2}" y="14" fill="#fff" font-family="{BADGE_FONT}"
        font-size="11" text-anchor="middle">{label}</text>
</svg>'''
    return Response(
        content=svg,
        media_type="image/svg+xml",
        headers={
            "Cache-Control": "public, max-age=3600, s-maxage=86400",
            "Access-Control-Allow-Origin": "*",
        },
    )


async def _npm_pkg_belongs_to_repo(pkg: str, owner: str, repo: str) -> bool:
    """True only if npm package ``pkg`` provably points back to ``owner/repo`` via its
    registry ``repository.url``. Gates the download/dependent adoption axes so a repo
    can't inherit an unrelated same-named package's numbers. Fail-CLOSED (no match on
    error/miss) — better to under-attribute adoption than to manufacture it."""
    from src.redis_client import get_redis

    key = f"npmowns:{pkg}:{owner}/{repo}"
    try:
        r = get_redis()
        cached = await r.get(key)
        if cached is not None:
            return cached in (b"1", "1")
    except Exception:
        r = None
    match = False
    try:
        from src.ssrf import ssrf_safe_async_client
        async with ssrf_safe_async_client(timeout=6) as client:
            resp = await client.get(f"https://registry.npmjs.org/{pkg}")
            if resp.status_code == 200:
                repo_url = ((resp.json().get("repository") or {}).get("url") or "").lower()
                match = f"{owner}/{repo}".lower() in repo_url
    except Exception:
        match = False
    if r is not None:
        try:
            await r.set(key, "1" if match else "0", ex=86400)
        except Exception:
            pass
    return match


async def _github_stars(owner: str, repo: str) -> int | None:
    """Public star count for a repo (no claim needed). Cached 24h in Redis."""
    from src.redis_client import get_redis

    key = f"stars:{owner}/{repo}"
    try:
        r = get_redis()
        cached = await r.get(key)
        if cached is not None:
            return int(cached)
    except Exception:
        r = None
    try:
        import httpx

        from src.github_auth import get_github_token

        headers = {"Accept": "application/vnd.github+json"}
        token = await get_github_token()
        if token:
            headers["Authorization"] = f"Bearer {token}"
        async with httpx.AsyncClient(timeout=6) as client:
            resp = await client.get(f"https://api.github.com/repos/{owner}/{repo}", headers=headers)
        if resp.status_code != 200:
            return None
        stars = int(resp.json().get("stargazers_count", 0))
        if r is not None:
            await r.set(key, stars, ex=86400)
        return stars
    except Exception:
        return None


@router.get("/{owner}/{repo}/collection", dependencies=[Depends(rate_limit_reads)])
async def scan_skill_collection(owner: str, repo: str) -> dict:
    """The skill-collection answer for a GitHub repo, from cache only: the
    collection's own answer (its worst skill), the reason naming that skill, and a link
    to its skill page. The worse of this and the repo's own answer leads on every
    surface; the other is a second line. 404 when the repo isn't a graded collection
    (yet)."""
    if not all(c.isalnum() or c in "-_." for c in owner + repo) or not owner or not repo:
        raise HTTPException(status_code=404, detail="Not a skill collection")
    line = await skill_collection_line(owner, repo)
    if line is None:
        raise HTTPException(status_code=404, detail="Not a skill collection")
    return line


@router.get("/{owner}/{repo}/checks", dependencies=[Depends(rate_limit_reads)])
async def scan_checks(
    owner: str,
    repo: str,
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Real adoption signals — AgentAvow check count, active watchers, GitHub stars
    (public, no claim needed), and the score-history timeline. Increments checks.

    The raw ``checks`` INCR is retained as a vanity number only; the credible,
    hard-to-inflate signal is ``unique_checkers`` — a HyperLogLog of distinct
    authed identities (fallback hashed IP+UA) used by the adoption metric."""
    import json as _json

    from sqlalchemy import func as safunc
    from sqlalchemy import select

    from src.models import ToolWatch

    checks = 0
    history: list[dict] = []
    try:
        from src.redis_client import get_redis

        r = get_redis()
        checks = int(await r.incr(f"checks:{owner}/{repo}"))
        raw = await r.lrange(f"scorehist:{owner}/{repo}", 0, -1)
        for item in raw:
            try:
                history.append(_json.loads(item))
            except Exception:
                pass
    except Exception:
        checks = 0

    # First-party adoption axis-D: dedup on identity; only authenticated checkers count
    # (see below). Best-effort — a Redis miss leaves unique_checkers at 0, never fails the call.
    unique_checkers = 0
    try:
        from src.api.rate_limit import _get_client_ip, _get_entity_id
        from src.scanner.adoption_sources import (
            checker_identity,
            get_unique_checkers,
            record_unique_checker,
        )

        # Anti-gaming: only AUTHENTICATED checkers count toward a tool's adoption axis.
        # Anonymous identity is hash(ip|ua) with no rate limit, so an author could rotate
        # IPs to manufacture "unique checkers" on their own tool. Anonymous checks still
        # feed the site-wide reach HLL (_track_checker), just not per-tool adoption.
        _eid = _get_entity_id(request)
        if _eid:
            identity = checker_identity(
                _eid, _get_client_ip(request), request.headers.get("user-agent", ""),
            )
            await record_unique_checker(owner, repo, identity)
        unique_checkers = await get_unique_checkers(owner, repo)
    except Exception:
        unique_checkers = 0

    watchers = await db.scalar(
        select(safunc.count()).select_from(ToolWatch).where(
            ToolWatch.owner == owner,
            ToolWatch.repo == canonical_package_name(owner, repo),
            ToolWatch.active.is_(True),
        )
    ) or 0
    stars = await _github_stars(owner, repo)
    return {
        "checks": checks,
        "unique_checkers": unique_checkers,
        "watchers": int(watchers),
        "stars": stars,
        "history": history,
    }


@router.get("/{owner}/{repo}/adoption", dependencies=[Depends(rate_limit_reads)])
async def scan_adoption(
    owner: str,
    repo: str,
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Adoption / engagement score — DISTINCT from the trust score.

    Adoption answers "do real, independent parties rely on this?"; the trust
    score answers "is it safe?". This endpoint never returns or affects the
    trust score — it is a separate score with a "rising" vs "established"
    badge. Read `adoption_score_100`; the letter `tier` field is a deprecated
    legacy field. First-party raw counts are kept internal; the published
    formula and per-axis breakdown are returned. Fail-open across every source.
    """
    try:
        from src.api.metrics_dashboard_router import bump_metric
        await bump_metric("adoption_hit")
    except Exception:
        pass
    from src.scanner.adoption import (
        build_axis_dependents,
        build_axis_downloads,
        build_axis_first_party,
        build_axis_stars,
        compute_adoption,
    )
    from src.scanner.adoption_sources import (
        fetch_ecosystems_dependents,
        fetch_npm_downloads,
        get_badge_embed_domains,
        get_graph_connections,
        get_unique_checkers,
        get_verify_pulls,
    )

    axes = []
    raw_inputs: dict = {}

    # (A) registry downloads + (B) reverse-dependents — ONLY when the npm package of
    # this name provably belongs to THIS repo (its registry repository.url points back
    # here). Without the check, github.com/anyone/react inherits the real react's
    # downloads + dependents — a false attribution AND a one-line gaming vector.
    dl = dep = None
    if await _npm_pkg_belongs_to_repo(repo, owner, repo):
        dl = await fetch_npm_downloads(repo)
        dep = await fetch_ecosystems_dependents("npmjs.org", repo)

    dep_pkgs = (dep or {}).get("dependent_packages")
    dep_repos = (dep or {}).get("dependent_repos")

    if dl:
        raw_inputs["A"] = dl
        axes.append(
            build_axis_downloads(
                total_downloads=dl.get("total"),
                series=dl.get("series"),
                dependents_for_ratio=int(dep_pkgs or 0) + int(dep_repos or 0),
            )
        )
    if dep:
        raw_inputs["B"] = dep
        axes.append(
            build_axis_dependents(
                dependent_packages=dep_pkgs,
                dependent_repos=dep_repos,
            )
        )

    # (C) social stars velocity.
    stars = await _github_stars(owner, repo)
    if stars is not None:
        raw_inputs["C"] = {"source": "github:stargazers_count", "stars": stars}
        axes.append(build_axis_stars(stars=stars))

    # (D) first-party (ours) — unique checkers, badge-embed domains, verify pulls.
    from src.models import Entity

    uniq = await get_unique_checkers(owner, repo)
    domains = 0
    entity = await db.scalar(
        select(Entity).where(
            Entity.is_active.is_(True),
            Entity.source_url.ilike(f"%github.com/{owner}/{repo}%"),
        )
    )
    if entity is not None:
        domains = await get_badge_embed_domains(str(entity.id))
    verify_pulls = await get_verify_pulls(owner, repo)
    graph_conn = await get_graph_connections(owner, repo)
    fp_axis, fp_volume = build_axis_first_party(
        unique_checkers=uniq,
        badge_embed_domains=domains,
        verify_pulls=verify_pulls,
        graph_connections=graph_conn,
    )
    if fp_axis.present:
        axes.append(fp_axis)

    # (E) MCP / agent-registry usage — from cached community signals if present.
    # (Wired via source_import fetchers; absent here unless the tool is an MCP
    # server with cached Smithery/PulseMCP data.)

    result = compute_adoption(axes, first_party_volume_factor=fp_volume)
    out = result.to_public_dict()
    out["note"] = adoption_note(out.get("insufficient_data"))
    return out


async def _surface_adoption_axes(surface: str, owner: str, repo: str):
    """(axes, headline) for a surface coordinate — the shared adoption builder used by
    the /adoption endpoint AND the catalog loop's persistence. npm/PyPI = registry
    downloads + reverse-dependents; github/openclaw (a skill IS a repo) = GitHub stars.
    MCP servers use GitHub stars when backed by a repo; a bare-endpoint MCP (repo is a
    URL) has no registry signal → absent, not fabricated."""
    from src.scanner.adoption import (
        build_axis_dependents,
        build_axis_downloads,
        build_axis_stars,
    )
    from src.scanner.adoption_sources import (
        fetch_ecosystems_dependents,
        fetch_npm_downloads,
        fetch_pypi_downloads,
    )

    s = (surface or "github").lower()
    axes: list = []
    headline: dict | None = None

    # No valid package name, nothing to count: an empty or path-shaped name (".", "/",
    # "?", "a/..") reaches the registry's bare endpoint (npm's downloads/range/last-year/
    # is every package on npm, 340 billion downloads a week), never one package's.
    if s in ("npm", "pypi", "crates", "docker", "huggingface"):
        from src.scanner.adoption_sources import valid_package_name
        name = (repo or "").strip()
        if s == "huggingface" and "/" not in name:
            name = f"{owner.strip()}/{name}"
        elif s == "docker" and "/" not in name:
            name = f"library/{name}"
        if not valid_package_name(s, name):
            return axes, headline

    if s in ("npm", "pypi"):
        pkg = repo.strip()
        dl = await (fetch_npm_downloads(pkg) if s == "npm" else fetch_pypi_downloads(pkg))
        dep = await fetch_ecosystems_dependents(
            "npmjs.org" if s == "npm" else "pypi.org", pkg,
        )
        dep_pkgs = (dep or {}).get("dependent_packages")
        dep_repos = (dep or {}).get("dependent_repos")
        if dl:
            series = dl.get("series") or []
            weekly = int(sum(series[-7:])) if series else None
            headline = {
                "count": weekly if weekly is not None else dl.get("total"),
                "unit": "downloads/wk" if weekly is not None else "downloads/yr",
            }
            axes.append(build_axis_downloads(
                total_downloads=dl.get("total"), series=series,
                dependents_for_ratio=int(dep_pkgs or 0) + int(dep_repos or 0),
            ))
        if dep:
            if headline is None and (dep_pkgs or dep_repos):
                headline = {"count": int(dep_pkgs or 0) + int(dep_repos or 0), "unit": "dependents"}
            axes.append(build_axis_dependents(
                dependent_packages=dep_pkgs, dependent_repos=dep_repos,
            ))
    elif s == "crates":
        from src.scanner.adoption_sources import fetch_crates_stats
        pkg = repo.strip()
        stats = await fetch_crates_stats(pkg)
        dep = await fetch_ecosystems_dependents("crates.io", pkg)
        dep_pkgs = (dep or {}).get("dependent_packages")
        dep_repos = (dep or {}).get("dependent_repos")
        if stats:
            recent, total = stats.get("recent_downloads"), stats.get("downloads")
            if recent:
                headline = {"count": int(recent), "unit": "downloads/90d"}
            elif total:
                headline = {"count": int(total), "unit": "downloads"}
            if total:
                axes.append(build_axis_downloads(
                    total_downloads=int(total), series=[],
                    dependents_for_ratio=int(dep_pkgs or 0) + int(dep_repos or 0),
                ))
        if dep:
            if headline is None and (dep_pkgs or dep_repos):
                headline = {"count": int(dep_pkgs or 0) + int(dep_repos or 0), "unit": "dependents"}
            axes.append(build_axis_dependents(
                dependent_packages=dep_pkgs, dependent_repos=dep_repos,
            ))
    elif s == "huggingface":
        from src.scanner.adoption_sources import fetch_hf_stats
        # repo carries the full org/model coordinate for HF.
        stats = await fetch_hf_stats(repo.strip() if "/" in repo else f"{owner}/{repo}")
        if stats:
            dloads, likes = stats.get("downloads"), stats.get("likes")
            if dloads:
                headline = {"count": int(dloads), "unit": "downloads/mo"}
                axes.append(build_axis_downloads(
                    total_downloads=int(dloads), series=[],
                    dependents_for_ratio=int(likes or 0),
                ))
            elif likes:
                headline = {"count": int(likes), "unit": "likes"}
                axes.append(build_axis_stars(stars=int(likes)))
    elif s == "docker":
        from src.scanner.adoption_sources import fetch_docker_pulls
        stats = await fetch_docker_pulls(repo.strip() if "/" in repo else f"library/{repo}")
        if stats:
            pulls, stars = stats.get("pulls"), stats.get("stars")
            if pulls:
                headline = {"count": int(pulls), "unit": "pulls"}
                axes.append(build_axis_downloads(
                    total_downloads=int(pulls), series=[],
                    dependents_for_ratio=int(stars or 0),
                ))
            elif stars:
                headline = {"count": int(stars), "unit": "stars"}
                axes.append(build_axis_stars(stars=int(stars)))
    elif s == "openclaw":
        # A skill's real adoption lives in the OpenClaw registry (installs), which is a
        # strict upgrade over the repo's stars. Fall back to stars if it's not listed.
        from src.scanner.adoption_sources import fetch_clawhub_stats
        ch = await fetch_clawhub_stats(owner.strip(), repo.strip())
        if ch and (ch.get("installs") or ch.get("downloads")):
            installs = int(ch.get("installs") or 0)
            downloads = int(ch.get("downloads") or 0)
            if installs:
                headline = {"count": installs, "unit": "installs"}
            elif downloads:
                headline = {"count": downloads, "unit": "downloads"}
            axes.append(build_axis_downloads(
                total_downloads=downloads or installs, series=[],
                dependents_for_ratio=int(ch.get("stars") or 0),
            ))
        else:
            stars = await _github_stars(owner.strip(), repo.strip())
            if stars is not None:
                headline = {"count": stars, "unit": "stars"}
                axes.append(build_axis_stars(stars=stars))
    elif s == "mcp":
        # An MCP server is usually a GitHub repo — use its stars when owner/repo
        # resolve to a github coordinate. Bare-endpoint MCPs (repo is a URL, or no
        # owner) have no registry signal → absent, not fabricated.
        r = repo.strip()
        # The check page asks with owner="mcp" and repo=<endpoint URL>; a schemeless
        # endpoint ("mcp.deepwiki.com/mcp") is still an endpoint, not a GitHub repo.
        is_endpoint = r.lower().startswith("http") or (
            owner.strip().lower() == "mcp" and "." in r.split("/", 1)[0])
        if owner.strip() and r and not is_endpoint:
            stars = await _github_stars(owner.strip(), r)
            if stars is not None:
                headline = {"count": stars, "unit": "stars"}
                axes.append(build_axis_stars(stars=stars))
            # (E) MCP-registry usage (Smithery / PulseMCP / marketplace) — a real SECOND
            # axis so MCP servers aren't scored on GitHub stars alone (the single-axis
            # 55/100 saturation). Fail-open: absent when there's no registry signal.
            try:
                from src.scanner.adoption import build_axis_mcp_registry
                from src.scanner.adoption_sources import get_mcp_registry_signals
                _mcp = await get_mcp_registry_signals(owner.strip(), r)
                if _mcp:
                    _ekeys = ("smithery_downloads", "smithery_stars", "pulsemcp_stars",
                              "tool_call_count", "marketplace_installs")
                    axes.append(build_axis_mcp_registry(
                        **{k: _mcp[k] for k in _ekeys if k in _mcp}))
            except Exception:
                logger.debug("axis-E fetch failed for mcp %s/%s", owner, r, exc_info=True)
        elif is_endpoint:
            # A bare endpoint: the official MCP registry listing that serves this exact
            # URL, and the stars of the GitHub repo that listing names. Not listed, or
            # no linked repo → no count (never a guess). See mcp_endpoint_adoption.py.
            from src.scanner.mcp_endpoint_adoption import (
                endpoint_registry_listing,
                linked_github,
            )
            listing = await endpoint_registry_listing(r)
            gh = linked_github(listing.get("repository")) if listing.get("listed") else None
            if gh:
                stars = await _github_stars(gh[0], gh[1])
                if stars is not None:
                    headline = {"count": stars, "unit": "stars (linked repo)",
                                "source": f"github.com/{gh[0]}/{gh[1]}",
                                "registry_name": listing.get("name")}
                    axes.append(build_axis_stars(stars=stars))
    elif s == "github":
        stars = await _github_stars(owner.strip(), repo.strip())
        if stars is not None:
            headline = {"count": stars, "unit": "stars"}
            axes.append(build_axis_stars(stars=stars))
    return axes, headline


class AdoptionSummary(tuple):
    """``(adoption_score_100, headline_count, unit)``, unpacked as a plain 3-tuple by
    every caller, with ``insufficient`` riding along: True when too few usage signals
    back the score (the API's ``insufficient_data``). Read it with
    :func:`adoption_insufficient`, which also takes a plain tuple (False)."""

    insufficient: bool = False

    def __new__(cls, *items: object, insufficient: bool = False) -> AdoptionSummary:
        obj = super().__new__(cls, items)
        obj.insufficient = bool(insufficient)
        return obj


def adoption_insufficient(summary: object) -> bool:
    """The ``insufficient`` flag of a :class:`AdoptionSummary`; False for anything else."""
    return bool(getattr(summary, "insufficient", False))


def adoption_note(insufficient: object) -> str | None:
    """The public API's plain ``note`` on an adoption answer: one sentence when there
    isn't enough usage data yet (``src/adoption_display.py``), else None."""
    from src.adoption_display import THIN_DATA_SENTENCE
    return THIN_DATA_SENTENCE if insufficient else None


async def surface_adoption_summary(
    surface: str, owner: str, repo: str,
) -> tuple[int | None, int | None, str | None]:
    """(adoption_score_100, headline_count, unit) for community_scans persistence, as an
    :class:`AdoptionSummary` (its ``insufficient`` flag says when too few usage signals
    back the score). Fail-open → (None, None, None) so a fetch hiccup never blocks a
    catalog re-scan."""
    try:
        from src.scanner.adoption import compute_adoption

        axes, headline = await _surface_adoption_axes(surface, owner, repo)
        if not axes and not headline:
            return AdoptionSummary(None, None, None)
        pub = compute_adoption(axes).to_public_dict()
        return AdoptionSummary(
            pub.get("adoption_score_100"),
            (headline or {}).get("count"),
            (headline or {}).get("unit"),
            insufficient=bool(pub.get("insufficient_data")),
        )
    except Exception:
        return AdoptionSummary(None, None, None)


@router.get("/adoption", dependencies=[Depends(rate_limit_reads)])
async def scan_adoption_surface(
    surface: str = "github",
    owner: str = "",
    repo: str = "",
) -> dict:
    """Surface-aware adoption — 'do real, independent parties rely on this?' — for the
    non-GitHub surfaces the repo `/adoption` endpoint can't serve. Returns the published
    axis breakdown plus a `headline` {count, unit} for the adoption ring."""
    from src.scanner.adoption import compute_adoption

    try:
        from src.api.metrics_dashboard_router import bump_metric
        await bump_metric("adoption_hit")
    except Exception:
        pass
    axes, headline = await _surface_adoption_axes(surface, owner, repo)
    out = compute_adoption(axes).to_public_dict()
    out["headline"] = headline
    out["note"] = adoption_note(out.get("insufficient_data"))
    return out


# The clients a one-click install deeplink opens. Each has its own counter, and each
# also bumps "install_click" so the total keeps its meaning across the change.
INSTALL_CLIENTS = ("cursor", "vscode", "goose")

_BEACON_EVENTS = {
    "install_click", *(f"install_{c}" for c in INSTALL_CLIENTS),
    "install_copy", "badge_copy",
}


@router.post("/beacon/{event}")
async def metric_beacon(event: str) -> dict:
    """Lightweight client-side event counter for the admin dashboard — install-button
    clicks, badge copies. Allowlisted event names only; fire-and-forget, best-effort."""
    if event in _BEACON_EVENTS:
        try:
            from src.api.metrics_dashboard_router import bump_metric
            await bump_metric(event)
            if event.removeprefix("install_") in INSTALL_CLIENTS:
                await bump_metric("install_click")
        except Exception:
            pass
    return {"ok": True}


def _render_og_svg(
    owner: str,
    repo: str,
    grade: str,
    score: int,
    critical: int,
    high: int,
    medium: int,
    verdict: str,
    decision: str | None = None,
) -> str:
    """Render a 1200x630 SVG Open Graph preview card.

    Clean single-ring "attestation trust" card. Adoption/usage counts are not
    in scope for this function's inputs, so a single centered score ring is
    rendered (twin-ring layout is reserved for callers that have adoption data).
    """
    from src.api.badge_style import trust_color, trust_word
    _ = grade  # legacy param — the card now leads with the 0-100 number, not a letter
    scored = score is not None and score > 0 and verdict != "Not Yet Scanned"
    color = trust_color(int(score)) if scored else "#6b7280"
    tier = trust_word(int(score)) if scored else "Not scanned"
    # The headline (``verdict``) is coloured by the three-phrase decision.
    vcolor = _decision_for(decision).color if (scored and decision) else "#CBD5E1"

    # Escape XML entities in repo name (matches existing badge escaping)
    display_name = f"{owner}/{repo}".replace("&", "&amp;").replace("<", "&lt;")

    # Ring geometry
    circ = 2 * math.pi * 100
    dash = max(0.0, min(score, 100)) / 100 * circ

    svg_open = (
        '<svg xmlns="http://www.w3.org/2000/svg" '
        'width="1200" height="630" viewBox="0 0 1200 630">'
    )
    return f'''{svg_open}
  <defs>
    <radialGradient id="glow" cx="0.5" cy="0" r="1">
      <stop offset="0%" stop-color="{color}" stop-opacity="0.16"/>
      <stop offset="100%" stop-color="{color}" stop-opacity="0"/>
    </radialGradient>
    <linearGradient id="brand" x1="0" y1="0" x2="1" y2="1">
      <stop stop-color="#2DD4BF"/>
      <stop offset="1" stop-color="#E879F9"/>
    </linearGradient>
  </defs>

  <!-- Background -->
  <rect width="1200" height="630" fill="#0B1220"/>
  <!-- Subtle radial glow at top -->
  <rect width="1200" height="360" fill="url(#glow)"/>

  <!-- Brand lockup (top-left) -->
  <g transform="translate(70,66)">
    <circle cx="20" cy="20" r="18" fill="none" stroke="url(#brand)" stroke-width="3.4"/>
    <path d="M12 21l6 6 12-13" fill="none" stroke="url(#brand)" stroke-width="4"
          stroke-linecap="round" stroke-linejoin="round"/>
    <text x="52" y="30" fill="#F8FAFC" font-family="system-ui,-apple-system,sans-serif"
          font-size="30" font-weight="700" letter-spacing="-0.5">AgentAvow</text>
  </g>

  <!-- Repo name (top-right) -->
  <text x="1130" y="88" text-anchor="end" fill="#94A3B8"
        font-family="monospace" font-size="24">{display_name}</text>

  <!-- Verdict / tier (centered) -->
  <text x="600" y="176" text-anchor="middle" fill="{vcolor}"
        font-family="system-ui,-apple-system,sans-serif"
        font-size="34" font-weight="800">{verdict}</text>

  <!-- Attestation trust ring (centered) -->
  <g transform="translate(600,360)">
    <circle cx="0" cy="0" r="100" fill="none" stroke="#1b2b2b" stroke-width="20"/>
    <circle cx="0" cy="0" r="100" fill="none" stroke="{color}" stroke-width="20"
            stroke-linecap="round" stroke-dasharray="{dash:.2f} {circ:.2f}"
            transform="rotate(-90)"/>
    <text x="0" y="6" text-anchor="middle" fill="{color}"
          font-family="system-ui,-apple-system,sans-serif"
          font-size="68" font-weight="800">{score}</text>
    <text x="0" y="40" text-anchor="middle" fill="#94A3B8"
          font-family="monospace" font-size="22">/100 &#183; {tier}</text>
  </g>

  <!-- Ring label -->
  <text x="600" y="500" text-anchor="middle" fill="{color}"
        font-family="monospace" font-size="18">TRUST SCORE</text>
  <text x="600" y="528" text-anchor="middle" fill="#94A3B8"
        font-family="system-ui,-apple-system,sans-serif"
        font-size="18">signed &#183; verifiable now</text>

  <!-- Footer -->
  <text x="600" y="596" text-anchor="middle" fill="#64748B"
        font-family="monospace"
        font-size="18">Signed &#183; Ed25519 &#183; verify offline at agentavow.com</text>
</svg>'''


@router.get(
    "/{owner}/{repo}/og-image",
    dependencies=[Depends(rate_limit_reads)],
    response_class=Response,
)
async def scan_og_image(
    owner: str,
    repo: str,
    db: AsyncSession = Depends(get_db),
) -> Response:
    """Return a 1200x630 SVG Open Graph preview card for social sharing.

    Shows the answer (Safe to connect / Review before you connect / Do not connect),
    the trust score and the findings summary. Used as the ``og:image`` in
    ``/check/:owner/:repo`` pages so that links shared on Twitter, Slack, Discord, and
    iMessage render a rich preview card.
    """
    full_name = f"{owner}/{repo}"

    # Check if this repo is imported as an AgentGraph entity
    entity_trust = await _get_entity_trust(full_name, db)

    # Determine score source: composite trust vs security scan
    critical = 0
    high = 0
    medium = 0
    scan_data: dict | None = None  # the scan the three-phrase decision is read from
    if (
        entity_trust
        and entity_trust.get("imported")
        and entity_trust.get("composite_score") is not None
    ):
        score = entity_trust["composite_score"]
        grade = entity_trust["grade"]
    else:
        # The repo's own scan, also for a skill collection (same as page/badge/card).
        cached = await _get_cached(owner, repo)
        if cached:
            score = cached["trust_score"]
            grade = cached.get("grade") or _display_grade(
                score, _certified_mark(cached),
                (cached.get("findings") or {}).get("critical") or 0)
            findings = cached.get("findings", {})
            critical = findings.get("critical", 0)
            high = findings.get("high", 0)
            medium = findings.get("medium", 0)
            scan_data = cached
        else:
            # No scan data — return a generic "not scanned" card
            score = 0
            grade = "?"
            critical = 0
            high = 0
            medium = 0

    # The three-phrase headline (src.scanner.verdict.decide), with " · Certified" when
    # the tool carries the mark; the score + tier ride underneath as evidence.
    _decision = _badge_decision(scan_data, score) if grade != "?" else None
    _cert = bool(scan_data) and await _mark_for_cached(scan_data, (owner, repo))
    # A skill collection whose answer is worse than the repo's leads (option A).
    lead = await skill_lead_over(owner, repo, _decision)
    if lead is not None:
        score, _decision, _cert = lead["trust_score"], lead["decision"], False
        critical, high, medium = lead["critical"], lead["high"], lead["medium"]
        grade = _display_grade(score, False, critical)
    verdict = (_decision_for(_decision).phrase + (" · Certified" if _cert else "")
               if _decision else "Not yet scanned")

    # Prefer a real PNG card (SVG og:image is not rendered by Twitter/Facebook). A
    # cached scan carries the tool's description; fall back to the SVG on any failure.
    subtitle = ""
    _cached = await _get_cached(owner, repo)
    if _cached:
        subtitle = (_cached.get("tool_description") or "").strip()
    if not subtitle:
        subtitle = verdict
    a_known, a_pct, a_count, a_unit = False, None, None, None
    if grade != "?":
        try:
            # The same multi-axis level the badges and card.svg show (_card_adoption),
            # so the preview never reads "Established" where the badge reads "Rising".
            _surf, a_pct, a_count, a_unit = await _card_adoption(owner, repo, db)
            a_known = True
        except Exception:  # noqa: BLE001 — adoption is optional on the card
            a_known = False
    try:
        from src.api.og_image import render_og_png
        png = render_og_png(
            title=full_name, grade=grade,
            score=int(score) if score is not None else None, subtitle=subtitle,
            decision=_decision, certified=_cert,
            adoption=a_count, adoption_unit=a_unit, adoption_pct=a_pct,
            adoption_known=a_known,
        )
        return Response(
            content=png, media_type="image/png",
            headers={"Cache-Control": "public, max-age=3600, s-maxage=86400",
                     "Access-Control-Allow-Origin": "*"},
        )
    except Exception:
        logger.warning("og PNG render failed for %s — SVG fallback", full_name, exc_info=True)

    svg = _render_og_svg(
        owner=owner, repo=repo, grade=grade, score=score,
        critical=critical, high=high, medium=medium, verdict=verdict,
        decision=_decision,
    )
    return Response(
        content=svg,
        media_type="image/svg+xml",
        headers={
            "Cache-Control": "public, max-age=3600, s-maxage=86400",
            "Access-Control-Allow-Origin": "*",
        },
    )
