"""Connector Preflight + registry-snippet endpoints — the developer app-store surface.

* ``GET /public/preflight/{owner}/{repo}`` — repo readiness for the app stores (with the
  Claude plugin-directory checks when the repo holds a plugin; ``?plugin=<folder>`` picks
  one in a multi-plugin repo).
* ``GET /public/preflight/mcp?endpoint=`` — live MCP server readiness.
* ``GET /public/preflight/rules`` — the date the rules were last checked, their sources,
  and the manual checklist for what a URL or repo can't show.
* ``GET /public/registry-snippet/{owner}/{repo}`` — the signed-score ``_meta`` block
  a developer pastes into their ``server.json`` so the score travels into the MCP
  registry record itself (portable, offline-recomputable).

All reuse the existing scan pipeline + public-scan attestation; the gate logic lives
in ``src.preflight.gates`` (pure).
"""
from __future__ import annotations

import asyncio
import hashlib
import logging
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from src import cache
from src.api.rate_limit import rate_limit_reads, rate_limit_scans
from src.database import get_db
from src.preflight.gates import evaluate_gates
from src.preflight.rules import RULES_CHECKED, rules_payload

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/public", tags=["preflight"])

_TTL = 3600
JWKS_URL = "https://agentgraph.co/.well-known/jwks.json"
KID = "agentgraph-security-v1"
ISSUER = "did:web:agentgraph.co"
SCHEMA = "https://schema.agentgraph.co/attestation/security/v1"
_META_KEY = "io.modelcontextprotocol.registry/publisher-provided"


class Gate(BaseModel):
    id: str
    label: str
    status: str          # pass | fail | warn | unknown | na
    severity: str        # blocker | hold | warning
    detail: str
    stores: list[str]
    # documented (store docs) | observed (Claude directory, not yet documented) |
    # agentavow (our own signal; never decides directory_ready)
    basis: str = "documented"
    sources: list[dict] = []
    group: str = "connector"  # connector | plugin | safety


class PreflightResponse(BaseModel):
    target: str
    surface: str         # mcp | repo
    directory_ready: bool
    headline: str
    # The three-phrase decision (src.scanner.verdict.decide): what to do with the tool.
    # ``headline`` above is the directory-readiness summary of the gates.
    decision: str = "review"
    decision_final: bool = True
    decision_reason: str = ""
    # The answer to gate on (unsigned, additive): the worse of ``decision`` (the repo's
    # own, which ``signed`` covers) and its skill collection's (PR #560). Equal to
    # ``decision`` when the repo is not a graded skill collection.
    effective_decision: str | None = None
    effective_reason: str | None = None
    # None when a live server needs sign-in before it lists tools (``scanned`` False).
    trust_score: int | None
    trust_tier: str
    grade: str
    certified: bool
    gates: list[Gate]
    summary: dict
    signed: dict         # {jws, kid, jwks_url, report_url}; {} when not scanned
    cached: bool
    scanned_at: str
    scanned: bool = True
    rules_checked: str = RULES_CHECKED
    plugin_folder: str | None = None
    plugin_folders: list[str] = []


async def _cache_get(key: str) -> dict | None:
    try:
        return await cache.get(key)
    except Exception:
        return None


async def _cache_set(key: str, value: dict) -> None:
    try:
        await cache.set(key, value, ttl=_TTL)
    except Exception:
        pass


def _sign(subject_full: str, data: dict) -> str:
    from src.api.public_scan_router import _build_scan_payload
    from src.signing import canonicalize_jcs_strict as canonicalize
    from src.signing import create_jws

    # The signed decision is decide(data), the same call that fills the response's
    # plaintext ``decision`` (see ``preflight`` below).
    return create_jws(canonicalize(
        _build_scan_payload(subject_full, data, behavioral=data.get("behavioral"))))


def _report_url(surface: str, target: str) -> str:
    if surface == "mcp":
        return "https://agentavow.com/check/mcp"
    return f"https://agentavow.com/check/{target}"


def _build_unscanned(target: str, auth: dict | None, cached: bool) -> PreflightResponse:
    """A live server that needs sign-in before tools/list: only the auth checks run."""
    report = evaluate_gates(None, surface="mcp", auth=auth, scanned=False)
    return PreflightResponse(
        target=target, surface="mcp", directory_ready=report["directory_ready"],
        headline=report["headline"], decision="review", decision_final=False,
        decision_reason="sign-in required before the tools can be read",
        trust_score=None, trust_tier="", grade="", certified=False,
        gates=[Gate(**g) for g in report["gates"]], summary=report["summary"],
        signed={}, cached=cached, scanned_at="", scanned=False,
    )


def _build_preflight(
    target: str, surface: str, data: dict, auth: dict | None, cached: bool,
    plugin: dict | None = None,
    mark: bool | None = None,
    skill_line: dict | None = None,
) -> PreflightResponse:
    report = evaluate_gates(data, surface=surface, auth=auth, plugin=plugin)
    subject_full = f"mcp:{target}" if surface == "mcp" else target
    jws = _sign(subject_full, data)
    from src.api.public_scan_router import effective_of
    from src.scanner.verdict import certified_mark, decide
    dec = decide(data)
    eff, eff_reason = effective_of(dec.decision, dec.reason, skill_line)
    return PreflightResponse(
        target=target,
        surface=surface,
        directory_ready=report["directory_ready"],
        headline=report["headline"],
        decision=dec.decision,
        decision_final=dec.final,
        decision_reason=dec.reason,
        effective_decision=eff,
        effective_reason=eff_reason,
        trust_score=int(data.get("trust_score") or 0),
        trust_tier=str(data.get("trust_tier") or ""),
        grade=str(data.get("grade") or ""),
        # The Certified MARK (display rule), not the raw provenance gate. ``mark`` is the
        # result page's own mark (sandbox state folded in) when the caller knows it.
        # Never beside a worse skill answer: the mark belongs to the leading subject.
        certified=certified_mark(data, dec) and (mark is None or mark) and eff == dec.decision,
        gates=[Gate(**g) for g in report["gates"]],
        summary=report["summary"],
        signed={
            "jws": jws,
            "kid": KID,
            "jwks_url": JWKS_URL,
            "report_url": _report_url(surface, target),
        },
        cached=cached,
        scanned_at=str(data.get("scanned_at") or ""),
        plugin_folder=(plugin or {}).get("folder"),
        plugin_folders=list((plugin or {}).get("folders") or []),
    )


@router.get("/preflight/rules", dependencies=[Depends(rate_limit_reads)])
async def preflight_rules() -> dict:
    """When the review rules were last checked, their sources, and the manual checklist
    for the rules a URL, repo or manifest can't show."""
    return rules_payload()


@router.get(
    "/preflight/mcp",
    response_model=PreflightResponse,
    dependencies=[Depends(rate_limit_reads), Depends(rate_limit_scans)],
)
async def preflight_mcp(
    endpoint: str = Query(..., description="The MCP server's Streamable-HTTP URL"),
    request: Request = None,
    force: bool = Query(False, description="Bypass cache and force a fresh scan"),
) -> PreflightResponse:
    """Check a LIVE MCP server against the Anthropic + OpenAI submission gates."""
    from src.api.public_scan_router import _scan_result_to_dict
    from src.ssrf import CredentialedURLError, mcp_endpoint_identity, validate_url_https

    try:
        url = mcp_endpoint_identity(validate_url_https(endpoint, field_name="endpoint"))
    except CredentialedURLError:
        raise HTTPException(400, "endpoint path looks like a credential; remove it and retry")
    except Exception:
        raise HTTPException(400, "endpoint must be a valid https:// URL")

    key = "preflight:mcp:" + hashlib.sha256(url.encode()).hexdigest()[:22]
    if not force:
        cached = await _cache_get(key)
        if cached and cached.get("signin"):
            return _build_unscanned(url, cached.get("auth"), cached=True)
        if cached:
            return _build_preflight(url, "mcp", cached["data"], cached.get("auth"), cached=True)

    if request is not None:
        from src.api.rate_limit import enforce_fresh_scan_limit
        await enforce_fresh_scan_limit(request)

    from src.preflight.auth_probe import probe_mcp_auth
    from src.scanner.scan import MCP_SIGNIN_REQUIRED_ERROR, scan_mcp

    try:
        result = await asyncio.wait_for(scan_mcp(url), timeout=45)
    except asyncio.TimeoutError:
        raise HTTPException(503, "MCP handshake timed out — please retry shortly.",
                            headers={"Retry-After": "20"})
    if result.error == MCP_SIGNIN_REQUIRED_ERROR:
        # Most store connectors use OAuth: their sign-in is what review checks first,
        # so report it instead of failing the whole preflight.
        auth = await probe_mcp_auth(url)
        await _cache_set(key, {"signin": True, "auth": auth})
        return _build_unscanned(url, auth, cached=False)
    if result.error:
        raise HTTPException(422, f"Scan error: {result.error}")

    data = _scan_result_to_dict(result)
    auth = await probe_mcp_auth(url)
    await _cache_set(key, {"data": data, "auth": auth})
    return _build_preflight(url, "mcp", data, auth, cached=False)


@router.get(
    "/preflight/{owner}/{repo}",
    response_model=PreflightResponse,
    dependencies=[Depends(rate_limit_reads), Depends(rate_limit_scans)],
)
async def preflight_repo(
    owner: str,
    repo: str,
    request: Request = None,
    force: bool = Query(False, description="Bypass cache and force a fresh scan"),
    plugin: str | None = Query(None, max_length=200,
                               description="Plugin folder in a multi-plugin repo"),
) -> PreflightResponse:
    """Check a GitHub repo (an MCP server, agent tool or Claude plugin) against the
    submission gates."""
    from src.api.public_scan_router import _scan_result_to_dict

    if not owner.replace("-", "").replace("_", "").replace(".", "").isalnum() or \
       not repo.replace("-", "").replace("_", "").replace(".", "").isalnum():
        raise HTTPException(400, "Invalid owner/repo")
    full = f"{owner}/{repo}"
    plugin = _plugin_folder(plugin)

    key = f"preflight:repo:{full}"
    pkey = f"preflight:plugin:{full}:{plugin or ''}"
    from src.github_auth import get_github_token

    if not force:
        cached = await _cache_get(key)
        if cached:
            cached_plugin = await _cache_get(pkey)
            if cached_plugin is None:
                cached_plugin = await _plugin_report(
                    owner, repo, await get_github_token(), plugin, pkey)
            return _build_preflight(full, "repo", cached["data"], None, cached=True,
                                    plugin=cached_plugin,
                                    mark=await _repo_page_mark(cached["data"], owner, repo),
                                    skill_line=await _skill_line(owner, repo))

    if request is not None:
        from src.api.rate_limit import enforce_fresh_scan_limit
        await enforce_fresh_scan_limit(request)

    from src.scanner.scan import scan_repo

    token = await get_github_token()
    try:
        result = await asyncio.wait_for(scan_repo(full_name=full, token=token), timeout=90)
    except asyncio.TimeoutError:
        raise HTTPException(503, "Scan timed out — please retry shortly.",
                            headers={"Retry-After": "20"})
    if getattr(result, "error", None):
        raise HTTPException(422, f"Scan error: {result.error}")

    data = _scan_result_to_dict(result)
    await _cache_set(key, {"data": data})
    plugin_report = await _plugin_report(owner, repo, token, plugin, pkey)
    return _build_preflight(full, "repo", data, None, cached=False, plugin=plugin_report,
                            mark=await _repo_page_mark(data, owner, repo),
                            skill_line=await _skill_line(owner, repo))


async def _skill_line(owner: str, repo: str) -> dict | None:
    """The repo's cached skill-collection line (cache-only), or None."""
    try:
        from src.api.public_scan_router import skill_collection_line
        return await skill_collection_line(owner, repo)
    except Exception:  # noqa: BLE001 — the repo's own answer stands
        return None


async def _repo_page_mark(data: dict, owner: str, repo: str) -> bool:
    """The Certified mark the repo's result page shows: its cached sandbox run folded
    in, so a run still pending, or one that never started the tool, shows no mark.
    Cache-only (never starts a run); False on any error (fail closed)."""
    try:
        from src.api.public_scan_router import _mark_for_cached
        return bool(await _mark_for_cached(data, (owner, repo)))
    except Exception:  # noqa: BLE001 — an unknown sandbox state never earns the mark
        return False


async def _plugin_report(owner: str, repo: str, token: str | None, plugin: str | None,
                         pkey: str) -> dict:
    """The Claude plugin-directory checks for a repo (cached when they ran)."""
    from src.preflight.plugin_check import check_plugin_repo

    try:
        report = await asyncio.wait_for(
            check_plugin_repo(owner, repo, token, plugin), timeout=30)
    except asyncio.TimeoutError:
        report = {"found": None, "folder": None, "folders": [], "gates": []}
    if report.get("found") is not None:
        await _cache_set(pkey, report)
    return report


def _plugin_folder(raw: str | None) -> str | None:
    """A plugin folder path from the query, or None. Letters, digits, dots, hyphens and
    underscores per segment (the directory's own rule), no ``..``."""
    folder = (raw or "").strip().strip("/")
    if not folder:
        return None
    parts = folder.split("/")
    if any(p in ("", ".", "..") or not p.replace("-", "").replace("_", "").replace(
            ".", "").isalnum() or not p.isascii() for p in parts):
        raise HTTPException(400, "Invalid plugin folder")
    return folder


def _registry_meta(subject_id: str, subject_full: str, data: dict) -> dict:
    """Build the compact ``_meta`` publisher-provided trust block (§ server.json).

    Shaped as a W3C Verifiable Credential (VC Data Model v2 context + type) so it rides
    the same DID/VC standard the identity-registry players use — the safety SCORE none of
    them issue, carried in the credential format they already consume. The Ed25519 JWS in
    ``proof`` is offline-verifiable against our JWKS; the score is recomputable from the
    findings. Only the SAFETY score is signed here — adoption is not a credentialed claim.
    """
    jws = _sign(subject_full, data)
    trust = {
        "@context": [
            "https://www.w3.org/ns/credentials/v2",
            "https://agentgraph.co/ns/trust/v1",
        ],
        "type": ["VerifiableCredential", "TrustScoreCredential"],
        "issuer": ISSUER,
        "credentialSubject": {
            "id": subject_id,
            "trustScore": int(data.get("trust_score") or 0),
            "trustTier": str(data.get("trust_tier") or ""),
            "grade": str(data.get("grade") or ""),
            "certified": bool((data.get("certified") or {}).get("eligible")),
        },
        "proof": {
            "type": "JsonWebSignature2020",
            "verificationMethod": f"{ISSUER}#{KID}",
            "jwks": JWKS_URL,
            "jws": jws,
        },
        "schema": SCHEMA,
        "report": _report_url("repo" if subject_id.startswith("github:") else "mcp",
                              subject_full.replace("mcp:", "")),
    }
    return {"_meta": {_META_KEY: {"com.agentavow/trust": trust}}}


@router.get(
    "/registry-snippet/{owner}/{repo}",
    dependencies=[Depends(rate_limit_reads)],
)
async def registry_snippet(owner: str, repo: str):
    """Return the signed ``server.json`` ``_meta`` block to paste into an MCP registry
    record, so the AgentAvow score travels with the connector (offline-recomputable)."""
    import json

    from src.api.public_scan_router import _scan_result_to_dict
    from src.github_auth import get_github_token
    from src.scanner.scan import scan_repo

    full = f"{owner}/{repo}"
    key = f"preflight:repo:{full}"
    cached = await _cache_get(key)
    if cached:
        data = cached["data"]
    else:
        try:
            token = await get_github_token()
            result = await asyncio.wait_for(scan_repo(full_name=full, token=token), timeout=90)
        except asyncio.TimeoutError:
            raise HTTPException(503, "Scan timed out — please retry shortly.")
        if getattr(result, "error", None):
            raise HTTPException(422, f"Scan error: {result.error}")
        data = _scan_result_to_dict(result)
        await _cache_set(key, {"data": data})

    meta = _registry_meta(f"github:{full}", full, data)
    from src.api.public_scan_router import effective_of
    from src.scanner.verdict import decide
    dec = decide(data)
    eff, eff_reason = effective_of(dec.decision, dec.reason, await _skill_line(owner, repo))
    return {
        "server_json_meta": meta,
        # The answer to gate on (unsigned): the worse of the repo's own and its skill
        # collection's (PR #560).
        "effective_decision": eff,
        "effective_reason": eff_reason,
        # Whether to show the Certified mark beside the effective answer (unsigned):
        # never when a worse skill answer leads. ``credentialSubject.certified`` above
        # mirrors the signed eligibility of the repo's own scan and is left as is.
        "certified_shown": bool((data.get("certified") or {}).get("eligible"))
        and eff == dec.decision,
        "snippet": json.dumps(meta, indent=2),
        "note": "Merge this _meta block into your server.json. The attestation JWS is "
                "self-verifying: recompute the score offline and check the EdDSA signature "
                f"against {JWKS_URL}.",
    }


# ── Recompute-on-release drift feed ──────────────────────────────────────────
DRIFT_SCHEMA = "https://schema.agentgraph.co/attestation/drift/v1"


def _tool_changes(older: object | None, newer: object) -> dict | None:
    """Which tools were added, removed or changed between two history points (newest
    first, so `older` is the next row). None when either point predates per-tool digests
    or nothing changed."""
    old_d = getattr(older, "tool_digests", None) if older is not None else None
    new_d = getattr(newer, "tool_digests", None)
    if not isinstance(old_d, dict) or not isinstance(new_d, dict):
        return None
    added = sorted(new_d.keys() - old_d.keys())
    removed = sorted(old_d.keys() - new_d.keys())
    changed = sorted(k for k in old_d.keys() & new_d.keys() if old_d[k] != new_d[k])
    if not (added or removed or changed):
        return None
    return {"added": added, "removed": removed, "changed": changed}


async def _drift_payload(full_name: str, subject_id: str, db: AsyncSession,
                         quiet: bool = False) -> dict:
    from src.models import ScanHistory
    from src.signing import canonicalize_jcs_strict as canonicalize
    from src.signing import create_jws

    rows = (await db.execute(
        select(ScanHistory)
        .where(ScanHistory.full_name == full_name)
        .order_by(desc(ScanHistory.scanned_at))
        .limit(50)
    )).scalars().all()
    if not rows and quiet:
        # The site's own report pages ask with ?quiet=1: "no history yet" is a normal
        # state there, not an error worth a red line in the console.
        return {"subject": subject_id, "full_name": full_name, "history": [],
                "summary": {"points": 0, "drift_events": 0}}
    if not rows:
        raise HTTPException(404, "No scan history yet for this tool — scan it first, "
                                 "then re-scan on your next release to build the feed.")

    points = [{
        "scanned_at": r.scanned_at.isoformat() if r.scanned_at else None,
        "trust_score": r.trust_score,
        "grade": r.grade,
        "certified": r.certified,
        "critical": r.critical,
        "high": r.high,
        "score_delta": r.score_delta,
        "manifest_drift": r.manifest_drift,
        # Unsigned detail for the report page (the signed payload below is unchanged).
        "tool_manifest_digest": r.tool_manifest_digest,
        "tool_changes": _tool_changes(rows[i + 1] if i + 1 < len(rows) else None, r),
    } for i, r in enumerate(rows)]
    latest = rows[0]
    drift_events = sum(1 for r in rows if r.manifest_drift or (r.score_delta or 0) != 0)

    now = datetime.now(timezone.utc).isoformat()
    signed_payload = {
        "@context": DRIFT_SCHEMA,
        "type": "ScoreDriftAttestation",
        "issuer": {"id": ISSUER, "name": "AgentAvow"},
        "subject": {"id": subject_id, "fullName": full_name},
        "issuedAt": now,
        "latest": {
            "trustScore": latest.trust_score,
            "certified": latest.certified,
            "toolManifestDigest": latest.tool_manifest_digest,
            "scannedAt": latest.scanned_at.isoformat() if latest.scanned_at else None,
        },
        "history": [{
            "scannedAt": p["scanned_at"], "trustScore": p["trust_score"],
            "scoreDelta": p["score_delta"], "manifestDrift": p["manifest_drift"],
        } for p in points],
    }
    jws = create_jws(canonicalize(signed_payload))
    return {
        "subject": subject_id,
        "full_name": full_name,
        "current_score": latest.trust_score,
        # History points are the static scan's score; a report page can differ by the
        # sandbox adjustment (behavioral_score_effect), which isn't recorded here.
        "score_basis": "static scan, before any sandbox adjustment",
        "certified": latest.certified,
        "summary": {
            "points": len(points),
            "drift_events": drift_events,
            "first_seen": points[-1]["scanned_at"],
            "last_change": points[0]["scanned_at"],
        },
        "history": points,
        "signed": {"jws": jws, "kid": KID, "jwks_url": JWKS_URL},
    }


@router.get("/drift/pkg/{surface}/{name:path}", dependencies=[Depends(rate_limit_reads)])
async def drift_pkg(surface: str, name: str, quiet: bool = Query(False),
                    db: AsyncSession = Depends(get_db)):
    """Signed score/definition drift timeline for a package (npm/pypi/crates/…).
    ``quiet=1`` answers 200 with an empty history instead of 404 when there is none."""
    surface = surface.lower()
    # History is stored under the PEP 503 name for PyPI (one timeline per project); the
    # signed subject stays the name as asked.
    from src.package_names import canonical_package_name
    full_name = f"{surface}:{canonical_package_name(surface, name)}"
    return await _drift_payload(full_name, f"{surface}:{name}", db, quiet=quiet)


@router.get("/drift/mcp", dependencies=[Depends(rate_limit_reads)])
async def drift_mcp(endpoint: str = Query(...), quiet: bool = Query(False),
                    db: AsyncSession = Depends(get_db)):
    """Signed score/tool-definition drift timeline for a live MCP endpoint."""
    from src.api.public_scan_router import _mcp_identity

    url, _key = _mcp_identity(endpoint)
    return await _drift_payload(f"mcp:{url}", f"mcp:{url}", db, quiet=quiet)


@router.get("/drift/{owner}/{repo}", dependencies=[Depends(rate_limit_reads)])
async def drift_repo(owner: str, repo: str, quiet: bool = Query(False),
                     db: AsyncSession = Depends(get_db)):
    """Signed score/definition drift timeline for a GitHub repo — the recompute-on-
    release feed: every version bump that moved the score or drifted the signed
    tool definition, offline-recomputable against our JWKS."""
    full_name = f"{owner}/{repo}"
    return await _drift_payload(full_name, f"github:{full_name}", db, quiet=quiet)
