"""The scan decision is part of the signed attestation (ADR 0008).

The signed ``scan`` block carries ``decision``, ``decisionLabel``, ``decisionFinal``,
``decisionReason``, ``verdict``, ``targetId`` and ``issuedAt``, equal to the plaintext
response fields, so a client verifies the decision itself offline against the JWKS.
Pure unit tests: no database, no network.
"""
from __future__ import annotations

import base64
import json

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src import signing
from src.api.jwks_router import router as jwks_router
from src.api.public_scan_router import (
    _build_scan_payload,
    _package_response,
    _scan_target_id,
)
from src.config import settings

NEW_MEMBERS = {"decision", "decisionLabel", "decisionFinal", "decisionReason",
               "verdict", "targetId", "issuedAt"}
OLD_MEMBERS = {"trustScore", "trustTier", "result", "findings", "positiveSignals",
               "filesScanned", "filesTotal", "sampled", "primaryLanguage",
               "categoryScores", "toolManifestDigest", "toolDigests"}


@pytest.fixture(autouse=True)
def _platform_key(monkeypatch):
    monkeypatch.setattr(signing, "_private_key", Ed25519PrivateKey.generate())
    monkeypatch.setattr(signing, "_catalog_key", None)
    monkeypatch.setattr(signing, "_trust_v2_key", None)
    monkeypatch.setattr(settings, "catalog_signing_key_p256", None)
    monkeypatch.setattr(settings, "trust_v2_signing_key_ed25519", None)
    yield
    monkeypatch.setattr(signing, "_catalog_key", None)
    monkeypatch.setattr(signing, "_trust_v2_key", None)


def _data(score=92, items=(), high=0, **extra):
    return {
        "trust_score": score, "grade": "A", "trust_tier": "trusted",
        "recommended_limits": {"requests_per_minute": 60, "max_tokens_per_call": 8192,
                               "require_user_confirmation": False},
        "scan_result": "clean",
        "findings": {"critical": 0, "high": high, "medium": 0, "total": len(items),
                     "categories": {}, "suppressed_lines": 0, "items": list(items)},
        "metadata": {"files_scanned": 120, "files_total": 120, "sampled": False,
                     "primary_language": "Python", "has_readme": True,
                     "has_license": True, "has_tests": True, "is_mcp_server": False},
        "positive_signals": [], "scanned_at": "2026-10-07T00:00:00+00:00",
        "tool_manifest_digest": "sha256:" + "0" * 64,
        "tool_digests": {"tool.json": "sha256:" + "1" * 64},
        **extra,
    }


LEAK = {"ran": True, "canary_exfil": [{"host": "x"}], "findings": []}


def _b64d(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _jwks_key(kid: str) -> Ed25519PublicKey:
    app = FastAPI()
    app.include_router(jwks_router)
    jwks = TestClient(app).get("/.well-known/jwks.json").json()
    jwk = next(k for k in jwks["keys"] if k["kid"] == kid)
    return Ed25519PublicKey.from_public_bytes(_b64d(jwk["x"]))


def _verify(jws: str) -> dict:
    """Verify a compact JWS against the served JWKS; return its payload."""
    header_b64, payload_b64, sig_b64 = jws.split(".")
    header = json.loads(_b64d(header_b64))
    assert header["alg"] == "EdDSA"
    _jwks_key(header["kid"]).verify(_b64d(sig_b64), f"{header_b64}.{payload_b64}".encode())
    return json.loads(_b64d(payload_b64))


def _sign(repo: str, data: dict, behavioral: dict | None = None) -> str:
    return signing.create_jws(signing.canonicalize(
        _build_scan_payload(repo, data, behavioral=behavioral)))


def test_decision_and_target_id_are_inside_the_verified_payload():
    repo = "mcp:https://mcp.example.com/mcp"
    payload = _verify(_sign(repo, _data()))
    scan = payload["scan"]
    assert NEW_MEMBERS <= scan.keys()
    assert scan["decision"] == "safe"
    assert scan["decisionLabel"] == "Safe to connect"
    assert scan["decisionFinal"] is True
    assert scan["verdict"] == "safe"
    assert scan["targetId"] == "https://mcp.example.com/mcp"
    assert scan["issuedAt"] == payload["issuedAt"]


def test_signed_decision_equals_the_plaintext_decision_with_a_sandbox_block():
    data = _data(45)
    payload = _verify(_sign("npm:x", data, behavioral=LEAK))
    resp = _package_response("npm:x", data, "jws", False, behavioral=LEAK)
    scan = payload["scan"]
    assert (scan["decision"], resp.decision) == ("do_not_connect", "do_not_connect")
    assert scan["decisionLabel"] == "Do not connect"
    assert scan["decisionReason"] == resp.decision_reason
    assert scan["decisionFinal"] == resp.decision_final
    assert scan["verdict"] == resp.verdict


def test_a_tampered_decision_fails_verification():
    jws = _sign("npm:x", _data(45), behavioral=LEAK)
    header_b64, payload_b64, sig_b64 = jws.split(".")
    payload = json.loads(_b64d(payload_b64))
    assert payload["scan"]["decision"] == "do_not_connect"
    payload["scan"]["decision"] = "safe"
    payload["scan"]["decisionLabel"] = "Safe to connect"
    forged = ".".join([header_b64, _b64e(signing.canonicalize(payload)), sig_b64])
    with pytest.raises(InvalidSignature):
        _verify(forged)


def test_a_swapped_target_id_fails_verification():
    jws = _sign("mcp:https://mcp.example.com/mcp", _data(45), behavioral=LEAK)
    header_b64, payload_b64, sig_b64 = jws.split(".")
    payload = json.loads(_b64d(payload_b64))
    payload["scan"]["targetId"] = "https://other.example.com/mcp"
    forged = ".".join([header_b64, _b64e(signing.canonicalize(payload)), sig_b64])
    with pytest.raises(InvalidSignature):
        _verify(forged)


def test_the_jwks_still_verifies_and_old_members_are_unchanged():
    data = _data()
    payload = _verify(_sign("o/r", data))
    scan = payload["scan"]
    assert OLD_MEMBERS <= scan.keys()
    assert scan["trustScore"] == 92 and scan["trustTier"] == "trusted"
    assert scan["toolDigests"] == data["tool_digests"]
    assert scan["toolManifestDigest"] == data["tool_manifest_digest"]
    assert payload["@context"] == "https://schema.agentgraph.co/attestation/security/v1"
    assert payload["type"] == "SecurityPostureAttestation"
    assert payload["subject"] == {"id": "github:o/r", "repo": "o/r"}
    assert set(payload) == {"@context", "type", "issuer", "subject", "scannedAt",
                            "issuedAt", "expiresAt", "scan", "recommendedLimits"}


def test_plaintext_response_fields_are_unchanged():
    resp = _package_response("o/r", _data(), "jws", False).model_dump()
    assert (resp["decision"], resp["decision_final"], resp["verdict"]) == (
        "safe", True, "safe")
    assert resp["jws"] == "jws" and resp["key_id"] == "agentgraph-security-v1"


@pytest.mark.parametrize(("repo", "target_id"), [
    ("mcp:https://mcp.example.com/mcp", "https://mcp.example.com/mcp"),
    ("npm:left-pad", "npm:left-pad"),
    ("npm:left-pad@1.3.0", "npm:left-pad==1.3.0"),
    ("npm:@scope/pkg", "npm:@scope/pkg"),
    ("npm:@scope/pkg@1.2.3", "npm:@scope/pkg==1.2.3"),
    ("pypi:requests@2.32.5", "pypi:requests==2.32.5"),
    ("docker:library/nginx", "docker:library/nginx"),
    # A digest pin keeps the client's image-reference form, never "==".
    ("docker:library/nginx@sha256:" + "a" * 64, "docker:library/nginx@sha256:" + "a" * 64),
    ("docker:ghcr.io/acme/img@sha256:" + "b" * 64, "docker:ghcr.io/acme/img@sha256:" + "b" * 64),
    ("skill:acme/my-skill", "skill:acme/my-skill"),
    ("a2a:https://agent.example.com", "a2a:https://agent.example.com"),
    ("owner/repo", "github:owner/repo"),
])
def test_target_id_is_the_client_record_key(repo, target_id):
    assert _scan_target_id(repo) == target_id


def test_preflight_signs_the_same_decision_it_answers():
    from src.api import preflight_router
    from src.scanner.verdict import decide
    data = _data(45, behavioral=LEAK)
    scan = _verify(preflight_router._sign("npm:x", data))["scan"]
    assert scan["decision"] == decide(data).decision


# ── Route level: every signing path signs the decision a normal GET answers ──────────
#
# The repo GET has three ways to answer from a held scan: the cache hit, the
# graceful-degradation stale copy (GitHub budget low, ``_cached_scan_response``) and the
# forced re-scan still in flight (the old result answers meanwhile). Each must attach the
# sandbox block and sign from it, so the decoded ``scan.decision`` equals the response's
# ``decision`` AND the normal GET's answer for the same target.


def _route_patches(monkeypatch, *, cached, block, budget_low=False, in_flight=False):
    from unittest.mock import AsyncMock

    import src.api.public_scan_router as psr

    monkeypatch.setattr(psr, "_get_cached", AsyncMock(return_value=cached))
    monkeypatch.setattr(psr, "_get_stale_cached", AsyncMock(return_value=cached))
    monkeypatch.setattr(psr, "_behavioral_block", AsyncMock(return_value=block))
    monkeypatch.setattr(psr, "_get_entity_trust", AsyncMock(return_value=None))
    monkeypatch.setattr(psr, "_build_scan_envelope", AsyncMock(return_value=None))
    monkeypatch.setattr(psr, "_skill_collection_data", AsyncMock(return_value=None))
    monkeypatch.setattr("src.jobs.scan_health.is_github_budget_low",
                        AsyncMock(return_value=budget_low))
    # A forced re-scan that has not finished: _fresh_scan answers "still running".
    monkeypatch.setattr(psr, "_fresh_scan", AsyncMock(return_value=None) if in_flight
                        else AsyncMock(side_effect=AssertionError("no fresh scan")))
    return psr


async def _get(psr, force=False):
    return await psr.public_scan(owner="o", repo="r", request=None, force=force,
                                 behavioral=False, wait=None, db=None)


def _decoded_decision(resp) -> str:
    return _verify(resp.jws)["scan"]["decision"]


@pytest.mark.parametrize("block", [None, LEAK], ids=["no-sandbox", "sandbox-result"])
async def test_stale_cache_route_signs_the_normal_get_decision(monkeypatch, block):
    data = _data(45)
    psr = _route_patches(monkeypatch, cached=data, block=block)
    normal = await _get(psr)
    psr = _route_patches(monkeypatch, cached=data, block=block, budget_low=True)
    # force=True skips the cache hit, so the budget-low stale copy answers.
    stale = await _get(psr, force=True)
    assert _decoded_decision(stale) == stale.decision == normal.decision
    if block is LEAK:
        assert stale.decision == "do_not_connect"
        assert stale.behavioral == LEAK


@pytest.mark.parametrize("block", [None, LEAK], ids=["no-sandbox", "sandbox-result"])
async def test_in_flight_rescan_route_signs_the_normal_get_decision(monkeypatch, block):
    data = _data(45)
    psr = _route_patches(monkeypatch, cached=data, block=block)
    normal = await _get(psr)
    psr = _route_patches(monkeypatch, cached=data, block=block, in_flight=True)
    held = await _get(psr, force=True)
    assert _decoded_decision(held) == held.decision == normal.decision
    if block is LEAK:
        assert held.decision == "do_not_connect"
        assert held.behavioral == LEAK


def test_review_kind_marks_a_thin_coverage_review_only():
    """review_kind is the machine-readable class of a Review that rests on coverage
    (2026-12-04): "thin_coverage" for too little code to check, "" otherwise."""
    thin = _data()
    thin["metadata"] = {**thin["metadata"], "files_scanned": 3}
    resp = _package_response("npm:x", thin, "jws", False)
    assert (resp.decision, resp.review_kind) == ("review", "thin_coverage")
    assert resp.decision_reason == "too little code to check: 3 files read"
    dep = _data(items=[{"category": "dependency", "severity": "critical", "shipped": True,
                        "kind": "defect", "installed": True, "file_path": "lockfile", "line_number": 1,
                        "name": "Vulnerable dependency: a@1.0.0 (GHSA-1)"}])
    resp = _package_response("npm:x", dep, "jws", False)
    assert (resp.decision, resp.review_kind) == ("review", "")
    assert _package_response("npm:x", _data(), "jws", False).review_kind == ""
