"""Client-side verification of AgentGraph Trust Score v2 envelopes.

The point of the signed envelope: a consumer can verify a trust score WITHOUT
trusting AgentGraph's server. This module reproduces the exact verification the
server does (JCS-canonical, proof-stripped, Ed25519 over a SHA-256 digest),
standalone — it only needs ``rfc8785`` + ``cryptography``, not any AgentGraph
server code.

Spec: docs/standards/trust-score-envelope-v2.0.md (§6 verification).
"""
from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from datetime import datetime, timezone

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

PROOF_TYPE = "Ed25519Signature2020"


@dataclass(frozen=True)
class VerificationResult:
    """Outcome of verifying a signed trust-score envelope.

    ``valid`` is the bottom line (signature good AND within freshness window).
    The component fields explain a failure.
    """

    valid: bool
    signature_valid: bool
    fresh: bool
    kid: str | None = None
    reason: str = "ok"

    def __bool__(self) -> bool:
        return self.valid


def _b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _strip_proof(envelope: dict) -> dict:
    return {k: v for k, v in envelope.items() if k != "proof"}


def envelope_digest(envelope: dict) -> bytes:
    """SHA-256 of the JCS-canonical, proof-stripped envelope (what proof.jws signs)."""
    return hashlib.sha256(rfc8785.dumps(_strip_proof(envelope))).digest()


def _kid_from_jws(jws: str) -> str | None:
    try:
        header = jws.split(".", 1)[0]
        import json

        return json.loads(_b64url_decode(header)).get("kid")
    except Exception:
        return None


def _public_key_for_kid(jwks: dict | list, kid: str | None) -> Ed25519PublicKey | None:
    """Resolve an Ed25519 public key from a JWKS (RFC 7517) by kid.

    ``jwks`` may be the full ``{"keys": [...]}`` doc or a bare list of JWKs.
    If ``kid`` is None, the first OKP/Ed25519 key is used.
    """
    keys = jwks.get("keys", []) if isinstance(jwks, dict) else jwks
    candidates = [
        k for k in keys
        if k.get("kty") == "OKP" and k.get("crv") == "Ed25519" and "x" in k
    ]
    if kid is not None:
        for k in candidates:
            if k.get("kid") == kid:
                return Ed25519PublicKey.from_public_bytes(_b64url_decode(k["x"]))
        return None
    if candidates:
        return Ed25519PublicKey.from_public_bytes(_b64url_decode(candidates[0]["x"]))
    return None


def is_fresh(envelope: dict, *, now: datetime | None = None) -> bool:
    """True iff the envelope is within its ``freshness_ttl_seconds`` window."""
    now = now or datetime.now(timezone.utc)
    try:
        computed = datetime.fromisoformat(envelope["computed_at"].replace("Z", "+00:00"))
        ttl = int(envelope.get("freshness_ttl_seconds", 0))
    except (KeyError, ValueError):
        return False
    return (now - computed).total_seconds() <= ttl


def verify_envelope(
    envelope: dict, jwks: dict | list, *, now: datetime | None = None
) -> VerificationResult:
    """Verify a signed v2 trust-score envelope against a JWKS.

    Fetch the JWKS once from ``<issuer>/.well-known/jwks.json`` (or use the
    client's ``verify()`` which does it for you). Returns a
    :class:`VerificationResult`; truthy iff signature valid AND fresh.
    """
    proof = envelope.get("proof")
    if not proof or proof.get("type") != PROOF_TYPE:
        return VerificationResult(False, False, False, reason="missing or unsupported proof")
    jws = proof.get("jws", "")
    parts = jws.split(".")
    if len(parts) != 3:
        return VerificationResult(False, False, False, reason="malformed jws")

    kid = _kid_from_jws(jws)
    pub = _public_key_for_kid(jwks, kid)
    if pub is None:
        return VerificationResult(False, False, False, kid=kid, reason="no matching key in JWKS")

    try:
        pub.verify(_b64url_decode(parts[2]), envelope_digest(envelope))
        sig_ok = True
    except (InvalidSignature, ValueError):
        sig_ok = False

    fresh = is_fresh(envelope, now=now)
    if not sig_ok:
        return VerificationResult(False, False, fresh, kid=kid, reason="signature invalid")
    if not fresh:
        return VerificationResult(False, True, False, kid=kid, reason="envelope expired (stale)")
    return VerificationResult(True, True, True, kid=kid, reason="ok")


# ── Scan attestations: Ed25519 ``jws`` plus the optional ML-DSA-87 ``jws_pq`` ──
#
# A public scan response carries ``jws``, a compact EdDSA JWS whose payload is the
# RFC 8785 bytes of the attestation, and (when the server signs it) ``jws_pq``, an
# ML-DSA-87 (FIPS 204, JOSE alg "ML-DSA-87", RFC 9964) signature over the same
# payload as a detached-payload compact JWS ``<protected>..<signature>``. Its signing
# input is ``<protected of jws_pq> + "." + <payload segment of jws>``; the key is the
# ``AKP`` entry in the same JWKS whose ``kid`` matches. ADR 0009 in the AgentAvow repo.

PQ_ALG = "ML-DSA-87"

#: ``pq_status`` values: the ML-DSA-87 signature verified; was not in the response;
#: did not verify (or was malformed); or could not be checked, because the installed
#: ``cryptography`` cannot verify ML-DSA-87 (48.0 is the first release that can) or the
#: JWKS holds no ML-DSA-87 key.
PQ_VERIFIED = "verified"
PQ_ABSENT = "absent"
PQ_INVALID = "invalid"
PQ_UNSUPPORTED = "unsupported"


@dataclass(frozen=True)
class ScanVerificationResult:
    """Outcome of verifying a public scan attestation.

    ``valid`` is the bottom line: the Ed25519 signature verified, the attestation has
    not expired, and the post-quantum signature verified when it was present (or, with
    ``require_pq``, was present and verified). ``payload`` is the decoded attestation
    once the Ed25519 signature has verified, else ``None``.
    """

    valid: bool
    ed25519_valid: bool
    pq_status: str
    fresh: bool
    kid: str | None = None
    pq_kid: str | None = None
    payload: dict | None = None
    reason: str = "ok"

    def __bool__(self) -> bool:
        return self.valid


def _json_part(part: str) -> dict | None:
    import json

    try:
        doc = json.loads(_b64url_decode(part))
    except Exception:
        return None
    return doc if isinstance(doc, dict) else None


def _keys(jwks: dict | list) -> list:
    return jwks.get("keys", []) if isinstance(jwks, dict) else list(jwks)


def _scan_fresh(payload: dict, now: datetime | None) -> bool:
    now = now or datetime.now(timezone.utc)
    try:
        expires = datetime.fromisoformat(str(payload["expiresAt"]).replace("Z", "+00:00"))
    except (KeyError, ValueError):
        return False
    return now <= expires


def _verify_pq(jws_pq: object, payload_b64: str, jwks: dict | list) -> tuple[str, str | None, str]:
    """(pq_status, kid, reason) for *jws_pq* over the payload segment of the Ed25519 jws."""
    if not isinstance(jws_pq, str):
        return PQ_INVALID, None, "jws_pq is not a string"
    parts = jws_pq.split(".")
    if len(parts) != 3 or parts[1] != "" or not parts[0] or not parts[2]:
        return PQ_INVALID, None, "jws_pq is not <protected>..<signature>"
    header = _json_part(parts[0])
    if header is None:
        return PQ_INVALID, None, "jws_pq header is not JSON"
    kid = header.get("kid") if isinstance(header.get("kid"), str) else None
    if header.get("alg") != PQ_ALG:
        return PQ_INVALID, kid, f"jws_pq alg is {header.get('alg')!r}, expected {PQ_ALG}"
    pq_keys = [k for k in _keys(jwks) if k.get("kty") == "AKP" and k.get("alg") == PQ_ALG
               and isinstance(k.get("pub"), str)]
    if not pq_keys:
        # A JWKS saved or pinned before the ML-DSA key was published cannot check
        # jws_pq: "unsupported", like a cryptography without ML-DSA.
        return (PQ_UNSUPPORTED, kid,
                "the JWKS has no ML-DSA-87 key (fetched before it was published?)")
    jwk = next((k for k in pq_keys if k.get("kid") == kid), None)
    if jwk is None:
        # A rotated key: refetch the JWKS and call again before treating this as final.
        return PQ_INVALID, kid, f"no ML-DSA-87 key {kid!r} in the JWKS"
    try:
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PublicKey
    except ImportError:
        return (PQ_UNSUPPORTED, kid,
                "this cryptography cannot verify ML-DSA-87 (needs cryptography>=48)")
    try:
        pub = MLDSA87PublicKey.from_public_bytes(_b64url_decode(jwk["pub"]))
    except Exception as exc:  # UnsupportedAlgorithm on a backend without ML-DSA
        if type(exc).__name__ == "UnsupportedAlgorithm":
            return PQ_UNSUPPORTED, kid, "this cryptography build cannot verify ML-DSA-87"
        return PQ_INVALID, kid, "the ML-DSA-87 key in the JWKS is malformed"
    try:
        # RFC 9964: ML-DSA with an empty context string (pyca's default).
        pub.verify(_b64url_decode(parts[2]), f"{parts[0]}.{payload_b64}".encode())
    except (InvalidSignature, ValueError):
        return PQ_INVALID, kid, "ML-DSA-87 signature invalid"
    return PQ_VERIFIED, kid, "ok"


def verify_scan_attestation(
    scan: dict,
    jwks: dict | list,
    *,
    require_pq: bool = False,
    now: datetime | None = None,
) -> ScanVerificationResult:
    """Verify a public scan response's ``jws`` and, when present, its ``jws_pq``.

    *scan* is the response JSON (``/api/v1/public/scan/...``); *jwks* is the JSON from
    ``https://agentgraph.co/.well-known/jwks.json`` (or a bare list of JWKs). Ed25519 is
    always required. When ``jws_pq`` is present it must verify too. With
    ``require_pq=True`` a response without a verified ``jws_pq`` is refused, including
    when it cannot be checked here. A JWKS with ML-DSA-87 keys but not the ``jws_pq``
    kid gives ``invalid``: refetch the JWKS (the key may have rotated) and call again.
    Check ``payload["subject"]["id"]`` against what you asked for. Returns a
    :class:`ScanVerificationResult`; truthy iff ``valid``.
    """
    def result(**kw) -> ScanVerificationResult:
        base = {"valid": False, "ed25519_valid": False, "pq_status": PQ_ABSENT,
                "fresh": False}
        base.update(kw)
        return ScanVerificationResult(**base)

    jws = scan.get("jws") if isinstance(scan, dict) else None
    if not isinstance(jws, str):
        return result(reason="response carries no jws")
    parts = jws.split(".")
    if len(parts) != 3:
        return result(reason="malformed jws")
    header = _json_part(parts[0])
    if header is None:
        return result(reason="malformed jws header")
    kid = header.get("kid") if isinstance(header.get("kid"), str) else None
    if header.get("alg") != "EdDSA":
        return result(kid=kid, reason=f"jws alg is {header.get('alg')!r}, expected EdDSA")
    pub = _public_key_for_kid(jwks, kid) if kid is not None else None
    if pub is None:
        return result(kid=kid, reason=f"no Ed25519 key {kid!r} in the JWKS")
    try:
        pub.verify(_b64url_decode(parts[2]), f"{parts[0]}.{parts[1]}".encode())
    except (InvalidSignature, ValueError):
        return result(kid=kid, reason="Ed25519 signature invalid")
    payload = _json_part(parts[1])
    if payload is None:
        return result(kid=kid, reason="malformed jws payload")
    fresh = _scan_fresh(payload, now)

    if "jws_pq" in scan and scan["jws_pq"] is not None:
        pq_status, pq_kid, pq_reason = _verify_pq(scan["jws_pq"], parts[1], jwks)
    else:
        pq_status, pq_kid, pq_reason = PQ_ABSENT, None, "response carries no jws_pq"

    done = {"ed25519_valid": True, "pq_status": pq_status, "fresh": fresh, "kid": kid,
            "pq_kid": pq_kid, "payload": payload}
    if pq_status == PQ_INVALID:
        return result(**done, reason=pq_reason)
    if require_pq and pq_status != PQ_VERIFIED:
        return result(**done, reason=f"post-quantum signature required: {pq_reason}")
    if not fresh:
        return result(**done, reason=f"attestation expired at {payload.get('expiresAt')}")
    return result(**{**done, "valid": True}, reason="ok")


__all__ = [
    "VerificationResult", "verify_envelope", "is_fresh", "envelope_digest",
    "ScanVerificationResult", "verify_scan_attestation",
    "PQ_VERIFIED", "PQ_ABSENT", "PQ_INVALID", "PQ_UNSUPPORTED",
]
