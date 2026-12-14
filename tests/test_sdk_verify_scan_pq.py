"""SDK scan-attestation verification with the optional ML-DSA-87 ``jws_pq`` (ADR 0009).

``agentgraph_sdk.verify.verify_scan_attestation`` checks the Ed25519 ``jws`` (always
required) and, when present, the ML-DSA-87 ``jws_pq`` over the same payload; with
``require_pq=True`` a response without a verified ``jws_pq`` is refused. Fixtures:
tests/fixtures/pq_scan (signed by the production code with test keys). No database,
no network.
"""
from __future__ import annotations

import base64
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey

from src import signing
from src.config import settings

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "sdk"))

from agentgraph_sdk.verify import (  # noqa: E402, I001
    PQ_ABSENT,
    PQ_INVALID,
    PQ_UNSUPPORTED,
    PQ_VERIFIED,
    verify_scan_attestation,
)

FIX = Path(__file__).resolve().parent / "fixtures" / "pq_scan"
PQ_TEST_SEED = bytes(range(32, 64))  # the fixture's ML-DSA-87 test seed (regenerate.py)


def _scan() -> dict:
    return json.loads((FIX / "scan.json").read_text())


def _jwks() -> dict:
    return json.loads((FIX / "jwks.json").read_text())


def _now(scan: dict) -> datetime:
    """A moment inside the fixture attestation's validity window."""
    p = scan["jws"].split(".")[1]
    issued = json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))["issuedAt"]
    return datetime.fromisoformat(issued.replace("Z", "+00:00")) + timedelta(minutes=5)


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _verify(scan: dict, **kw):
    return verify_scan_attestation(scan, _jwks(), now=_now(_scan()), **kw)


def test_fixture_verifies_both_signatures():
    r = _verify(_scan())
    assert r.valid and bool(r)
    assert r.ed25519_valid and r.pq_status == PQ_VERIFIED
    assert r.kid == "agentgraph-security-v1"
    assert r.pq_kid == "agentgraph-security-mldsa87-v1"
    assert r.payload["subject"]["id"] == "github:example/repo"
    assert r.payload["scan"]["trustScore"] == 92
    assert _verify(_scan(), require_pq=True).valid


def test_bare_jwk_list_is_accepted():
    r = verify_scan_attestation(_scan(), _jwks()["keys"], now=_now(_scan()))
    assert r.valid and r.pq_status == PQ_VERIFIED


def test_tampered_payload_fails_ed25519_first():
    scan = _scan()
    h, p, s = scan["jws"].split(".")
    payload = json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
    payload["scan"]["trustScore"] = 99
    scan["jws"] = ".".join([h, _b64(json.dumps(payload).encode()), s])
    r = _verify(scan)
    assert not r.valid and not r.ed25519_valid
    assert r.reason == "Ed25519 signature invalid"
    assert r.payload is None


def test_bad_pq_signature_fails_even_though_ed25519_passes():
    scan = _scan()
    h, empty, s = scan["jws_pq"].split(".")
    sig = bytearray(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)))
    sig[100] ^= 0x01
    scan["jws_pq"] = f"{h}..{_b64(bytes(sig))}"
    r = _verify(scan)
    assert not r.valid
    assert r.ed25519_valid and r.pq_status == PQ_INVALID
    assert r.reason == "ML-DSA-87 signature invalid"


def test_pq_signature_over_another_payload_fails():
    """A genuine ML-DSA signature lifted from a different response does not transfer."""
    scan = _scan()
    h = scan["jws_pq"].split(".")[0]
    other = MLDSA87PrivateKey.from_seed_bytes(PQ_TEST_SEED).sign(f"{h}.{_b64(b'{}')}".encode())
    scan["jws_pq"] = f"{h}..{_b64(other)}"
    r = _verify(scan)
    assert not r.valid and r.pq_status == PQ_INVALID


def test_pq_signature_by_another_key_fails():
    scan = _scan()
    h = scan["jws_pq"].split(".")[0]
    payload = scan["jws"].split(".")[1]
    sig = MLDSA87PrivateKey.generate().sign(f"{h}.{payload}".encode())
    scan["jws_pq"] = f"{h}..{_b64(sig)}"
    assert _verify(scan).pq_status == PQ_INVALID


@pytest.mark.parametrize("mutate,reason", [
    (lambda s: s.replace("..", "." + "eyJ9" + ".", 1), "jws_pq is not <protected>..<signature>"),
    (lambda s: _b64(b'{"alg":"EdDSA","kid":"agentgraph-security-mldsa87-v1"}')
     + "." + s.split(".", 1)[1], "jws_pq alg is 'EdDSA', expected ML-DSA-87"),
    (lambda s: _b64(b'{"alg":"ML-DSA-87","kid":"nope"}') + "." + s.split(".", 1)[1],
     "no ML-DSA-87 key 'nope' in the JWKS"),
    (lambda s: 42, "jws_pq is not a string"),
])
def test_malformed_pq_is_invalid(mutate, reason):
    scan = _scan()
    scan["jws_pq"] = mutate(scan["jws_pq"])
    r = _verify(scan)
    assert not r.valid and r.pq_status == PQ_INVALID
    assert r.reason == reason


@pytest.mark.parametrize("drop", ["missing", "null"])
def test_absent_pq_passes_unless_required(drop):
    scan = _scan()
    if drop == "missing":
        del scan["jws_pq"]
    else:
        scan["jws_pq"] = None
    r = _verify(scan)
    assert r.valid and r.pq_status == PQ_ABSENT
    strict = _verify(scan, require_pq=True)
    assert not strict.valid and strict.ed25519_valid
    assert strict.reason == "post-quantum signature required: response carries no jws_pq"


def test_cryptography_without_mldsa_is_unsupported_not_a_failure(monkeypatch):
    monkeypatch.setitem(sys.modules, "cryptography.hazmat.primitives.asymmetric.mldsa", None)
    r = _verify(_scan())
    assert r.valid and r.pq_status == PQ_UNSUPPORTED
    strict = _verify(_scan(), require_pq=True)
    assert not strict.valid and strict.pq_status == PQ_UNSUPPORTED


def test_expired_attestation_is_not_valid():
    scan = _scan()
    r = verify_scan_attestation(scan, _jwks(), now=datetime(2030, 1, 1, tzinfo=timezone.utc))
    assert not r.valid and r.ed25519_valid and r.pq_status == PQ_VERIFIED and not r.fresh
    assert r.reason.startswith("attestation expired at ")


@pytest.mark.parametrize("scan,reason", [
    ({}, "response carries no jws"),
    ({"jws": "a.b"}, "malformed jws"),
])
def test_missing_or_malformed_jws(scan, reason):
    assert _verify(scan).reason == reason


def test_unknown_ed25519_kid():
    scan = _scan()
    h, p, s = scan["jws"].split(".")
    scan["jws"] = ".".join([_b64(b'{"alg":"EdDSA","kid":"other"}'), p, s])
    r = _verify(scan)
    assert not r.valid and r.reason == "no Ed25519 key 'other' in the JWKS"


def test_server_signed_now_verifies_with_the_sdk(monkeypatch):
    """Cross-compatibility: whatever src/signing.py signs today, the SDK accepts."""
    priv = Ed25519PrivateKey.generate()
    monkeypatch.setattr(signing, "_private_key", priv)
    monkeypatch.setattr(signing, "_pq_key", None)
    monkeypatch.setattr(settings, "pq_signing_enabled", True)
    monkeypatch.setattr(settings, "pq_signing_key_mldsa87",
                        base64.b64encode(PQ_TEST_SEED).decode())
    now = datetime.now(timezone.utc)
    payload = {"type": "SecurityPostureAttestation", "subject": {"id": "npm:x"},
               "expiresAt": (now + timedelta(hours=1)).isoformat()}
    jws = signing.create_jws(signing.canonicalize_jcs_strict(payload))
    jwks = {"keys": [signing.get_jwk(), signing.get_pq_jwk()]}
    r = verify_scan_attestation({"jws": jws, "jws_pq": signing.create_pq_jws(jws)}, jwks,
                                require_pq=True)
    assert r.valid and r.pq_status == PQ_VERIFIED, r.reason
    monkeypatch.setattr(signing, "_pq_key", None)


def test_jwks_without_any_mldsa_key_is_unsupported_not_invalid():
    """A JWKS saved or pinned before the ML-DSA key was published must not fail a response."""
    old = {"keys": [k for k in _jwks()["keys"] if k["kty"] == "OKP"]}
    r = verify_scan_attestation(_scan(), old, now=_now(_scan()))
    assert r.valid and r.pq_status == PQ_UNSUPPORTED
    strict = verify_scan_attestation(_scan(), old, now=_now(_scan()), require_pq=True)
    assert not strict.valid and strict.pq_status == PQ_UNSUPPORTED


def test_unknown_pq_kid_with_mldsa_keys_present_is_invalid():
    """A rotated kid the caller's JWKS lacks is invalid (refetch, then call again)."""
    scan = _scan()
    jwks = _jwks()
    for k in jwks["keys"]:
        if k["kty"] == "AKP":
            k["kid"] = "agentgraph-security-mldsa87-v0"
    r = verify_scan_attestation(scan, jwks, now=_now(scan))
    assert not r.valid and r.pq_status == PQ_INVALID
    assert "no ML-DSA-87 key" in r.reason


def test_noble_signed_jws_pq_verifies_with_pyca():
    """Reverse interop: a jws_pq made by @noble/post-quantum (sdk/js/test/pq.test.js
    rebuilds it byte for byte) verifies with pyca, through the SDK and the server code."""
    from src.signing import pq_public_key_from_jwk, verify_pq_jws

    fx = json.loads((FIX / "noble_signed.json").read_text())
    scan = {**_scan(), "jws": fx["jws"], "jws_pq": fx["jws_pq"]}
    assert scan["jws_pq"] != _scan()["jws_pq"]
    r = _verify(scan, require_pq=True)
    assert r.valid and r.pq_status == PQ_VERIFIED
    akp = next(k for k in _jwks()["keys"] if k["kty"] == "AKP")
    assert verify_pq_jws(fx["jws_pq"], fx["jws"], pq_public_key_from_jwk(akp))["alg"] == "ML-DSA-87"
