"""Test-only signing for the plugin's signed grades (plugin 0.1.49).

The hooks trust a stored grade only when its ``jws`` verifies against a pinned public
key (``_SIGNING_KEYS`` in agentavow_precheck.py / agentavow_pretool_gate.py). Tests sign
with a throwaway TEST key derived from a fixed label and swap the pinned mapping for the
test key in-process (``use_test_key``). The production private key is never used and is
not available here; nothing in this file can mint a grade the shipped plugin accepts.
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import json
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

TEST_KID = "agentavow-plugin-test-v1"
_TEST_SEED = hashlib.sha256(b"agentavow plugin tests: throwaway signing key").digest()
TEST_KEY = Ed25519PrivateKey.from_private_bytes(_TEST_SEED)
# A second throwaway key, for "signed by someone else" cases.
OTHER_KEY = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"not the pinned key").digest())


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def public_x(key: Ed25519PrivateKey = TEST_KEY) -> str:
    return b64url(key.public_key().public_bytes_raw())


def use_test_key(mod, monkeypatch) -> None:
    """Pin the TEST public key (and only it) in a loaded hook module."""
    monkeypatch.setattr(mod, "_SIGNING_KEYS", {TEST_KID: public_x()})
    monkeypatch.setattr(mod, "_VERIFIED", {})


def rfc3339(ts: float) -> str:
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def sign_payload(payload: dict, *, kid: str = TEST_KID, key: Ed25519PrivateKey = TEST_KEY,
                 header: dict | None = None) -> str:
    h = b64url(json.dumps(header if header is not None else {"alg": "EdDSA", "kid": kid},
                          separators=(",", ":")).encode())
    p = b64url(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode())
    sig = key.sign(f"{h}.{p}".encode())
    return f"{h}.{p}.{b64url(sig)}"


def target_of(record_id: str) -> str:
    """``scan.targetId`` the server signs for a record id (mirrors the plugin)."""
    if record_id.startswith("dep:"):
        registry, _, name = record_id[4:].partition(":")
        if "==" not in name:
            at = name.find("@", 1)
            name = name if at < 0 else name[:at]
        return f"{registry}:{name}"
    return record_id


def scan_block(record: dict, issued_at: float | None = None, **overrides) -> dict:
    decision = record.get("decision") or ("safe" if record.get("verdict") == "safe"
                                          else "review")
    scan = {"decision": decision,
            "decisionLabel": decision,
            "decisionFinal": record.get("decision_final", True) is not False,
            "decisionReason": record.get("decision_reason") or "",
            "verdict": "safe" if decision == "safe" else "warnings",
            "trustScore": record.get("score", 0),
            "trustTier": record.get("tier") or "",
            "toolDigests": record.get("tool_digests") or {},
            "targetId": target_of(str(record.get("id"))),
            "issuedAt": rfc3339(float(record.get("approved_at") or 0)
                                if issued_at is None else issued_at)}
    # Skills, as the server signs them: scan.skillManifestDigest only when the server
    # ships skills; a list it could not read is a signed coverage gap.
    skills = record.get("skills_state")
    if isinstance(skills, str) and skills.startswith("sha256:"):
        scan["skillManifestDigest"] = skills
    elif "skills_state" in record and skills is None:
        scan["coverageGaps"] = {"skill_list_unread": True}
    scan.update(overrides)
    return scan


def sign_record(record: dict, issued_at: float | None = None, *, kid: str = TEST_KID,
                key: Ed25519PrivateKey = TEST_KEY, payload_type="SecurityPostureAttestation",
                **scan_overrides) -> dict:
    """The record plus a ``jws`` whose signed scan block says what its plain fields say
    (``scan_overrides`` change the signed members only)."""
    payload = {"type": payload_type, "scan": scan_block(record, issued_at, **scan_overrides)}
    return dict(record, jws=sign_payload(payload, kid=kid, key=key))


def sign_new_records(mod, monkeypatch) -> None:
    """Every record the hook writes from a (faked) scan carries a valid TEST signature,
    as a record from a signed scan response does. Tests that fake ``_scan`` return a
    verdict with no ``jws``; this stands in for the server's attestation."""
    use_test_key(mod, monkeypatch)
    original = mod._record

    def _signed(target, result, now):
        rec = original(target, result, now)
        return rec if rec.get("jws") else sign_record(rec)

    monkeypatch.setattr(mod, "_record", _signed)


def pin_test_key(mod) -> None:
    """``use_test_key`` for a module loaded fresh per call (no monkeypatch to undo)."""
    mod._SIGNING_KEYS = {TEST_KID: public_x()}
    mod._VERIFIED = {}


def signed_answer(pc, path: str, params: dict, data):
    """A faked scan response with the attestation the server would add: signed by the
    TEST key, for the target the request names, with the decision the plugin derives."""
    if not isinstance(data, dict) or "trust_score" not in data or data.get("jws"):
        return data
    if path == "/mcp":
        target = str(params.get("endpoint"))
    else:
        _, _, registry, pkg = path.split("/", 3)
        target = f"{registry}:{pkg}" + (f"=={params['version']}" if params.get("version")
                                        else "")
    v = pc._verdict(data)
    payload = {"type": "SecurityPostureAttestation", "scan": {
        "decision": v["decision"], "decisionFinal": v["decision_final"],
        "decisionReason": v["decision_reason"], "trustScore": v["score"],
        "trustTier": v["tier"], "toolDigests": v["tool_digests"], "targetId": target,
        "issuedAt": rfc3339(time.time())}}
    return dict(data, jws=sign_payload(payload))


def sealed_marker(gate, entry: dict) -> dict:
    """A marker as the 0.1.50 pre-check leaves it: sealed with the local MAC (under the
    test's own allow key, in the test's cache folder), beside an intact denied-servers
    memory (an empty one is written when there is none)."""
    if not gate.denied_file().exists():
        gate._save_denied({}, True)
    return gate.seal_marker(entry)
