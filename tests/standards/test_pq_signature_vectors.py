"""docs/standards/jws-pq-signature-vectors-v0 (ADR 0009).

Three checks of the published vectors:
- every case's expectation holds when verified by the server's own code (pyca
  cryptography: src.signing.verify_pq_jws and Ed25519), a third implementation next to
  verify.mjs's node:crypto and @noble/post-quantum paths;
- ``node generate.mjs`` rebuilds the vector file byte for byte from source.json;
- ``node verify.mjs`` passes, when a Node with ML-DSA (24.7 or later) is available.
No database, no network.
"""
from __future__ import annotations

import base64
import json
import shutil
import subprocess
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from src.signing import jwk_thumbprint, pq_public_key_from_jwk, verify_pq_jws

ROOT = Path(__file__).resolve().parents[2]
DIR = ROOT / "docs" / "standards" / "jws-pq-signature-vectors-v0"
VECTORS = DIR / "jws-pq-signature-v0-vectors.json"


def _file() -> dict:
    return json.loads(VECTORS.read_text())


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _ed25519(jws: str, keys: list[dict]) -> str:
    h, p, s = jws.split(".")
    header = json.loads(_b64d(h))
    jwk = next((k for k in keys if k.get("kty") == "OKP" and k.get("kid") == header.get("kid")),
               None)
    if header.get("alg") != "EdDSA" or jwk is None:
        return "invalid"
    try:
        Ed25519PublicKey.from_public_bytes(_b64d(jwk["x"])).verify(_b64d(s), f"{h}.{p}".encode())
    except InvalidSignature:
        return "invalid"
    return "valid"


def _pq(jws_pq: str | None, jws: str, keys: list[dict]) -> dict:
    if jws_pq is None:
        return {"pq": "absent"}
    parts = jws_pq.split(".")
    if len(parts) != 3 or parts[1] != "" or not parts[0] or not parts[2]:
        return {"pq": "invalid", "pq_reason": "format"}
    header = json.loads(_b64d(parts[0]))
    if header.get("alg") != "ML-DSA-87":
        return {"pq": "invalid", "pq_reason": "alg"}
    akp = [k for k in keys if k.get("kty") == "AKP" and k.get("alg") == "ML-DSA-87"]
    if not akp:
        return {"pq": "unsupported"}  # a JWKS with no ML-DSA-87 key cannot check jws_pq
    jwk = next((k for k in akp if k.get("kid") == header.get("kid")), None)
    if jwk is None:
        return {"pq": "invalid", "pq_reason": "key"}
    try:
        verify_pq_jws(jws_pq, jws, pq_public_key_from_jwk(jwk))
    except InvalidSignature:
        return {"pq": "invalid", "pq_reason": "signature"}
    return {"pq": "verified"}


@pytest.mark.parametrize("vector", _file()["vectors"], ids=lambda v: v["id"])
def test_vector_expectation_holds_with_the_server_code(vector):
    keys = _file()[vector.get("jwks", "jwks")]["keys"]
    ed = _ed25519(vector["jws"], keys)
    pq = _pq(vector["jws_pq"], vector["jws"], keys)
    got = {"ed25519": ed, **pq,
           "accept": ed == "valid" and pq["pq"] != "invalid",
           "accept_require_pq": ed == "valid" and pq["pq"] == "verified"}
    assert got == vector["expect"]


def test_the_set_covers_each_failure_axis():
    reasons = {v["expect"].get("pq_reason") for v in _file()["vectors"]}
    assert {"format", "alg", "key", "signature"} <= reasons
    states = {v["expect"]["pq"] for v in _file()["vectors"]}
    assert states == {"verified", "absent", "invalid", "unsupported"}


def test_published_header_kid_and_thumbprint_rule():
    f = _file()
    valid = next(v for v in f["vectors"] if v["id"] == "valid-a")
    header = _b64d(valid["jws_pq"].split(".")[0]).decode()
    assert header == '{"alg":"ML-DSA-87","kid":"agentgraph-security-mldsa87-v1"}'
    akp = next(k for k in f["jwks"]["keys"] if k["kty"] == "AKP")
    assert len(_b64d(akp["pub"])) == 2592
    assert jwk_thumbprint(akp) in (DIR / "README.md").read_text()


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_generate_reproduces_the_vector_file(tmp_path):
    for name in ("generate.mjs", "source.json"):
        shutil.copy(DIR / name, tmp_path / name)
    r = subprocess.run(["node", str(tmp_path / "generate.mjs")], capture_output=True,
                       text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    assert (tmp_path / VECTORS.name).read_bytes() == VECTORS.read_bytes()


def _node_with_mldsa() -> str | None:
    for cand in (shutil.which("node"), "/opt/homebrew/bin/node"):
        if cand and Path(cand).exists() and subprocess.run(
                [cand, "-e", "require('node:crypto').generateKeyPairSync('ml-dsa-87')"],
                capture_output=True, timeout=30).returncode == 0:
            return cand
    return None


def test_verify_mjs_passes():
    node = _node_with_mldsa()
    if node is None:
        pytest.skip("no node with ML-DSA in node:crypto (needs 24.7 or later)")
    r = subprocess.run([node, str(DIR / "verify.mjs")], capture_output=True, text=True,
                       timeout=60)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "all checks passed" in r.stdout
