"""Build docs/standards/jws-pq-signature-vectors-v0/source.json (TEST keys only).

    DEBUG=true python tests/standards/pq_vector_source.py

The signatures in source.json come from AgentAvow's own signing code
(src/signing.py: create_jws for the Ed25519 ``jws``, create_pq_jws for the ML-DSA-87
``jws_pq``, ADR 0009) over scan payloads built by the public scan route, with fixed,
published TEST keys. They are not the production keys: the production JWKS will not
verify them. ML-DSA signing is randomized, so a rebuild changes the signature bytes;
generate.mjs then rebuilds the vector file from the new source.json.
"""
from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey  # noqa: E402

from src import signing  # noqa: E402
from src.api.public_scan_router import _build_scan_payload  # noqa: E402
from src.config import settings  # noqa: E402

OUT = ROOT / "docs" / "standards" / "jws-pq-signature-vectors-v0" / "source.json"
ED25519_SEED = bytes(range(32))
MLDSA87_SEED = bytes(range(32, 64))
MLDSA87_OTHER_SEED = bytes(range(64, 96))


def _data(subject_score: int) -> dict:
    return {
        "trust_score": subject_score, "grade": "A", "trust_tier": "trusted",
        "recommended_limits": {"requests_per_minute": 60, "max_tokens_per_call": 8192,
                               "require_user_confirmation": False},
        "scan_result": "clean",
        "findings": {"critical": 0, "high": 0, "medium": 0, "total": 0, "categories": {},
                     "suppressed_lines": 0, "items": []},
        "metadata": {"files_scanned": 120, "files_total": 120, "sampled": False,
                     "primary_language": "Python", "has_readme": True, "has_license": True,
                     "has_tests": True, "is_mcp_server": False},
        "positive_signals": [], "scanned_at": "2026-12-07T00:00:00+00:00",
        "tool_manifest_digest": "sha256:" + "0" * 64,
        "tool_digests": {"tool.json": "sha256:" + "1" * 64},
    }


def _pair(repo: str, score: int) -> dict:
    jws = signing.create_jws(signing.canonicalize_jcs_strict(
        _build_scan_payload(repo, _data(score), behavioral=None)))
    return {"jws": jws, "jws_pq": signing.create_pq_jws(jws)}


def main() -> None:
    signing._private_key = Ed25519PrivateKey.from_private_bytes(ED25519_SEED)
    signing._pq_key = None
    settings.pq_signing_enabled = True
    settings.pq_signing_key_mldsa87 = base64.b64encode(MLDSA87_SEED).decode()

    a = _pair("example/repo-a", 92)
    b = _pair("example/repo-b", 40)
    # A genuine ML-DSA-87 signature over A's signing input, by a key the JWKS does not hold.
    h, _, _ = a["jws_pq"].split(".")
    other = MLDSA87PrivateKey.from_seed_bytes(MLDSA87_OTHER_SEED).sign(
        (h + "." + a["jws"].split(".")[1]).encode())
    src = {
        "note": "TEST keys, published on purpose so anyone can rebuild these signatures. "
                "They are not AgentAvow's production keys.",
        "signed_by": "src/signing.py create_jws / create_pq_jws (AgentAvow server code)",
        "test_keys": {
            "ed25519_seed_hex": ED25519_SEED.hex(),
            "mldsa87_seed_hex": MLDSA87_SEED.hex(),
            "mldsa87_other_seed_hex": MLDSA87_OTHER_SEED.hex(),
        },
        "jwks": {"keys": [signing.get_jwk(), signing.get_pq_jwk()]},
        "responses": {"a": a, "b": b},
        "other_key_signature_over_a": signing._b64url(other),
    }
    OUT.write_text(json.dumps(src, indent=2) + "\n")


if __name__ == "__main__":
    main()
