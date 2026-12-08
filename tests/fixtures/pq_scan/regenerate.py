"""Rebuild scan.json and jwks.json in this folder (test keys only, never a real key).

    DEBUG=true python tests/fixtures/pq_scan/regenerate.py

scan.json is a public scan response body exactly as the route serves it, with PQ
signing on: ``jws`` (Ed25519) and ``jws_pq`` (ML-DSA-87, ADR 0009). jwks.json is the
JWKS the same process serves. Both come from the production code path (src/signing.py,
_package_response, jwks_router) with fixed test keys: Ed25519 from bytes 0..31 and the
ML-DSA-87 seed bytes 32..63. ML-DSA signing is randomized, so a rebuild changes the
``jws_pq`` bytes and the timestamps; anything that pins them must be updated with it.
"""
from __future__ import annotations

import base64
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from src import signing  # noqa: E402
from src.api.jwks_router import router as jwks_router  # noqa: E402
from src.api.public_scan_router import (  # noqa: E402
    PublicScanResponse,
    _build_scan_payload,
    _package_response,
)
from src.config import settings  # noqa: E402

OUT = Path(__file__).resolve().parent
ED25519_TEST_SEED = bytes(range(32))
MLDSA87_TEST_SEED = bytes(range(32, 64))

DATA = {
    "trust_score": 92, "grade": "A", "trust_tier": "trusted",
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


def main() -> None:
    signing._private_key = Ed25519PrivateKey.from_private_bytes(ED25519_TEST_SEED)
    signing._pq_key = None
    settings.pq_signing_enabled = True
    settings.pq_signing_key_mldsa87 = base64.b64encode(MLDSA87_TEST_SEED).decode()
    settings.catalog_signing_key_p256 = None
    settings.trust_v2_signing_key_ed25519 = None
    jws = signing.create_jws(signing.canonicalize_jcs_strict(
        _build_scan_payload("example/repo", DATA, behavioral=None)))

    app = FastAPI()
    app.include_router(jwks_router)

    @app.get("/r", response_model=PublicScanResponse)
    async def _r():
        return _package_response("example/repo", DATA, jws, False)

    client = TestClient(app)
    (OUT / "scan.json").write_bytes(client.get("/r").content)
    (OUT / "jwks.json").write_bytes(client.get("/.well-known/jwks.json").content)


if __name__ == "__main__":
    main()
