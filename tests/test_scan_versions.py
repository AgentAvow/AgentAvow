"""Signed scan results name the scanner and scoring-rule versions (ADR 0010).

The signed ``scan`` block carries ``scannerVersion`` and ``scoringRulesVersion`` from
the stamps the scan left in the result. Attestations signed before this change have
neither member and still verify. Pure unit tests: no database, no network.
"""
from __future__ import annotations

import base64
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from src import signing
from src.api.public_scan_router import _build_scan_payload, _scan_result_to_dict
from src.config import settings
from src.scanner import version as v
from src.scanner.scan import Finding, ScanResult

ROOT = Path(__file__).resolve().parents[1]

# The scoring rules as of SCORING_RULES_VERSION. When this test fails you changed how
# findings become the score, the tier or the decision (src/scanner/verdict.py, the score
# functions in src/scanner/scan.py, src/trust_tiers.py). Bump SCORING_RULES_VERSION in
# src/scanner/version.py (scoring-v1 -> scoring-v2) and paste the new fingerprint here,
# both in the same pull request. Comment and docstring edits never trip it.
PINNED = ("scoring-v1", "a6d4293cb0d94ef693688de28c63f8a6e8a23ae92080d175b1cc43236d2bd0c4")


def test_scoring_rules_change_needs_a_version_bump():
    got = (v.SCORING_RULES_VERSION, v.scoring_rules_fingerprint())
    assert got == PINNED, (
        "The scoring rules changed. Bump SCORING_RULES_VERSION in src/scanner/version.py "
        f"and set PINNED in this file to ('<new version>', '{got[1]}').")


def test_comments_and_docstrings_do_not_change_the_fingerprint(tmp_path):
    for rel, _ in v.RULE_SOURCES:
        dst = tmp_path / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text((ROOT / rel).read_text())
    base = v.scoring_rules_fingerprint(tmp_path)
    verdict = tmp_path / "src/scanner/verdict.py"
    text = verdict.read_text()
    verdict.write_text(text.replace('"""Shared safe', '"""Edited: shared safe', 1)
                       + "\n# a trailing comment\n")
    assert v.scoring_rules_fingerprint(tmp_path) == base
    verdict.write_text(text.replace("REVIEW_SCORE_FLOOR = 51", "REVIEW_SCORE_FLOOR = 52", 1))
    assert v.scoring_rules_fingerprint(tmp_path) != base
    scan = tmp_path / "src/scanner/scan.py"
    scan.write_text(scan.read_text().replace("_CURVE_BASE = 84", "_CURVE_BASE = 85", 1))
    verdict.write_text(text)
    assert v.scoring_rules_fingerprint(tmp_path) != base


def test_scanner_version_shape():
    assert re.fullmatch(r"\d+\.\d+\.\d+", v.SCANNER_VERSION)
    assert re.fullmatch(r"\d+\.\d+\.\d+\+src\.[0-9a-f]{12}", v.scanner_version())
    assert v.scanner_version().startswith(v.SCANNER_VERSION + "+src.")


@pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
def test_source_digest_matches_the_committed_tree():
    """On a clean checkout the on-disk digest is the one --find computes from git."""
    try:
        dirty = subprocess.run(
            ["git", "-C", str(ROOT), "status", "--porcelain", "--", "src/scanner"],
            check=True, capture_output=True, text=True).stdout.strip()
    except subprocess.CalledProcessError:
        pytest.skip("not a git checkout")
    if dirty:
        pytest.skip("src/scanner has uncommitted changes")
    assert v.scanner_source_digest() == v.digest_at("HEAD")


def test_scoring_rules_version_names_the_high_dependency_switch(monkeypatch):
    monkeypatch.setattr(settings, "scanner_review_high_dependency_advisories", False)
    assert v.scoring_rules_version() == v.SCORING_RULES_VERSION
    monkeypatch.setattr(settings, "scanner_review_high_dependency_advisories", True)
    assert v.scoring_rules_version() == v.SCORING_RULES_VERSION + "+review-high-deps"


# ── the signed payload ──────────────────────────────────────────────────────────────


@pytest.fixture
def _key(monkeypatch):
    key = Ed25519PrivateKey.generate()
    monkeypatch.setattr(signing, "_private_key", key)
    monkeypatch.setattr(settings, "scanner_review_high_dependency_advisories", False)
    return key.public_key()


def _b64d(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def _verify(jws: str, pub: Ed25519PublicKey) -> dict:
    h, p, s = jws.split(".")
    pub.verify(_b64d(s), f"{h}.{p}".encode())
    return json.loads(_b64d(p))


def _scan_data(**extra) -> dict:
    r = ScanResult(repo="o/r", stars=0, description="", framework="")
    r.findings = [Finding("fs_access", "File write", "medium", "a.py", 3, "")]
    r.trust_score = 80
    return {**_scan_result_to_dict(r), **extra}


def _sign(data: dict) -> str:
    return signing.create_jws(signing.canonicalize_jcs_strict(
        _build_scan_payload("o/r", data, behavioral=None)))


def test_a_fresh_scan_is_stamped_and_signs_both_versions(_key):
    data = _scan_data()
    assert data["scanner_version"] == v.scanner_version()
    assert data["scoring_rules_version"] == v.SCORING_RULES_VERSION
    scan = _verify(_sign(data), _key)["scan"]
    assert scan["scannerVersion"] == v.scanner_version()
    assert scan["scoringRulesVersion"] == "scoring-v1"


def test_a_cached_result_keeps_the_scanner_that_read_it(_key):
    """Re-signing from the cache names the stamped scanner, not the one running now."""
    scan = _verify(_sign(_scan_data(scanner_version="0.9.0+src.aaaaaaaaaaaa")), _key)["scan"]
    assert scan["scannerVersion"] == "0.9.0+src.aaaaaaaaaaaa"


def test_older_rules_are_not_signed_as_the_current_ones(_key):
    """The decision is recomputed at signing time; a result scored under other rules
    leaves the rules id out instead of naming a mix."""
    scan = _verify(_sign(_scan_data(scoring_rules_version="scoring-v0")), _key)["scan"]
    assert "scoringRulesVersion" not in scan
    assert scan["scannerVersion"] == v.scanner_version()


def test_a_result_stamped_before_versions_existed_signs_neither(_key):
    data = _scan_data()
    del data["scanner_version"], data["scoring_rules_version"]
    scan = _verify(_sign(data), _key)["scan"]
    assert "scannerVersion" not in scan and "scoringRulesVersion" not in scan
    assert scan["decision"] and scan["trustScore"] == 80


def test_an_attestation_signed_before_this_change_still_verifies():
    """A real response signed before the version members existed (fixture made by the
    production signing path with test keys) verifies against its JWKS unchanged."""
    body = json.loads((ROOT / "tests/fixtures/pq_scan/scan.json").read_text())
    jwks = json.loads((ROOT / "tests/fixtures/pq_scan/jwks.json").read_text())
    h = json.loads(_b64d(body["jws"].split(".")[0]))
    jwk = next(k for k in jwks["keys"] if k["kid"] == h["kid"])
    payload = _verify(body["jws"], Ed25519PublicKey.from_public_bytes(_b64d(jwk["x"])))
    assert payload["type"] == "SecurityPostureAttestation"
    assert "scannerVersion" not in payload["scan"]
    assert "scoringRulesVersion" not in payload["scan"]
