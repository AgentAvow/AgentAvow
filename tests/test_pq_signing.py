"""Optional post-quantum (ML-DSA-87) signature beside the Ed25519 one (ADR 0009).

(a) Flag off, or no key: the JWKS, the revocation list and scan responses are what
    they were before; the Ed25519 ``jws`` never changes.
(b) Flag on with a key: ``jws_pq`` is an ML-DSA-87 signature over the payload of
    ``jws`` that verifies against the AKP key served in the JWKS.
(c) The key script writes the key to a file and never prints it.
Pure unit tests: no database, no network.
"""
from __future__ import annotations

import base64
import json
import logging
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src import signing
from src.api.jwks_router import jwks_keys
from src.api.jwks_router import router as jwks_router
from src.api.public_scan_router import (
    PublicScanResponse,
    _build_scan_payload,
    _package_response,
)
from src.config import ConfigError, load_settings, settings, validate_startup
from src.key_revocations import signed_list

ROOT = Path(__file__).resolve().parent.parent
SEED = bytes(range(32))
SEED_B64 = base64.b64encode(SEED).decode()


@pytest.fixture(autouse=True)
def _keys(monkeypatch):
    monkeypatch.setattr(signing, "_private_key", Ed25519PrivateKey.generate())
    monkeypatch.setattr(signing, "_pq_key", None)
    monkeypatch.setattr(signing, "_catalog_key", None)
    monkeypatch.setattr(signing, "_trust_v2_key", None)
    monkeypatch.setattr(settings, "catalog_signing_key_p256", None)
    monkeypatch.setattr(settings, "trust_v2_signing_key_ed25519", None)
    monkeypatch.setattr(settings, "pq_signing_enabled", False)
    monkeypatch.setattr(settings, "pq_signing_key_mldsa87", None)
    yield
    monkeypatch.setattr(signing, "_pq_key", None)


def _pq_on(monkeypatch, key: str = SEED_B64) -> None:
    monkeypatch.setattr(settings, "pq_signing_enabled", True)
    monkeypatch.setattr(settings, "pq_signing_key_mldsa87", key)
    monkeypatch.setattr(signing, "_pq_key", None)


def _data() -> dict:
    return {
        "trust_score": 92, "grade": "A", "trust_tier": "trusted",
        "recommended_limits": {"requests_per_minute": 60, "max_tokens_per_call": 8192,
                               "require_user_confirmation": False},
        "scan_result": "clean",
        "findings": {"critical": 0, "high": 0, "medium": 0, "total": 0,
                     "categories": {}, "suppressed_lines": 0, "items": []},
        "metadata": {"files_scanned": 120, "files_total": 120, "sampled": False,
                     "primary_language": "Python", "has_readme": True,
                     "has_license": True, "has_tests": True, "is_mcp_server": False},
        "positive_signals": [], "scanned_at": "2026-10-07T00:00:00+00:00",
        "tool_manifest_digest": "sha256:" + "0" * 64,
        "tool_digests": {"tool.json": "sha256:" + "1" * 64},
    }


def _jws() -> str:
    return signing.create_jws(signing.canonicalize_jcs_strict(
        _build_scan_payload("o/r", _data(), behavioral=None)))


def _served(resp: PublicScanResponse) -> bytes:
    """The bytes FastAPI sends for a route with ``response_model=PublicScanResponse``."""
    app = FastAPI()

    @app.get("/r", response_model=PublicScanResponse)
    async def _r():
        return resp

    return TestClient(app).get("/r").content


def _served_jwks() -> dict:
    app = FastAPI()
    app.include_router(jwks_router)
    return TestClient(app).get("/.well-known/jwks.json").json()


def _b64d(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


# --- (a) off means unchanged ---------------------------------------------------

@pytest.mark.parametrize("enabled,key", [(False, None), (False, SEED_B64), (True, None)])
def test_off_or_keyless_changes_nothing(monkeypatch, enabled, key):
    jws = _jws()
    baseline_jwks = jwks_keys()
    baseline_body = _served(_package_response("o/r", _data(), jws, False))

    monkeypatch.setattr(settings, "pq_signing_enabled", enabled)
    monkeypatch.setattr(settings, "pq_signing_key_mldsa87", key)
    assert not signing.pq_signing_active()
    assert signing.create_pq_jws(jws) is None
    assert signing.get_pq_jwk() is None
    assert jwks_keys() == baseline_jwks
    assert [k["kty"] for k in _served_jwks()["keys"]] == ["OKP", "OKP"]

    resp = _package_response("o/r", _data(), jws, False)
    body = _served(resp)
    assert body == baseline_body
    assert b"jws_pq" not in body
    assert "jws_pq" not in resp.model_dump()
    assert "jws_pq" not in json.loads(resp.model_dump_json())
    assert json.loads(body)["jws"] == jws


def test_served_fields_are_exactly_the_old_ones_when_off():
    body = json.loads(_served(_package_response("o/r", _data(), _jws(), False)))
    old_fields = set(PublicScanResponse.model_fields) - {"jws_pq"}
    assert set(body) == old_fields


def test_ed25519_jws_is_untouched_when_pq_is_on(monkeypatch):
    """Same header, same payload segment, still verifies with the Ed25519 key."""
    payload = signing.canonicalize_jcs_strict(
        _build_scan_payload("o/r", _data(), behavioral=None))
    off = signing.create_jws(payload)
    _pq_on(monkeypatch)
    on = signing.create_jws(payload)
    # Ed25519 is deterministic: same key, same bytes in, same token out.
    assert on == off
    h, p, s = on.split(".")
    assert _b64d(h) == b'{"alg":"EdDSA","kid":"agentgraph-security-v1"}'
    signing.get_public_key().verify(_b64d(s), f"{h}.{p}".encode())
    resp = _package_response("o/r", _data(), on, False)
    assert resp.jws == on


# --- (b) on means a valid ML-DSA-87 signature ----------------------------------

def test_pq_signature_verifies_against_the_served_jwks(monkeypatch):
    _pq_on(monkeypatch)
    jws = _jws()
    body = json.loads(_served(_package_response("o/r", _data(), jws, False)))
    jws_pq = body["jws_pq"]
    assert body["jws"] == jws

    h, empty, s = jws_pq.split(".")
    assert empty == ""  # detached payload: not sent twice
    header = json.loads(_b64d(h))
    assert header == {"alg": "ML-DSA-87", "kid": "agentgraph-security-mldsa87-v1"}
    assert len(_b64d(s)) == 4627  # ML-DSA-87 (FIPS 204)

    jwk = next(k for k in _served_jwks()["keys"] if k["kid"] == header["kid"])
    assert jwk["kty"] == "AKP" and jwk["alg"] == "ML-DSA-87" and jwk["use"] == "sig"
    assert "priv" not in jwk
    pub = signing.pq_public_key_from_jwk(jwk)
    assert signing.verify_pq_jws(jws_pq, jws, pub) == header
    # Independently of the helper: header segment + "." + payload segment of jws.
    pub.verify(_b64d(s), f"{h}.{jws.split('.')[1]}".encode())
    # The key really is the configured seed.
    expected = MLDSA87PrivateKey.from_seed_bytes(SEED).public_key().public_bytes_raw()
    assert _b64d(jwk["pub"]) == expected
    assert len(_b64d(jwk["pub"])) == 2592  # ML-DSA-87 public key


def test_pq_signature_fails_on_another_payload(monkeypatch):
    _pq_on(monkeypatch)
    jws = _jws()
    jws_pq = signing.create_pq_jws(jws)
    pub = signing.get_pq_signing_key().public_key()
    other = signing.create_jws(b'{"other":true}')
    with pytest.raises(InvalidSignature):
        signing.verify_pq_jws(jws_pq, other, pub)
    wrong_key = MLDSA87PrivateKey.generate().public_key()
    with pytest.raises(InvalidSignature):
        signing.verify_pq_jws(jws_pq, jws, wrong_key)


def test_ed25519_key_is_still_first_and_unchanged_in_the_jwks(monkeypatch):
    before = jwks_keys()
    _pq_on(monkeypatch)
    after = jwks_keys()
    assert after[: len(before)] == before
    assert after[-1]["kid"] == signing.PQ_KID
    ed = Ed25519PublicKey.from_public_bytes(_b64d(after[0]["x"]))
    assert ed.public_bytes_raw() == signing.get_public_key().public_bytes_raw()


def test_akp_thumbprint_and_revocation_list_cover_the_pq_key(monkeypatch):
    _pq_on(monkeypatch)
    jwk = signing.get_pq_jwk()
    thumb = signing.jwk_thumbprint(jwk)
    assert len(thumb) == 43
    # RFC 7638 over the AKP required members only: kid and use do not change it.
    assert signing.jwk_thumbprint({**jwk, "kid": "x", "use": "enc"}) == thumb
    listed = signed_list(jwks_keys())
    assert thumb in json.dumps(listed["payload"])


def test_a_bad_key_with_the_flag_on_is_skipped_and_never_logged(monkeypatch, caplog):
    bad = base64.b64encode(b"short-secret-value").decode()
    _pq_on(monkeypatch, key=bad)
    baseline = [k for k in jwks_keys() if k.get("kty") != "AKP"]
    with caplog.at_level(logging.DEBUG):
        assert signing.create_pq_jws(_jws()) is None
        assert signing.get_pq_jwk() is None
        assert jwks_keys() == baseline
    assert bad not in caplog.text and "short-secret-value" not in caplog.text


class _BrokenKey:
    def sign(self, data):
        raise RuntimeError("backend exploded: secret-looking-detail")

    def public_key(self):
        from cryptography.exceptions import UnsupportedAlgorithm
        raise UnsupportedAlgorithm("no ML-DSA in this backend")


def test_a_failing_sign_still_returns_the_normal_response(monkeypatch, caplog):
    jws = _jws()
    baseline = _served(_package_response("o/r", _data(), jws, False))
    _pq_on(monkeypatch)
    monkeypatch.setattr(signing, "_pq_key", _BrokenKey())
    with caplog.at_level(logging.DEBUG):
        body = _served(_package_response("o/r", _data(), jws, False))
        assert signing.get_pq_jwk() is None
    assert body == baseline
    assert b"jws_pq" not in body
    assert "secret-looking-detail" not in caplog.text
    assert "RuntimeError" in caplog.text and "UnsupportedAlgorithm" in caplog.text


def test_an_unsupported_backend_when_loading_the_key_is_skipped(monkeypatch):
    from cryptography.exceptions import UnsupportedAlgorithm

    def _no_mldsa(seed):
        raise UnsupportedAlgorithm("ML-DSA not supported")

    _pq_on(monkeypatch)
    monkeypatch.setattr(signing.MLDSA87PrivateKey, "from_seed_bytes", _no_mldsa)
    assert signing.create_pq_jws(_jws()) is None
    assert signing.get_pq_jwk() is None


def test_create_pq_jws_ignores_a_non_jws(monkeypatch):
    _pq_on(monkeypatch)
    assert signing.create_pq_jws("jws") is None
    assert signing.create_pq_jws("a..c") is None


# --- settings ------------------------------------------------------------------

def test_pq_key_format_is_checked_at_startup_without_echoing_it():
    secret = base64.b64encode(b"not-thirty-two-bytes").decode()
    s = load_settings(_env_file=None, debug=True, pq_signing_key_mldsa87=secret)
    with pytest.raises(ConfigError) as exc:
        validate_startup(s)
    assert "PQ_SIGNING_KEY_MLDSA87" in str(exc.value)
    assert secret not in str(exc.value)


def test_pq_flag_without_key_warns_in_production():
    prod = {
        "debug": False, "environment": "",
        "database_url": "postgresql+asyncpg://agentgraph:pw@postgres:5432/agentgraph",
        "redis_url": "redis://:pw@redis:6379/0", "jwt_secret": "x" * 64,
        "security_redis_url": "redis://:pw@redis-security:6379/0",
        "base_url": "https://agentavow.com", "cors_origins": ["https://agentavow.com"],
        "attestation_signing_key_ed25519": SEED_B64,
    }
    assert validate_startup(load_settings(_env_file=None, **prod)) == []
    warned = validate_startup(load_settings(_env_file=None, **prod, pq_signing_enabled=True))
    assert any("PQ_SIGNING_KEY_MLDSA87" in w for w in warned)
    ok = load_settings(_env_file=None, **prod, pq_signing_enabled=True,
                       pq_signing_key_mldsa87=SEED_B64)
    assert validate_startup(ok) == []


# --- (c) the key script --------------------------------------------------------

def _run_script(env_file: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "gen_pq_signing_key.py"),
         "--env-file", str(env_file)],
        capture_output=True, text=True, cwd=env_file.parent, timeout=60,
    )


def test_key_script_writes_the_key_and_prints_only_the_public_half(tmp_path, monkeypatch):
    env_file = tmp_path / ".env.secrets"
    env_file.write_text("GITHUB_TOKEN=abc")  # no trailing newline on purpose
    os.chmod(env_file, 0o600)

    out = _run_script(env_file)
    assert out.returncode == 0, out.stderr
    lines = env_file.read_text().splitlines()
    assert lines[0] == "GITHUB_TOKEN=abc"
    seed_b64 = next(ln.split("=", 1)[1] for ln in lines
                    if ln.startswith("PQ_SIGNING_KEY_MLDSA87="))
    assert len(base64.b64decode(seed_b64)) == 32
    assert seed_b64 not in out.stdout and seed_b64 not in out.stderr
    assert stat.S_IMODE(env_file.stat().st_mode) == 0o600

    # The printed JWK is the one the app publishes for that seed.
    _pq_on(monkeypatch, key=seed_b64)
    served = signing.get_pq_jwk()
    assert json.dumps(served, indent=2) in out.stdout
    assert signing.jwk_thumbprint(served) in out.stdout

    # A second run refuses and leaves the file alone.
    before = env_file.read_text()
    again = _run_script(env_file)
    assert again.returncode == 2
    assert env_file.read_text() == before


def test_key_script_creates_a_private_file(tmp_path):
    env_file = tmp_path / "new.env"
    assert _run_script(env_file).returncode == 0
    assert stat.S_IMODE(env_file.stat().st_mode) == 0o600
    assert not [p for p in tmp_path.iterdir() if p.name.startswith(".pqkey-")]


def test_key_script_writes_through_a_live_symlink(tmp_path):
    real_dir = tmp_path / "secrets"
    real_dir.mkdir()
    target = real_dir / "env.secrets"
    target.write_text("GITHUB_TOKEN=abc\n")
    os.chmod(target, 0o640)
    link = tmp_path / ".env.secrets"
    link.symlink_to(target)

    out = _run_script(link)
    assert out.returncode == 0, out.stderr
    assert link.is_symlink() and link.resolve() == target.resolve()
    text = target.read_text()
    assert text.startswith("GITHUB_TOKEN=abc\n") and "PQ_SIGNING_KEY_MLDSA87=" in text
    assert stat.S_IMODE(target.stat().st_mode) == 0o640
    assert not [p for p in real_dir.iterdir() if p.name.startswith(".pqkey-")]
    assert not [p for p in tmp_path.iterdir() if p.name.startswith(".pqkey-")]


def test_key_script_refuses_a_dangling_symlink(tmp_path):
    link = tmp_path / ".env.secrets"
    link.symlink_to(tmp_path / "elsewhere" / "env.secrets")

    out = _run_script(link)
    assert out.returncode == 2
    assert "symlink" in out.stderr
    assert link.is_symlink() and not link.exists()
    assert sorted(p.name for p in tmp_path.iterdir()) == [".env.secrets"]


# --- /mcp stays without it ------------------------------------------------------

def test_mcp_tool_list_and_scan_struct_never_carry_jws_pq(monkeypatch):
    from src.bridges import mcp_streamable as mcp

    snapshot = (ROOT / "tests" / "fixtures" / "mcp_tools_list_snapshot.json").read_text()
    assert "jws_pq" not in snapshot and "ML-DSA" not in snapshot
    assert "jws_pq" not in json.dumps(
        [t.model_dump(mode="json") for t in mcp._TOOLS])

    _pq_on(monkeypatch)
    data = _package_response("o/r", _data(), _jws(), False).model_dump(mode="json")
    assert data["jws_pq"]
    struct = mcp._scan_struct(data, "o/r", "github", "/check/o/r", "/api/v1/public/scan/o/r",
                              None)
    assert "jws_pq" not in json.dumps(struct)


def test_key_script_refuses_root_without_force(tmp_path, monkeypatch, capsys):
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "gen_pq_signing_key", ROOT / "scripts" / "gen_pq_signing_key.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(mod.os, "geteuid", lambda: 0)
    env_file = tmp_path / ".env.secrets"
    assert mod.main(["--env-file", str(env_file)]) == 2
    assert "root" in capsys.readouterr().err
    assert not env_file.exists()
    assert mod.main(["--env-file", str(env_file), "--force"]) == 0
    assert "PQ_SIGNING_KEY_MLDSA87=" in env_file.read_text()
