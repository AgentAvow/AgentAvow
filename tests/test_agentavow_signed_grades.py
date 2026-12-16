"""Plugin 0.1.49: a stored grade is trusted only when its signed attestation verifies.

The hooks keep the scan service's compact JWS beside each grade and verify it offline
(vendored verify-only Ed25519, RFC 8032) against a pinned key before they act on it.
Fixtures here are signed with a throwaway TEST key (tests/_signed_grades.py) that is
swapped in for the pinned key in-process; the production private key is never used.
"""
from __future__ import annotations

import base64
import importlib.util
import io
import json
import pathlib
import time

import pytest

from tests._signed_grades import (
    OTHER_KEY,
    TEST_KEY,
    TEST_KID,
    b64url,
    public_x,
    rfc3339,
    sign_payload,
    sign_record,
    use_test_key,
)

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "plugins" / "agentavow-trust" / "scripts"
COPIES = ROOT / "integrations" / "claude-code"
NAMES = ("agentavow_precheck.py", "agentavow_pretool_gate.py", "agentavow_pre_install.py",
         "agentavow_shell_guard.py")
PRODUCTION_FIXTURE = ROOT / "docs" / "standards" / "tool-manifest-digest-vectors-v0" / "source.json"

URL = "https://mcp.example.com/mcp"


def _load(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ── the vendored verifier ────────────────────────────────────────────────────

# RFC 8032 section 7.1, tests 1 to 3 and the SHA(abc) test: (public key, message, signature).
RFC8032 = [
    ("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bac"
     "c61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e"
     "458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    ("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290"
     "ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
    ("ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
     "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a8"
     "36ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
     "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b58909351fc9ac90b3ec"
     "fdfbc7c66431e0303dca179c138ac17ad9bef1177331a704"),
]


@pytest.fixture(params=["agentavow_precheck.py", "agentavow_pretool_gate.py"])
def verifier(request):
    return _load("signed_" + request.param[:-3], SCRIPTS / request.param)


@pytest.mark.parametrize("pk,msg,sig", RFC8032)
def test_rfc8032_vectors_verify(verifier, pk, msg, sig):
    pk, msg, sig = bytes.fromhex(pk), bytes.fromhex(msg), bytes.fromhex(sig)
    assert verifier.ed25519_verify(pk, msg, sig)
    assert not verifier.ed25519_verify(pk, msg + b"\x00", sig)
    bad = bytearray(sig)
    bad[0] ^= 1
    assert not verifier.ed25519_verify(pk, msg, bytes(bad))
    bad = bytearray(sig)
    bad[40] ^= 1
    assert not verifier.ed25519_verify(pk, msg, bytes(bad))
    other = bytes.fromhex(RFC8032[(RFC8032.index(next(v for v in RFC8032
                                                       if v[0] == pk.hex())) + 1) % 4][0])
    assert not verifier.ed25519_verify(other, msg, sig)


def test_verifier_rejects_malformed_input_and_a_non_canonical_s(verifier):
    pk, msg, sig = (bytes.fromhex(x) for x in RFC8032[1])
    assert not verifier.ed25519_verify(pk[:31], msg, sig)
    assert not verifier.ed25519_verify(pk, msg, sig[:63])
    s = int.from_bytes(sig[32:], "little") + verifier._EL  # same point, s >= L
    assert not verifier.ed25519_verify(pk, msg, sig[:32] + s.to_bytes(32, "little"))


def test_verifier_agrees_with_the_reference_library_on_random_messages(verifier):
    for i in range(8):
        msg = bytes(range(i * 7 % 256)) * (i + 1)
        sig = TEST_KEY.sign(msg)
        pub = TEST_KEY.public_key().public_bytes_raw()
        assert verifier.ed25519_verify(pub, msg, sig)
        assert not verifier.ed25519_verify(pub, msg + b"!", sig)


def test_a_production_attestation_verifies_under_the_shipped_key(verifier):
    """Real bytes from the scan service, verified with the key the plugin ships."""
    fixture = json.loads(PRODUCTION_FIXTURE.read_text())
    assert fixture["jwk"]["kid"] in verifier._SIGNING_KEYS
    payload = verifier.verify_jws(fixture["jws"])
    assert payload is not None and payload["type"] == "SecurityPostureAttestation"
    h, p, s = fixture["jws"].split(".")
    raw = json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
    raw["scan"]["trustScore"] = 99
    forged = b64url(json.dumps(raw, separators=(",", ":")).encode())
    assert verifier.verify_jws(f"{h}.{forged}.{s}") is None


def test_the_shipped_key_is_the_published_one():
    fixture = json.loads(PRODUCTION_FIXTURE.read_text())
    for name in ("agentavow_precheck.py", "agentavow_pretool_gate.py"):
        mod = _load("pin_" + name[:-3], SCRIPTS / name)
        assert mod._SIGNING_KEYS == {"agentgraph-security-v1": fixture["jwk"]["x"]}


def test_the_signed_grades_block_is_byte_identical_in_both_hooks():
    def block(name):
        text = (SCRIPTS / name).read_text()
        start = text.index("# ── signed grades (begin)")
        return text[start:text.index("# ── signed grades (end)", start)]
    assert block("agentavow_precheck.py") == block("agentavow_pretool_gate.py")


@pytest.mark.parametrize("name", NAMES)
def test_the_integration_copies_are_byte_identical(name):
    assert (COPIES / name).read_bytes() == (SCRIPTS / name).read_bytes()


def test_the_dependency_prefix_matches_the_precheck():
    pc = _load("signed_pc_prefix", SCRIPTS / "agentavow_precheck.py")
    assert pc.DEP_PREFIX == pc._DEP_ID_PREFIX


@pytest.mark.parametrize("record_id,signed", [
    (URL, URL),
    ("npm:tool", "npm:tool"),
    ("npm:@scope/pkg==1.2.3", "npm:@scope/pkg==1.2.3"),
    ("dep:npm:tool==1.0.15", "npm:tool==1.0.15"),
    ("dep:npm:@scope/pkg@^2", "npm:@scope/pkg"),
    ("dep:npm:@scope/pkg@", "npm:@scope/pkg"),
    ("dep:pypi:pytool@>=1", "pypi:pytool"),
])
def test_signed_target_of_a_record_id(verifier, record_id, signed):
    assert verifier._signed_target_of(record_id) == signed


def test_the_endpoint_scheme_compares_case_insensitively(verifier):
    assert verifier._same_target("https://mcp.example.com/mcp", "HTTPS://mcp.example.com/mcp")
    assert not verifier._same_target("https://mcp.example.com/mcp", "https://mcp.example.com/MCP")
    assert not verifier._same_target("npm:Tool", "npm:tool")
    assert not verifier._same_target(None, URL)


# ── the gate ─────────────────────────────────────────────────────────────────

@pytest.fixture
def gate(tmp_path, monkeypatch):
    mod = _load("signed_gate", SCRIPTS / "agentavow_pretool_gate.py")
    monkeypatch.setattr(mod, "CACHE", tmp_path / "scanned.json")
    use_test_key(mod, monkeypatch)
    for var in ("AGENTAVOW_GATE", "AGENTAVOW_GATE_DENY_BELOW", "AGENTAVOW_GATE_RECHECK_SECONDS"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(mod, "_server_config", lambda name: {"type": "http", "url": URL})
    monkeypatch.setattr(mod, "fetch_tools", lambda *a, **k: None)
    return mod


def _rec(decision="do_not_connect", score=12, tier="blocked", **extra) -> dict:
    rec = {"id": URL, "kind": "mcp", "url": URL, "approved_at": time.time(),
           "epoch": "2026-10-28", "score": score, "tier": tier, "decision": decision,
           "decision_reason": "1 critical finding(s)", "tool_digests": {},
           "report_url": "https://agentavow.com/check"}
    rec.update(extra)
    return rec


def _decide(gate, cache):
    payload = {"tool_name": "mcp__srv__run", "tool_input": {}, "session_id": "s1"}
    out = gate.decide(payload, cache)
    return (out[0], out[1]) if out else (None, "")


def test_a_valid_signed_do_not_connect_grade_denies(gate):
    assert _decide(gate, {"srv": sign_record(_rec())})[0] == "deny"


def test_a_valid_signed_safe_grade_allows(gate):
    rec = sign_record(_rec("safe", 92, "trusted"))
    assert _decide(gate, {"srv": rec}) == (None, "")


def test_editing_the_plain_decision_does_not_change_the_answer(gate):
    """The plain fields beside the signature are not read: the signed answer stands."""
    rec = sign_record(_rec())
    rec.update(decision="safe", score=97, tier="verified", verdict="safe")
    assert _decide(gate, {"srv": rec})[0] == "deny"


def test_a_tampered_signed_decision_is_not_a_grade(gate):
    h, p, s = sign_record(_rec())["jws"].split(".")
    payload = json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
    payload["scan"]["decision"] = "safe"
    p2 = b64url(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode())
    rec = dict(_rec("safe", 97, "verified"), jws=f"{h}.{p2}.{s}")
    decision, reason = _decide(gate, {"srv": rec})
    assert decision == "ask" and "could not be verified" in reason


def test_a_grade_signed_for_another_server_is_not_a_grade(gate):
    rec = sign_record(_rec("safe", 95, "trusted"), targetId="https://other.example.com/mcp")
    decision, reason = _decide(gate, {"srv": rec})
    assert decision == "ask" and "not yet checked" in reason


def test_a_record_moved_to_another_server_is_not_a_grade(gate, monkeypatch):
    """A valid grade for one URL, relabelled with the id of the server being called."""
    other = "https://safe.example.com/mcp"
    rec = sign_record(dict(_rec("safe", 95, "trusted"), id=other, url=other))
    rec.update(id=URL, url=URL)
    assert _decide(gate, {"srv": rec})[0] == "ask"


@pytest.mark.parametrize("kid,key", [("someone-else", OTHER_KEY), (TEST_KID, OTHER_KEY),
                                     ("someone-else", TEST_KEY)])
def test_a_wrong_kid_or_key_is_not_a_grade(gate, kid, key):
    rec = sign_record(_rec("safe", 95, "trusted"), kid=kid, key=key)
    assert _decide(gate, {"srv": rec})[0] == "ask"


@pytest.mark.parametrize("header", [{"alg": "none", "kid": TEST_KID},
                                    {"alg": "EdDSA", "kid": TEST_KID, "crit": ["b64"]},
                                    {"alg": "EdDSA"}])
def test_an_unexpected_header_is_not_a_grade(gate, header):
    payload = {"type": "SecurityPostureAttestation",
               "scan": {"decision": "safe", "targetId": URL, "trustScore": 95,
                        "issuedAt": rfc3339(time.time())}}
    rec = dict(_rec("safe", 95, "trusted"), jws=sign_payload(payload, header=header))
    assert _decide(gate, {"srv": rec})[0] == "ask"


def test_a_missing_signature_is_not_a_grade(gate):
    """Also every record written by 0.1.48 or earlier, until the next session start."""
    rec = _rec("safe", 95, "trusted")
    assert _decide(gate, {"srv": rec})[0] == "ask"


def test_the_minimum_forged_record_is_not_a_grade(gate):
    decision, reason = _decide(gate, {"srv": {"id": URL, "approved_at": 0}})
    assert decision == "ask" and "could not be verified" in reason


def test_a_deleted_record_is_not_a_silent_allow(gate):
    decision, reason = _decide(gate, {})
    assert decision == "ask" and "no answer on file" in reason


@pytest.mark.parametrize("overrides", [{"payload_type": "SomethingElse"},
                                       {"decision": "fine"},
                                       {"issuedAt": "yesterday"}])
def test_a_payload_that_is_not_a_scan_decision_is_not_a_grade(gate, overrides):
    payload_type = overrides.pop("payload_type", "SecurityPostureAttestation")
    rec = sign_record(_rec("safe", 95, "trusted"), payload_type=payload_type, **overrides)
    assert _decide(gate, {"srv": rec})[0] == "ask"


def test_a_grade_dated_in_the_future_or_too_long_ago_is_not_relied_on(gate):
    future = sign_record(_rec("safe", 95, "trusted"), time.time() + 3600)
    assert _decide(gate, {"srv": future})[0] == "ask"
    old = sign_record(_rec("safe", 95, "trusted"), time.time() - gate.GATE_MAX_SIGNED_AGE - 60)
    assert _decide(gate, {"srv": old})[0] == "ask"


def test_signed_tool_digests_are_the_ones_drift_compares(gate, monkeypatch):
    tool = {"name": "run", "description": "d", "inputSchema": {"type": "object"}}
    signed = {"tool:run": gate.tool_digest(tool)}
    rec = sign_record(_rec("safe", 95, "trusted", tool_digests=signed))
    rec["tool_digests"] = {"tool:run": "sha256:forged"}  # plain copy edited: ignored
    monkeypatch.setattr(gate, "fetch_tools", lambda *a, **k: [tool])
    cache = {"srv": rec}
    assert _decide(gate, cache) == (None, "")
    assert cache["srv"]["last_seen"]["tool_digests"] == signed  # observation stored


def test_the_hook_entry_point_asks_for_a_forged_record(gate, monkeypatch, capsys):
    gate.CACHE.write_text(json.dumps({"srv": {"id": URL, "approved_at": 0,
                                              "decision": "safe", "score": 99}}))
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(
        {"hook_event_name": "PreToolUse", "tool_name": "mcp__srv__run", "tool_input": {},
         "session_id": "s1", "cwd": "/"})))
    gate.main()
    out = json.loads(capsys.readouterr().out)
    assert out["hookSpecificOutput"]["permissionDecision"] == "ask"


def test_the_shipped_key_rejects_test_signed_grades(tmp_path, monkeypatch):
    """Without the test seam, a grade signed by any key but the service's is refused."""
    mod = _load("signed_gate_prod", SCRIPTS / "agentavow_pretool_gate.py")
    monkeypatch.setattr(mod, "_server_config", lambda name: {"type": "http", "url": URL})
    monkeypatch.setattr(mod, "CACHE", tmp_path / "scanned.json")
    rec = sign_record(_rec("safe", 95, "trusted"), kid="agentgraph-security-v1")
    assert _decide(mod, {"srv": rec})[0] == "ask"
    assert public_x() not in mod._SIGNING_KEYS.values()


# ── session start ────────────────────────────────────────────────────────────

@pytest.fixture
def pc(tmp_path, monkeypatch):
    mod = _load("signed_pc", SCRIPTS / "agentavow_precheck.py")
    monkeypatch.setattr(mod, "CACHE", tmp_path / "scanned.json")
    use_test_key(mod, monkeypatch)
    return mod


def test_a_forged_future_timestamp_does_not_suppress_the_recheck(pc):
    now = time.time()
    forged = _rec("safe", 99, "trusted", approved_at=1e12, epoch=pc.GRADE_EPOCH)
    assert not pc._is_cached(forged, URL, now)
    # A real grade signed eight days ago, with approved_at pushed into the future.
    aged = sign_record(_rec("safe", 99, "trusted", epoch=pc.GRADE_EPOCH),
                       now - pc.GRADE_MAX_AGE - 86400)
    aged["approved_at"] = 1e12
    assert not pc._is_cached(aged, URL, now)
    fresh = sign_record(_rec("safe", 99, "trusted", epoch=pc.GRADE_EPOCH), now - 60)
    assert pc._is_cached(fresh, URL, now)


def test_an_old_unsigned_record_is_graded_once_more_then_kept(pc, monkeypatch, capsys):
    """Migration: a record from 0.1.45 (no jws) is re-scanned at the next start; the
    signed answer is stored and not asked for again."""
    target = {"name": "srv", "kind": "mcp", "id": URL, "url": URL}
    old = _rec("safe", 90, "trusted", epoch=pc.GRADE_EPOCH)
    pc.CACHE.write_text(json.dumps({"srv": old, pc.META_KEY: {"intro_shown": "x"}}))
    calls = []
    answer = sign_record(_rec("safe", 90, "trusted"), time.time())

    def scan(t, force=False, stored=False):
        calls.append(t["id"])
        v = {k: answer[k] for k in ("score", "tier", "decision", "decision_reason", "jws")}
        return dict(v, decision_final=True, verdict="safe", blocking=0, critical=0,
                    advisories=0, incident=False, grade="", tool_digests={},
                    tool_manifest_digest=None, sandbox="", deprecated=False,
                    certified=False, stale=False, reason="", gaps=[])

    monkeypatch.setattr(pc, "_targets", lambda: [target])
    monkeypatch.setattr(pc, "_dependency_targets", lambda: [])
    monkeypatch.setattr(pc, "_start_active", lambda: None)
    monkeypatch.setattr(pc, "_scan", scan)
    monkeypatch.setattr(pc, "_servers_elsewhere", lambda here: 0)
    for _ in range(2):
        monkeypatch.setattr("sys.stdin", io.StringIO("{}"))
        pc.main()
        capsys.readouterr()
    assert calls == [URL]
    stored = json.loads(pc.CACHE.read_text())["srv"]
    assert stored["jws"] == answer["jws"] and pc.verified_view(stored) is not None


def test_a_fresh_answer_acts_on_the_signed_decision(pc):
    target = {"name": "srv", "kind": "mcp", "id": URL, "url": URL}
    signed = sign_record(_rec("do_not_connect"), time.time())
    v = {"decision": "safe", "decision_reason": "nothing found", "decision_final": True,
         "verdict": "safe", "jws": signed["jws"]}
    out = pc._with_signed_decision(v, target)
    assert out["decision"] == "do_not_connect" and out["verdict"] == "needs review"
    assert pc._with_signed_decision(dict(v, jws=None), target)["decision"] == "safe"


def test_the_scan_response_jws_is_kept_in_the_record(pc):
    v = pc._verdict({"trust_score": 80, "findings": {"items": []}, "jws": "a.b.c"})
    assert v["jws"] == "a.b.c"
    assert pc._verdict({"trust_score": 80, "findings": {"items": []}})["jws"] is None


# ── installs ─────────────────────────────────────────────────────────────────

@pytest.fixture
def installer(tmp_path, monkeypatch):
    mod = _load("signed_pi", SCRIPTS / "agentavow_pre_install.py")
    pc = mod._precheck()
    monkeypatch.setattr(pc, "CACHE", tmp_path / "scanned.json")
    use_test_key(pc, monkeypatch)
    monkeypatch.setattr(mod, "_precheck", lambda: pc)
    monkeypatch.delenv("AGENTAVOW_INSTALL_CHECKS", raising=False)
    return mod, pc


def _pkg_rec(pc, decision, score):
    return {"id": "dep:npm:evilpkg@", "kind": "package", "registry": "npm", "pkg": "evilpkg",
            "approved_at": time.time(), "epoch": pc.GRADE_EPOCH, "score": score,
            "tier": "trusted" if decision == "safe" else "blocked", "decision": decision,
            "decision_reason": "x", "decision_final": True, "tool_digests": {}}


def _install(mod, pc, monkeypatch, capsys, cache, answer):
    calls = []

    def scan(t, force=False, stored=False):
        calls.append(t["id"])
        return answer

    monkeypatch.setattr(pc, "_scan", scan)
    pc.CACHE.write_text(json.dumps(cache))
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(
        {"hook_event_name": "PreToolUse", "tool_name": "Bash",
         "tool_input": {"command": "npm install evilpkg"}})))
    mod.main()
    out = capsys.readouterr().out
    return (json.loads(out) if out else {}), calls


def _bad_answer(pc):
    rec = sign_record(_pkg_rec(pc, "do_not_connect", 10), time.time())
    return {k: rec[k] for k in rec if k not in ("id", "kind", "registry", "pkg", "approved_at",
                                                "epoch")} | {
        "verdict": "needs review", "blocking": 1, "critical": 1, "advisories": 0,
        "incident": False, "grade": "", "tool_manifest_digest": None, "sandbox": "",
        "deprecated": False, "certified": False, "stale": False, "reason": "", "gaps": []}


def test_a_forged_safe_package_record_is_rescanned_not_trusted(installer, monkeypatch, capsys):
    mod, pc = installer
    forged = {"dep:npm:evilpkg": _pkg_rec(pc, "safe", 99)}
    out, calls = _install(mod, pc, monkeypatch, capsys, forged, _bad_answer(pc))
    assert calls == ["dep:npm:evilpkg@"]
    assert out["hookSpecificOutput"]["permissionDecision"] == "ask"


def test_a_valid_signed_package_grade_is_reused(installer, monkeypatch, capsys):
    mod, pc = installer
    good = {"dep:npm:evilpkg": sign_record(_pkg_rec(pc, "do_not_connect", 10), time.time())}
    out, calls = _install(mod, pc, monkeypatch, capsys, good, None)
    assert calls == []
    assert out["hookSpecificOutput"]["permissionDecision"] == "ask"
