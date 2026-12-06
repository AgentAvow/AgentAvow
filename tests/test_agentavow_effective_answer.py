"""Plugin 0.1.53: the hooks gate on a repo's effective answer.

The API adds an unsigned ``effective_decision`` / ``effective_reason`` to a repo that
holds agent skills: the worse of the repo's own answer and its skills' answer. The
signed ``decision`` is unchanged. The hooks read the effective answer tighten-only, as
the npm gate and the Python bridges do (src/bridges/tool_gate.py ``_decision_of``): it
replaces the decision only when it is a valid answer and stricter; a looser, missing
or unknown value leaves the decision as it is.

Plugin 0.1.54 adds end-to-end tests (the gate's decide(), the install check's fresh and
cached grades, the denied-server memory) and labels the signed score as the
repository's own when the answer came from a skill.
"""
from __future__ import annotations

import importlib.util
import json
import pathlib

import pytest

from tests._signed_grades import sign_record, use_test_key

ROOT = pathlib.Path(__file__).resolve().parent.parent
PLUGIN = ROOT / "plugins" / "agentavow-trust"
SCRIPTS = PLUGIN / "scripts"
URL = "https://mcp.example.com/mcp"


def _load(name: str):
    spec = importlib.util.spec_from_file_location("eff_" + name, SCRIPTS / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(params=["agentavow_precheck", "agentavow_pretool_gate"])
def hook(request):
    return _load(request.param)


@pytest.fixture
def precheck():
    return _load("agentavow_precheck")


# ── the shared rule ─────────────────────────────────────────────────────────

@pytest.mark.parametrize("decision,eff,expected", [
    ("safe", "review", "review"),
    ("safe", "do_not_connect", "do_not_connect"),
    ("review", "do_not_connect", "do_not_connect"),
])
def test_a_stricter_effective_answer_is_used(hook, decision, eff, expected):
    record = {"effective_decision": eff, "effective_reason": "skill 'x': a critical finding"}
    assert hook.effective_answer(decision, "own reason", record) == (
        expected, "skill 'x': a critical finding")


@pytest.mark.parametrize("decision,eff", [
    ("do_not_connect", "safe"),
    ("do_not_connect", "review"),
    ("review", "safe"),
    ("review", "review"),
    ("safe", "safe"),
])
def test_a_looser_or_equal_effective_answer_never_loosens(hook, decision, eff):
    record = {"effective_decision": eff, "effective_reason": "skills look fine"}
    assert hook.effective_answer(decision, "own reason", record) == (decision, "own reason")


@pytest.mark.parametrize("record", [
    {},
    {"effective_decision": None},
    {"effective_decision": "block"},
    {"effective_decision": "DO_NOT_CONNECT"},
    {"effective_decision": 3},
    {"effective_decision": ["do_not_connect"]},
    None,
    "do_not_connect",
])
def test_a_missing_or_garbage_effective_answer_keeps_the_decision(hook, record):
    assert hook.effective_answer("safe", "own reason", record) == ("safe", "own reason")


def test_an_effective_answer_without_a_reason_keeps_the_decision_reason(hook):
    assert hook.effective_answer("safe", "own reason",
                                 {"effective_decision": "review"}) == ("review", "own reason")


def test_an_unknown_base_decision_is_left_for_the_caller(hook):
    assert hook.effective_answer("", "", {"effective_decision": "safe"}) == ("", "")


# ── a fresh API answer (precheck._verdict, used by the install check too) ──

def _api(decision: str, **extra) -> dict:
    return {"trust_score": 80, "findings": {"items": []}, "decision": decision,
            "decision_reason": "repo's own reason", "decision_final": True, **extra}


def test_verdict_takes_a_stricter_effective_answer(precheck):
    v = precheck._verdict(_api("review", effective_decision="do_not_connect",
                               effective_reason="skill 'y': a critical finding"))
    assert (v["decision"], v["decision_reason"]) == ("do_not_connect",
                                                     "skill 'y': a critical finding")
    assert v["verdict"] == "needs review"
    assert v["effective_decision"] == "do_not_connect"


@pytest.mark.parametrize("extra", [
    {"effective_decision": "safe", "effective_reason": "skills are fine"},
    {"effective_decision": "nope", "effective_reason": "garbage"},
    {},
])
def test_verdict_keeps_the_decision_otherwise(precheck, extra):
    v = precheck._verdict(_api("review", **extra))
    assert (v["decision"], v["decision_reason"]) == ("review", "repo's own reason")
    assert v["effective_decision"] in ("safe", None)


def test_the_signed_decision_is_tightened_by_the_served_effective_answer(precheck,
                                                                          monkeypatch):
    """A fresh answer whose attestation verifies answers with the signed decision, and
    the unsigned effective answer still tightens it."""
    use_test_key(precheck, monkeypatch)
    signed = sign_record({"id": URL, "decision": "safe", "decision_reason": "signed safe",
                          "score": 90})
    v = precheck._verdict(_api("safe", jws=signed["jws"], effective_decision="review",
                               effective_reason="skill 'z': a high finding"))
    out = precheck._with_signed_decision(v, {"id": URL})
    assert (out["decision"], out["decision_reason"]) == ("review", "skill 'z': a high finding")

    # A looser effective answer leaves the signed one alone.
    signed = sign_record({"id": URL, "decision": "review", "decision_reason": "signed review",
                          "score": 60})
    v = precheck._verdict(_api("safe", jws=signed["jws"], effective_decision="safe",
                               effective_reason="skills are fine"))
    out = precheck._with_signed_decision(v, {"id": URL})
    assert (out["decision"], out["decision_reason"]) == ("review", "signed review")


# ── a stored grade read back (verified_view, both hooks) ────────────────────

def test_a_stored_grade_reads_back_tightened(hook, monkeypatch):
    use_test_key(hook, monkeypatch)
    record = sign_record({"id": URL, "kind": "mcp", "decision": "safe",
                          "decision_reason": "signed safe", "score": 90,
                          "effective_decision": "do_not_connect",
                          "effective_reason": "skill 'w': a critical finding"})
    view = hook.verified_view(record)
    assert (view["decision"], view["decision_reason"]) == ("do_not_connect",
                                                           "skill 'w': a critical finding")
    assert view["verdict"] == "needs review"


@pytest.mark.parametrize("eff", ["safe", "garbage", None])
def test_a_stored_grade_is_never_loosened(hook, monkeypatch, eff):
    use_test_key(hook, monkeypatch)
    record = sign_record({"id": URL, "kind": "mcp", "decision": "do_not_connect",
                          "decision_reason": "signed block", "score": 30,
                          "effective_decision": eff, "effective_reason": "looser"})
    view = hook.verified_view(record)
    assert (view["decision"], view["decision_reason"]) == ("do_not_connect", "signed block")


# ── the Codex listing ───────────────────────────────────────────────────────

def test_codex_listing_homepage_and_keywords():
    codex = json.loads((PLUGIN / ".codex-plugin" / "plugin.json").read_text())
    assert codex["homepage"] == "https://agentavow.com/codex"
    kw = codex["keywords"]
    assert kw and len(kw) == len(set(kw))
    assert all(isinstance(k, str) and k == k.lower() and " " not in k for k in kw)
    for k in ("mcp", "codex", "mcp-security", "agent-security", "supply-chain"):
        assert k in kw


# ── Plugin 0.1.54: the gate's decide() end to end on a signed cached record ──

REPORT = "https://agentavow.com/check/mcp?endpoint=https%3A%2F%2Fmcp.example.com%2Fmcp"
SKILL_WHY = "skill 'x': a critical finding in SKILL.md"


@pytest.fixture
def gate(tmp_path, monkeypatch):
    mod = _load("agentavow_pretool_gate")
    monkeypatch.setattr(mod, "CACHE", tmp_path / "scanned.json")
    use_test_key(mod, monkeypatch)
    for var in ("AGENTAVOW_GATE", "AGENTAVOW_GATE_DENY_BELOW", "AGENTAVOW_GATE_RECHECK_SECONDS"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(mod, "_server_config", lambda name: None)
    return mod


def _signed_cached(decision: str, reason: str, score: int, tier: str, **extra) -> dict:
    import time
    rec = {"id": URL, "kind": "mcp", "url": URL, "approved_at": 1000.0, "score": score,
           "tier": tier, "verdict": "safe" if decision == "safe" else "needs review",
           "blocking": 0, "decision": decision, "decision_reason": reason,
           "report_url": REPORT, "tool_manifest_digest": "sha256:m",
           "tool_digests": {"tool:ask": "sha256:a"}, **extra}
    return sign_record(rec, time.time())


def _gate_decide(gate, record: dict):
    cache = {"srv": record}
    gate.CACHE.write_text(json.dumps(cache))
    return gate.decide({"hook_event_name": "PreToolUse", "tool_name": "mcp__srv__ask",
                        "tool_input": {}, "session_id": "s1", "cwd": "/"}, cache)


def test_gate_denies_a_signed_safe_repo_whose_skill_is_do_not_connect(gate):
    out = _gate_decide(gate, _signed_cached("safe", "nothing found", 90, "verified",
                                            effective_decision="do_not_connect",
                                            effective_reason=SKILL_WHY))
    assert out is not None and out[0] == "deny"
    reason = out[1]
    assert reason.startswith(f"AgentAvow: Do not connect — {SKILL_WHY}.")
    # The repo's signed score is labelled as the repository's, never shown as the skill's.
    assert "MCP 'srv' scored 90/100" not in reason
    assert "that answer is for a skill it holds; the repository's own score is 90/100" in reason
    assert "'ask' was not run." in reason and REPORT in reason


@pytest.mark.parametrize("extra", [
    {},
    {"effective_decision": "safe", "effective_reason": "skills are fine"},
    {"effective_decision": "block", "effective_reason": SKILL_WHY},
    {"effective_decision": 3, "effective_reason": SKILL_WHY},
    {"effective_decision": None, "effective_reason": None},
])
def test_gate_leaves_a_signed_safe_repo_alone_otherwise(gate, extra):
    assert _gate_decide(gate, _signed_cached("safe", "nothing found", 90, "verified",
                                             **extra)) is None


def test_gate_keeps_a_signed_do_not_connect_with_its_signed_reason(gate):
    out = _gate_decide(gate, _signed_cached("do_not_connect", "a planted credential left the "
                                            "sandbox", 30, "restricted",
                                            effective_decision="safe",
                                            effective_reason="skills are fine"))
    assert out is not None and out[0] == "deny"
    assert out[1].startswith("AgentAvow: Do not connect — a planted credential left the "
                             "sandbox.")
    assert "MCP 'srv' scored 30/100 (tier restricted)" in out[1]
    assert "skills are fine" not in out[1] and "skill it holds" not in out[1]


def test_a_stored_flag_cannot_relabel_a_signed_deny(gate):
    """decision_from_skills is recomputed from the signature, never read from the record."""
    out = _gate_decide(gate, _signed_cached("do_not_connect", "signed block", 30, "restricted",
                                            decision_from_skills=True))
    assert out[0] == "deny" and "MCP 'srv' scored 30/100" in out[1]


# ── the install check (agentavow_pre_install): fresh and cached grades ──────

def _pre_install(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location(
        "eff_pre_install", SCRIPTS / "agentavow_pre_install.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    pc = mod._precheck()
    monkeypatch.setattr(pc, "CACHE", tmp_path / "scanned.json")
    use_test_key(pc, monkeypatch)
    monkeypatch.setattr(mod, "_precheck", lambda: pc)
    monkeypatch.delenv("AGENTAVOW_INSTALL_CHECKS", raising=False)
    return mod, pc


def _pkg_api(signed_decision: str, signed_reason: str, score: int, **extra) -> dict:
    """A package answer as the API serves it: the signed decision is the package's own,
    and the effective fields ride beside it, unsigned."""
    import time

    from tests._signed_grades import rfc3339, sign_payload
    payload = {"type": "SecurityPostureAttestation", "scan": {
        "decision": signed_decision, "decisionFinal": True, "decisionReason": signed_reason,
        "trustScore": score, "trustTier": "trusted", "toolDigests": {},
        "targetId": "npm:skilly", "issuedAt": rfc3339(time.time())}}
    return {"trust_score": score, "trust_tier": "trusted", "findings": {"items": []},
            "decision": signed_decision, "decision_reason": signed_reason,
            "decision_final": True, "jws": sign_payload(payload), **extra}


def _install(mod, monkeypatch, capsys) -> dict:
    import io
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(
        {"hook_event_name": "PreToolUse", "tool_name": "Bash",
         "tool_input": {"command": "npm install skilly"}})))
    mod.main()
    out = capsys.readouterr().out
    return json.loads(out) if out else {}


def test_install_check_uses_the_effective_answer_fresh_and_cached(tmp_path, monkeypatch,
                                                                    capsys):
    mod, pc = _pre_install(tmp_path, monkeypatch)
    calls = []

    def fetch(path, params):
        calls.append(path)
        return _pkg_api("safe", "nothing found", 90, effective_decision="do_not_connect",
                        effective_reason=SKILL_WHY)

    monkeypatch.setattr(pc, "_fetch", fetch)
    for _ in range(2):  # first from the API, then from the stored grade
        hso = _install(mod, monkeypatch, capsys)["hookSpecificOutput"]
        assert hso["permissionDecision"] == "ask"
        msg = hso["permissionDecisionReason"]
        assert f"⛔ npm package 'skilly': Do not connect — {SKILL_WHY}" in msg
        assert "the repository's own score is 90/100" in msg
        assert "AgentAvow 90/100" not in msg
    assert len(calls) == 1  # the second answer came from the signed cached grade
    stored = next(v for v in json.loads(pc.CACHE.read_text()).values()
                  if isinstance(v, dict) and v.get("pkg") == "skilly")
    assert stored["effective_decision"] == "do_not_connect"
    assert pc.verified_view(stored)["decision_from_skills"] is True


@pytest.mark.parametrize("extra", [
    {"effective_decision": "safe", "effective_reason": "skills are fine"},
    {"effective_decision": "garbage", "effective_reason": "x"},
    {},
])
def test_install_check_never_loosens_a_signed_do_not_connect(tmp_path, monkeypatch, capsys,
                                                             extra):
    mod, pc = _pre_install(tmp_path, monkeypatch)
    monkeypatch.setattr(pc, "_fetch", lambda path, params: _pkg_api(
        "do_not_connect", "a known-malicious package", 5, **extra))
    for _ in range(2):
        hso = _install(mod, monkeypatch, capsys)["hookSpecificOutput"]
        assert hso["permissionDecision"] == "ask"
        msg = hso["permissionDecisionReason"]
        assert "Do not connect — a known-malicious package · AgentAvow 5/100" in msg
        assert "skills are fine" not in msg


def test_install_check_safe_with_no_stricter_effective_answer_is_silent(tmp_path, monkeypatch,
                                                                        capsys):
    mod, pc = _pre_install(tmp_path, monkeypatch)
    monkeypatch.setattr(pc, "_fetch", lambda path, params: _pkg_api(
        "safe", "nothing found", 90, effective_decision="safe", effective_reason="fine"))
    assert _install(mod, monkeypatch, capsys) == {}
    assert _install(mod, monkeypatch, capsys) == {}


# ── _verdict: a non-string effective_reason falls back to the decision's reason ──

@pytest.mark.parametrize("why", [None, "", 5, ["skill"], {"a": 1}])
def test_verdict_falls_back_to_the_decision_reason(precheck, why):
    v = precheck._verdict(_api("safe", effective_decision="review", effective_reason=why))
    assert (v["decision"], v["decision_reason"]) == ("review", "repo's own reason")
    assert v["effective_reason"] == ""
    assert v["decision_from_skills"] is True
    # read back from a stored record the same way
    assert precheck.effective_answer("safe", "signed reason", v) == ("review", "signed reason")


# ── the denied-server memory, for a deny that came from the effective answer ──

def test_denied_memory_keeps_a_skill_deny_and_its_label(gate, tmp_path, monkeypatch):
    import time
    pc = _load("agentavow_precheck")
    monkeypatch.setattr(pc, "CACHE", gate.CACHE)
    use_test_key(pc, monkeypatch)
    rec = _signed_cached("safe", "nothing found", 90, "verified",
                         effective_decision="do_not_connect", effective_reason=SKILL_WHY)
    now = time.time()
    pc._sync_denied_memory({"srv": rec}, now)
    entry = gate._denied_memory()[URL]
    assert entry["decision_reason"] == SKILL_WHY
    assert entry["decision_from_skills"] is True and entry["score"] == 90
    assert gate._denied_entry_ok(URL, entry, gate._allow_key(False))

    # The grade is replaced by a placeholder: the remembered deny still names the skill
    # and labels the score as the repository's.
    out = gate._remembered_deny("srv", "ask", {URL}, None)
    assert out[0] == "deny"
    assert out[1].startswith(f"AgentAvow: Do not connect — {SKILL_WHY}.")
    assert "the repository's own score is 90/100" in out[1]

    # A later signed grade that is safe with no stricter effective answer clears it.
    later = _signed_cached("safe", "nothing found", 90, "verified")
    later = sign_record({k: v for k, v in later.items() if k != "jws"}, now + 60)
    pc._sync_denied_memory({"srv": later}, now + 120)
    assert URL not in gate._denied_memory(now + 120)


def test_denied_memory_ignores_a_looser_effective_answer(gate, monkeypatch):
    import time
    pc = _load("agentavow_precheck")
    monkeypatch.setattr(pc, "CACHE", gate.CACHE)
    use_test_key(pc, monkeypatch)
    pc._sync_denied_memory({"srv": _signed_cached("safe", "nothing found", 90, "verified",
                                                  effective_decision="review",
                                                  effective_reason="skill: a high")},
                           time.time())
    assert URL not in gate._denied_memory()
