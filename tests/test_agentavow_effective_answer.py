"""Plugin 0.1.53: the hooks gate on a repo's effective answer.

The API adds an unsigned ``effective_decision`` / ``effective_reason`` to a repo that
holds agent skills: the worse of the repo's own answer and its skills' answer. The
signed ``decision`` is unchanged. The hooks read the effective answer tighten-only, as
the npm gate and the Python bridges do (src/bridges/tool_gate.py ``_decision_of``): it
replaces the decision only when it is a valid answer and stricter; a looser, missing
or unknown value leaves the decision as it is.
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
