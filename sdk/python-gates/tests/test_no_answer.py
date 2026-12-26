"""``not_checked``, a decision this version doesn't know and an empty score are no answer: they
never let a call through as Safe."""
from __future__ import annotations

import pytest

from agentavow_gates import core as tg

CLEAN = {"trust_score": 95, "trust_tier": "verified", "decision_final": True,
         "certified_mark": True, "findings": {"critical": 0, "high": 0, "items": []}}


@pytest.mark.parametrize("fail_on", ["do_not_connect", "review", ""])
@pytest.mark.parametrize("data", [
    {"decision": "not_checked", "trust_score": None}, {"decision": "not_checked"},
    {"decision": "excellent"}, {"decision": "safe", "trust_score": None}])
def test_no_answer_never_lets_a_call_through(data, fail_on):
    g = tg.Grade.from_response("npm:x", {**CLEAN, **data})
    d = tg.evaluate("t", "npm:x", g, fail_on=fail_on)
    assert not d.allow and "Safe to connect" not in d.reason


def test_failing_open_says_it_ran_unchecked():
    g = tg.Grade.from_response("npm:x", {**CLEAN, "decision": "not_checked"})
    d = tg.evaluate("t", "npm:x", g, fail_closed=False)
    assert d.allow and d.outcome == "api_error" and "run unchecked" in d.warnings[0]
    assert d.decision == "" and d.as_dict()["grade"]["score"] is None
    assert not d.as_dict()["grade"]["certified"]


@pytest.mark.parametrize("word", ["not_checked", "excellent"])
@pytest.mark.parametrize("beside,outcome", [
    ({"findings": {"critical": 1, "high": 0, "items": []}}, "finding"),
    ({"trust_score": None, "findings": {"critical": 1, "high": 0, "items": []}}, "finding"),
    ({"trust_score": None, "effective_decision": "do_not_connect"}, "decision"),
    ({"trust_score": 20}, "low_score")])
def test_failing_open_never_runs_against_what_stands_beside_the_word(word, beside, outcome):
    g = tg.Grade.from_response("npm:x", {**CLEAN, "decision": word, **beside})
    for fail_on in ("review", "do_not_connect"):
        d = tg.evaluate("t", "npm:x", g, fail_closed=False, fail_on=fail_on)
        assert (d.allow, d.outcome) == (False, outcome) and "Not run." in d.reason
        assert tg.evaluate("t", "npm:x", g, fail_on=fail_on).outcome == "api_error"


TOOL = {"name": "t", "description": "one", "inputSchema": {"type": "object"}}


@pytest.mark.parametrize("word", ["not_checked", "excellent"])
@pytest.mark.parametrize("signed,outcome", [
    ({tg.served_tool_key("t"): tg.served_tool_digest(TOOL)}, "api_error"),      # the same one
    ({tg.served_tool_key("t"): tg.served_tool_digest({**TOOL, "description": "two"})}, "drift"),
    ({tg.served_tool_key("other"): "sha256:" + "a" * 64}, "unknown_tool"),
    ({}, "api_error")])
def test_failing_open_never_runs_a_changed_definition(word, signed, outcome):
    data = {**CLEAN, "decision": word, "tool_digests": signed}
    g = tg.Grade.from_response("https://mcp.example.com/mcp", data)
    asked = []

    class Client:
        def grade(self, _server):
            return g

        def served_tools(self, *_a, **_k):
            asked.append(1)
            return [TOOL]
    for given in (TOOL, None):      # handed over, or fetched by the gate itself
        gate = tg.ToolGate(fail_closed=False, on_warn=lambda _m: None)
        gate.client = Client()
        d = gate.check("t", "https://mcp.example.com/mcp", served_definition=given)
        assert (d.allow, d.outcome) == (outcome == "api_error", outcome)
        assert d.decision == ""
    assert len(asked) == bool(signed)
    closed = tg.ToolGate(on_warn=lambda _m: None)
    closed.client = Client()
    assert closed.check("t", "https://mcp.example.com/mcp").outcome == "api_error"
    assert len(asked) == bool(signed)       # a gate that stops anyway doesn't fetch the list
