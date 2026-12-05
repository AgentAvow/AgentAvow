"""The Python gate reads a repo's effective answer (site audit 2026-12-05, issue 6): a
repo whose skill collection reads worse leads with that answer on its page, badge and
gates. ``effective_decision`` is unsigned, so the gate reads it tighten-only."""
from __future__ import annotations

from src.bridges import tool_gate as tg

SAFE = {"trust_score": 96, "trust_tier": "verified", "decision": "safe",
        "decision_reason": "nothing found in 300 files", "decision_final": True,
        "findings": {"critical": 0, "high": 0, "items": []}}


def test_a_worse_skill_answer_leads():
    g = tg.Grade.from_response("anthropics/skills", {
        **SAFE, "effective_decision": "review",
        "effective_reason": "its skill pdf: one high finding: x"})
    assert (g.decision, g.decision_reason) == ("review", "its skill pdf: one high finding: x")
    d = tg.evaluate("t", "anthropics/skills", g, fail_on="review")
    assert not d.allow and d.outcome == "decision"
    assert "Review before you connect (its skill pdf" in d.reason


def test_effective_never_loosens_and_is_optional():
    g = tg.Grade.from_response("a/b", {**SAFE, "decision": "review",
                                       "decision_reason": "own", "effective_decision": "safe"})
    assert (g.decision, g.decision_reason) == ("review", "own")
    g = tg.Grade.from_response("a/b", dict(SAFE))
    assert (g.decision, g.decision_reason) == ("safe", "nothing found in 300 files")
    # no effective reason: the repo's own reason stays beside the worse answer
    g = tg.Grade.from_response("a/b", {**SAFE, "effective_decision": "do_not_connect"})
    assert (g.decision, g.decision_reason) == ("do_not_connect", "nothing found in 300 files")
    # an unknown value is ignored
    g = tg.Grade.from_response("a/b", {**SAFE, "effective_decision": "blocked"})
    assert g.decision == "safe"
