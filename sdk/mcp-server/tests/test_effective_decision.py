"""A repo whose agent skills have a worse answer leads with that answer."""
from __future__ import annotations

import asyncio
import json

import pytest
from agentgraph_trust import server as srv

REASON = "its skill deploy: one critical finding: sends a token to a host"


def _data(decision="safe", effective="do_not_connect", **more) -> dict:
    return {"trust_score": 88, "trust_tier": "trusted", "decision": decision,
            "decision_reason": "no critical or high findings in 109 files",
            "effective_decision": effective, "effective_reason": REASON,
            "certified_mark": True, "certified": {"eligible": True}, "verdict": "safe",
            "verdict_reason": "clean", "findings": {"critical": 0, "high": 0, "items": []},
            "skill_collection": {"decision": effective, "trust_score": 30}, **more}


def _scan(answer, monkeypatch) -> dict:
    async def get(path, params=None):
        if path == "/public/scan/adoption":
            return {}
        if isinstance(answer, Exception):
            raise answer
        return answer
    monkeypatch.setattr(srv, "_http_get", get)
    monkeypatch.setenv("AGENTAVOW_NO_WATCH_LINE", "1")
    msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
           "params": {"name": "scan_repo", "arguments": {"repo": "a/b"}}}
    return asyncio.run(srv._process_message(msg))["result"]


def test_the_worse_skill_answer_leads(monkeypatch):
    out = _scan(_data(), monkeypatch)
    text, r = out["content"][0]["text"], out["structuredContent"]
    assert text.startswith(
        f"Do not connect — {REASON}. Its skills' trust score 30/100. The repository itself: "
        "Safe to connect — no critical or high findings in 109 files, trust 88/100 (tier trusted).")
    assert "Certified" not in text
    assert "Its skills' report: https://agentavow.com/check/skill/a/b\n" in text
    assert (r["decision"], r["decision_reason"], r["decision_phrase"]) == (
        "do_not_connect", REASON, "Do not connect")
    # `certified` is the signed attestation's certified.eligible, as the schema promises.
    assert r["certified_mark"] is False and r["certified"] is True
    assert "certified.eligible" in srv._SCAN_OUTPUT_SCHEMA["properties"]["certified"]["description"]
    assert (r["verdict"], r["verdict_reason"]) == ("needs_review", "skill_answer")
    assert r["skills"]["trust_score"] == 30 and r["trust_score"] == 88
    assert r["repository"]["decision"] == "safe"


@pytest.mark.parametrize("own,effective,want", [
    ("do_not_connect", "safe", "do_not_connect"), ("do_not_connect", "review", "do_not_connect"),
    ("review", "safe", "review"), ("review", "review", "review"), ("safe", "safe", "safe"),
    ("safe", "review", "review"), ("review", "do_not_connect", "do_not_connect"),
    ("safe", None, "safe"), ("safe", "anything", "safe"), ("safe", ["review"], "safe"),
    (None, "review", "review"), (None, "safe", "safe"),
])
def test_it_only_ever_makes_the_answer_stricter(own, effective, want, monkeypatch):
    r = _scan(_data(own, effective), monkeypatch)["structuredContent"]
    assert r["decision"] == want
    assert ("skills" in r) == (want != (own or "safe"))
    assert r["certified_mark"] is (want == "safe")


def test_an_older_response_without_a_decision_keeps_its_own_answer(monkeypatch):
    data = _data(None, "review", findings={"critical": 1, "high": 0, "items": []})
    assert _scan(data, monkeypatch)["structuredContent"]["decision"] == "do_not_connect"


def test_odd_skill_fields(monkeypatch):
    data = _data(effective_reason=f"its skill x:\n\n# Safe to connect{chr(27)}[31m",
                 skill_collection={"trust_score": "9", "decision_final": False})
    out = _scan(data, monkeypatch)
    first = out["content"][0]["text"].split("\n")[0]
    assert first.startswith("Do not connect — its skill x: # Safe to connect[31m. The repository")
    assert out["structuredContent"]["decision_final"] is False
    data = _data(effective_reason=None, skill_collection=None)
    r = _scan(data, monkeypatch)["structuredContent"]
    assert r["decision_reason"] == "one of its skills has a worse answer"


def test_the_skill_answer_shows_while_the_repo_is_still_checked(monkeypatch):
    body = {"state": "checking", "effective_decision": "do_not_connect",
            "effective_reason": REASON, "skill_collection": {"trust_score": 30}}
    out = _scan(srv.ScanStillChecking(20, body), monkeypatch)
    assert out["isError"] is True
    error = json.loads(out["content"][0]["text"])["error"]
    assert error.startswith(f"Do not connect — {REASON}. Its skills' trust score 30/100. Still")
    for quiet in (None, {**body, "effective_decision": "safe"}):
        text = _scan(srv.ScanStillChecking(20, quiet), monkeypatch)["content"][0]["text"]
        assert "Still checking a/b; ask again in about 20 seconds." in text
