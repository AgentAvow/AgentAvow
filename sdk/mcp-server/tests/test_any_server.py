"""This package reads the answers of an AgentAvow that is older or newer than itself, and an
address with a token never leaves the machine. No network: every request is answered here."""
from __future__ import annotations

import asyncio

import httpx
import pytest
from agentgraph_trust import server as srv

OLD = {"trust_score": 92, "trust_tier": "trusted", "decision": "safe",
       "decision_reason": "nothing found", "certified_mark": True, "jws": "a.b.c",
       "findings": {"total": 0, "critical": 0, "high": 0, "items": []}}
NEW = {**OLD, "effective_decision": "safe", "effective_reason": "nothing found",
       "answered_at": "2026-12-25T00:00:00Z", "rescan_pending": True, "a_field_to_come": {"x": 1}}
NOT_YET = {**OLD, "decision": "not_checked", "trust_score": None, "certified_mark": True,
           "decision_reason": "Not checked yet"}
TOKEN = "ghp_0123456789abcdef0123456789abcdef0123"  # made up


@pytest.fixture
def ask(monkeypatch, tmp_path):
    """Call a tool against an API that gives this answer: (the result, what was asked)."""
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    real = httpx.AsyncClient

    def call(tool, args, body, status=200):
        asked = []

        def answer(request):
            asked.append(str(request.url))
            adoption = "/adoption" in str(request.url)
            return httpx.Response(404 if adoption else status, json={} if adoption else body)

        monkeypatch.setattr(httpx, "AsyncClient",
                            lambda *a, **k: real(transport=httpx.MockTransport(answer)))
        message = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": tool, "arguments": args}}
        return asyncio.run(srv._process_message(message))["result"], asked

    return call


CALLS = [("scan_repo", {"repo": "owner/repo"}),
         ("scan_package", {"registry": "npm", "name": "chalk"}),
         ("scan_mcp_server", {"endpoint_url": "https://mcp.vendor.com/mcp"})]


@pytest.mark.parametrize("tool, args", CALLS)
@pytest.mark.parametrize("body", [OLD, NEW], ids=["today's server", "the next one"])
def test_an_answer_from_either_server_is_read_the_same(ask, tool, args, body):
    result, asked = ask(tool, args, body)
    assert not result.get("isError") and asked
    out = result["structuredContent"]
    assert (out["decision"], out["trust_score"], out["certified_mark"]) == ("safe", 92, True)
    assert result["content"][0]["text"].startswith("Safe to connect · Certified")


@pytest.mark.parametrize("tool, args", CALLS)
def test_a_word_it_does_not_know_is_never_safe(ask, tool, args):
    for word in ("not_checked", "excellent"):
        result, _ = ask(tool, args, {**NOT_YET, "decision": word})
        assert result["structuredContent"]["decision"] == "review"
        assert result["structuredContent"]["certified_mark"] is False
        assert "Safe to connect" not in result["content"][0]["text"]


@pytest.mark.parametrize("tool, args", CALLS)
@pytest.mark.parametrize("body", [{"state": "checking", "retry_after": 15}, {"status": "queued"},
                                  {**NOT_YET, "state": "checking", "retry_after": 15}])
def test_still_checking_is_said_as_before(ask, tool, args, body):
    result, _ = ask(tool, args, body, status=202)
    assert result["isError"] and "Still checking" in result["content"][0]["text"]


@pytest.mark.parametrize("tool, args", [
    ("scan_repo", {"repo": f"https://{TOKEN}@github.com/owner/repo"}),
    ("scan_repo", {"repo": f"https://x-access-token:{TOKEN}@github.com/owner/repo.git"}),
    ("scan_repo", {"repo": f"https://github.com/owner/repo?token={TOKEN}"}),
    ("scan_repo", {"owner": "owner", "repo": f"repo?token={TOKEN}"}),
    ("scan_package", {"registry": "npm", "name": f"https://bob:{TOKEN}@npm.vendor.com/x.tgz"}),
    ("scan_package", {"registry": "npm", "name": f"git+https://{TOKEN}@github.com/a/b"}),
    ("scan_package", {"registry": "pypi", "name": f"pkg @ https://bob:{TOKEN}@vendor.com/x.whl"}),
    ("scan_package", {"registry": "docker", "name": f"bob:{TOKEN}@reg.vendor.com/a/b"}),
    ("scan_mcp_server", {"endpoint_url": f"https://bob:{TOKEN}@mcp.vendor.com/mcp?k={TOKEN}"}),
    ("scan_mcp_server", {"endpoint_url": f"https://mcp.vendor.com/{TOKEN}/mcp"})])
def test_a_token_in_an_address_is_never_sent_or_repeated(ask, tool, args):
    result, asked = ask(tool, args, OLD)
    assert not [u for u in asked if TOKEN in u] and TOKEN not in str(result)
