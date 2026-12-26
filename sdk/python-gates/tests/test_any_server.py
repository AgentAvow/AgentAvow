"""The gate reads the answers of an AgentAvow that is older or newer than itself, and a login
or token in a repo or package address never leaves the machine. No network."""
from __future__ import annotations

import json

import httpx
import pytest

from agentavow_gates.core import ToolGate

OLD = {"trust_score": 92, "trust_tier": "trusted", "decision": "safe",
       "decision_reason": "nothing found", "certified_mark": True,
       "findings": {"critical": 0, "high": 0, "items": []}}
NEW = {**OLD, "effective_decision": "safe", "effective_reason": "nothing found",
       "answered_at": "2026-12-25T00:00:00Z", "rescan_pending": True, "a_field_to_come": {"x": 1}}
TOKEN = "ghp_0123456789abcdef0123456789abcdef0123"  # made up
SERVERS = ["https://mcp.vendor.com/mcp", "owner/repo", "npm:chalk"]


def ask(server, body, status=200, **options):
    asked = []

    def answer(request):
        asked.append(str(request.url))
        return httpx.Response(status, json=body)

    gate = ToolGate(transport=httpx.MockTransport(answer), fetch_served=False,
                    on_warn=lambda m: None, **options)
    return gate.check("t", server), asked


@pytest.mark.parametrize("server", SERVERS)
@pytest.mark.parametrize("body", [OLD, NEW], ids=["today's server", "the next one"])
def test_an_answer_from_either_server_is_read_the_same(server, body):
    d, asked = ask(server, body)
    assert (d.allow, d.outcome, d.decision, len(asked)) == (True, "allow", "safe", 1)
    assert d.grade.certified


@pytest.mark.parametrize("server", SERVERS)
@pytest.mark.parametrize("body, status", [
    ({**OLD, "decision": "not_checked", "trust_score": None}, 200),
    ({**OLD, "decision": "excellent"}, 200), ({"state": "checking", "retry_after": 15}, 202),
    ({"status": "queued"}, 202), ({"detail": "down"}, 503)])
def test_no_answer_is_never_safe(server, body, status):
    d, _ = ask(server, body, status)
    assert (d.allow, d.outcome, d.decision) == (False, "api_error", "")
    d, _ = ask(server, body, status, fail_closed=False)
    assert (d.allow, d.decision) == (True, "") and d.warnings


@pytest.mark.parametrize("server", [
    f"github:https://{TOKEN}@github.com/owner/repo", f"github:owner/repo?token={TOKEN}",
    f"owner/repo?token={TOKEN}", f"npm:https://bob:{TOKEN}@npm.vendor.com/x.tgz",
    f"npm:git+https://{TOKEN}@github.com/a/b", f"pypi:pkg @ https://bob:{TOKEN}@vendor.com/x.whl",
    f"crates:{TOKEN}", f"docker:bob:{TOKEN}@reg.vendor.com/a/b", f"huggingface:a/{TOKEN}",
    f"https://bob:{TOKEN}@mcp.vendor.com/mcp?k={TOKEN}", f"https://mcp.vendor.com/{TOKEN}/mcp"])
def test_a_token_in_an_address_is_never_sent_or_repeated(server):
    d, asked = ask(server, {"detail": "no"}, 404)
    assert not [u for u in asked if TOKEN in u]
    assert TOKEN not in d.reason + json.dumps(d.as_dict(), default=str).replace(
        json.dumps(d.tool_name), "")
