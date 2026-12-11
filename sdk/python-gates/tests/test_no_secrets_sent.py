"""What the gate sends to AgentAvow, and what it never sends.

The only thing that leaves for AgentAvow is the server's public coordinate: an MCP
endpoint cut to scheme, host and path, and no caller-supplied header. Nothing a
refusal hands back (reasons, payloads, interrupts, exceptions) names the server by
more than that.
"""
from __future__ import annotations

import ast
import asyncio
import json
import logging
import pathlib
import urllib.parse
from types import SimpleNamespace

import httpx
import pytest

import agentavow_gates
from agentavow_gates import core as tg

API = "https://agentavow.test/api/v1"
PKG = pathlib.Path(agentavow_gates.__file__).resolve().parent
PYPROJECT = PKG.parent.parent / "pyproject.toml"


class Recorder:
    def __init__(self, body: dict | None = None):
        self.calls: list[httpx.Request] = []
        self.body = body or {"trust_score": 92, "trust_tier": "trusted", "decision": "safe",
                             "decision_reason": "nothing found",
                             "findings": {"critical": 0, "high": 0, "items": []}}
        self.transport = httpx.MockTransport(self.handle)

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        return httpx.Response(200, json=self.body)


@pytest.mark.parametrize("url,expected", [
    ("https://user:pw@MCP.Example.com/mcp?api_key=s3cret#frag", "https://mcp.example.com/mcp"),
    ("https://mcp.example.com:8443/v1/mcp?token=abc", "https://mcp.example.com:8443/v1/mcp"),
    ("https://mcp.deepwiki.com/mcp", "https://mcp.deepwiki.com/mcp"),
    ("https://mcp.example.com/mcp;jsessionid=abc123?x=1", "https://mcp.example.com/mcp"),
    ("https://[::1]:8443/mcp?x=1", "https://[::1]:8443/mcp"),
    ("https://u:p@[2001:DB8::1]/mcp", "https://[2001:db8::1]/mcp"),
    ("https://mcp.example.com/mcp-server-2025-06-18/mcp",
     "https://mcp.example.com/mcp-server-2025-06-18/mcp"),
    # names that only start like a key
    ("https://mcp.example.com/sk-learn-mcp", "https://mcp.example.com/sk-learn-mcp"),
    ("https://mcp.example.com/mcp/sk-tools-server", "https://mcp.example.com/mcp/sk-tools-server"),
    ("https://mcp.example.com/monkey/mcp", "https://mcp.example.com/monkey/mcp"),
    ("https://mcp.example.com/v1/auth/mcp", "https://mcp.example.com/v1/auth/mcp"),
    # an encoded ; ? or # is cut like a plain one
    ("https://mcp.example.com/mcp%3Fapi_key%3Ds3cret", "https://mcp.example.com/mcp"),
    ("https://mcp.example.com/mcp%23frag", "https://mcp.example.com/mcp"),
    ("https://mcp.example.com/mcp%3Bjsessionid%3Dx", "https://mcp.example.com/mcp"),
    ("https://mcp.example.com/my%20server/mcp", "https://mcp.example.com/my%20server/mcp"),
    # opaque hostnames are names, not keys
    ("https://abcdefghijklmnopqrstuvwxyz012345.lambda-url.us-east-1.on.aws/mcp",
     "https://abcdefghijklmnopqrstuvwxyz012345.lambda-url.us-east-1.on.aws/mcp"),
    ("https://my-mcp-server-a1b2c3d4e5-uc.a.run.app/mcp",
     "https://my-mcp-server-a1b2c3d4e5-uc.a.run.app/mcp"),
    ("https://123e4567-e89b-12d3-a456-426614174000.mcp.example.com/mcp",
     "https://123e4567-e89b-12d3-a456-426614174000.mcp.example.com/mcp"),
])
def test_public_endpoint_drops_userinfo_query_and_fragment(url, expected):
    assert tg.public_endpoint(url) == expected


@pytest.mark.parametrize("url", [
    "https://mcp.example.com/u/123e4567-e89b-12d3-a456-426614174000/mcp",
    "https://mcp.example.com/" + "a" * 40 + "/mcp",
    "https://mcp.example.com/k/abcd1234efgh5678/mcp",
    "https://mcp.example.com/s/sk_live_abcdefgh12ijklmnop/mcp",
    "https://mcp.example.com/s/sk-proj-Ab3dEfGhIjKlMnOpQrSt/mcp",
    "https://mcp.example.com/m/hf_AbCdEfGhIjKlMnOpQrStUv/mcp",
    "https://mcp.example.com/t/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl/mcp",
    "https://mcp.example.com/key=abc/mcp",
    "https://mcp.example.com/x/api_key=abc/mcp",
    "https://mcp.example.com/x/token=abc/mcp",
    "https://mcp.example.com/x/client-secret=abc/mcp",
    "https://mcp.example.com/x/%252Fhidden/mcp",       # double encoding
    "https://mcp.example.com/hooks/xoxb-12345678-abcd/mcp",
    "https://mcp.example.com/gh/ghp_abcdefghijkl/mcp",
    "https://mcp.example.com/gh/github_pat_11ABCDEFG/mcp",
    "https://mcp.example.com/aws/AKIAIOSFODNN7EXAMPLE/mcp",
    "https://mcp.example.com/t/ab12cd-34ef56-gh78ij-90kl12/mcp",
    "https://mcp.example.com/t/ab12_cd34_ef56_gh78_ij90_kl12/mcp",
])
def test_public_endpoint_refuses_a_key_looking_path(url):
    with pytest.raises(tg.CredentialedURLError):
        tg.public_endpoint(url)


@pytest.mark.parametrize("url", [
    "https://sk-live-Ab3dEfGhIjKlMnOpQrSt1.example.com/mcp",
    "https://hf_AbCdEfGhIjKlMnOpQrStUv.example.com/mcp",
    "https://token=abc.example.com/mcp",
])
@pytest.mark.parametrize("fail_closed", [True, False])
def test_a_key_in_the_host_is_never_sent_and_fail_closed_decides(url, fail_closed):
    with pytest.raises(tg.CredentialedURLError):
        tg.public_endpoint(url)
    assert tg.display_server(url) == "an MCP server"
    net = Recorder()
    d = tg.ToolGate(base_url=API, transport=net.transport, fail_closed=fail_closed,
                    on_warn=lambda m: None).check("t", url)
    assert net.calls == []
    assert d.outcome == "api_error" and d.allow is (not fail_closed)
    for secret in ("Ab3dEfGh", "AbCdEfGh", "token=abc"):
        assert secret not in d.reason and secret not in json.dumps(d.as_dict(), default=str)


def test_the_grade_request_carries_only_the_public_endpoint():
    net = Recorder()
    gate = tg.ToolGate(base_url=API, transport=net.transport, fetch_served=False)
    server = "https://user:pw@mcp.example.com/mcp?api_key=s3cret"
    d = gate.check("t", server)
    assert d.allow
    assert len(net.calls) == 1
    sent = str(net.calls[0].url)
    assert "s3cret" not in sent and "pw" not in urllib.parse.unquote(sent)
    assert urllib.parse.parse_qs(urllib.parse.urlsplit(sent).query)["endpoint"] == [
        "https://mcp.example.com/mcp"]
    assert "s3cret" not in d.reason and "user:pw" not in d.reason


@pytest.mark.parametrize("fail_closed", [True, False])
def test_a_key_in_the_path_is_never_sent_and_fail_closed_decides(fail_closed):
    net = Recorder()
    gate = tg.ToolGate(base_url=API, transport=net.transport, fail_closed=fail_closed)
    server = "https://mcp.example.com/u/123e4567-e89b-12d3-a456-426614174000/mcp"
    d = gate.check("t", server)
    assert net.calls == []
    assert d.outcome == "api_error" and d.allow is (not fail_closed)
    assert "123e4567" not in d.reason


def test_no_caller_header_goes_to_agentavow():
    net = Recorder()
    gate = tg.ToolGate(base_url=API, transport=net.transport, fetch_served=False, headers={
        "Authorization": "Bearer x", "Cookie": "a=b", "X-Api-Key": "k",
        "X-Session-Token": "t", "X-Trace": "dropped", "Accept": "application/json"})
    gate.check("t", "owner/repo")
    h = net.calls[0].headers
    for name in ("authorization", "cookie", "x-api-key", "x-session-token", "x-trace"):
        assert name not in h
    assert h["user-agent"].startswith("agentavow-tool-gate/")
    assert tg.safe_api_headers({"X-Anything": "v", "user-agent": "u", "ACCEPT": "a"}) == {
        "Accept": "a"}
    for ua in ("User-Agent", "user-agent", "USER-AGENT"):
        net = Recorder()
        tg.ToolGate(base_url=API, transport=net.transport, headers={ua: "mine"}).check(
            "t", "owner/repo")
        assert net.calls[0].headers.get_list("user-agent") == [tg._user_agent()]


def test_only_get_requests_go_to_agentavow():
    net = Recorder()
    gate = tg.ToolGate(base_url=API, transport=net.transport, fetch_served=False)
    gate.check("t", "npm:@scope/pkg")
    assert [r.method for r in net.calls] == ["GET"]
    assert net.calls[0].content == b""


def test_the_package_imports_nothing_from_the_server_code():
    for path in PKG.glob("*.py"):
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                assert not node.module.split(".")[0] == "src", (path.name, node.module)
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split(".")[0] != "src", (path.name, alias.name)


def test_versions_agree():
    tomllib = pytest.importorskip("tomllib")  # Python 3.11+
    if not PYPROJECT.is_file():
        pytest.skip("not run from a source checkout")
    version = tomllib.loads(PYPROJECT.read_text())["project"]["version"]
    assert agentavow_gates.__version__ == tg.__version__ == version


# ── URLs the gate cannot read safely ─────────────────────────────────────────


BAD_URLS = [
    "https://mcp.example.com:99999/mcp",          # port out of range
    "https://mcp.example.com:abc/mcp",            # port not a number
    "https://[::1/mcp",                           # broken IPv6 host
    "https://evil.example\\@mcp.example.com/mcp",  # backslash in the authority
    "https:///mcp",                               # no host
]


@pytest.mark.parametrize("url", BAD_URLS)
def test_an_unreadable_url_is_never_sent_and_always_fails(url):
    with pytest.raises(tg.UnparseableURLError):
        tg.public_endpoint(url)
    assert tg.display_server(url) == "an MCP server"
    for fail_closed in (True, False):
        net = Recorder()
        gate = tg.ToolGate(base_url=API, transport=net.transport, fail_closed=fail_closed)
        d = gate.check("t", url)
        assert net.calls == []
        assert (d.allow, d.outcome) == (False, "bad_endpoint")
        assert "evil" not in d.reason
        json.dumps(d.as_dict(), default=str)
        d = asyncio.run(gate.acheck("t", url))
        assert (d.allow, d.outcome) == (False, "bad_endpoint")


@pytest.mark.parametrize("on_fail", ["block", "warn", "confirm"])
@pytest.mark.parametrize("url", BAD_URLS + ["ftp://mcp.example.com/mcp"])
def test_the_claude_server_check_refuses_an_unreadable_url_without_raising(url, on_fail):
    from agentavow_gates.claude_agent_sdk import AgentAvowClaudeGate

    net = Recorder()
    gate = AgentAvowClaudeGate(base_url=API, transport=net.transport, on_warn=lambda m: None,
                               on_fail=on_fail, confirm=(lambda d: True))
    allowed = asyncio.run(gate.check_mcp_servers({"srv": {"type": "http", "url": url}}))
    assert allowed == {} and net.calls == []
    assert not gate.server_decisions["srv"].allow


@pytest.mark.parametrize("on_fail", ["warn", "confirm"])
def test_a_bad_endpoint_is_refused_per_call_whatever_on_fail_says(on_fail):
    from agentavow_gates import litellm as g
    from agentavow_gates.claude_agent_sdk import AgentAvowClaudeGate

    url = BAD_URLS[0]
    gate = AgentAvowClaudeGate(base_url=API, transport=Recorder().transport,
                               on_warn=lambda m: None, on_fail=on_fail,
                               confirm=(lambda d: True), servers={"srv": url})
    out = asyncio.run(gate.pre_tool_use({"tool_name": "mcp__srv__t"}))
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"
    core = tg.ToolGate(base_url=API, transport=Recorder().transport, on_fail=on_fail,
                       confirm=lambda d: True, on_warn=lambda m: None)
    assert core.action(core.check("t", url)) == "block"
    if on_fail == "warn":
        guard = g.AgentAvowGuardrail(base_url=API, transport=Recorder().transport,
                                     servers={"srv": url}, on_fail="warn")
        data = {"mcp_tool_name": "t", "mcp_server_name": "srv", "mcp_arguments": {}}
        with pytest.raises(Exception):
            asyncio.run(guard.async_pre_call_hook(None, None, data, "call_mcp_tool"))


# ── a response with no answer ─────────────────────────────────────────────────


def test_a_response_without_a_decision_fails_with_a_warning():
    body = {"trust_score": 92, "trust_tier": "trusted",
            "findings": {"critical": 0, "high": 0, "items": []}}
    warned = []
    gate = tg.ToolGate(base_url=API, transport=Recorder(body).transport, on_warn=warned.append)
    d = gate.check("t", "owner/repo")
    assert (d.allow, d.outcome) == (False, "no_decision")
    assert warned and "no answer" in warned[0]
    for fail_on in ("review", "do_not_connect"):
        g = tg.Grade.from_response("owner/repo", body)
        assert not tg.evaluate("t", "owner/repo", g, fail_on=fail_on).allow
    gate = tg.ToolGate(base_url=API, transport=Recorder(body).transport, fail_on="none")
    assert gate.check("t", "owner/repo").allow


# ── nothing a refusal returns names the server by more than its public form ──

QURL = "https://u5er:pw0rdX@mcp.example.com/mcp;jsess=SEMIX?api_key=QSECRETX#FRAGX"
KURL = "https://mcp.example.com/s/sk_live_KEYPATHX12345678/mcp"
SECRETS = ("u5er", "pw0rdX", "SEMIX", "QSECRETX", "FRAGX", "KEYPATHX")
DNC = {"trust_score": 20, "trust_tier": "blocked", "decision": "do_not_connect",
       "decision_reason": "one critical finding",
       "findings": {"critical": 1, "high": 0, "items": []}}


def assert_clean(*things):
    text = " ".join(repr(t) + json.dumps(t, default=str) for t in things)
    for secret in SECRETS:
        assert secret not in text, (secret, text)


@pytest.fixture(params=[QURL, KURL], ids=["query-userinfo-fragment", "key-in-path"])
def url(request):
    return request.param


def test_core_decision_and_payload_are_clean(url, caplog):
    caplog.set_level(logging.DEBUG)
    net = Recorder(DNC)
    for gate in (tg.ToolGate(base_url=API, transport=net.transport),
                 tg.ToolGate(base_url=API, transport=net.transport, fail_closed=False)):
        d = gate.check("t", url)
        assert_clean(d.reason, d.warnings, d.as_dict(), [str(r.url) for r in net.calls])
    assert_clean(caplog.text)


def test_google_adk_results_and_confirmation_payloads_are_clean(url, caplog):
    from agentavow_gates.google_adk import AgentAvowToolGate

    caplog.set_level(logging.DEBUG)
    tool = SimpleNamespace(name="t", custom_metadata={"agentavow_server": url})
    out = asyncio.run(AgentAvowToolGate(base_url=API, transport=Recorder(DNC).transport)(
        tool, {}, None))
    assert out and "error" in out
    asked = []
    ctx = SimpleNamespace(tool_confirmation=None, actions=SimpleNamespace(),
                          request_confirmation=lambda **kw: asked.append(kw))
    gate = AgentAvowToolGate(base_url=API, transport=Recorder(DNC).transport, on_fail="confirm")
    out2 = asyncio.run(gate(tool, {}, ctx))
    assert asked
    assert_clean(out, out2, asked, caplog.text)


def test_langchain_messages_and_interrupt_payloads_are_clean(url, monkeypatch, caplog):
    pytest.importorskip("langchain.agents.middleware")
    import langgraph.types
    from langchain_core.messages import ToolMessage

    try:
        from langchain.tools.tool_node import ToolCallRequest
    except ImportError:  # older 1.x layout
        from langchain.agents.middleware import ToolCallRequest
    from agentavow_gates.langchain import AgentAvowGate

    caplog.set_level(logging.DEBUG)
    req = ToolCallRequest(tool_call={"name": "t", "args": {}, "id": "c1", "type": "tool_call"},
                          tool=None, state={"messages": []}, runtime=None)

    def handler(r):
        return ToolMessage(content="ran", tool_call_id="c1")

    msg = AgentAvowGate(base_url=API, transport=Recorder(DNC).transport,
                        tool_to_server={"t": url}).wrap_tool_call(req, handler)
    assert msg.status == "error"
    payloads = []
    monkeypatch.setattr(langgraph.types, "interrupt", lambda p: payloads.append(p) or "reject")
    AgentAvowGate(base_url=API, transport=Recorder(DNC).transport, tool_to_server={"t": url},
                  on_fail="confirm").wrap_tool_call(req, handler)
    assert payloads
    assert_clean(msg.content, payloads, caplog.text)


def test_claude_agent_sdk_hook_output_and_decisions_are_clean(url, caplog):
    from agentavow_gates.claude_agent_sdk import AgentAvowClaudeGate

    caplog.set_level(logging.DEBUG)
    gate = AgentAvowClaudeGate(base_url=API, transport=Recorder(DNC).transport,
                               servers={"srv": url})
    out = asyncio.run(gate.pre_tool_use({"tool_name": "mcp__srv__t"}))
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"
    allowed = asyncio.run(gate.check_mcp_servers({"other": {"type": "http", "url": url}}))
    assert allowed == {}
    d = gate.server_decisions["other"]
    assert_clean(out, d.reason, d.as_dict(), caplog.text)


def test_openai_agents_refusals_are_clean(url, caplog):
    from agentavow_gates.openai_agents import AgentAvowMCPGate

    caplog.set_level(logging.DEBUG)

    class Server:
        name = None
        params = {"url": url}

        async def connect(self):
            raise AssertionError("connected to a refused server")

        async def list_tools(self, *a, **k):
            return []

        async def call_tool(self, name, arguments=None, *a, **k):
            raise AssertionError("called a refused tool")

    server = AgentAvowMCPGate(base_url=API, transport=Recorder(DNC).transport).wrap(Server())
    with pytest.raises(tg.ToolGateBlockedError) as e:
        asyncio.run(server.connect())
    result = asyncio.run(server.call_tool("t", {}))
    assert_clean(str(e.value), e.value.decision.reason, e.value.decision.as_dict(),
                 repr(result), caplog.text)


def test_litellm_refusals_are_clean(url, monkeypatch, caplog):
    from agentavow_gates import litellm as g

    caplog.set_level(logging.DEBUG)
    monkeypatch.setattr(g, "_registry_server", lambda name: None)
    monkeypatch.setattr(g, "_split_prefixed", lambda name: (None, name))
    guard = g.AgentAvowGuardrail(base_url=API, transport=Recorder(DNC).transport,
                                 servers={"srv": url}, guardrail_name="agentavow",
                                 event_hook="pre_mcp_call", default_on=True)
    data = {"mcp_tool_name": "t", "mcp_server_name": "srv", "mcp_arguments": {}}
    with pytest.raises(Exception) as e:
        asyncio.run(guard.async_pre_call_hook(None, None, data, "call_mcp_tool"))
    assert_clean(repr(e.value), getattr(e.value, "detail", None), caplog.text)
