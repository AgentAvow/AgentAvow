"""What the gate sends to AgentAvow, and what it never sends.

The only thing that leaves for AgentAvow is the server's public coordinate: an MCP
endpoint cut to scheme, host and path, and no header that looks like a credential.
"""
from __future__ import annotations

import ast
import pathlib
import urllib.parse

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
])
def test_public_endpoint_drops_userinfo_query_and_fragment(url, expected):
    assert tg.public_endpoint(url) == expected


@pytest.mark.parametrize("url", [
    "https://mcp.example.com/u/123e4567-e89b-12d3-a456-426614174000/mcp",
    "https://mcp.example.com/" + "a" * 40 + "/mcp",
    "https://mcp.example.com/k/abcd1234efgh5678/mcp",
])
def test_public_endpoint_refuses_a_key_looking_path(url):
    with pytest.raises(tg.CredentialedURLError):
        tg.public_endpoint(url)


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


def test_credential_headers_never_go_to_agentavow():
    net = Recorder()
    gate = tg.ToolGate(base_url=API, transport=net.transport, fetch_served=False, headers={
        "Authorization": "Bearer x", "Cookie": "a=b", "X-Api-Key": "k",
        "X-Session-Token": "t", "X-Trace": "keep"})
    gate.check("t", "owner/repo")
    h = net.calls[0].headers
    for name in ("authorization", "cookie", "x-api-key", "x-session-token"):
        assert name not in h
    assert h["x-trace"] == "keep"
    assert h["user-agent"].startswith("agentavow-tool-gate/")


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
