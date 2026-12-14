"""Only an MCP server's public address leaves the machine (agentgraph_trust.endpoint,
a copy of public_endpoint from the MIT agentavow-gates package)."""
from __future__ import annotations

import asyncio
import urllib.parse

import pytest
from agentgraph_trust import server as srv
from agentgraph_trust.endpoint import (
    CredentialedURLError,
    UnparseableURLError,
    public_endpoint,
)


@pytest.mark.parametrize("url,expected", [
    ("https://user:pw@MCP.Example.com/mcp?api_key=s3cret#frag", "https://mcp.example.com/mcp"),
    ("https://mcp.example.com:8443/v1/mcp?token=abc", "https://mcp.example.com:8443/v1/mcp"),
    ("https://mcp.deepwiki.com/mcp", "https://mcp.deepwiki.com/mcp"),
    ("https://mcp.example.com/mcp;jsessionid=abc123?x=1", "https://mcp.example.com/mcp"),
    ("https://[::1]:8443/mcp?x=1", "https://[::1]:8443/mcp"),
    ("https://u:p@[2001:DB8::1]/mcp", "https://[2001:db8::1]/mcp"),
    ("https://mcp.example.com/mcp-server-2025-06-18/mcp",
     "https://mcp.example.com/mcp-server-2025-06-18/mcp"),
    ("https://mcp.example.com/sk-learn-mcp", "https://mcp.example.com/sk-learn-mcp"),
    ("https://mcp.example.com/v1/auth/mcp", "https://mcp.example.com/v1/auth/mcp"),
    ("https://mcp.example.com/mcp%3Fapi_key%3Ds3cret", "https://mcp.example.com/mcp"),
    ("https://mcp.example.com/mcp%23frag", "https://mcp.example.com/mcp"),
    ("https://mcp.example.com/my%20server/mcp", "https://mcp.example.com/my%20server/mcp"),
    ("https://api.githubcopilot.com/mcp/", "https://api.githubcopilot.com/mcp/"),
    ("https://abcdefghijklmnopqrstuvwxyz012345.lambda-url.us-east-1.on.aws/mcp",
     "https://abcdefghijklmnopqrstuvwxyz012345.lambda-url.us-east-1.on.aws/mcp"),
])
def test_public_endpoint_keeps_scheme_host_and_path(url, expected):
    assert public_endpoint(url) == expected


@pytest.mark.parametrize("url", [
    "https://mcp.example.com/u/123e4567-e89b-12d3-a456-426614174000/mcp",
    "https://mcp.example.com/" + "a" * 40 + "/mcp",
    "https://mcp.example.com/k/abcd1234efgh5678/mcp",
    "https://mcp.example.com/s/sk_live_abcdefgh12ijklmnop/mcp",
    "https://mcp.example.com/m/hf_AbCdEfGhIjKlMnOpQrStUv/mcp",
    "https://mcp.example.com/t/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl/mcp",
    "https://mcp.example.com/x/api_key=abc/mcp",
    "https://mcp.example.com/x/%252Fhidden/mcp",
    "https://mcp.example.com/gh/ghp_abcdefghijkl/mcp",
    "https://mcp.example.com/aws/AKIAIOSFODNN7EXAMPLE/mcp",
    "https://mcp.example.com/t/ab12cd-34ef56-gh78ij-90kl12/mcp",
    "https://sk-live-Ab3dEfGhIjKlMnOpQrSt1.example.com/mcp",
    "https://token=abc.example.com/mcp",
])
def test_public_endpoint_refuses_a_key_looking_path_or_host(url):
    with pytest.raises(CredentialedURLError):
        public_endpoint(url)


@pytest.mark.parametrize("url", [
    "https://mcp.example.com:99999/mcp",
    "https://mcp.example.com:abc/mcp",
    "https://[::1/mcp",
    "https://evil.example\\@mcp.example.com/mcp",
    "https:///mcp",
])
def test_public_endpoint_refuses_an_unreadable_url(url):
    with pytest.raises(UnparseableURLError):
        public_endpoint(url)


def _call(args: dict, monkeypatch, body: dict | None = None) -> tuple[dict, list]:
    seen: list = []

    async def fake_get(path, params=None):
        seen.append((path, params))
        return body or {"trust_score": 80, "decision": "safe", "decision_reason": "clean"}

    monkeypatch.setattr(srv, "_http_get", fake_get)
    msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
           "params": {"name": "scan_mcp_server", "arguments": args}}
    return asyncio.run(srv._process_message(msg))["result"], seen


def test_the_scan_request_carries_only_the_public_endpoint(monkeypatch):
    result, seen = _call(
        {"endpoint_url": "https://user:pw@mcp.example.com/mcp?api_key=s3cret#x"}, monkeypatch)
    assert seen == [("/public/scan/mcp", {"endpoint": "https://mcp.example.com/mcp"})]
    whole = str(result)
    assert "s3cret" not in whole and "user:pw" not in whole
    struct = result["structuredContent"]
    assert struct["target"] == "https://mcp.example.com/mcp"
    q = urllib.parse.urlsplit(struct["report_url"]).query
    assert urllib.parse.parse_qs(q)["endpoint"] == ["https://mcp.example.com/mcp"]


@pytest.mark.parametrize("url", [
    "https://mcp.example.com/u/123e4567-e89b-12d3-a456-426614174000/mcp",
    "https://mcp.example.com:abc/mcp",
])
def test_a_key_looking_or_unreadable_url_is_never_sent(url, monkeypatch):
    result, seen = _call({"endpoint_url": url}, monkeypatch)
    assert seen == []
    assert result["isError"] is True and "123e4567" not in str(result)
    assert "Not sent" in result["content"][0]["text"]
