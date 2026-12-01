"""The PyPI package agentavow-trust (sdk/mcp-server, stdio) must serve the SAME tool
definitions as the hosted connector at agentavow.com/mcp: names, titles, descriptions,
annotations, input schemas and output schemas (#494). The registry entry
com.agentavow/agentavow-trust lists both under one version, so a client that pinned one
would otherwise see the other as drift.

The remote is the source: when its _TOOLS change (a reviewed, snapshot-pinned change),
copy the definitions into sdk/mcp-server/agentgraph_trust/server.py, never the reverse.
The only field the package leaves out is the remote's ``_meta`` (its hosted trust-card
view, a ui:// resource the package does not serve).
"""
from __future__ import annotations

import asyncio
import importlib.util
import json
import pathlib
import re
import sys

import jsonschema
import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PKG_DIR = ROOT / "sdk" / "mcp-server"
SNAPSHOT = ROOT / "tests" / "fixtures" / "mcp_tools_list_snapshot.json"


def _load_package_server():
    """Load the package's server.py by path, under its own module name, so an installed
    agentgraph_trust (or one another test imported) never stands in for this tree's."""
    name = "_pkg_agentgraph_trust_server"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(
        name, PKG_DIR / "agentgraph_trust" / "server.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


srv = _load_package_server()


def _wire(tools) -> list[dict]:
    """A tools list as JSON goes out on the wire, without the remote-only _meta."""
    out = json.loads(json.dumps(tools))
    for t in out:
        t.pop("_meta", None)
    return out


def _canon(tools: list[dict]) -> str:
    return json.dumps(tools, sort_keys=True, ensure_ascii=False, indent=1)


# ── the definitions ─────────────────────────────────────────────────────────────

def test_package_tools_equal_the_remote_snapshot():
    snap = json.loads(SNAPSHOT.read_text(encoding="utf-8"))["tools"]
    assert _canon(_wire(srv._TOOLS)) == _canon(_wire(snap))


def test_package_tools_equal_the_remote_tools_list():
    from src.bridges import mcp_streamable as remote
    dumped = [t.model_dump(mode="json", by_alias=True, exclude_none=True)
              for t in remote._TOOLS]
    assert _canon(_wire(srv._TOOLS)) == _canon(_wire(dumped))


def test_package_tools_list_response_carries_the_same_tools():
    resp = srv._handle_tools_list({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    from src.bridges import mcp_streamable as remote
    dumped = [t.model_dump(mode="json", by_alias=True, exclude_none=True)
              for t in remote._TOOLS]
    assert _canon(_wire(resp["result"]["tools"])) == _canon(_wire(dumped))


def test_only_the_scan_tools_declare_an_output_schema():
    with_schema = {t["name"] for t in srv._TOOLS if "outputSchema" in t}
    assert with_schema == set(srv._SCAN_TOOLS)
    assert set(srv._HANDLERS) == {t["name"] for t in srv._TOOLS}


# ── the handlers honour the definitions ─────────────────────────────────────────

_FULL = {
    "trust_score": 92, "trust_tier": "trusted", "verdict": "safe",
    "verdict_reason": "clean", "decision": "safe", "decision_reason": "nothing found",
    "decision_final": True, "certified": {"eligible": True}, "certified_mark": True,
    "scanned_at": "2026-11-30T00:00:00Z", "package_version": "5.3.0",
    "published_at": "2023-01-01T00:00:00Z", "category_scores": {"secrets": 100,
                                                                 "deps": None, "x": "n/a"},
    "findings": {"total": 1, "critical": 0, "high": 0, "items": [
        {"severity": "medium", "category": "deps", "name": "old dep",
         "file_path": "package.json"}]},
    "incident_history": {"has_incident": True, "count": 1, "incidents": [
        {"id": "MAL-1", "summary": "s", "published": "2024-01-01"}]},
    "jws": "x.y.z", "cached": True,
}


def _call(name: str, args: dict, api: dict | Exception, monkeypatch) -> tuple[dict, list]:
    seen: list = []

    async def fake_get(path, params=None):
        seen.append((path, params))
        if isinstance(api, Exception):
            raise api
        return api

    monkeypatch.setattr(srv, "_http_get", fake_get)
    msg = {"jsonrpc": "2.0", "id": 7, "method": "tools/call",
           "params": {"name": name, "arguments": args}}
    resp = asyncio.run(srv._process_message(msg))
    return resp["result"], seen


@pytest.mark.parametrize("name,args", [
    ("scan_repo", {"repo": "vercel/next.js"}),
    ("scan_package", {"registry": "npm", "name": "chalk"}),
    ("scan_mcp_server", {"endpoint_url": "https://mcp.example.com/mcp"}),
])
@pytest.mark.parametrize("api", [_FULL, {}, {"trust_score": 40, "findings": {"critical": 1}}])
def test_scan_tools_return_structured_content_matching_the_schema(name, args, api,
                                                                  monkeypatch):
    result, _ = _call(name, args, api, monkeypatch)
    assert "isError" not in result
    struct = result["structuredContent"]
    jsonschema.validate(instance=struct, schema=srv._SCAN_OUTPUT_SCHEMA)
    assert json.loads(result["content"][0]["text"]) == struct


def test_a_failed_scan_is_a_tool_error_without_structured_content(monkeypatch):
    import httpx
    req = httpx.Request("GET", "https://agentavow.com/x")
    err = httpx.HTTPStatusError("nf", request=req, response=httpx.Response(404, request=req))
    result, _ = _call("scan_repo", {"repo": "a/b"}, err, monkeypatch)
    assert result["isError"] is True and "structuredContent" not in result
    result, _ = _call("scan_repo", {"repo": "no-slash"}, {}, monkeypatch)
    assert result["isError"] is True


def test_scan_repo_takes_owner_separately(monkeypatch):
    _, seen = _call("scan_repo", {"owner": "vercel", "repo": "next.js"}, _FULL, monkeypatch)
    assert seen[0][0] == "/public/scan/vercel/next.js"
    _, seen = _call("scan_repo", {"owner": "vercel", "repo": "vercel/next.js"}, _FULL,
                    monkeypatch)
    assert seen[0][0] == "/public/scan/vercel/next.js"


@pytest.mark.parametrize("args,path,version", [
    ({"registry": "npm", "name": "chalk", "version": "5.3.0"}, "npm/chalk", "5.3.0"),
    ({"registry": "npm", "name": "chalk@5.3.0"}, "npm/chalk", "5.3.0"),
    ({"registry": "npm", "name": "@scope/pkg@1.2.3"}, "npm/@scope/pkg", "1.2.3"),
    ({"registry": "pypi", "name": "requests==2.32.5"}, "pypi/requests", "2.32.5"),
    ({"registry": "python", "name": "requests"}, "pypi/requests", None),
])
def test_scan_package_forwards_the_version(args, path, version, monkeypatch):
    result, seen = _call("scan_package", args, _FULL, monkeypatch)
    assert seen[0][0] == f"/public/scan/package/{path}"
    assert (seen[0][1] or {}).get("version") == version
    if version:
        assert result["structuredContent"]["report_url"].endswith(f"?version={version}")


def test_verify_trust_applies_min_trust(monkeypatch):
    result, _ = _call("verify_trust", {"entity_id": "e1", "min_trust": 0.5},
                      {"score": 0.42}, monkeypatch)
    out = json.loads(result["content"][0]["text"])
    assert out["trust_score"] == 42 and out["trust_score_0_1"] == 0.42
    assert out["min_trust"] == 0.5 and out["meets_min_trust"] is False
    result, _ = _call("verify_trust", {"entity_id": "e1"}, {"score": 0.42}, monkeypatch)
    assert json.loads(result["content"][0]["text"])["meets_min_trust"] is True  # 0.3 default
    assert "structuredContent" not in result


def test_check_interaction_safety_returns_what_its_description_names(monkeypatch):
    result, _ = _call("check_interaction_safety",
                      {"target_entity_id": "e1", "interaction_type": "trade"},
                      {"score": 0.45}, monkeypatch)
    out = json.loads(result["content"][0]["text"])
    assert out["is_safe"] is False and out["risk_level"] == "medium"
    assert out["threshold"] == 50 and out["recommendation"] == "caution"
    enum = next(t for t in srv._TOOLS if t["name"] == "check_interaction_safety")[
        "inputSchema"]["properties"]["interaction_type"]["enum"]
    # The bars the description quotes (delegate 0.6, ...) are the thresholds applied.
    desc = next(t for t in srv._TOOLS if t["name"] == "check_interaction_safety")["description"]
    for kind in enum:
        bar = re.search(rf"{kind} (0\.\d)", desc).group(1)
        assert srv._INTERACTION_THRESHOLDS[kind] == round(float(bar) * 100)


def test_get_trust_badge_returns_markdown_and_html(monkeypatch):
    result, _ = _call("get_trust_badge", {"entity_id": "e1"}, {"score": 0.7}, monkeypatch)
    out = json.loads(result["content"][0]["text"])
    assert out["markdown"].startswith("[![AgentAvow Trust]") and out["html"].startswith("<a ")


def test_initialize_answers_the_clients_protocol_version():
    for asked, want in (("2025-06-18", "2025-06-18"), ("2024-11-05", "2024-11-05"),
                        ("1999-01-01", "2025-11-25"), (None, "2025-11-25")):
        resp = srv._handle_initialize({"id": 1, "params": {"protocolVersion": asked}})
        assert resp["result"]["protocolVersion"] == want


# ── one version everywhere ──────────────────────────────────────────────────────

def test_package_version_agrees_everywhere():
    pyproject = (PKG_DIR / "pyproject.toml").read_text()
    version = re.search(r'^version = "([^"]+)"', pyproject, re.M).group(1)
    init = (PKG_DIR / "agentgraph_trust" / "__init__.py").read_text()
    assert re.search(r'__version__ = "([^"]+)"', init).group(1) == version
    assert srv._VERSION == version
    server_json = json.loads((PKG_DIR / "server.json").read_text())
    assert server_json["version"] == version
    assert [p["version"] for p in server_json["packages"]] == [version]
    changelog = (PKG_DIR / "CHANGELOG.md").read_text()
    assert re.search(r"^## (\S+)", changelog, re.M).group(1) == version
