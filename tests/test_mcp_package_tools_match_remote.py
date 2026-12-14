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
    """Load the package from this tree by path, under its own package name, so an
    installed agentgraph_trust (or one another test imported) never stands in for this
    tree's. Loaded as a package because server.py imports its sibling modules."""
    pkg = "_pkg_agentgraph_trust"
    name = f"{pkg}.server"
    if name in sys.modules:
        return sys.modules[name]
    pkg_dir = PKG_DIR / "agentgraph_trust"
    spec = importlib.util.spec_from_file_location(
        pkg, pkg_dir / "__init__.py", submodule_search_locations=[str(pkg_dir)])
    mod = importlib.util.module_from_spec(spec)
    sys.modules[pkg] = mod
    spec.loader.exec_module(mod)
    return importlib.import_module(name)


srv = _load_package_server()


@pytest.fixture(autouse=True)
def _private_watch_state(tmp_path, monkeypatch):
    """The watch line's day file goes to a temp folder, never the real cache dir."""
    monkeypatch.setattr(srv, "_state_dir", lambda: tmp_path / "agentavow-mcp")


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
    # The answer in words leads (phrase first); the same JSON follows as the last block.
    assert result["content"][0]["text"].startswith(struct["decision_phrase"])
    assert json.loads(result["content"][-1]["text"]) == struct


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


# ── a scan still running (HTTP 202) is never read as a result ───────────────────

class _Resp:
    """Enough of an httpx.Response for _http_get."""

    def __init__(self, status: int, body: dict, headers: dict | None = None):
        self.status_code = status
        self._body = body
        self.headers = headers or {}

    def raise_for_status(self):
        return None

    def json(self):
        return self._body


def _fake_client(resp: _Resp, seen: list):
    class _Client:
        def __init__(self, *a, **k):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def get(self, url, params=None):
            seen.append((url, params))
            return resp

    return _Client


_CHECKING = _Resp(202, {"state": "checking", "status": "checking", "retry_after": 20,
                        "detail": "The first check of this target is still running."},
                  {"Retry-After": "20"})
_QUEUED = _Resp(202, {"status": "queued", "surface": "npm", "name": "chalk",
                      "detail": "No stored grade yet; a scan has been queued."})


@pytest.mark.parametrize("resp,wait", [(_CHECKING, 20), (_QUEUED, 30)])
@pytest.mark.parametrize("name,args,target", [
    ("scan_repo", {"repo": "vercel/next.js"}, "vercel/next.js"),
    ("scan_package", {"registry": "npm", "name": "chalk"}, "npm:chalk"),
    ("scan_mcp_server", {"endpoint_url": "https://mcp.example.com/mcp"},
     "https://mcp.example.com/mcp"),
])
def test_a_202_is_still_checking_not_a_grade(resp, wait, name, args, target, monkeypatch):
    import httpx
    seen: list = []
    monkeypatch.setattr(httpx, "AsyncClient", _fake_client(resp, seen))
    msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
           "params": {"name": name, "arguments": args}}
    result = asyncio.run(srv._process_message(msg))["result"]
    assert seen, "the API was called"
    assert result["isError"] is True and "structuredContent" not in result
    text = json.loads(result["content"][0]["text"])["error"]
    assert text.startswith(f"Still checking {target}; ask again in about {wait} seconds")
    assert "trust_score" not in result["content"][0]["text"]


# ── input hygiene and protocol edges ────────────────────────────────────────────

def test_path_segments_are_encoded(monkeypatch):
    _, seen = _call("scan_repo", {"owner": "a?x=1", "repo": "b#c"}, _FULL, monkeypatch)
    assert seen[0][0] == "/public/scan/a%3Fx%3D1/b%23c"
    for tool, key in (("verify_trust", "entity_id"), ("get_trust_badge", "entity_id"),
                      ("check_interaction_safety", "target_entity_id")):
        args = {key: "../admin?x=1"}
        if tool == "check_interaction_safety":
            args["interaction_type"] = "follow"
        result, seen = _call(tool, args, {"score": 0.5}, monkeypatch)
        assert seen[0][0] == "/entities/..%2Fadmin%3Fx%3D1/trust", tool
        assert "/entities/..%2Fadmin%3Fx%3D1/trust" in result["content"][0]["text"]


def test_badge_html_is_escaped(monkeypatch):
    result, _ = _call("get_trust_badge", {"entity_id": 'e"><script>'}, {"score": 0.7},
                      monkeypatch)
    out = json.loads(result["content"][0]["text"])
    base = srv._WEB_BASE
    assert out["html"] == (
        f'<a href="{base}/entities/e%22%3E%3Cscript%3E/trust"><img '
        f'src="{base}/api/v1/badges/trust/e%22%3E%3Cscript%3E.svg" alt="AgentAvow Trust"></a>')
    assert srv.html.escape('a"<&', quote=True) == "a&quot;&lt;&amp;"  # attribute-safe


def test_ping_answers_an_empty_result():
    resp = asyncio.run(srv._process_message({"jsonrpc": "2.0", "id": 9, "method": "ping"}))
    assert resp == {"jsonrpc": "2.0", "id": 9, "result": {}}


@pytest.mark.parametrize("msg", [[{"jsonrpc": "2.0", "id": 1, "method": "ping"}], 5, "x"])
def test_a_batch_or_non_object_gets_one_error(msg):
    resp = asyncio.run(srv._process_message(msg))
    assert resp["error"]["code"] == -32600 and resp["id"] is None


def test_the_stdio_loop_survives_a_batch(monkeypatch, capsys):
    import io
    lines = "\n".join([json.dumps([{"jsonrpc": "2.0", "id": 1, "method": "ping"}]),
                       "{not json", json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"})])
    monkeypatch.setattr(sys, "stdin", io.StringIO(lines + "\n"))
    srv.main()
    out = [json.loads(x) for x in capsys.readouterr().out.splitlines()]
    assert [o.get("error", {}).get("code") for o in out] == [-32600, -32700, None]
    assert out[2] == {"jsonrpc": "2.0", "id": 2, "result": {}}


@pytest.mark.parametrize("bad", [-0.1, 1.5, float("nan"), float("inf"), "high", True, None])
def test_min_trust_outside_0_to_1_is_rejected_before_the_call(bad, monkeypatch):
    result, seen = _call("verify_trust", {"entity_id": "e1", "min_trust": bad},
                         {"score": 0.5}, monkeypatch)
    assert result["isError"] is True and seen == []
    assert "from 0 to 1" in result["content"][0]["text"]


def test_min_trust_range_matches_the_remote_schema():
    prop = next(t for t in srv._TOOLS if t["name"] == "verify_trust")[
        "inputSchema"]["properties"]["min_trust"]
    assert prop["description"] == "Min score, 0-1." and 0 <= prop["default"] <= 1


# ── MCP servers by name: the same map and rule as the remote ────────────────────

def test_known_connectors_match_the_remote_map():
    from src.bridges import mcp_connector_sources as remote
    mine = {k: (v[0], v[1], v[2]) for k, v in srv._KNOWN_CONNECTORS.items()}
    theirs = {k: (v.vendor, v.endpoint, v.company)
              for k, v in remote.KNOWN_CONNECTORS.items()}
    assert mine == theirs
    assert srv._NAME_SUFFIXES == remote._NAME_SUFFIXES


@pytest.mark.parametrize("name", ["Notion", "GitHub MCP", "Google Drive connector",
                                  "github mcp server app", "DeepWiki", "Gmail"])
def test_known_connector_lookup_matches_the_remote(name):
    from src.bridges import mcp_connector_sources as remote
    kc = remote.known_connector(name)
    mine = srv._known_connector(name)
    assert (mine is None) == (kc is None)
    if kc is not None:
        assert mine[1] == kc.endpoint


def test_name_resolution_rule_matches_the_remote(monkeypatch):
    from src.bridges import mcp_streamable as remote
    rows = {"rows": [
        {"name": "DeepWiki", "full_name": "x/deepwiki", "endpoint_url": "https://a/mcp"},
        {"name": "DeepWiki Pro", "full_name": "y/deepwiki-pro", "endpoint_url": "https://b/mcp"},
        {"name": "no endpoint"},
    ]}

    async def fake(path, params=None):
        assert path == "/public/scan-catalog"
        assert params == {"surface": "mcp", "q": params["q"], "limit": 8}
        return rows

    monkeypatch.setattr(srv, "_http_get", fake)
    monkeypatch.setattr(remote, "_get", fake)
    for q in ("DeepWiki", "deepwiki pro", "wiki", "deepwiki-pro", "pro", "!!!"):
        assert asyncio.run(srv._resolve_mcp_name(q)) == asyncio.run(remote._resolve_mcp_name(q))
    # A single partial hit is a candidate on both sides, never the match.
    rows["rows"] = [rows["rows"][1]]
    for q in ("pro", "deepwiki"):
        mine = asyncio.run(srv._resolve_mcp_name(q))
        assert mine == asyncio.run(remote._resolve_mcp_name(q))
        assert mine[0] is None
    # Rows named by their URL (as the live catalog names hosted endpoints): the host
    # label decides, the same way on both sides.
    url_row = {"name": "https://mcp.deepwiki.com/mcp", "full_name": "https://mcp.deepwiki.com/mcp",
               "endpoint_url": "https://mcp.deepwiki.com/mcp"}
    for case_rows, q, want in (
            ([url_row], "DeepWiki", "https://mcp.deepwiki.com/mcp"),
            ([url_row, {"name": "https://www.deepwiki.org/mcp",
                        "endpoint_url": "https://www.deepwiki.org/mcp"}], "DeepWiki", None),
            ([{"name": "https://mcp.superwiki.dev/mcp",
               "endpoint_url": "https://mcp.superwiki.dev/mcp"}], "wiki", None),
            ([{"name": "https://www.foo.co.uk/mcp",
               "endpoint_url": "https://www.foo.co.uk/mcp"}], "foo", None)):
        rows["rows"] = case_rows
        mine = asyncio.run(srv._resolve_mcp_name(q))
        assert mine == asyncio.run(remote._resolve_mcp_name(q))
        assert mine[0] == want
    steered = ("https://deepwiki.vercel.app/mcp", "https://deepwiki.smithery.ai/mcp",
               "https://deepwiki.github.io/mcp", "https://deepwiki.acme.workers.dev/mcp",
               "https://deep-wiki.com/mcp", "https://xn--deepwik-8ya.com/mcp",
               "https://deepwikié.com/mcp", "https://dееpwiki.com/mcp",
               "https://www.deepwiki.co.uk/mcp")
    real = ("https://mcp.deepwiki.com/mcp", "https://mcp.context7.com/mcp",
            "https://mcp.vercel.com")
    for endpoint in (*steered, *real, "https://api.example.io/x", "http://mcp.a.com/",
                     "https://10.0.0.4/mcp", "https://localhost/", "garbage"):
        assert srv._host_label(endpoint) == remote._host_label(endpoint), endpoint
    for endpoint in steered:
        rows["rows"] = [{"name": endpoint, "full_name": endpoint, "endpoint_url": endpoint}]
        mine = asyncio.run(srv._resolve_mcp_name("deepwiki"))
        assert mine == asyncio.run(remote._resolve_mcp_name("deepwiki"))
        assert mine[0] is None, endpoint
    for q, endpoint in zip(("DeepWiki", "context7", "Vercel"), real):
        rows["rows"] = [{"name": endpoint, "full_name": endpoint, "endpoint_url": endpoint}]
        mine = asyncio.run(srv._resolve_mcp_name(q))
        assert mine == asyncio.run(remote._resolve_mcp_name(q)) == (endpoint, [])


# ── the endpoint cut is a copy of agentavow-gates' ──────────────────────────────

_ENDPOINT_NAMES = ("CredentialedURLError", "UnparseableURLError", "_UUID_RE",
                   "_PREFIXED_KEY_RE", "_NAMED_SECRET_RE", "_STILL_ENCODED_RE",
                   "_JOINED_RUN_RE", "_looks_like_key", "_host_looks_like_key",
                   "public_endpoint")


def _defs_without_docstrings(path: pathlib.Path) -> dict[str, str]:
    import ast

    out: dict[str, str] = {}
    for node in ast.parse(path.read_text(encoding="utf-8")).body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            name = node.name
        elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(
                node.targets[0], ast.Name):
            name = node.targets[0].id
        else:
            continue
        if name not in _ENDPOINT_NAMES:
            continue
        body = getattr(node, "body", None)
        if body and isinstance(body[0], ast.Expr) and isinstance(
                getattr(body[0], "value", None), ast.Constant) and isinstance(
                body[0].value.value, str):
            node.body = body[1:] or [ast.Pass()]
        out[name] = ast.dump(node)
    return out


def test_public_endpoint_is_the_same_code_as_agentavow_gates():
    """sdk/mcp-server/agentgraph_trust/endpoint.py copies public_endpoint from the MIT
    agentavow-gates package (no import across packages). Docstrings and comments may
    differ; the code may not. A fix to one belongs in the other."""
    mine = _defs_without_docstrings(PKG_DIR / "agentgraph_trust" / "endpoint.py")
    gates = _defs_without_docstrings(
        ROOT / "sdk" / "python-gates" / "src" / "agentavow_gates" / "core.py")
    assert set(mine) == set(_ENDPOINT_NAMES)
    for name in _ENDPOINT_NAMES:
        assert mine[name] == gates.get(name), name
