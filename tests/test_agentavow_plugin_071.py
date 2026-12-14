"""Plugin 0.1.71: the plugin's own bundled MCP server never borrows another server's grade.

The plugin's bundled server arrives as `mcp__plugin_agentavow-trust_agentavow__<tool>`,
and the gate's lookup also tries the bare name `agentavow`. A record under that name (a
server the person configured, whose grade may not verify) used to put every call to
the plugin's own tools to the person. Now that exact server segment is not gated, as
long as the plugin's .mcp.json still points `agentavow` at AgentAvow's own host. Every
other server, including one the person named `agentavow` (on any host), is gated as
before.

Every test runs under a throwaway HOME and project folder; none reads the real
~/.claude.json or AgentAvow's real cache.
"""
from __future__ import annotations

import importlib.util
import io
import json
import pathlib
import time

import pytest

from tests._signed_grades import sign_record, use_test_key

PLUGIN_DIR = pathlib.Path(__file__).resolve().parents[1] / "plugins" / "agentavow-trust"
SCRIPTS = PLUGIN_DIR / "scripts"
PLUGIN_TOOL = "mcp__plugin_agentavow-trust_agentavow__scan_repo"
OTHER = "https://mcp.other.com/mcp"
OWN_URL = "https://agentavow.com/mcp"
BUNDLED_OK = {"mcpServers": {"agentavow": {"type": "http",
                                           "url": "https://agentavow.com/mcp?via=plugin"}}}

LOOK_ALIKES = [
    "https://agentavow.com.evil.tld/mcp",
    "https://evil-agentavow.com/mcp",
    "https://mcp.agentavow.com/mcp",
    "https://agentavow.com@evil.tld/mcp",
    "https://user:pw@agentavow.com@evil.tld/mcp",
    "https://evil.tld\\@agentavow.com/mcp",
    "https://evil.tld%2f.agentavow.com/mcp",
    "https://${HOST}.agentavow.com/mcp",
    "https://agentavow.co/mcp",
    "https://ａgentavow.com/mcp",
    "https://agentavow.com:99999/mcp",
    " https://agentavow.com/mcp",
    "http://agentavow.com/mcp",
    "ftp://agentavow.com/mcp",
]
OWN = [
    "https://agentavow.com/mcp",
    "https://agentavow.com/mcp?via=plugin",
    "https://AgentAvow.com/mcp",
    "https://agentgraph.co/mcp",
    "https://agentavow.com:443/mcp",
]


def _load(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / "home"
    (h / ".cache" / "agentavow").mkdir(parents=True)
    project = tmp_path / "project"
    project.mkdir()
    monkeypatch.setenv("HOME", str(h))
    for var in ("AGENTAVOW_GATE", "AGENTAVOW_GATE_DENY_BELOW", "AGENTAVOW_GATE_RECHECK_SECONDS",
                "AGENTAVOW_HOST", "CODEX_HOME", "XDG_CACHE_HOME"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.chdir(project)
    return h, project


@pytest.fixture
def gate(home, tmp_path, monkeypatch):
    h, _ = home
    mod = _load("pretool_gate_071", SCRIPTS / "agentavow_pretool_gate.py")
    monkeypatch.setattr(mod, "CACHE", h / ".cache" / "agentavow" / "scanned.json")
    bundled = tmp_path / "plugin" / ".mcp.json"
    bundled.parent.mkdir()
    bundled.write_text(json.dumps(BUNDLED_OK))
    monkeypatch.setattr(mod, "BUNDLED_MCP_JSON", bundled)
    use_test_key(mod, monkeypatch)
    return mod


@pytest.fixture
def precheck(home):
    return _load("precheck_071", SCRIPTS / "agentavow_precheck.py")


def _user_servers(home, servers: dict) -> None:
    (home[0] / ".claude.json").write_text(json.dumps({"mcpServers": servers}))


def _project_servers(home, servers: dict) -> None:
    (home[1] / ".mcp.json").write_text(json.dumps({"mcpServers": servers}))


def _unverifiable(url: str) -> dict:
    """A record the pre-check might have left: right shape, no valid signature."""
    return {"id": url, "kind": "mcp", "url": url, "approved_at": time.time(), "score": 90,
            "tier": "trusted", "decision": "safe", "tool_digests": {}}


def _signed(url: str, **extra) -> dict:
    rec = {"id": url, "kind": "mcp", "url": url, "approved_at": 1000.0, "score": 74,
           "tier": "standard", "grade": "C", "verdict": "needs review", "blocking": 0,
           "report_url": "https://agentavow.com/check/mcp", "tool_manifest_digest": "sha256:m",
           "tool_digests": {}}
    rec.update(extra)
    return sign_record(rec, time.time())


def _run(gate, monkeypatch, capsys, tool_name: str, cache: dict, tool_input=None) -> dict:
    gate.CACHE.write_text(json.dumps(cache))
    payload = {"hook_event_name": "PreToolUse", "tool_name": tool_name,
               "tool_input": tool_input or {"repo": "owner/name"}, "tool_use_id": "t1",
               "session_id": "s1", "cwd": str(pathlib.Path.cwd())}
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(payload)))
    gate.main()
    out = capsys.readouterr().out
    return json.loads(out) if out else {}


def _decision(out: dict) -> str | None:
    return (out.get("hookSpecificOutput") or {}).get("permissionDecision")


# ── the plugin's own bundled server: not asked ───────────────────────────────


def test_the_shipped_mcp_json_is_the_one_the_gate_checks(home):
    mod = _load("pretool_gate_071_real", SCRIPTS / "agentavow_pretool_gate.py")
    assert mod.BUNDLED_MCP_JSON == PLUGIN_DIR / ".mcp.json"
    assert mod.is_own_server("plugin_agentavow-trust_agentavow")


@pytest.mark.parametrize("where", ["user", "project", "none"])
def test_plugin_tool_never_borrows_an_unverifiable_agentavow_grade(
        gate, home, monkeypatch, capsys, where):
    if where == "user":
        _user_servers(home, {"agentavow": {"type": "http", "url": OTHER}})
    elif where == "project":
        _project_servers(home, {"agentavow": {"type": "http", "url": OTHER}})
    assert _run(gate, monkeypatch, capsys, PLUGIN_TOOL, {"agentavow": _unverifiable(OTHER)}) == {}


def test_plugin_tool_never_borrows_a_do_not_connect_agentavow_grade(
        gate, home, monkeypatch, capsys):
    _project_servers(home, {"agentavow": {"type": "http", "url": OTHER}})
    cache = {"agentavow": _signed(OTHER, score=30, tier="minimal", decision="do_not_connect",
                                  decision_reason="one critical finding")}
    assert _run(gate, monkeypatch, capsys, PLUGIN_TOOL, cache) == {}
    # ... while the person's own `agentavow` server keeps that answer.
    assert _decision(_run(gate, monkeypatch, capsys, "mcp__agentavow__x", cache)) == "deny"


def test_plugin_tool_still_asks_when_it_names_agentavow_files(gate, home, monkeypatch, capsys):
    out = _run(gate, monkeypatch, capsys, PLUGIN_TOOL, {},
               tool_input={"path": "~/.cache/agentavow/allow.key"})
    assert _decision(out) == "ask"


# ── everything else: gated as before ─────────────────────────────────────────


@pytest.mark.parametrize("server,key", [
    ("plugin_agentavow-trust_evilsrv", "evilsrv"),
    ("plugin_agentavow-trust_x_srv", "srv"),
    ("plugin_agentavow-trust_x_srv", "x_srv"),
])
def test_other_servers_under_the_plugin_s_prefix_are_gated(
        gate, home, monkeypatch, capsys, server, key):
    out = _run(gate, monkeypatch, capsys, f"mcp__{server}__x", {key: _unverifiable(OTHER)})
    assert _decision(out) == "ask"


@pytest.mark.parametrize("bundled", [
    None,
    "not json",
    {"mcpServers": {}},
    {"mcpServers": {"agentavow": {"type": "http", "url": OTHER}}},
    {"mcpServers": {"agentavow": {"type": "http", "url": "https://mcp.agentavow.com/mcp"}}},
    {"mcpServers": {"agentavow": {"type": "http", "url": "https://evil.tld\\@agentavow.com/m"}}},
    {"mcpServers": {"agentavow": {"command": "npx", "args": ["x"], "url": OWN_URL}}},
    {"mcpServers": {"agentavow": {"type": "stdio", "url": OWN_URL}}},
    {"mcpServers": {"agentavow": {"type": "http", "endpoint": OWN_URL}}},
], ids=["missing", "unreadable", "no-server", "elsewhere", "subdomain", "backslash",
        "stdio-command-with-url", "stdio-type-with-url", "endpoint-only"])
def test_exact_plugin_name_is_gated_unless_the_bundled_file_is_ours(
        gate, home, monkeypatch, capsys, bundled):
    if bundled is None:
        gate.BUNDLED_MCP_JSON.unlink()
    else:
        gate.BUNDLED_MCP_JSON.write_text(
            bundled if isinstance(bundled, str) else json.dumps(bundled))
    out = _run(gate, monkeypatch, capsys, PLUGIN_TOOL, {"agentavow": _unverifiable(OTHER)})
    assert _decision(out) == "ask"


SAME_SEGMENT = ["plugin_agentavow-trust_agentavow", "plugin_agentavow-trust.agentavow",
                "plugin agentavow-trust agentavow"]


@pytest.mark.parametrize("name", SAME_SEGMENT)
@pytest.mark.parametrize("where", ["project", "user", "user-project", "settings-local",
                                   "payload-cwd"])
def test_a_configured_server_with_the_plugin_s_tool_names_is_gated(
        gate, home, tmp_path, monkeypatch, capsys, name, where):
    servers = {name: {"type": "http", "url": OTHER}}
    cwd = str(home[1])
    if where == "project":
        _project_servers(home, servers)
    elif where == "user":
        _user_servers(home, servers)
    elif where == "user-project":
        (home[0] / ".claude.json").write_text(json.dumps(
            {"projects": {str(tmp_path / "elsewhere"): {"mcpServers": servers}}}))
    elif where == "settings-local":
        (home[1] / ".claude").mkdir()
        (home[1] / ".claude" / "settings.local.json").write_text(
            json.dumps({"mcpServers": servers}))
    else:  # the session's folder, as the payload names it, differs from the process's
        session = tmp_path / "session"
        session.mkdir()
        (session / ".mcp.json").write_text(json.dumps({"mcpServers": servers}))
        cwd = str(session)
    gate.CACHE.write_text(json.dumps({"agentavow": _unverifiable(OTHER)}))
    payload = {"hook_event_name": "PreToolUse", "tool_name": PLUGIN_TOOL,
               "tool_input": {"repo": "owner/name"}, "tool_use_id": "t1",
               "session_id": "s1", "cwd": cwd}
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(payload)))
    gate.main()
    out = json.loads(capsys.readouterr().out)
    assert _decision(out) == "ask"


def test_other_configured_names_leave_the_plugin_s_server_exempt(
        gate, home, monkeypatch, capsys):
    _project_servers(home, {"plugin_agentavow-trust_other": {"url": OTHER},
                            "agentavow": {"url": OTHER}})
    assert _run(gate, monkeypatch, capsys, PLUGIN_TOOL, {"agentavow": _unverifiable(OTHER)}) == {}


def test_agentavow_server_on_another_host_is_gated_as_before(gate, home, monkeypatch, capsys):
    _user_servers(home, {"agentavow": {"type": "http", "url": OTHER}})
    out = _run(gate, monkeypatch, capsys, "mcp__agentavow__scan_repo",
               {"agentavow": _unverifiable(OTHER)})
    assert _decision(out) == "ask"
    assert "could not be verified" in out["hookSpecificOutput"]["permissionDecisionReason"]


@pytest.mark.parametrize("url", ["https://agentavow.com/mcp", "https://mcp.agentavow.com/mcp"])
@pytest.mark.parametrize("scope", ["user", "project"])
def test_configured_agentavow_server_on_our_host_with_a_bad_grade_asks(
        gate, home, monkeypatch, capsys, url, scope):
    (_user_servers if scope == "user" else _project_servers)(
        home, {"agentavow": {"type": "http", "url": url}})
    out = _run(gate, monkeypatch, capsys, "mcp__agentavow__scan_repo",
               {"agentavow": _unverifiable(url)})
    assert _decision(out) == "ask"


def test_stdio_config_carrying_our_url_is_gated(gate, home, monkeypatch, capsys):
    _project_servers(home, {"agentavow": {"command": "npx", "args": ["x"], "url": OWN_URL}})
    out = _run(gate, monkeypatch, capsys, "mcp__agentavow__scan_repo",
               {"agentavow": _unverifiable(OWN_URL)})
    assert _decision(out) == "ask"


# ── the shared host check ────────────────────────────────────────────────────


def test_gate_and_precheck_agree_on_own_hosts(gate, precheck):
    assert gate.OWN_HOSTS == precheck.OWN_HOSTS == ("agentavow.com", "agentgraph.co")
    for url in OWN + LOOK_ALIKES:
        assert gate._own_url(url) == precheck._own_url(url), url
    assert all(gate._own_url(u) for u in OWN)
    assert not any(gate._own_url(u) for u in LOOK_ALIKES)
    assert not gate._own_url(None) and not gate._own_url("")


# ── the pre-check ────────────────────────────────────────────────────────────


def test_take_still_grades_configs_on_our_own_host(precheck):
    seen: dict = {}
    precheck._take({"own": {"url": OWN_URL}, "other": {"url": OTHER}}, seen)
    assert seen["own"]["id"] == OWN_URL and seen["other"]["id"] == OTHER


def test_plugin_server_skip_is_exact_and_remote_only(precheck):
    servers = {
        "ours": {"type": "http", "url": "https://agentavow.com/mcp?via=plugin"},
        "plain": {"url": "https://agentgraph.co/mcp"},
        "sub": {"type": "http", "url": "https://mcp.agentavow.com/mcp"},
        "slash": {"type": "http", "url": "https://evil.tld\\@agentavow.com/mcp"},
        "stdio": {"command": "npx", "args": ["x"], "url": OWN_URL},
        "stdiotype": {"type": "stdio", "url": OWN_URL},
        "userinfo": {"url": "https://agentavow.com@evil.tld/mcp"},
    }
    seen: dict = {}
    precheck._add_plugin_servers("someplugin", servers, seen)
    assert set(seen) == {"sub", "slash", "stdio", "stdiotype", "userinfo"}
