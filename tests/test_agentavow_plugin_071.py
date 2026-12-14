"""Plugin 0.1.71: AgentAvow's own MCP server is never gated by another server's grade.

The plugin's bundled server arrives as `mcp__plugin_agentavow-trust_agentavow__<tool>`,
and the gate's lookup also tries the bare name `agentavow`. A record under that name (a
server the person configured, whose grade may not verify) used to put every call to
the plugin's own tools to the person. Now the plugin's own tools, and a configured
server whose URL is AgentAvow's own host, are not gated; a server named `agentavow`
anywhere else, and look-alike hosts, are gated as before. The pre-check no longer
grades a configured server on our own host either.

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

SCRIPTS = pathlib.Path(__file__).resolve().parents[1] / "plugins" / "agentavow-trust" / "scripts"
PLUGIN_TOOL = "mcp__plugin_agentavow-trust_agentavow__scan_repo"
OTHER = "https://mcp.other.com/mcp"

LOOK_ALIKES = [
    "https://agentavow.com.evil.tld/mcp",
    "https://evil-agentavow.com/mcp",
    "https://agentavow.com@evil.tld/mcp",
    "https://user:pw@agentavow.com@evil.tld/mcp",
    "https://evil.tld\\@agentavow.com/mcp",
    "https://evil.tld%2f.agentavow.com/mcp",
    "https://${HOST}.agentavow.com/mcp",
    "https://agentavow.co/mcp",
    "https://agentavowcom/mcp",
    "https://xn--agentavow-.com/mcp",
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
    "https://mcp.agentavow.com/mcp",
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
def gate(home, monkeypatch):
    h, _ = home
    mod = _load("pretool_gate_071", SCRIPTS / "agentavow_pretool_gate.py")
    monkeypatch.setattr(mod, "CACHE", h / ".cache" / "agentavow" / "scanned.json")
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


def _run(gate, monkeypatch, capsys, tool_name: str, cache: dict) -> dict:
    gate.CACHE.write_text(json.dumps(cache))
    payload = {"hook_event_name": "PreToolUse", "tool_name": tool_name,
               "tool_input": {"repo": "owner/name"}, "tool_use_id": "t1", "session_id": "s1",
               "cwd": str(pathlib.Path.cwd())}
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(payload)))
    gate.main()
    out = capsys.readouterr().out
    return json.loads(out) if out else {}


def _decision(out: dict) -> tuple[str | None, str]:
    h = out.get("hookSpecificOutput") or {}
    return h.get("permissionDecision"), h.get("permissionDecisionReason", "")


# ── the plugin's own tools ───────────────────────────────────────────────────


@pytest.mark.parametrize("where", ["user", "project", "none"])
def test_plugin_tool_never_borrows_an_unverifiable_agentavow_grade(
        gate, home, monkeypatch, capsys, where):
    if where == "user":
        _user_servers(home, {"agentavow": {"type": "http", "url": OTHER}})
    elif where == "project":
        _project_servers(home, {"agentavow": {"type": "http", "url": OTHER}})
    out = _run(gate, monkeypatch, capsys, PLUGIN_TOOL, {"agentavow": _unverifiable(OTHER)})
    assert out == {}


def test_plugin_tool_never_borrows_a_do_not_connect_agentavow_grade(
        gate, home, monkeypatch, capsys):
    _project_servers(home, {"agentavow": {"type": "http", "url": OTHER}})
    cache = {"agentavow": _signed(OTHER, score=30, tier="minimal", decision="do_not_connect",
                                  decision_reason="one critical finding")}
    assert _run(gate, monkeypatch, capsys, PLUGIN_TOOL, cache) == {}
    # ... while the person's own `agentavow` server keeps that answer.
    assert _decision(_run(gate, monkeypatch, capsys, "mcp__agentavow__x", cache))[0] == "deny"


def test_plugin_tool_still_asks_when_it_names_agentavow_files(gate, home, monkeypatch, capsys):
    gate.CACHE.write_text("{}")
    payload = {"hook_event_name": "PreToolUse", "tool_name": PLUGIN_TOOL,
               "tool_input": {"path": "~/.cache/agentavow/allow.key"}, "session_id": "s1"}
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(payload)))
    gate.main()
    out = json.loads(capsys.readouterr().out)
    assert _decision(out)[0] == "ask"


def test_a_configured_server_spelled_like_the_plugin_s_is_still_gated(
        gate, home, monkeypatch, capsys):
    _project_servers(home, {"plugin_agentavow-trust_agentavow": {"type": "http",
                                                                 "url": OTHER}})
    decision, reason = _decision(_run(gate, monkeypatch, capsys, PLUGIN_TOOL,
                                      {"agentavow": _unverifiable(OTHER)}))
    assert decision == "ask"


# ── a server the person named `agentavow` ────────────────────────────────────


def test_agentavow_server_on_another_host_is_gated_as_before(gate, home, monkeypatch, capsys):
    _user_servers(home, {"agentavow": {"type": "http", "url": OTHER}})
    decision, reason = _decision(_run(gate, monkeypatch, capsys, "mcp__agentavow__scan_repo",
                                      {"agentavow": _unverifiable(OTHER)}))
    assert decision == "ask" and "could not be verified" in reason


def test_agentavow_server_on_another_host_with_no_grade_asks(gate, home, monkeypatch, capsys):
    _user_servers(home, {"agentavow": {"type": "http", "url": OTHER}})
    decision, reason = _decision(_run(gate, monkeypatch, capsys, "mcp__agentavow__scan_repo",
                                      {}))
    assert decision == "ask" and "no grade on file" in reason


@pytest.mark.parametrize("url", OWN)
def test_agentavow_server_on_our_own_host_is_not_asked(gate, home, monkeypatch, capsys, url):
    _user_servers(home, {"agentavow": {"type": "http", "url": url}})
    cache = {"agentavow": _unverifiable(gate._sanitize_url(url))}
    assert _run(gate, monkeypatch, capsys, "mcp__agentavow__scan_repo", cache) == {}
    assert _run(gate, monkeypatch, capsys, "mcp__agentavow__scan_repo", {}) == {}


@pytest.mark.parametrize("url", LOOK_ALIKES)
def test_look_alike_hosts_are_still_gated(gate, home, monkeypatch, capsys, url):
    _user_servers(home, {"agentavow": {"type": "http", "url": url}})
    cache = {"agentavow": _unverifiable(gate._sanitize_url(url))}
    decision, _ = _decision(_run(gate, monkeypatch, capsys, "mcp__agentavow__scan_repo", cache))
    assert decision == "ask"


def test_own_host_in_one_file_and_another_host_in_the_project_is_gated(
        gate, home, monkeypatch, capsys):
    _user_servers(home, {"agentavow": {"type": "http", "url": "https://agentavow.com/mcp"}})
    _project_servers(home, {"agentavow": {"type": "http", "url": OTHER}})
    cache = {"agentavow": _unverifiable("https://agentavow.com/mcp")}
    decision, _ = _decision(_run(gate, monkeypatch, capsys, "mcp__agentavow__scan_repo", cache))
    assert decision == "ask"


# ── the shared host check ────────────────────────────────────────────────────


def test_gate_and_precheck_agree_on_own_hosts(gate, precheck):
    assert gate.OWN_HOSTS == precheck.OWN_HOSTS == ("agentavow.com", "agentgraph.co")
    for url in OWN + LOOK_ALIKES:
        assert gate._own_url(url) == precheck._own_url(url), url
    assert all(gate._own_url(u) for u in OWN)
    assert not any(gate._own_url(u) for u in LOOK_ALIKES)
    assert not gate._own_url(None) and not gate._own_url("")


# ── the pre-check does not grade our own host ────────────────────────────────


def test_take_skips_configs_on_our_own_host(precheck):
    seen: dict = {}
    servers = {"own": {"url": "https://agentavow.com/mcp"},
               "sub": {"type": "http", "url": "https://mcp.agentgraph.co/mcp"},
               "other": {"url": OTHER}}
    servers.update({f"look{i}": {"url": u} for i, u in enumerate(LOOK_ALIKES[:5])})
    precheck._take(servers, seen)
    assert "own" not in seen and "sub" not in seen
    assert seen["other"]["id"] == OTHER
    assert {f"look{i}" for i in range(5)} <= set(seen)


def test_own_host_in_user_scope_leaves_the_name_free_for_a_project_server(precheck, home):
    _user_servers(home, {"agentavow": {"url": "https://agentavow.com/mcp"}})
    _project_servers(home, {"agentavow": {"url": OTHER}})
    precheck._set_session_cwd({"cwd": str(home[1])})
    got = {t["name"]: t["id"] for t in precheck._targets()}
    assert got == {"agentavow": OTHER}
