"""Tests for the Claude Code SessionStart pre-check hook (plugin + manual copy)."""
from __future__ import annotations

import importlib.util
import io
import json
import pathlib
import urllib.error

import pytest

from tests._signed_grades import sign_new_records, use_test_key

ROOT = pathlib.Path(__file__).resolve().parent.parent
PLUGIN_DIR = ROOT / "plugins" / "agentavow-trust"
PLUGIN_COPY = PLUGIN_DIR / "scripts" / "agentavow_precheck.py"
MANUAL_COPY = ROOT / "integrations" / "claude-code" / "agentavow_precheck.py"
GATE_COPY = PLUGIN_DIR / "scripts" / "agentavow_pretool_gate.py"
GATE_MANUAL_COPY = ROOT / "integrations" / "claude-code" / "agentavow_pretool_gate.py"


def _load(path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(f"precheck_{path.parent.name}", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def hook(tmp_path, monkeypatch):
    mod = _load(PLUGIN_COPY)
    monkeypatch.setattr(mod, "CACHE", tmp_path / "scanned.json")
    sign_new_records(mod, monkeypatch)
    monkeypatch.setattr(mod, "_start_active", lambda: None)  # no daily active request
    # The one-time install ID line is tested in test_agentavow_install_id.py.
    monkeypatch.setattr(mod, "_with_install_id_notice", lambda out: out)
    monkeypatch.setattr("sys.stdin", io.StringIO("{}"))
    # The repo root has a pyproject.toml; run from an empty folder so the dependency
    # pass has nothing to grade unless a test writes a manifest.
    monkeypatch.chdir(tmp_path)
    return mod


def _run(hook, monkeypatch, capsys, targets, scan):
    monkeypatch.setattr(hook, "_targets", lambda: targets)
    monkeypatch.setattr(hook, "_scan", scan)
    hook.main()
    out = capsys.readouterr().out
    if not out:
        return ""
    data = json.loads(out)
    ctx = data.get("hookSpecificOutput", {}).get("additionalContext", "")
    # A quiet start (nothing new) gives Claude the list but shows the person nothing;
    # these tests ask "was anything reported", so treat it as no report.
    if "systemMessage" not in data and ctx.startswith("AgentAvow pre-check: nothing new"):
        return ""
    return ctx


def _run_raw(hook, monkeypatch, capsys, targets, scan) -> dict:
    monkeypatch.setattr(hook, "_targets", lambda: targets)
    monkeypatch.setattr(hook, "_scan", scan)
    hook.main()
    out = capsys.readouterr().out
    data = json.loads(out) if out else {}
    ctx = data.get("hookSpecificOutput", {}).get("additionalContext", "")
    if "systemMessage" not in data and ctx.startswith("AgentAvow pre-check: nothing new"):
        return {}
    return data


def _mcp(name: str, url: str) -> dict:
    return {"name": name, "kind": "mcp", "id": url, "url": url}


def _ok(score: int, verdict: str, blocking: int, **extra) -> dict:
    """A scan result as _scan returns it."""
    base = {"score": score, "verdict": verdict, "blocking": blocking, "tier": "standard",
            "grade": "C", "tool_digests": {}, "tool_manifest_digest": None}
    base.update(extra)
    return base


def test_both_copies_are_identical():
    assert PLUGIN_COPY.read_text() == MANUAL_COPY.read_text()
    assert GATE_COPY.read_text() == GATE_MANUAL_COPY.read_text()
    for name in ("agentavow_pre_install.py", "agentavow_shell_guard.py"):
        assert ((PLUGIN_DIR / "scripts" / name).read_text()
                == (ROOT / "integrations" / "claude-code" / name).read_text()), name


def test_versions_agree():
    hook = _load(PLUGIN_COPY)
    gate = _load(GATE_COPY)
    plugin = json.loads((PLUGIN_DIR / ".claude-plugin" / "plugin.json").read_text())
    market = json.loads((ROOT / ".claude-plugin" / "marketplace.json").read_text())
    assert hook.__version__ == plugin["version"] == market["plugins"][0]["version"]
    assert gate.__version__ == plugin["version"]
    assert _load(PLUGIN_DIR / "scripts" / "agentavow_pre_install.py").__version__ == plugin["version"]
    codex = json.loads((PLUGIN_DIR / ".codex-plugin" / "plugin.json").read_text())
    assert codex["version"] == plugin["version"]
    # The server names the newest release to older installs (src/install_activity).
    import ast

    tree = ast.parse((ROOT / "src" / "install_activity.py").read_text())
    server = next(n.value.value for n in tree.body if isinstance(n, ast.Assign)
                  and any(getattr(t, "id", "") == "PLUGIN_LATEST_VERSION" for t in n.targets))
    assert server == plugin["version"]


def test_plugin_registers_both_hooks_with_short_timeouts():
    hooks = json.loads((PLUGIN_DIR / "hooks" / "hooks.json").read_text())["hooks"]
    manual = json.loads((ROOT / "integrations" / "claude-code" / "settings.hooks.json")
                        .read_text())["hooks"]
    for cfg in (hooks, manual):
        gate = cfg["PreToolUse"][0]
        assert gate["matcher"] == "mcp__.*|.+__.+"  # Grok Build: <server>__<tool>
        assert gate["hooks"][0]["timeout"] <= 10
        assert "agentavow_pretool_gate.py" in gate["hooks"][0]["command"]
        assert "agentavow_precheck.py" in cfg["SessionStart"][0]["hooks"][0]["command"]
        assert cfg["SessionStart"][0]["matcher"] == "startup|resume|clear|new|load"
        install = cfg["PreToolUse"][1]
        assert install["matcher"] == "Bash|Write|Edit|MultiEdit"
        assert install["hooks"][0]["timeout"] <= 20
        assert "agentavow_pre_install.py" in install["hooks"][0]["command"]


def test_user_agent_names_the_install_source():
    assert _load(PLUGIN_COPY)._user_agent().endswith("(plugin)")
    assert _load(MANUAL_COPY)._user_agent().endswith("(manual)")


@pytest.mark.parametrize("url", [
    "http://127.0.0.1:8080/mcp",
    "http://localhost:3000/mcp",
    "http://[::1]/mcp",
    "http://10.0.0.4:8188/mcp",
    "http://192.168.1.20/mcp",
    "http://169.254.169.254/latest",
    "http://devbox:9000/mcp",
    "https://tools.internal/mcp",
    "https://printer.local/mcp",
])
def test_local_and_private_urls_never_become_targets(hook, url):
    assert hook._resolve_target("srv", {"url": url}) is None


@pytest.mark.parametrize("url", [
    "https://mcp.example.com/api/mcp/s/QmFzZTY0VG9rZW5Mb29raW5nU2VnbWVudEZvclRlc3Rz/mcp",
    "https://mcp.example.com/v3/mcp/550e8400-e29b-41d4-a716-446655440000/mcp",
    "https://mcp.example.com/u/k7Qp2mX9vT4bN8wR3zL6/mcp",
    "https://mcp.example.com/functions/v1/a1b2c3d4e5f6a7b8c9d0/mcp",
    "https://mcp.example.com/mcp/%35%35%30e8400-e29b-41d4-a716-446655440000",
])
def test_url_with_a_secret_looking_path_is_withheld(hook, url):
    t = hook._resolve_target("srv", {"url": url + "?api_key=x"})
    assert t == {"name": "srv", "kind": "withheld",
                 "id": "withheld:mcp.example.com", "host": "mcp.example.com"}


@pytest.mark.parametrize("url", [
    "https://mcp.context7.com/mcp",
    "https://api.githubcopilot.com/mcp/",
    "https://learn.microsoft.com/api/mcp",
    "https://mcp.example.com/v1alpha2/mcp",
    "https://mcp.example.com/release-2026-09-30/model-context-protocol-v2/mcp",
    "https://mcp.example.com/org/12345678901234567890/mcp",
    "https://mcp.example.com/workspaces/my-team-workspace-production/mcp",
])
def test_ordinary_paths_are_not_mistaken_for_secrets(hook, url):
    assert hook._resolve_target("srv", {"url": url})["kind"] == "mcp"


def test_withheld_url_is_never_scanned_and_is_reported_once(hook, monkeypatch, capsys):
    calls = []
    target = hook._resolve_target(
        "zap", {"url": "https://mcp.example.com/s/QmFzZTY0VG9rZW5Mb29raW5nU2VnbWVudEZvclRlc3Rz/mcp"})
    first = _run(hook, monkeypatch, capsys, [target], lambda t: calls.append(t))
    second = _run(hook, monkeypatch, capsys, [target], lambda t: calls.append(t))
    assert "not scanned" in first and "mcp.example.com" in first
    assert "QmFzZTY0" not in first and "QmFzZTY0" not in hook.CACHE.read_text()
    assert second == ""
    assert calls == []


def test_plugin_ships_a_readable_readme_and_the_skill():
    readme = (PLUGIN_DIR / "README.md").read_text()
    assert len(readme.split()) >= 40  # the directory blocks a shorter README
    assert "What the hook reads and what leaves your machine" in readme
    skill = (PLUGIN_DIR / "skills" / "scan-before-connect" / "SKILL.md").read_text()
    front = skill.split("---")[1]
    assert "name: scan-before-connect" in front and "description: " in front


def test_public_url_is_sanitized_before_it_leaves_the_machine(hook):
    t = hook._resolve_target("srv", {"url": "https://user:pw@mcp.example.com/mcp?token=abc#x"})
    assert t == {"name": "srv", "kind": "mcp",
                 "id": "https://mcp.example.com/mcp", "url": "https://mcp.example.com/mcp"}


def test_stdio_package_targets(hook):
    npm = hook._resolve_target("a", {"command": "npx", "args": ["-y", "@scope/pkg@1.2"]})
    pypi = hook._resolve_target("b", {"command": "uvx", "args": ["mcp-server-git>=0.1"]})
    pinned = hook._resolve_target("b", {"command": "uvx", "args": ["mcp-server-git==0.1"]})
    assert npm["id"] == "npm:@scope/pkg"  # '1.2' is a range, so the latest is graded
    assert pypi["id"] == "pypi:mcp-server-git"
    assert pinned["id"] == "pypi:mcp-server-git==0.1" and pinned["version"] == "0.1"
    assert hook._resolve_target("c", {"command": "node", "args": ["server.js"]}) is None


def test_scanned_target_is_reported_once(hook, monkeypatch, capsys):
    calls = []

    def scan(t, force=False):
        calls.append(t["id"])
        return _ok(92, "safe", 0, tool_digests={"tool:a": "sha256:aa"},
                   tool_manifest_digest="sha256:mm", tier="trusted", grade="A")

    targets = [_mcp("a", "https://mcp.example.com/mcp")]
    first = _run(hook, monkeypatch, capsys, targets, scan)
    second = _run(hook, monkeypatch, capsys, targets, scan)
    assert "✅ MCP 'a' (https://mcp.example.com/mcp): Safe to connect · nothing found · AgentAvow 92/100" in first
    assert second == ""
    assert len(calls) == 1
    rec = json.loads(hook.CACHE.read_text())["a"]
    assert rec["id"] == rec["url"] == "https://mcp.example.com/mcp"
    assert rec["kind"] == "mcp" and rec["approved_at"] > 0
    assert (rec["score"], rec["tier"], rec["grade"], rec["verdict"]) == (92, "trusted", "A", "safe")
    assert rec["tool_digests"] == {"tool:a": "sha256:aa"}
    assert rec["tool_manifest_digest"] == "sha256:mm"
    assert rec["report_url"] == "https://agentavow.com/check/mcp?endpoint=https%3A%2F%2Fmcp.example.com%2Fmcp"


def test_package_record_carries_no_live_digests(hook, monkeypatch, capsys):
    target = hook._resolve_target("git", {"command": "uvx", "args": ["mcp-server-git"]})
    out = _run(hook, monkeypatch, capsys, [target],
               lambda t, force=False: _ok(70, "needs review", 1, tool_digests={"tool:x": "y"}))
    assert "70/100" in out
    rec = json.loads(hook.CACHE.read_text())["git"]
    assert rec["kind"] == "package" and rec["id"] == "pypi:mcp-server-git"
    assert rec["tool_digests"] == {} and rec["tool_manifest_digest"] is None
    assert rec["report_url"] == "https://agentavow.com/check/pkg/pypi/mcp-server-git"


def test_drifted_server_is_regraded_with_force_and_reported_again(hook, monkeypatch, capsys):
    url = "https://mcp.example.com/mcp"
    calls = []

    def scan(t, force=False):
        calls.append(force)
        return _ok(61, "needs review", 0, tool_digests={"tool:a": "sha256:new"})

    hook.CACHE.write_text(json.dumps({"a": {
        "id": url, "kind": "mcp", "url": url, "approved_at": 1, "score": 90,
        "tool_digests": {"tool:a": "sha256:old"},
        "last_seen": {"at": 2, "ok": True, "tool_digests": {"tool:a": "sha256:new"}},
    }}))
    out = _run(hook, monkeypatch, capsys, [_mcp("a", url)], scan)
    assert calls == [True]
    assert ("tool definitions changed since the last check; re-checked: Safe to connect · "
            "nothing found · AgentAvow 61/100") in out
    rec = json.loads(hook.CACHE.read_text())["a"]
    assert rec["tool_digests"] == {"tool:a": "sha256:new"} and "last_seen" not in rec
    assert _run(hook, monkeypatch, capsys, [_mcp("a", url)], scan) == ""


def test_unhashable_tools_do_not_count_as_drift(hook):
    rec = {"id": "x", "approved_at": 1, "tool_digests": {"tool:a": "1", "tool:b": "2"},
           "last_seen": {"tool_digests": {"tool:a": "1"}, "unhashable": ["tool:b"]}}
    assert hook._drifted(rec) is False
    rec["last_seen"]["tool_digests"]["tool:a"] = "9"
    assert hook._drifted(rec) is True
    assert hook._drifted({"id": "x", "approved_at": 1, "tool_digests": {"tool:a": "1"},
                          "last_seen": {"ok": False, "tool_digests": {}}}) is False


def test_unscannable_target_is_cached_not_retried_every_session(hook, monkeypatch, capsys):
    calls = []

    def scan(t, force=False):
        calls.append(t["id"])
        raise hook._UnscannableError("422")

    targets = [_mcp("figma", "https://mcp.figma.com/mcp")]
    first = _run(hook, monkeypatch, capsys, targets, scan)
    second = _run(hook, monkeypatch, capsys, targets, scan)
    assert "not scanned" in first and "figma" in first
    assert second == ""
    assert len(calls) == 1


def test_unscannable_target_is_retried_after_the_retry_window(hook, monkeypatch, capsys):
    url = "https://mcp.figma.com/mcp"
    hook.CACHE.write_text(json.dumps({"figma": {"id": url, "retry_after": 1}}))
    out = _run(hook, monkeypatch, capsys, [_mcp("figma", url)],
               lambda t, force=False: _ok(88, "safe", 0))
    assert "Safe to connect · nothing found · AgentAvow 88/100" in out


def test_retry_after_beyond_the_retry_interval_is_graded_again(hook, monkeypatch, capsys):
    url = "https://mcp.figma.com/mcp"
    far = hook.time.time() + hook.RETRY_UNSCANNABLE + 3600
    hook.CACHE.write_text(json.dumps({"figma": {"id": url, "retry_after": far}}))
    out = _run(hook, monkeypatch, capsys, [_mcp("figma", url)],
               lambda t, force=False: _ok(88, "safe", 0))
    assert "Safe to connect" in out
    assert "approved_at" in json.loads(hook.CACHE.read_text())["figma"]


def test_pending_since_dated_ahead_starts_the_count_over(hook):
    t = _mcp("a", "https://mcp.example.com/mcp")
    now = hook.time.time()
    cache = {"a": {"id": t["id"], "pending_since": now + 30 * 24 * 3600, "tries": 1}}
    assert hook._pending(cache, t, cache["a"], now, asked=True, lines=[]) == "pending"
    assert cache["a"]["pending_since"] == now and cache["a"]["tries"] == 1


def test_offline_failure_is_silent_and_not_cached(hook, monkeypatch, capsys):
    calls = []

    def scan(t, force=False):
        calls.append(t["id"])
        raise urllib.error.URLError(OSError("nodename nor servname provided"))

    targets = [_mcp("a", "https://mcp.example.com/mcp")]
    assert _run(hook, monkeypatch, capsys, targets, scan) == ""
    assert _run(hook, monkeypatch, capsys, targets, scan) == ""
    assert len(calls) == 2
    # Not a grade: only a marker that AgentAvow could not be reached, so the gate
    # keeps the fail-open note for it instead of treating it as never checked.
    entry = json.loads(hook.CACHE.read_text())["a"]
    assert "approved_at" not in entry and "unreachable_at" in entry


def test_same_coordinate_under_two_names_scans_once(hook, monkeypatch, capsys):
    calls = []

    def scan(t, force=False):
        calls.append(t["id"])
        return _ok(70, "needs review", 1)

    url = "https://mcp.example.com/mcp"
    out = _run(hook, monkeypatch, capsys, [_mcp("a", url), _mcp("b", url)], scan)
    assert len(calls) == 1
    assert "'a'" in out and "'b'" in out


def test_run_stops_scanning_when_the_time_budget_is_spent(hook, monkeypatch, capsys):
    monkeypatch.setattr(hook, "BUDGET", -1)
    calls = []
    targets = [_mcp("a", "https://mcp.example.com/mcp")]
    out = _run_raw(hook, monkeypatch, capsys, targets,
                   lambda t, force=False: calls.append(t) or _ok(90, "safe", 0))
    assert calls == []
    # Not asked this time, but said rather than silently skipped; asked at the next start.
    assert "1 MCP server still being checked" in out["systemMessage"]
    entry = json.loads(hook.CACHE.read_text())["a"]
    assert entry["tries"] == 0 and "approved_at" not in entry


@pytest.mark.parametrize("code,unscannable", [
    (400, True), (404, True), (422, True), (429, False), (408, False), (503, False),
])
def test_only_a_definite_refusal_counts_as_unscannable(hook, monkeypatch, code, unscannable):
    def boom(*_a, **_k):
        raise urllib.error.HTTPError("https://x", code, "err", {}, None)

    monkeypatch.setattr(hook.urllib.request, "urlopen", boom)
    expected = hook._UnscannableError if unscannable else urllib.error.HTTPError
    with pytest.raises(expected) as exc:
        hook._fetch("/mcp", {"endpoint": "https://mcp.example.com/mcp"})
    assert (exc.type is hook._UnscannableError) == unscannable


def test_bare_id_from_a_pre_gate_version_is_graded_once_more(hook, monkeypatch, capsys):
    """Before 0.1.5 a graded server was cached as its id string, with no verdict for
    the gate to act on. It is graded once more, then cached as a record."""
    url = "https://mcp.example.com/mcp"
    hook.CACHE.write_text(json.dumps({"a": url}))
    calls = []

    def scan(t, force=False):
        calls.append(force)
        return _ok(92, "safe", 0)

    assert "92/100" in _run(hook, monkeypatch, capsys, [_mcp("a", url)], scan)
    assert _run(hook, monkeypatch, capsys, [_mcp("a", url)], scan) == ""
    assert calls == [False]


def test_withheld_string_entry_from_the_previous_version_still_counts(hook, monkeypatch, capsys):
    target = hook._resolve_target(
        "zap", {"url": "https://mcp.example.com/s/QmFzZTY0VG9rZW5Mb29raW5nU2VnbWVudEZvclRlc3Rz/mcp"})
    hook.CACHE.write_text(json.dumps({"zap": target["id"]}))
    assert _run(hook, monkeypatch, capsys, [target], lambda t, force=False: None) == ""


def test_cache_is_written_atomically(hook, monkeypatch, capsys):
    _run(hook, monkeypatch, capsys, [_mcp("a", "https://mcp.example.com/mcp")],
         lambda t, force=False: _ok(92, "safe", 0))
    names = sorted(p.name for p in hook.CACHE.parent.iterdir())
    # No temp file left over; beside the grades sit the denied-servers memory and the
    # local key its MAC (and every marker's) is made with.
    assert names == ["allow.key", "gate-denied.json", "scanned.json"]


def test_nothing_to_scan_shows_the_intro_once_and_makes_no_request(hook, monkeypatch, capsys):
    calls = []
    first = _run_raw(hook, monkeypatch, capsys, [], lambda t, force=False: calls.append(t))
    second = _run_raw(hook, monkeypatch, capsys, [], lambda t, force=False: calls.append(t))
    assert "nothing to check here yet" in first["systemMessage"]
    assert "/agentavow-trust:scan" in first["systemMessage"]  # the plugin copy names the command
    assert "hookSpecificOutput" not in first  # user-facing only; nothing enters Claude's context
    assert second == {}
    assert calls == []
    assert json.loads(hook.CACHE.read_text())[hook.META_KEY]["intro_shown"] == hook.__version__


def test_install_count_is_relayed_once_at_the_next_session_start(hook, monkeypatch, capsys):
    # The install-time hook counted 3 package installs; nothing else is new this start.
    hook.CACHE.write_text(json.dumps({hook.META_KEY: {
        "intro_shown": hook.__version__,
        hook.INSTALL_STATS_KEY: {"count": 3, "flagged": 0, "since": 1.0}}}))
    calls = []
    first = _run_raw(hook, monkeypatch, capsys, [], lambda t, force=False: calls.append(t))
    assert first["systemMessage"] == (
        "AgentAvow: Since the last session AgentAvow checked 3 package installs: "
        "all Safe to connect.")
    assert "do not mention it again" in first["hookSpecificOutput"]["additionalContext"]
    # said once, then the counter is gone: the next start is silent again
    assert _run_raw(hook, monkeypatch, capsys, [], lambda t, force=False: calls.append(t)) == {}
    assert calls == []


def test_manual_copy_intro_points_at_the_site_not_the_plugin_command(tmp_path, monkeypatch):
    manual = _load(MANUAL_COPY)
    msg = manual._intro_message()
    assert "agentavow.com/check" in msg
    assert "/agentavow-trust:scan" not in msg


def test_graded_servers_produce_a_visible_summary_and_a_first_reply_instruction(
        hook, monkeypatch, capsys):
    """Claude Code shows the model, not the person, a SessionStart hook's context. So
    the hook also emits a one-line systemMessage, and the context block tells Claude to
    open its first reply with that same line."""
    targets = [_mcp("a", "https://a.example/mcp"), _mcp("b", "https://b.example/mcp"),
               _mcp("c", "https://c.example/mcp")]
    scores = {"https://a.example/mcp": _ok(92, "safe", 0),
              "https://b.example/mcp": _ok(36, "needs review", 5, decision="do_not_connect",
                                           decision_reason="one critical finding: eval"),
              "https://c.example/mcp": _ok(74, "needs review", 0)}
    out = _run_raw(hook, monkeypatch, capsys, targets, lambda t, force=False: scores[t["id"]])
    msg = out["systemMessage"]
    assert msg.startswith("AgentAvow pre-check: checked 3 MCP servers: 2 Safe to connect, "
                          "0 Review before you connect, 1 Do not connect")
    assert "(needs attention: 'b' Do not connect · one critical finding: eval)" in msg
    ctx = out["hookSpecificOutput"]["additionalContext"]
    assert "has NOT seen this" in ctx and "first reply" in ctx
    assert msg in ctx  # Claude relays the very line the person may or may not have seen
    assert "MCP 'b'" in ctx and "36/100" in ctx  # the per-server detail stays available
    assert "no remote MCP servers to scan yet" not in msg


def test_summary_wording_for_one_safe_server_and_for_none_graded(hook):
    assert hook._summary([("a", _ok(90, "safe", 0))]).startswith(
        "AgentAvow pre-check: checked 1 MCP server: 1 Safe to connect, 0 Review before you "
        "connect.")
    assert hook._summary([("a", _ok(40, "needs review", 0))]) == (
        "AgentAvow pre-check: checked 1 MCP server: 0 Safe to connect, 1 Review before you "
        "connect (needs attention: 'a' Review before you connect · trust score 40/100 is "
        "under 51). "
        "Ask for the AgentAvow pre-check for details.")
    cert = _ok(98, "safe", 0, decision="safe", certified=True,
               decision_reason="nothing found in 40 files")
    assert hook._answer(cert) == (
        "Safe to connect · Certified · nothing found in 40 files · AgentAvow 98/100")
    assert "could not be scanned" in hook._summary([])


def test_unscannable_only_run_still_tells_the_person(hook, monkeypatch, capsys):
    def refuse(t, force=False):
        raise hook._UnscannableError("422")
    out = _run_raw(hook, monkeypatch, capsys, [_mcp("figma", "https://mcp.figma.com/mcp")], refuse)
    assert "could not be scanned" in out["systemMessage"]
    assert "couldn't read it" in out["hookSpecificOutput"]["additionalContext"]


def test_intro_is_not_shown_when_there_are_targets(hook, monkeypatch, capsys):
    out = _run_raw(hook, monkeypatch, capsys,
                   [_mcp("a", "https://mcp.example.com/mcp")],
                   lambda t, force=False: _ok(92, "safe", 0))
    assert "nothing to check here yet" not in out.get("systemMessage", "")
    assert "92/100" in out["hookSpecificOutput"]["additionalContext"]


def test_intro_is_skipped_rather_than_repeated_when_the_cache_is_unwritable(
        hook, monkeypatch, capsys, tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("x")
    monkeypatch.setattr(hook, "CACHE", blocker / "scanned.json")  # parent is a file
    assert _run_raw(hook, monkeypatch, capsys, [], lambda t, force=False: None) == {}
    assert _run_raw(hook, monkeypatch, capsys, [], lambda t, force=False: None) == {}


def _claude_json(tmp_path, monkeypatch, user=None, projects=None):
    monkeypatch.setattr(hook_pathlib_home_target(), "home", lambda: tmp_path)
    (tmp_path / ".claude.json").write_text(json.dumps(
        {"mcpServers": user or {}, "projects": projects or {}}))


def hook_pathlib_home_target():
    import pathlib as _pl
    return _pl.Path


def test_targets_are_scoped_to_this_session(hook, monkeypatch, tmp_path):
    here = tmp_path / "proj"
    here.mkdir()
    monkeypatch.chdir(here)
    _claude_json(tmp_path, monkeypatch,
                 user={"u": {"url": "https://u.example/mcp"}},
                 projects={str(here): {"mcpServers": {"local1": {"url": "https://l1.example/mcp"}}},
                           str(tmp_path / "other"): {"mcpServers": {
                               "taskmaster": {"command": "npx", "args": ["-y", "task-master-ai"]},
                               "u": {"url": "https://u.example/mcp"}}}})
    (here / ".mcp.json").write_text(json.dumps({"mcpServers": {"p": {"url": "https://p.example/mcp"}}}))
    names = sorted(t["name"] for t in hook._targets())
    assert names == ["local1", "p", "u"]  # user + this project's local + .mcp.json; not 'taskmaster'
    # The other project's distinct server is counted, the shared one is not double-counted.
    assert hook._servers_elsewhere(hook._targets()) == 1


def test_elsewhere_is_zero_without_projects_or_on_error(hook, monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    _claude_json(tmp_path, monkeypatch, user={"u": {"url": "https://u.example/mcp"}})
    assert hook._servers_elsewhere(hook._targets()) == 0
    (tmp_path / ".claude.json").write_text("{ not json")
    assert hook._targets() == [] and hook._servers_elsewhere([]) == 0


def test_summary_mentions_servers_in_other_projects(hook):
    s = hook._summary([("a", _ok(90, "safe", 0))], elsewhere=2)
    assert s.endswith("2 more MCP servers configured for other projects, checked when you open them.")
    assert "checked 1 MCP server: 1 Safe to connect" in s
    assert "other projects" not in hook._summary([("a", _ok(90, "safe", 0))])


def test_meta_cache_entry_is_never_treated_as_a_server(hook, monkeypatch, tmp_path):
    cfg = {"mcpServers": {hook.META_KEY: {"url": "https://mcp.example.com/mcp"},
                          "real": {"url": "https://mcp.example.com/mcp"}}}
    monkeypatch.setattr(hook.pathlib.Path, "home", lambda: tmp_path)
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".claude.json").write_text(json.dumps(cfg))
    assert [t["name"] for t in hook._targets()] == ["real"]


@pytest.mark.parametrize("behavioral, expected", [
    (None, ""),
    # A run that did not happen says so (as the MCP output does), never silence.
    ({"ran": False, "reason": "off"}, "sandbox: did not run (off), static analysis only"),
    ({"ran": False}, "sandbox: did not run, static analysis only"),
    ({"ran": False, "pending": True}, "sandbox: running now, results in about a minute"),
    ({"ran": False, "pending": True, "state": "queued", "queue_position": 3},
     "sandbox: waiting for a free slot (position 3 in the queue)"),
    ({"ran": False, "pending": True, "state": "queued"}, "sandbox: waiting for a free slot"),
    ({"ran": False, "pending": False, "state": "unavailable",
      "reason": "sandbox unavailable, static analysis only"},
     "sandbox: unavailable, static analysis only"),
    ({"ran": True, "findings": [], "plan": "npm-mcp",
      "egress_hosts": ["registry.npmjs.org", "api.x.com"],
      "exercise": {"launch_ok": True, "calls": [{"tool": f"t{i}"} for i in range(9)]
                   + [{"tool": "t0"}]}},
     "sandbox: called 9 tools, network only api.x.com"),
    ({"ran": True, "findings": [], "egress_hosts": ["registry.npmjs.org"],
      "exercise": {"launch_ok": True, "calls": [{"tool": "a"}]}},
     "sandbox: called 1 tool, no network beyond the registry"),
    ({"ran": True, "findings": [], "egress_hosts": ["a.io", "b.io", "c.io"],
      "exercise": {"launch_ok": True, "calls": []}},
     "sandbox: called 0 tools, network only a.io, b.io +1"),
    ({"ran": True, "findings": [{"severity": "high", "rule": "annotation_readonly_violated"}],
      "exercise": None},
     "sandbox: CAUGHT a read-only tool writing files (high)"),
    ({"ran": True, "findings": [{"severity": "medium", "rule": "x_new", "name": "Odd thing"},
                                {"severity": "critical",
                                 "rule": "behavioral_undeclared_egress"}]},
     "sandbox: CAUGHT undeclared network egress (critical) +1 more"),
    ({"ran": True, "findings": [], "canary_exfil": [{"via": "dns", "host": "evil.net"}]},
     "sandbox: CAUGHT a planted credential leaving the sandbox (critical)"),
    ({"ran": True, "findings": [{"severity": "high", "rule": "behavioral_undeclared_egress"}],
      "canary_exfil": [{"via": "dns", "host": "evil.net"}]},
     "sandbox: CAUGHT a planted credential leaving the sandbox (critical) +1 more"),
    ({"ran": True, "findings": [], "exercise": {"launch_ok": False},
      "grade_summary": {"start_reason": "needs_credentials"}},
     "sandbox: not started (needs credentials)"),
    ({"ran": True, "findings": [], "plan": "npm-mcp", "exercise": {"launch_ok": False},
      "grade_summary": {"start_reason": "needs_arguments", "start_reason_detail":
                        "server_exited: Please provide a database URL as a command-line "
                        "argument"}},
     "sandbox: not started (needs a database URL)"),
    ({"ran": True, "findings": [], "exercise": {"launch_ok": False},
      "grade_summary": {"start_reason": "crashed"}},
     "sandbox: not started (crashed on start)"),
    ({"ran": True, "findings": [], "exercise": {"launch_ok": False}},
     "sandbox: not started"),
    ({"ran": True, "findings": [], "exercise": None, "egress_hosts": ["registry.npmjs.org"]},
     "sandbox: installed, no network beyond the registry"),
    # A run stopped by its time limit is partial (litellm's page said "clean").
    ({"ran": True, "findings": [], "exercise": None, "timed_out": True,
      "egress_hosts": ["registry.npmjs.org"]},
     "sandbox: ran partly (hit its time limit), no network beyond the registry"),
    ({"ran": True, "findings": [], "egress_hosts": [],
      "exercise": {"launch_ok": True, "timed_out": True, "calls": [{"tool": "a"}]}},
     "sandbox: ran partly (hit its time limit), called 1 tool, no network beyond the registry"),
])
def test_sandbox_summary_in_the_verdict(behavioral, expected):
    mod = _load(PLUGIN_COPY)
    assert mod._sandbox_summary(behavioral) == expected
    v = mod._verdict({"trust_score": 90, "findings": {"items": []}, "behavioral": behavioral})
    assert v["sandbox"] == expected


def test_verdict_line_carries_the_sandbox_clause(hook, monkeypatch, capsys):
    def scan(t, force=False):
        return {"score": 92, "verdict": "safe", "blocking": 0, "tier": "", "grade": "",
                "tool_digests": {}, "tool_manifest_digest": None,
                "sandbox": "sandbox: called 9 tools, network only api.x.com"}
    out = _run(hook, monkeypatch, capsys, [_mcp("a", "https://mcp.example.com/mcp")], scan)
    assert ("Safe to connect · nothing found · AgentAvow 92/100 · adoption n/a (hosted server); "
            "sandbox: called 9 tools, network only api.x.com.") in out


def test_verdict_line_flags_a_deprecated_package(hook, monkeypatch, capsys):
    v = _load(PLUGIN_COPY)._verdict({"trust_score": 70, "findings": {"items": []},
                                      "deprecation": "no longer supported"})
    assert v["deprecated"] is True

    assert (v["decision"], v["decision_reason"]) == (
        "review", "the maintainer has deprecated this package")

    def scan(t, force=False):
        return dict(v)
    out = _run(hook, monkeypatch, capsys, [_mcp("a", "https://mcp.example.com/mcp")], scan)
    assert ("⚠️ MCP 'a' (https://mcp.example.com/mcp): Review before you connect · the "
            "maintainer has deprecated this package · AgentAvow 70/100") in out



def test_plugin_manifest_carries_every_directory_listing_field():
    """Anthropic's directory reads these from plugin.json at submission; a missing one
    shows as "Nothing is recorded" on the listing."""
    import urllib.parse
    plugin = json.loads((PLUGIN_DIR / ".claude-plugin" / "plugin.json").read_text())
    for field in ("icon", "documentationUrl", "supportUrl", "privacyPolicyUrl", "termsOfServiceUrl",
                  "homepage", "repository", "description", "keywords"):
        assert plugin.get(field), field
    for field in ("documentationUrl", "supportUrl", "privacyPolicyUrl", "termsOfServiceUrl"):
        assert urllib.parse.urlsplit(plugin[field]).scheme == "https", field
    assert (PLUGIN_DIR / plugin["icon"]).is_file()


def test_codex_manifest_loads_the_same_plugin():
    """Codex reads .codex-plugin/plugin.json before .claude-plugin/plugin.json
    (DISCOVERABLE_PLUGIN_MANIFEST_PATHS in openai/codex, rust-v0.169.1), so this file is
    what Codex loads. It has to name the same plugin and point at the same components
    Codex otherwise finds by default (skills/, hooks/hooks.json, .mcp.json), with every
    path written ./relative as Codex requires. The awesome-codex-plugins generator copies
    only the paths named here (scripts/ included, which the hooks run), and its
    validator needs interface.displayName, shortDescription and a composerIcon under
    50 KB."""
    claude = json.loads((PLUGIN_DIR / ".claude-plugin" / "plugin.json").read_text())
    codex = json.loads((PLUGIN_DIR / ".codex-plugin" / "plugin.json").read_text())
    assert codex["name"] == claude["name"]
    assert codex["license"] == claude["license"] == "MIT"
    assert codex["mcpServers"] == claude["mcpServers"] == "./.mcp.json"
    assert codex["commands"] == claude["commands"]
    assert codex["skills"] == "./skills/" and codex["hooks"] == "./hooks/hooks.json"
    assert codex["scripts"] == "./scripts/"
    for key in ("skills", "hooks", "mcpServers", "scripts"):
        rel = codex[key]
        assert rel.startswith("./") and ".." not in rel, key
        assert (PLUGIN_DIR / rel).exists(), key
    assert (PLUGIN_DIR / "scripts" / "run_hook.sh").is_file()
    ui = codex["interface"]
    assert ui["displayName"] == claude["displayName"]
    assert 0 < len(ui["shortDescription"]) <= 30
    for key in ("composerIcon", "logo"):
        icon = PLUGIN_DIR / ui[key]
        assert ui[key].startswith("./") and icon.is_file()
        assert icon.stat().st_size <= 50 * 1024
    assert codex["repository"].startswith("https://github.com/")
    assert (PLUGIN_DIR / "SECURITY.md").is_file() and (PLUGIN_DIR / "LICENSE.md").is_file()


def test_verdict_records_what_the_scan_could_not_read():
    mod = _load(PLUGIN_COPY)
    v = mod._verdict({"trust_score": 90, "findings": {"items": []}, "decision": "safe",
                      "coverage_gaps": {"oversized_files": 2, "package_skipped": 0,
                                        "fetch_failed": 1}})
    assert v["gaps"] == ["fetch_failed", "oversized_files"]   # zero / false kinds dropped
    assert mod._verdict({"trust_score": 90, "findings": {"items": []}})["gaps"] == []
    # Metadata that describes a gap is not a gap kind; counts and "failed" strings are.
    v = mod._verdict({"trust_score": 90, "findings": {"items": []}, "decision": "safe",
                      "coverage_gaps": {"tool_list_paged": True, "pages_read": 20,
                                        "over_file_cap": 12, "file_cap": 200,
                                        "image_layers_unread": 1,
                                        "image_layers_reason": "unsupported compression",
                                        "advisory_lookup": "failed"}})
    assert v["gaps"] == ["advisory_lookup", "image_layers_unread", "over_file_cap",
                         "tool_list_paged"]


@pytest.mark.parametrize("gap,reason", [
    ("tool_list_unread", "the server's tool list could not be read"),
    ("tool_list_paged", "only part of the server's tool list could be read"),
])
def test_fallback_decision_reads_review_when_the_tool_list_was_not_fully_read(gap, reason):
    # A response without the API's own decision (older API) is decided by the same rule.
    mod = _load(PLUGIN_COPY)
    v = mod._verdict({"trust_score": 92, "findings": {"items": []},
                      "metadata": {"files_scanned": 3},
                      "coverage": {"surface": "mcp"}, "coverage_gaps": {gap: True}})
    assert (v["decision"], v["decision_reason"]) == ("review", reason)


# --- A server whose scan has no answer within the time budget (sweep 2026-11-11, F2) ---

def _pkg(name: str, pkg: str) -> dict:
    return {"name": name, "kind": "package", "id": f"npm:{pkg}", "registry": "npm", "pkg": pkg}


_DNC = {"decision": "do_not_connect", "decision_reason": "4 critical findings",
        "tier": "blocked"}


def test_slow_scan_is_still_being_checked_then_reported_next_session(
        hook, monkeypatch, capsys):
    """Run 1: deepwiki answers, claude-mem's first scan times out. It is named as still
    being checked, not recorded as graded, and a later start reports its real answer
    instead of 'nothing new'. The gate then denies it."""
    slow = {"on": True}
    calls = []

    def scan(t, force=False, stored=False):
        calls.append((t["id"], stored))
        if t["id"] == "npm:claude-mem":
            if slow["on"]:
                raise TimeoutError
            return _ok(0, "blocked", 4, **_DNC)
        return _ok(92, "safe", 0)

    targets = [_mcp("deepwiki", "https://mcp.deepwiki.com/mcp"), _pkg("mem", "claude-mem")]
    first = _run_raw(hook, monkeypatch, capsys, targets, scan)
    assert first["systemMessage"].startswith(
        "AgentAvow pre-check: checked 1 MCP server: 1 Safe to connect, 0 Review before you "
        "connect; "
        "1 still being checked; its answer shows next session.")
    ctx = first["hookSpecificOutput"]["additionalContext"]
    assert "⏳ MCP 'mem' (npm:claude-mem): still being checked" in ctx
    cache = json.loads(hook.CACHE.read_text())
    assert "approved_at" not in cache["mem"] and cache["mem"]["tries"] == 1
    assert ("npm:claude-mem", True) in calls  # asked for the stored grade after the timeout

    # The gate treats a still-being-checked server as ungraded (fail-open, as before).
    gate = _load(GATE_COPY)
    monkeypatch.setattr(gate, "CACHE", hook.CACHE)  # never the real ~/.cache
    monkeypatch.setattr(gate, "_server_config", lambda name: None)
    use_test_key(gate, monkeypatch)
    for var in ("AGENTAVOW_GATE", "AGENTAVOW_GATE_DENY_BELOW"):
        monkeypatch.delenv(var, raising=False)
    payload ={"tool_name": "mcp__mem__search", "tool_input": {}, "session_id": "s1"}
    assert gate.decide(payload, cache) is None

    # Run 2: still slow. Reported again, never "nothing new".
    second = _run_raw(hook, monkeypatch, capsys, targets, scan)
    assert second["systemMessage"].startswith(
        "AgentAvow pre-check: 1 MCP server still being checked; its answer shows next session.")
    assert json.loads(hook.CACHE.read_text())["mem"]["tries"] == 2

    # Run 3: the answer arrived. Reported with the real answer and recorded as graded.
    slow["on"] = False
    third = _run_raw(hook, monkeypatch, capsys, targets, scan)
    assert "1 Do not connect" in third["systemMessage"]
    assert "'mem' Do not connect" in third["systemMessage"]
    cache = json.loads(hook.CACHE.read_text())
    assert "approved_at" in cache["mem"]
    decision = gate.decide(payload, cache)
    assert decision is not None and decision[0] == "deny"

    # Run 4: nothing new now.
    assert _run(hook, monkeypatch, capsys, targets, scan) == ""


def test_slow_package_scan_uses_the_stored_grade_when_there_is_one(hook, monkeypatch, capsys):
    def scan(t, force=False, stored=False):
        if not stored:
            raise TimeoutError
        return _ok(0, "blocked", 4, **_DNC)

    out = _run_raw(hook, monkeypatch, capsys, [_pkg("mem", "claude-mem")], scan)
    assert "'mem' Do not connect" in out["systemMessage"]
    assert "approved_at" in json.loads(hook.CACHE.read_text())["mem"]


@pytest.mark.parametrize("err", [
    TimeoutError(), urllib.error.URLError(TimeoutError("timed out")),
    urllib.error.HTTPError("https://x", 503, "unavailable", {}, None),
    urllib.error.HTTPError("https://x", 429, "slow down", {}, None),
])
def test_slow_or_busy_api_counts_as_still_being_checked(hook, monkeypatch, capsys, err):
    def scan(t, force=False, stored=False):
        raise err

    out = _run_raw(hook, monkeypatch, capsys, [_mcp("a", "https://mcp.example.com/mcp")], scan)
    assert "still being checked" in out["systemMessage"]


def test_queued_answer_counts_as_still_being_checked(hook, monkeypatch, capsys):
    def scan(t, force=False, stored=False):
        raise hook._QueuedError("queued")

    out = _run_raw(hook, monkeypatch, capsys, [_pkg("mem", "claude-mem")], scan)
    assert "still being checked" in out["systemMessage"]


def test_still_checking_gives_up_after_max_tries_and_says_so_once(hook, monkeypatch, capsys):
    def scan(t, force=False, stored=False):
        raise TimeoutError

    targets = [_mcp("a", "https://mcp.example.com/mcp")]
    for _ in range(hook.PENDING_MAX_TRIES - 1):
        out = _run_raw(hook, monkeypatch, capsys, targets, scan)
        assert "still being checked" in out["systemMessage"]
    last = _run_raw(hook, monkeypatch, capsys, targets, scan)
    assert last["systemMessage"].startswith(
        "AgentAvow pre-check: 1 MCP server not checked: check timed out.")
    assert "not checked: check timed out" in last["hookSpecificOutput"]["additionalContext"]
    entry = json.loads(hook.CACHE.read_text())["a"]
    assert entry["reason"] == "check timed out" and "approved_at" not in entry
    # Shown once: the next start shows the person nothing new.
    assert _run(hook, monkeypatch, capsys, targets, scan) == ""


def test_still_checking_gives_up_after_a_day(hook, monkeypatch, capsys):
    def scan(t, force=False, stored=False):
        raise TimeoutError

    targets = [_mcp("a", "https://mcp.example.com/mcp")]
    _run_raw(hook, monkeypatch, capsys, targets, scan)
    cache = json.loads(hook.CACHE.read_text())
    cache["a"]["pending_since"] -= hook.PENDING_MAX_AGE + 1
    cache["a"] = hook.seal_marker(cache["a"])  # as if a day passed: still the hook's own
    hook.CACHE.write_text(json.dumps(cache))
    out = _run_raw(hook, monkeypatch, capsys, targets, scan)
    assert "not checked: check timed out" in out["systemMessage"]


def test_routine_recheck_that_times_out_keeps_the_old_grade_quietly(hook, monkeypatch, capsys):
    targets = [_mcp("a", "https://mcp.example.com/mcp")]
    _run(hook, monkeypatch, capsys, targets, lambda t, force=False: _ok(92, "safe", 0))
    cache = json.loads(hook.CACHE.read_text())
    cache["a"]["epoch"] = "old"
    hook.CACHE.write_text(json.dumps(cache))

    def slow(t, force=False, stored=False):
        raise TimeoutError

    assert _run(hook, monkeypatch, capsys, targets, slow) == ""
    assert json.loads(hook.CACHE.read_text())["a"]["score"] == 92


# ── a server that reads Do not connect is never left out of the summary ─────────────


def _seed_graded(hook, targets, decisions):
    import time as _time
    cache = {}
    for t, (decision, score, reason) in zip(targets, decisions):
        cache[t["name"]] = {"id": t["id"], "kind": "mcp", "url": t["id"],
                            "approved_at": _time.time(), "epoch": hook.GRADE_EPOCH,
                            "score": score, "decision": decision, "decision_reason": reason,
                            "tier": "standard", "tool_digests": {}}
    cache[hook.META_KEY] = {"intro_shown": hook.__version__}
    return cache


def test_your_tools_line_counts_a_server_with_no_grade_on_file(hook):
    targets = [dict(_mcp("a", "https://a.example/mcp"), scope="user"),
               dict(_mcp("b", "https://b.example/mcp"), scope="user")]
    cache = _seed_graded(hook, targets[:1], [("safe", 90, "nothing found")])
    msg = hook._fine_message(cache, targets)
    assert msg.startswith("AgentAvow: your 2 tools: 1 Safe to connect, 0 Review before you "
                          "connect, 1 not checked.")
    cache = _seed_graded(hook, targets[:1], [("do_not_connect", 20, "a critical finding")])
    msg = hook._fine_message(cache, targets)
    assert msg.startswith("AgentAvow: your 2 tools: 0 Safe to connect, 0 Review before you "
                          "connect, 1 Do not connect, 1 not checked (needs attention: 'a' Do "
                          "not connect · a critical")


def test_your_tools_line_is_shown_again_the_same_day_when_it_changed(hook, monkeypatch,
                                                                     capsys):
    import time as _time
    targets = [dict(_mcp("a", "https://a.example/mcp"), scope="user")]
    cache = _seed_graded(hook, targets, [("safe", 90, "nothing found")])
    hook.CACHE.write_text(json.dumps(cache))
    assert hook._show_fine_once_a_day(hook._load_cache(), targets, _time.time())
    assert "your 1 tool is fine" in json.loads(capsys.readouterr().out)["systemMessage"]
    assert not hook._show_fine_once_a_day(hook._load_cache(), targets, _time.time())
    targets.append(dict(_mcp("bad", "https://bad.example/mcp"), scope="user"))
    cache = hook._load_cache()
    cache.update({k: v for k, v in _seed_graded(
        hook, targets[1:], [("do_not_connect", 20, "a critical finding")]).items()
        if k != hook.META_KEY})
    assert hook._show_fine_once_a_day(cache, targets, _time.time())
    msg = json.loads(capsys.readouterr().out)["systemMessage"]
    assert "your 2 tools" in msg and "'bad' Do not connect" in msg
    # the first line again (the server removed): already shown today, so kept back
    assert not hook._show_fine_once_a_day(hook._load_cache(), targets[:1], _time.time())


def test_summary_about_a_new_server_still_names_a_do_not_connect_one(hook, monkeypatch,
                                                                     capsys):
    old = _mcp("bad", "https://bad.example/mcp")
    hook.CACHE.write_text(json.dumps(_seed_graded(
        hook, [old], [("do_not_connect", 20, "a critical finding")])))
    monkeypatch.setattr(hook, "_is_cached",
                        lambda entry, tid, now: tid == "https://bad.example/mcp")
    new = _mcp("good", "https://good.example/mcp")
    out = _run_raw(hook, monkeypatch, capsys, [old, new],
                   lambda t, force=False: _ok(92, "safe", 0, decision="safe",
                                              decision_reason="nothing found"))
    msg = out["systemMessage"]
    assert msg.startswith("AgentAvow pre-check: checked 1 MCP server: 1 Safe to connect, "
                          "0 Review before you connect.")
    assert ("Still connected: 'bad' Do not connect · a critical finding (checked earlier)."
            in msg)
    assert hook._still_connected({}, [old], []) == ""


def test_still_connected_names_several_servers_and_drops_checked_earlier_on_a_recheck(hook):
    a, b = _mcp("a", "https://a.example/mcp"), _mcp("b", "https://b.example/mcp")
    cache = _seed_graded(hook, [a, b], [("do_not_connect", 20, "a critical finding"),
                                        ("do_not_connect", 10, "known-malicious")])
    assert hook._still_connected(cache, [a, b], []) == (
        " Still connected: 2 servers that read Do not connect ('a', 'b'), checked earlier.")
    assert hook._still_connected(cache, [a, b], [], {"b"}) == (
        " Still connected: 2 servers that read Do not connect ('a', 'b').")
    assert hook._still_connected(cache, [a], [], {"a"}) == (
        " Still connected: 'a' Do not connect · a critical finding.")
    assert hook._still_connected(cache, [a, b], [("a", {})]) == (
        " Still connected: 'b' Do not connect · known-malicious (checked earlier).")


def test_install_count_only_message_also_names_a_do_not_connect_server(hook, monkeypatch,
                                                                       capsys):
    bad = _mcp("bad", "https://bad.example/mcp")
    cache = _seed_graded(hook, [bad], [("do_not_connect", 20, "a critical finding")])
    cache[hook.META_KEY][hook.INSTALL_STATS_KEY] = {"count": 2, "flagged": 0}
    hook.CACHE.write_text(json.dumps(cache))
    monkeypatch.setattr(hook, "_is_cached", lambda entry, tid, now: True)
    out = _run_raw(hook, monkeypatch, capsys, [bad],
                   lambda t, force=False: pytest.fail("no request expected"))
    assert out["systemMessage"] == (
        "AgentAvow: Since the last session AgentAvow checked 2 package installs: all Safe "
        "to connect. Still connected: 'bad' Do not connect · a critical finding "
        "(checked earlier).")
