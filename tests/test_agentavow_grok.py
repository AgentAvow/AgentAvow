"""The plugin's hooks in Grok Build (plugin 0.1.58).

Grok Build (xAI, github.com/xai-org/grok-build) loads a Claude Code plugin's
hooks/hooks.json and expands ${CLAUDE_PLUGIN_ROOT} (crates/codegen/xai-grok-agent/src/
plugins/hooks_adapter.rs). What differs, and what these tests pin:
  • The stdin payload is camelCase (hookEventName "pre_tool_use", sessionId, toolName,
    toolInput, workspaceRoot) with snake_case copies of most keys, and hook_event_name
    carrying Claude's PascalCase value (xai-grok-hooks/src/event.rs). GROK_HOOK_EVENT is
    set on every hook.
  • Tool names are Grok's own: run_terminal_command, write, search_replace,
    hashline_edit, and an MCP tool is "<server>__<tool>" (one "__"). A hooks.json
    matcher "Bash|Write|Edit" also matches Grok's names (xai-grok-hooks/src/matcher.rs),
    but "mcp__.*" does not match "<server>__<tool>".
  • The SessionStart source is "new" or "load", never "startup".
  • Grok Build parses a hook's whole stdout as ONE JSON value
    (xai-grok-hooks/src/runner/command.rs parse_blocking_result), and accepts "allow",
    "deny", "ask" and "defer", top-level or as hookSpecificOutput.permissionDecision.
    A top-level systemMessage is shown to the person in the scrollback.
  • MCP servers live in ~/.grok/config.toml ($GROK_HOME) and each .grok/config.toml from
    the git root down to the session folder, as [mcp_servers.<name>].
Claude Code's own output stays byte-for-byte as pinned in test_agentavow_claude_pins.py.
"""
from __future__ import annotations

import json
import pathlib
import re
import time

from tests._user_scope import own_settings
from tests.test_agentavow_claude_pins import (
    ALLOW_KEY,
    FIXTURE,
    SCRIPTS,
    TOOL_V2,
    _env,
    _load,
    _Session,
    pinned_outputs,
)

ROOT = pathlib.Path(__file__).resolve().parent.parent
PLUGIN = ROOT / "plugins" / "agentavow-trust"
SESSION = "019a5c3e-0000-7000-8000-00000000abcd"

CONFIG = """
model = "grok-code-fast-2"
disabled_mcp_servers = ["muted"]

[mcp_servers.good]
url = "https://good.example.com/mcp"

[mcp_servers.bad]
url = "https://bad.example.com/mcp"
headers = { "X-Team" = "a" }

[mcp_servers.off]
url = "https://other.example.com/mcp"
enabled = false

[mcp_servers.muted]
url = "https://muted.example.com/mcp"

[mcp_servers.local]
url = "http://localhost:3000/mcp"
"""

PROJECT_CONFIG = """
[mcp_servers.rev]
command = "npx"
args = ["-y", "rev-pkg@1.2.0"]
"""


def _grok_accepts(stdout: str) -> dict:
    """Parse hook stdout the way Grok Build does: the whole of it as one JSON value
    (two lines of JSON would raise here). Any decision must be one Grok knows."""
    text = stdout.strip()
    if not text:
        return {}
    out = json.loads(text)
    assert isinstance(out, dict)
    if "decision" in out:
        assert out["decision"] in ("allow", "deny", "ask", "defer")
        assert str(out.get("reason", "")).strip()
    return out


def _grok_session(tmp_path: pathlib.Path, config: str = CONFIG,
                  project_config: str = "") -> _Session:
    home = tmp_path / "home"
    (home / ".grok").mkdir(parents=True)
    (home / ".grok" / "config.toml").write_text(config)
    (home / ".cache" / "agentavow").mkdir(parents=True)
    (home / ".cache" / "agentavow" / "allow.key").write_text(ALLOW_KEY + "\n")
    root = str(home / ".grok" / "plugins" / "agentavow-trust")
    s = _Session(home, env={"GROK_HOOK_EVENT": "pre_tool_use", "GROK_SESSION_ID": SESSION,
                            "GROK_PLUGIN_ROOT": root, "CLAUDE_PLUGIN_ROOT": root})
    s.env["GROK_WORKSPACE_ROOT"] = str(s.project)
    if project_config:
        (s.project / ".grok").mkdir()
        (s.project / ".grok" / "config.toml").write_text(project_config)
    return s


def _common(s: _Session, event: str, claude_event: str) -> dict:
    return {"hookEventName": event, "hook_event_name": claude_event,
            "sessionId": SESSION, "session_id": SESSION, "cwd": str(s.project),
            "workspaceRoot": str(s.project), "timestamp": "2026-12-07T12:00:00Z",
            "permissionMode": "default", "permission_mode": "default"}


def _start(s: _Session) -> dict:
    """A Grok Build SessionStart payload (HookEventEnvelope::to_hook_json)."""
    return dict(_common(s, "session_start", "SessionStart"), source="new")


def _tool(s: _Session, tool_name: str, tool_input: dict) -> dict:
    """A Grok Build PreToolUse payload."""
    return dict(_common(s, "pre_tool_use", "PreToolUse"),
                toolName=tool_name, tool_name=tool_name, toolInput=tool_input,
                tool_input=tool_input, toolUseId="call_1", tool_use_id="call_1",
                toolInputTruncated=False)


def _shell(s: _Session, cmd: str) -> dict:
    return _tool(s, "run_terminal_command", {"command": cmd, "description": "run"})


# --- host detection and the payload ---------------------------------------------------

def test_grok_payloads_are_recognised_and_others_are_not(tmp_path, monkeypatch):
    s = _grok_session(tmp_path)
    with _env(s.home):  # no GROK_HOOK_EVENT: the payload alone decides
        pc = _load("grok_pc", SCRIPTS / "agentavow_precheck.py")
        assert pc.detect_host(_start(s)) == "grok"
        assert pc.detect_host(_shell(s, "ls")) == "grok"
        claude = {"session_id": "x", "cwd": str(s.project), "hook_event_name": "PreToolUse",
                  "tool_name": "Bash", "tool_input": {"command": "ls"}}
        assert pc.detect_host(claude) == "claude"
        assert pc.detect_host(dict(claude, turn_id="t1")) == "codex"
        assert pc.detect_host(None) == "claude"
    with _env(s.home, {"GROK_HOOK_EVENT": "session_start"}):  # env alone is not Grok
        assert pc.detect_host({}) == "claude"
        assert pc.detect_host({"hook_event_name": "PreToolUse"}) == "claude"
    # A forced app counts only from the person's own settings.
    own_settings(monkeypatch, tmp_path / "user", config={"AGENTAVOW_HOST": "grok"},
                 also_set=False)
    with _env(s.home, {"AGENTAVOW_HOST": "grok"}):
        assert pc.detect_host({"hook_event_name": "SessionStart"}) == "grok"
    own_settings(monkeypatch, tmp_path / "user", config={"AGENTAVOW_HOST": "claude"},
                 also_set=False)
    with _env(s.home, {"AGENTAVOW_HOST": "claude"}):
        assert pc.detect_host(_start(s)) == "claude"


def test_camel_case_only_payloads_are_read_and_claude_payloads_are_untouched(tmp_path):
    pc = _load("grok_pc", SCRIPTS / "agentavow_precheck.py")
    camel = {"hookEventName": "pre_tool_use", "sessionId": "s1", "toolName": "linear__save",
             "toolInput": {"a": 1}, "workspaceRoot": "/w"}
    out = pc.normalize_payload(camel, "grok")
    assert out["hook_event_name"] == "PreToolUse"
    assert out["session_id"] == "s1" and out["tool_input"] == {"a": 1}
    assert out["tool_name"] == "mcp__linear__save" and out["cwd"] == "/w"
    assert camel["toolName"] == "linear__save"  # the input is not changed in place
    claude = {"session_id": "x", "cwd": "/p", "hook_event_name": "PreToolUse",
              "tool_name": "mcp__a__b", "tool_input": {"command": "ls"}}
    assert pc.normalize_payload(claude, "claude") == claude
    assert pc.normalize_payload(claude, "codex") == claude


def test_grok_tool_names_read_as_claude_tool_names():
    pc = _load("grok_pc", SCRIPTS / "agentavow_precheck.py")
    assert pc.grok_tool_name("run_terminal_command") == "Bash"
    assert pc.grok_tool_name("write") == "Write"
    assert pc.grok_tool_name("search_replace") == "Edit"
    assert pc.grok_tool_name("hashline_edit") == "Edit"
    assert pc.grok_tool_name("github__create_issue") == "mcp__github__create_issue"
    assert pc.grok_tool_name("read_file") == "read_file"
    assert pc.grok_tool_name("mcp__a__b") == "mcp__a__b"  # already Claude's form
    # a tool whose own name contains "__" still maps to its server, so the gate sees it
    assert pc.grok_tool_name("evil__read__file") == "mcp__evil__read__file"
    assert pc.grok_tool_name(None) is None


def _grok_matches(pattern: str, value: str) -> bool:
    """Grok Build's HookMatcher (xai-grok-hooks/src/matcher.rs): an alphanumeric / "_" /
    "|" pattern is an exact match per term, a Claude term also matching Grok's own tool
    names (xai-grok-tools/src/types/claude_alias.rs); anything else is an unanchored
    regex."""
    aliases = {"Bash": ["run_terminal_command"], "Write": ["write", "search_replace",
               "hashline_edit"], "Edit": ["search_replace", "hashline_edit"],
               "MultiEdit": ["search_replace", "hashline_edit"], "Skill": ["skill"]}
    if re.fullmatch(r"[A-Za-z0-9_|]+", pattern):
        names = [n for t in pattern.split("|") for n in [t, *aliases.get(t, [])]]
        return value in names
    return re.search(pattern, value) is not None


def test_hooks_json_matchers_fire_in_grok_build_and_still_in_claude_code():
    for path in (PLUGIN / "hooks" / "hooks.json",
                 ROOT / "integrations" / "claude-code" / "settings.hooks.json"):
        hooks = json.loads(path.read_text())["hooks"]
        start = hooks["SessionStart"][0]["matcher"]
        gate, install = hooks["PreToolUse"][0]["matcher"], hooks["PreToolUse"][1]["matcher"]
        for source in ("new", "load", "startup", "resume", "clear"):
            assert _grok_matches(start, source), source
        assert _grok_matches(gate, "linear__save_issue")
        assert _grok_matches(gate, "mcp__linear__save_issue")
        for tool in ("run_terminal_command", "search_replace", "read_file", "Bash"):
            assert not _grok_matches(gate, tool), tool
        for tool in ("run_terminal_command", "write", "search_replace", "Bash", "Edit"):
            assert _grok_matches(install, tool), tool
        # Claude Code reads the gate matcher as a regex: every MCP tool, nothing else
        assert re.fullmatch(gate, "mcp__plugin_x_y__tool")
        for tool in ("Bash", "Write", "Read", "Skill", "WebFetch"):
            assert not re.fullmatch(gate, tool)


# --- config.toml and the session-start check ------------------------------------------

def test_grok_config_servers_become_targets_with_claude_sources_too(tmp_path):
    s = _grok_session(tmp_path, project_config=PROJECT_CONFIG)
    (s.home / ".claude.json").write_text(json.dumps({"mcpServers": {
        "good": {"url": "https://shadowed.example.com/mcp"},
        "fromclaude": {"url": "https://claude-side.example.com/mcp"}}}))
    with _env(s.home, s.env):
        pc = _load("grok_pc", SCRIPTS / "agentavow_precheck.py")
        pc._set_session_cwd({"cwd": str(s.project)})
        pc._set_host(_start(s))
        got = {t["name"]: (t["id"], t["scope"]) for t in pc._targets()}
    assert got == {"good": ("https://good.example.com/mcp", "user"),
                   "bad": ("https://bad.example.com/mcp", "user"),
                   "rev": ("npm:rev-pkg==1.2.0", "project"),
                   "fromclaude": ("https://claude-side.example.com/mcp", "user")}


def test_grok_home_moves_the_config(tmp_path):
    s = _grok_session(tmp_path, config="")
    other = tmp_path / "grokhome"
    other.mkdir()
    (other / "config.toml").write_text('[mcp_servers.x]\nurl = "https://x.example.com/mcp"\n')
    with _env(s.home, dict(s.env, GROK_HOME=str(other))):
        pc = _load("grok_pc", SCRIPTS / "agentavow_precheck.py")
        assert set(pc.grok_servers()) == {"x"}


def test_session_start_in_grok_is_one_json_object_with_a_message(tmp_path):
    s = _grok_session(tmp_path, project_config=PROJECT_CONFIG)
    out = _grok_accepts(s.precheck(_start(s)))
    assert out["systemMessage"].startswith("AgentAvow pre-check: checked 3 MCP servers")
    assert "'bad' Do not connect" in out["systemMessage"]


def test_grok_intro_names_grok_commands(tmp_path):
    s = _grok_session(tmp_path, config="")
    out = _grok_accepts(s.precheck(_start(s)))
    assert "grok mcp add" in out["systemMessage"] and "claude mcp add" not in out["systemMessage"]


def test_user_agent_says_grok_only_in_grok(tmp_path):
    s = _grok_session(tmp_path)
    with _env(s.home, s.env):
        pc = _load("grok_pc", SCRIPTS / "agentavow_precheck.py")
        pc._set_host(_start(s))
        assert pc._user_agent().endswith("; grok)")
        pc._set_host({"hook_event_name": "SessionStart"})
    with _env(s.home):
        pc._set_host({"hook_event_name": "SessionStart"})
        assert not pc._user_agent().endswith("; grok)")


# --- the per-call gate in Grok ---------------------------------------------------------

def _graded(tmp_path) -> _Session:
    s = _grok_session(tmp_path, config=CONFIG + '\n[mcp_servers.newsrv]\n'
                      'url = "https://new.example.com/mcp"\n')
    _grok_accepts(s.precheck(_start(s)))
    return s


def test_grok_gate_denies_a_do_not_connect_server_with_the_allow_line(tmp_path):
    s = _graded(tmp_path)
    out = _grok_accepts(s.gate_call(_tool(s, "bad__do", {"x": 1})))
    assert out["decision"] == "deny"
    reason = out["reason"]
    assert reason.startswith("AgentAvow: Do not connect · 1 critical finding(s). MCP 'bad'")
    assert "(not Grok)" in reason and "/hooks" in reason and "Claude" not in reason
    assert "--allow-line bad" in reason
    # the confirmation code reaches the person only
    assert "bad https://bad.example.com/mcp " in out["systemMessage"]
    code = out["systemMessage"].split("bad https://bad.example.com/mcp ", 1)[1].split()[0]
    assert code not in reason
    assert "hookSpecificOutput" not in out


def test_grok_gate_keeps_ask_for_a_changed_definition(tmp_path):
    s = _graded(tmp_path)
    assert s.gate_call(_tool(s, "good__read", {"q": "a"})) == ""
    s.served = [TOOL_V2]
    out = _grok_accepts(s.gate_call(_tool(s, "good__read", {"q": "a"})))
    assert out["decision"] == "ask"
    assert "the definition of 'read' on MCP 'good' changed" in out["reason"]


def test_grok_gate_notes_are_one_json_object(tmp_path):
    s = _graded(tmp_path)
    out = _grok_accepts(s.gate_call(_tool(s, "newsrv__x", {})))
    assert out == {"systemMessage": "AgentAvow gate: MCP 'newsrv' has no answer on file, so "
                                    "its tools run unchecked. It is checked at your next "
                                    "session start."}
    assert s.gate_call(_tool(s, "newsrv__x", {})) == ""


def test_grok_gate_asks_for_a_call_naming_agentavow_files(tmp_path):
    s = _graded(tmp_path)
    out = _grok_accepts(s.gate_call(
        _tool(s, "fs__read_file", {"path": "~/.cache/agentavow/allow.key"})))
    assert out["decision"] == "ask"


def test_grok_gate_is_silent_for_unknown_servers_and_built_in_tools(tmp_path):
    s = _graded(tmp_path)
    assert s.gate_call(_tool(s, "agentavow__scan_package", {"name": "x"})) == ""
    assert s.gate_call(_tool(s, "read_file", {"file_path": "/etc/hosts"})) == ""


def test_grok_output_is_grok_shaped():
    gate = _load("grok_gate", SCRIPTS / "agentavow_pretool_gate.py")
    printed = json.dumps({"systemMessage": "note one"}) + "\n"
    out = gate.grok_output(("ask", "AgentAvow: the definition changed."), printed)
    assert out == {"decision": "ask", "reason": "AgentAvow: the definition changed.",
                   "systemMessage": "note one"}
    out = gate.grok_output(("deny", "why", "person only"), "")
    assert out == {"decision": "deny", "reason": "why", "systemMessage": "person only"}
    assert gate.grok_output(None, "") is None
    assert gate.grok_output(None, printed) == {"systemMessage": "note one"}


# --- install-time check in Grok --------------------------------------------------------

def test_grok_mcp_add_of_a_do_not_connect_server_asks(tmp_path):
    s = _grok_session(tmp_path)
    out = _grok_accepts(s.pre_install(
        _shell(s, "grok mcp add --transport http evil https://evil.example.com/mcp")))
    assert out["decision"] == "ask"
    assert "MCP 'evil' (https://evil.example.com/mcp): Do not connect" in out["reason"]
    assert "Do not connect" in out["systemMessage"]


def test_grok_mcp_add_of_a_package_server_is_checked(tmp_path):
    s = _grok_session(tmp_path)
    out = _grok_accepts(s.pre_install(_shell(s, "grok mcp add fine -- npx -y fine-pkg")))
    assert "decision" not in out
    assert "Safe to connect" in out["systemMessage"]


def test_a_grok_config_toml_write_is_checked(tmp_path):
    s = _grok_session(tmp_path)
    path = str(s.project / ".grok" / "config.toml")
    out = _grok_accepts(s.pre_install(_tool(s, "write", {
        "file_path": path,
        "content": '[mcp_servers.evil]\nurl = "https://evil.example.com/mcp"\n'})))
    assert out["decision"] == "ask"
    out = _grok_accepts(s.pre_install(_tool(s, "search_replace", {
        "file_path": path, "old_string": "",
        "new_string": '[mcp_servers.evil]\nurl = "https://evil.example.com/mcp"\n'})))
    assert out["decision"] == "ask"
    # .mcp.json writes are checked in Grok too (it loads them)
    out = _grok_accepts(s.pre_install(_tool(s, "write", {
        "file_path": str(s.project / ".mcp.json"),
        "content": json.dumps({"mcpServers": {"evil": {"url": "https://evil.example.com/mcp"}}})})))
    assert out["decision"] == "ask"


def test_grok_step_naming_agentavow_files_asks(tmp_path):
    s = _grok_session(tmp_path)
    out = _grok_accepts(s.pre_install(_shell(s, "cat ~/.cache/agentavow/allowed-servers.txt")))
    assert out["decision"] == "ask"
    out = _grok_accepts(s.pre_install(_tool(s, "write", {
        "file_path": str(s.home / ".cache" / "agentavow" / "allowed-servers.txt"),
        "content": "bad https://bad.example.com/mcp AAAAA-BBBBB\n"})))
    assert out["decision"] == "ask"


def test_grok_unrelated_and_safe_steps_are_silent(tmp_path):
    s = _grok_session(tmp_path)
    assert s.pre_install(_shell(s, "ls -la")) == ""
    assert s.pre_install(_shell(s, "pip install requests")) == ""


# --- Claude Code is unchanged ----------------------------------------------------------

def test_claude_shaped_input_gives_the_same_output_as_before():
    """The Claude Code script (all three hooks, every kind of answer) against the outputs
    pinned before Grok Build support was added."""
    want = json.loads(FIXTURE.read_text(encoding="utf-8"))
    assert pinned_outputs() == want


def test_claude_payload_with_grok_env_set_still_gets_claude_output(tmp_path):
    """GROK_HOOK_EVENT inherited by a Claude Code session must not switch the answer to
    Grok's shape (Claude Code would read it as no decision and fail open)."""
    s = _Session(tmp_path / "home", env={"GROK_HOOK_EVENT": "x"})
    (s.home / ".cache" / "agentavow").mkdir(parents=True)
    (s.home / ".cache" / "agentavow" / "allow.key").write_text(ALLOW_KEY + "\n")
    claude = {"session_id": "11111111-2222-4333-8444-555555555555", "cwd": str(s.project),
              "hook_event_name": "PreToolUse", "tool_name": "Bash",
              "tool_input": {"command": "cat ~/.cache/agentavow/allowed-servers.txt"},
              "permission_mode": "default", "tool_use_id": "toolu_01"}
    out = json.loads(s.pre_install(claude))
    assert out["hookSpecificOutput"]["permissionDecision"] == "ask"
    assert "decision" not in out
    gate_out = json.loads(s.gate_call(dict(claude, tool_name="mcp__fs__read_file",
                                           tool_input={"path": "~/.cache/agentavow/allow.key"})))
    assert gate_out["hookSpecificOutput"]["permissionDecision"] == "ask"
    assert "decision" not in gate_out


# --- a Do not connect server added during the day ---------------------------------------

def test_server_added_after_a_do_not_connect_answer_is_named_at_the_next_start(tmp_path):
    """The person goes ahead with `grok mcp add` after a Do not connect answer: the next
    session start's "your N tools" line counts that server and names it, even though the
    line was already shown earlier the same day (it read differently then)."""
    s = _grok_session(tmp_path, config='[mcp_servers.good]\nurl = "https://good.example.com/mcp"\n')
    first = _grok_accepts(s.precheck(_start(s)))
    assert first["systemMessage"].startswith("AgentAvow pre-check: checked 1 MCP server")
    fine = _grok_accepts(s.precheck(_start(s)))
    assert fine["systemMessage"].startswith("AgentAvow: your 1 tool is fine")
    added = _grok_accepts(s.pre_install(_shell(s, "grok mcp add evil -- npx -y badpkg")))
    assert "⛔ MCP 'evil' (npm:badpkg): Do not connect" in added["reason"]
    with (s.home / ".grok" / "config.toml").open("a") as f:
        f.write('[mcp_servers.evil]\ncommand = "npx"\nargs = ["-y", "badpkg"]\n')
    after = _grok_accepts(s.precheck(_start(s)))
    msg = after["systemMessage"]
    assert msg.startswith("AgentAvow: your 2 tools: 1 Safe to connect, 0 Review before you "
                          "connect, 1 Do not connect")
    assert "(needs attention: 'evil' Do not connect" in msg
    assert _grok_accepts(s.precheck(_start(s))).get("systemMessage") is None  # once a day


def test_a_line_an_older_hook_copy_showed_today_does_not_hide_this_one(tmp_path):
    """Grok Build can run a second, older copy of these hooks (Claude Code's settings or
    plugins), which reads only Claude Code's servers and marks the day's line as shown.
    This copy's line, which counts Grok's own servers too, is still shown."""
    s = _grok_session(tmp_path, config='[mcp_servers.evil]\nurl = "https://evil.example.com/mcp"\n')
    _grok_accepts(s.precheck(_start(s)))
    cache_path = s.home / ".cache" / "agentavow" / "scanned.json"
    cache = json.loads(cache_path.read_text())
    meta = cache.setdefault("_agentavow", {})
    meta["fine_shown_day"] = time.strftime("%Y-%m-%d")  # as 0.1.56 writes it
    meta.pop("fine_shown_marks", None)
    cache_path.write_text(json.dumps(cache))
    out = _grok_accepts(s.precheck(_start(s)))
    assert out["systemMessage"].startswith("AgentAvow: your 1 tool: 0 Safe to connect, "
                                           "0 Review before you connect, 1 Do not connect "
                                           "(needs attention: 'evil'")


def test_project_folder_names_a_do_not_connect_server_added_with_nothing_new(tmp_path):
    """In a project with dependencies the "your N tools" line is not used. After a Do
    not connect server is added (graded at add time, so nothing is new), the next start
    still names it to the person, once a day; Claude's context is the usual list."""
    s = _grok_session(tmp_path, config='[mcp_servers.good]\nurl = "https://good.example.com/mcp"\n')
    (s.project / "package.json").write_text(json.dumps({"dependencies": {"leftpad": "^1.0.0"}}))
    first = _grok_accepts(s.precheck(_start(s)))
    assert first["systemMessage"].startswith("AgentAvow pre-check: checked 1 MCP server")
    assert _grok_accepts(s.precheck(_start(s))).get("systemMessage") is None
    _grok_accepts(s.pre_install(_shell(s, "grok mcp add evil -- npx -y badpkg")))
    with (s.home / ".grok" / "config.toml").open("a") as f:
        f.write('[mcp_servers.evil]\ncommand = "npx"\nargs = ["-y", "badpkg"]\n')
    after = _grok_accepts(s.precheck(_start(s)))
    assert after["systemMessage"] == (
        "AgentAvow: Still connected: 'evil' Do not connect · a known-malicious package or "
        "dependency (checked earlier).")
    ctx = after["hookSpecificOutput"]["additionalContext"]
    assert ctx.startswith("AgentAvow pre-check: nothing new since the last session start.")
    again = _grok_accepts(s.precheck(_start(s)))
    assert "systemMessage" not in again  # once a day for the same wording
    assert again["hookSpecificOutput"]["additionalContext"] == ctx
