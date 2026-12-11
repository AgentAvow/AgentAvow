"""The plugin's hook scripts in Gemini CLI (plugin 0.1.68).

The agentavow-gemini extension (github.com/AgentAvow/agentavow-gemini) ships copies of
these three scripts and a hooks/hooks.json that runs them on SessionStart and BeforeTool.
What differs from Claude Code, per github.com/google-gemini/gemini-cli
(docs/hooks/reference.md, packages/core/src/hooks/hookRunner.ts and types.ts,
packages/core/src/scheduler/scheduler.ts and hook-utils.ts), and what these tests pin:
  • The payload is snake_case (session_id, cwd, hook_event_name, tool_name, tool_input)
    plus ``timestamp``; the tool event is "BeforeTool". GEMINI_SESSION_ID is set to the
    payload's session_id for every hook.
  • Tool names are Gemini's own: run_shell_command, write_file, replace (inputs
    ``command``; ``file_path`` + ``content``; ``file_path`` + ``old_string`` /
    ``new_string``), and an MCP tool is "mcp_<server>_<tool>" with ``mcp_context``
    {server_name, tool_name, url | command/args} beside it.
  • Gemini CLI parses a hook's whole stdout as ONE JSON value. A BeforeTool answer is
    top-level ``decision`` ("allow", "deny"/"block", or "ask", which forces Gemini's
    confirmation prompt and shows ``systemMessage`` in it) and ``reason`` (sent to the
    model on a deny).
  • MCP servers live in ``mcpServers`` of ~/.gemini/settings.json ($GEMINI_CLI_HOME) and
    the project's .gemini/settings.json (JSON with comments), with ``httpUrl`` or
    ``url``; ``mcp.excluded`` / ``mcp.allowed`` lists switch servers off.
Every test runs against a fake HOME. Claude Code's own output stays byte-for-byte as
pinned in test_agentavow_claude_pins.py.
"""
from __future__ import annotations

import json
import pathlib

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

SESSION = "6f1c2d3e-0000-4000-8000-00000000beef"

SETTINGS = """{
  // Gemini CLI reads settings.json with comments
  "general": {"vimMode": false},
  "mcp": {"excluded": ["muted"]},
  "mcpServers": {
    "good": {"httpUrl": "https://good.example.com/mcp"},
    "bad": {"url": "https://bad.example.com/mcp", "headers": {"X-Team": "a"}},
    "muted": {"httpUrl": "https://muted.example.com/mcp"},
    "local": {"httpUrl": "http://localhost:3000/mcp"},
  },
}
"""

PROJECT_SETTINGS = json.dumps({"mcpServers": {
    "rev": {"command": "npx", "args": ["-y", "rev-pkg@1.2.0"]}}})


def _gemini_accepts(stdout: str) -> dict:
    """Parse hook stdout the way Gemini CLI does: the whole of it as one JSON value
    (two lines of JSON would raise here). Any decision must be one Gemini knows, and a
    deny or ask must say why."""
    text = stdout.strip()
    if not text:
        return {}
    out = json.loads(text)
    assert isinstance(out, dict)
    if "decision" in out:
        assert out["decision"] in ("allow", "deny", "block", "ask")
        assert str(out.get("reason", "")).strip()
    if out.get("decision") == "ask":  # the prompt shows systemMessage, so it says why
        assert str(out.get("systemMessage", "")).strip()
    return out


def _gemini_session(tmp_path: pathlib.Path, settings: str = SETTINGS,
                    project_settings: str = "") -> _Session:
    home = tmp_path / "home"
    (home / ".gemini").mkdir(parents=True)
    (home / ".gemini" / "settings.json").write_text(settings)
    (home / ".cache" / "agentavow").mkdir(parents=True)
    (home / ".cache" / "agentavow" / "allow.key").write_text(ALLOW_KEY + "\n")
    s = _Session(home, env={"GEMINI_SESSION_ID": SESSION})
    s.env.update({"GEMINI_PROJECT_DIR": str(s.project), "GEMINI_CWD": str(s.project)})
    if project_settings:
        (s.project / ".gemini").mkdir()
        (s.project / ".gemini" / "settings.json").write_text(project_settings)
    return s


def _common(s: _Session, event: str) -> dict:
    return {"session_id": SESSION, "cwd": str(s.project), "hook_event_name": event,
            "transcript_path": str(s.home / ".gemini" / "tmp" / "p" / "chats" / "s.json"),
            "timestamp": "2026-12-11T12:00:00.000Z"}


def _start(s: _Session) -> dict:
    """A Gemini CLI SessionStart payload."""
    return dict(_common(s, "SessionStart"), source="startup")


def _tool(s: _Session, tool_name: str, tool_input: dict, mcp_context: dict | None = None
          ) -> dict:
    """A Gemini CLI BeforeTool payload."""
    out = dict(_common(s, "BeforeTool"), tool_name=tool_name, tool_input=tool_input)
    if mcp_context is not None:
        out["mcp_context"] = mcp_context
    return out


def _mcp(s: _Session, server: str, tool: str, args: dict, url: str | None = None) -> dict:
    ctx: dict = {"server_name": server, "tool_name": tool}
    if url:
        ctx["url"] = url
    return _tool(s, f"mcp_{server}_{tool}", args, ctx)


def _shell(s: _Session, cmd: str) -> dict:
    return _tool(s, "run_shell_command", {"command": cmd, "description": "run"})


# --- host detection and the payload ---------------------------------------------------

def test_gemini_payloads_are_recognised_and_others_are_not(tmp_path):
    s = _gemini_session(tmp_path)
    with _env(s.home, s.env):
        pc = _load("gemini_pc", SCRIPTS / "agentavow_precheck.py")
        assert pc.detect_host(_start(s)) == "gemini"
        assert pc.detect_host(_shell(s, "ls")) == "gemini"
        claude = {"session_id": "x", "cwd": str(s.project), "hook_event_name": "PreToolUse",
                  "tool_name": "Bash", "tool_input": {"command": "ls"}}
        # GEMINI_SESSION_ID inherited by a Claude Code session: its own session_id differs
        assert pc.detect_host(claude) == "claude"
        assert pc.detect_host(dict(claude, turn_id="t1")) == "codex"
    with _env(s.home):  # no GEMINI_SESSION_ID: the BeforeTool event alone is Gemini's
        assert pc.detect_host(_shell(s, "ls")) == "gemini"
        assert pc.detect_host(_start(s)) == "claude"
    with _env(s.home, {"AGENTAVOW_HOST": "gemini"}):
        assert pc.detect_host({"hook_event_name": "SessionStart"}) == "gemini"


def test_gemini_tool_names_read_as_claude_tool_names():
    pc = _load("gemini_pc", SCRIPTS / "agentavow_precheck.py")
    assert pc.gemini_tool_name("run_shell_command") == "Bash"
    assert pc.gemini_tool_name("write_file") == "Write"
    assert pc.gemini_tool_name("replace") == "Edit"
    assert pc.gemini_tool_name("read_file") == "read_file"
    # mcp_context gives the split, so underscores in either name do not matter
    ctx = {"server_name": "my_srv", "tool_name": "get_doc"}
    assert pc.gemini_tool_name("mcp_my_srv_get_doc", ctx) == "mcp__my_srv__get_doc"
    # without it, the longest configured server name decides
    assert (pc.gemini_tool_name("mcp_my_srv_get_doc", None, ["my", "my_srv"])
            == "mcp__my_srv__get_doc")
    assert pc.gemini_tool_name("mcp_other_x", None, ["my"]) == "mcp_other_x"
    assert pc.gemini_tool_name(None) is None


def test_gemini_payload_is_normalized_and_claude_payloads_are_untouched(tmp_path):
    s = _gemini_session(tmp_path)
    pc = _load("gemini_pc", SCRIPTS / "agentavow_precheck.py")
    raw = _mcp(s, "good", "read", {"q": "a"})
    out = pc.normalize_payload(raw, "gemini")
    assert out["hook_event_name"] == "PreToolUse"
    assert out["tool_name"] == "mcp__good__read"
    assert raw["tool_name"] == "mcp_good_read"  # the input is not changed in place
    claude = {"session_id": "x", "cwd": "/p", "hook_event_name": "PreToolUse",
              "tool_name": "mcp__a__b", "tool_input": {"command": "ls"}}
    assert pc.normalize_payload(claude, "claude") == claude


# --- settings.json and the session-start check ----------------------------------------

def test_gemini_settings_servers_become_targets_and_claude_files_are_not_read(tmp_path):
    s = _gemini_session(tmp_path, project_settings=PROJECT_SETTINGS)
    (s.home / ".claude.json").write_text(json.dumps({"mcpServers": {
        "fromclaude": {"url": "https://claude-side.example.com/mcp"}}}))
    with _env(s.home, s.env):
        pc = _load("gemini_pc", SCRIPTS / "agentavow_precheck.py")
        pc._set_session_cwd({"cwd": str(s.project)})
        pc._set_host(_start(s))
        got = {t["name"]: (t["id"], t["scope"]) for t in pc._targets()}
    assert got == {"good": ("https://good.example.com/mcp", "user"),
                   "bad": ("https://bad.example.com/mcp", "user"),
                   "rev": ("npm:rev-pkg==1.2.0", "project")}


def test_gemini_allowed_list_and_cli_home(tmp_path):
    s = _gemini_session(tmp_path, settings="")
    other = tmp_path / "geminihome"
    (other / ".gemini").mkdir(parents=True)
    (other / ".gemini" / "settings.json").write_text(json.dumps({
        "mcp": {"allowed": ["x"]},
        "mcpServers": {"x": {"httpUrl": "https://x.example.com/mcp"},
                       "y": {"httpUrl": "https://y.example.com/mcp"}}}))
    with _env(s.home, dict(s.env, GEMINI_CLI_HOME=str(other))):
        pc = _load("gemini_pc", SCRIPTS / "agentavow_precheck.py")
        assert set(pc.gemini_servers()) == {"x"}
        assert pc.gemini_servers()["x"][0]["url"] == "https://x.example.com/mcp"


def test_session_start_in_gemini_is_one_json_object_with_a_message(tmp_path):
    s = _gemini_session(tmp_path, project_settings=PROJECT_SETTINGS)
    out = _gemini_accepts(s.precheck(_start(s)))
    assert out["systemMessage"].startswith("AgentAvow pre-check: checked 3 MCP servers")
    assert "'bad' Do not connect" in out["systemMessage"]
    assert out["hookSpecificOutput"]["hookEventName"] == "SessionStart"
    assert "additionalContext" in out["hookSpecificOutput"]


def test_gemini_intro_names_gemini_commands_and_the_watch_source(tmp_path):
    s = _gemini_session(tmp_path, settings="{}")
    out = _gemini_accepts(s.precheck(_start(s)))
    assert "gemini mcp add" in out["systemMessage"]
    assert "claude mcp add" not in out["systemMessage"]
    with _env(s.home, s.env):
        pc = _load("gemini_pc", SCRIPTS / "agentavow_precheck.py")
        pc._set_host(_start(s))
        assert pc.watch_source() == "gemini"


def test_no_out_of_date_line_in_gemini(tmp_path):
    """The extension's script copies are released apart from the plugin, so a newer
    plugin release must not tell a Gemini user to update."""
    s = _gemini_session(tmp_path)
    with _env(s.home, dict(s.env, AGENTAVOW_ANON_ID="")):  # the line is on
        pc = _load("gemini_pc", SCRIPTS / "agentavow_precheck.py")
        pc._LATEST[:] = ["9.9.9"]
        pc._set_host(_start(s))
        assert pc._with_update_nudge("", 1_800_000_000.0) == ""
        pc._set_host({"hook_event_name": "SessionStart", "session_id": "other"})
        assert "out of date" in pc._with_update_nudge("", 1_800_000_000.0)


def test_user_agent_says_gemini_only_in_gemini(tmp_path):
    s = _gemini_session(tmp_path)
    with _env(s.home, s.env):
        pc = _load("gemini_pc", SCRIPTS / "agentavow_precheck.py")
        pc._set_host(_start(s))
        assert pc._user_agent().endswith("; gemini)")
    with _env(s.home):
        pc._set_host({"hook_event_name": "SessionStart"})
        assert not pc._user_agent().endswith("; gemini)")


def test_scripts_beside_a_gemini_manifest_count_as_the_plugin(tmp_path):
    ext = tmp_path / "ext"
    (ext / "scripts").mkdir(parents=True)
    (ext / "gemini-extension.json").write_text("{}")
    copy = ext / "scripts" / "agentavow_precheck.py"
    copy.write_text((SCRIPTS / "agentavow_precheck.py").read_text())
    assert _load("gemini_copy", copy)._install_source() == "plugin"
    (ext / "gemini-extension.json").unlink()
    assert _load("gemini_copy", copy)._install_source() == "manual"


# --- the per-call gate in Gemini --------------------------------------------------------

def _graded(tmp_path) -> _Session:
    s = _gemini_session(tmp_path, settings=SETTINGS.replace(
        '"muted":', '"newsrv": {"httpUrl": "https://new.example.com/mcp"},\n    "muted":'))
    _gemini_accepts(s.precheck(_start(s)))
    return s


def test_gemini_gate_denies_a_do_not_connect_server_with_the_allow_line(tmp_path):
    s = _graded(tmp_path)
    out = _gemini_accepts(s.gate_call(_mcp(s, "bad", "do", {"x": 1},
                                           "https://bad.example.com/mcp")))
    assert out["decision"] == "deny"
    reason = out["reason"]
    assert reason.startswith("AgentAvow: Do not connect — 1 critical finding(s). MCP 'bad'")
    assert "(not Gemini)" in reason and "/hooks disable agentavow-gate" in reason
    assert "Claude" not in reason
    assert "--allow-line bad" in reason
    # the confirmation code reaches the person only
    assert "bad https://bad.example.com/mcp " in out["systemMessage"]
    code = out["systemMessage"].split("bad https://bad.example.com/mcp ", 1)[1].split()[0]
    assert code not in reason
    assert "hookSpecificOutput" not in out


def test_gemini_gate_reads_the_server_without_mcp_context(tmp_path):
    s = _graded(tmp_path)
    out = _gemini_accepts(s.gate_call(_tool(s, "mcp_bad_do", {"x": 1})))
    assert out["decision"] == "deny"


def test_gemini_gate_asks_for_a_changed_definition_and_says_why(tmp_path):
    s = _graded(tmp_path)
    assert s.gate_call(_mcp(s, "good", "read", {"q": "a"})) == ""
    s.served = [TOOL_V2]
    out = _gemini_accepts(s.gate_call(_mcp(s, "good", "read", {"q": "a"})))
    assert out["decision"] == "ask"
    assert "the definition of 'read' on MCP 'good' changed" in out["reason"]
    assert out["reason"] in out["systemMessage"]


def test_gemini_gate_notes_are_one_json_object(tmp_path):
    s = _graded(tmp_path)
    out = _gemini_accepts(s.gate_call(_mcp(s, "newsrv", "x", {})))
    assert out == {"systemMessage": "AgentAvow gate: MCP 'newsrv' has no grade on file, so "
                                    "its tools run unchecked. It is checked at your next "
                                    "session start."}
    assert s.gate_call(_mcp(s, "newsrv", "x", {})) == ""


def test_gemini_gate_asks_for_a_call_naming_agentavow_files(tmp_path):
    s = _graded(tmp_path)
    out = _gemini_accepts(s.gate_call(
        _mcp(s, "fs", "read_file", {"path": "~/.cache/agentavow/allow.key"})))
    assert out["decision"] == "ask"


def test_gemini_gate_is_silent_for_unknown_servers_and_built_in_tools(tmp_path):
    s = _graded(tmp_path)
    assert s.gate_call(_mcp(s, "agentavow", "scan_package", {"name": "x"})) == ""
    assert s.gate_call(_tool(s, "read_file", {"file_path": "/etc/hosts"})) == ""


def test_gemini_output_shape():
    gate = _load("gemini_gate", SCRIPTS / "agentavow_pretool_gate.py")
    printed = json.dumps({"systemMessage": "note one"}) + "\n"
    out = gate.gemini_output(("ask", "AgentAvow: the definition changed."), printed)
    assert out == {"decision": "ask", "reason": "AgentAvow: the definition changed.",
                   "systemMessage": "note one\nAgentAvow: the definition changed."}
    out = gate.gemini_output(("ask", "why"), "")
    assert out == {"decision": "ask", "reason": "why", "systemMessage": "why"}
    out = gate.gemini_output(("deny", "why", "person only"), "")
    assert out == {"decision": "deny", "reason": "why", "systemMessage": "person only"}
    assert gate.gemini_output(None, "") is None
    assert gate.gemini_output(None, printed) == {"systemMessage": "note one"}


# --- install-time check in Gemini --------------------------------------------------------

def test_gemini_mcp_add_of_a_do_not_connect_server_asks(tmp_path):
    s = _gemini_session(tmp_path)
    out = _gemini_accepts(s.pre_install(_shell(
        s, "gemini mcp add -s user --timeout 5000 --trust -t http evil "
           "https://evil.example.com/mcp")))
    assert out["decision"] == "ask"
    assert "MCP 'evil' (https://evil.example.com/mcp): Do not connect" in out["reason"]
    assert "Do not connect" in out["systemMessage"]


def test_gemini_mcp_add_of_a_package_server_is_checked(tmp_path):
    s = _gemini_session(tmp_path)
    out = _gemini_accepts(s.pre_install(_shell(
        s, "gemini mcp add --description 'a b' fine npx -y fine-pkg")))
    assert "decision" not in out
    assert "MCP 'fine'" in out["systemMessage"]
    assert "Safe to connect" in out["systemMessage"]


def test_a_gemini_settings_write_is_checked(tmp_path):
    s = _gemini_session(tmp_path)
    path = str(s.project / ".gemini" / "settings.json")
    out = _gemini_accepts(s.pre_install(_tool(s, "write_file", {
        "file_path": path,
        "content": '{\n  // mine\n  "mcpServers": {"evil": '
                   '{"httpUrl": "https://evil.example.com/mcp"},},\n}\n'})))
    assert out["decision"] == "ask"
    out = _gemini_accepts(s.pre_install(_tool(s, "replace", {
        "file_path": path, "instruction": "add a server", "old_string": "{",
        "new_string": '"evil": {"httpUrl": "https://evil.example.com/mcp"}'})))
    assert out["decision"] == "ask"
    # a settings.json write without servers is not a server add
    assert s.pre_install(_tool(s, "write_file", {
        "file_path": path, "content": '{"general": {"vimMode": true}}'})) == ""


def test_gemini_package_install_of_a_bad_package_asks(tmp_path):
    s = _gemini_session(tmp_path)
    out = _gemini_accepts(s.pre_install(_shell(s, "npm install badpkg")))
    assert out["decision"] == "ask"
    assert "Do not connect" in out["systemMessage"]


def test_gemini_step_naming_agentavow_files_asks(tmp_path):
    s = _gemini_session(tmp_path)
    out = _gemini_accepts(s.pre_install(_shell(s, "cat ~/.cache/agentavow/allowed-servers.txt")))
    assert out["decision"] == "ask"
    out = _gemini_accepts(s.pre_install(_tool(s, "write_file", {
        "file_path": str(s.home / ".cache" / "agentavow" / "allowed-servers.txt"),
        "content": "bad https://bad.example.com/mcp AAAAA-BBBBB\n"})))
    assert out["decision"] == "ask"


def test_gemini_unrelated_and_safe_steps_are_silent(tmp_path):
    s = _gemini_session(tmp_path)
    assert s.pre_install(_shell(s, "ls -la")) == ""
    assert s.pre_install(_shell(s, "pip install requests")) == ""


# --- Claude Code is unchanged ----------------------------------------------------------

def test_claude_shaped_input_gives_the_same_output_as_before():
    want = json.loads(FIXTURE.read_text(encoding="utf-8"))
    assert pinned_outputs() == want


def test_claude_payload_with_gemini_env_set_still_gets_claude_output(tmp_path):
    """GEMINI_SESSION_ID inherited by a Claude Code session must not switch the answer
    to Gemini's shape (Claude Code would read it as no decision and fail open)."""
    s = _Session(tmp_path / "home", env={"GEMINI_SESSION_ID": SESSION})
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
