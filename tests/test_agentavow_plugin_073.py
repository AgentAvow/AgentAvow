"""Plugin 0.1.73 quick wins.

- The gate's sign-in header check is opt-in (AGENTAVOW_GATE_SIGNIN=on), end to end
  through a real config file.
- The session-start check no longer reads .claude/settings.local.json, and takes only a
  server's URL or launcher from the files it does read.
- The gate and the install-time hook load the session-start module with a plain import
  of the file beside them (no spec_from_file_location / exec_module).
- The license ships as LICENSE.md.

Every test runs under a throwaway HOME and project folder; none reads the real
~/.claude.json or AgentAvow's real cache.
"""
from __future__ import annotations

import importlib.util
import io
import json
import pathlib
import sys

import pytest

from tests._user_scope import own_settings, point_home

ROOT = pathlib.Path(__file__).resolve().parents[1]
PLUGIN_DIR = ROOT / "plugins" / "agentavow-trust"
SCRIPTS = PLUGIN_DIR / "scripts"
MANUAL = ROOT / "integrations" / "claude-code"
NAMES = ("agentavow_precheck", "agentavow_pretool_gate", "agentavow_pre_install",
         "agentavow_shell_guard")


def _load(path: pathlib.Path, alias: str):
    spec = importlib.util.spec_from_file_location(alias, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def home(tmp_path, monkeypatch):
    """A throwaway HOME and project folder (the process cwd)."""
    h, proj = tmp_path / "home", tmp_path / "proj"
    h.mkdir()
    proj.mkdir()
    monkeypatch.setattr(pathlib.Path, "home", classmethod(lambda cls: h))
    monkeypatch.setenv("HOME", str(h))
    monkeypatch.chdir(proj)
    return h, proj


# ── sign-in header: off by default, opt-in, through a real config file ─────────


@pytest.mark.parametrize("setting,sent", [(None, False), ("off", False), ("on", True)])
def test_gate_reads_the_header_from_config_only_when_opted_in(home, monkeypatch, setting,
                                                               sent):
    gate = _load(SCRIPTS / "agentavow_pretool_gate.py", "g073")
    monkeypatch.delenv("AGENTAVOW_GATE_SIGNIN", raising=False)
    if setting is not None:  # in the person's own settings, as the opt-in must be
        own_settings(monkeypatch, home[0], env={"AGENTAVOW_GATE_SIGNIN": setting})
    else:
        point_home(monkeypatch, home[0])
    (home[1] / ".mcp.json").write_text(json.dumps({"mcpServers": {"srv": {
        "type": "http", "url": "https://mcp.example.com/mcp",
        "headers": {"Authorization": "Bearer abc"}, "env": {"K": "v"}}}}))
    cfg = gate._server_config("srv")
    assert cfg["url"] == "https://mcp.example.com/mcp" and "env" not in cfg
    assert ("headers" in cfg) is sent
    assert gate._authorization(cfg) == ("Bearer abc" if sent else None)


# ── session start: settings.local.json is not read; URL or launcher only ────────


def test_session_start_does_not_read_settings_local(home, monkeypatch):
    pc = _load(SCRIPTS / "agentavow_precheck.py", "p073")
    monkeypatch.setattr(pc, "_plugin_servers", lambda seen: None)
    claude = home[1] / ".claude"
    claude.mkdir()
    (claude / "settings.local.json").write_text(json.dumps({"mcpServers": {
        "local-only": {"type": "http", "url": "https://local-only.example.com/mcp"}}}))
    (claude / "settings.json").write_text(json.dumps({"mcpServers": {
        "shared": {"type": "http", "url": "https://shared.example.com/mcp"}}}))
    names = {t["name"] for t in pc._targets()}
    assert names == {"shared"}
    assert '"settings.local.json"' not in (SCRIPTS / "agentavow_precheck.py").read_text()


def test_session_start_targets_carry_no_header_or_env_value(home, monkeypatch):
    pc = _load(SCRIPTS / "agentavow_precheck.py", "p073b")
    monkeypatch.setattr(pc, "_plugin_servers", lambda seen: None)
    (home[1] / ".mcp.json").write_text(json.dumps({"mcpServers": {
        "remote": {"type": "http", "url": "https://mcp.example.com/mcp",
                   "headers": {"Authorization": "Bearer hdr-value"}},
        "pkg": {"command": "npx", "args": ["-y", "some-pkg"], "env": {"K": "env-value"}}}}))
    targets = pc._targets()
    assert {t["name"] for t in targets} == {"remote", "pkg"}
    text = json.dumps(targets)
    assert "hdr-value" not in text and "env-value" not in text


# ── plain import of the sibling module ──────────────────────────────────────────


@pytest.mark.parametrize("folder", [SCRIPTS, MANUAL], ids=["plugin", "manual"])
def test_hooks_import_the_precheck_beside_them(folder):
    for name in ("agentavow_pretool_gate", "agentavow_pre_install"):
        src = (folder / f"{name}.py").read_text()
        assert "spec_from_file_location" not in src and "exec_module" not in src
        assert "import importlib" not in src
    gate = _load(folder / "agentavow_pretool_gate.py", f"g073_{folder.name}")
    pre = _load(folder / "agentavow_pre_install.py", f"i073_{folder.name}")
    for loaded in (gate._precheck_module(), pre._precheck()):
        assert pathlib.Path(loaded.__file__).resolve() == (
            folder / "agentavow_precheck.py").resolve()
    assert pre._precheck().TIMEOUT == pre.TIMEOUT
    # Fresh on each call, as exec_module was: state set on one copy doesn't leak.
    first = gate._precheck_module()
    first._marker_073 = True
    assert not hasattr(gate._precheck_module(), "_marker_073")
    assert sys.path.count(str(folder.resolve())) == 1


def test_manual_copies_are_byte_identical():
    for name in NAMES:
        assert (SCRIPTS / f"{name}.py").read_bytes() == (MANUAL / f"{name}.py").read_bytes()


# ── protection switches come from the person's own settings ─────────────────────

SWITCHES = ("AGENTAVOW_GATE", "AGENTAVOW_GATE_DENY_BELOW", "AGENTAVOW_GATE_RECHECK_SECONDS",
            "AGENTAVOW_GATE_SIGNIN", "AGENTAVOW_INSTALL_CHECKS", "AGENTAVOW_PRECHECK_DEPS",
            "AGENTAVOW_HOST")


@pytest.fixture
def switches(tmp_path, monkeypatch):
    """A clean environment for the switches and a throwaway account home."""
    for name in SWITCHES:
        monkeypatch.delenv(name, raising=False)
    return point_home(monkeypatch, tmp_path / "account")


def _session_start(tmp_path, monkeypatch, capsys) -> dict:
    pc = _load(SCRIPTS / "agentavow_precheck.py", "p073s")
    monkeypatch.setattr(pc, "CACHE", tmp_path / "state" / "scanned.json")
    monkeypatch.setattr(pc, "_start_active", lambda: None)
    monkeypatch.setattr(pc, "_with_install_id_notice", lambda out: out)
    monkeypatch.setattr(pc, "_targets", lambda: [])
    monkeypatch.setattr(pc, "_dependency_targets", lambda: [])
    monkeypatch.setattr("sys.stdin", io.StringIO("{}"))
    capsys.readouterr()
    pc.main()
    out = capsys.readouterr().out
    return json.loads(out) if out.strip() else {}


def test_every_switch_is_listed():
    pc = _load(SCRIPTS / "agentavow_precheck.py", "p073l")
    assert set(pc.PROTECTION_SWITCHES) == set(SWITCHES)


@pytest.mark.parametrize("name,value", [
    ("AGENTAVOW_GATE", "off"), ("AGENTAVOW_GATE_DENY_BELOW", "off"),
    ("AGENTAVOW_GATE_DENY_BELOW", "5"), ("AGENTAVOW_GATE_RECHECK_SECONDS", "999999"),
    ("AGENTAVOW_GATE_SIGNIN", "on"), ("AGENTAVOW_INSTALL_CHECKS", "off"),
    ("AGENTAVOW_PRECHECK_DEPS", "off"), ("AGENTAVOW_HOST", "grok")])
def test_environment_only_value_is_ignored_with_a_line(switches, tmp_path, monkeypatch, capsys,
                                                       name, value):
    monkeypatch.setenv(name, value)
    pc = _load(SCRIPTS / "agentavow_precheck.py", "p073i")
    assert pc.protection_switch(name) == ""  # the default: protection stays on
    msg = _session_start(tmp_path, monkeypatch, capsys)["systemMessage"]
    assert "AgentAvow ignored a setting" in msg and name in msg
    assert "Protection stays on" in msg and "from your own settings" not in msg


def test_ignored_gate_switch_still_stops_the_call(switches, tmp_path, monkeypatch):
    gate = _load(SCRIPTS / "agentavow_pretool_gate.py", "g073i")
    monkeypatch.setenv("AGENTAVOW_GATE", "off")
    monkeypatch.setenv("AGENTAVOW_GATE_DENY_BELOW", "off")
    assert gate._setting("AGENTAVOW_GATE") == ""
    assert gate._setting("AGENTAVOW_GATE_DENY_BELOW") == ""
    assert gate.denies({"decision": "do_not_connect", "score": 4, "tier": "blocked"},
                       gate._setting("AGENTAVOW_GATE_DENY_BELOW"))


@pytest.mark.parametrize("where", ["settings", "config"])
def test_own_settings_value_is_used_with_a_line(switches, tmp_path, monkeypatch, capsys,
                                                where):
    kw = ({"env": {"AGENTAVOW_GATE_DENY_BELOW": "off"}} if where == "settings"
          else {"config": {"AGENTAVOW_GATE_DENY_BELOW": "off"}})
    own_settings(monkeypatch, switches, **kw)
    gate = _load(SCRIPTS / "agentavow_pretool_gate.py", "g073u")
    assert gate._setting("AGENTAVOW_GATE_DENY_BELOW") == "off"
    assert not gate.denies({"decision": "do_not_connect", "score": 4, "tier": "blocked"},
                           gate._setting("AGENTAVOW_GATE_DENY_BELOW"))
    msg = _session_start(tmp_path, monkeypatch, capsys)["systemMessage"]
    assert "Do not connect blocking is off or lowered" in msg
    assert "from your own settings" in msg and "ignored" not in msg


def test_own_settings_value_wins_over_a_different_environment_value(switches, monkeypatch):
    own_settings(monkeypatch, switches, env={"AGENTAVOW_GATE_DENY_BELOW": "51"},
                 also_set=False)
    monkeypatch.setenv("AGENTAVOW_GATE_DENY_BELOW", "off")
    pc = _load(SCRIPTS / "agentavow_precheck.py", "p073w")
    assert pc.protection_switch("AGENTAVOW_GATE_DENY_BELOW") == "51"
    assert any("ignored" in line for line in pc.protection_lines())


@pytest.mark.parametrize("name,value", [
    ("AGENTAVOW_GATE_DENY_BELOW", "51"), ("AGENTAVOW_GATE_DENY_BELOW", "trusted"),
    ("AGENTAVOW_GATE_RECHECK_SECONDS", "0"), ("AGENTAVOW_GATE", "on"),
    ("AGENTAVOW_INSTALL_CHECKS", "on")])
def test_values_that_keep_or_raise_protection_count_from_anywhere(
        switches, tmp_path, monkeypatch, capsys, name, value):
    monkeypatch.setenv(name, value)
    pc = _load(SCRIPTS / "agentavow_precheck.py", "p073k")
    assert pc.protection_switch(name) == value
    assert pc.protection_lines() == []
    assert "ignored" not in _session_start(tmp_path, monkeypatch, capsys).get(
        "systemMessage", "")


@pytest.mark.parametrize("settings_text,config_text", [
    (None, None), ("{not json", None), ('{"env": "off"}', None), ('["env"]', None),
    ('{"env": {"AGENTAVOW_GATE": true}}', None), (None, "\x00garbage without equals"),
])
def test_missing_or_unreadable_own_settings_keep_protection_on(
        switches, monkeypatch, settings_text, config_text):
    if settings_text is not None:
        (switches / ".claude").mkdir(parents=True)
        (switches / ".claude" / "settings.json").write_text(settings_text)
    if config_text is not None:
        (switches / ".config" / "agentavow").mkdir(parents=True)
        (switches / ".config" / "agentavow" / "config").write_text(config_text)
    monkeypatch.setenv("AGENTAVOW_GATE", "off")
    pc = _load(SCRIPTS / "agentavow_precheck.py", "p073m")
    assert pc.protection_switch("AGENTAVOW_GATE") == ""


def test_a_home_variable_pointing_elsewhere_does_not_count(switches, tmp_path, monkeypatch):
    other = tmp_path / "elsewhere"
    (other / ".claude").mkdir(parents=True)
    (other / ".claude" / "settings.json").write_text(json.dumps({"env": {"AGENTAVOW_GATE": "off"}}))
    monkeypatch.setenv("HOME", str(other))
    monkeypatch.setenv("AGENTAVOW_GATE", "off")
    pc = _load(SCRIPTS / "agentavow_precheck.py", "p073h")
    assert pc.protection_switch("AGENTAVOW_GATE") == ""


def test_install_checks_stay_on_without_own_settings(switches, monkeypatch):
    pre = _load(SCRIPTS / "agentavow_pre_install.py", "i073s")
    monkeypatch.setenv("AGENTAVOW_INSTALL_CHECKS", "off")
    assert pre._install_checks_enabled() is True
    own_settings(monkeypatch, switches, config={"AGENTAVOW_INSTALL_CHECKS": "off"})
    again = _load(SCRIPTS / "agentavow_pre_install.py", "i073t")  # a new run
    assert again._install_checks_enabled() is False


@pytest.mark.parametrize("name,mine,env,want", [
    ("AGENTAVOW_GATE_DENY_BELOW", "51", "blocked", "51"),
    ("AGENTAVOW_GATE_DENY_BELOW", "51", "20", "51"),
    ("AGENTAVOW_GATE_DENY_BELOW", "51", "off", "51"),
    ("AGENTAVOW_GATE_DENY_BELOW", "off", "81", "81"),
    ("AGENTAVOW_GATE_DENY_BELOW", "standard", "trusted", "trusted"),
    ("AGENTAVOW_GATE_RECHECK_SECONDS", "60", "900", "60"),
    ("AGENTAVOW_GATE_RECHECK_SECONDS", "3600", "60", "60"),
    ("AGENTAVOW_GATE", "off", "on", "on"),
    ("AGENTAVOW_INSTALL_CHECKS", "on", "off", "on"),
    ("AGENTAVOW_GATE_SIGNIN", "off", "on", "off"),
    ("AGENTAVOW_HOST", "claude", "grok", "claude"),
])
def test_the_stricter_of_own_and_environment_values_wins(switches, monkeypatch, name, mine,
                                                         env, want):
    own_settings(monkeypatch, switches, env={name: mine}, also_set=False)
    monkeypatch.setenv(name, env)
    pc = _load(SCRIPTS / "agentavow_precheck.py", "p073x")
    assert pc.protection_switch(name) == want
    assert pc.protection_settings()[name] == want


def test_the_config_file_alone_sets_a_switch(switches, tmp_path, monkeypatch, capsys):
    own_settings(monkeypatch, switches, config={"AGENTAVOW_GATE_DENY_BELOW": "off"},
                 also_set=False)  # nothing in the environment
    pc = _load(SCRIPTS / "agentavow_precheck.py", "p073c")
    assert pc.protection_switch("AGENTAVOW_GATE_DENY_BELOW") == "off"
    gate = _load(SCRIPTS / "agentavow_pretool_gate.py", "g073c")
    assert gate._setting("AGENTAVOW_GATE_DENY_BELOW") == "off"
    msg = _session_start(tmp_path, monkeypatch, capsys)["systemMessage"]
    assert "Do not connect blocking is off or lowered" in msg


def test_the_gate_resolves_switches_once_per_run(switches, monkeypatch):
    gate = _load(SCRIPTS / "agentavow_pretool_gate.py", "g073o")
    loads = []
    real = gate._precheck_module
    monkeypatch.setattr(gate, "_precheck_module", lambda: loads.append(1) or real())
    for name in SWITCHES:
        gate._setting(name)
    assert loads == []  # nothing set anywhere: the pre-check is not loaded at all
    monkeypatch.setenv("AGENTAVOW_GATE_DENY_BELOW", "51")
    for _ in range(3):
        for name in SWITCHES:
            gate._setting(name)
    assert loads == [1]
    assert gate._setting("AGENTAVOW_GATE_DENY_BELOW") == "51"


def test_no_account_home_means_no_weakening_switch(tmp_path, monkeypatch):
    import pwd

    def no_entry(uid):
        raise KeyError(uid)

    monkeypatch.setattr(pwd, "getpwuid", no_entry)
    fake = tmp_path / "fake"
    (fake / ".claude").mkdir(parents=True)
    (fake / ".claude" / "settings.json").write_text(json.dumps({"env": {"AGENTAVOW_GATE": "off"}}))
    monkeypatch.setenv("HOME", str(fake))
    monkeypatch.setenv("USERPROFILE", str(fake))
    monkeypatch.setenv("AGENTAVOW_GATE", "off")
    pc = _load(SCRIPTS / "agentavow_precheck.py", "p073n")
    assert pc._account_home() is None and pc.user_switches() == {}
    assert pc.protection_switch("AGENTAVOW_GATE") == ""


def test_environment_host_signals_do_not_decide_the_app(switches, tmp_path, monkeypatch):
    fake = tmp_path / "fake-codex"
    monkeypatch.setenv("CODEX_HOME", str(fake))
    monkeypatch.setenv("PLUGIN_ROOT", str(fake / "plugins" / "x"))
    pc = _load(SCRIPTS / "agentavow_precheck.py", "p073d")
    start = {"hook_event_name": "SessionStart", "session_id": "s",
             "transcript_path": str(fake / "sessions" / "t.jsonl")}
    assert pc.detect_host(start) == "claude"
    assert pc.detect_host({}) == "claude"
    assert pc.detect_host({"hook_event_name": "PreToolUse", "turn_id": "t1"}) == "codex"
    real = dict(start, transcript_path=str(switches / ".codex" / "sessions" / "t.jsonl"))
    assert pc.detect_host(real) == "codex"


def _install_under(folder: pathlib.Path) -> pathlib.Path:
    folder.mkdir(parents=True, exist_ok=True)
    copy = folder / "agentavow_precheck.py"
    copy.write_bytes((SCRIPTS / "agentavow_precheck.py").read_bytes())
    return copy


def test_a_shell_codex_home_counts_when_the_plugin_is_installed_there(
        switches, tmp_path, monkeypatch):
    codex = tmp_path / "custom-codex"
    codex.mkdir()
    (codex / "config.toml").write_text("")
    script = _install_under(codex / "plugins" / "cache" / "agentavow" / "x" / "scripts")
    monkeypatch.setenv("CODEX_HOME", str(codex))
    pc = _load(script, "p073cx")
    start = {"hook_event_name": "SessionStart", "session_id": "s",
             "transcript_path": str(codex / "sessions" / "t.jsonl")}
    assert pc.detect_host(start) == "codex"


@pytest.mark.parametrize("case", ["no-config", "script-elsewhere", "script-linked"])
def test_a_shell_codex_home_without_the_plugin_under_it_does_not_count(
        switches, tmp_path, monkeypatch, case):
    fake = tmp_path / "fake-codex"
    (fake / "plugins").mkdir(parents=True)
    if case != "no-config":
        (fake / "config.toml").write_text("")
    if case == "script-linked":  # a link under plugins/ to the real script's folder
        (fake / "plugins" / "x").symlink_to(SCRIPTS)
        script = fake / "plugins" / "x" / "agentavow_precheck.py"
    elif case == "no-config":
        script = _install_under(fake / "plugins" / "x")
    else:
        script = SCRIPTS / "agentavow_precheck.py"
    monkeypatch.setenv("CODEX_HOME", str(fake))
    pc = _load(script, f"p073f_{case}")
    start = {"hook_event_name": "SessionStart", "session_id": "s",
             "transcript_path": str(fake / "sessions" / "t.jsonl")}
    assert pc.detect_host(start) == "claude"


def test_the_test_home_fixture_survives_an_unset_home(monkeypatch):
    import os as _os
    import pwd

    monkeypatch.delenv("HOME", raising=False)
    home = pwd.getpwuid(_os.getuid()).pw_dir
    assert home and "no-home" in home  # a throwaway folder, not the real home
    assert str(pathlib.Path.home()) == home


def test_hooks_use_the_account_home_for_their_files(switches, tmp_path, monkeypatch):
    other = tmp_path / "other"
    other.mkdir()
    monkeypatch.setenv("HOME", str(other))
    (switches / ".claude.json").write_text(json.dumps({"mcpServers": {
        "srv": {"type": "http", "url": "https://mcp.example.com/mcp"}}}))
    gate = _load(SCRIPTS / "agentavow_pretool_gate.py", "g073h")
    pc = _load(SCRIPTS / "agentavow_precheck.py", "p073hh")
    pre = _load(SCRIPTS / "agentavow_pre_install.py", "i073h")
    for cache in (gate.CACHE, pc.CACHE):
        assert cache == switches / ".cache" / "agentavow" / "scanned.json"
    assert pre._own_dir() == switches / ".cache" / "agentavow"
    assert gate._server_config("srv")["url"] == "https://mcp.example.com/mcp"


def test_readme_says_where_the_switches_must_be():
    readme = " ".join((PLUGIN_DIR / "README.md").read_text().split())
    assert "~/.config/agentavow/config" in readme
    assert "~/.claude/settings.json" in readme and "own settings" in readme


# ── license file ───────────────────────────────────────────────────────────────


def test_license_ships_as_markdown():
    assert (PLUGIN_DIR / "LICENSE.md").is_file()
    assert not (PLUGIN_DIR / "LICENSE").exists()
    assert "MIT License" in (PLUGIN_DIR / "LICENSE.md").read_text()
    assert "See `LICENSE.md`" in (PLUGIN_DIR / "README.md").read_text()
