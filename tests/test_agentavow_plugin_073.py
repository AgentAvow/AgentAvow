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
import json
import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PLUGIN_DIR = ROOT / "plugins" / "agentavow-trust"
SCRIPTS = PLUGIN_DIR / "scripts"
MANUAL = ROOT / "integrations" / "claude-code"
NAMES = ("agentavow_precheck", "agentavow_pretool_gate", "agentavow_pre_install")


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
    if setting is None:
        monkeypatch.delenv("AGENTAVOW_GATE_SIGNIN", raising=False)
    else:
        monkeypatch.setenv("AGENTAVOW_GATE_SIGNIN", setting)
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


# ── license file ───────────────────────────────────────────────────────────────


def test_license_ships_as_markdown():
    assert (PLUGIN_DIR / "LICENSE.md").is_file()
    assert not (PLUGIN_DIR / "LICENSE").exists()
    assert "MIT License" in (PLUGIN_DIR / "LICENSE.md").read_text()
    assert "See `LICENSE.md`" in (PLUGIN_DIR / "README.md").read_text()
