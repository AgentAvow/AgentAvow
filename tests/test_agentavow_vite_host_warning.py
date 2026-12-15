"""Plugin 0.1.72: warn before an exposed Vite dev server of an exploited version (#687 C)."""
from __future__ import annotations

import io
import json

import pytest

from tests._user_scope import own_settings
from tests.test_agentavow_pre_install import hook  # noqa: F401 — fixture


def _project(tmp_path, vite="7.3.1", dev="vite"):
    (tmp_path / "node_modules" / "vite").mkdir(parents=True)
    (tmp_path / "node_modules" / "vite" / "package.json").write_text(
        json.dumps({"name": "vite", "version": vite}))
    (tmp_path / "package.json").write_text(json.dumps({"scripts": {"dev": dev}}))
    return tmp_path


def _go(mod, pc, monkeypatch, capsys, cmd, cwd, kev=("GHSA-p4f5-76q4-ffq7",)):
    calls = []

    def scan(t, force=False, stored=False):
        calls.append((t["pkg"], t.get("version"), stored))
        return {"score": 70, "decision": "review", "kev": list(kev)}
    monkeypatch.setattr(pc, "_scan", scan)
    payload = {"hook_event_name": "PreToolUse", "tool_name": "Bash",
               "tool_input": {"command": cmd}, "cwd": str(cwd)}
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(payload)))
    mod.main()
    out = capsys.readouterr().out
    return (json.loads(out) if out else {}), calls


@pytest.mark.parametrize("cmd", [
    "vite --host", "npx vite --host 0.0.0.0", "npm run dev -- --host",
    "pnpm dev --host", "vite dev --host=0.0.0.0", "npx vite@5 --host",
    "npx -y vite --host 0.0.0.0", "FOO=1 vite preview --host",
])
def test_exposed_exploited_vite_warns(hook, monkeypatch, capsys, tmp_path, cmd):  # noqa: F811
    mod, pc = hook
    out, calls = _go(mod, pc, monkeypatch, capsys, cmd, _project(tmp_path))
    msg = out.get("systemMessage", "")
    assert "vite@7.3.1" in msg and "actively exploited" in msg
    assert "steal" not in msg  # CISA does not publish the purpose
    assert msg.startswith("AgentAvow checked this before it runs:")
    assert calls == [("vite", "7.3.1", True)]
    assert "permissionDecision" not in json.dumps(out)  # warn-only


@pytest.mark.parametrize("cmd", [
    "vite", "vite --host localhost", "npx vite --host 127.0.0.1", "npm run build -- --host",
    "echo --host", "vite build --host", "echo vite --host", 'vite --host "127.0.0.1"',
    "grep vite --host",
])
def test_not_exposed_is_silent_and_asks_nothing(hook, monkeypatch, capsys, tmp_path, cmd):  # noqa: F811
    mod, pc = hook
    out, calls = _go(mod, pc, monkeypatch, capsys, cmd, _project(tmp_path))
    assert out == {} and calls == []


def test_dev_script_that_is_not_vite_is_silent(hook, monkeypatch, capsys, tmp_path):  # noqa: F811
    mod, pc = hook
    out, calls = _go(mod, pc, monkeypatch, capsys, "npm run dev -- --host",
                     _project(tmp_path, dev="next dev"))
    assert out == {} and calls == []


def test_safe_version_is_silent(hook, monkeypatch, capsys, tmp_path):  # noqa: F811
    mod, pc = hook
    out, calls = _go(mod, pc, monkeypatch, capsys, "vite --host", _project(tmp_path), kev=())
    assert out == {} and calls == [("vite", "7.3.1", True)]


def test_no_installed_vite_is_silent(hook, monkeypatch, capsys, tmp_path):  # noqa: F811
    mod, pc = hook
    (tmp_path / "package.json").write_text("{}")
    out, calls = _go(mod, pc, monkeypatch, capsys, "vite --host", tmp_path)
    assert out == {} and calls == []


def test_off_switch(hook, monkeypatch, capsys, tmp_path):  # noqa: F811
    mod, pc = hook
    own_settings(monkeypatch, tmp_path / "user", env={"AGENTAVOW_INSTALL_CHECKS": "off"})
    out, calls = _go(mod, pc, monkeypatch, capsys, "vite --host", _project(tmp_path))
    assert out == {} and calls == []


def test_verdict_carries_kev_ids_affecting_the_version(hook):  # noqa: F811
    _mod, pc = hook
    v = pc._verdict({"trust_score": 70, "incident_history": {"advisories": [
        {"id": "GHSA-a", "kev": True, "affects_scanned_version": True},
        {"id": "GHSA-b", "kev": True, "affects_scanned_version": False},
        {"id": "GHSA-c", "affects_scanned_version": True}]}})
    assert v["kev"] == ["GHSA-a"]


def test_dev_script_that_already_passes_host(hook, monkeypatch, capsys, tmp_path):  # noqa: F811
    mod, pc = hook
    out, calls = _go(mod, pc, monkeypatch, capsys, "npm run dev",
                     _project(tmp_path, dev="vite --host"))
    assert "vite@7.3.1" in out.get("systemMessage", "")


@pytest.mark.parametrize("config,warns", [
    ("export default { server: { host: true } }", True),
    ("export default defineConfig({ server: { port: 5173, host: '0.0.0.0' } })", True),
    ("export default { server: { host: 'localhost' } }", False),
    ("export default { preview: { port: 1 } }", False),
])
def test_vite_config_server_host(hook, monkeypatch, capsys, tmp_path, config, warns):  # noqa: F811
    mod, pc = hook
    proj = _project(tmp_path)
    (proj / "vite.config.ts").write_text(config)
    out, _ = _go(mod, pc, monkeypatch, capsys, "npm run dev", proj)
    assert bool(out) is warns


def test_cd_into_subproject_reads_its_vite(hook, monkeypatch, capsys, tmp_path):  # noqa: F811
    mod, pc = hook
    _project(tmp_path / "web", vite="7.2.0")
    (tmp_path / "package.json").write_text("{}")
    out, calls = _go(mod, pc, monkeypatch, capsys, "cd web && vite --host", tmp_path)
    assert calls == [("vite", "7.2.0", True)] and "vite@7.2.0" in out["systemMessage"]


def test_grade_read_skips_adoption_and_is_time_bounded(hook, monkeypatch, capsys, tmp_path):  # noqa: F811
    mod, pc = hook
    seen = {}

    def scan(t, force=False, stored=False):
        seen["timeout"] = pc.TIMEOUT
        seen["deadline"] = list(getattr(pc, "_DEADLINE", []))
        return {"kev": []}
    monkeypatch.setattr(pc, "_scan", scan)
    before = pc.TIMEOUT
    proj = _project(tmp_path)
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(
        {"hook_event_name": "PreToolUse", "tool_name": "Bash",
         "tool_input": {"command": "vite --host"}, "cwd": str(proj)})))
    mod.main()
    assert seen["timeout"] == mod.VITE_FETCH_TIMEOUT and pc.TIMEOUT == before
    import time as _t
    assert seen["deadline"] and seen["deadline"][-1] - _t.monotonic() < pc.ADOPTION_MIN_LEFT


@pytest.mark.parametrize("fails", [False, True])
def test_grade_read_leaves_no_timeout_behind_when_there_was_none(
        hook, monkeypatch, tmp_path, fails):  # noqa: F811
    mod, pc = hook
    monkeypatch.delattr(pc, "TIMEOUT")
    seen = {}

    def scan(t, force=False, stored=False):
        seen["timeout"] = pc.TIMEOUT
        if fails:
            raise RuntimeError("down")
        return {"kev": ["GHSA-p4f5-76q4-ffq7"]}
    monkeypatch.setattr(pc, "_scan", scan)
    lines = mod._vite_host_lines("vite --host", str(_project(tmp_path)), pc)
    assert seen["timeout"] == mod.VITE_FETCH_TIMEOUT
    assert not hasattr(pc, "TIMEOUT")  # deleted again, not left at the temporary 4s
    assert bool(lines) is not fails


def test_grade_read_restores_timeout_after_a_failed_read(hook, monkeypatch, tmp_path):  # noqa: F811
    mod, pc = hook
    monkeypatch.setattr(pc, "TIMEOUT", 9)
    seen = {}

    def scan(t, force=False, stored=False):
        seen["timeout"] = pc.TIMEOUT
        raise RuntimeError("down")
    monkeypatch.setattr(pc, "_scan", scan)
    assert mod._vite_host_lines("vite --host", str(_project(tmp_path)), pc) == []
    assert seen["timeout"] == mod.VITE_FETCH_TIMEOUT
    assert pc.TIMEOUT == 9


@pytest.mark.parametrize("cmd", ["sudo vite --host", "cross-env A=1 vite --host",
                                 "env NODE_ENV=dev vite --host 0.0.0.0"])
def test_wrapped_vite_warns(hook, monkeypatch, capsys, tmp_path, cmd):  # noqa: F811
    mod, pc = hook
    out, _ = _go(mod, pc, monkeypatch, capsys, cmd, _project(tmp_path))
    assert "vite@7.3.1" in out.get("systemMessage", "")


def test_dev_script_wrapping_vite_warns(hook, monkeypatch, capsys, tmp_path):  # noqa: F811
    mod, pc = hook
    out, _ = _go(mod, pc, monkeypatch, capsys, "npm run dev",
                 _project(tmp_path, dev="cross-env A=1 vite --host"))
    assert "vite@7.3.1" in out.get("systemMessage", "")


@pytest.mark.parametrize("cmd", ["pnpm --filter web dev --host", "npm --prefix web run dev -- --host",
                                 "pnpm -C web dev --host"])
def test_workspace_runner_reads_member(hook, monkeypatch, capsys, tmp_path, cmd):  # noqa: F811
    mod, pc = hook
    _project(tmp_path / "web", vite="7.2.0")
    (tmp_path / "package.json").write_text("{}")
    out, calls = _go(mod, pc, monkeypatch, capsys, cmd, tmp_path)
    assert calls == [("vite", "7.2.0", True)]


@pytest.mark.parametrize("config,cmd,warns", [
    ("export default { server: { proxy: { '/api': { target: 'x' } }, host: true } }",
     "npm run dev", True),
    ("export default { server: { host: '192.168.1.20' } }", "npm run dev", True),
    ("export default { server: { proxy: { '/a': { host: '0.0.0.0' } } } }", "npm run dev", False),
    ("export default { preview: { host: true } }", "vite preview", True),
    ("export default { preview: { host: true } }", "npm run dev", False),
    ("export default { server: { host: false } }", "npm run dev", False),
])
def test_config_blocks(hook, monkeypatch, capsys, tmp_path, config, cmd, warns):  # noqa: F811
    mod, pc = hook
    proj = _project(tmp_path)
    (proj / "vite.config.js").write_text(config)
    out, _ = _go(mod, pc, monkeypatch, capsys, cmd, proj)
    assert bool(out) is warns
