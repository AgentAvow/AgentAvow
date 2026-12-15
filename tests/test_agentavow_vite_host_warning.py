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
    "pnpm dev --host", "cd web && vite dev --host=0.0.0.0",
])
def test_exposed_exploited_vite_warns(hook, monkeypatch, capsys, tmp_path, cmd):  # noqa: F811
    mod, pc = hook
    out, calls = _go(mod, pc, monkeypatch, capsys, cmd, _project(tmp_path))
    msg = out.get("systemMessage", "")
    assert "vite@7.3.1" in msg and "actively exploited" in msg
    assert msg.startswith("AgentAvow checked this before it runs:")
    assert calls == [("vite", "7.3.1", True)]
    assert "permissionDecision" not in json.dumps(out)  # warn-only


@pytest.mark.parametrize("cmd", [
    "vite", "vite --host localhost", "npx vite --host 127.0.0.1", "npm run build -- --host",
    "echo --host",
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
