"""Test helper: the person's own settings for the plugin hooks' protection switches.

The hooks find the account's home folder through ``pwd`` (not $HOME), so tests point
``pwd.getpwuid`` at a throwaway folder and write the settings there. Nothing reads or
writes the real home folder.
"""
from __future__ import annotations

import json
import pathlib
import types


def point_home(monkeypatch, home: pathlib.Path) -> pathlib.Path:
    """Make the hooks' account home ``home`` (created if missing)."""
    import pwd

    home.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(pwd, "getpwuid", lambda uid: types.SimpleNamespace(pw_dir=str(home)))
    return home


def own_settings(monkeypatch, home: pathlib.Path, *, env: dict | None = None,
                 config: dict | None = None, also_set: bool = True) -> None:
    """Write ``env`` into <home>/.claude/settings.json and ``config`` into
    <home>/.config/agentavow/config, point the hooks at <home>, and (``also_set``) put
    the same values in the environment, as Claude Code does for its settings' env."""
    point_home(monkeypatch, home)
    if env is not None:
        (home / ".claude").mkdir(parents=True, exist_ok=True)
        (home / ".claude" / "settings.json").write_text(json.dumps({"env": env}))
    if config is not None:
        folder = home / ".config" / "agentavow"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "config").write_text("".join(f"{k}={v}\n" for k, v in config.items()))
    if also_set:
        for k, v in {**(env or {}), **(config or {})}.items():
            monkeypatch.setenv(k, str(v))
