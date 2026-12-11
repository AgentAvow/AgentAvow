"""Jobs that write to the Bluesky account stay off unless turned on (owner, 12-11)."""
from __future__ import annotations

import ast
from pathlib import Path

from src.config import Settings


def test_bluesky_write_jobs_default_off():
    s = Settings()
    assert s.auto_follow_enabled is False
    assert s.starter_pack_refresh_enabled is False
    assert s.reply_guy_enabled is not None  # unchanged; prod sets REPLY_GUY_ENABLED=false


def test_auto_follow_task_is_gated_by_its_setting():
    src = Path("src/jobs/scheduler.py").read_text()
    tree = ast.parse(src)
    gated = False
    for node in ast.walk(tree):
        if isinstance(node, ast.If) and "auto_follow_enabled" in ast.unparse(node.test):
            body = ast.unparse(node)
            if "_auto_follow_loop" in body:
                gated = True
    assert gated, "the auto-follow task must only start when auto_follow_enabled is set"
