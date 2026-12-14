"""github-action/scan.sh waits while the API answers 202 "checking" instead of
failing the job (a repo not checked recently is scanned on first request).

Runs the real script with a fake ``curl`` (202 for the first N calls, then 200) and a
fake ``sleep`` on PATH. Needs bash + jq.
"""
from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "github-action" / "scan.sh"

pytestmark = pytest.mark.skipif(
    shutil.which("jq") is None or shutil.which("bash") is None, reason="needs bash + jq")


def _exe(path: Path, body: str) -> None:
    path.write_text("#!/usr/bin/env bash\n" + body)
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


def _run(tmp_path: Path, checking_calls: int, **env: str) -> subprocess.CompletedProcess:
    bindir = tmp_path / "bin"
    bindir.mkdir()
    checking = tmp_path / "checking.json"
    checking.write_text(json.dumps({"state": "checking", "retry_after": 15}))
    done = tmp_path / "done.json"
    done.write_text(json.dumps({"trust_score": 90, "scan_result": "clean",
                                "findings": {"critical": 0, "high": 0, "medium": 0,
                                             "low": 0}}))
    calls = tmp_path / "calls"
    calls.write_text("0")
    _exe(bindir / "curl",
         "out=''\nwhile [ $# -gt 0 ]; do case \"$1\" in -o) out=\"$2\"; shift;; esac; "
         "shift; done\n"
         f"n=$(cat '{calls}'); n=$((n+1)); echo $n > '{calls}'\n"
         f"if [ $n -le {checking_calls} ]; then cp '{checking}' \"$out\"; printf 202; "
         f"else cp '{done}' \"$out\"; printf 200; fi\n")
    _exe(bindir / "sleep", f"echo \"$1\" >> '{tmp_path / 'slept'}'\n")
    full_env = {
        **os.environ, "PATH": f"{bindir}:{os.environ['PATH']}",
        "REPO_OWNER": "acme", "REPO_NAME": "tool", "COMMENT_ON_PR": "false",
        "GITHUB_STEP_SUMMARY": str(tmp_path / "summary.md"),
    }
    full_env.update(env)
    return subprocess.run(
        ["bash", str(SCRIPT)], env=full_env, capture_output=True, text=True, timeout=60)


def test_waits_through_checking_then_reports(tmp_path):
    r = _run(tmp_path, checking_calls=2)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "still checking" in r.stdout
    assert (tmp_path / "slept").read_text().split() == ["15", "15"]
    assert (tmp_path / "calls").read_text().strip() == "3"


def test_gives_up_with_a_clear_message_after_the_wait_budget(tmp_path):
    r = _run(tmp_path, checking_calls=99, CHECK_WAIT_MAX="40")
    assert r.returncode == 1
    assert "still checking acme/tool after 30s" in r.stdout
