"""Checks for scripts/deploy-prod.sh: it parses, the dry run reports the health wait,
and the deadline-based wait helper succeeds late and times out."""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "deploy-prod.sh"

pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")


def _wait_until_source() -> str:
    text = SCRIPT.read_text()
    m = re.search(r"^wait_until\(\) \{.*?^\}", text, re.S | re.M)
    assert m, "wait_until helper missing"
    return m.group(0)


def test_script_parses():
    subprocess.run(["bash", "-n", str(SCRIPT)], check=True)


def test_dry_run_reports_240s_wait(tmp_path):
    key = tmp_path / "key.pem"
    key.write_text("x")
    out = subprocess.run(
        [str(SCRIPT), "--dry-run"],
        env={"AG_EC2_HOST": "203.0.113.1", "AG_SSH_KEY": str(key), "PATH": "/usr/bin:/bin"},
        capture_output=True, text=True, check=True,
    ).stdout
    assert "up to 240 seconds" in out
    assert "120 seconds" not in out


def test_wait_until_succeeds_late_and_times_out():
    prog = _wait_until_source() + """
n=0; late() { n=$((n+1)); [ $n -ge 2 ]; }
wait_until Late late 10 && echo LATE_OK
never() { false; }
wait_until Never never 1 || echo NEVER_TIMEOUT
"""
    out = subprocess.run(["bash", "-c", prog], capture_output=True, text=True, check=True).stdout
    assert "LATE_OK" in out
    assert "NEVER_TIMEOUT" in out


def test_nginx_config_is_tested_before_anything_restarts():
    """A config nginx rejects must never reach the live container. The deploy runs
    `nginx -t` in a throwaway container right after the checkout, before the backend
    is rebuilt or recreated, and fails there so the running site stays untouched."""
    src = SCRIPT.read_text()
    assert "run --rm --no-deps -T nginx nginx -t" in src
    gate = src.index("nginx_config_ok || fail")
    assert src.index("git pull --ff-only origin") < gate
    assert gate < src.index("# --- Step 3: Build backend ---")
    assert gate < src.index("docker-compose -f ${COMPOSE_FILE} up -d\"")


def _dry_run(tmp_path, *flags):
    key = tmp_path / "key.pem"
    key.write_text("x")
    return subprocess.run(
        [str(SCRIPT), "--dry-run", *flags],
        env={"AG_EC2_HOST": "203.0.113.1", "AG_SSH_KEY": str(key), "PATH": "/usr/bin:/bin"},
        capture_output=True, text=True, check=True,
    ).stdout


def test_deploy_re_signs_the_catalog_last(tmp_path):
    """The frontend build replaces web/dist and drops the signed ai-catalog.json, so
    the deploy re-signs it after the restarts and the health checks."""
    out = _dry_run(tmp_path)
    assert "Would run: ~/agentgraph/scripts/refresh_ai_catalog.sh" in out
    assert out.index("Container status") < out.index("Re-signing the AI catalog") \
        < out.index("Dry run complete")


def test_backend_only_deploy_leaves_the_catalog_alone(tmp_path):
    out = _dry_run(tmp_path, "--backend-only")
    assert "Re-signing the AI catalog" not in out


def test_catalog_refresh_never_fails_the_deploy():
    """A failed refresh warns and prints the manual command; it never calls fail."""
    text = SCRIPT.read_text()
    block = text[text.index("# --- Step 9: Re-sign the AI catalog ---"):text.index("# --- Done ---")]
    assert "fail " not in block
    assert "warn " in block and "grep -q '^VERIFIED'" in block


def test_one_deploy_at_a_time(tmp_path):
    """A second deploy refuses while the first holds the host-side lock (12-03: two
    deploys ran at once). The lock is taken after the SSH check and before the pull,
    and released on any exit."""
    text = SCRIPT.read_text()
    assert 'DEPLOY_LOCK="~/.agentavow-deploy.lock"' in text
    assert text.index("Testing SSH connectivity") < text.index("# --- One deploy at a time ---") \
        < text.index('step "Pulling latest code"')
    block = text[text.index("# --- One deploy at a time ---"):text.index('step "Pulling latest code"')]
    assert "if mkdir ${DEPLOY_LOCK}" in block
    assert "BUSY*) fail" in block
    assert "-mmin +30" in block
    # Only this run's token releases the lock; stale takeover renames first (atomic).
    assert "DEPLOY_TOKEN=" in block and "= \\\"${DEPLOY_TOKEN}\\\" ] && rm -rf ${DEPLOY_LOCK}" in block
    assert "mv ${DEPLOY_LOCK} ${DEPLOY_LOCK}.stale." in block
    out = _dry_run(tmp_path)
    assert "Would take the deploy lock" in out


def _login_check_source() -> str:
    """The Python the login step runs inside the backend container, unescaped."""
    text = SCRIPT.read_text()
    block = text[text.index("# --- Step 7: Verify login ---"):text.index("# --- Step 8:")]
    m = re.search(r"exec -T backend python3 -c '\n(.*?)'\" 2>&1\)", block, re.S)
    assert m, "login check snippet missing"
    return m.group(1).replace('\\"', '"')


@pytest.mark.parametrize(
    ("status", "marker", "code"),
    [(200, "LOGIN_OK", 0), (410, "LOGIN_PASSWORDS_OFF", 0), (500, "LOGIN_FAIL", 1)],
)
def test_real_login_check_accepts_410_when_passwords_are_off(tmp_path, status, marker, code):
    """With ADMIN_PASSWORD set, a 410 (password sign-in off) is not a failed deploy."""
    import os
    import sys

    (tmp_path / "httpx.py").write_text(
        "class _R:\n"
        f"    status_code = {status}\n"
        "    text = 'body'\n"
        "def post(*a, **k):\n"
        "    return _R()\n"
    )
    env = {**os.environ, "PYTHONPATH": str(tmp_path), "ADMIN_PASSWORD": "x",
           "ADMIN_EMAIL": "a@example.com"}
    proc = subprocess.run(
        [sys.executable, "-c", _login_check_source()],
        env=env, capture_output=True, text=True, cwd=tmp_path,
    )
    assert marker in proc.stdout
    assert proc.returncode == code


def test_login_step_treats_passwords_off_as_ok():
    text = SCRIPT.read_text()
    block = text[text.index("# --- Step 7: Verify login ---"):text.index("# --- Step 8:")]
    assert '-e "LOGIN_PASSWORDS_OFF"' in block
    assert 'grep -q "LOGIN_PASSWORDS_OFF"; then' in block
