"""The email change kept across a re-auth (web/src/rebrand/lib/pendingEmailChange.ts):
sent again on the way back only for the account that asked (its id), and only within 15
minutes. Runs the TypeScript itself (node type stripping, Node 22.6+). Locally it
skips without such a node; in CI (CI=true, set by GitHub Actions) it fails instead,
so it can't quietly stop running. File-only: run with --noconftest."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
TS = ROOT / "web" / "src" / "rebrand" / "lib" / "pendingEmailChange.ts"
MIN = 60_000
NOW = 1_800_000_000_000
AS = "6f1c2d3e-0000-4000-8000-000000000001"


def _no_node(why: str) -> None:
    """Skip locally; fail in CI, where ci.yml sets up Node 22 for this."""
    if os.environ.get("CI", "").lower() == "true":
        pytest.fail(f"{why}: CI must run this test (ci.yml sets up Node 22)")
    pytest.skip(why)


def _run(cases: list) -> list:
    if shutil.which("node") is None:
        _no_node("node not installed")
    script = (
        "const m = await import(process.argv[1]);"
        "let s='';process.stdin.on('data',d=>s+=d);process.stdin.on('end',()=>{"
        "const out=JSON.parse(s).map(([raw,as,now])=>m.decodePending(raw,as,now));"
        "process.stdout.write(JSON.stringify({out,ttl:m.PENDING_TTL_MS,"
        "enc:JSON.parse(m.encodePending('n@x.co','acct-1',5))}));});"
    )
    proc = subprocess.run(
        ["node", "--no-warnings", "--experimental-strip-types", "--input-type=module",
         "-e", script, str(TS)],
        input=json.dumps(cases), capture_output=True, text=True, timeout=60)
    if proc.returncode != 0 and ("strip-types" in proc.stderr
                                 or "Unknown file extension" in proc.stderr):
        _no_node("node lacks type stripping")
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout)


def _rec(to="kenne@agentavow.com", as_=AS, at=NOW) -> str:
    return json.dumps({"to": to, "acct": as_, "at": at})


def test_pending_change_rules():
    cases = [
        (_rec(), AS, NOW + MIN),                      # same account, a minute later
        (_rec(), AS, NOW + 15 * MIN),                 # right at the limit
        (_rec(), AS, NOW + 15 * MIN + 1),             # too old
        (_rec(), "6f1c2d3e-0000-4000-8000-000000000002", NOW + MIN),  # another account
        (_rec(), "", NOW + MIN),                      # no account known
        (json.dumps({"to": "kenne@agentavow.com", "as": "k•••@agentgraph.co", "at": NOW}),
         AS, NOW),                                    # the masked-address format
        (_rec(at=NOW + 10 * MIN), AS, NOW),           # from the future
        (None, AS, NOW),                              # nothing stored
        ("kenne@agentavow.com", AS, NOW),             # the old plain format
        ("{not json", AS, NOW),
        (json.dumps({"to": "", "acct": AS, "at": NOW}), AS, NOW),
        (json.dumps({"to": "a@b.co", "acct": AS}), AS, NOW),
    ]
    got = _run(cases)
    assert got["out"] == ["kenne@agentavow.com", "kenne@agentavow.com",
                          "", "", "", "", "", "", "", "", "", ""]
    assert got["ttl"] == 15 * MIN
    assert got["enc"] == {"to": "n@x.co", "acct": "acct-1", "at": 5}


def test_ttl_matches_the_server_reauth_window():
    import re

    config = (ROOT / "src" / "config.py").read_text()
    minutes = int(re.search(r"sensitive_action_reauth_minutes: int = (\d+)", config)[1])
    assert f"export const PENDING_TTL_MS = {minutes} * 60_000" in TS.read_text()


def test_read_once_and_bound_to_the_account_id():
    src = TS.read_text()
    take = src[src.index("export function takePendingEmailChange"):]
    assert take.index("sessionStorage.removeItem(KEY)") < take.index("decodePending(")
    # Bound to the account id, not an address.
    assert "encodePending(to, accountId, Date.now())" in src


def test_ci_sets_up_node_22_for_the_backend_test_jobs():
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    for job in ("  backend:\n", "  backend-unit:\n"):
        body = ci[ci.index(job):]
        body = body[:body.index("\n  # ", 1)] if "\n  # " in body[1:] else body
        steps = body[:body.index("run: ", body.index("name: Install dependencies"))]
        assert 'uses: actions/setup-node@v4\n        with:\n          node-version: "22"' in steps, job


def test_no_node_fails_in_ci_and_skips_locally(monkeypatch):
    from _pytest.outcomes import Failed, Skipped

    monkeypatch.setenv("CI", "true")
    with pytest.raises(Failed):
        _no_node("x")
    monkeypatch.delenv("CI")
    with pytest.raises(Skipped):
        _no_node("x")
