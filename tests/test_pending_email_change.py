"""The email change kept across a re-auth (web/src/rebrand/lib/pendingEmailChange.ts):
sent again on the way back only for the account that asked, and only within 15
minutes. Runs the TypeScript itself (node type stripping). File-only: run with
--noconftest."""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
TS = ROOT / "web" / "src" / "rebrand" / "lib" / "pendingEmailChange.ts"
MIN = 60_000
NOW = 1_800_000_000_000
AS = "k•••@agentgraph.co"


def _run(cases: list) -> list:
    script = (
        "const m = await import(process.argv[1]);"
        "let s='';process.stdin.on('data',d=>s+=d);process.stdin.on('end',()=>{"
        "const out=JSON.parse(s).map(([raw,as,now])=>m.decodePending(raw,as,now));"
        "process.stdout.write(JSON.stringify({out,ttl:m.PENDING_TTL_MS,"
        "enc:JSON.parse(m.encodePending('n@x.co','k•••@a.co',5))}));});"
    )
    proc = subprocess.run(
        ["node", "--no-warnings", "--experimental-strip-types", "--input-type=module",
         "-e", script, str(TS)],
        input=json.dumps(cases), capture_output=True, text=True, timeout=60)
    if proc.returncode != 0 and "strip-types" in proc.stderr:
        pytest.skip("node lacks type stripping")
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout)


def _rec(to="kenne@agentavow.com", as_=AS, at=NOW) -> str:
    return json.dumps({"to": to, "as": as_, "at": at})


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_pending_change_rules():
    cases = [
        (_rec(), AS, NOW + MIN),                      # same account, a minute later
        (_rec(), AS, NOW + 15 * MIN),                 # right at the limit
        (_rec(), AS, NOW + 15 * MIN + 1),             # too old
        (_rec(), "s•••@example.com", NOW + MIN),      # someone else signed in
        (_rec(), "", NOW + MIN),                      # no account known
        (_rec(at=NOW + 10 * MIN), AS, NOW),           # from the future
        (None, AS, NOW),                              # nothing stored
        ("kenne@agentavow.com", AS, NOW),             # the old plain format
        ("{not json", AS, NOW),
        (json.dumps({"to": "", "as": AS, "at": NOW}), AS, NOW),
        (json.dumps({"to": "a@b.co", "as": AS}), AS, NOW),
    ]
    got = _run(cases)
    assert got["out"] == ["kenne@agentavow.com", "kenne@agentavow.com",
                          "", "", "", "", "", "", "", "", ""]
    assert got["ttl"] == 15 * MIN
    assert got["enc"] == {"to": "n@x.co", "as": "k•••@a.co", "at": 5}


def test_ttl_matches_the_server_reauth_window():
    import re

    config = (ROOT / "src" / "config.py").read_text()
    minutes = int(re.search(r"sensitive_action_reauth_minutes: int = (\d+)", config)[1])
    assert f"export const PENDING_TTL_MS = {minutes} * 60_000" in TS.read_text()


def test_read_once_and_masked_only():
    src = TS.read_text()
    take = src[src.index("export function takePendingEmailChange"):]
    assert take.index("sessionStorage.removeItem(KEY)") < take.index("decodePending(")
    # Only the masked address of the account is kept with it.
    assert "encodePending(to, asMasked, Date.now())" in src
