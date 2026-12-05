"""github-action/scan.sh: the Sandbox line and the fail_on_behavioral gate.

Runs the real script with a fake ``curl`` on PATH that writes a canned API response,
so the jq parsing and the exit codes are what is tested. Needs bash + jq.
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


def _run(tmp_path: Path, response: dict, **env: str) -> subprocess.CompletedProcess:
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    fixture = tmp_path / "resp.json"
    fixture.write_text(json.dumps(response))
    curl = bindir / "curl"
    # mimic `curl -s -o <file> -w "%{http_code}" <url>`: write the fixture, print 200
    curl.write_text(
        "#!/usr/bin/env bash\n"
        "out=''\nwhile [ $# -gt 0 ]; do case \"$1\" in -o) out=\"$2\"; shift;; esac; shift; done\n"
        f"[ -n \"$out\" ] && cp '{fixture}' \"$out\"\n"
        "printf 200\n")
    curl.chmod(curl.stat().st_mode | stat.S_IEXEC)
    full_env = {
        **os.environ, "PATH": f"{bindir}:{os.environ['PATH']}",
        "REPO_OWNER": "acme", "REPO_NAME": "tool", "COMMENT_ON_PR": "false",
        "GITHUB_STEP_SUMMARY": str(tmp_path / "summary.md"),
    }
    full_env.update(env)
    return subprocess.run(
        ["bash", str(SCRIPT)], env=full_env, capture_output=True, text=True, timeout=60)


def _resp(behavioral=None) -> dict:
    r = {"score": 88, "summary": "ok", "categories": {"Code Safety": 90},
         "findings": {"critical": 0, "high": 0, "medium": 1, "low": 0}}
    if behavioral is not None:
        r["behavioral"] = behavioral
    return r


def test_reads_the_real_api_field_names(tmp_path):
    """The live response carries trust_score / scan_result / category_scores and a
    findings object with a total. Until 2026-10-02 the script read `score`, `summary`
    and `categories`, which the API never sent, and posted 0/100 Blocked on every PR."""
    live = {"trust_score": 99, "security_score": 99, "trust_tier": "verified",
            "scan_result": "clean",
            "category_scores": {"secret_hygiene": 100, "code_safety": 97},
            "findings": {"critical": 0, "high": 0, "medium": 0, "total": 1,
                         "categories": {"dependency": 1}, "items": []},
            "deprecation": None}
    p = _run(tmp_path, live)
    assert p.returncode == 0, p.stderr
    assert "Trust score: 99/100 (tier: Verified)" in p.stdout
    assert "Findings: 0 critical, 0 high, 0 medium, 1 low" in p.stdout
    summary = (tmp_path / "summary.md").read_text()
    assert "### Safe to connect" in summary  # the phrase leads (decided locally: no `decision`)
    assert "**Trust score 99/100** (tier: Verified) — Clean — no blocking findings" in summary
    assert "| secret hygiene | 100 |" in summary and "| code safety | 97 |" in summary
    assert "No summary available" not in summary


def test_deprecated_summary_and_gate_use_the_real_score(tmp_path):
    live = {"trust_score": 55, "scan_result": "warning", "category_scores": {},
            "findings": {"critical": 0, "high": 1, "medium": 2, "total": 3},
            "deprecation": {"reason": "package deprecated"}}
    p = _run(tmp_path, live, FAIL_ON_FINDINGS="true", MIN_SCORE="80")
    assert p.returncode == 1
    assert "Trust score 55 is below minimum threshold 80" in p.stderr + p.stdout
    assert "Deprecated upstream" in (tmp_path / "summary.md").read_text()


def test_response_without_a_score_is_an_error_not_a_verdict(tmp_path):
    p = _run(tmp_path, {"detail": "Not Found"})
    assert p.returncode == 1
    assert "carried no trust_score" in p.stdout + p.stderr
    assert not (tmp_path / "summary.md").exists()


def test_sandbox_line_when_the_run_completed(tmp_path):
    b = {"ran": True, "plan": "npm-mcp",
         "exercise": {"launch_ok": True,
                      "calls": [{"tool": "read"}, {"tool": "write"}, {"tool": "read"}]},
         "findings": [{"rule": "behavioral_undeclared_egress", "severity": "medium"}],
         "unexpected_egress": ["evil.net"]}
    p = _run(tmp_path, _resp(b))
    assert p.returncode == 0, p.stderr
    assert ("Sandbox (gVisor, signed): called 2 tool(s), 1 behavioral finding(s), "
            "unexpected egress: evil.net") in p.stdout
    assert "Sandbox (gVisor, signed): called 2 tool(s)" in (tmp_path / "summary.md").read_text()


def test_sandbox_line_clean_run_and_pending(tmp_path):
    p = _run(tmp_path, _resp({"ran": True, "plan": "pypi", "findings": [],
                               "unexpected_egress": [], "exercise": None}))
    assert ("Sandbox (gVisor, signed): plan pypi, 0 tool(s) exercised, 0 behavioral finding(s), "
            "no unexpected egress") in p.stdout
    p = _run(tmp_path, _resp({"ran": False, "pending": True}))
    assert "Sandbox: running now" in p.stdout
    (tmp_path / "summary.md").unlink()  # the step summary is appended to across runs
    p = _run(tmp_path, _resp(None))
    assert "Sandbox:" not in p.stdout
    assert "Sandbox:" not in (tmp_path / "summary.md").read_text()
    assert p.returncode == 0


def test_fail_on_behavioral_gates_only_high_and_critical(tmp_path):
    severe = {"ran": True, "plan": "npm", "exercise": None, "unexpected_egress": [],
              "findings": [{"rule": "canary_exfil", "severity": "critical"}]}
    p = _run(tmp_path, _resp(severe), FAIL_ON_BEHAVIORAL="true")
    assert p.returncode == 1
    assert "::error::Sandbox observed 1 high/critical behavioral finding(s)" in p.stdout
    # default off: the same response passes
    assert _run(tmp_path, _resp(severe)).returncode == 0
    # a medium-only run passes even when opted in
    medium = dict(severe, findings=[{"rule": "x", "severity": "medium"}])
    assert _run(tmp_path, _resp(medium), FAIL_ON_BEHAVIORAL="true").returncode == 0
    # pending / absent never fail
    assert _run(tmp_path, _resp({"ran": False, "pending": True}),
                FAIL_ON_BEHAVIORAL="true").returncode == 0
    assert _run(tmp_path, _resp(None), FAIL_ON_BEHAVIORAL="true").returncode == 0



def test_sandbox_line_names_a_non_start_a_leak_and_the_score_effect(tmp_path):
    b = {"ran": True, "plan": "npm-mcp", "exercise": {"launch_ok": False, "calls": []},
         "grade_summary": {"start_reason": "needs_credentials"}, "findings": [],
         "unexpected_egress": []}
    p = _run(tmp_path, _resp(b))
    assert "server not started (needs credentials) — not a finding" in p.stdout
    leak = {"ran": True, "plan": "npm-mcp",
            "exercise": {"launch_ok": True, "calls": [{"tool": "a"}]},
            "findings": [{"rule": "credential_canary_exfiltrated", "severity": "critical"}],
            "canary_exfil": [{"via": "dns", "host": "x.evil.net"}], "unexpected_egress": []}
    resp = _resp(leak)
    resp["behavioral_score_effect"] = {"applied": True, "delta": -45}
    p = _run(tmp_path, resp)
    assert "CANARY CREDENTIAL LEAKED" in p.stdout
    assert "trust score -45 from the sandbox" in p.stdout


# --- the three-phrase answer and fail_on -----------------------------------------------

def _decided(decision, reason, **extra):
    return {"trust_score": 70, "scan_result": "warnings", "category_scores": {},
            "findings": {"critical": 0, "high": 1, "medium": 0, "total": 1},
            "decision": decision, "decision_reason": reason, "decision_final": True, **extra}


def test_phrase_is_printed_first_with_its_reason_and_certified(tmp_path):
    p = _run(tmp_path, _decided("safe", "nothing found in 40 files",
                                certified={"eligible": True}, certified_mark=True))
    assert p.returncode == 0, p.stderr
    lines = [ln for ln in p.stdout.splitlines() if ln and not ln.startswith(("::", "Scanning"))]
    assert lines[0] == "Safe to connect · Certified — nothing found in 40 files"
    summary = (tmp_path / "summary.md").read_text()
    assert "### Safe to connect · Certified\nnothing found in 40 files" in summary
    # raw eligibility without the mark (e.g. beside Review) prints no Certified
    p = _run(tmp_path, _decided("review", "one high finding: eval",
                                certified={"eligible": True}))
    assert "Review before you connect — one high finding: eval" in p.stdout
    assert "Certified" not in p.stdout


def test_fail_on_defaults_to_do_not_connect(tmp_path):
    review = _run(tmp_path, _decided("review", "one high finding: eval"))
    assert review.returncode == 0  # review never fails by default
    block = _run(tmp_path, _decided("do_not_connect", "a planted credential left the sandbox"))
    assert block.returncode == 1
    assert "Do not connect — a planted credential left the sandbox" in block.stdout + block.stderr


def test_fail_on_review_and_none(tmp_path):
    assert _run(tmp_path, _decided("review", "x"), FAIL_ON="review").returncode == 1
    assert _run(tmp_path, _decided("safe", "x"), FAIL_ON="review").returncode == 0
    assert _run(tmp_path, _decided("do_not_connect", "x"), FAIL_ON="none").returncode == 0


def test_min_score_no_longer_defaults_to_60_but_still_works_when_set(tmp_path):
    # 55 with fail_on_findings alone: the legacy floor is now 51, so it passes
    assert _run(tmp_path, _decided("safe", "x", trust_score=55),
                FAIL_ON_FINDINGS="true").returncode == 0
    assert _run(tmp_path, _decided("safe", "x", trust_score=55),
                FAIL_ON_FINDINGS="true", MIN_SCORE="60").returncode == 1


def test_older_response_without_decision_falls_back_to_the_rule(tmp_path):
    crit = {"trust_score": 40, "findings": {"critical": 1, "high": 0, "medium": 0, "total": 1}}
    p = _run(tmp_path, crit)
    assert p.returncode == 1 and "Do not connect" in p.stdout + p.stderr


def test_scan_call_sends_the_agentavow_action_user_agent(tmp_path):
    """The call to agentavow.com identifies itself as agentavow-action/<version>, the
    prefix src/traffic_class.py counts as our own client, not as anonymous curl."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    log = tmp_path / "curl-args.txt"
    fixture = tmp_path / "resp.json"
    fixture.write_text(json.dumps(_resp()))
    curl = bindir / "curl"
    curl.write_text(
        "#!/usr/bin/env bash\n"
        f"printf '%s\\n' \"$@\" >> '{log}'\n"
        "out=''\nwhile [ $# -gt 0 ]; do case \"$1\" in -o) out=\"$2\"; shift;; esac; shift; done\n"
        f"[ -n \"$out\" ] && cp '{fixture}' \"$out\"\n"
        "printf 200\n")
    curl.chmod(curl.stat().st_mode | stat.S_IEXEC)
    env = {**os.environ, "PATH": f"{bindir}:{os.environ['PATH']}",
           "REPO_OWNER": "acme", "REPO_NAME": "tool", "COMMENT_ON_PR": "false",
           "GITHUB_STEP_SUMMARY": str(tmp_path / "summary.md")}
    subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True, timeout=60)
    args = log.read_text().splitlines()
    i = args.index("-A")
    assert args[i + 1].startswith("agentavow-action/")
    assert args[i + 1] != "agentavow-action/"
    assert any(a.startswith("https://agentavow.com/") for a in args)


def test_fail_on_reads_effective_decision(tmp_path):
    """A Safe repo whose skill collection is Do not connect (PR #560): the API's
    effective_decision is the answer the Action gates on; decision stays the repo's."""
    resp = {"trust_score": 92, "trust_tier": "trusted", "scan_result": "clean",
            "decision": "safe", "decision_reason": "nothing found in 40 files",
            "effective_decision": "do_not_connect",
            "effective_reason": "its skill bad: one critical finding in its code: key",
            "certified_mark": True,
            "findings": {"critical": 0, "high": 0, "medium": 0, "total": 0, "items": []}}
    resp["skill_collection"] = {"trust_score": 30, "decision": "do_not_connect",
                                "report_url": "https://agentavow.com/check/skill/acme/tool"}
    p = _run(tmp_path, resp, FAIL_ON="do_not_connect")
    assert p.returncode == 1, p.stdout
    out = p.stdout
    # The skill's answer leads with its own reason and score ...
    assert "Do not connect — its skill bad: one critical finding in its code: key" in out
    assert "(its skills' answer, trust score 30/100: https://agentavow.com/check/skill/acme/tool)" \
        in out
    # ... and the repo's score and tier sit under the repository's own answer.
    assert "The repository itself: Safe to connect — nothing found in 40 files" in out
    assert "Repository trust score: 92/100 (tier: Trusted)" in out
    assert "\nTrust score: 92/100" not in out
    done = _run(tmp_path, resp, FAIL_ON="none")
    assert done.returncode == 0
    assert "complete. Do not connect (its skills) · repository 92/100" in done.stdout
    summary = (tmp_path / "summary.md").read_text()
    assert "### Do not connect\n" in summary and "Certified" not in summary
    assert "**The repository itself: Safe to connect" in summary
    assert "**Repository trust score 92/100** (tier: Trusted)" in summary
    # The same response without the new fields (an older API) still passes as Safe.
    old = {k: v for k, v in resp.items() if not k.startswith("effective_")}
    assert _run(tmp_path, old, FAIL_ON="do_not_connect").returncode == 0
