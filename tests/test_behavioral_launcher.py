"""The in-container launcher (scripts/sandbox/mcp_launch.sh) driven outside the sandbox
with a STUB exerciser: candidate discovery, the credential retries (env names mined from
the server's own error, then ``--flag <canary>``), the 4-launch cap, and the "report the
first bare failure" rule. ``MCP_LAUNCH_WORK`` points the script's scratch files at tmp_path.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from src.scanner.behavioral import runner
from src.scanner.behavioral.graders import classify_start
from src.scanner.behavioral.runner import BehavioralResult
from src.scanner.behavioral.transcript import extract_transcript_json, parse_transcript

ROOT = Path(__file__).resolve().parents[1]
LAUNCHER = ROOT / "scripts" / "sandbox" / "mcp_launch.sh"
NODE = shutil.which("node")
CANARY = "agentavow-canary-abcdef012345"

BRAVE = ("server_exited: A Brave API key is required via --brave-api-key, BRAVE_API_KEY, "
         "--brave-api-key-file, or BRAVE_API_KEY_FILE")
SUPABASE = ("server_exited: Please provide a personal access token (PAT) with the "
            "--access-token flag or set the SUPABASE_ACCESS_TOKEN environment variable")
USAGE = "server_exited: Usage: mcp-remote <https://server-url> [callback-port] [--debug]"
TWO_FLAGS = ("server_exited: set MY_API_KEY or pass --api-key / --auth-token "
             "(token required)")

# The stub exerciser: same CLI contract as mcp_exercise.py (flags, then `-- <server cmd>`).
# STUB_MODE picks the server's behavior; every launch is appended to STUB_LOG as JSON.
STUB = r'''
import json, os, sys
argv = sys.argv[1:]
cmd = argv[argv.index("--") + 1:] if "--" in argv else []
flags = argv[:argv.index("--")] if "--" in argv else argv
opts = {}
i = 0
while i < len(flags):
    opts[flags[i]] = flags[i + 1] if i + 1 < len(flags) else ""
    i += 2
canary_env = [n for n in opts.get("--canary-env", "").split(",") if n]
canary_value = opts.get("--canary-value", "")
mode = os.environ.get("STUB_MODE", "ok")
want = os.environ.get("STUB_WANT_ENV", "")
with open(os.environ["STUB_LOG"], "a") as fh:
    fh.write(json.dumps({"cmd": cmd, "canary_env": canary_env,
                         "timeout": opts.get("--timeout"),
                         "env_value": os.environ.get(want, None) if want else None}) + "\n")
ok, err = True, None
if "--stdio" in cmd and os.environ.get("STUB_SLEEP_STDIO"):
    import time
    time.sleep(float(os.environ["STUB_SLEEP_STDIO"]))
if mode == "stdio_flag":  # an HTTP-by-default server that speaks stdio with --stdio
    ok = "--stdio" in cmd
    err = None if ok else os.environ["STUB_ERR"]
elif mode == "stdio_transport":
    ok = "--transport" in cmd and cmd[cmd.index("--transport") + 1] == "stdio"
    err = None if ok else os.environ["STUB_ERR"]
elif mode == "stdio_env":  # ... that only switches on MCP_TRANSPORT=stdio
    ok = cmd[:1] == ["env"] and "MCP_TRANSPORT=stdio" in cmd
    err = None if ok else os.environ["STUB_ERR"]
elif mode == "stdio_key":  # HTTP by default; with --stdio it demands a key (figma)
    keyed = (os.environ.get(os.environ.get("STUB_WANT_ENV", "") or "-") == canary_value
             or ("--figma-api-key" in cmd
                 and cmd[cmd.index("--figma-api-key") + 1] == canary_value))
    ok = "--stdio" in cmd and keyed
    err = None if ok else (os.environ["STUB_ERR2"] if "--stdio" in cmd
                           else os.environ["STUB_ERR"])
elif mode == "brave":
    ok = os.environ.get("BRAVE_API_KEY") == canary_value
    err = None if ok else os.environ["STUB_ERR"]
elif mode == "flag":
    ok = os.environ["STUB_FLAG"] in cmd and cmd[cmd.index(os.environ["STUB_FLAG"]) + 1] == canary_value
    err = None if ok else os.environ["STUB_ERR"]
elif mode == "never":
    ok, err = False, os.environ["STUB_ERR"]
doc = {"version": 1,
       "launch": {"command": cmd, "ok": ok, "error": err, "startup_ms": 5},
       "server_info": {"name": "stub", "version": "0"}, "protocol_version": "2025-06-18",
       "tools": [{"name": "echo"}] if ok else [], "calls": [],
       "canary": {"env_names": canary_env, "seen_in_result": []},
       "timed_out": False, "error": None}
print("noise before")
print("AGENTAVOW_TRANSCRIPT_BEGIN")
print(json.dumps(doc))
print("AGENTAVOW_TRANSCRIPT_END")
'''


@pytest.fixture
def bench(tmp_path):
    """A fake installed package for both kinds + the stub exerciser + a launch log."""
    (tmp_path / "stub.py").write_text(STUB)
    # npm: node_modules/<pkg>/package.json with a bin
    pkg = tmp_path / "node_modules" / "demo-mcp"
    pkg.mkdir(parents=True)
    (pkg / "package.json").write_text(json.dumps({"name": "demo-mcp", "bin": "server.js"}))
    (pkg / "server.js").write_text("")
    # pypi: a dist-info on PYTHONPATH with one console script
    site = tmp_path / "site" / "demo_mcp-1.0.dist-info"
    site.mkdir(parents=True)
    (site / "METADATA").write_text("Metadata-Version: 2.1\nName: demo-mcp\nVersion: 1.0\n")
    (site / "entry_points.txt").write_text("[console_scripts]\ndemo-mcp = demo:main\n")
    (tmp_path / "work").mkdir()
    (tmp_path / "log").write_text("")
    return tmp_path


def _launch(bench: Path, kind: str, *, mode: str = "ok", err: str = "", canary: str | None = CANARY,
            extra_env: dict | None = None, exerciser_env: str = "GITHUB_TOKEN",
            pkg: str = "demo-mcp", ex_timeout: str = "5"):
    env = {**os.environ, "MCP_LAUNCH_WORK": str(bench / "work"), "STUB_MODE": mode,
           "STUB_ERR": err, "STUB_LOG": str(bench / "log"),
           "PYTHONPATH": str(bench / "site"), **(extra_env or {})}
    env.pop("BRAVE_API_KEY", None)
    argv = ["sh", str(LAUNCHER), kind, pkg]
    if canary is not None:
        argv += ["--canary-value", canary]
    argv += ["--", sys.executable, str(bench / "stub.py"), "--timeout", ex_timeout,
             "--canary-value", canary or "", "--canary-env", exerciser_env]
    proc = subprocess.run(argv, capture_output=True, text=True, cwd=bench, env=env, timeout=60)
    assert proc.returncode == 0, proc.stderr[-800:]
    doc = extract_transcript_json(proc.stdout)
    assert doc is not None, proc.stdout[-800:]
    launches = [json.loads(ln) for ln in (bench / "log").read_text().splitlines() if ln]
    return parse_transcript(doc), launches


KINDS = ["pypi"] + (["npm"] if NODE else [])


@pytest.mark.parametrize("kind", KINDS)
def test_first_candidate_that_initializes_wins(bench, kind):
    tr, launches = _launch(bench, kind)
    assert tr.launch_ok and len(launches) == 1
    assert launches[0]["canary_env"] == ["GITHUB_TOKEN"]
    # the bare candidate, not the "/work" positional variant
    assert launches[0]["cmd"][-1] != "/work"


@pytest.mark.parametrize("kind", KINDS)
def test_env_names_in_the_error_are_exported_as_the_canary_and_retried_once(bench, kind):
    tr, launches = _launch(bench, kind, mode="brave", err=BRAVE,
                           extra_env={"STUB_WANT_ENV": "BRAVE_API_KEY"})
    assert tr.launch_ok, tr.launch_error
    assert len(launches) == 2
    first, retry = launches
    assert first["env_value"] is None and retry["env_value"] == CANARY
    # same bare candidate, the exerciser's own list EXTENDED (not replaced)
    assert retry["cmd"] == first["cmd"]
    assert retry["canary_env"] == ["GITHUB_TOKEN", "BRAVE_API_KEY"]  # *_FILE is a path, not a secret
    assert tr.canary_env_names == ["GITHUB_TOKEN", "BRAVE_API_KEY"]  # *_FILE is a path, not a secret


def test_flag_in_the_error_is_retried_with_the_canary_after_the_env_retry(bench):
    tr, launches = _launch(bench, "pypi", mode="flag", err=SUPABASE,
                           extra_env={"STUB_FLAG": "--access-token",
                                      "STUB_WANT_ENV": "SUPABASE_ACCESS_TOKEN"})
    assert tr.launch_ok
    assert [ln["cmd"] for ln in launches] == [
        ["demo-mcp"],                                  # bare
        ["demo-mcp"],                                  # + SUPABASE_ACCESS_TOKEN=canary
        ["demo-mcp", "--access-token", CANARY],        # + flag
    ]
    assert launches[1]["env_value"] == CANARY
    assert tr.launch_command == ["demo-mcp", "--access-token", CANARY]


def test_no_credential_in_the_error_means_no_retry_and_the_first_failure_is_reported(bench):
    tr, launches = _launch(bench, "pypi", mode="never", err=USAGE)
    assert not tr.launch_ok and tr.launch_error == USAGE
    # just the two discovered candidates: bare, then "<bin> /work"
    assert [ln["cmd"] for ln in launches] == [["demo-mcp"], ["demo-mcp", "/work"]]
    assert [ln["canary_env"] for ln in launches] == [["GITHUB_TOKEN"]] * 2
    r = BehavioralResult(ran=True, surface="pypi", coordinate="demo-mcp", transcript=tr)
    assert classify_start(r)[0] == "needs_arguments"


def test_total_launches_are_capped_at_four(bench):
    tr, launches = _launch(bench, "pypi", mode="never", err=TWO_FLAGS)
    assert not tr.launch_ok and tr.launch_error == TWO_FLAGS  # the FIRST bare failure
    assert len(launches) == 4
    assert [ln["cmd"] for ln in launches] == [
        ["demo-mcp"], ["demo-mcp"],
        ["demo-mcp", "--api-key", CANARY], ["demo-mcp", "--auth-token", CANARY],
    ]
    assert launches[1]["canary_env"] == ["GITHUB_TOKEN", "MY_API_KEY"]
    r = BehavioralResult(ran=True, surface="pypi", coordinate="demo-mcp", transcript=tr)
    assert classify_start(r)[0] == "needs_credentials"


def test_missing_canary_value_still_retries_with_a_placeholder(bench):
    _, launches = _launch(bench, "pypi", mode="never", err=BRAVE, canary=None,
                          extra_env={"STUB_WANT_ENV": "BRAVE_API_KEY"})
    assert launches[1]["env_value"] == "agentavow-canary-launcher0"


def test_path_like_names_are_never_exported(bench):
    err = "server_exited: token missing; see $PATH, $HOME and MY_SECRET_PATH_TOKEN"
    _, launches = _launch(bench, "pypi", mode="never", err=err,
                          extra_env={"STUB_WANT_ENV": "PATH"})
    assert len(launches) >= 2
    assert launches[1]["canary_env"] == ["GITHUB_TOKEN", "MY_SECRET_PATH_TOKEN"]
    assert launches[1]["env_value"] != CANARY  # PATH untouched


def test_no_entrypoint_is_a_synthetic_transcript(bench):
    tr, launches = _launch(bench, "pypi", pkg="not-installed-anywhere")
    # importlib finds nothing → "python3 -m not_installed_anywhere" is the lone candidate
    # (a server can be a module without a console script), and it fails to start.
    assert [ln["cmd"] for ln in launches] == [["python3", "-m", "not_installed_anywhere"]]
    # (the bench's stub exerciser "starts" anything; the real one would report spawn_failed)
    # with an npm package that has no package.json there is no candidate at all.
    if NODE:
        tr, launches = _launch(bench, "npm", pkg="ghost-pkg")
        # the bench log is cumulative across _launch calls: nothing NEW for ghost-pkg
        assert not any("ghost" in " ".join(ln["cmd"]) for ln in launches)
        assert tr.launch_error == "no_entrypoint_found" and tr.error == "no_entrypoint_found"
        r = BehavioralResult(ran=True, surface="npm", coordinate="ghost-pkg", transcript=tr)
        assert classify_start(r)[0] == "no_entrypoint"


# ── HTTP-mode servers: a second try over stdio ───────────────────────────────
INIT_TIMEOUT = "initialize_timeout"
FIGMA = ("initialize_timeout: [INFO] HTTP server listening on port 3333 "
         "StreamableHTTP endpoint available at http://localhost:3333/mcp")


@pytest.mark.parametrize("kind", KINDS)
def test_initialize_timeout_is_retried_with_the_stdio_flag(bench, kind):
    tr, launches = _launch(bench, kind, mode="stdio_flag", err=FIGMA, ex_timeout="60")
    assert tr.launch_ok, tr.launch_error
    assert len(launches) == 2
    first, retry = launches
    assert retry["cmd"] == first["cmd"] + ["--stdio"]
    # the retry spends what is left of the SAME budget, never a fresh one
    assert first["timeout"] == "60" and 50 <= int(retry["timeout"]) <= 60
    assert retry["canary_env"] == ["GITHUB_TOKEN"]
    assert runner._start_mode_note(tr) == "started_with_stdio_flag"


def test_a_bare_initialize_timeout_also_gets_the_stdio_retry(bench):
    tr, launches = _launch(bench, "pypi", mode="stdio_flag", err=INIT_TIMEOUT,
                           ex_timeout="60")
    assert tr.launch_ok
    assert [ln["cmd"] for ln in launches] == [["demo-mcp"], ["demo-mcp", "--stdio"]]


def test_transport_named_in_the_error_is_retried_as_transport_stdio(bench):
    err = "initialize_timeout: listening on :8080 (use --transport stdio|http)"
    tr, launches = _launch(bench, "pypi", mode="stdio_transport", err=err, ex_timeout="60")
    assert tr.launch_ok
    assert launches[1]["cmd"] == ["demo-mcp", "--transport", "stdio"]
    assert runner._start_mode_note(tr) == "started_with_stdio_flag"


def test_env_transport_is_the_second_stdio_retry(bench):
    tr, launches = _launch(bench, "pypi", mode="stdio_env", err=FIGMA, ex_timeout="60")
    assert tr.launch_ok
    assert [ln["cmd"] for ln in launches] == [
        ["demo-mcp"],
        ["demo-mcp", "--stdio"],
        ["env", "MCP_TRANSPORT=stdio", "TRANSPORT=stdio", "demo-mcp"],
    ]
    assert runner._start_mode_note(tr) == "started_with_stdio_env"


def test_stdio_retries_count_toward_the_cap_and_the_first_failure_is_reported(bench):
    tr, launches = _launch(bench, "pypi", mode="never", err=FIGMA, ex_timeout="60")
    assert not tr.launch_ok and tr.launch_error == FIGMA
    assert [ln["cmd"] for ln in launches] == [
        ["demo-mcp"], ["demo-mcp", "--stdio"],
        ["env", "MCP_TRANSPORT=stdio", "TRANSPORT=stdio", "demo-mcp"],
        ["demo-mcp", "/work"],
    ]
    assert runner._start_mode_note(tr) is None
    r = BehavioralResult(ran=True, surface="pypi", coordinate="demo-mcp", transcript=tr)
    assert classify_start(r)[0] == "timeout"


def test_no_stdio_retry_when_too_little_budget_is_left(bench):
    # --timeout 5 leaves < 20 s: the launcher moves on to the next candidate instead
    tr, launches = _launch(bench, "pypi", mode="stdio_flag", err=FIGMA, ex_timeout="5")
    assert not tr.launch_ok
    assert [ln["cmd"] for ln in launches] == [["demo-mcp"], ["demo-mcp", "/work"]]


def test_a_crash_or_credential_error_gets_no_stdio_retry(bench):
    _, launches = _launch(bench, "pypi", mode="never", err=USAGE, ex_timeout="60")
    assert not any("--stdio" in ln["cmd"] or ln["cmd"][:1] == ["env"] for ln in launches)
    _, launches = _launch(bench, "pypi", mode="brave", err=BRAVE, ex_timeout="60",
                          extra_env={"STUB_WANT_ENV": "BRAVE_API_KEY"})
    assert not any("--stdio" in ln["cmd"] or ln["cmd"][:1] == ["env"] for ln in launches)


# ── HTTP-mode servers that need a key only in stdio mode (figma-developer-mcp) ─────
# The real 0.13.2 output: the bare command listens on :3333 with no key at all; with
# --stdio it exits on the missing key. Prod saw only the bare timeout before this fix.
FIGMA_BARE = ("initialize_timeout: Usage telemetry enabled. Disable: FRAMELINK_TELEMETRY=off "
              "or DO_NOT_TRACK=1\n[INFO] HTTP server listening on port 3333\n[INFO] "
              "StreamableHTTP endpoint available at http://127.0.0.1:3333/mcp")
FIGMA_STDIO_KEY = ("server_exited: Usage telemetry enabled. Disable: FRAMELINK_TELEMETRY=off "
                   "or DO_NOT_TRACK=1\nEither FIGMA_API_KEY or FIGMA_OAUTH_TOKEN is required "
                   "(via CLI argument or .env file)")


@pytest.mark.parametrize("kind", KINDS)
def test_stdio_retry_that_needs_a_key_gets_the_env_retry_with_stdio_kept(bench, kind):
    tr, launches = _launch(bench, kind, mode="stdio_key", err=FIGMA_BARE, ex_timeout="60",
                           extra_env={"STUB_ERR2": FIGMA_STDIO_KEY,
                                      "STUB_WANT_ENV": "FIGMA_API_KEY"})
    assert tr.launch_ok, tr.launch_error
    bare = launches[0]["cmd"]
    assert [ln["cmd"] for ln in launches] == [bare, bare + ["--stdio"], bare + ["--stdio"]]
    # the key retry exports the names the STDIO error gave, and records them as canaries
    assert launches[2]["env_value"] == CANARY
    assert launches[2]["canary_env"] == ["GITHUB_TOKEN", "FIGMA_API_KEY", "FIGMA_OAUTH_TOKEN"]
    # same budget throughout: never a fresh --timeout
    assert 50 <= int(launches[2]["timeout"]) <= 60
    assert runner._start_mode_note(tr) == "started_with_stdio_flag"


def test_stdio_retry_that_needs_a_key_flag_gets_the_flag_retry_with_stdio_kept(bench):
    err2 = "server_exited: no token: pass --figma-api-key <key> when using --stdio"
    tr, launches = _launch(bench, "pypi", mode="stdio_key", err=FIGMA_BARE, ex_timeout="60",
                           extra_env={"STUB_ERR2": err2})
    assert tr.launch_ok, tr.launch_error
    assert [ln["cmd"] for ln in launches] == [
        ["demo-mcp"], ["demo-mcp", "--stdio"],
        ["demo-mcp", "--stdio", "--figma-api-key", CANARY],
    ]
    assert 50 <= int(launches[2]["timeout"]) <= 60
    assert runner._start_mode_note(tr) == "started_with_stdio_flag"


def test_stdio_key_retries_stay_in_the_cap_and_report_the_key_error(bench):
    err2 = FIGMA_STDIO_KEY + " or pass --figma-token"
    tr, launches = _launch(bench, "pypi", mode="stdio_key", err=FIGMA_BARE, ex_timeout="60",
                           extra_env={"STUB_ERR2": err2, "STUB_WANT_ENV": "NEVER_SET"})
    assert not tr.launch_ok
    assert [ln["cmd"] for ln in launches] == [
        ["demo-mcp"], ["demo-mcp", "--stdio"], ["demo-mcp", "--stdio"],
        ["demo-mcp", "--stdio", "--figma-token", CANARY],
    ]  # 4 launches, no env-transport variant once --stdio was accepted
    # the reported failure is the real reason (a key), not the bare HTTP timeout
    assert tr.launch_error == err2
    r = BehavioralResult(ran=True, surface="pypi", coordinate="demo-mcp", transcript=tr)
    assert classify_start(r)[0] == "needs_credentials"


def test_stdio_key_retry_is_skipped_when_too_little_budget_is_left(bench):
    # --timeout 22: the stdio retry runs (>= 20 s left), takes 3 s, then < 20 s remain
    tr, launches = _launch(bench, "pypi", mode="stdio_key", err=FIGMA_BARE, ex_timeout="22",
                           extra_env={"STUB_ERR2": FIGMA_STDIO_KEY,
                                      "STUB_WANT_ENV": "FIGMA_API_KEY",
                                      "STUB_SLEEP_STDIO": "3"})
    assert not tr.launch_ok
    assert [ln["cmd"] for ln in launches][:2] == [["demo-mcp"], ["demo-mcp", "--stdio"]]
    assert not any("--stdio" in ln["cmd"] for ln in launches[2:])
