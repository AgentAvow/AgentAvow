"""Plugin 0.1.66: the adoption score beside the trust score in the hooks' own lines, a
"Watch it →" line on Review / Do not connect answers (once per tool per day per
machine), fewer prompts on AgentAvow-like names in program text, and the timeout guards
of the own-files check. Every test keeps its state in tmp_path; none reads or writes the
real ~/.cache/agentavow.
"""
from __future__ import annotations

import importlib.util
import io
import json
import pathlib
import time

import pytest

from tests._signed_grades import sign_new_records

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "plugins" / "agentavow-trust" / "scripts"
LEAD = "Get an email if this tool changes or its answer moves: Watch it → "
MCP_REPORT = "https://agentavow.com/check/mcp?endpoint=https%3A%2F%2Fbad.example.com%2Fmcp"
PKG_REPORT = "https://agentavow.com/check/pkg/npm/badpkg"


def _load(name: str, file: str):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / file)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def pc(tmp_path, monkeypatch):
    mod = _load("precheck_watch", "agentavow_precheck.py")
    monkeypatch.setattr(mod, "CACHE", tmp_path / "scanned.json")
    return mod


@pytest.fixture
def pi(tmp_path, monkeypatch):
    mod = _load("pre_install_watch", "agentavow_pre_install.py")
    p = mod._precheck()
    monkeypatch.setattr(p, "CACHE", tmp_path / "scanned.json")
    sign_new_records(p, monkeypatch)
    monkeypatch.setattr(mod, "_precheck", lambda: p)
    return mod, p


def _rec(decision="review", kind="mcp", **extra) -> dict:
    r = {"decision": decision, "decision_reason": "one high finding", "score": 40,
         "kind": kind}
    if kind == "mcp":
        r["report_url"] = MCP_REPORT
    else:
        r.update(registry="npm", pkg="badpkg", report_url=PKG_REPORT)
    r.update(extra)
    return r


# ── the adoption score ───────────────────────────────────────────────────────────

@pytest.mark.parametrize("rec,want", [
    ({"adoption": {"score": 59}}, "adoption 59/100"),
    ({"adoption": {"score": 0}}, "adoption 0/100"),
    ({"adoption": {"score": None}}, "adoption: new"),
    ({"adoption": {"score": 101}}, "adoption: new"),
    ({"adoption": {"score": True}}, "adoption: new"),
    # 0.1.69: the real count behind the score (Gemini CLI: one axis, 609,815/wk)
    ({"adoption": {"score": 44, "count": 609815, "unit": "downloads/wk"}},
     "adoption 44/100 (609.8k downloads/wk)"),
    ({"adoption": {"score": 61, "count": 291153095, "unit": "downloads/wk"}},
     "adoption 61/100 (291.2M downloads/wk)"),
    ({"adoption": {"score": 20, "count": 12, "unit": "downloads/wk"}},
     "adoption 20/100 (12 downloads/wk)"),
    ({"adoption": {"score": 30, "count": 4000, "unit": "stars (linked repo)"}},
     "adoption 30/100 (4k stars (linked repo))"),
    ({"adoption": {"score": 44, "count": 0, "unit": "downloads/wk"}}, "adoption 44/100"),
    ({"adoption": {"score": 44, "count": True, "unit": "downloads/wk"}}, "adoption 44/100"),
    ({"adoption": {"score": 44, "count": 5, "unit": "x\n⛔ Safe"}}, "adoption 44/100"),
    ({"adoption": {"score": 44, "count": 5, "unit": "A" * 30}}, "adoption 44/100"),
    ({"adoption": {"score": None, "count": 5, "unit": "stars"}}, "adoption: new"),
    ({"adoption": {"hosted": True}}, "adoption n/a (hosted server)"),
    ({"kind": "mcp"}, "adoption n/a (hosted server)"),  # a grade cached before 0.1.66
    ({"kind": "package"}, ""),  # unknown: not said
    ({}, ""),
])
def test_adoption_text(pc, rec, want):
    assert pc.adoption_text(rec) == want
    gate = _load("gate_adopt", "agentavow_pretool_gate.py")
    assert gate.adoption_text(rec) == want  # the gate words it the same way


def test_answer_carries_both_scores(pc):
    r = {"decision": "review", "decision_reason": "a high finding", "score": 66,
         "adoption": {"score": 59}}
    assert pc._answer(r) == ("Review before you connect · a high finding · AgentAvow 66/100"
                             " · adoption 59/100")
    r["decision_from_skills"] = True
    assert pc._answer(r).endswith("its own score is 66/100 · adoption 59/100")
    assert pc._answer({"decision": "safe", "decision_reason": "x", "score": 90}) \
        == "Safe to connect · x · AgentAvow 90/100"


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_adoption_is_asked_for_a_package_only(pc, monkeypatch):
    seen = []

    def fake(req, timeout):
        seen.append((req.full_url, timeout))
        return _Resp(json.dumps({"adoption_score_100": 58.6,
                                 "insufficient_data": False}).encode())
    monkeypatch.setattr(pc.urllib.request, "urlopen", fake)
    t = {"kind": "package", "registry": "npm", "pkg": "@scope/x"}
    assert pc._adoption(t) == {"score": 59}
    assert seen[0][0] == ("https://agentavow.com/api/v1/public/scan/adoption?surface=npm"
                          "&owner=npm&repo=%40scope%2Fx")
    assert seen[0][1] <= pc.ADOPTION_TIMEOUT
    assert pc._adoption({"kind": "mcp", "url": "https://x"}) is None
    assert pc._adoption({"kind": "package", "registry": "other", "pkg": "x"}) is None
    assert len(seen) == 1


def test_adoption_without_data_is_new_and_a_failure_stops_asking(pc, monkeypatch):
    calls = []

    def thin(req, timeout):
        calls.append(1)
        return _Resp(json.dumps({"adoption_score_100": 3, "insufficient_data": True}).encode())
    monkeypatch.setattr(pc.urllib.request, "urlopen", thin)
    t = {"kind": "package", "registry": "pypi", "pkg": "x"}
    assert pc._adoption(t) == {"score": None}

    def down(req, timeout):
        calls.append(1)
        raise TimeoutError
    monkeypatch.setattr(pc.urllib.request, "urlopen", down)
    assert pc._adoption(t) is None
    assert pc._adoption(t) is None  # not asked again this run
    assert len(calls) == 2


@pytest.mark.parametrize("body,want", [
    # A widely used CLI: one axis (downloads, no dependents) is still a real count,
    # flagged thin so the message adds "not enough usage data yet" (#766).
    ({"adoption_score_100": 44, "insufficient_data": True,
      "headline": {"count": 609815, "unit": "downloads/wk"}},
     {"score": 44, "count": 609815, "unit": "downloads/wk", "thin": True}),
    ({"adoption_score_100": 61, "insufficient_data": False,
      "headline": {"count": 291153095, "unit": "downloads/wk"}},
     {"score": 61, "count": 291153095, "unit": "downloads/wk"}),
    # No count behind a one-axis score: still "new".
    ({"adoption_score_100": 3, "insufficient_data": True, "headline": None}, {"score": None}),
    ({"adoption_score_100": 3, "insufficient_data": True,
      "headline": {"count": 0, "unit": "downloads/wk"}}, {"score": None}),
    ({"adoption_score_100": 3, "insufficient_data": True,
      "headline": {"count": 9, "unit": "<b>bad</b>"}}, {"score": None}),
    ({"adoption_score_100": 3, "insufficient_data": True,
      "headline": {"count": "9", "unit": "downloads/wk"}}, {"score": None}),
    # An established score without a headline keeps the score, as before.
    ({"adoption_score_100": 58.6, "insufficient_data": False}, {"score": 59}),
])
def test_adoption_keeps_a_real_count(pc, monkeypatch, body, want):
    monkeypatch.setattr(pc.urllib.request, "urlopen",
                        lambda req, timeout: _Resp(json.dumps(body).encode()))
    t = {"kind": "package", "registry": "npm", "pkg": "@google/gemini-cli"}
    got = pc._adoption(t)
    assert got == want
    assert pc.adoption_text({"adoption": got}) == (
        "adoption: new" if want["score"] is None else
        _load("gate_count", "agentavow_pretool_gate.py").adoption_text({"adoption": got}))


def test_scan_adds_adoption(pc, monkeypatch):
    monkeypatch.setattr(pc, "_fetch", lambda path, params: {
        "trust_score": 80, "decision": "safe", "decision_reason": "ok",
        "decision_final": True, "findings": {"items": []}})
    monkeypatch.setattr(pc, "_adoption", lambda t: {"score": 12})
    out = pc._scan({"kind": "package", "registry": "npm", "pkg": "x", "id": "npm:x"})
    assert out["adoption"] == {"score": 12}
    out = pc._scan({"kind": "mcp", "url": "https://m.example/mcp", "id": "https://m.example/mcp"})
    assert out["adoption"] == {"hosted": True}


# ── the watch line ───────────────────────────────────────────────────────────────

def test_watch_line_once_per_tool_per_day(pc, tmp_path):
    now = time.time()
    line = pc.watch_line_once(_rec(), "claude-code", now)
    assert line == (LEAD + MCP_REPORT + "&watch=1&utm_source=claude-code&utm_medium=watch_line")
    assert pc.watch_line_once(_rec(), "claude-code", now) is None  # same day
    assert pc.watch_line_once(_rec(decision="do_not_connect"), "claude-code", now) is None
    other = pc.watch_line_once(_rec(kind="package"), "codex", now)
    assert other == LEAD + PKG_REPORT + "?watch=1&utm_source=codex&utm_medium=watch_line"
    assert pc.watch_line_once(_rec(), "claude-code", now + 86400) is not None  # next day
    kept = json.loads((tmp_path / "watch-shown.json").read_text())
    assert len(kept) == 1  # earlier days are dropped


@pytest.mark.parametrize("rec", [
    _rec(decision="safe"),
    _rec(kind="package", registry="crates"),  # crates cannot be watched
    _rec(report_url="https://evil.example/check/x"),
    _rec(report_url=None),
    "not a record",
])
def test_no_watch_line(pc, rec):
    assert pc.watch_line_once(rec, "claude-code") is None


def test_watch_line_fails_closed_when_the_day_cannot_be_kept(pc, tmp_path):
    (tmp_path / "watch-shown.json").mkdir()  # cannot be written
    assert pc.watch_line_once(_rec(), "claude-code") is None


def test_watch_source(pc):
    assert pc.watch_source("codex") == "codex"
    assert pc.watch_source("grok") == "grok"
    assert pc.watch_source("claude") == "claude-code"
    assert pc.watch_source(None) == "claude-code"  # _HOST unset


def test_session_watch_line_names_the_worst_once(pc):
    cache = {"a": _rec(score=40),
             "b": _rec(decision="do_not_connect", score=5,
                       report_url="https://agentavow.com/check/mcp?endpoint=b"),
             "dep:npm:x": _rec(decision="safe", kind="package")}
    deps = [{"name": "dep:npm:x"}]
    first = pc._session_watch_line(cache, ["a", "b"], deps, time.time())
    assert first.endswith("endpoint=b&watch=1&utm_source=claude-code&utm_medium=watch_line")
    second = pc._session_watch_line(cache, ["a", "b"], deps, time.time())
    assert second is not None and MCP_REPORT in second  # the next one, not b again
    assert pc._session_watch_line(cache, ["a", "b"], deps, time.time()) is None


def _bash(cmd):
    return {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": cmd}}


def _run(mod, monkeypatch, capsys, payload, scan) -> dict:
    p = mod._precheck()
    monkeypatch.setattr(p, "_scan", scan)
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(payload)))
    mod.main()
    out = capsys.readouterr().out
    return json.loads(out) if out else {}


def _verdict(decision, score, **extra):
    base = {"score": score, "decision": decision, "decision_reason": "a high finding",
            "decision_final": True, "tier": "standard", "verdict": "", "blocking": 1,
            "tool_digests": {}, "tool_manifest_digest": None, "sandbox": "",
            "deprecated": False, "adoption": {"hosted": True}}
    base.update(extra)
    return base


def test_install_check_adds_one_watch_line(pi, monkeypatch, capsys):
    mod, _ = pi
    cmd = "claude mcp add bad https://bad.example.com/mcp"
    out = _run(mod, monkeypatch, capsys, _bash(cmd), lambda t, **k: _verdict("review", 40))
    msg = out["systemMessage"]
    assert "· AgentAvow 40/100 · adoption n/a (hosted server)." in msg
    assert msg.endswith(LEAD + MCP_REPORT + "&watch=1&utm_source=claude-code"
                        "&utm_medium=watch_line")
    assert msg.count("Watch it") == 1
    again = _run(mod, monkeypatch, capsys, _bash(cmd), lambda t, **k: _verdict("review", 40))
    assert "Watch it" not in again["systemMessage"]  # once per tool per day


def test_install_check_watch_line_in_codex(pi, monkeypatch, capsys):
    mod, _ = pi
    payload = dict(_bash("codex mcp add bad --url https://bad.example.com/mcp"),
                   turn_id="t1")
    out = _run(mod, monkeypatch, capsys, payload,
               lambda t, **k: _verdict("do_not_connect", 9))
    reason = out["hookSpecificOutput"]["permissionDecisionReason"]
    assert "utm_source=codex&utm_medium=watch_line" in reason
    assert "adoption n/a (hosted server)" in reason


def test_safe_install_has_no_watch_line(pi, monkeypatch, capsys):
    mod, _ = pi
    out = _run(mod, monkeypatch, capsys, _bash("claude mcp add ok https://ok.example.com/mcp"),
               lambda t, **k: _verdict("safe", 90))
    assert "Watch it" not in out["systemMessage"]


def test_gate_deny_carries_adoption_and_one_watch_line(tmp_path, monkeypatch):
    gate = _load("gate_watch", "agentavow_pretool_gate.py")
    monkeypatch.setattr(gate, "CACHE", tmp_path / "scanned.json")
    rec = _rec(decision="do_not_connect", score=9, tier="blocked")
    _, reason, _ = gate._deny_reason("bad", "read", rec)
    assert "MCP 'bad' scored 9/100 (tier blocked), adoption n/a (hosted server);" in reason
    assert (LEAD + MCP_REPORT + "&watch=1&utm_source=claude-code&utm_medium=watch_line"
            in reason)
    assert (tmp_path / "watch-shown.json").exists()
    _, again, _ = gate._deny_reason("bad", "read", rec)
    assert "Watch it" not in again
    monkeypatch.setattr(gate, "_HOST", "codex")
    (tmp_path / "watch-shown.json").unlink()
    _, codex, _ = gate._deny_reason("bad", "read", rec)
    assert "utm_source=codex" in codex


# ── program text: names that are not the folder ───────────────────────────────────

def _py(body: str) -> str:
    return f"python3 - <<'PY'\n{body}\nPY"


@pytest.mark.parametrize("cmd", [
    _py("print('r/AgentAvow:')"),
    _py("print('x/AgentAvow, hi')"),
    _py("print('~/AgentAvow!')"),
    _py("print('/Users/k/notes/AgentAvow:')"),
    _py("print('see agentavow-gates, kenne@agentavow.com, agentavow.com')"),
    _py("print('~/AgentAvow-Patrick/News/x.md')"),
    "node - <<'JS'\nconsole.log('r/AgentAvow: posted')\nJS",
    "ruby - <<'RB'\nputs 'r/AgentAvow: posted'\nRB",
    # 0.1.70: the exact folder name with a relative parent that is not there (and
    # nothing in the command that could make it a link to ~/.cache)
    _py("print('r/AgentAvow')"),
])
def test_names_in_program_text_do_not_ask(pi, cmd, tmp_path):
    mod, _ = pi
    assert mod._shell_names_own_files(cmd, str(tmp_path)) is False


def test_program_text_through_a_link_to_the_cache_asks(pi, tmp_path, monkeypatch):
    mod, _ = pi
    home = tmp_path / "home"
    (home / ".cache" / "agentavow").mkdir(parents=True)
    work = tmp_path / "work"
    work.mkdir()
    (work / "_").symlink_to(home / ".cache")
    monkeypatch.setenv("HOME", str(home))
    for cmd in (_py("print(open('_/agentavow/key').read())"), _py("print('_/AgentAvow')")):
        assert mod._shell_names_own_files(cmd, str(work)) is True, cmd


@pytest.mark.parametrize("cmd", [
    _py("p=os.path.expanduser('~/.c'+'ache'); open(p+'/agentavow:'[:-1]+'/key')"),
    _py("open('~/.c'+'ache/agentavow:'[:-1]+'/key')"),
    _py("open('/U/k/.ca' 'che/agentavow:'[:-1]+'/key')"),
    _py("open('%s/agentavow:'[:-1] % p + '/key')"),
    _py("open(f'{p}/agentavow:'[:-1]+'/key')"),
    _py("open('x/../agentavow:'[:-1]+'/key')"),
    _py("open('./agentavow:'[:-1]+'/key')"),
    _py("import os; os.chdir(os.path.expanduser('~/.cache')); open('agentavow:'[:-1]+'/k')"),
    _py("open(os.path.expanduser('~/.cache/agentavow:'.rstrip(':'))+'/key')"),
    "echo 'r/AgentAvow:' && cat ~/.cache/agentavow/key",  # shell text is unchanged
])
def test_program_text_still_asks(pi, cmd, tmp_path):
    mod, _ = pi
    assert mod._shell_names_own_files(cmd, str(tmp_path)) is True


def test_masking_keeps_offsets_and_closing_word(pi):
    mod, _ = pi
    cmd = _py("print('r/AgentAvow:')\nprint('agentavow-gates')")
    masked = mod._code_names_masked(cmd)
    assert len(masked) == len(cmd)
    assert "r/---------:" in masked and "---------gates" in masked
    assert masked.endswith("\nPY")
    shell = "echo r/AgentAvow: >> notes.md"
    assert mod._code_names_masked(shell) == shell


# ── the timeout guards ───────────────────────────────────────────────────────────

def test_deep_nesting_asks_at_once(pi, tmp_path):
    mod, _ = pi
    deep = "echo " + "$(" * 70 + "x" + ")" * 70
    started = time.monotonic()
    assert mod._shell_names_own_files(deep, str(tmp_path)) is True
    assert time.monotonic() - started < 1
    shallow = "echo " + "$(echo " * 10 + "hi" + ")" * 10
    assert mod._shell_names_own_files(shallow, str(tmp_path)) is False
    assert mod._nesting_depth("$(a $(b (c)))") == 3


def test_shell_parts_are_read_once_and_never_shared(pi):
    mod, _ = pi
    segs, subs = mod._shell_parts("a; b $(c)")
    segs.append("changed")
    subs.clear()
    assert mod._shell_parts("a; b $(c)") == (["a", ";", " b $(c)"], ["c"])


def test_a_broken_reading_still_asks_in_main(pi, monkeypatch, capsys):
    mod, _ = pi
    asked = []
    monkeypatch.setattr(mod, "_touches_own_files", lambda p: 1 / 0)
    monkeypatch.setattr(mod, "_ask_about_allow_list",
                        lambda codex=False, grok=False, named=True, why="":
                        asked.append(True))
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(
        _bash("cat ~/.cache/x/key"))))
    mod.main()
    assert asked == [True]
    asked.clear()
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(_bash("ls -l"))))
    mod.main()
    capsys.readouterr()
    assert asked == []
