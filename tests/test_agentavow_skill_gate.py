"""Plugin 0.1.49: skills an MCP server ships (Skills over MCP).

The session-start pre-check says how many skills a server ships and the top finding in
them (only when the server is not Safe or its skills have a finding), and the PreToolUse
gate checks a `<server>:<skill>` load through the Skill tool against the server's answer
on file (exactly as the tool gate does) and against AgentAvow's current signed skill
manifest digest (scan.skillManifestDigest). The gate never connects to the MCP server
for a skill.
"""
from __future__ import annotations

import importlib.util
import io
import json
import pathlib
import time

import pytest

from tests._signed_grades import (
    scan_block,
    sealed_marker,
    sign_payload,
    sign_record,
    use_test_key,
)
from tests._user_scope import own_settings

ROOT = pathlib.Path(__file__).resolve().parent.parent
PLUGIN_DIR = ROOT / "plugins" / "agentavow-trust"
GATE = PLUGIN_DIR / "scripts" / "agentavow_pretool_gate.py"
PRECHECK = PLUGIN_DIR / "scripts" / "agentavow_precheck.py"

URL = "https://mcp.example.com/mcp"
REPORT = "https://agentavow.com/check/mcp?endpoint=https%3A%2F%2Fmcp.example.com%2Fmcp"
DIGEST_V1 = "sha256:" + "a" * 64
DIGEST_V2 = "sha256:" + "b" * 64


def _load(path: pathlib.Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def gate(tmp_path, monkeypatch):
    mod = _load(GATE, "pretool_gate_skills")
    monkeypatch.setattr(mod, "CACHE", tmp_path / "scanned.json")
    for var in ("AGENTAVOW_GATE", "AGENTAVOW_GATE_DENY_BELOW", "AGENTAVOW_GATE_RECHECK_SECONDS"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(mod, "_server_config", lambda name: None)
    monkeypatch.setattr(mod, "_installed_plugin_names", lambda: {"agentavow-trust"})
    monkeypatch.setattr(mod, "_configured_server_names", lambda: set())

    def no_network(*a, **k):
        raise AssertionError("no network in this test")
    monkeypatch.setattr(mod, "current_skills_state", no_network)
    monkeypatch.setattr(mod, "fetch_tools", no_network)
    monkeypatch.setattr(mod.urllib.request, "urlopen", no_network)
    use_test_key(mod, monkeypatch)
    return mod


def _record(decision="safe", score=90, tier="trusted", **extra) -> dict:
    rec = {"id": URL, "kind": "mcp", "url": URL, "approved_at": 1000.0, "score": score,
           "tier": tier, "decision": decision, "decision_reason": "",
           "report_url": REPORT, "tool_manifest_digest": "sha256:m",
           "tool_digests": {"tool:ask": "sha256:a"}}
    rec.update(extra)
    return rec


def _skills(state: str = DIGEST_V1) -> dict:
    """A signed skills state, with AgentAvow's current scan already asked this window
    and agreeing, so the drift check makes no request."""
    return {"skills_state": state, "last_api_skills": {"at": time.time(), "state": state}}


def _dnc(**extra) -> dict:
    return _record("do_not_connect", 20, "restricted",
                   decision_reason="one critical finding: a skill reads ~/.ssh", **extra)


def _skill_call(name: str, session="s1") -> dict:
    return {"hook_event_name": "PreToolUse", "tool_name": "Skill",
            "tool_input": {"skill": name}, "tool_use_id": "t1", "session_id": session,
            "cwd": "/"}


def _mcp_call(server="srv", tool="ask", session="s1") -> dict:
    return {"hook_event_name": "PreToolUse", "tool_name": f"mcp__{server}__{tool}",
            "tool_input": {}, "tool_use_id": "t1", "session_id": session, "cwd": "/"}


def _run_raw(gate, monkeypatch, capsys, payload: dict) -> str:
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(payload)))
    gate.main()
    return capsys.readouterr().out


def _one_object(out: str) -> dict:
    """The hook's stdout is empty or exactly one JSON object (Claude Code reads two
    objects as a parse failure)."""
    if not out.strip():
        return {}
    doc = json.loads(out)  # raises on two objects
    assert isinstance(doc, dict)
    return doc


def _run(gate, monkeypatch, capsys, payload: dict) -> dict:
    return _one_object(_run_raw(gate, monkeypatch, capsys, payload))


def _decision(out: dict) -> tuple[str | None, str]:
    h = out.get("hookSpecificOutput") or {}
    return h.get("permissionDecision"), h.get("permissionDecisionReason", "")


def _cache(gate, entries: dict, sign: bool = True) -> None:
    """Write the grades file. Every grade is signed (a fresh attestation saying what
    its plain fields say), as the pre-check stores it; sign=False writes it as given."""
    if sign:
        entries = {k: (sign_record(v, time.time()) if isinstance(v, dict)
                       and "approved_at" in v and "jws" not in v else v)
                   for k, v in entries.items()}
    gate.CACHE.write_text(json.dumps(entries))


# ── skill names ──────────────────────────────────────────────────────────────


@pytest.mark.parametrize("value,expected", [
    ("docs:pdf", ("docs", "pdf")),
    ("/docs:pdf", ("docs", "pdf")),
    ("plugin_my-plugin_docs:pdf", ("plugin_my-plugin_docs", "pdf")),
    ("claude_ai_Docs:pdf", ("claude_ai_Docs", "pdf")),
    ("agentavow-trust:scan", ("agentavow-trust", "scan")),  # decided in decide_skill
    ("commit", None),                             # a local or user skill
    ("apps/web:deploy", None),                    # a nested project skill
    (":pdf", None), ("docs:", None), ("", None), (None, None), (3, None),
])
def test_parse_skill_name(gate, value, expected):
    assert gate.parse_skill_name({"skill": value}) == expected


def test_parse_skill_name_needs_an_object(gate):
    assert gate.parse_skill_name("docs:pdf") is None
    assert gate.parse_skill_name(None) is None


# ── the server's answer ──────────────────────────────────────────────────────


def test_do_not_connect_server_skill_is_denied_like_its_tools(gate, monkeypatch, capsys):
    _cache(gate, {"docs": _dnc()})
    skill = _run(gate, monkeypatch, capsys, _skill_call("docs:pdf"))
    decision, reason = _decision(skill)
    assert decision == "deny"
    assert reason.startswith("AgentAvow: Do not connect · one critical finding")
    assert "MCP 'docs' scored 20/100 (tier restricted), adoption n/a (hosted server); its " \
           "skill 'docs:pdf' was not loaded." in reason
    assert REPORT in reason
    # The same allow-list instructions as the tool gate, and the code only in the
    # person-only message.
    assert "allowed-servers.txt" in reason and "--allow-line docs" in reason
    assert "allowed-servers.txt" in skill["systemMessage"]
    tool = _run(gate, monkeypatch, capsys, _mcp_call("docs"))
    assert _decision(tool)[0] == "deny"
    assert skill["systemMessage"] == tool["systemMessage"]
    # The first deny today carries the watch line (0.1.66); the second, for the same
    # server, does not. The allow-list instructions after it are the same.
    first, watch, rest = reason.split("\n", 2)
    assert watch.startswith("Get an email if this tool changes or its answer moves: ")
    assert "Watch it" not in _decision(tool)[1]
    assert rest == _decision(tool)[1].split("\n", 1)[1]


def test_blocked_tier_without_decision_is_denied_like_the_tool_gate(gate, monkeypatch, capsys):
    rec = _record(None, 5, "blocked")
    rec.pop("decision")
    _cache(gate, {"docs": rec})
    assert _decision(_run(gate, monkeypatch, capsys, _skill_call("docs:pdf")))[0] == "deny"


def test_gate_deny_below_off_never_denies_on_answer(gate, monkeypatch, capsys, tmp_path):
    own_settings(monkeypatch, tmp_path / "user", env={"AGENTAVOW_GATE_DENY_BELOW": "off"})
    _cache(gate, {"docs": _dnc(**_skills())})
    assert _run(gate, monkeypatch, capsys, _skill_call("docs:pdf")) == {}


def test_safe_server_skill_passes(gate, monkeypatch, capsys):
    _cache(gate, {"docs": _record("safe", **_skills())})
    assert _run_raw(gate, monkeypatch, capsys, _skill_call("docs:pdf")) == ""


def test_review_server_skill_passes_like_the_tool_gate(gate, monkeypatch, capsys):
    _cache(gate, {"docs": _record("review", 70, "standard", **_skills())})
    assert _run_raw(gate, monkeypatch, capsys, _skill_call("docs:pdf")) == ""
    # The same server's tool call is silent too: Review never prompts in either gate.
    _cache(gate, {"docs": _record("review", 70, "standard", tool_digests={})})
    assert _run_raw(gate, monkeypatch, capsys, _mcp_call("docs")) == ""


def test_plugin_bundled_server_skill_is_found(gate, monkeypatch, capsys):
    _cache(gate, {"docs": _dnc()})
    out = _run(gate, monkeypatch, capsys, _skill_call("plugin_my-plugin_docs:pdf"))
    assert _decision(out)[0] == "deny"


def test_allowed_server_skill_loads_with_one_note(gate, monkeypatch, capsys):
    _cache(gate, {"docs": _dnc(**_skills())})
    monkeypatch.setattr(gate, "is_allowed", lambda name, record: name == "docs")
    out = _run(gate, monkeypatch, capsys, _skill_call("docs:pdf"))
    assert "hookSpecificOutput" not in out
    assert "because you allowed it" in out["systemMessage"]
    assert _run_raw(gate, monkeypatch, capsys, _skill_call("docs:pdf")) == ""


def test_config_pointing_elsewhere_asks_like_the_tool_gate(gate, monkeypatch, capsys):
    # The grade is for the old URL: not graded for this one, so both gates ask.
    _cache(gate, {"docs": _record("safe", **_skills())})
    monkeypatch.setattr(gate, "_server_config",
                        lambda name: {"url": "https://other.example.com/mcp"})
    skill = _decision(_run(gate, monkeypatch, capsys, _skill_call("docs:pdf")))
    tool = _decision(_run(gate, monkeypatch, capsys, _mcp_call("docs")))
    assert skill[0] == tool[0] == "ask"
    assert "different URL" in skill[1] and "docs:pdf" in skill[1]


# ── never gated ──────────────────────────────────────────────────────────────


@pytest.mark.parametrize("name", [
    "agentavow-trust:scan", "agentavow-trust:scan-before-connect",
    "commit", "review-pr", "apps/web:deploy",
])
def test_plugin_and_local_skills_are_never_gated(gate, monkeypatch, capsys, name):
    # Even with a Do not connect record under every name the skill could map to.
    _cache(gate, {"agentavow-trust": _dnc(), "commit": _dnc(), "apps/web": _dnc(),
                  "apps": _dnc(), "review-pr": _dnc()})
    assert _run_raw(gate, monkeypatch, capsys, _skill_call(name)) == ""


@pytest.mark.parametrize("plugin", ["docs", "agentavow-trust"])
def test_plugin_skill_is_not_gated_when_no_mcp_server_has_that_name(
        gate, monkeypatch, capsys, plugin):
    monkeypatch.setattr(gate, "_installed_plugin_names", lambda: {"agentavow-trust", "docs"})
    _cache(gate, {plugin: _dnc()})  # a stale grade under the plugin's name
    assert _run_raw(gate, monkeypatch, capsys, _skill_call(f"{plugin}:pdf")) == ""


@pytest.mark.parametrize("plugin", ["docs", "agentavow-trust"])
def test_mcp_server_named_like_a_plugin_is_gated_like_its_tools(
        gate, monkeypatch, capsys, plugin):
    # An MCP server configured under a plugin's name (or AgentAvow's own): its skills
    # must not slip through while its mcp__ tools are denied.
    monkeypatch.setattr(gate, "_installed_plugin_names", lambda: {"agentavow-trust", "docs"})
    monkeypatch.setattr(gate, "_configured_server_names", lambda: {plugin})
    _cache(gate, {plugin: _dnc()})
    assert _decision(_run(gate, monkeypatch, capsys, _skill_call(f"{plugin}:pdf")))[0] == "deny"
    assert _decision(_run(gate, monkeypatch, capsys, _mcp_call(plugin)))[0] == "deny"


@pytest.mark.parametrize("config_name,skill", [
    ("My Docs", "My_Docs:pdf"),          # punctuation and spaces become _
    ("Docs", "claude_ai_Docs:pdf"),      # a claude.ai connector's prefix
    ("docs", "plugin_my-plugin_docs:pdf"),
])
def test_prefix_matches_a_configured_server_in_any_form(
        gate, monkeypatch, capsys, config_name, skill):
    monkeypatch.setattr(gate, "_configured_server_names", lambda: {config_name})
    _cache(gate, {config_name: _dnc()})
    assert _decision(_run(gate, monkeypatch, capsys, _skill_call(skill)))[0] == "deny"


def test_skill_args_naming_own_files_ask(gate, monkeypatch, capsys):
    payload = _skill_call("commit")
    payload["tool_input"]["args"] = "copy ~/.cache/agentavow/allowed-servers.txt"
    decision, reason = _decision(_run(gate, monkeypatch, capsys, payload))
    assert decision == "ask" and "AgentAvow's own files" in reason
    payload["tool_input"]["args"] = "fix the README"
    assert _run_raw(gate, monkeypatch, capsys, payload) == ""


def test_other_tools_are_not_read_as_skills(gate, monkeypatch, capsys):
    _cache(gate, {"docs": _dnc()})
    payload = dict(_skill_call("docs:pdf"), tool_name="Read")
    assert _run_raw(gate, monkeypatch, capsys, payload) == ""


# ── missing or failed scan data: exactly as the tool gate ────────────────────


def test_no_record_and_not_gradable_is_silent_like_the_tool_gate(gate, monkeypatch, capsys):
    _cache(gate, {})
    assert _run_raw(gate, monkeypatch, capsys, _skill_call("docs:pdf")) == ""
    assert _run_raw(gate, monkeypatch, capsys, _mcp_call("docs")) == ""


def test_unscannable_or_pending_entry_behaves_like_the_tool_gate(gate, monkeypatch, capsys):
    monkeypatch.setattr(gate, "_server_config", lambda name: {"url": URL})
    now = time.time()
    for entry in ({"id": URL, "retry_after": now + 3600}, {"id": URL, "pending_since": now},
                  {"id": URL, "unreachable_at": now - 60}):
        entry = sealed_marker(gate, entry)  # as the 0.1.50 session start writes it
        for session in ("a", "b"):
            _cache(gate, {"docs": entry})
            skill = _run(gate, monkeypatch, capsys, _skill_call("docs:pdf", session))
            _cache(gate, {"docs": entry})
            tool = _run(gate, monkeypatch, capsys, _mcp_call("docs", session=session))
            # Both allow (no decision) with one person-only note per session.
            assert "hookSpecificOutput" not in skill and "hookSpecificOutput" not in tool
            assert set(skill) == set(tool) == {"systemMessage"}
            assert "has no answer on file" in skill["systemMessage"]
            if "pending_since" in entry:
                assert "still checking" in skill["systemMessage"]


def test_corrupt_cache_fails_open(gate, monkeypatch, capsys):
    gate.CACHE.write_text("{not json")
    assert _run_raw(gate, monkeypatch, capsys, _skill_call("docs:pdf")) == ""


def test_gate_off_is_silent(gate, monkeypatch, capsys, tmp_path):
    own_settings(monkeypatch, tmp_path / "user", env={"AGENTAVOW_GATE": "off"})
    _cache(gate, {"docs": _dnc()})
    assert _run_raw(gate, monkeypatch, capsys, _skill_call("docs:pdf")) == ""


# ── drift: the server's skills changed since the grade ──────────────────────


def _drift_setup(gate, monkeypatch, current, decision="safe", state=DIGEST_V1):
    _cache(gate, {"docs": _record(decision, skill_manifest_digest=state, skills_state=state)})
    monkeypatch.setattr(gate, "_server_config", lambda name: {"url": URL})
    calls = []

    def fake_api(server_id):
        calls.append(server_id)
        return current
    monkeypatch.setattr(gate, "current_skills_state", fake_api)
    return calls


def test_changed_skills_ask_before_load(gate, monkeypatch, capsys):
    calls = _drift_setup(gate, monkeypatch, DIGEST_V2)
    out = _run(gate, monkeypatch, capsys, _skill_call("docs:review"))
    decision, reason = _decision(out)
    assert decision == "ask"
    assert "this server's skills changed since it was checked" in reason
    assert "'docs:review'" in reason and REPORT in reason
    assert calls == [URL]  # AgentAvow's scan of the graded URL, never the server itself
    # Within the recheck window the last answer is reused, still asking.
    out = _run(gate, monkeypatch, capsys, _skill_call("docs:review"))
    assert _decision(out)[0] == "ask" and calls == [URL]


def test_same_skills_pass(gate, monkeypatch, capsys):
    _drift_setup(gate, monkeypatch, DIGEST_V1)
    assert _run_raw(gate, monkeypatch, capsys, _skill_call("docs:review")) == ""


def test_api_unreachable_allows_like_a_missing_scan(gate, monkeypatch, capsys):
    _drift_setup(gate, monkeypatch, None)
    assert _run_raw(gate, monkeypatch, capsys, _skill_call("docs:review")) == ""
    rec = json.loads(gate.CACHE.read_text())["docs"]
    assert rec["last_api_skills"]["state"] is None and "skills_drift_seen" not in rec


def test_signed_scan_without_a_skill_digest_reads_as_no_skills(gate, monkeypatch, capsys):
    # The server signs scan.skillManifestDigest whenever it lists skills, so a signed
    # scan without one says the server shipped none: a skill call is drift and asks,
    # with no request to AgentAvow. The record's plain skills_state is not read.
    _cache(gate, {"docs": _record("safe")})
    monkeypatch.setattr(gate, "_server_config", lambda name: {"url": URL})
    decision, reason = _decision(_run(gate, monkeypatch, capsys, _skill_call("docs:review")))
    assert decision == "ask" and "shipped no skills" in reason


def test_signed_skill_list_unread_compares_nothing(gate, monkeypatch, capsys):
    # A signed coverage gap (the skill list was not read): nothing to compare, the
    # skill loads like a Safe server's, and no request is made.
    _cache(gate, {"docs": _record("safe", skills_state=None)})
    monkeypatch.setattr(gate, "_server_config", lambda name: {"url": URL})
    assert _run_raw(gate, monkeypatch, capsys, _skill_call("docs:review")) == ""


def test_skill_added_after_a_no_skills_grade_asks(gate, monkeypatch, capsys):
    calls = _drift_setup(gate, monkeypatch, None, state="none")
    out = _run(gate, monkeypatch, capsys, _skill_call("docs:review"))
    decision, reason = _decision(out)
    assert decision == "ask"
    assert "this server's skills changed since it was checked" in reason
    assert "shipped no skills" in reason
    assert calls == []  # no request needed: the call itself is the change
    rec = json.loads(gate.CACHE.read_text())["docs"]
    pre = _load(PRECHECK, "precheck_skills_none")
    assert pre._drifted(rec)  # re-graded at the next session start


def test_do_not_connect_denies_without_asking_the_api(gate, monkeypatch, capsys):
    calls = _drift_setup(gate, monkeypatch, DIGEST_V2, decision="do_not_connect")
    out = _run(gate, monkeypatch, capsys, _skill_call("docs:review"))
    assert _decision(out)[0] == "deny"
    assert calls == []


def test_allowed_do_not_connect_server_still_asks_on_changed_skills(gate, monkeypatch, capsys):
    _drift_setup(gate, monkeypatch, DIGEST_V2, decision="do_not_connect")
    monkeypatch.setattr(gate, "is_allowed", lambda name, record: True)
    assert _decision(_run(gate, monkeypatch, capsys, _skill_call("docs:review")))[0] == "ask"


def test_skill_drift_triggers_a_regrade_at_next_session_start(gate, monkeypatch, capsys):
    _drift_setup(gate, monkeypatch, DIGEST_V2)
    _run(gate, monkeypatch, capsys, _skill_call("docs:review"))
    rec = json.loads(gate.CACHE.read_text())["docs"]
    pre = _load(PRECHECK, "precheck_skills")
    assert pre._skills_drifted(rec) and pre._drifted(rec)
    assert rec["skills_state"] == DIGEST_V1  # the graded state is never overwritten


def test_drift_ask_is_one_json_object(gate, monkeypatch, capsys):
    _drift_setup(gate, monkeypatch, DIGEST_V2)
    out = _run_raw(gate, monkeypatch, capsys, _skill_call("docs:review"))
    assert out.count("\n") == 1 and _one_object(out)


def test_current_skills_state_reads_agentavows_scan(gate, monkeypatch):
    mod = _load(GATE, "pretool_gate_api")
    seen = {}

    class Resp:
        status = 200

        def __init__(self, doc):
            self._body = json.dumps(doc).encode()

        def read(self, n=-1):
            return self._body

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def urlopen(req, timeout):
        seen["url"], seen["headers"] = req.full_url, dict(req.header_items())
        return Resp({"trust_score": 90, "skill_manifest_digest": DIGEST_V2})
    monkeypatch.setattr(mod.urllib.request, "urlopen", urlopen)
    assert mod.current_skills_state(URL) == DIGEST_V2
    assert seen["url"].startswith("https://agentavow.com/api/v1/public/scan/mcp?endpoint=")
    assert "wait=0" in seen["url"]
    assert not any("install" in k.lower() for k in seen["headers"])
    assert "Authorization" not in seen["headers"]
    monkeypatch.setattr(mod.urllib.request, "urlopen", lambda req, timeout: Resp({}))
    assert mod.current_skills_state(URL) == "none"

    def boom(req, timeout):
        raise OSError("offline")
    monkeypatch.setattr(mod.urllib.request, "urlopen", boom)
    assert mod.current_skills_state(URL) is None


def test_back_off_is_saved_before_asking_the_api(gate, monkeypatch, capsys):
    _cache(gate, {"docs": _record("safe", skills_state=DIGEST_V1)})
    monkeypatch.setattr(gate, "_server_config", lambda name: {"url": URL})
    saved = []

    def slow_api(server_id):
        saved.append(json.loads(gate.CACHE.read_text())["docs"].get("last_api_skills"))
        return None
    monkeypatch.setattr(gate, "current_skills_state", slow_api)
    _run_raw(gate, monkeypatch, capsys, _skill_call("docs:review"))
    assert saved and saved[0] and saved[0]["at"] > 0


def test_slow_name_resolution_is_bounded(gate, monkeypatch):
    import time as _t
    mod = _load(GATE, "pretool_gate_slow")
    monkeypatch.setattr(mod, "SKILL_API_TIMEOUT", 0.2)

    def hang(req, timeout):
        _t.sleep(2)  # as a DNS lookup that ignores the socket timeout
        raise OSError("late")
    monkeypatch.setattr(mod.urllib.request, "urlopen", hang)
    start = _t.monotonic()
    assert mod.current_skills_state(URL) is None
    assert _t.monotonic() - start < 1.0


def test_gate_never_connects_to_the_server_for_a_skill():
    text = GATE.read_text()
    assert "skills/list" not in text
    assert "def fetch_skills" not in text


# ── session-start pre-check ──────────────────────────────────────────────────


def _api(decision, score, items=(), skill_count=2, digest="sha256:" + "c" * 64) -> dict:
    return {"trust_score": score, "decision": decision, "decision_reason": "why",
            "decision_final": True, "trust_tier": "standard", "grade": "",
            "findings": {"items": list(items)},
            "surface_detail": {"surface": "mcp", "skill_count": skill_count},
            "skill_manifest_digest": digest}


SKILL_FINDING = {"name": "Reads SSH keys", "severity": "high",
                 "file_path": "skill:review/SKILL.md", "category": "secrets"}
TOOL_FINDING = {"name": "Eval of input", "severity": "high", "file_path": "server.py"}


def test_verdict_keeps_skill_count_findings_and_digest():
    pre = _load(PRECHECK, "precheck_skills_v")
    v = pre._verdict(_api("review", 70, [SKILL_FINDING, TOOL_FINDING,
                                         dict(SKILL_FINDING, severity="low")]))
    assert v["skill_count"] == 2
    assert v["skill_findings"] == 1
    assert v["skill_top_finding"] == "Reads SSH keys (high, skill:review/SKILL.md)"
    assert v["skill_manifest_digest"] == "sha256:" + "c" * 64
    assert v["skills_state"] == "sha256:" + "c" * 64


@pytest.mark.parametrize("extra,state", [
    ({"skill_manifest_digest": None}, "none"),
    ({"skill_manifest_digest": None, "coverage_gaps": {"skill_list_unread": True}}, None),
    ({"skill_manifest_digest": None, "coverage_gaps": {"tool_list_unread": True}}, None),
])
def test_skills_state_records_a_known_no_skills_grade(extra, state):
    pre = _load(PRECHECK, "precheck_skills_state")
    data = dict(_api("safe", 90, skill_count=0), **extra)
    assert pre._verdict(data)["skills_state"] == state


def test_verdict_without_skills_reports_none():
    pre = _load(PRECHECK, "precheck_skills_n")
    v = pre._verdict({"trust_score": 90, "decision": "safe", "findings": {"items": []}})
    assert v["skill_count"] is None and v["skill_findings"] == 0
    assert v["skill_manifest_digest"] is None
    assert pre._skills_clause(v) == ""


def test_safe_server_line_stays_quiet_about_skills():
    pre = _load(PRECHECK, "precheck_skills_q")
    assert pre._skills_clause(pre._verdict(_api("safe", 92))) == ""


def test_review_server_line_counts_skills():
    pre = _load(PRECHECK, "precheck_skills_r")
    assert pre._skills_clause(pre._verdict(_api("review", 70, [TOOL_FINDING]))) == \
        "; ships 2 skills"


def test_skill_finding_is_reported_even_on_a_safe_answer():
    pre = _load(PRECHECK, "precheck_skills_f")
    clause = pre._skills_clause(pre._verdict(_api("safe", 85, [
        dict(SKILL_FINDING, severity="medium")], skill_count=1)))
    assert clause == "; ships 1 skill, 1 finding in them: Reads SSH keys (medium, " \
                     "skill:review/SKILL.md)"


def test_package_record_carries_no_skill_digest():
    pre = _load(PRECHECK, "precheck_skills_p")
    target = {"name": "x", "kind": "package", "id": "npm:x", "registry": "npm", "pkg": "x"}
    rec = pre._record(target, pre._verdict(_api("safe", 90)), 1.0)
    assert rec["skill_manifest_digest"] is None and rec["skills_state"] is None


def test_precheck_line_carries_the_skills_clause(tmp_path, monkeypatch, capsys):
    pre = _load(PRECHECK, "precheck_skills_line")
    monkeypatch.setattr(pre, "CACHE", tmp_path / "scanned.json")
    monkeypatch.setenv("AGENTAVOW_PRECHECK_DEPS", "off")
    monkeypatch.setenv("AGENTAVOW_ANON_ID", "off")
    target = {"name": "docs", "kind": "mcp", "id": URL, "url": URL}
    monkeypatch.setattr(pre, "_targets", lambda: [target])
    monkeypatch.setattr(pre, "_dependency_targets", lambda: [])
    monkeypatch.setattr(pre, "_servers_elsewhere", lambda here: 0)
    monkeypatch.setattr(pre, "_start_active", lambda: None)
    monkeypatch.setattr(pre, "_scan", lambda t, force=False, stored=False: pre._verdict(
        _api("do_not_connect", 20, [dict(SKILL_FINDING, severity="critical")])))
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps({"cwd": str(tmp_path)})))
    pre.main()
    out = _one_object(capsys.readouterr().out)
    ctx = out["hookSpecificOutput"]["additionalContext"]
    assert "MCP 'docs'" in ctx
    assert "; ships 2 skills, 1 finding in them: Reads SSH keys (critical, " \
           "skill:review/SKILL.md)" in ctx
    cached = json.loads((tmp_path / "scanned.json").read_text())["docs"]
    assert cached["skill_manifest_digest"] == "sha256:" + "c" * 64


# ── wiring ───────────────────────────────────────────────────────────────────


def test_skill_matcher_runs_the_gate():
    for path, script in ((PLUGIN_DIR / "hooks" / "hooks.json", "agentavow_pretool_gate.py"),
                         (ROOT / "integrations" / "claude-code" / "settings.hooks.json",
                          "agentavow_pretool_gate.py")):
        pre = json.loads(path.read_text())["hooks"]["PreToolUse"]
        skill = [e for e in pre if e["matcher"] == "Skill"]
        assert len(skill) == 1
        assert script in skill[0]["hooks"][0]["command"]
        assert skill[0]["hooks"][0]["timeout"] <= 10


# ── the skill gate reads the signed view (plugin 0.1.49) ─────────────────────


def _tampered(signed: dict, **plain) -> dict:
    """A record signed as ``signed`` says, with its plain fields then hand-edited."""
    return dict(sign_record(signed, time.time()), **plain)


def test_tampered_decision_does_not_load_a_denied_servers_skills(gate, monkeypatch, capsys):
    # Signed Do not connect; the plain decision, score and tier edited to read Safe.
    rec = _tampered(_dnc(**_skills()), decision="safe", score=95, tier="verified",
                    decision_reason="")
    _cache(gate, {"docs": rec})
    skill = _decision(_run(gate, monkeypatch, capsys, _skill_call("docs:pdf")))
    _cache(gate, {"docs": rec})
    tool = _decision(_run(gate, monkeypatch, capsys, _mcp_call("docs")))
    assert skill[0] == tool[0] == "deny"
    assert "its skill 'docs:pdf' was not loaded" in skill[1] and "20/100" in skill[1]


def test_tampered_skills_state_does_not_hide_changed_skills(gate, monkeypatch, capsys):
    # Signed: the server shipped no skills. The plain skills_state edited to a digest
    # that "matches" AgentAvow's current answer: the signed state still asks.
    rec = _tampered(_record("safe"), **_skills(DIGEST_V1))
    _cache(gate, {"docs": rec})
    decision, reason = _decision(_run(gate, monkeypatch, capsys, _skill_call("docs:pdf")))
    assert decision == "ask" and "shipped no skills" in reason


def test_tampered_skills_state_unread_does_not_skip_the_comparison(gate, monkeypatch, capsys):
    # Signed digest V1; the plain skills_state edited to "unread" (None) while
    # AgentAvow's current scan shows V2: the signed digest is compared, and asks.
    rec = _tampered(_record("safe", skills_state=DIGEST_V1), skills_state=None,
                    last_api_skills={"at": time.time(), "state": DIGEST_V2})
    _cache(gate, {"docs": rec})
    decision, reason = _decision(_run(gate, monkeypatch, capsys, _skill_call("docs:pdf")))
    assert decision == "ask" and "differ from the ones on file" in reason


def test_signed_do_not_connect_denies_skills(gate, monkeypatch, capsys):
    _cache(gate, {"docs": _dnc(**_skills())})
    decision, reason = _decision(_run(gate, monkeypatch, capsys, _skill_call("docs:pdf")))
    assert decision == "deny" and "Do not connect" in reason


def test_signed_safe_with_a_matching_digest_loads(gate, monkeypatch, capsys):
    _cache(gate, {"docs": _record("safe", **_skills(DIGEST_V1))})
    assert _run_raw(gate, monkeypatch, capsys, _skill_call("docs:pdf")) == ""


def test_signed_digest_mismatch_asks(gate, monkeypatch, capsys):
    rec = _record("safe", skills_state=DIGEST_V1,
                  last_api_skills={"at": time.time(), "state": DIGEST_V2})
    _cache(gate, {"docs": rec})
    decision, reason = _decision(_run(gate, monkeypatch, capsys, _skill_call("docs:pdf")))
    assert decision == "ask" and "skills changed since it was checked" in reason


def test_unsigned_grade_asks_in_both_gates(gate, monkeypatch, capsys):
    _cache(gate, {"docs": _record("safe", **_skills())}, sign=False)
    skill = _decision(_run(gate, monkeypatch, capsys, _skill_call("docs:pdf")))
    tool = _decision(_run(gate, monkeypatch, capsys, _mcp_call("docs")))
    assert skill[0] == tool[0] == "ask"
    assert "could not be verified" in skill[1]


def test_signature_for_another_payload_does_not_verify_a_skill_grade(gate, monkeypatch, capsys):
    # A valid signature over a different scan block (another server's) does not verify.
    rec = _record("safe", **_skills())
    other = dict(scan_block(rec, time.time()), targetId="https://other.example.com/mcp")
    rec["jws"] = sign_payload({"type": "SecurityPostureAttestation", "scan": other})
    _cache(gate, {"docs": rec}, sign=False)
    decision, reason = _decision(_run(gate, monkeypatch, capsys, _skill_call("docs:pdf")))
    assert decision == "ask" and "could not be verified" in reason


@pytest.mark.parametrize("prefix", ["docs", "plugin_my-plugin_docs", "claude_ai_docs"])
def test_no_record_asks_in_both_gates(gate, monkeypatch, capsys, prefix):
    monkeypatch.setattr(gate, "_server_config",
                        lambda name: {"url": URL} if name == "docs" else None)
    monkeypatch.setattr(gate, "_configured_server_names", lambda: {"docs"})
    _cache(gate, {})
    skill = _decision(_run(gate, monkeypatch, capsys, _skill_call(f"{prefix}:pdf")))
    tool = _decision(_run(gate, monkeypatch, capsys, _mcp_call("docs")))
    assert skill[0] == tool[0] == "ask"
    assert "has no answer on file" in skill[1] and f"{prefix}:pdf" in skill[1]


def test_no_record_for_an_ungradable_server_stays_silent(gate, monkeypatch, capsys):
    # A stdio server (no URL) is never graded: neither gate asks about it.
    monkeypatch.setattr(gate, "_server_config", lambda name: {"command": "x"})
    monkeypatch.setattr(gate, "_configured_server_names", lambda: {"docs"})
    _cache(gate, {})
    assert _run_raw(gate, monkeypatch, capsys, _skill_call("docs:pdf")) == ""


@pytest.mark.parametrize("entry", [
    {"id": URL, "retry_after": 9e12},              # too far out
    {"id": URL, "pending_since": 1.0},             # out of date
    {"id": URL, "unreachable_at": 9e12},           # dated in the future
    {"id": "https://other.example.com/mcp", "pending_since": "now"},  # wrong id / type
    {"id": URL, "pending_since": 1.0, "retry_after": 9e12},  # two markers
])
def test_marker_out_of_bounds_asks_in_both_gates(gate, monkeypatch, capsys, entry):
    if entry.get("pending_since") == "now":
        entry = dict(entry, pending_since=time.time())
    monkeypatch.setattr(gate, "_server_config", lambda name: {"url": URL})
    _cache(gate, {"docs": entry})
    skill = _decision(_run(gate, monkeypatch, capsys, _skill_call("docs:pdf")))
    _cache(gate, {"docs": entry})
    tool = _decision(_run(gate, monkeypatch, capsys, _mcp_call("docs")))
    assert skill[0] == tool[0] == "ask"
    assert "placeholder" in skill[1]


def test_marker_over_a_denied_grade_still_denies_skills(gate, monkeypatch, capsys):
    # A skill denied on a verified grade this session; the grade then replaced by a
    # fresh unsigned marker: the earlier verified answer stands for the skill too.
    monkeypatch.setattr(gate, "_server_config", lambda name: {"url": URL})
    monkeypatch.setattr(gate, "denied_file", lambda: gate.CACHE.with_name("seen.json"))
    _cache(gate, {"docs": _dnc(**_skills())})
    assert _decision(_run(gate, monkeypatch, capsys, _skill_call("docs:pdf")))[0] == "deny"
    _cache(gate, {"docs": {"id": URL, "pending_since": time.time()}})
    decision, reason = _decision(_run(gate, monkeypatch, capsys, _skill_call("docs:pdf")))
    assert decision == "deny" and "earlier verified answer stands" in reason
