"""Plugin 0.1.48: skills an MCP server ships (Skills over MCP).

The session-start pre-check says how many skills a server ships and the top finding in
them (only when the server is not Safe or its skills have a finding), and the PreToolUse
gate checks a `<server>:<skill>` load through the Skill tool against the server's answer
on file and its signed skill manifest digest (scan.skillManifestDigest).
"""
from __future__ import annotations

import importlib.util
import io
import json
import pathlib

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
PLUGIN_DIR = ROOT / "plugins" / "agentavow-trust"
GATE = PLUGIN_DIR / "scripts" / "agentavow_pretool_gate.py"
PRECHECK = PLUGIN_DIR / "scripts" / "agentavow_precheck.py"
VECTORS = (ROOT / "docs" / "standards" / "skill-manifest-digest-vectors-v0"
           / "skill-manifest-digest-v0-vectors.json")

URL = "https://mcp.example.com/mcp"
REPORT = "https://agentavow.com/check/mcp?endpoint=https%3A%2F%2Fmcp.example.com%2Fmcp"
SKILLS_V1 = [{"uri": "skill://review/SKILL.md", "frontmatter": {"name": "review"},
              "resources": [{"uri": "skill://review/SKILL.md",
                             "digest": "sha256:" + "a" * 64, "size": 10}]}]
SKILLS_V2 = [dict(SKILLS_V1[0], resources=[{"uri": "skill://review/SKILL.md",
                                            "digest": "sha256:" + "b" * 64, "size": 12}])]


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

    def no_network(*a, **k):
        raise AssertionError("no network in this test")
    monkeypatch.setattr(mod, "fetch_skills", no_network)
    monkeypatch.setattr(mod, "fetch_tools", no_network)
    return mod


def _record(decision="safe", score=90, tier="trusted", **extra) -> dict:
    rec = {"id": URL, "kind": "mcp", "url": URL, "approved_at": 1000.0, "score": score,
           "tier": tier, "decision": decision, "decision_reason": "",
           "report_url": REPORT, "tool_manifest_digest": "sha256:m",
           "tool_digests": {"tool:ask": "sha256:a"}}
    rec.update(extra)
    return rec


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


def _cache(gate, entries: dict) -> None:
    gate.CACHE.write_text(json.dumps(entries))


# ── skill names ──────────────────────────────────────────────────────────────


@pytest.mark.parametrize("value,expected", [
    ("docs:pdf", ("docs", "pdf")),
    ("/docs:pdf", ("docs", "pdf")),
    ("plugin_my-plugin_docs:pdf", ("plugin_my-plugin_docs", "pdf")),
    ("claude_ai_Docs:pdf", ("claude_ai_Docs", "pdf")),
    ("agentavow-trust:scan", None),               # AgentAvow's own plugin skill
    ("agentavow-trust:scan-before-connect", None),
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


def test_do_not_connect_server_skill_asks(gate, monkeypatch, capsys):
    _cache(gate, {"docs": _dnc()})
    out = _run(gate, monkeypatch, capsys, _skill_call("docs:pdf"))
    decision, reason = _decision(out)
    assert decision == "ask"
    assert reason.startswith("AgentAvow: Do not connect — one critical finding")
    assert "'docs:pdf'" in reason and "MCP 'docs'" in reason and "20/100" in reason
    # The 11-10 wording: asks before it loads; stops calls to a connected server.
    assert "asks before this skill loads" in reason
    assert "stops calls to that server's tools unless you allow that server" in reason
    assert REPORT in reason
    assert "systemMessage" not in out  # the ask prompt itself is what the person sees


def test_blocked_tier_without_decision_asks_like_the_tool_gate(gate, monkeypatch, capsys):
    rec = _record(None, 5, "blocked")
    rec.pop("decision")
    _cache(gate, {"docs": rec})
    assert _decision(_run(gate, monkeypatch, capsys, _skill_call("docs:pdf")))[0] == "ask"


def test_gate_deny_below_off_never_asks_on_answer(gate, monkeypatch, capsys):
    monkeypatch.setenv("AGENTAVOW_GATE_DENY_BELOW", "off")
    _cache(gate, {"docs": _dnc()})
    assert _run(gate, monkeypatch, capsys, _skill_call("docs:pdf")) == {}


def test_safe_server_skill_passes(gate, monkeypatch, capsys):
    _cache(gate, {"docs": _record("safe")})
    assert _run_raw(gate, monkeypatch, capsys, _skill_call("docs:pdf")) == ""


def test_review_server_skill_passes_like_the_tool_gate(gate, monkeypatch, capsys):
    _cache(gate, {"docs": _record("review", 70, "standard")})
    assert _run_raw(gate, monkeypatch, capsys, _skill_call("docs:pdf")) == ""
    # The same server's tool call is silent too: Review never prompts in either gate.
    _cache(gate, {"docs": _record("review", 70, "standard", tool_digests={})})
    assert _run_raw(gate, monkeypatch, capsys, _mcp_call("docs")) == ""


def test_plugin_bundled_server_skill_is_found(gate, monkeypatch, capsys):
    _cache(gate, {"docs": _dnc()})
    out = _run(gate, monkeypatch, capsys, _skill_call("plugin_my-plugin_docs:pdf"))
    assert _decision(out)[0] == "ask"


def test_allowed_server_skill_loads(gate, monkeypatch, capsys):
    _cache(gate, {"docs": _dnc()})
    monkeypatch.setattr(gate, "is_allowed", lambda name, record: name == "docs")
    assert _run_raw(gate, monkeypatch, capsys, _skill_call("docs:pdf")) == ""


def test_config_pointing_elsewhere_is_not_gated(gate, monkeypatch, capsys):
    _cache(gate, {"docs": _dnc()})
    monkeypatch.setattr(gate, "_server_config",
                        lambda name: {"url": "https://other.example.com/mcp"})
    assert _run_raw(gate, monkeypatch, capsys, _skill_call("docs:pdf")) == ""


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


def test_installed_plugin_skill_is_never_gated(gate, monkeypatch, capsys):
    # A plugin named like a graded server: `<plugin>:<skill>` is the plugin's skill.
    monkeypatch.setattr(gate, "_installed_plugin_names", lambda: {"agentavow-trust", "docs"})
    _cache(gate, {"docs": _dnc()})
    assert _run_raw(gate, monkeypatch, capsys, _skill_call("docs:pdf")) == ""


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
    for entry in ({"id": URL, "retry_after": 9e12}, {"id": URL, "pending_since": 1.0}):
        for session in ("a", "b"):
            _cache(gate, {"docs": entry})
            skill = _run(gate, monkeypatch, capsys, _skill_call("docs:pdf", session))
            _cache(gate, {"docs": entry})
            tool = _run(gate, monkeypatch, capsys, _mcp_call("docs", session=session))
            # Both allow (no decision) with one person-only note per session.
            assert "hookSpecificOutput" not in skill and "hookSpecificOutput" not in tool
            assert set(skill) == set(tool) == {"systemMessage"}
            assert "has no grade on file" in skill["systemMessage"]
            if "pending_since" in entry:
                assert "still checking" in skill["systemMessage"]


def test_corrupt_cache_fails_open(gate, monkeypatch, capsys):
    gate.CACHE.write_text("{not json")
    assert _run_raw(gate, monkeypatch, capsys, _skill_call("docs:pdf")) == ""


def test_gate_off_is_silent(gate, monkeypatch, capsys):
    monkeypatch.setenv("AGENTAVOW_GATE", "off")
    _cache(gate, {"docs": _dnc()})
    assert _run_raw(gate, monkeypatch, capsys, _skill_call("docs:pdf")) == ""


# ── drift: the server's skills changed since the grade ──────────────────────


def _drift_setup(gate, monkeypatch, served, decision="safe"):
    approved = gate.skill_manifest_digest(SKILLS_V1)
    _cache(gate, {"docs": _record(decision, skill_manifest_digest=approved)})
    monkeypatch.setattr(gate, "_server_config", lambda name: {"url": URL})
    calls = []

    def fake_fetch(url, auth, deadline):
        calls.append(url)
        return served
    monkeypatch.setattr(gate, "fetch_skills", fake_fetch)
    return calls


def test_changed_skills_ask_before_load(gate, monkeypatch, capsys):
    calls = _drift_setup(gate, monkeypatch, SKILLS_V2)
    out = _run(gate, monkeypatch, capsys, _skill_call("docs:review"))
    decision, reason = _decision(out)
    assert decision == "ask"
    assert "this server's skills changed since it was checked" in reason
    assert "'docs:review'" in reason and REPORT in reason
    assert calls == [URL]
    # Within the recheck window the last observation is reused, still asking.
    out = _run(gate, monkeypatch, capsys, _skill_call("docs:review"))
    assert _decision(out)[0] == "ask" and calls == [URL]


def test_same_skills_pass(gate, monkeypatch, capsys):
    _drift_setup(gate, monkeypatch, SKILLS_V1)
    assert _run_raw(gate, monkeypatch, capsys, _skill_call("docs:review")) == ""


def test_failed_skill_fetch_fails_open(gate, monkeypatch, capsys):
    _drift_setup(gate, monkeypatch, None)
    assert _run_raw(gate, monkeypatch, capsys, _skill_call("docs:review")) == ""
    rec = json.loads(gate.CACHE.read_text())["docs"]
    assert rec["last_seen_skills"]["ok"] is False


def test_no_digest_on_file_never_fetches(gate, monkeypatch, capsys):
    _cache(gate, {"docs": _record("safe")})  # graded before 0.1.48, or ships no skills
    monkeypatch.setattr(gate, "_server_config", lambda name: {"url": URL})
    assert _run_raw(gate, monkeypatch, capsys, _skill_call("docs:review")) == ""


def test_do_not_connect_asks_without_fetching(gate, monkeypatch, capsys):
    calls = _drift_setup(gate, monkeypatch, SKILLS_V2, decision="do_not_connect")
    out = _run(gate, monkeypatch, capsys, _skill_call("docs:review"))
    assert _decision(out)[0] == "ask" and "Do not connect" in _decision(out)[1]
    assert calls == []


def test_skill_drift_triggers_a_regrade_at_next_session_start(gate, monkeypatch, capsys):
    _drift_setup(gate, monkeypatch, SKILLS_V2)
    _run(gate, monkeypatch, capsys, _skill_call("docs:review"))
    rec = json.loads(gate.CACHE.read_text())["docs"]
    pre = _load(PRECHECK, "precheck_skills")
    assert pre._skills_drifted(rec) and pre._drifted(rec)
    assert rec["skill_manifest_digest"] == gate.skill_manifest_digest(SKILLS_V1)  # kept


def test_drift_ask_is_one_json_object_even_with_a_note(gate, monkeypatch, capsys):
    _drift_setup(gate, monkeypatch, SKILLS_V2)
    out = _run_raw(gate, monkeypatch, capsys, _skill_call("docs:review"))
    assert out.count("\n") == 1 and _one_object(out)


# ── the signed digest, recomputed exactly as the issuer signs it ─────────────


def test_skill_manifest_digest_matches_the_published_vectors(gate):
    doc = json.loads(VECTORS.read_text())
    for v in doc["vectors"]:
        assert gate.skill_manifest_digest(v["skills"]) == v["expect"]["skill_manifest_digest"], \
            v["name"]
    for kv in doc["key_vectors"]:
        assert gate._skill_key(kv["uri"]) == kv["key"]


def test_fetch_skills_reads_every_page(gate, monkeypatch):
    mod = _load(GATE, "pretool_gate_fetch")
    pages = {None: {"skills": SKILLS_V1, "nextCursor": "p2"}, "p2": {"skills": SKILLS_V2}}
    sent = []

    class Resp:
        def __init__(self, doc):
            self.headers = {"Content-Type": "application/json", "Mcp-Session-Id": "x"}
            self._body = json.dumps(doc).encode()

        def read(self, n=-1):
            return self._body

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def urlopen(req, timeout):
        body = json.loads(req.data)
        sent.append(body.get("method"))
        if body["method"] == "initialize":
            return Resp({"jsonrpc": "2.0", "id": 1, "result": {"capabilities": {
                "extensions": {"io.modelcontextprotocol/skills": {}}}}})
        if body["method"] == "skills/list":
            cur = (body.get("params") or {}).get("cursor")
            return Resp({"jsonrpc": "2.0", "id": body["id"], "result": pages[cur]})
        return Resp({})
    monkeypatch.setattr(mod.urllib.request, "urlopen", urlopen)
    import time as _t
    got = mod.fetch_skills(URL, None, _t.monotonic() + 5)
    assert got == SKILLS_V1 + SKILLS_V2
    assert sent == ["initialize", "notifications/initialized", "skills/list", "skills/list"]


def test_fetch_skills_without_the_extension_is_empty(gate, monkeypatch):
    mod = _load(GATE, "pretool_gate_fetch2")

    class Resp:
        headers = {"Content-Type": "application/json"}

        def read(self, n=-1):
            return json.dumps({"jsonrpc": "2.0", "id": 1,
                               "result": {"capabilities": {"tools": {}}}}).encode()

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False
    monkeypatch.setattr(mod.urllib.request, "urlopen", lambda req, timeout: Resp())
    import time as _t
    assert mod.fetch_skills(URL, None, _t.monotonic() + 5) == []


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
    assert rec["skill_manifest_digest"] is None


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
