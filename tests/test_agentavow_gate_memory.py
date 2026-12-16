"""Plugin 0.1.50: the gate's own memory is integrity-checked.

The markers the session start leaves for a server it could not grade, and the memory
of servers AgentAvow denied on a verified grade (gate-denied.json), carry a local MAC
under the machine's allow key. A marker is relied on only with a MAC that verifies and
beside an intact memory; an edited memory entry keeps denying; a missing or edited
memory makes a marker ask, and the session start grades that server again.
"""
from __future__ import annotations

import importlib.util
import io
import json
import pathlib
import time
import urllib.error

import pytest

from tests._signed_grades import sign_new_records, sign_record, use_test_key

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "plugins" / "agentavow-trust" / "scripts"
URL = "https://mcp.example.com/mcp"
REPORT = "https://agentavow.com/check/mcp?endpoint=https%3A%2F%2Fmcp.example.com%2Fmcp"
DAY = 24 * 3600


def _load(name: str, alias: str):
    spec = importlib.util.spec_from_file_location(alias, SCRIPTS / name)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def gate(tmp_path, monkeypatch):
    mod = _load("agentavow_pretool_gate.py", "gate_memory_gate")
    monkeypatch.setattr(mod, "CACHE", tmp_path / "scanned.json")
    use_test_key(mod, monkeypatch)
    for var in ("AGENTAVOW_GATE", "AGENTAVOW_GATE_DENY_BELOW", "AGENTAVOW_GATE_RECHECK_SECONDS"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(mod, "_server_config", lambda name: {"type": "http", "url": URL})
    return mod


@pytest.fixture
def pc(tmp_path, monkeypatch):
    mod = _load("agentavow_precheck.py", "gate_memory_precheck")
    monkeypatch.setattr(mod, "CACHE", tmp_path / "scanned.json")
    sign_new_records(mod, monkeypatch)
    monkeypatch.setattr(mod, "_start_active", lambda: None)
    monkeypatch.setattr("sys.stdin", io.StringIO("{}"))
    monkeypatch.chdir(tmp_path)
    return mod


def _denied() -> dict:
    rec = {"id": URL, "kind": "mcp", "url": URL, "approved_at": 1000.0, "score": 88,
           "tier": "trusted", "grade": "B", "verdict": "do not connect", "blocking": 0,
           "decision": "do_not_connect", "decision_reason": "test reason",
           "report_url": REPORT, "tool_manifest_digest": "sha256:m",
           "tool_digests": {"tool:ask": "sha256:a"}}
    return sign_record(rec, time.time())


def _call(session="s1") -> dict:
    return {"hook_event_name": "PreToolUse", "tool_name": "mcp__srv__ask", "tool_input": {},
            "tool_use_id": "t1", "session_id": session, "cwd": "/"}


def _run(gate, monkeypatch, capsys, session="s1") -> dict:
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(_call(session))))
    gate.main()
    out = capsys.readouterr().out
    return json.loads(out) if out else {}


def _decision(out: dict) -> str | None:
    return (out.get("hookSpecificOutput") or {}).get("permissionDecision")


def _cache(gate, entry) -> None:
    gate.CACHE.write_text(json.dumps({"srv": entry}))


def _deny_once(gate, monkeypatch, capsys) -> None:
    """A session start stored a verified Do not connect; the gate refused it, and
    remembered it (beside the intact memory the session start keeps)."""
    gate._save_denied({}, True)
    _cache(gate, _denied())
    assert _decision(_run(gate, monkeypatch, capsys)) == "deny"
    state = gate._denied_state()
    assert state["intact"] and URL in state["deny"]


def _memory(gate) -> dict:
    return json.loads(gate.denied_file().read_text())


def _write_memory(gate, data: dict) -> None:
    gate.denied_file().write_text(json.dumps(data))


def _retry_marker(now=None) -> dict:
    return {"id": URL, "retry_after": (now or time.time()) + 6 * DAY}


# ── the shapes: each must ask or deny, never the note-and-allow ────────────────


@pytest.mark.parametrize("sealed", [False, True], ids=["unsealed", "replayed-sealed"])
def test_marker_over_a_deny_with_the_memory_deleted_asks(gate, pc, monkeypatch, capsys, sealed):
    _deny_once(gate, monkeypatch, capsys)
    marker = gate.seal_marker(_retry_marker()) if sealed else _retry_marker()
    _cache(gate, marker)
    gate.denied_file().unlink()
    out = _run(gate, monkeypatch, capsys, session="s2")
    assert _decision(out) == "ask" and "systemMessage" not in out
    # The session start checks it again instead of honouring the marker.
    assert not pc._is_cached(marker, URL, time.time())


@pytest.mark.parametrize("garbage", ["", "{", "[]", '{"v": 2, "denied": []}'])
def test_marker_with_an_unreadable_memory_asks(gate, pc, monkeypatch, capsys, garbage):
    _deny_once(gate, monkeypatch, capsys)
    marker = gate.seal_marker(_retry_marker())
    _cache(gate, marker)
    gate.denied_file().write_text(garbage)
    assert _decision(_run(gate, monkeypatch, capsys, session="s2")) == "ask"
    assert not pc._is_cached(marker, URL, time.time())


@pytest.mark.parametrize("seen", [lambda now: now - 31 * DAY, lambda now: now + 2 * DAY],
                         ids=["backdated", "future"])
def test_marker_with_an_edited_seen_at_denies(gate, pc, monkeypatch, capsys, seen):
    # Changing seen_at by hand breaks the entry's MAC: it keeps denying.
    _deny_once(gate, monkeypatch, capsys)
    data = _memory(gate)
    data["denied"][URL]["seen_at"] = seen(time.time())
    _write_memory(gate, data)
    marker = gate.seal_marker(_retry_marker())
    _cache(gate, marker)
    assert _decision(_run(gate, monkeypatch, capsys, session="s2")) == "deny"
    assert not pc._is_cached(marker, URL, time.time())


@pytest.mark.parametrize("seen", [lambda now: now - 31 * DAY, lambda now: now + 2 * DAY],
                         ids=["backdated", "future"])
def test_marker_beside_a_verified_entry_out_of_its_window_asks(
        gate, pc, monkeypatch, capsys, seen):
    # An entry whose MAC verifies but whose date falls outside the window no longer
    # denies by itself, but a marker for the same id is not relied on either.
    now = time.time()
    key = gate._allow_key(create=True)
    entry = {"score": 88, "tier": "trusted", "signed_at": now - 40 * DAY, "seen_at": seen(now)}
    gate._save_denied({URL: gate._seal_denied(URL, entry, key)}, True)
    marker = gate.seal_marker(_retry_marker(now))
    _cache(gate, marker)
    out = _run(gate, monkeypatch, capsys)
    assert _decision(out) == "ask" and "systemMessage" not in out
    assert not pc._is_cached(marker, URL, now)


@pytest.mark.parametrize("marker", [
    pytest.param(lambda now: {"id": URL, "retry_after": now + 600}, id="retry"),
    pytest.param(lambda now: {"id": URL, "pending_since": now, "tries": 1}, id="pending"),
    pytest.param(lambda now: {"id": URL, "unreachable_at": now}, id="unreachable"),
    pytest.param(lambda now: {"id": URL, "unreachable_at": now, "mac": "0" * 64}, id="bad-mac"),
    pytest.param(lambda now: {"id": URL, "unreachable_at": now, "mac": 7}, id="mac-not-text"),
])
def test_a_forged_marker_without_a_valid_mac_asks(gate, pc, monkeypatch, capsys, marker):
    gate._save_denied({}, True)
    entry = marker(time.time())
    _cache(gate, entry)
    out = _run(gate, monkeypatch, capsys)
    assert _decision(out) == "ask" and "systemMessage" not in out
    assert not pc._is_cached(entry, URL, time.time())


def test_a_sealed_marker_edited_afterwards_asks(gate, monkeypatch, capsys):
    gate._save_denied({}, True)
    marker = gate.seal_marker({"id": URL, "retry_after": time.time() + 600})
    marker["retry_after"] += 3600  # pushed out by hand: the MAC no longer matches
    _cache(gate, marker)
    assert _decision(_run(gate, monkeypatch, capsys)) == "ask"


@pytest.mark.parametrize("edit", [
    pytest.param(lambda e: e.update(score=10), id="score"),
    pytest.param(lambda e: e.update(decision_reason="edited"), id="reason"),
    pytest.param(lambda e: e.pop("mac"), id="mac-removed"),
    pytest.param(lambda e: e.update(mac="f" * 64), id="mac-replaced"),
])
def test_a_tampered_memory_entry_denies(gate, pc, monkeypatch, capsys, edit):
    _deny_once(gate, monkeypatch, capsys)
    data = _memory(gate)
    edit(data["denied"][URL])
    _write_memory(gate, data)
    marker = gate.seal_marker(_retry_marker())
    for entry in (marker, None):  # a marker over it, or the grade removed
        _cache(gate, entry) if entry else gate.CACHE.write_text("{}")
        out = _run(gate, monkeypatch, capsys, session="s2")
        assert _decision(out) == "deny"
        reason = out["hookSpecificOutput"]["permissionDecisionReason"]
        assert "could not be verified" in reason and "edited" not in reason
    assert not pc._is_cached(marker, URL, time.time())


def test_a_memory_entry_moved_to_another_id_denies_both(gate, monkeypatch, capsys):
    _deny_once(gate, monkeypatch, capsys)
    data = _memory(gate)
    data["denied"]["https://other.example.com/mcp"] = data["denied"].pop(URL)
    _write_memory(gate, data)
    assert gate._denied_memory()["https://other.example.com/mcp"] == {"unverified": True}
    _cache(gate, gate.seal_marker(_retry_marker()))
    assert _decision(_run(gate, monkeypatch, capsys, session="s2")) == "ask"  # file MAC


def test_an_entry_removed_from_the_memory_asks(gate, pc, monkeypatch, capsys):
    _deny_once(gate, monkeypatch, capsys)
    data = _memory(gate)
    del data["denied"][URL]
    _write_memory(gate, data)  # still well-formed, but the file's own MAC fails
    marker = gate.seal_marker(_retry_marker())
    _cache(gate, marker)
    assert _decision(_run(gate, monkeypatch, capsys, session="s2")) == "ask"
    assert not pc._is_cached(marker, URL, time.time())


def test_a_replaced_allow_key_voids_markers_and_entries(gate, monkeypatch, capsys):
    _deny_once(gate, monkeypatch, capsys)
    marker = gate.seal_marker(_retry_marker())
    gate.allow_key_file().unlink()
    gate._allow_key(create=True)  # a fresh key: nothing made with the old one verifies
    _cache(gate, marker)
    assert _decision(_run(gate, monkeypatch, capsys, session="s2")) == "deny"


# ── the genuine paths still work ───────────────────────────────────────────────


def test_a_fresh_unreachable_marker_from_the_session_start_notes_and_allows(
        gate, pc, monkeypatch, capsys):
    def offline(t, force=False, stored=False):
        raise urllib.error.URLError(OSError("unreachable"))

    monkeypatch.setattr(pc, "_targets", lambda: [{"name": "srv", "kind": "mcp", "id": URL,
                                                   "url": URL}])
    monkeypatch.setattr(pc, "_scan", offline)
    pc.main()
    capsys.readouterr()
    entry = json.loads(pc.CACHE.read_text())["srv"]
    assert "unreachable_at" in entry and "mac" in entry
    assert gate._denied_state()["intact"]
    out = _run(gate, monkeypatch, capsys)
    assert _decision(out) is None and "no answer on file" in out["systemMessage"]


def test_the_session_start_marker_shapes_carry_a_mac_the_gate_accepts(gate, pc):
    now = time.time()
    for body in ({"id": URL, "retry_after": now + pc.RETRY_UNSCANNABLE},
                 {"id": URL, "pending_since": now, "tries": 1},
                 {"id": URL, "unreachable_at": now}):
        assert gate.marker_usable(pc.seal_marker(body), URL, now)
        assert not gate.marker_usable(body, URL, now)


def test_the_session_start_rewrites_an_edited_memory_after_grading_again(
        gate, pc, monkeypatch, capsys):
    _deny_once(gate, monkeypatch, capsys)
    gate.denied_file().unlink()
    _cache(gate, gate.seal_marker(_retry_marker()))
    monkeypatch.setattr(pc, "_targets", lambda: [{"name": "srv", "kind": "mcp", "id": URL,
                                                   "url": URL}])
    graded = []

    def scan(t, force=False, stored=False):
        graded.append(t["id"])
        return {"score": 88, "verdict": "do not connect", "blocking": 0, "tier": "trusted",
                "grade": "B", "decision": "do_not_connect", "decision_reason": "test reason",
                "tool_digests": {}, "tool_manifest_digest": None}

    monkeypatch.setattr(pc, "_scan", scan)
    pc.main()
    capsys.readouterr()
    assert graded == [URL]  # the marker was not honoured
    state = gate._denied_state()
    assert state["intact"] and URL in state["deny"]
    assert _decision(_run(gate, monkeypatch, capsys, session="s3")) == "deny"


# ── migration from 0.1.49 ──────────────────────────────────────────────────────


def test_unsigned_049_memory_keeps_denying_until_a_verified_grade_rewrites_it(
        gate, monkeypatch, capsys):
    now = time.time()
    _write_memory(gate, {"v": 1, "denied": {URL: {"score": 88, "tier": "trusted",
                                                  "signed_at": now - DAY, "seen_at": now}}})
    _cache(gate, {"id": URL, "retry_after": now + 600})  # a 0.1.49 marker: no MAC
    assert _decision(_run(gate, monkeypatch, capsys)) == "deny"
    # The next verified grade (still Do not connect) rewrites the entry with its MAC.
    _cache(gate, _denied())
    assert _decision(_run(gate, monkeypatch, capsys, session="s2")) == "deny"
    entry = _memory(gate)["denied"][URL]
    assert "mac" in entry and gate._denied_entry_ok(URL, entry, gate._allow_key(False))


def test_unsigned_049_memory_entry_is_cleared_by_any_verified_safe_grade(
        gate, monkeypatch, capsys):
    now = time.time()
    _write_memory(gate, {"v": 1, "denied": {URL: {"signed_at": now + 9e9, "seen_at": now}}})
    safe = {k: v for k, v in _denied().items() if k != "jws"}
    safe.update(decision="safe", verdict="safe", decision_reason=None)
    _cache(gate, sign_record(safe, now))
    assert _decision(_run(gate, monkeypatch, capsys)) is None
    assert URL not in _memory(gate)["denied"]


def test_049_markers_are_graded_again_once(pc, monkeypatch, capsys):
    now = time.time()
    pc._sync_denied_memory({}, now)  # an intact memory: only the marker's MAC is missing
    old = {"id": URL, "retry_after": now + DAY}
    assert not pc._is_cached(old, URL, now)
    assert pc._is_cached(pc.seal_marker(old), URL, now)


def test_049_memory_is_carried_over_by_the_session_start(gate, pc, monkeypatch, capsys):
    now = time.time()
    other = "https://other.example.com/mcp"
    _write_memory(gate, {"v": 1, "denied": {other: {"score": 5, "seen_at": now - 40 * DAY}}})
    pc._save_cache({})
    data = _memory(gate)
    assert data["v"] == 2 and "mac" in data
    assert data["denied"][other] == {"score": 5, "seen_at": now - 40 * DAY}  # kept as is
    assert gate._denied_state()["intact"]
    assert gate._denied_memory()[other] == {"unverified": True}  # and still denying
