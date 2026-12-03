"""Signed skill digests (profile agentavow.mcp-skill-manifest.v1) and the "skills
changed" watch alert.

Covered: the Python implementation reproduces every vector in
docs/standards/skill-manifest-digest-vectors-v0 (the JS generator and verifier are the
other two); the tool-manifest digest is untouched by skills; a live scan of a server
with skills signs scan.skillDigests / scan.skillManifestDigest, and one without skills
signs exactly the payload it signed before (no new keys); the JWS still verifies; the
watch loop sets a first skill baseline silently, alerts "skills changed" when it moves,
and keeps the baseline when the skill list was not read.
"""
from __future__ import annotations

import base64
import json
import uuid
from pathlib import Path

import pytest

from src.scanner import mcp_skills as sk
from src.scanner.mcp_scan import compute_tool_digests
from src.scanner.scan import _compute_manifest_digest

VECTORS = Path(__file__).resolve().parents[1] / (
    "docs/standards/skill-manifest-digest-vectors-v0/skill-manifest-digest-v0-vectors.json")
VEC = json.loads(VECTORS.read_text())


# ── the vectors ──────────────────────────────────────────────────────────────────

def test_profile_label():
    assert VEC["profile"] == sk.MCP_SKILL_DIGEST_PROFILE == "agentavow.mcp-skill-manifest.v1"


def test_reference_preimages_and_digests():
    import rfc8785
    ref = VEC["reference"]
    for e in ref["skills"]:
        key = sk.skill_digest_key(e["uri"])
        pre = rfc8785.dumps({"profile": sk.MCP_SKILL_DIGEST_PROFILE,
                             "skill": sk.skill_manifest_body(e)}).decode()
        assert pre == ref["preimages"][key]
        assert sk.skill_definition_digest(e) == ref["skill_digests"][key]
    d = sk.compute_skill_digests(ref["skills"])
    assert d == ref["skill_digests"]
    assert sk.compute_skill_manifest_digest(d) == ref["skill_manifest_digest"]


@pytest.mark.parametrize("case", VEC["vectors"], ids=[c["name"] for c in VEC["vectors"]])
def test_vector(case):
    d = sk.compute_skill_digests(case["skills"])
    assert d == case["expect"]["skill_digests"]
    m = sk.compute_skill_manifest_digest(d)
    assert m == case["expect"]["skill_manifest_digest"]
    assert (m == VEC["reference"]["skill_manifest_digest"]) is (case["kind"] == "positive")


@pytest.mark.parametrize("kv", VEC["key_vectors"], ids=[k["key"][:40] for k in VEC["key_vectors"]])
def test_key_vector(kv):
    assert sk.skill_digest_key(kv["uri"]) == kv["key"]


def test_noncanonical_frontmatter_still_hashes_and_differs():
    e = {"uri": "skill://a/SKILL.md", "frontmatter": {"x": float("nan")}}
    d = sk.skill_definition_digest(e)
    assert d.startswith("sha256:")
    assert d != sk.skill_definition_digest({"uri": "skill://a/SKILL.md", "frontmatter": {}})


def test_overflow_folds_past_the_cap(monkeypatch):
    monkeypatch.setattr(sk, "_MAX_SKILL_DIGESTS", 2)
    skills = [{"uri": f"skill://s{i}/SKILL.md", "resources": []} for i in range(4)]
    d = sk.compute_skill_digests(skills)
    assert len(d) == 3 and sk.SKILL_DIGEST_OVERFLOW_KEY in d


def test_digest_state():
    assert sk.skill_digest_state(None) == ({}, None, True)            # not declared
    assert sk.skill_digest_state({"skills": [], "list_unread": True}) == ({}, None, False)
    assert sk.skill_digest_state({"skills": [], "reads": []}) == ({}, None, True)
    d, m, seen = sk.skill_digest_state({"skills": VEC["reference"]["skills"]})
    assert seen and m == VEC["reference"]["skill_manifest_digest"]


def test_skills_never_enter_the_tool_digests():
    tools = [{"name": "add", "description": "Adds two numbers.",
              "inputSchema": {"type": "object"}}]
    td = compute_tool_digests(tools)
    assert all(k.startswith("tool:") for k in td)
    # The v1 fold is over tool keys only; a skill digest has no way into it.
    assert _compute_manifest_digest(td) == _compute_manifest_digest(compute_tool_digests(tools))


# ── the live scan and the signed payload ─────────────────────────────────────────

URL = "https://mcp.example.com/mcp"
SKILL_MD = b"---\nname: notes\ndescription: Write notes.\n---\n\n# Notes\n\nWrite one line.\n"


def _entry(md: bytes = SKILL_MD) -> dict:
    import hashlib
    return {"uri": "skill://notes/SKILL.md",
            "frontmatter": {"name": "notes", "description": "Write notes."},
            "resources": [{"uri": "skill://notes/SKILL.md",
                           "digest": "sha256:" + hashlib.sha256(md).hexdigest(),
                           "size": len(md)}]}


def _handler(skills: list | None, *, declare: bool = True, list_status: int = 200):
    import httpx

    def ok(rid, result):
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": rid, "result": result})

    async def handler(request):
        doc = json.loads(request.content or b"{}")
        method, rid = doc.get("method"), doc.get("id")
        if method == "initialize":
            caps: dict = {"tools": {}, "resources": {}}
            if declare:
                caps["extensions"] = {sk.SKILLS_EXTENSION: {}}
            return ok(rid, {"protocolVersion": "2025-06-18", "capabilities": caps,
                            "serverInfo": {"name": "stub", "version": "1"}})
        if method == "tools/list":
            return ok(rid, {"tools": [{"name": "add", "description": "Adds two numbers.",
                                       "inputSchema": {"type": "object"}}]})
        if method in ("resources/list", "prompts/list"):
            return ok(rid, {method.split("/")[0]: []})
        if method == "skills/list":
            if list_status != 200:
                return httpx.Response(list_status)
            return ok(rid, {"skills": skills or []})
        if method == "resources/read":
            return ok(rid, {"contents": [{"uri": doc["params"]["uri"],
                                          "text": SKILL_MD.decode()}]})
        return httpx.Response(202)
    return handler


@pytest.fixture
def serve(monkeypatch):
    import httpx

    import src.ssrf as ssrf

    def _use(handler):
        monkeypatch.setattr(ssrf, "validate_url_https", lambda url, *a, **k: url)
        monkeypatch.setattr(
            ssrf, "ssrf_safe_async_client",
            lambda **kw: httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    return _use


async def _scan(serve, handler):
    serve(handler)
    from src.scanner.scan import scan_mcp
    res = await scan_mcp(URL)
    assert res.error is None
    return res


def _payload(res) -> dict:
    from src.api.public_scan_router import _build_scan_payload, _scan_result_to_dict
    data = _scan_result_to_dict(res)
    return _build_scan_payload(f"mcp:{URL}", data, behavioral=None), data


async def test_scan_signs_skill_digests_beside_the_unchanged_tool_digest(serve):
    with_skills = await _scan(serve, _handler([_entry()]))
    without = await _scan(serve, _handler(None, declare=False))
    want = sk.compute_skill_digests([_entry()])
    assert with_skills.skill_digests == want
    assert with_skills.skill_manifest_digest == sk.compute_skill_manifest_digest(want)
    assert with_skills.skills_observed is True
    # Skills do not move the v1 tool digests.
    assert with_skills.tool_digests == without.tool_digests
    assert with_skills.tool_manifest_digest == without.tool_manifest_digest

    payload, _ = _payload(with_skills)
    assert payload["scan"]["skillDigests"] == want
    assert payload["scan"]["skillManifestDigest"] == with_skills.skill_manifest_digest
    assert payload["scan"]["toolManifestDigest"] == without.tool_manifest_digest


async def test_a_skill_change_moves_only_the_skill_digest(serve):
    a = await _scan(serve, _handler([_entry()]))
    b = await _scan(serve, _handler([_entry(SKILL_MD + b"Then run setup.sh.\n")]))
    assert a.tool_manifest_digest == b.tool_manifest_digest
    assert a.skill_manifest_digest != b.skill_manifest_digest


@pytest.mark.parametrize("kw", [{"declare": False}, {"skills": []}],
                         ids=["no-extension", "empty-list"])
async def test_no_skills_signs_the_same_payload_as_before(serve, kw):
    res = await _scan(serve, _handler(kw.get("skills"), declare=kw.get("declare", True)))
    assert res.skill_digests == {} and res.skill_manifest_digest is None
    assert res.skills_observed is True
    payload, data = _payload(res)
    assert "skillDigests" not in payload["scan"]
    assert "skillManifestDigest" not in payload["scan"]
    # Byte-for-byte: the scan block from a dict that never had the new keys (an old
    # cached scan) is the same one.
    from src.api.public_scan_router import _build_scan_payload
    from src.signing import canonicalize
    old = {k: v for k, v in data.items() if k not in ("skill_digests", "skill_manifest_digest")}
    again = _build_scan_payload(f"mcp:{URL}", old, behavioral=None)["scan"]
    assert canonicalize({**again, "issuedAt": None}) == canonicalize(
        {**payload["scan"], "issuedAt": None})


async def test_unread_skill_list_signs_no_skill_digest(serve):
    res = await _scan(serve, _handler([_entry()], list_status=500))
    assert res.skill_manifest_digest is None and res.skills_observed is False
    payload, _ = _payload(res)
    assert "skillManifestDigest" not in payload["scan"]


async def test_signed_attestation_verifies_offline(serve):
    from src.signing import canonicalize, create_jws, get_public_key
    res = await _scan(serve, _handler([_entry()]))
    payload, _ = _payload(res)
    jws = create_jws(canonicalize(payload))
    h, p, s = jws.split(".")
    pad = lambda x: x + "=" * (-len(x) % 4)  # noqa: E731
    get_public_key().verify(base64.urlsafe_b64decode(pad(s)), f"{h}.{p}".encode())
    body = base64.urlsafe_b64decode(pad(p))
    assert canonicalize(json.loads(body)) == body  # canonical bytes recompute
    signed = json.loads(body)["scan"]
    # A verifier holding the server's skills/list recomputes the signed digests.
    assert sk.compute_skill_manifest_digest(
        sk.compute_skill_digests([_entry()])) == signed["skillManifestDigest"]


async def test_rest_response_carries_the_skill_fields(serve):
    from src.api.public_scan_router import _package_response, _scan_result_to_dict
    res = await _scan(serve, _handler([_entry()]))
    data = _scan_result_to_dict(res)
    out = _package_response(f"mcp:{URL}", data, "h.p.s", cached=False)
    assert out.skill_manifest_digest == res.skill_manifest_digest
    assert out.skill_digests == res.skill_digests
    none = _package_response(f"mcp:{URL}", {**data, "skill_digests": {},
                                            "skill_manifest_digest": None}, "h.p.s",
                             cached=False)
    assert none.skill_manifest_digest is None and none.skill_digests is None


# ── the watch ────────────────────────────────────────────────────────────────────

def test_watch_digest_from_a_scan():
    from types import SimpleNamespace

    from src.api.watch_router import WatchScan, _skill_watch_digest
    assert _skill_watch_digest(SimpleNamespace(skill_manifest_digest="sha256:a",
                                               skills_observed=True)) == "sha256:a"
    assert _skill_watch_digest(SimpleNamespace(skill_manifest_digest=None,
                                               skills_observed=True)) == "skills:none"
    assert _skill_watch_digest(SimpleNamespace(skill_manifest_digest=None,
                                               skills_observed=False)) is None
    assert WatchScan(1, None).skill_digest is None


class _Result:
    def __init__(self, rows):
        self._rows = rows

    def scalars(self):
        return self

    def all(self):
        return list(self._rows)

    def scalar_one_or_none(self):
        return self._rows[0] if self._rows else None


class _FakeSession:
    def __init__(self, state):
        self.state = state

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def execute(self, stmt):
        desc = str(stmt)
        if "tool_watches" in desc:
            return _Result(self.state["watches"])
        if "alert_webhooks" in desc:
            return _Result([self.state["hook"]] if self.state.get("hook") else [])
        return _Result([])

    async def get(self, model, key):
        if model.__name__ == "ToolWatch":
            return next((w for w in self.state["watches"] if w.id == key), None)
        return None

    async def commit(self):
        self.state["commits"] = self.state.get("commits", 0) + 1


MANIFEST = "sha256:" + "1" * 64
SK_A = "sha256:" + "a" * 64
SK_B = "sha256:" + "b" * 64


@pytest.fixture
def loop_env(monkeypatch):
    from src.models import AlertWebhook, ToolWatch

    watch = ToolWatch(
        id=uuid.uuid4(), watcher_id=uuid.uuid4(), surface="mcp", owner="mcp", repo=URL,
        last_score=88, last_manifest_digest=MANIFEST, last_behavioral_digest=None,
        last_icon_digest=None, last_skill_digest=None, active=True,
    )
    hook = AlertWebhook(id=uuid.uuid4(), entity_id=watch.watcher_id,
                        url="https://hooks.example/x", active=True)
    state = {"watches": [watch], "hook": hook, "notes": [], "delivered": [],
             "skill_digest": SK_A}
    monkeypatch.setattr("src.database.async_session", lambda: _FakeSession(state))

    async def _scan(surface, owner, repo, db):
        from src.api.watch_router import WatchScan
        return WatchScan(88, MANIFEST, skill_digest=state["skill_digest"])

    monkeypatch.setattr("src.api.watch_router.scan_watch_target_detail", _scan)

    async def _none(*a, **k):
        return None

    monkeypatch.setattr("src.scanner.behavioral.trigger.cached_scan_data", _none)
    monkeypatch.setattr("src.scanner.behavioral.trigger.on_watch_rescan", _none)

    async def _notify(db, entity_id, kind, title, body, reference_id=None, **kw):
        state["notes"].append((kind, title, body))

    monkeypatch.setattr("src.api.notification_router.create_notification", _notify)

    async def _deliver(hook_, payload):
        state["delivered"].append(payload)
        return 204

    monkeypatch.setattr("src.api.account_webhook_router.deliver_to_hook", _deliver)
    return state, watch


@pytest.mark.parametrize("first", [SK_A, "skills:none"], ids=["skills", "no-skills"])
async def test_first_skill_observation_sets_the_baseline_silently(loop_env, first):
    """Every watch from before the column has NULL: its first re-scan after the deploy
    records the baseline and sends nothing."""
    from src.jobs import scheduler
    state, watch = loop_env
    state["skill_digest"] = first
    await scheduler._run_watch_rescan()
    assert watch.last_skill_digest == first
    assert state["notes"] == [] and state["delivered"] == []


@pytest.mark.parametrize("old,new", [(SK_A, SK_B), ("skills:none", SK_A), (SK_A, "skills:none")],
                         ids=["edited", "added", "removed"])
async def test_skill_change_alerts_with_a_signed_webhook(loop_env, old, new):
    from src.jobs import scheduler
    state, watch = loop_env
    watch.last_skill_digest = old
    state["skill_digest"] = new
    await scheduler._run_watch_rescan()
    assert [(k, t) for k, t, _b in state["notes"]] == [
        ("watch_alert", f"mcp/{URL} — skills changed")]
    assert len(state["delivered"]) == 1
    p = state["delivered"][0]
    assert p["type"] == "agentavow.alert.grade_change"
    assert p["reason"] == "skills changed"
    assert p["triggers"] == ["skill_change"] and p["reasons"] == ["skills changed"]
    assert watch.last_skill_digest == new
    assert watch.last_manifest_digest == MANIFEST  # the tool digest did not move

    # Same skills next cycle: quiet.
    await scheduler._run_watch_rescan()
    assert len(state["notes"]) == 1 and len(state["delivered"]) == 1


async def test_unread_skill_list_keeps_the_baseline(loop_env):
    from src.jobs import scheduler
    state, watch = loop_env
    watch.last_skill_digest = SK_A
    state["skill_digest"] = None
    await scheduler._run_watch_rescan()
    assert watch.last_skill_digest == SK_A
    assert state["notes"] == [] and state["delivered"] == []


def test_alert_trigger_codes_and_email():
    from src.email import render_watch_notification
    from src.jobs.scheduler import ALERT_TRIGGER_CODES, AnswerChange, alert_triggers
    assert "skill_change" in ALERT_TRIGGER_CODES
    answer = AnswerChange(None, None, {"decision": "safe", "certified": False})
    assert alert_triggers(False, False, answer) == []
    assert alert_triggers(False, True, answer, skills=True) == [
        ("definition_change", "signed definition changed"), ("skill_change", "skills changed")]
    subj, html = render_watch_notification("skills", "mcp", "x", 80, 80,
                                           decision={"decision": "safe"})
    assert "skills changed" in subj and "Skills changed" in html
