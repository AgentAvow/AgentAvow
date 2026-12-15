"""Hosted /mcp: first scans get longer to finish, github.com links work in scan_repo,
and every tools/call is counted by the install it came from (?via=) and, when it goes
back as a tool error, by why. The pinned tools/list stays byte-identical.

Context: docs/internal/mcp-plugin-error-rate-2026-12-14.md (the directory plugin's
31% tool-call error rate)."""
from __future__ import annotations

import asyncio
import hashlib
import json
import pathlib

import httpx
import pytest

from src.bridges import mcp_streamable as m
from src.jobs import mcp_health

FIXTURES = pathlib.Path(__file__).parent / "fixtures"

SCAN = {"trust_score": 90, "trust_tier": "trusted", "findings": {"items": [], "total": 0},
        "metadata": {"files_scanned": 3}}


@pytest.fixture
def bumps(monkeypatch):
    seen: list[str] = []

    async def _bump_metric(name, *a, **k):
        seen.append(name)

    async def _none(*a, **k):
        return None

    monkeypatch.setattr("src.api.metrics_dashboard_router.bump_metric", _bump_metric)
    monkeypatch.setattr(m, "_adoption", _none)
    monkeypatch.setattr(m, "_with_connector_lines", lambda c, s: _async(c))
    return seen


async def _async(v):
    return v


def _recording(calls: list, answer=SCAN, status: int | None = None):
    async def _get(path, params=None):
        calls.append((path, dict(params or {})))
        if path == "/public/scan-catalog":
            return {"rows": []}
        if status is not None:
            req = httpx.Request("GET", "http://internal/api" + path)
            raise httpx.HTTPStatusError(
                "status", request=req, response=httpx.Response(status, request=req))
        return answer
    return _get


async def _call(name: str, args: dict) -> m.types.CallToolResult:
    return await m._on_call_tool(None, m.types.CallToolRequestParams(name=name,
                                                                      arguments=args))


# --- 1. first scans: the API is asked to wait longer than its 20 s default -----------
@pytest.mark.asyncio
@pytest.mark.parametrize("name,args,path", [
    ("scan_repo", {"repo": "octo/hello"}, "/public/scan/octo/hello"),
    ("scan_package", {"registry": "npm", "name": "chalk"}, "/public/scan/package/npm/chalk"),
    ("scan_mcp_server", {"endpoint_url": "https://mcp.example.com/mcp"}, "/public/scan/mcp"),
])
async def test_scan_tools_ask_the_api_to_wait_for_a_first_scan(monkeypatch, bumps, name,
                                                               args, path):
    calls: list = []
    monkeypatch.setattr(m, "_get", _recording(calls))
    res = await _call(name, args)
    assert res.is_error is False
    assert calls[0][0] == path
    wait = calls[0][1]["wait"]
    assert 20 < wait <= m._SCAN_WAIT_MAX_S


def test_wait_budget_stays_under_a_60_second_client_timeout():
    # the wait, plus the 6 s adoption lookup and some slack, under 60 s
    assert m._SCAN_WAIT_MAX_S + 6 < 55
    # the API accepts 0-60
    assert 0 < m._SCAN_WAIT_MAX_S <= 60


def test_wait_shrinks_with_time_already_spent():
    import time
    assert m._scan_wait(time.monotonic()) == {"wait": m._SCAN_WAIT_MAX_S}
    assert m._scan_wait(time.monotonic() - 15)["wait"] == m._SCAN_WAIT_MAX_S - 15
    assert m._scan_wait(time.monotonic() - 500) == {"wait": 0}


@pytest.mark.asyncio
async def test_a_forced_rescan_does_not_carry_the_wait(monkeypatch, bumps):
    calls: list = []
    monkeypatch.setattr(m, "_get", _recording(calls))
    monkeypatch.setattr(m, "_RESCANS_IN_FLIGHT", set())
    await _call("scan_package", {"registry": "npm", "name": "chalk", "force": True})
    await asyncio.sleep(0)
    forced = [p for _path, p in calls if p.get("force")]
    assert forced and all("wait" not in p for p in forced)


# --- 2. a real failure is still a tool error ---------------------------------------
@pytest.mark.asyncio
async def test_a_real_500_is_still_a_tool_error(monkeypatch, bumps):
    monkeypatch.setattr(m, "_get", _recording([], status=500))
    res = await _call("scan_repo", {"repo": "octo/hello"})
    assert res.is_error is True
    assert "mcp:result:error_reason:upstream_error" in bumps


# --- 3. a github.com link in scan_repo ----------------------------------------------
@pytest.mark.parametrize("value", [
    "https://github.com/octo/hello",
    "https://github.com/octo/hello/",
    "http://www.github.com/octo/hello.git",
    "github.com/octo/hello/tree/main/src",
    "https://github.com/octo/hello?tab=readme",
    "https://github.com/octo/hello#readme",
    "git@github.com:octo/hello.git",
    "  HTTPS://GitHub.com/octo/hello  ",
    "octo/hello",
])
def test_github_url_is_normalized_to_owner_name(value):
    assert m._github_repo_ref(value) == "octo/hello"


@pytest.mark.parametrize("value", ["npm chalk", "https://gitlab.com/o/r", "hello", ""])
def test_non_github_input_is_left_alone(value):
    assert m._github_repo_ref(value) == value.strip()


@pytest.mark.asyncio
async def test_scan_repo_with_a_github_url_scans_owner_name(monkeypatch, bumps):
    calls: list = []
    monkeypatch.setattr(m, "_get", _recording(calls))
    res = await _call("scan_repo", {"repo": "https://github.com/octo/hello.git"})
    assert res.is_error is False
    assert calls[0][0] == "/public/scan/octo/hello"
    assert res.structured_content["target"] == "octo/hello"


@pytest.mark.asyncio
@pytest.mark.parametrize("args", [
    {"repo": "https://github.com/../.."},
    {"repo": "../.."},
    {"repo": "a/.."},
    {"repo": "./x"},
    {"repo": "https://gitlab.com/octo/hello"},
    {"repo": "bitbucket.org/octo/hello"},
    {"repo": "octo/hello/extra"},
    {"repo": "octo/hel lo"},
    {"repo": "octo/hello?x=1"},
    {"repo": "octo/%2e%2e"},
    {"repo": "oc$to/hello"},
    {"repo": "octo\\hello"},
    {"owner": "..", "repo": "hello"},
    {"owner": "octo", "repo": "../admin"},
])
async def test_scan_repo_refuses_anything_but_a_github_owner_name(monkeypatch, bumps, args):
    calls: list = []
    monkeypatch.setattr(m, "_get", _recording(calls))
    res = await _call("scan_repo", args)
    assert calls == []  # never reaches the API path
    assert res.is_error is True
    assert "owner/name" in res.content[0].text
    assert "mcp:result:error_reason:needs_input" in bumps


@pytest.mark.asyncio
@pytest.mark.parametrize("args,path", [
    ({"repo": "octo/hello"}, "/public/scan/octo/hello"),
    ({"repo": "vercel/next.js"}, "/public/scan/vercel/next.js"),
    ({"repo": "my-org/my_repo"}, "/public/scan/my-org/my_repo"),
    ({"repo": "https://github.com/octo/hello/tree/main"}, "/public/scan/octo/hello"),
    ({"repo": "git@github.com:octo/hello.git"}, "/public/scan/octo/hello"),
    ({"owner": "octo", "repo": "hello"}, "/public/scan/octo/hello"),
])
async def test_valid_repo_forms_still_scan(monkeypatch, bumps, args, path):
    calls: list = []
    monkeypatch.setattr(m, "_get", _recording(calls))
    res = await _call("scan_repo", args)
    assert res.is_error is False
    assert calls[0][0] == path


# --- 4. counters by ?via= and by reason ---------------------------------------------
@pytest.mark.parametrize("qs,via", [
    (b"via=plugin", "plugin"),
    (b"via=directory", "directory"),
    ("via=directory&x=1", "directory"),
    (b"", "none"),
    (None, "none"),
    (b"via=someone-else", "none"),
])
def test_via_of_the_query_string(qs, via):
    assert m._via_of(qs) == via


def _via(bumps: list[str]) -> list[str]:
    return [b for b in bumps if b.startswith("mcp:via:")]


@pytest.mark.asyncio
async def test_via_counts_a_good_call(monkeypatch, bumps):
    monkeypatch.setattr(m, "_get", _recording([]))
    m._VIA.set("directory")
    try:
        await _call("scan_repo", {"repo": "octo/hello"})
    finally:
        m._VIA.set("none")
    assert _via(bumps) == ["mcp:via:directory:calls", "mcp:via:directory:calls:other"]


@pytest.mark.asyncio
async def test_via_counts_a_tool_error_and_its_reason(monkeypatch, bumps):
    monkeypatch.setattr(m, "_get", _recording([], status=404))
    m._VIA.set("plugin")
    try:
        res = await _call("scan_repo", {"repo": "octo/hello"})
    finally:
        m._VIA.set("none")
    assert res.is_error is True
    assert "mcp:via:plugin:calls" in bumps
    assert "mcp:via:plugin:tool_error" in bumps
    assert "mcp:via:plugin:tool_error_reason:not_found" in bumps
    assert "mcp:via:plugin:tool_error_reason:not_found:other" in bumps


@pytest.mark.asyncio
@pytest.mark.parametrize("name,args,reason", [
    ("scan_repo", {"repo": 5}, "input_invalid"),           # fails the inputSchema
    ("scan_repo", {"repo": "hello"}, "needs_input"),       # no owner
    ("scan_package", {"name": "chalk"}, "needs_input"),    # no registry
    ("scan_mcp_server", {"endpoint_url": "NoSuchServerXYZ"}, "name_not_matched"),
])
async def test_answers_before_the_api_are_counted(monkeypatch, bumps, name, args, reason):
    monkeypatch.setattr(m, "_get", _recording([]))
    res = await _call(name, args)
    assert res.is_error is True
    assert f"mcp:result:error_reason:{reason}" in bumps
    assert f"mcp:via:none:tool_error_reason:{reason}" in bumps


@pytest.mark.asyncio
async def test_a_non_scan_tool_answer_is_not_a_via_tool_error(monkeypatch, bumps):
    res = await _call("about_agentavow", {})
    assert res.is_error is False
    assert "mcp:via:none:calls" in bumps
    assert not [b for b in bumps if ":tool_error" in b]


@pytest.mark.asyncio
async def test_an_unknown_tool_is_not_counted_by_via(bumps):
    await _call("__probe_nonexistent__", {})
    assert _via(bumps) == []


def test_new_reasons_are_listed_and_failures_stay_failures():
    for r in ("input_invalid", "needs_input", "signin_connector", "name_not_matched",
              "tool_exception"):
        assert r in m.ERROR_REASONS
    assert "tool_exception" in m.FAILURE_REASONS
    for r in ("input_invalid", "needs_input", "signin_connector", "name_not_matched"):
        assert r not in m.FAILURE_REASONS


# --- 5. the pinned tool list is untouched -------------------------------------------
def test_pinned_tool_list_digests_are_unchanged():
    tools = asyncio.run(m._list_tools())
    doc = [t.model_dump(mode="json", by_alias=True, exclude_none=True) for t in tools]
    digest = hashlib.sha256(
        json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:16]
    assert digest == "b59b59fe27926f05"
    assert mcp_health.EXPECTED_TOOLS_LIST_SHA256 == (
        "2f554c83f31114bcfe3fe2eb07880de9ea4e84f5a76e249ab94200e4e4168993")
    raw = (FIXTURES / "mcp_wire_2025_11_25" / "tools_list.json").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == mcp_health.EXPECTED_TOOLS_LIST_SHA256
    snap = json.loads((FIXTURES / "mcp_tools_list_snapshot.json").read_text("utf-8"))
    assert snap["tools"] == doc
