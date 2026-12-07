"""Every /mcp tool-call error is counted with a reason, and a crash is logged without
the caller's arguments.

``result:error`` keeps its meaning (all errors, overall and per surface);
``result:error_reason:<reason>`` splits it so the dashboard can tell a normal
"can't answer that" (not found, needs sign-in, still scanning) from a failure.
"""
from __future__ import annotations

import logging

import httpx
import pytest

from src.bridges import mcp_streamable as mod

SECRET = "acme-internal/private-billing-repo"


@pytest.fixture
def bumps(monkeypatch):
    seen: list[str] = []

    async def _bump_metric(name, *a, **k):
        seen.append(name)

    async def _none(*a, **k):
        return None

    monkeypatch.setattr("src.api.metrics_dashboard_router.bump_metric", _bump_metric)
    monkeypatch.setattr(mod, "_adoption", _none)
    monkeypatch.setattr(mod, "_last_crash_log", 0.0)
    return seen


def _status(code: int):
    async def _get(path, params=None):
        req = httpx.Request("GET", "http://internal/api" + path)
        raise httpx.HTTPStatusError(
            "status", request=req, response=httpx.Response(code, request=req),
        )
    return _get


def _reasons(seen: list[str]) -> list[str]:
    prefix = "mcp:result:error_reason:"
    return [b[len(prefix):] for b in seen
            if b.startswith(prefix) and b.count(":") == 3]


@pytest.mark.asyncio
@pytest.mark.parametrize("code,reason", [
    (404, "not_found"),
    (503, "still_scanning"),
    (422, "not_gradable"),
    (500, "upstream_error"),
    (502, "upstream_error"),
])
async def test_http_errors_count_their_reason(monkeypatch, bumps, code, reason):
    monkeypatch.setattr(mod, "_get", _status(code))
    await mod._call_tool("scan_repo", {"repo": "octo/hello"})
    assert bumps.count("mcp:result:error") == 1  # the old total still moves once
    assert _reasons(bumps) == [reason]
    # and per surface, like every other /mcp counter
    assert f"mcp:result:error_reason:{reason}:other" in bumps


@pytest.mark.asyncio
async def test_timeout_counts_as_timeout(monkeypatch, bumps):
    async def _slow(path, params=None):
        raise httpx.ReadTimeout("slow")

    monkeypatch.setattr(mod, "_get", _slow)
    await mod._call_tool("scan_repo", {"repo": "octo/hello"})
    assert _reasons(bumps) == ["timeout"]


@pytest.mark.asyncio
async def test_still_checking_202_counts_as_still_scanning(monkeypatch, bumps):
    async def _checking(path, params=None):
        req = httpx.Request("GET", "http://internal/api" + path)
        raise mod.ScanStillChecking("still checking", request=req)

    monkeypatch.setattr(mod, "_get", _checking)
    out = await mod._call_tool("scan_repo", {"repo": "octo/hello"})
    assert _reasons(bumps) == ["still_scanning"]
    # the user-facing text is unchanged: same "try again in a moment" answer
    text = out.content[0].text if hasattr(out, "content") else out[0].text
    assert "try again in a moment" in text


@pytest.mark.asyncio
async def test_crash_is_counted_and_logged_without_arguments(monkeypatch, bumps, caplog):
    async def _boom(path, params=None):
        raise RuntimeError(f"failed for {SECRET} at {path}")

    monkeypatch.setattr(mod, "_get", _boom)
    with caplog.at_level(logging.ERROR, logger=mod.logger.name):
        out = await mod._call_tool("scan_repo", {"repo": SECRET})
    assert _reasons(bumps) == ["crashed"]
    crash_logs = [r for r in caplog.records if "crashed" in r.getMessage()]
    assert len(crash_logs) == 1
    msg = crash_logs[0].getMessage()
    assert "scan_repo" in msg and "RuntimeError" in msg
    # never the target, the arguments or the exception text
    # (the frames show our source lines, never the runtime values in them)
    assert SECRET not in msg and "acme-internal" not in msg
    assert f"failed for {SECRET}" not in msg
    # the user still gets the same friendly message
    text = out.content[0].text if hasattr(out, "content") else out[0].text
    assert "try again" in text.lower() and SECRET not in text


@pytest.mark.asyncio
async def test_crash_log_is_rate_limited_but_every_crash_is_counted(monkeypatch, bumps, caplog):
    async def _boom(path, params=None):
        raise RuntimeError("x")

    monkeypatch.setattr(mod, "_get", _boom)
    with caplog.at_level(logging.ERROR, logger=mod.logger.name):
        for _ in range(3):
            await mod._call_tool("scan_repo", {"repo": "octo/hello"})
    assert _reasons(bumps) == ["crashed"] * 3
    assert len([r for r in caplog.records if "crashed" in r.getMessage()]) == 1


def test_log_crash_names_only_tools_we_serve(caplog):
    mod._last_crash_log = 0.0
    try:
        raise ValueError(SECRET)
    except ValueError as exc:
        with caplog.at_level(logging.ERROR, logger=mod.logger.name):
            mod._log_crash(SECRET, exc)
    msg = caplog.records[-1].getMessage()
    assert "unlisted" in msg and SECRET not in msg
    mod._last_crash_log = 0.0


@pytest.mark.asyncio
async def test_unknown_reason_falls_back_to_upstream_error(bumps):
    await mod._bump_error("something-new")
    assert _reasons(bumps) == ["upstream_error"]


@pytest.mark.asyncio
async def test_successful_call_counts_no_error(monkeypatch, bumps):
    async def _ok(path, params=None):
        return {"trust_score": 88, "findings": {"total": 0, "items": []}}

    monkeypatch.setattr(mod, "_get", _ok)
    await mod._call_tool("scan_repo", {"repo": "octo/hello"})
    assert "mcp:result:error" not in bumps and _reasons(bumps) == []


# --- the sign-in (OAuth) paths of scan_mcp_server -----------------------------------

def _signin_err(code, detail=None):
    req = httpx.Request("GET", "http://internal/api")
    resp = httpx.Response(code, request=req, json={"detail": detail} if detail else None)
    return httpx.HTTPStatusError("status", request=req, response=resp)


def _error_bumps(seen):
    return [b for b in seen if b == "mcp:result:error"
            or (b.startswith("mcp:result:error_reason:") and b.count(":") == 3)]


@pytest.mark.asyncio
@pytest.mark.parametrize("source_status,expect", [
    (500, ["mcp:result:error", "mcp:result:error_reason:source_failed"]),
    (404, ["mcp:result:error", "mcp:result:error_reason:source_failed"]),
    (503, []),  # the vendor's source is still being scanned: pending, not an error
])
async def test_signin_server_with_official_source(monkeypatch, bumps, source_status, expect):
    from src.bridges import mcp_connector_sources as srcs
    from src.scanner.scan import MCP_SIGNIN_REQUIRED_ERROR

    monkeypatch.setattr(srcs, "official_source_for", lambda u: srcs.OfficialSource("V", "v/srv"))

    async def _get(path, params=None):
        if path == "/public/scan/mcp":
            raise _signin_err(422, MCP_SIGNIN_REQUIRED_ERROR)
        raise _signin_err(source_status)

    monkeypatch.setattr(mod, "_get", _get)
    await mod._call_tool("scan_mcp_server", {"endpoint_url": "https://v.example/mcp"})
    assert _error_bumps(bumps) == expect
    if source_status == 503:
        assert "mcp:signin:source_pending" in bumps


@pytest.mark.asyncio
@pytest.mark.parametrize("no_source,reason", [(True, "signin_no_source"), (False, "not_gradable")])
async def test_signin_server_without_source(monkeypatch, bumps, no_source, reason):
    from src.bridges import mcp_connector_sources as srcs
    from src.scanner.scan import MCP_SIGNIN_REQUIRED_ERROR

    monkeypatch.setattr(srcs, "official_source_for", lambda u: None)
    monkeypatch.setattr(srcs, "no_public_source",
                        lambda u: srcs.NoPublicSource("V") if no_source else None)

    async def _get(path, params=None):
        raise _signin_err(422, MCP_SIGNIN_REQUIRED_ERROR)

    monkeypatch.setattr(mod, "_get", _get)
    await mod._call_tool("scan_mcp_server", {"endpoint_url": "https://v.example/mcp"})
    assert _error_bumps(bumps) == ["mcp:result:error", f"mcp:result:error_reason:{reason}"]


@pytest.mark.asyncio
async def test_crash_logging_resumes_after_the_window(monkeypatch, bumps, caplog):
    async def _boom(path, params=None):
        raise RuntimeError("x")

    clock = [1000.0]
    monkeypatch.setattr(mod.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(mod, "_get", _boom)
    with caplog.at_level(logging.ERROR, logger=mod.logger.name):
        await mod._call_tool("scan_repo", {"repo": "octo/hello"})
        clock[0] += 30
        await mod._call_tool("scan_repo", {"repo": "octo/hello"})
        clock[0] += mod._CRASH_LOG_EVERY_S
        await mod._call_tool("scan_repo", {"repo": "octo/hello"})
    logs = [r.getMessage() for r in caplog.records if "crashed" in r.getMessage()]
    assert len(logs) == 2
    assert "mcp_streamable.py" in logs[0]  # the stack frames are there


# --- diagnostics: per-status and per-tool splits, a failure log line -----------------

def _status_err(code: int, detail=None):
    async def _get(path, params=None):
        req = httpx.Request("GET", "http://internal/api" + path)
        body = {"json": {"detail": detail}} if detail is not None else {}
        raise httpx.HTTPStatusError(
            "status", request=req, response=httpx.Response(code, request=req, **body),
        )
    return _get


def _text_of(out) -> str:
    return out.content[0].text if hasattr(out, "content") else out[0].text


@pytest.fixture
def no_failure_log_window(monkeypatch):
    monkeypatch.setattr(mod, "_last_failure_log", 0.0)


@pytest.mark.asyncio
@pytest.mark.parametrize("code,detail", [
    (400, "Invalid repo name"),
    (422, [{"loc": ["query", "wait"], "msg": "bad", "type": "x"}]),  # request validation
])
async def test_unusable_input_is_bad_input_not_an_upstream_error(monkeypatch, bumps, code, detail):
    monkeypatch.setattr(mod, "_get", _status_err(code, detail))
    out = await mod._call_tool("scan_repo", {"repo": "octo/hello"})
    assert _reasons(bumps) == ["bad_input"]
    assert bumps.count("mcp:result:error") == 1
    text = _text_of(out)
    assert "Check the name or coordinates" in text and "Try again shortly" not in text
    if isinstance(detail, str):
        assert detail in text
    # not a failure: no status counter
    assert not any(b.startswith("mcp:result:upstream_status:") for b in bumps)


@pytest.mark.asyncio
async def test_422_with_the_apis_one_line_detail_stays_not_gradable(monkeypatch, bumps):
    monkeypatch.setattr(mod, "_get", _status_err(422, "endpoint did not answer"))
    await mod._call_tool("scan_mcp_server", {"endpoint_url": "https://x.example/mcp"})
    assert _reasons(bumps) == ["not_gradable"]


@pytest.mark.asyncio
@pytest.mark.parametrize("detail,label", [
    ("Scan rate limit exceeded — sign in for a higher limit, or retry shortly.", "429"),
    ("AgentAvow is briefly at global fresh-scan capacity — retry shortly.", "429_global"),
])
async def test_rate_limit_counts_rate_limited_with_its_scope(monkeypatch, bumps, detail, label):
    monkeypatch.setattr(mod, "_get", _status_err(429, detail))
    out = await mod._call_tool("scan_package", {"registry": "npm", "name": "chalk"})
    assert _reasons(bumps) == ["rate_limited"]
    assert f"mcp:result:upstream_status:{label}" in bumps
    assert f"mcp:result:upstream_status:{label}:other" in bumps
    assert "(429)" in _text_of(out)  # the reply text is unchanged


@pytest.mark.asyncio
@pytest.mark.parametrize("code,label", [(500, "500"), (502, "502"), (418, "other")])
async def test_upstream_errors_are_counted_by_bounded_status(monkeypatch, bumps, code, label):
    monkeypatch.setattr(mod, "_get", _status_err(code, "x"))
    await mod._call_tool("scan_repo", {"repo": "octo/hello"})
    assert _reasons(bumps) == ["upstream_error"]
    statuses = [b for b in bumps if b.startswith("mcp:result:upstream_status:")]
    assert statuses == [f"mcp:result:upstream_status:{label}",
                        f"mcp:result:upstream_status:{label}:other"]
    assert set(s.split(":")[3] for s in statuses) <= set(mod.UPSTREAM_STATUS_LABELS)


@pytest.mark.asyncio
async def test_errors_are_split_by_tool(monkeypatch, bumps):
    monkeypatch.setattr(mod, "_get", _status(404))
    await mod._call_tool("scan_package", {"registry": "npm", "name": "nope"})
    assert "mcp:result:error_tool:scan_package:not_found" in bumps
    assert "mcp:result:error_tool:scan_package:not_found:other" in bumps


@pytest.mark.asyncio
async def test_tool_split_names_only_tools_we_serve(bumps):
    token = mod._TOOL.set(SECRET)
    try:
        await mod._bump_error("timeout")
    finally:
        mod._TOOL.reset(token)
    assert "mcp:result:error_tool:unlisted:timeout" in bumps
    assert not any(SECRET in b for b in bumps)


@pytest.mark.asyncio
async def test_failure_log_names_tool_and_status_only_and_is_rate_limited(
        monkeypatch, bumps, no_failure_log_window, caplog):
    monkeypatch.setattr(mod, "_get", _status_err(502, f"Scan error: {SECRET} exploded"))
    with caplog.at_level(logging.WARNING, logger=mod.logger.name):
        for _ in range(3):
            await mod._call_tool("scan_repo", {"repo": SECRET})
    assert _reasons(bumps) == ["upstream_error"] * 3
    logs = [r.getMessage() for r in caplog.records if "failed:" in r.getMessage()]
    assert logs == ["mcp tool scan_repo failed: upstream_error (status 502)"]


@pytest.mark.asyncio
async def test_timeout_is_logged_and_still_scanning_is_not(
        monkeypatch, bumps, no_failure_log_window, caplog):
    async def _checking(path, params=None):
        raise mod.ScanStillChecking("still checking", request=httpx.Request("GET", "http://i"))

    monkeypatch.setattr(mod, "_get", _checking)
    with caplog.at_level(logging.WARNING, logger=mod.logger.name):
        await mod._call_tool("scan_repo", {"repo": "octo/hello"})
    assert not [r for r in caplog.records if "failed:" in r.getMessage()]

    async def _slow(path, params=None):
        raise httpx.ReadTimeout("slow")

    monkeypatch.setattr(mod, "_get", _slow)
    with caplog.at_level(logging.WARNING, logger=mod.logger.name):
        await mod._call_tool("scan_repo", {"repo": "octo/hello"})
    assert [r.getMessage() for r in caplog.records if "failed:" in r.getMessage()] == [
        "mcp tool scan_repo failed: timeout (status -)"]


# --- entity tools: a non-UUID id is an unknown id, not "not gradable" -----------------

@pytest.mark.asyncio
@pytest.mark.parametrize("tool,args", [
    ("verify_trust", {"entity_id": "octo/hello"}),
    ("check_interaction_safety", {"target_entity_id": "Some Agent",
                                  "interaction_type": "delegate"}),
    ("get_trust_badge", {"entity_id": "not-a-uuid"}),
])
async def test_entity_tools_answer_a_non_uuid_like_an_unknown_id(monkeypatch, bumps, tool, args):
    calls = []

    async def _get(path, params=None):
        calls.append(path)
        raise AssertionError("the API is not called for a non-UUID id")

    monkeypatch.setattr(mod, "_get", _get)
    out = await mod._call_tool(tool, args)
    assert calls == []
    assert "No AgentAvow entity is registered" in _text_of(out)
    assert "mcp:result:error" not in bumps  # like the 404 path: guidance, not an error


@pytest.mark.asyncio
async def test_entity_tools_still_call_the_api_for_a_uuid(monkeypatch, bumps):
    async def _get(path, params=None):
        return {"score": 0.5}

    monkeypatch.setattr(mod, "_get", _get)
    out = await mod._call_tool(
        "verify_trust", {"entity_id": "12345678-1234-5678-1234-567812345678"})
    assert "50/100" in _text_of(out)


@pytest.mark.asyncio
@pytest.mark.parametrize("spelling", [
    " 12345678-1234-5678-1234-567812345678 ",
    "{12345678-1234-5678-1234-567812345678}",
    "urn:uuid:12345678-1234-5678-1234-567812345678",
    "12345678123456781234567812345678",
])
async def test_entity_ids_reach_the_api_in_canonical_form(monkeypatch, bumps, spelling):
    seen = []

    async def _get(path, params=None):
        seen.append(path)
        return {"score": 0.5}

    monkeypatch.setattr(mod, "_get", _get)
    await mod._call_tool("verify_trust", {"entity_id": spelling})
    assert seen == ["/entities/12345678-1234-5678-1234-567812345678/trust"]


# --- the name lookup is bounded --------------------------------------------------------

@pytest.mark.asyncio
async def test_slow_name_lookup_gives_up_within_its_budget(monkeypatch):
    import asyncio

    async def _slow(path, params=None):
        await asyncio.sleep(5)

    monkeypatch.setattr(mod, "_get", _slow)
    monkeypatch.setattr(mod, "_NAME_LOOKUP_TIMEOUT_S", 0.05)
    assert await mod._resolve_mcp_name("DeepWiki") == (None, [])


# --- dashboard: failures vs "can't answer that" --------------------------------------

@pytest.mark.asyncio
async def test_dashboard_failures_sum_only_failure_reasons(monkeypatch):
    import src.api.metrics_dashboard_router as md

    counts = {
        "mcp:result:error_reason:not_gradable": 25,
        "mcp:result:error_reason:bad_input": 3,
        "mcp:result:error_reason:timeout": 4,
        "mcp:result:error_reason:upstream_error": 9,
        "mcp:result:error_reason:rate_limited": 2,
        "mcp:result:error_reason:timeout:claude-code": 3,
        "mcp:result:error_reason:not_found:claude-code": 7,
        "mcp:result:error_tool:scan_repo:upstream_error": 9,
        "mcp:result:upstream_status:502": 6,
        "mcp:result:upstream_status:other": 3,
    }

    async def _read(name, day_strs):
        return {"d": counts.get(name, 0)}

    monkeypatch.setattr(md, "_read_daily_counter", _read)
    out = await md._mcp_error_detail(["d"], ["claude", "claude-code"])
    assert out["failures_window"] == 4 + 9 + 2
    assert out["failures_by_surface"] == {"claude": 0, "claude-code": 3}
    assert out["errors_by_tool"] == {"scan_repo": {"upstream_error": 9}}
    assert out["upstream_status"]["502"] == 6 and out["upstream_status"]["other"] == 3
    assert set(out["upstream_status"]) == set(mod.UPSTREAM_STATUS_LABELS)


def test_failure_reasons_are_error_reasons_and_exclude_cant_answer():
    assert set(mod.FAILURE_REASONS) <= set(mod.ERROR_REASONS)
    for r in ("not_found", "not_gradable", "still_scanning", "signin_no_source", "bad_input"):
        assert r not in mod.FAILURE_REASONS
