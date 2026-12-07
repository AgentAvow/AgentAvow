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
