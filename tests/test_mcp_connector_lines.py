"""The hosted connector's watch line and weekly line.

Both go after a scan answer to Claude (Claude Code, claude.ai, Claude desktop), Codex,
Cursor, VS Code, Grok Build and Gemini CLI callers only. ChatGPT (setting off) and
unknown clients get exactly the bytes they got before. The
watch line: Review before you connect and Do not connect answers only, once per tool per
network per day. The weekly line: first answer each week per network, never in the same
answer as the plugin tip, skipped when the week's count is 0 or not known yet.
"""
from __future__ import annotations

import json

import mcp.types as types
import pytest

import src.redis_client as redis_client
from src.bridges import mcp_streamable as mod
from src.config import settings
from tests import mcp_wire as wire

_BASE = {
    "trust_score": 88,
    "trust_tier": "trusted",
    "jws": "eyJ.sig.ned",
    "certified": {"eligible": False, "checks": {}},
    "category_scores": {"secret_hygiene": 100},
    "findings": {"total": 0, "items": []},
}
_SAFE = {**_BASE, "decision": "safe", "decision_final": True,
         "decision_reason": "no blocking findings"}
_REVIEW = {**_BASE, "trust_score": 60, "decision": "review", "decision_final": True,
           "decision_reason": "a high finding to read first"}
_DNC = {**_BASE, "trust_score": 12, "decision": "do_not_connect", "decision_final": True,
        "decision_reason": "a known-malicious package"}

_REPO = ("scan_repo", {"repo": "acme/tool"})
_PKG = ("scan_package", {"registry": "npm", "name": "evil-pkg"})
_MCP = ("scan_mcp_server", {"endpoint_url": "https://mcp.example.com/mcp"})
_CRATE = ("scan_package", {"registry": "crates", "name": "serde"})

UA_CODEX = "codex_cli_rs/0.63.0 (Mac OS 15.1.0; arm64) iTerm.app/3.5.10"
# The strings each client sends (sources in mcp_streamable._SURFACE_MATCHERS).
UA_VSCODE = "Visual Studio Code/1.107.1"
UA_CURSOR = "Cursor/2.4.28 (darwin arm64)"
UA_GROK = "grok-cli/1.0.9"
UA_GEMINI = "gemini-cli/0.20.0"  # only when sent on purpose; the CLI itself sends "node"
NEW_SURFACES = [("cursor", "cursor"), ("vscode", "vscode"), ("gemini", "gemini"),
                ("grok", "grok")]
# Unknown and automated traffic: never a line.
UNKNOWN_UAS = ["node", "undici", "python-httpx/0.27", "curl/8.4", "",
               "Mozilla/5.0 (compatible; SomeBot/2.1)",
               "mcpbeat/0.1 (+https://mcpbeat.com/bot/; liveness check)",
               "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; "
               "+claudebot@anthropic.com)"]


class _FakeRedis:
    """GET and SET NX EX against a controllable clock."""

    def __init__(self) -> None:
        self.now = 1_000_000.0
        self.store: dict[str, tuple[str, float]] = {}
        self.calls: list[str] = []

    async def get(self, key):
        self.calls.append(f"get:{key}")
        cur = self.store.get(key)
        return cur[0] if cur is not None and cur[1] > self.now else None

    async def set(self, key, value, nx=False, ex=None):
        self.calls.append(key)
        cur = self.store.get(key)
        if cur is not None and cur[1] > self.now and nx:
            return None
        self.store[key] = (value, self.now + (ex or 10**9))
        return True


@pytest.fixture
def env(monkeypatch):
    """No API, adoption or caller-HLL traffic; metrics captured; a fake Redis holding a
    weekly count of 4; the plugin tip off (its own tests cover it) unless a test turns
    it on."""
    bumps: list[str] = []
    state = {"data": _DNC}

    async def _bump(metric):
        bumps.append(metric)

    async def _scan(path, params=None):
        return state["data"]

    async def _none(*a, **k):
        return None

    fake = _FakeRedis()
    fake.store[mod._WEEKLY_COUNT_KEY] = ("4", 10**12)
    monkeypatch.setattr(mod, "_bump", _bump)
    monkeypatch.setattr(mod, "_get", _scan)
    monkeypatch.setattr(mod, "_adoption", _none)
    monkeypatch.setattr(mod, "_record_caller", _none)
    monkeypatch.setattr(redis_client, "get_redis", lambda: fake)
    monkeypatch.setattr(settings, "agentavow_plugin_tip", False)
    monkeypatch.setattr(settings, "connector_watch_line_enabled", True)
    monkeypatch.setattr(settings, "connector_weekly_line_enabled", True)
    monkeypatch.setattr(settings, "connector_watch_line_chatgpt", False)
    return {"redis": fake, "bumps": bumps, "state": state}


def _ctx(surface: str, ip: str = "203.0.113.7", via_plugin: bool = False):
    mod._SURFACE.set(surface)
    mod._VIA_PLUGIN.set(via_plugin)
    mod._CLIENT_IP.set(ip)
    mod._HEALTH_PROBE.set(False)


async def _call(name: str, arguments: dict) -> types.CallToolResult:
    entry = mod.server.get_request_handler("tools/call")
    params = entry.params_type.model_validate({"name": name, "arguments": arguments})
    return await entry.handler(None, params)


def _text(res: types.CallToolResult) -> str:
    return res.content[-1].text


def _watch(res) -> bool:
    return mod.WATCH_LINE_LEAD in _text(res)


def _weekly(res) -> bool:
    return "AgentAvow this week:" in _text(res)


# --- the copy -------------------------------------------------------------------------


def test_line_copy():
    assert mod.watch_line("https://agentavow.com/check/acme/tool", "claude") == (
        "Get an email if this tool changes or its answer moves: Watch it → "
        "https://agentavow.com/check/acme/tool?watch=1&utm_source=connector"
        "&utm_medium=watch_line&utm_content=claude")
    # A report URL with its own query joins the tags with &.
    assert mod.watch_line("https://agentavow.com/check/mcp?endpoint=x", "codex").endswith(
        "/check/mcp?endpoint=x&watch=1&utm_source=connector&utm_medium=watch_line"
        "&utm_content=codex")
    assert mod.weekly_line(4) == (
        "AgentAvow this week: 4 new Do not connect finds. Get told if a tool you use "
        "changes → https://agentavow.com/tools?utm_source=connector"
        "&utm_medium=weekly_line")
    assert "1 new Do not connect find." in mod.weekly_line(1)
    for line in (mod.watch_line("https://agentavow.com/check/a/b", "claude"),
                 mod.weekly_line(3)):
        assert "\n" not in line
        low = line.lower()
        for banned in ("letter grade", "reputation", "block"):
            assert banned not in low


# --- who gets them ----------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("surface,client", [("claude-code", "claude"), ("claude", "claude"),
                                            ("codex", "codex"), *NEW_SURFACES])
@pytest.mark.parametrize("data", [_REVIEW, _DNC])
async def test_both_lines_for_identified_clients_on_review_and_dnc(env, surface, client, data):
    env["state"]["data"] = data
    _ctx(surface)
    res = await _call(*_REPO)
    assert res.is_error is False
    want = ("\n\n" + mod.watch_line("https://agentavow.com/check/acme/tool", client)
            + "\n\n" + mod.weekly_line(4))
    assert _text(res).endswith(want)
    # The card keeps its annotation; structuredContent carries no line and no new key.
    assert res.content[-1].annotations.audience == ["user"]
    sc = json.dumps(res.structured_content)
    assert "watch_line" not in sc and "weekly_line" not in sc
    assert env["bumps"].count("watch_line_shown") == 1
    assert env["bumps"].count(f"watch_line_shown:{surface}") == 1
    assert env["bumps"].count("weekly_line_shown") == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("tool,args,url", [
    (*_PKG, "https://agentavow.com/check/pkg/npm/evil-pkg"),
    (*_MCP, "https://agentavow.com/check/mcp?endpoint=https%3A%2F%2Fmcp.example.com%2Fmcp"),
])
async def test_watch_line_links_each_report_page(env, tool, args, url):
    _ctx("claude-code")
    assert mod.watch_line(url, "claude") in _text(await _call(tool, args))


@pytest.mark.asyncio
async def test_no_watch_line_on_safe_but_weekly_line_still(env):
    env["state"]["data"] = _SAFE
    _ctx("claude-code")
    res = await _call(*_REPO)
    assert not _watch(res)
    assert _text(res).endswith("\n\n" + mod.weekly_line(4))


@pytest.mark.asyncio
async def test_no_watch_line_for_a_tool_that_cannot_be_watched(env):
    _ctx("claude-code")
    assert not _watch(await _call(*_CRATE))


@pytest.mark.asyncio
@pytest.mark.parametrize("surface", ["chatgpt", "other"])
@pytest.mark.parametrize("data", [_SAFE, _REVIEW, _DNC])
async def test_never_for_chatgpt_or_unknown(env, surface, data):
    env["state"]["data"] = data
    _ctx(surface)
    for tool, args in (_REPO, _PKG, _MCP):
        res = await _call(tool, args)
        assert not _watch(res) and not _weekly(res)
    assert env["redis"].calls == []  # never even consults Redis
    assert not [b for b in env["bumps"] if "line_shown" in b]


@pytest.mark.asyncio
@pytest.mark.parametrize("surface,client", NEW_SURFACES)
async def test_new_clients_weekly_line_on_safe_and_once_per_window(env, surface, client):
    """Same rules as Claude: no watch line on Safe, the weekly line once a week per
    network, the watch line once per tool per network per day."""
    env["state"]["data"] = _SAFE
    _ctx(surface)
    res = await _call(*_REPO)
    assert not _watch(res) and _text(res).endswith("\n\n" + mod.weekly_line(4))
    env["state"]["data"] = _DNC
    res = await _call(*_REPO)
    assert _text(res).endswith(
        "\n\n" + mod.watch_line("https://agentavow.com/check/acme/tool", client))
    res = await _call(*_REPO)
    assert not _watch(res) and not _weekly(res)


@pytest.mark.asyncio
@pytest.mark.parametrize("surface,client", NEW_SURFACES)
async def test_new_clients_get_no_plugin_tip(env, monkeypatch, surface, client):
    """The plugin tip is for Claude Code and Codex; the new clients get the weekly line."""
    monkeypatch.setattr(settings, "agentavow_plugin_tip", True)
    _ctx(surface)
    text = _text(await _call(*_REPO))
    assert not any(t in text for t in mod._PLUGIN_TIPS.values())
    assert text.endswith("\n\n" + mod.weekly_line(4))


@pytest.mark.asyncio
async def test_never_for_the_health_probe(env):
    _ctx("claude-code")
    mod._HEALTH_PROBE.set(True)
    try:
        res = await _call(*_REPO)
    finally:
        mod._HEALTH_PROBE.set(False)
    assert not _watch(res) and not _weekly(res)


@pytest.mark.asyncio
async def test_not_on_a_scan_error(env):
    _ctx("claude-code")
    res = await _call("scan_repo", {"repo": "no-slash"})
    assert res.is_error is True
    assert not _watch(res) and not _weekly(res)


# --- rate limits --------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_watch_line_once_per_tool_per_network_per_day(env):
    _ctx("claude-code")
    assert _watch(await _call(*_REPO))
    assert not _watch(await _call(*_REPO))           # same tool, same day
    assert _watch(await _call(*_PKG))                 # another tool
    _ctx("codex")
    assert not _watch(await _call(*_REPO))           # same network, another client
    _ctx("claude-code", ip="198.51.100.9")
    assert _watch(await _call(*_REPO))               # another network
    _ctx("claude-code")
    env["redis"].now += 24 * 3600 + 1
    assert _watch(await _call(*_REPO))               # next day
    key = next(k for k in env["redis"].store if k.startswith("mcp:watch_line:"))
    assert "203.0.113.7" not in key


@pytest.mark.asyncio
async def test_weekly_line_first_answer_each_week_per_network(env):
    _ctx("claude-code")
    assert _weekly(await _call(*_REPO))
    env["redis"].now += 6 * 24 * 3600
    assert not _weekly(await _call(*_PKG))
    _ctx("claude-code", ip="198.51.100.9")
    assert _weekly(await _call(*_PKG))
    _ctx("claude-code")
    env["redis"].now += 2 * 24 * 3600
    assert _weekly(await _call(*_PKG))
    assert "203.0.113.7" not in "".join(env["redis"].store)


@pytest.mark.asyncio
async def test_weekly_line_skipped_when_count_is_zero(env):
    env["redis"].store[mod._WEEKLY_COUNT_KEY] = ("0", 10**12)
    _ctx("claude-code")
    assert not _weekly(await _call(*_REPO))
    # The network's week is not used up: it shows once there is a count.
    env["redis"].store[mod._WEEKLY_COUNT_KEY] = ("2", 10**12)
    assert mod.weekly_line(2) in _text(await _call(*_PKG))


@pytest.mark.asyncio
async def test_unknown_count_starts_one_background_count_and_shows_nothing(env, monkeypatch):
    del env["redis"].store[mod._WEEKLY_COUNT_KEY]
    runs: list[int] = []

    async def _refresh():
        runs.append(1)
        await redis_client.get_redis().set(mod._WEEKLY_COUNT_KEY, "3", ex=60)

    monkeypatch.setattr(mod, "_refresh_weekly_dnc_count", _refresh)
    _ctx("claude-code")
    assert not _weekly(await _call(*_REPO))
    assert len(mod._WEEKLY_COUNT_TASKS) <= 1
    tasks = list(mod._WEEKLY_COUNT_TASKS)
    if runs == []:  # still pending: a second miss must not start another count
        assert await mod._weekly_dnc_count() is None
        assert len(mod._WEEKLY_COUNT_TASKS) == 1
    for t in tasks:
        await t
    assert runs == [1]  # the lock lets one count run
    assert mod.weekly_line(3) in _text(await _call(*_MCP))


# --- precedence with the plugin tip --------------------------------------------------------


@pytest.mark.asyncio
async def test_plugin_tip_first_then_weekly_line_next_answer(env, monkeypatch):
    monkeypatch.setattr(settings, "agentavow_plugin_tip", True)
    _ctx("claude-code")
    first = _text(await _call(*_REPO))
    assert first.endswith("\n\n" + mod.PLUGIN_TIP)
    assert mod.WATCH_LINE_LEAD in first            # the watch line sits beside the tip
    assert "AgentAvow this week:" not in first     # never tip and weekly line together
    second = _text(await _call(*_PKG))
    assert mod.PLUGIN_TIP not in second
    assert second.endswith("\n\n" + mod.weekly_line(4))


@pytest.mark.asyncio
async def test_via_plugin_gets_the_weekly_line_not_the_tip(env, monkeypatch):
    monkeypatch.setattr(settings, "agentavow_plugin_tip", True)
    _ctx("claude-code", via_plugin=True)
    text = _text(await _call(*_REPO))
    assert mod.PLUGIN_TIP not in text
    assert text.endswith("\n\n" + mod.weekly_line(4))


# --- kill switches and failures --------------------------------------------------------------


@pytest.mark.asyncio
async def test_watch_kill_switch(env, monkeypatch):
    monkeypatch.setattr(settings, "connector_watch_line_enabled", False)
    _ctx("claude-code")
    res = await _call(*_REPO)
    assert not _watch(res) and _weekly(res)


@pytest.mark.asyncio
async def test_weekly_kill_switch(env, monkeypatch):
    monkeypatch.setattr(settings, "connector_weekly_line_enabled", False)
    _ctx("claude-code")
    res = await _call(*_REPO)
    assert _watch(res) and not _weekly(res)
    assert not [c for c in env["redis"].calls if "weekly" in c]


@pytest.mark.asyncio
@pytest.mark.parametrize("surface,client", NEW_SURFACES)
@pytest.mark.parametrize("watch_on,weekly_on", [(False, True), (True, False), (False, False)])
async def test_kill_switches_for_new_clients(env, monkeypatch, surface, client, watch_on,
                                             weekly_on):
    monkeypatch.setattr(settings, "connector_watch_line_enabled", watch_on)
    monkeypatch.setattr(settings, "connector_weekly_line_enabled", weekly_on)
    _ctx(surface)
    res = await _call(*_REPO)
    assert _watch(res) is watch_on and _weekly(res) is weekly_on


@pytest.mark.asyncio
@pytest.mark.parametrize("surface", ["cursor", "vscode", "gemini", "grok"])
async def test_redis_down_means_no_lines_for_new_clients(env, monkeypatch, surface):
    class _Down:
        async def get(self, *a, **k):
            raise ConnectionError("down")

        async def set(self, *a, **k):
            raise ConnectionError("down")

    monkeypatch.setattr(redis_client, "get_redis", lambda: _Down())
    _ctx(surface)
    res = await _call(*_REPO)
    assert res.is_error is False and not _watch(res) and not _weekly(res)


@pytest.mark.parametrize("name", ["CONNECTOR_WATCH_LINE_ENABLED",
                                  "CONNECTOR_WEEKLY_LINE_ENABLED"])
def test_kill_switch_env(monkeypatch, name):
    from src.config import Settings

    field = name.lower()
    monkeypatch.delenv(name, raising=False)
    assert getattr(Settings(), field) is True
    monkeypatch.setenv(name, "false")
    assert getattr(Settings(), field) is False


@pytest.mark.asyncio
async def test_redis_down_means_no_lines(env, monkeypatch):
    class _Down:
        async def get(self, *a, **k):
            raise ConnectionError("down")

        async def set(self, *a, **k):
            raise ConnectionError("down")

    monkeypatch.setattr(redis_client, "get_redis", lambda: _Down())
    _ctx("claude-code")
    res = await _call(*_REPO)
    assert res.is_error is False
    assert not _watch(res) and not _weekly(res)


@pytest.mark.asyncio
async def test_no_client_ip_means_no_lines(env):
    _ctx("claude-code", ip="")
    res = await _call(*_REPO)
    assert not _watch(res) and not _weekly(res)


# --- over the real HTTP entry ------------------------------------------------------------------


async def _identity(content, *_a):
    return content


@pytest.mark.asyncio
@pytest.mark.parametrize("ua", [wire.UA_CHATGPT, *UNKNOWN_UAS])
async def test_chatgpt_and_unknown_bytes_identical_to_before(env, monkeypatch, ua):
    now = await wire.post("tools/call", {"name": _REPO[0], "arguments": _REPO[1]}, ua=ua)
    monkeypatch.setattr(mod, "_with_connector_lines", _identity)
    before = await wire.post("tools/call", {"name": _REPO[0], "arguments": _REPO[1]}, ua=ua)
    assert now.status_code == before.status_code == 200
    assert now.content == before.content
    assert b"watch_line" not in now.content and b"weekly_line" not in now.content


@pytest.mark.asyncio
@pytest.mark.parametrize("ua,client", [(wire.UA_CLAUDE, "claude"),
                                       (wire.UA_CLAUDE_CODE, "claude"), (UA_CODEX, "codex"),
                                       (UA_VSCODE, "vscode"),
                                       ("Visual Studio Code - Insiders/1.108.0-insider",
                                        "vscode"),
                                       (UA_CURSOR, "cursor"), (UA_GROK, "grok"),
                                       (UA_GEMINI, "gemini")])
async def test_identified_clients_over_the_wire(env, ua, client):
    r = await wire.post("tools/call", {"name": _REPO[0], "arguments": _REPO[1]}, ua=ua)
    body = json.loads(r.content)["result"]
    text = body["content"][-1]["text"]
    assert f"utm_content={client}" in text and "utm_medium=weekly_line" in text
    assert "watch_line" not in json.dumps(body["structuredContent"])


# --- ChatGPT, behind CONNECTOR_WATCH_LINE_CHATGPT (default off) --------------------------


def test_chatgpt_switch_defaults_off(monkeypatch):
    from src.config import Settings

    monkeypatch.delenv("CONNECTOR_WATCH_LINE_CHATGPT", raising=False)
    assert Settings().connector_watch_line_chatgpt is False
    monkeypatch.setenv("CONNECTOR_WATCH_LINE_CHATGPT", "true")
    assert Settings().connector_watch_line_chatgpt is True


@pytest.mark.asyncio
@pytest.mark.parametrize("data", [_REVIEW, _DNC])
async def test_chatgpt_gets_the_watch_line_only_when_switched_on(env, monkeypatch, data):
    env["state"]["data"] = data
    monkeypatch.setattr(settings, "connector_watch_line_chatgpt", True)
    _ctx("chatgpt")
    res = await _call(*_REPO)
    assert _text(res).endswith(
        "\n\n" + mod.watch_line("https://agentavow.com/check/acme/tool", "chatgpt"))
    assert not _weekly(res)  # the weekly line and the plugin tip never go to ChatGPT
    assert "watch_line" not in json.dumps(res.structured_content)


@pytest.mark.asyncio
async def test_chatgpt_switched_on_still_no_line_on_safe(env, monkeypatch):
    env["state"]["data"] = _SAFE
    monkeypatch.setattr(settings, "connector_watch_line_chatgpt", True)
    _ctx("chatgpt")
    res = await _call(*_REPO)
    assert not _watch(res) and not _weekly(res)


@pytest.mark.asyncio
@pytest.mark.parametrize("surface", ["other"])
async def test_chatgpt_switch_does_not_reach_unknown_clients(env, monkeypatch, surface):
    monkeypatch.setattr(settings, "connector_watch_line_chatgpt", True)
    _ctx(surface)
    res = await _call(*_REPO)
    assert not _watch(res) and env["redis"].calls == []


@pytest.mark.asyncio
async def test_chatgpt_switch_respects_the_watch_kill_switch(env, monkeypatch):
    monkeypatch.setattr(settings, "connector_watch_line_chatgpt", True)
    monkeypatch.setattr(settings, "connector_watch_line_enabled", False)
    _ctx("chatgpt")
    assert not _watch(await _call(*_REPO))
