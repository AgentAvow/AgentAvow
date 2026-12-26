"""The retired package: the old examples still run, every tool is stopped, nothing is sent. With
langchain-core installed the tools are real ones; without it a small stand-in is used."""
from __future__ import annotations

import asyncio
import inspect
import logging
import socket
import sys
import types
from typing import Any

import httpx
import pytest

import agentgraph_bridge_langchain as bridge
from agentgraph_bridge_langchain import guard as guard_module

try:
    from langchain_core.tools import BaseTool
except ImportError:
    class BaseTool:  # type: ignore[no-redef]
        args_schema = None

        def invoke(self, given: dict) -> Any:
            return self._run(**given)

        async def ainvoke(self, given: dict) -> Any:
            return await self._arun(**given)

    sys.modules["langchain_core"] = types.ModuleType("langchain_core")
    sys.modules["langchain_core.tools"] = types.ModuleType("langchain_core.tools")
    sys.modules["langchain_core.tools"].BaseTool = BaseTool

SECRET = "ghp_" + "Ab3" * 12
ran = []


class Wiki(BaseTool):
    name: str = "wikipedia"
    description: str = "Looks something up"

    def _run(self, query: str) -> str:
        ran.append(query)
        return "found"

    async def _arun(self, query: str) -> str:
        return self._run(query)


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    asked = []

    def refuse(*args, **kwargs):
        asked.append(args)
        raise OSError("no network in this test")

    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(guard_module, "_said", False)
    ran.clear()
    yield
    assert asked == [] and ran == []


def test_the_names_and_arguments_are_the_old_ones():
    takes = {
        "AgentGraphClient": ["api_url", "api_key"],
        "TrustGuard": ["min_tier", "api_url", "timeout", "on_block"],
        "TrustResult": ["repo", "allowed", "score", "grade", "tier", "reason", "category_scores"],
        "check_trust": ["repo", "min_tier"],
        "register_agent": ["api_url", "api_key", "display_name", "capabilities"],
        "register_graph": ["api_url", "api_key", "graph_name", "nodes"],
        "trust_gate_tools": ["tools", "repo", "guard", "min_tier"],
        "trust_gated_tool": ["tool", "repo", "guard", "min_tier"]}
    assert bridge.__all__ == list(takes)
    for name, arguments in takes.items():
        assert list(inspect.signature(getattr(bridge, name)).parameters) == arguments
    assert list(inspect.signature(bridge.AgentGraphClient.register).parameters)[1:] == [
        "display_name", "capabilities", "framework_source", "manifest"]


def test_the_readme_examples_of_0_2_2_stop_the_tool_and_say_why(caplog):
    said = f"[AgentGraph] Tool 'wikipedia' blocked: {guard_module.RETIRED}"
    blocked = []
    repo = f"https://{SECRET}@github.com/langchain-ai/langchain"
    guard = bridge.TrustGuard(min_tier="trusted", on_block=lambda *a: blocked.append(a))
    with caplog.at_level(logging.WARNING):
        safe = bridge.trust_gated_tool(Wiki(), repo)
        several = bridge.trust_gate_tools([Wiki(), Wiki()], repo, guard=guard)
        assert (safe.name, safe.description) == ("wikipedia", "Looks something up")
        assert asyncio.run(safe.ainvoke({"query": "AI agents"})) == said
        assert [t.invoke({"query": "AI agents"}) for t in several] == [said, said]
        result = asyncio.run(bridge.check_trust("langchain-ai/langchain"))
    assert [name for name, _ in blocked] == ["wikipedia", "wikipedia"]
    assert (result.allowed, result.score, result.grade, result.tier, result.reason) == (
        False, 0, "F", "blocked", guard_module.RETIRED)
    assert [r.getMessage() for r in caplog.records] == [guard_module.RETIRED]  # said once
    assert SECRET not in said + caplog.text


def test_a_sync_call_inside_a_running_loop_is_stopped_too():
    async def inside():
        return bridge.trust_gated_tool(Wiki(), "owner/repo")._run(query="x")

    assert "blocked: agentavow-bridge-langchain is retired" in asyncio.run(inside())


def test_only_a_langchain_tool_is_taken():
    with pytest.raises(TypeError):
        bridge.trust_gated_tool(print, "owner/repo")


def test_registering_fails_like_an_unreachable_server_and_says_why():
    where = ("https://agentavow.com/api/v1", SECRET)
    for call in (bridge.register_agent(*where, "MyRAGAgent", ["search"]),
                 bridge.register_graph(*where, graph_name="G", nodes=[{"name": "retriever"}])):
        with pytest.raises(httpx.HTTPError, match="is retired: nothing was sent") as error:
            asyncio.run(call)
        assert SECRET not in str(error.value)
    assert asyncio.run(bridge.register_graph(*where, "G")) == []
