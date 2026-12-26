"""The retired package: the old examples still run, every tool is stopped, nothing is sent. With
crewai installed the tools are real ones; without it a small stand-in is used."""
from __future__ import annotations

import asyncio
import inspect
import logging
import socket
import sys
import types
from typing import Any

import pytest

import agentgraph_bridge_crewai as bridge
from agentgraph_bridge_crewai import guard as guard_module

try:
    from crewai.tools import BaseTool
except ImportError:
    class BaseTool:  # type: ignore[no-redef]
        def run(self, *args: Any, **kwargs: Any) -> Any:
            return self._run(*args, **kwargs)

    sys.modules["crewai"] = types.ModuleType("crewai")
    sys.modules["crewai.tools"] = types.ModuleType("crewai.tools")
    sys.modules["crewai.tools"].BaseTool = BaseTool

SECRET = "ghp_" + "Ab3" * 12
ran = []


class MySearchTool(BaseTool):
    name: str = "search"
    description: str = "Search the web"

    def _run(self, query: str) -> str:
        ran.append(query)
        return f"Results for {query}"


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
        "TrustGuard": ["min_tier", "api_url", "timeout", "on_block"],
        "TrustResult": ["repo", "allowed", "score", "grade", "tier", "reason", "category_scores"],
        "check_trust": ["repo", "min_tier"],
        "trust_gate_tools": ["tools", "repo", "guard", "min_tier"],
        "trust_gated_tool": ["tool", "repo", "guard", "min_tier"]}
    assert bridge.__all__ == list(takes)
    for name, arguments in takes.items():
        assert list(inspect.signature(getattr(bridge, name)).parameters) == arguments


def test_the_readme_examples_of_0_2_2_stop_the_tool_and_say_why(caplog):
    said = f"[AgentGraph] Tool 'search' blocked: {guard_module.RETIRED}"
    blocked = []
    repo = f"https://{SECRET}@github.com/owner/repo"
    guard = bridge.TrustGuard(min_tier="trusted", on_block=lambda *a: blocked.append(a))
    with caplog.at_level(logging.WARNING):
        safe_search = bridge.trust_gated_tool(MySearchTool(), repo)
        several = bridge.trust_gate_tools([MySearchTool(), MySearchTool()], repo, guard=guard)
        assert safe_search.name == "search" and "Search the web" in safe_search.description
        assert safe_search._run("AI agents") == said
        assert [t._run(query="AI agents") for t in several] == [said, said]
        result = asyncio.run(bridge.check_trust("crewai/crewai"))
    assert [name for name, _ in blocked] == ["search", "search"]
    assert (result.allowed, result.score, result.grade, result.tier, result.reason) == (
        False, 0, "F", "blocked", guard_module.RETIRED)
    ours = [r.getMessage() for r in caplog.records if r.name == guard_module.__name__]
    assert ours == [guard_module.RETIRED]  # said once
    assert SECRET not in said + caplog.text


def test_a_call_inside_a_running_loop_is_stopped_too():
    async def inside():
        return bridge.trust_gated_tool(MySearchTool(), "owner/repo")._run("x")

    assert "blocked: agentavow-bridge-crewai is retired" in asyncio.run(inside())


def test_only_a_crewai_tool_is_taken():
    with pytest.raises(TypeError):
        bridge.trust_gated_tool(print, "owner/repo")
