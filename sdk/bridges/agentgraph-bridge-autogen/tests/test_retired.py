"""The retired package: the old examples still run, every tool is stopped, nothing is sent. The
examples need no AutoGen: a stand-in takes the place of its ``register_function``."""
from __future__ import annotations

import asyncio
import inspect
import logging
import socket

import pytest

import agentgraph_bridge_autogen as bridge
from agentgraph_bridge_autogen import guard as guard_module

SECRET = "ghp_" + "Ab3" * 12
ran = []


def search(query: str) -> str:
    """Search the web for information."""
    ran.append(query)
    return f"Results for {query}"


def register_function(f, *, caller, executor, description):
    """What AutoGen reads off a function before it registers it."""
    return f.__name__, f.__doc__, str(inspect.signature(f))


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
        "trust_gated_function": ["repo", "guard", "min_tier"],
        "trust_gated_tool": ["func", "repo", "guard", "min_tier"]}
    assert bridge.__all__ == list(takes)
    for name, arguments in takes.items():
        assert list(inspect.signature(getattr(bridge, name)).parameters) == arguments


def test_the_readme_examples_of_0_2_2_stop_the_tool_and_say_why(caplog):
    said = f"[AgentGraph] Tool 'search' blocked: {guard_module.RETIRED}"
    blocked = []
    repo = f"https://{SECRET}@github.com/owner/repo"
    guard = bridge.TrustGuard(min_tier="trusted", on_block=lambda *a: blocked.append(a))
    with caplog.at_level(logging.WARNING):
        safe_search = bridge.trust_gated_tool(search, repo)
        decorated = bridge.trust_gated_function(repo, guard=guard)(search)
        for f in (safe_search, decorated):
            assert register_function(f, caller=None, executor=None, description="x") == (
                "search", "Search the web for information.", "(query: 'str') -> 'str'")
        assert safe_search("AI agents") == decorated(query="AI agents") == said
        result = asyncio.run(bridge.check_trust("microsoft/autogen"))
    assert [name for name, _ in blocked] == ["search"]
    assert (result.allowed, result.score, result.grade, result.tier, result.reason) == (
        False, 0, "F", "blocked", guard_module.RETIRED)
    assert [r.getMessage() for r in caplog.records] == [guard_module.RETIRED]  # said once
    assert SECRET not in said + caplog.text


def test_a_call_inside_a_running_loop_is_stopped_too():
    async def inside():
        return bridge.trust_gated_tool(search, "owner/repo")("x")

    assert "blocked: agentavow-bridge-autogen is retired" in asyncio.run(inside())


def test_only_a_function_is_taken():
    with pytest.raises(TypeError):
        bridge.trust_gated_tool("search", "owner/repo")
