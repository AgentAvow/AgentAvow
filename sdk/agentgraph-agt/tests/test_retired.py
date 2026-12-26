"""The retired package: the old examples still run, every answer is "unknown", nothing is sent."""
from __future__ import annotations

import asyncio
import inspect
import logging
import socket

import pytest

import agentmesh_agentgraph
from agentmesh_agentgraph import AgentAvowTrustProvider, AgentGraphTrustProvider, provider

SECRET = "ghp_" + "Ab3" * 12


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    asked = []

    def refuse(*args, **kwargs):
        asked.append(args)
        raise OSError("no network in this test")

    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(provider, "_said", False)
    yield
    assert asked == []


def test_the_names_and_arguments_are_the_old_ones():
    assert agentmesh_agentgraph.__all__ == ["AgentAvowTrustProvider", "AgentGraphTrustProvider"]
    assert AgentAvowTrustProvider is AgentGraphTrustProvider
    assert list(inspect.signature(AgentAvowTrustProvider).parameters) == [
        "api_url", "api_key", "timeout"]
    for name, takes in {"get_trust_score": ["agent_id"], "check_sybil": ["agent_id"],
                        "get_trust_circle": ["agent_id"], "close": [],
                        "verify_identity": ["agent_id", "credentials"]}.items():
        method = getattr(AgentAvowTrustProvider, name)
        assert inspect.iscoroutinefunction(method)
        assert list(inspect.signature(method).parameters)[1:] == takes


@pytest.mark.parametrize("agent_id", ["agent-id-here", f"https://{SECRET}@x.example/a"])
def test_the_readme_example_of_0_2_2_answers_unknown(caplog, agent_id):
    async def example():
        made = AgentAvowTrustProvider(
            api_url="https://agentavow.com/api/v1", api_key=SECRET, timeout=10.0)
        answers = [await made.get_trust_score(agent_id), await made.check_sybil(agent_id),
                   await made.get_trust_circle(agent_id), await made.verify_identity(agent_id, {})]
        await made.close()
        return answers

    with caplog.at_level(logging.WARNING):
        score, sybil, circle, verified = asyncio.run(example())
    assert (score, circle, verified) == (0.5, [], False)
    assert sybil == {"risk": "unknown", "confidence": 0.0, "reason": provider.RETIRED}
    assert [r.getMessage() for r in caplog.records] == [provider.RETIRED]  # said once
