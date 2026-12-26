"""The retired package: the old examples still run, every check is refused, nothing is sent."""
from __future__ import annotations

import asyncio
import inspect
import logging
import socket

import pytest

import agentgraph_pydantic
from agentgraph_pydantic import TrustGuard, check_trust, guard

SECRET = "ghp_" + "Ab3" * 12


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    asked = []

    def refuse(*args, **kwargs):
        asked.append(args)
        raise OSError("no network in this test")

    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(guard, "_said", False)
    yield
    assert asked == []


def test_the_names_and_arguments_are_the_old_ones():
    assert agentgraph_pydantic.__all__ == ["TrustGuard", "check_trust"]
    assert list(inspect.signature(TrustGuard).parameters) == ["min_tier", "api_url", "timeout"]
    assert list(inspect.signature(check_trust).parameters) == ["repo", "min_tier"]
    made = TrustGuard("trusted", api_url="https://x.example", timeout=1.0)
    assert made.min_tier == "trusted"


def test_the_readme_example_of_0_3_0_refuses(caplog):
    async def example():
        result = await check_trust("crewAIInc/crewAI")
        print(result.decision, f"{result.score}/100", result.reason)
        again = await TrustGuard(min_tier="standard").check("owner/repo")
        if not again.allowed:
            raise ValueError(f"AgentAvow: {again.reason}")

    with caplog.at_level(logging.WARNING), pytest.raises(ValueError, match="agentavow-gates"):
        asyncio.run(example())
    assert [r.getMessage() for r in caplog.records] == [guard.RETIRED]  # said once


def test_the_result_is_the_one_of_a_failed_check_and_says_why(caplog):
    result = asyncio.run(check_trust(f"https://{SECRET}@github.com/owner/repo"))
    assert (result.allowed, result.score, result.grade, result.tier) == (False, 0, "F", "blocked")
    assert (result.category_scores, result.is_mcp_server, result.decision) == ({}, False, "")
    assert result.reason == guard.RETIRED
    assert SECRET not in caplog.text + result.reason
