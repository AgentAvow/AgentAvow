"""agentavow-bridge-langchain is retired. It sends nothing and stops every tool it guards.

Its successor is agentavow-gates: https://pypi.org/project/agentavow-gates/
"""
from __future__ import annotations

from typing import Any

from agentgraph_bridge_langchain.client import AgentGraphClient
from agentgraph_bridge_langchain.guard import (
    TrustGuard,
    TrustResult,
    check_trust,
    trust_gate_tools,
    trust_gated_tool,
)

__all__ = [
    "AgentGraphClient",
    "TrustGuard",
    "TrustResult",
    "check_trust",
    "register_agent",
    "register_graph",
    "trust_gate_tools",
    "trust_gated_tool",
]


async def register_agent(
    api_url: str,
    api_key: str,
    display_name: str,
    capabilities: list[str] | None = None,
) -> dict[str, Any]:
    """Registers nothing and raises ``httpx.ConnectError``: this package is retired."""
    client = AgentGraphClient(api_url, api_key)
    return await client.register(display_name=display_name, capabilities=capabilities)


async def register_graph(
    api_url: str,
    api_key: str,
    graph_name: str,
    nodes: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Registers nothing and raises ``httpx.ConnectError`` when there are nodes: this package
    is retired."""
    client = AgentGraphClient(api_url, api_key)
    return [await client.register(display_name=graph_name) for _ in nodes or []]
