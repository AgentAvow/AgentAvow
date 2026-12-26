"""agentavow-agt is retired. It sends nothing and answers "unknown" for every agent.

It has no successor. ``AgentGraphTrustProvider`` is the old name of the same class.
"""
from __future__ import annotations

from agentmesh_agentgraph.provider import AgentAvowTrustProvider, AgentGraphTrustProvider

__all__ = ["AgentAvowTrustProvider", "AgentGraphTrustProvider"]
