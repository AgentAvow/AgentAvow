"""AgentAvow trust provider for Microsoft Agent Governance Toolkit.

Usage with AGT::

    from agentmesh_agentgraph import AgentAvowTrustProvider

    provider = AgentAvowTrustProvider()
    engine = TrustEngine(external_providers=[provider])
    score = await engine.get_trust_score("agent-123")

``AgentGraphTrustProvider`` is the old name of the same class and keeps working.
"""
from __future__ import annotations

from agentmesh_agentgraph.provider import AgentAvowTrustProvider, AgentGraphTrustProvider

__all__ = ["AgentAvowTrustProvider", "AgentGraphTrustProvider"]
