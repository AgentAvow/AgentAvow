"""agentavow-bridge-crewai is retired. It sends nothing and stops every tool it guards.

Its successor is agentavow-gates: https://pypi.org/project/agentavow-gates/
"""
from __future__ import annotations

from agentgraph_bridge_crewai.guard import (
    TrustGuard,
    TrustResult,
    check_trust,
    trust_gate_tools,
    trust_gated_tool,
)

__all__ = [
    "TrustGuard",
    "TrustResult",
    "check_trust",
    "trust_gate_tools",
    "trust_gated_tool",
]
