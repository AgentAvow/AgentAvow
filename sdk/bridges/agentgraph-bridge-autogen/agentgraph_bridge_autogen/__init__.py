"""agentavow-bridge-autogen is retired. It sends nothing and stops every tool it guards.

Its successor is agentavow-gates: https://pypi.org/project/agentavow-gates/
"""
from __future__ import annotations

from agentgraph_bridge_autogen.guard import (
    TrustGuard,
    TrustResult,
    check_trust,
    trust_gated_function,
    trust_gated_tool,
)

__all__ = [
    "TrustGuard",
    "TrustResult",
    "check_trust",
    "trust_gated_function",
    "trust_gated_tool",
]
