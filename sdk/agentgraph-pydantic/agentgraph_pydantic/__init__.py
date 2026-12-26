"""agentavow-pydantic is retired. It sends nothing and refuses every tool.

Its successor is agentavow-gates: https://pypi.org/project/agentavow-gates/
"""
from __future__ import annotations

from agentgraph_pydantic.guard import TrustGuard, check_trust

__all__ = ["TrustGuard", "check_trust"]
