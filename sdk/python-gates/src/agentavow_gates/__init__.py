"""AgentAvow tool-call gates for Python agent frameworks.

The core (:mod:`agentavow_gates.core`) needs only ``httpx``. Each framework adapter
lives in its own module and imports its framework lazily, so install the extra you
need::

    pip install "agentavow-gates[langchain]"         # agentavow_gates.langchain
    pip install "agentavow-gates[google-adk]"        # agentavow_gates.google_adk
    pip install "agentavow-gates[claude-agent-sdk]"  # agentavow_gates.claude_agent_sdk
    pip install "agentavow-gates[openai-agents]"     # agentavow_gates.openai_agents
    pip install "agentavow-gates[litellm]"           # agentavow_gates.litellm
"""
from __future__ import annotations

from agentavow_gates.core import (
    DECISION_PHRASES,
    DEFAULT_BASE_URL,
    DEFAULT_BLOCK_ON,
    DEFAULT_FAIL_ON,
    DEFAULT_MIN_SCORE,
    CredentialedURLError,
    GateDecision,
    Grade,
    ToolGate,
    ToolGateBlockedError,
    TrustGateClient,
    UnparseableURLError,
    __version__,
    evaluate,
    parse_coordinate,
    public_endpoint,
)

__all__ = [
    "DECISION_PHRASES", "DEFAULT_BASE_URL", "DEFAULT_BLOCK_ON", "DEFAULT_FAIL_ON",
    "DEFAULT_MIN_SCORE", "CredentialedURLError", "GateDecision", "Grade", "ToolGate",
    "ToolGateBlockedError", "TrustGateClient", "UnparseableURLError", "__version__", "evaluate",
    "parse_coordinate", "public_endpoint",
]
