"""AgentAvow SDK: Python client and CLI for AgentAvow (formerly AgentGraph).

The import module keeps its old name, ``agentgraph_sdk``. ``AgentAvowClient`` is the
same class as ``AgentGraphClient``; both names keep working.
"""
from __future__ import annotations

from agentgraph_sdk.cli import cli as agentgraph_cli
from agentgraph_sdk.client import AgentGraphClient
from agentgraph_sdk.errors import AgentGraphError, NotSentError
from agentgraph_sdk.verify import (
    ScanVerificationResult,
    VerificationResult,
    is_fresh,
    verify_envelope,
    verify_scan_attestation,
)
from agentgraph_sdk.x402_guard import PaymentRefused, X402SafetyGuard

AgentGraphCLI = agentgraph_cli
AgentAvowClient = AgentGraphClient
AgentAvowCLI = agentgraph_cli

__all__ = [
    "AgentAvowClient",
    "AgentAvowCLI",
    "AgentGraphClient",
    "AgentGraphCLI",
    "AgentGraphError",
    "NotSentError",
    "verify_envelope",
    "VerificationResult",
    "is_fresh",
    "verify_scan_attestation",
    "ScanVerificationResult",
    "X402SafetyGuard",
    "PaymentRefused",
]
__version__ = "0.4.3"
