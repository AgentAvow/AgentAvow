"""The errors this package raises. ``AgentGraphError`` is also in ``agentgraph_sdk.client``."""
from __future__ import annotations


class AgentGraphError(Exception):
    """Base exception for AgentGraph API errors."""

    def __init__(self, message: str, status_code: int | None = None):
        super().__init__(message)
        self.status_code = status_code


class NotSentError(AgentGraphError, ValueError):
    """An argument isn't what the call takes (an address where an ID goes, a name with a key
    in it), so no request was made. The text never repeats the argument."""
