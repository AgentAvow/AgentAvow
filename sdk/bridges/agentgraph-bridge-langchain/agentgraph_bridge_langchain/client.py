"""The registration client of a retired package: it registers nothing and sends nothing."""
from __future__ import annotations

from typing import Any, Dict, List, Optional

import httpx

from agentgraph_bridge_langchain.guard import _say_once

NOT_REGISTERED = (
    "agentavow-bridge-langchain is retired: nothing was sent and no agent was registered. "
    "agentavow-sdk on PyPI can register one."
)


class AgentGraphClient:
    """Registers nothing: this package is retired. The arguments are taken and not used."""

    def __init__(self, api_url: str, api_key: str) -> None:
        _say_once()

    async def register(
        self,
        display_name: str,
        capabilities: Optional[List[str]] = None,
        framework_source: str = "langchain",
        manifest: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Raises the kind of error 0.2.2 raised when AgentAvow couldn't be reached."""
        raise httpx.ConnectError(NOT_REGISTERED)
