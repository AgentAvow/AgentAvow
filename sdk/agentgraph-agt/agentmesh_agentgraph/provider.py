"""The trust provider of a retired package: every answer is "unknown", and nothing is sent.

The names, arguments and results are the ones of 0.2.2, so AGT's TrustEngine still takes it:
  - get_trust_score(agent_id) -> float (always 0.5)
  - check_sybil(agent_id) -> dict (risk "unknown")
  - get_trust_circle(agent_id) -> list[str] (empty)
  - verify_identity(agent_id, credentials) -> bool (False)
"""
from __future__ import annotations

import logging

logger = logging.getLogger(__name__)

_DEFAULT_API = "https://agentavow.com/api/v1"
_TIMEOUT = 10.0

RETIRED = (
    "agentavow-agt is retired: it sends nothing and answers 'unknown' for every agent. "
    "It has no successor, so take it out of your trust providers."
)
_said = False


def _say_once() -> None:
    global _said
    if not _said:
        _said = True
        logger.warning(RETIRED)


class AgentGraphTrustProvider:
    """Answers "unknown" for every agent: this package is retired.

    ``AgentAvowTrustProvider`` is the same class. The arguments are taken and not used.
    """

    def __init__(
        self,
        api_url: str = _DEFAULT_API,
        api_key: str | None = None,
        timeout: float = _TIMEOUT,
    ):
        _say_once()

    async def get_trust_score(self, agent_id: str) -> float:
        """0.5, which is also what 0.2.2 gave for an unknown agent."""
        _say_once()
        return 0.5

    async def check_sybil(self, agent_id: str) -> dict:
        """Risk "unknown", with the reason."""
        _say_once()
        return {"risk": "unknown", "confidence": 0.0, "reason": RETIRED}

    async def get_trust_circle(self, agent_id: str) -> list[str]:
        """No connections."""
        _say_once()
        return []

    async def verify_identity(
        self, agent_id: str, credentials: dict | None = None,
    ) -> bool:
        """False: not verified."""
        _say_once()
        return False

    async def close(self) -> None:
        """Nothing is open."""


# The AgentAvow name for the same class. The old name keeps working.
AgentAvowTrustProvider = AgentGraphTrustProvider
