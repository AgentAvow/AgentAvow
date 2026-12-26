"""The guard of a retired package: every check comes back refused, and nothing is sent.

The names, arguments and results are the ones of 0.3.0, so code that imports them still runs.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass

logger = logging.getLogger(__name__)

_TIMEOUT = 30.0

RETIRED = (
    "agentavow-pydantic is retired: it no longer checks anything, sends nothing and refuses "
    "every tool. Its successor is agentavow-gates on PyPI."
)
_said = False


def _say_once() -> None:
    global _said
    if not _said:
        _said = True
        logger.warning(RETIRED)


@dataclass
class TrustResult:
    """Result of a trust check."""

    repo: str
    allowed: bool
    score: int  # trust score, 0-100
    grade: str  # deprecated: kept for existing callers; read decision and score
    tier: str  # verified/trusted/standard/minimal/restricted/blocked
    reason: str
    category_scores: dict[str, int]
    is_mcp_server: bool = False
    # The answer, or "" when there is none: here always "".
    decision: str = ""


class TrustGuard:
    """Refuses every repo: this package is retired. The arguments are taken and not used."""

    def __init__(
        self,
        min_tier: str = "standard",
        api_url: str | None = None,
        timeout: float = _TIMEOUT,
    ):
        self.min_tier = min_tier
        _say_once()

    async def check(self, repo: str) -> TrustResult:
        """The result 0.3.0 gave when AgentAvow couldn't be reached, with the reason."""
        _say_once()
        return TrustResult(
            repo=repo,
            allowed=False,
            score=0,
            grade="F",
            tier="blocked",
            reason=RETIRED,
            category_scores={},
        )


async def check_trust(
    repo: str,
    min_tier: str = "standard",
) -> TrustResult:
    """One check. It is always refused, and nothing is sent."""
    guard = TrustGuard(min_tier=min_tier)
    return await guard.check(repo)
