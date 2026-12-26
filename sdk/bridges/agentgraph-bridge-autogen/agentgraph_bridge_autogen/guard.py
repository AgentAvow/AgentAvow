"""The guard of a retired package: every guarded tool is stopped, and nothing is sent.

The names, arguments and results are the ones of 0.2.2, so code that imports them still runs.
"""
from __future__ import annotations

import asyncio
import functools
import logging
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

logger = logging.getLogger(__name__)

_TIMEOUT = 30.0

RETIRED = (
    "agentavow-bridge-autogen is retired: it no longer checks anything, sends nothing and "
    "stops every tool it guards. Its successor is agentavow-gates on PyPI."
)
_said = False


def _say_once() -> None:
    global _said
    if not _said:
        _said = True
        logger.warning(RETIRED)


def _stopped(name: str, reason: str) -> str:
    """What the model gets in place of the tool's result."""
    return f"[AgentGraph] Tool '{name}' blocked: {reason}"


@dataclass
class TrustResult:
    """Result of a trust check."""

    repo: str
    allowed: bool
    score: int  # 0-100
    grade: str  # A+/A/B/C/D/F
    tier: str  # verified/trusted/standard/minimal/restricted/blocked
    reason: str
    category_scores: dict[str, int]


class TrustGuard:
    """Refuses every repo: this package is retired.

    Args:
        min_tier: Taken and not used.
        api_url: Taken and not used.
        timeout: Taken and not used.
        on_block: Called with ``(tool_name, TrustResult)`` when a tool is stopped.
    """

    def __init__(
        self,
        min_tier: str = "standard",
        api_url: str | None = None,
        timeout: float = _TIMEOUT,
        on_block: Callable[[str, TrustResult], Any] | None = None,
    ) -> None:
        self.min_tier = min_tier
        self._on_block = on_block
        _say_once()

    async def check(self, repo: str) -> TrustResult:
        """The result 0.2.2 gave when AgentAvow couldn't be reached, with the reason."""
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


def trust_gated_tool(
    func: Callable[..., Any],
    repo: str,
    guard: TrustGuard | None = None,
    min_tier: str = "standard",
) -> Callable[..., Any]:
    """Wrap a function. The wrapped function isn't run: it returns the reason. It keeps the
    name, docstring and signature, so AutoGen still registers it."""
    if not callable(func):
        raise TypeError(
            f"Expected a callable, got {type(func).__name__}"
        )

    _guard = guard or TrustGuard(min_tier=min_tier)
    func_name = getattr(func, "__name__", str(func))

    @functools.wraps(func)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        try:
            if asyncio.get_event_loop().is_running():
                return _stopped(func_name, RETIRED)
        except RuntimeError:
            pass
        result = asyncio.run(_guard.check(repo))
        if result.allowed:
            return func(*args, **kwargs)
        if _guard._on_block:
            _guard._on_block(func_name, result)
        return _stopped(func_name, result.reason)

    return wrapper


def trust_gated_function(
    repo: str,
    guard: TrustGuard | None = None,
    min_tier: str = "standard",
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """``trust_gated_tool`` as a decorator."""
    _guard = guard or TrustGuard(min_tier=min_tier)

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        return trust_gated_tool(func, repo, guard=_guard)

    return decorator


async def check_trust(
    repo: str,
    min_tier: str = "standard",
) -> TrustResult:
    """One check. It is always refused, and nothing is sent."""
    guard = TrustGuard(min_tier=min_tier)
    return await guard.check(repo)
