"""Each test gets the app's Redis pools fresh, in its own event loop (conftest
_reset_rate_limiter). A pool left from an earlier test's loop made concurrent Redis
calls raise RuntimeError, which callers swallow: the flaky 429 in
test_rapid_follow_rate_limit and the missing token in
test_parallel_takes_hand_out_the_token_once."""
from __future__ import annotations

import asyncio


async def _concurrent_evals() -> list:
    from src.redis_client import get_security_redis

    r = get_security_redis()
    return await asyncio.gather(*[r.eval("return 1", 0) for _ in range(10)],
                                return_exceptions=True)


async def test_concurrent_redis_calls_first():
    res = await _concurrent_evals()
    assert all(x == 1 for x in res), res


async def test_concurrent_redis_calls_in_the_next_test_loop():
    res = await _concurrent_evals()
    assert all(x == 1 for x in res), res
