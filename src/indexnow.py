"""IndexNow pings for tool pages whose answer changed.

IndexNow tells Bing (and Yandex, Seznam, Naver, which share submissions through
api.indexnow.org) that a URL is new or changed, so they re-crawl it soon instead of on
their own schedule. Bing's index feeds ChatGPT search and Copilot.

The static pages are pinged after each deploy by ``scripts/indexnow_ping.py``. This
module covers the tool pages (``/sitemap-tools.xml``, ``src/api/tool_pages_router.py``):

* **Queue.** When ``_capture_community_scan`` (``src/api/public_scan_router.py``)
  creates a ``community_scans`` row, or changes its answer, reason or trust score, it
  calls :func:`notify_page_changed`. That starts a background task (never awaited by the
  scan) which loads the page as a crawler would get it and queues its canonical URL only
  when the sitemap would list it: it passes the quality gate (``tool_pages_router.gate``:
  indexable, not noindex), a Do not connect page has a person's confirmation behind it
  (the sitemap rule, owner decision 2026-11-11, B11), and robots.txt allows its path.
* **Dedupe.** A URL is queued at most once a day (``SET NX`` with a 24-hour expiry).
* **Flush.** :func:`flush_loop` runs in the scheduler (lock holder only), takes up to
  10,000 URLs every few minutes and POSTs them to api.indexnow.org. 200 and 202 are
  success. Any other 4xx (a bad request, a key the engine can't confirm) is logged as an
  error and the batch dropped, so a bad request is never retried forever. 429, 5xx and
  network errors put the batch back and pause the flush with an exponential backoff.

Active only when ``settings.indexnow_key`` is set AND the app runs in production
(``settings.is_production``: ENVIRONMENT=production, or DEBUG=false with it unset; see
docs/adr/0003-settings-validated-at-startup.md). Otherwise every entry point is a no-op.
The key is served at ``https://agentavow.com/<key>.txt`` (``src/api/indexnow_router.py``
behind the nginx location for ``/<32 hex>.txt``).
"""
from __future__ import annotations

import asyncio
import hashlib
import logging
import re
from typing import Any

import httpx

from src.config import settings

logger = logging.getLogger(__name__)

HOST = "agentavow.com"
SITE = f"https://{HOST}"
ENDPOINT = "https://api.indexnow.org/indexnow"
TIMEOUT_SECONDS = 15.0

QUEUE_KEY = "ag:indexnow:queue"          # a set of URLs waiting to be sent
SEEN_PREFIX = "ag:indexnow:seen:"        # + sha256(url): queued in the last day
BACKOFF_KEY = "ag:indexnow:backoff"      # present while the flush is paused
FAILURES_KEY = "ag:indexnow:failures"    # consecutive retryable failures

BATCH_MAX = 10_000          # IndexNow's limit per request
DEDUPE_TTL_SECONDS = 24 * 60 * 60
BACKOFF_BASE_SECONDS = 300
BACKOFF_MAX_SECONDS = 6 * 60 * 60

# The surfaces whose pages the tools sitemap can list (tool_pages_router._indexed_pages).
_SITEMAP_SURFACES = ("github", "openclaw", "mcp", "npm", "pypi", "crates", "huggingface",
                     "docker")

# Paths nginx sends noindex for (the $check_robots and $nothing_to_index_robots maps in
# nginx/nginx.conf; tests/test_indexnow.py keeps the placeholder list in step).
_CHECK_PLACEHOLDERS = re.compile(
    r"^/check/(?:owner/(?:repo|name)|you/your-repo|your-org/(?:your-repo|your-mcp-server"
    r"|mcp-server)|org/(?:repo|project)|user/repo|%7Bowner%7D/%7B(?:repo|name)%7D"
    r"|:owner/:repo|%3Cowner%3E/%3Crepo%3E)/?(?:\?|$)",
    re.IGNORECASE,
)
_NOTHING_TO_INDEX = re.compile(r"^/check/(?:a2a/?(?:\?|$)|erc8004(?:/|\?|$))")
# robots.txt (web/public/robots.txt) allows /check; these are its Disallow prefixes.
_ROBOTS_DISALLOW = (
    "/admin", "/admin-dashboard", "/admin-posts", "/admin-replies", "/account",
    "/settings", "/notifications", "/tools", "/avatar",
    "/legacy-home", "/api/", "/verify-email", "/reset-password", "/forgot-password",
)


def is_active() -> bool:
    """True when pings are on: a key is set and the app runs in production."""
    return bool(settings.indexnow_key) and settings.is_production


def key_location(key: str) -> str:
    return f"{SITE}/{key}.txt"


def build_payload(key: str, urls: list[str]) -> dict:
    """The JSON body api.indexnow.org expects."""
    return {"host": HOST, "key": key, "keyLocation": key_location(key), "urlList": list(urls)}


def robots_allowed(path: str) -> bool:
    """A tool page path robots.txt lets crawlers fetch and nginx sends no noindex for."""
    if not path.startswith("/check/"):
        return False
    if any(path.startswith(p) for p in _ROBOTS_DISALLOW):
        return False
    return not (_CHECK_PLACEHOLDERS.match(path) or _NOTHING_TO_INDEX.match(path))


def answer_changed(before: tuple | None, after: tuple) -> bool:
    """A new row (``before`` is None), or a different (trust score, decision, reason)."""
    return before is None or tuple(before) != tuple(after)


def _seen_key(url: str) -> str:
    return SEEN_PREFIX + hashlib.sha256(url.encode()).hexdigest()


async def enqueue_url(url: str, redis: Any = None) -> bool:
    """Queue ``url`` unless it was queued in the last day. True when queued."""
    if not url.startswith(SITE + "/"):
        return False
    if redis is None:
        from src.redis_client import get_redis
        redis = get_redis()
    if not await redis.set(_seen_key(url), "1", nx=True, ex=DEDUPE_TTL_SECONDS):
        return False
    await redis.sadd(QUEUE_KEY, url)
    return True


async def eligible_path(db: Any, surface: str, owner: str, repo: str) -> str | None:
    """The page's canonical path when the tools sitemap would list it, else None."""
    from src.api.tool_pages_router import Coord, _confirmed_dnc, load_page
    from src.package_names import canonical_package_name

    surface = (surface or "github").lower()
    if surface not in _SITEMAP_SURFACES:
        return None
    page = await load_page(db, Coord(surface, owner, canonical_package_name(surface, repo)))
    if page is None or not page.indexable or page.answer is None:
        return None
    if page.answer.decision == "do_not_connect":
        key = page.coord.page_key
        confirmed = await _confirmed_dnc(db, [key])
        if key not in confirmed or (confirmed[key] or "") != (page.answer.reason or ""):
            return None
    path = page.coord.path
    return path if robots_allowed(path) else None


async def queue_page(surface: str, owner: str, repo: str) -> bool:
    """Load the page in its own session and queue its URL when it is eligible. Never
    raises: a failure is logged at warning."""
    try:
        from src.database import async_session

        async with async_session() as db:
            path = await eligible_path(db, surface, owner, repo)
        if path is None:
            return False
        return await enqueue_url(SITE + path)
    except Exception:  # noqa: BLE001 — a ping must never matter to a scan
        logger.warning("indexnow: could not queue %s %s/%s", surface, owner, repo,
                       exc_info=True)
        return False


_tasks: set[asyncio.Task] = set()


def notify_page_changed(surface: str, owner: str, repo: str,
                        before: tuple | None, after: tuple) -> None:
    """Called after a community scan row is written. Fire-and-forget: returns at once,
    and does nothing unless IndexNow is active and the answer, reason or score moved."""
    try:
        if not is_active() or not answer_changed(before, after):
            return
        task = asyncio.get_running_loop().create_task(queue_page(surface, owner, repo))
        _tasks.add(task)
        task.add_done_callback(_tasks.discard)
    except Exception:  # noqa: BLE001
        logger.warning("indexnow: could not start the queue task", exc_info=True)


async def _post(payload: dict) -> int:
    async with httpx.AsyncClient(timeout=TIMEOUT_SECONDS) as client:
        resp = await client.post(
            ENDPOINT, json=payload,
            headers={"Content-Type": "application/json; charset=utf-8"},
        )
        return resp.status_code


async def flush_once(redis: Any = None) -> dict:
    """Send up to ``BATCH_MAX`` queued URLs. Returns what happened, for logs and tests."""
    if not is_active():
        return {"outcome": "inactive"}
    if redis is None:
        from src.redis_client import get_redis
        redis = get_redis()
    if await redis.exists(BACKOFF_KEY):
        return {"outcome": "backoff"}
    urls = await redis.spop(QUEUE_KEY, BATCH_MAX) or []
    if not urls:
        return {"outcome": "empty"}
    urls = sorted(urls)
    key = settings.indexnow_key or ""
    status: int | None = None
    try:
        status = await _post(build_payload(key, urls))
    except httpx.HTTPError as exc:
        logger.warning("indexnow: request failed (%s)", type(exc).__name__)

    if status in (200, 202):
        await redis.delete(FAILURES_KEY)
        logger.info("indexnow: sent %d URL(s), HTTP %d", len(urls), status)
        return {"outcome": "sent", "status": status, "submitted": len(urls)}
    if status is not None and 400 <= status < 500 and status != 429:
        # 400 bad request, 403 key not valid, 422 URLs not on this host: retrying the
        # same batch would fail the same way.
        logger.error("indexnow: HTTP %d, dropped %d URL(s)", status, len(urls))
        return {"outcome": "dropped", "status": status, "submitted": len(urls)}

    await redis.sadd(QUEUE_KEY, *urls)
    failures = int(await redis.incr(FAILURES_KEY))
    await redis.expire(FAILURES_KEY, DEDUPE_TTL_SECONDS)
    delay = min(BACKOFF_BASE_SECONDS * 2 ** max(0, failures - 1), BACKOFF_MAX_SECONDS)
    await redis.set(BACKOFF_KEY, "1", ex=delay)
    logger.warning("indexnow: %s, %d URL(s) put back, next try in %ds",
                   f"HTTP {status}" if status is not None else "no response",
                   len(urls), delay)
    return {"outcome": "retry", "status": status, "submitted": len(urls), "delay": delay}


async def flush_loop(interval: int | None = None) -> None:
    """Scheduler loop: flush the queue every ``indexnow_flush_interval_seconds``."""
    every = max(30, int(interval or settings.indexnow_flush_interval_seconds))
    logger.info("indexnow flush loop started (interval=%ds)", every)
    while True:
        try:
            await flush_once()
        except Exception:  # noqa: BLE001
            logger.warning("indexnow: flush failed", exc_info=True)
        await asyncio.sleep(every)
