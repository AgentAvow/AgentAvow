"""Per-tool check counts for the Trust Index card "Most checked this week".

One Redis sorted set per UTC day (``ag:checks:tool:<YYYY-MM-DD>``): member = the tool's
result-page key (the catalog's page identity, ``scan_catalog_router._path_key``), score =
how many checks that page got that day. Each key expires 14 days after its day. Nothing
about the caller is stored: no IP, no User-Agent, no account.

What counts as a check: a public scan request that returned a result (repo, package,
skill or MCP server; the result page fetches the same endpoint, so a page view is one
check). Left out:

* automated traffic and our own clients (``src.traffic_class.classify_user_agent``:
  only ``human`` and ``agent`` count; the MCP bridge's own call counts as an agent when
  it names a real surface);
* the owner's machines (``settings.metrics_owner_ips``);
* internal calls with no request (catalog re-scans, watches, claims, gateway);
* "still checking" (202) answers, so a forced re-scan and the polls that wait for it
  count once, when the result lands.

Per-client counts (from 2026-12-14). Beside that set, every check is also counted by
the app it came from, in one sorted set per client and UTC day
(``ag:checks:client:<client>:<YYYY-MM-DD>``, same members and scores, kept 14 days),
and a HyperLogLog per tool, client and day (``ag:checks:uniq:<client>:<day>:<page_key>``,
kept 3 days) estimates how many distinct callers checked it. The clients
(``CLIENTS``) are derived from what the request already says, nothing new is read:

* ``plugin``: the Claude Code / Codex plugin's hooks (``agentavow-precheck`` and
  ``agentavow-preinstall`` User-Agents). These are counted here, and only here: the
  set above, which the Trust Index card reads, is unchanged;
* ``cli_api``: our other clients (CLI, SDKs, gates, Action: the rest of the
  ``agentavow`` User-Agent class), also only here;
* ``chatgpt`` / ``connector``: the hosted ``/mcp`` bridge, by the surface it forwards
  (ChatGPT, or claude.ai, Claude Code and every other assistant on the hosted connector);
* ``web``: a browser; ``other``: any other agent client calling the API directly.

The HLL member is ``sha256(daily salt | client IP | User-Agent)``, the same daily salt
as the admin dashboard's distinct-caller counts (``metrics_dashboard_router``): the salt
lives 48 hours in Redis only, so nothing stored can be traced back to an IP and days
cannot be joined. A week's figure is a sum of daily distincts. The plugin's install ID
is never read here: it is used only to count active installs (plugin README, Legal
section 5). A nightly job (``src/jobs/tool_check_daily``) copies each finished day into
Postgres (``tool_check_daily``, kept 13 months, distinct callers under 5 stored as
NULL). No route reads any of this yet.

Best effort throughout: counting never fails, and costs at most two Redis round trips
per check (the set above, then one pipeline for the per-client set and the HLL).
"""
from __future__ import annotations

import functools
import logging
from collections.abc import Awaitable, Callable
from datetime import date, datetime, time, timedelta, timezone
from typing import Any

logger = logging.getLogger(__name__)

KEY_PREFIX = "ag:checks:tool:"
KEEP_DAYS = 14
WINDOW_DAYS = 7

CLIENT_KEY_PREFIX = "ag:checks:client:"
UNIQ_KEY_PREFIX = "ag:checks:uniq:"
UNIQ_KEEP_DAYS = 3  # the nightly copy reads yesterday; a missed night has one more day
CLIENTS = ("plugin", "connector", "chatgpt", "web", "cli_api", "other")
# The clients the original set (and so the Trust Index card) counts.
_CARD_CLIENTS = frozenset({"connector", "chatgpt", "web", "other"})
# The plugin's hooks (src.api.metrics_dashboard_router.HOOK_UA_PREFIXES; kept equal by
# a test). The pre-tool gate never calls AgentAvow.
# The install hook alone: it checks a package the user is about to install. The
# session-start check (``agentavow-precheck``) reads a project's dependency list.
INSTALL_HOOK_UA_PREFIXES = ("agentavow-preinstall", "agentavow-pre_install")
PLUGIN_UA_PREFIXES = ("agentavow-precheck", *INSTALL_HOOK_UA_PREFIXES)


def day_key(day: date) -> str:
    return f"{KEY_PREFIX}{day.isoformat()}"


def client_day_key(client: str, day: date) -> str:
    return f"{CLIENT_KEY_PREFIX}{client}:{day.isoformat()}"


def uniq_key(client: str, day: date, page_key: str) -> str:
    return f"{UNIQ_KEY_PREFIX}{client}:{day.isoformat()}:{page_key}"


def _expire_at(day: date, keep_days: int = KEEP_DAYS) -> int:
    """Unix time ``keep_days`` after the end of ``day`` (UTC)."""
    end = datetime.combine(day + timedelta(days=1), time.min, tzinfo=timezone.utc)
    return int((end + timedelta(days=keep_days)).timestamp())


def _owner_ips() -> set[str]:
    try:
        from src.config import settings

        raw = getattr(settings, "metrics_owner_ips", "") or ""
        return {x.strip() for x in raw.split(",") if x.strip()}
    except Exception:
        return set()


def check_client(request: Any) -> str | None:
    """Which app this check came from (one of ``CLIENTS``), or None when it is not a
    check: automated traffic, the owner's machines, internal calls with no request."""
    try:
        from starlette.requests import Request

        if not isinstance(request, Request):
            return None
        from src.api.rate_limit import _get_client_ip, _internal_call
        from src.traffic_class import classify_user_agent

        internal = _internal_call(request)
        if internal is not None:
            # The MCP bridge: its own User-Agent is a library; the surface it forwards
            # says who the call is for ("other" = crawlers and unknown clients).
            surface = internal[1]
            if surface in ("", "other"):
                return None
            client = "chatgpt" if surface == "chatgpt" else "connector"
        else:
            ua = request.headers.get("user-agent") or ""
            cls = classify_user_agent(ua)
            if cls == "human":
                client = "web"
            elif cls == "agentavow":
                plugin = ua.strip().lower().startswith(PLUGIN_UA_PREFIXES)
                client = "plugin" if plugin else "cli_api"
            elif cls == "agent":
                client = "other"
            else:
                return None
        ip = _get_client_ip(request)
        return None if (ip and ip in _owner_ips()) else client
    except Exception:
        return None


def is_install_hook(request: Any) -> bool:
    """True when the request comes from the plugin's install hook (by its User-Agent,
    through the same classifier as ``check_client``). Spoofable, like every
    User-Agent: callers must not let it bypass a limit."""
    try:
        from starlette.requests import Request

        if not isinstance(request, Request):
            return False
        from src.traffic_class import classify_user_agent

        ua = request.headers.get("user-agent") or ""
        return (classify_user_agent(ua) == "agentavow"
                and ua.strip().lower().startswith(INSTALL_HOOK_UA_PREFIXES))
    except Exception:
        return False


def counts_for(request: Any) -> bool:
    """True when this request is a check by a person or an agent, from a machine that is
    not the owner's: what the original set (the Trust Index card) counts. Our own
    clients (plugin, CLI, SDKs) are counted only per client (``check_client``)."""
    return check_client(request) in _CARD_CLIENTS


async def record_client_check(page_key: str, client: str, client_ip: str | None,
                              user_agent: str | None, today: date | None = None) -> None:
    """Add one check for ``page_key`` to today's set for ``client``, and the caller's
    daily-salted hash to the tool's HLL for that client and day. Only the hash is
    stored, never the IP or User-Agent; without the salt (Redis down) nothing is added
    to the HLL. Never raises."""
    if not page_key or client not in CLIENTS:
        return
    try:
        import hashlib

        from src.api.metrics_dashboard_router import _daily_salt
        from src.redis_client import get_redis

        r = get_redis()
        day = today or datetime.now(timezone.utc).date()
        salt = await _daily_salt(r, day.isoformat())
        ckey = client_day_key(client, day)
        async with r.pipeline(transaction=False) as p:
            p.zincrby(ckey, 1, page_key)
            p.expireat(ckey, _expire_at(day))
            if salt:
                raw = f"{salt}|{client_ip or ''}|{user_agent or ''}".encode("utf-8", "ignore")
                ukey = uniq_key(client, day, page_key)
                p.pfadd(ukey, hashlib.sha256(raw).hexdigest())
                p.expireat(ukey, _expire_at(day, UNIQ_KEEP_DAYS))
            await p.execute()
    except Exception:
        logger.debug("per-client tool check not recorded", exc_info=False)


async def day_client_counts(day: date) -> dict[str, dict[str, tuple[int, int]]] | None:
    """{client: {page_key: (checks, approx distinct callers)}} for one UTC day. None
    when Redis could not be read. A tool whose HLL has expired or been evicted reads 0
    distinct callers."""
    out: dict[str, dict[str, tuple[int, int]]] = {}
    try:
        from src.redis_client import get_redis

        r = get_redis()
        for client in CLIENTS:
            rows = await r.zrange(client_day_key(client, day), 0, -1, withscores=True)
            keys = [(m.decode() if isinstance(m, bytes) else str(m), int(s))
                    for m, s in rows or []]
            if not keys:
                continue
            async with r.pipeline(transaction=False) as p:
                for k, _ in keys:
                    p.pfcount(uniq_key(client, day, k))
                uniques = await p.execute()
            out[client] = {k: (n, int(u or 0)) for (k, n), u in zip(keys, uniques)}
    except Exception:
        logger.warning("per-client tool check counts unavailable", exc_info=False)
        return None
    return out


async def record_check(page_key: str, today: date | None = None) -> None:
    """Add one check for ``page_key`` to today's set. Never raises."""
    if not page_key:
        return
    try:
        from src.redis_client import get_redis

        r = get_redis()
        day = today or datetime.now(timezone.utc).date()
        key = day_key(day)
        await r.zincrby(key, 1, page_key)
        await r.expireat(key, _expire_at(day))
    except Exception:
        logger.debug("tool check not recorded", exc_info=False)


async def week_counts(today: date | None = None,
                      days: int = WINDOW_DAYS) -> dict[str, int] | None:
    """{page_key: checks} over the last ``days`` UTC days, today included. None when the
    counts could not be read (a Redis error), so a caller can tell "no checks" from
    "counts unavailable"."""
    out: dict[str, int] = {}
    try:
        from src.redis_client import get_redis

        r = get_redis()
        day = today or datetime.now(timezone.utc).date()
        for i in range(days):
            rows = await r.zrange(day_key(day - timedelta(days=i)), 0, -1, withscores=True)
            for member, score in rows or []:
                k = member.decode() if isinstance(member, bytes) else str(member)
                out[k] = out.get(k, 0) + int(score)
    except Exception:
        logger.warning("tool check counts unavailable", exc_info=False)
        return None
    return out


# The site's example cards (the /claude-code and X-ad homepage results card) read a few
# known packages on every page view. Those reads send ``example=1`` together with
# ``stored=true``; they show an example, nobody asked to check that tool, so they are not
# a check. Both are required, so a report page (which never reads stored=true) always counts.
EXAMPLE_PARAM = "example"


def is_example_read(request: Any) -> bool:
    """True for a stored-result read by one of the site's example cards."""
    try:
        q = request.query_params
        return q.get(EXAMPLE_PARAM) == "1" and q.get("stored") == "true"
    except Exception:
        return False


def counted(key_of: Callable[[dict[str, Any]], str | None]):
    """Decorate a public scan route so a returned result counts as one check of the page
    ``key_of(kwargs)`` names. Internal callers call the same function with no request
    (or a stand-in) and are never counted, and neither are the example cards' reads
    (``is_example_read``). ``functools.wraps`` keeps the signature, so FastAPI injects
    the same parameters."""
    def deco(fn: Callable[..., Awaitable[Any]]):
        @functools.wraps(fn)
        async def wrapper(*args: Any, **kwargs: Any) -> Any:
            resp = await fn(*args, **kwargs)
            try:
                status = getattr(resp, "status_code", 200)
                request = kwargs.get("request")
                client = check_client(request) if status == 200 else None
                if client and not is_example_read(request):
                    key = key_of(kwargs)
                    if key:
                        if client in _CARD_CLIENTS:
                            await record_check(key)
                        from src.api.rate_limit import _get_client_ip
                        await record_client_check(
                            key, client, _get_client_ip(request),
                            request.headers.get("user-agent"))
            except Exception:
                logger.debug("tool check skipped", exc_info=False)
            return resp
        return wrapper
    return deco


# --- page keys, as the catalog keys its rows (scan_catalog_router.page_path_for) ------
_PKG_ALIASES = {"python": "pypi", "crate": "crates", "cargo": "crates", "rust": "crates",
                "hf": "huggingface", "hugging_face": "huggingface",
                "hugging-face": "huggingface", "container": "docker", "oci": "docker",
                "image": "docker", "dockerhub": "docker"}


def _key(surface: str, name: str | None, full_name: str | None,
         endpoint: str | None = None) -> str | None:
    from src.api.scan_catalog_router import _path_key, page_path_for
    return _path_key(page_path_for(surface, name, full_name, endpoint))


def repo_key(kw: dict[str, Any]) -> str | None:
    owner, repo = str(kw.get("owner") or ""), str(kw.get("repo") or "")
    return _key("github", f"{owner}/{repo}", f"{owner}/{repo}") if owner and repo else None


def skill_key(kw: dict[str, Any]) -> str | None:
    owner, repo = str(kw.get("owner") or ""), str(kw.get("repo") or "")
    return _key("openclaw", f"{owner}/{repo}", f"{owner}/{repo}") if owner and repo else None


def package_key(kw: dict[str, Any]) -> str | None:
    surface = str(kw.get("surface") or "").strip().lower()
    surface = _PKG_ALIASES.get(surface, surface)
    name = str(kw.get("name") or "").strip().strip("/")
    return _key(surface, name, None) if surface and name else None


def mcp_key(kw: dict[str, Any]) -> str | None:
    endpoint = kw.get("endpoint")
    if not isinstance(endpoint, str) or not endpoint:
        return None
    try:
        from src.ssrf import mcp_endpoint_identity
        url = mcp_endpoint_identity(endpoint.strip())
    except Exception:
        return None
    return _key("mcp", url, None, url)
