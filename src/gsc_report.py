"""Weekly Google Search Console report for the admin dashboard.

Once a week (and when an admin presses Refresh) this asks Search Console, for every URL
in /sitemap-tools.xml and /sitemap-pages.xml, whether Google has it indexed (URL
Inspection API), and pulls the last 28 days' top 20 queries and top 20 pages (Search
Analytics API). Results go in ``gsc_runs`` / ``gsc_url_results``; the dashboard tile
reads them through ``src/api/admin_gsc_router.py``.

Credentials, in this order:

1. The admin's own Google account, connected once on the tile (read-only OAuth consent
   with its own OAuth client, src/api/admin_gsc_router.py). The refresh token is
   sealed in ``ad_platform_connections`` (platform ``google_search_console``); access
   tokens are minted from it and kept in memory until shortly before they expire. When
   Google answers ``invalid_grant`` (revoked, expired) the connection is marked for the
   admin to connect again, and the run goes on with the service account when its key
   is set, else fails with that message.
2. ``GSC_SERVICE_ACCOUNT_JSON``: a Google service account's JSON key (raw or base64).
   The service account signs a short JWT (RS256, PyJWT) that Google trades for an
   access token.

Off while neither is there. Both ask only for the read-only ``webmasters.readonly``
scope. No token or key is ever logged, answered or put in an error message.

Quota: URL Inspection allows 2,000 calls a day and 600 a minute per property. Calls are
spaced to at most ``INSPECT_PER_SECOND`` and a run inspects at most
``settings.gsc_inspect_budget`` URLs; with more sitemap URLs than that it inspects a
sample, the same one all ISO week (seeded by the week), split across the two sitemaps
in proportion to their size, and the run is marked ``sampled``.

For the next step (growing the tool sitemap once Google indexes most of it):
``tool_indexed_ratio(run)`` and ``recent_tool_indexed_ratios(db)``.
"""
from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import html
import json
import logging
import random
import re
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx
import jwt
from sqlalchemy import select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from src.config import settings
from src.models import GscRun, GscUrlResult

logger = logging.getLogger(__name__)

SCOPE = "https://www.googleapis.com/auth/webmasters.readonly"
# Pinned: a key file's own token_uri is ignored, so a crafted key can't send the signed
# assertion elsewhere.
TOKEN_URL = "https://oauth2.googleapis.com/token"
AUTHORIZE_URL = "https://accounts.google.com/o/oauth2/v2/auth"
REVOKE_URL = "https://oauth2.googleapis.com/revoke"
TOKENINFO_URL = "https://oauth2.googleapis.com/tokeninfo"
INSPECT_URL = "https://searchconsole.googleapis.com/v1/urlInspection/index:inspect"
ANALYTICS_URL = "https://www.googleapis.com/webmasters/v3/sites/{site}/searchAnalytics/query"

SITE = "https://agentavow.com"
PAGES_SITEMAP_URL = f"{SITE}/sitemap-pages.xml"
PAGES_JSON = Path(__file__).resolve().parent.parent / "web" / "sitemap-pages.json"

TOOLS = "tools"
PAGES = "pages"
SITEMAPS = (TOOLS, PAGES)

INSPECT_PER_SECOND = 5.0
TOP_N = 20
ANALYTICS_DAYS = 28
# A "running" row older than the run deadline (settings.gsc_run_timeout_seconds) plus
# this is a run whose task or process died; it no longer blocks (``stale_after``).
STALE_MARGIN = timedelta(minutes=30)
# Longest the report waits for the tool-page index lock before building without it.
INDEX_LOCK_TIMEOUT = 60.0
# Inspection logs its progress every this many URLs.
PROGRESS_EVERY = 25
# Stop a run after this many inspection failures in a row (Google is down for us).
MAX_CONSECUTIVE_ERRORS = 20
_TIMEOUT = httpx.Timeout(30.0, connect=10.0)
_MAX_SITEMAP_BYTES = 2_000_000
# pg_advisory_xact_lock key: one start at a time across workers.
_START_LOCK = 0x6773635F7275  # "gsc_ru"

WEEKLY = timedelta(days=7)
LOOP_TICK_SECONDS = 6 * 60 * 60
LOOP_STARTUP_DELAY_SECONDS = 600


class GscConfigError(Exception):
    """The service account key is missing or unusable. Messages never hold the key."""


class GscApiError(Exception):
    """Google answered with an error that stops the run (auth, quota, outage)."""


class GscAccessError(GscApiError):
    """Google refused the credential access to the property (401 / 403)."""


class GscReconnectError(GscApiError):
    """Google no longer accepts the connected account's refresh token (invalid_grant)."""


RECONNECT_MESSAGE = ("Google no longer accepts the connected Google account (invalid_grant: "
                     "access was removed or expired). Select Connect Google Search Console "
                     "to connect it again.")


@dataclass(frozen=True)
class ServiceAccount:
    client_email: str
    private_key: str = field(repr=False)
    private_key_id: str | None = field(default=None, repr=False)

    def access_hint(self, prop: str) -> str:
        return f"Add the service account as a user on {prop}."


@dataclass(frozen=True)
class GoogleAccount:
    """The admin's Google account, connected on the tile (read-only refresh token)."""

    refresh_token: str = field(repr=False)
    email: str | None = None

    def access_hint(self, prop: str) -> str:
        who = self.email or "The connected Google account"
        return f"{who} needs access to {prop} in Search Console."


Credential = ServiceAccount | GoogleAccount


# --- credential ------------------------------------------------------------------------

def enabled() -> bool:
    """The fallback service account key is set (``is_enabled`` also counts a connected
    Google account)."""
    return bool((settings.gsc_service_account_json or "").strip())


def oauth_client_ready() -> bool:
    """The Search Console OAuth client (GSC_OAUTH_CLIENT_ID / _SECRET) is configured.
    Never the Google sign-in client: sign-ins mint refresh tokens on that client and
    Google keeps only about 100 per account, which would push ours out."""
    return bool(settings.gsc_oauth_client_id and settings.gsc_oauth_client_secret)


def oauth_redirect_uri() -> str:
    return settings.gsc_oauth_redirect_uri or (
        f"{settings.base_url.rstrip('/')}/api/v1/admin/search-console/google/callback")


async def connection(db: AsyncSession):
    """The stored Google account connection (an AdPlatformConnection), or None."""
    from src.ad_platform_connections import GOOGLE_SEARCH_CONSOLE, get_connection

    return await get_connection(db, GOOGLE_SEARCH_CONSOLE)


def _usable(conn) -> bool:
    return conn is not None and conn.status == "connected" and bool(conn.refresh_token_enc)


async def is_enabled(db: AsyncSession) -> bool:
    """On when a Google account is connected or the service account key is set."""
    return enabled() or _usable(await connection(db))


async def load_credential(db: AsyncSession) -> Credential:
    """The connected Google account first, then GSC_SERVICE_ACCOUNT_JSON. Raises
    GscConfigError (never quoting a secret) when neither can be used."""
    from src.ad_platform_connections import ConnectionCryptoError, unseal

    conn = await connection(db)
    if _usable(conn):
        problem = None
        if not oauth_client_ready():
            problem = ("A Google account is connected, but the Search Console OAuth client "
                       "(GSC_OAUTH_CLIENT_ID / GSC_OAUTH_CLIENT_SECRET) is not set.")
        else:
            try:
                refresh = unseal(conn.refresh_token_enc)
            except ConnectionCryptoError:
                refresh = ""
            if refresh:
                return GoogleAccount(refresh, conn.account_name or None)
            problem = ("The stored Google connection does not decrypt with the server's "
                       "key. Disconnect and connect Google Search Console again.")
        if not enabled():
            raise GscConfigError(problem)
        logger.warning("Search Console report: the Google connection is unusable; using "
                       "the service account instead.")
    return parse_service_account(settings.gsc_service_account_json)


# Access tokens minted from a refresh token: sha256(refresh token) -> (token, expires
# at, monotonic seconds). In memory only; a restart mints a new one.
_TOKENS: dict[str, tuple[str, float]] = {}
# Mint again this long before Google's expiry.
_TOKEN_MARGIN = 300.0


def _cache_key(refresh_token: str) -> str:
    return hashlib.sha256(refresh_token.encode("utf-8")).hexdigest()


def forget_tokens() -> None:
    _TOKENS.clear()


def _refresh_form(account: GoogleAccount) -> dict[str, str]:
    """The refresh grant form, built here so no running caller frame holds it."""
    return {"grant_type": "refresh_token", "refresh_token": account.refresh_token,
            "client_id": settings.gsc_oauth_client_id or "",
            "client_secret": settings.gsc_oauth_client_secret or ""}


async def oauth_access_token(client: httpx.AsyncClient, account: GoogleAccount,
                             now: float | None = None) -> str:
    """An access token from the connected account's refresh token, from memory while it
    has more than five minutes left. Raises GscReconnectError on invalid_grant."""
    clock = now if now is not None else time.monotonic()
    key = _cache_key(account.refresh_token)
    cached = _TOKENS.get(key)
    if cached is not None and cached[1] > clock:
        return cached[0]
    resp = await client.post(TOKEN_URL, data=_refresh_form(account))
    if resp.status_code != 200:
        _TOKENS.pop(key, None)
        if _json(resp).get("error") == "invalid_grant":
            raise GscReconnectError(RECONNECT_MESSAGE)
        raise GscApiError(f"Google refused the connected account ({resp.status_code}: "
                          f"{_google_error(resp)})")
    data = _json(resp)
    token = data.get("access_token")
    if not isinstance(token, str) or not token:
        raise GscApiError("Google's token answer had no access_token")
    expires_in = data.get("expires_in")
    life = float(expires_in) if isinstance(expires_in, (int, float)) else 3600.0
    if life > _TOKEN_MARGIN:
        _TOKENS[key] = (token, clock + life - _TOKEN_MARGIN)
    return token


async def token_for(client: httpx.AsyncClient, cred: Credential) -> str:
    if isinstance(cred, GoogleAccount):
        return await oauth_access_token(client, cred)
    return await access_token(client, cred)


async def _note_reconnect_needed(db: AsyncSession) -> None:
    """Record on the connection that Google refused its token, for the tile."""
    conn = await connection(db)
    if conn is not None:
        conn.last_error = "Google refused the stored token (invalid_grant). Connect again."


def parse_service_account(raw: str | None) -> ServiceAccount:
    """A service account key from raw JSON or base64 of it (whitespace and missing
    padding tolerated). Raises GscConfigError with a message that never quotes it."""
    value = (raw or "").strip()
    if not value:
        raise GscConfigError("GSC_SERVICE_ACCOUNT_JSON is not set")
    if not value.startswith("{"):
        compact = "".join(value.split())
        compact += "=" * (-len(compact) % 4)
        try:
            decoded = base64.b64decode(compact.replace("-", "+").replace("_", "/"),
                                       validate=True)
            value = decoded.decode("utf-8").strip()
        except (binascii.Error, ValueError):
            raise GscConfigError(
                "GSC_SERVICE_ACCOUNT_JSON is neither JSON nor base64 of JSON") from None
    try:
        data = json.loads(value)
    except ValueError:
        raise GscConfigError("GSC_SERVICE_ACCOUNT_JSON does not hold valid JSON") from None
    if not isinstance(data, dict):
        raise GscConfigError("GSC_SERVICE_ACCOUNT_JSON is not a JSON object")
    if data.get("type") not in (None, "service_account"):
        raise GscConfigError("GSC_SERVICE_ACCOUNT_JSON is not a service account key")
    email, key = data.get("client_email"), data.get("private_key")
    if not isinstance(email, str) or "@" not in email:
        raise GscConfigError("GSC_SERVICE_ACCOUNT_JSON has no client_email")
    if not isinstance(key, str) or "PRIVATE KEY" not in key:
        raise GscConfigError("GSC_SERVICE_ACCOUNT_JSON has no private_key")
    kid = data.get("private_key_id")
    return ServiceAccount(email, key, kid if isinstance(kid, str) else None)


def _grant(account: ServiceAccount, now: float | None) -> dict[str, str]:
    """The JWT bearer grant form. Built here so the signed assertion is a local of no
    frame that is still running when a later call fails (error reporters capture locals)."""
    iat = int(now if now is not None else time.time())
    claims = {"iss": account.client_email, "scope": SCOPE, "aud": TOKEN_URL,
              "iat": iat, "exp": iat + 3600}
    headers = {"kid": account.private_key_id} if account.private_key_id else None
    try:
        assertion = jwt.encode(claims, account.private_key, algorithm="RS256",
                               headers=headers)
    except Exception:  # noqa: BLE001 - the message could quote key material
        raise GscConfigError(
            "GSC_SERVICE_ACCOUNT_JSON private_key could not sign (not an RSA key?)") from None
    return {"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": assertion}


async def access_token(client: httpx.AsyncClient, account: ServiceAccount,
                       now: float | None = None) -> str:
    """Trade a signed JWT for a one-hour access token (OAuth 2.0 JWT bearer grant)."""
    resp = await client.post(TOKEN_URL, data=_grant(account, now))
    if resp.status_code != 200:
        raise GscApiError(f"Google refused the service account ({resp.status_code}: "
                          f"{_google_error(resp)})")
    token = _json(resp).get("access_token")
    if not isinstance(token, str) or not token:
        raise GscApiError("Google's token answer had no access_token")
    return token


# --- responses -------------------------------------------------------------------------

def _json(resp: httpx.Response) -> dict:
    try:
        data = resp.json()
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _google_error(resp: httpx.Response) -> str:
    """Google's short error message (``error.message`` or ``error_description``)."""
    data = _json(resp)
    err = data.get("error")
    msg = (err.get("message") if isinstance(err, dict) else None) \
        or data.get("error_description") or (err if isinstance(err, str) else None) \
        or resp.reason_phrase or "error"
    return str(msg)[:150]


def _str(value: Any, limit: int) -> str | None:
    return str(value)[:limit] if isinstance(value, str) and value else None


def _when(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def parse_inspection(data: dict) -> dict:
    """The fields we keep from a URL Inspection answer's ``indexStatusResult``."""
    result = data.get("inspectionResult") if isinstance(data, dict) else None
    status = result.get("indexStatusResult") if isinstance(result, dict) else None
    status = status if isinstance(status, dict) else {}
    return {
        "verdict": _str(status.get("verdict"), 32),
        "coverage_state": _str(status.get("coverageState"), 200),
        "indexing_state": _str(status.get("indexingState"), 64),
        "robots_txt_state": _str(status.get("robotsTxtState"), 64),
        "page_fetch_state": _str(status.get("pageFetchState"), 64),
        "last_crawl_time": _when(status.get("lastCrawlTime")),
    }


def _num(value: Any) -> float:
    return float(value) if isinstance(value, (int, float)) else 0.0


def parse_analytics(data: dict) -> list[dict]:
    """Search Analytics rows as [{key, clicks, impressions, ctr, position}]."""
    rows = data.get("rows") if isinstance(data, dict) else None
    out: list[dict] = []
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        keys = row.get("keys")
        if not isinstance(keys, list) or not keys or not isinstance(keys[0], str):
            continue
        out.append({
            "key": keys[0][:500],
            "clicks": int(_num(row.get("clicks"))),
            "impressions": int(_num(row.get("impressions"))),
            "ctr": round(_num(row.get("ctr")), 4),
            "position": round(_num(row.get("position")), 1),
        })
    return out[:TOP_N]


# --- which URLs ------------------------------------------------------------------------

def week_seed(now: datetime) -> str:
    year, week, _ = now.isocalendar()
    return f"{year}-W{week:02d}"


def choose_urls(urls: list[tuple[str, str]], budget: int,
                seed: str) -> tuple[list[tuple[str, str]], bool]:
    """All of ``urls`` when they fit the budget; else a sample that is the same for the
    same seed, split across sitemaps in proportion to their size. Returns (urls, sampled)."""
    budget = max(0, int(budget))
    if len(urls) <= budget:
        return list(urls), False
    by_map: dict[str, list[str]] = {}
    for url, sitemap in urls:
        by_map.setdefault(sitemap, []).append(url)
    total = len(urls)
    quota = {m: (budget * len(v)) // total for m, v in by_map.items()}
    # Hand the rounding leftovers to the sitemaps with the most URLs not yet taken.
    left = budget - sum(quota.values())
    for m in sorted(by_map, key=lambda k: (-(len(by_map[k]) - quota[k]), k)):
        if left <= 0:
            break
        if quota[m] < len(by_map[m]):
            quota[m] += 1
            left -= 1
    chosen: list[tuple[str, str]] = []
    for m in sorted(by_map):
        rng = random.Random(f"{seed}:{m}")
        chosen += [(u, m) for u in rng.sample(sorted(by_map[m]), quota[m])]
    return chosen, True


async def tool_urls(db: AsyncSession) -> list[str]:
    """The URLs /sitemap-tools.xml lists (all its files, at the size in use), from the
    same function the sitemap uses."""
    from src.api.tool_pages_router import SITE as TOOL_SITE
    from src.api.tool_pages_router import indexed_pages

    return [TOOL_SITE + p.path for p in await indexed_pages(db)]


def _pages_from_json() -> list[str]:
    try:
        data = json.loads(PAGES_JSON.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    site = str(data.get("site") or SITE).rstrip("/")
    return [site + p["path"] for p in data.get("pages", [])
            if isinstance(p, dict) and isinstance(p.get("path"), str)]


async def page_urls(client: httpx.AsyncClient) -> list[str]:
    """The URLs /sitemap-pages.xml lists: the live sitemap (the backend image has no
    web/ folder), else web/sitemap-pages.json when running from a checkout."""
    try:
        resp = await client.get(PAGES_SITEMAP_URL)
        if resp.status_code == 200 and len(resp.content) <= _MAX_SITEMAP_BYTES:
            locs = [html.unescape(m) for m in
                    re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", resp.text)]
            locs = [u for u in locs if u == SITE or u.startswith(SITE + "/")]
            if locs:
                return locs
        logger.warning("Search Console report: /sitemap-pages.xml answered %s; "
                       "using web/sitemap-pages.json", resp.status_code)
    except httpx.HTTPError as exc:
        logger.warning("Search Console report: /sitemap-pages.xml fetch failed (%s); "
                       "using web/sitemap-pages.json", type(exc).__name__)
    return _pages_from_json()


async def collect_urls(db: AsyncSession, client: httpx.AsyncClient) -> list[tuple[str, str]]:
    """(url, sitemap) for both sitemaps; a URL in both counts once, as a tool page."""
    seen: set[str] = set()
    out: list[tuple[str, str]] = []
    for sitemap, urls in ((TOOLS, await tool_urls(db)), (PAGES, await page_urls(client))):
        for u in urls:
            if u not in seen:
                seen.add(u)
                out.append((u, sitemap))
    return out


# --- calling Google --------------------------------------------------------------------

class Throttle:
    """At most ``per_second`` calls a second: waits out the gap since the last call."""

    def __init__(self, per_second: float = INSPECT_PER_SECOND,
                 sleep: Callable[[float], Awaitable[Any]] = asyncio.sleep,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.interval = 1.0 / per_second if per_second > 0 else 0.0
        self._sleep, self._clock = sleep, clock
        self._last: float | None = None

    async def wait(self) -> None:
        if self._last is not None:
            gap = self.interval - (self._clock() - self._last)
            if gap > 0:
                await self._sleep(gap)
        self._last = self._clock()


def _default_hint(prop: str) -> str:
    return f"Add the service account as a user on {prop}."


def _auth(token: str) -> dict[str, str]:
    """The Authorization header, built here so no caller frame holds it."""
    return {"Authorization": f"Bearer {token}"}


async def inspect_urls(client: httpx.AsyncClient, token: str, prop: str,
                       urls: list[tuple[str, str]], throttle: Throttle,
                       out: list[dict] | None = None,
                       hint: str | None = None) -> tuple[list[dict], str | None]:
    """One result dict per URL inspected, appended to ``out`` as it goes (so a caller
    keeps what was done when this raises), and why it stopped early (None when every
    URL was tried): a quota answer (429) or ``MAX_CONSECUTIVE_ERRORS`` failures in a
    row. Raises GscAccessError when access is refused (the same for every URL)."""
    out = [] if out is None else out
    in_a_row = 0
    for url, sitemap in urls:
        await throttle.wait()
        row: dict = {"url": url, "sitemap": sitemap, "error": None}
        try:
            resp = await client.post(INSPECT_URL, headers=_auth(token),
                                     json={"inspectionUrl": url, "siteUrl": prop})
        except httpx.HTTPError as exc:
            row["error"] = f"network: {type(exc).__name__}"
        else:
            if resp.status_code in (401, 403):
                raise GscAccessError(
                    f"Search Console refused access ({resp.status_code}: "
                    f"{_google_error(resp)}). {hint or _default_hint(prop)}")
            if resp.status_code == 429:
                logger.warning("Search Console report: URL Inspection quota reached after "
                               "%d URLs; the rest wait for the next run", len(out))
                return out, f"URL Inspection quota reached after {len(out)} URLs"
            if resp.status_code != 200:
                row["error"] = f"{resp.status_code}: {_google_error(resp)}"[:200]
            else:
                row.update(parse_inspection(_json(resp)))
        out.append(row)
        if len(out) % PROGRESS_EVERY == 0:
            logger.info("Search Console report: inspected %d of %d URLs (%d errors)",
                        len(out), len(urls), sum(1 for r in out if r["error"]))
        if row["error"]:
            in_a_row += 1
            if in_a_row >= MAX_CONSECUTIVE_ERRORS:
                reason = (f"URL Inspection failed {in_a_row} times in a row "
                          f"(last: {row['error']})")
                logger.warning("Search Console report: %s; stopping", reason)
                return out, reason
        else:
            in_a_row = 0
    return out, None


async def search_analytics(client: httpx.AsyncClient, token: str, prop: str,
                           dimension: str, today: date, hint: str | None = None) -> list[dict]:
    """Top ``TOP_N`` rows by clicks for the last 28 days (to yesterday)."""
    body = {"startDate": (today - timedelta(days=ANALYTICS_DAYS)).isoformat(),
            "endDate": (today - timedelta(days=1)).isoformat(),
            "dimensions": [dimension], "rowLimit": TOP_N, "type": "web"}
    resp = await client.post(ANALYTICS_URL.format(site=quote(prop, safe="")),
                             headers=_auth(token), json=body)
    if resp.status_code in (401, 403):
        raise GscAccessError(f"Search Console refused access ({resp.status_code}: "
                             f"{_google_error(resp)}). {hint or _default_hint(prop)}")
    if resp.status_code != 200:
        raise GscApiError(f"Search Analytics answered {resp.status_code}: "
                          f"{_google_error(resp)}")
    return parse_analytics(_json(resp))


async def _top(client: httpx.AsyncClient, token: str, prop: str, dimension: str,
               today: date, hint: str | None = None) -> list[dict] | None:
    """``search_analytics``, where an outage costs only this list (None), not the run.
    A refused access still stops the run: inspection would be refused too."""
    try:
        return await search_analytics(client, token, prop, dimension, today, hint)
    except GscAccessError:
        raise
    except (GscApiError, httpx.HTTPError) as exc:
        logger.warning("Search Console report: top %ss unavailable (%s)", dimension,
                       str(exc)[:150] if isinstance(exc, GscApiError) else type(exc).__name__)
        return None


# --- runs ------------------------------------------------------------------------------

def run_timeout_seconds() -> float:
    """A run's deadline: ``settings.gsc_run_timeout_seconds`` when set, else derived
    from the budget so a full run fits (about 0.2 s throttle plus Google's answer per
    URL): max(1800, budget * 3 + 600). 5,100 s at the default budget of 1,500."""
    if settings.gsc_run_timeout_seconds:
        return float(settings.gsc_run_timeout_seconds)
    return float(max(1800, settings.gsc_inspect_budget * 3 + 600))


def stale_after() -> timedelta:
    """A ``running`` row older than this is dead: no live run can be, since every run
    ends by its deadline. The deadline plus ``STALE_MARGIN``."""
    return timedelta(seconds=run_timeout_seconds()) + STALE_MARGIN


async def begin_run(db: AsyncSession, *, trigger: str,
                    now: datetime | None = None) -> GscRun | None:
    """Add a ``running`` row unless one is already running (None then). One start at a
    time across workers (transaction-level advisory lock); the caller commits."""
    now = now or datetime.now(timezone.utc)
    await db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _START_LOCK})
    # A running row whose process died never finishes: mark it so it stops blocking.
    await db.execute(update(GscRun).where(
        GscRun.status == "running", GscRun.started_at < now - stale_after(),
    ).values(status="failed", finished_at=now, error="interrupted"))
    busy = (await db.execute(select(GscRun.id).where(GscRun.status == "running")
                             .limit(1))).scalar_one_or_none()
    if busy is not None:
        return None
    run = GscRun(id=uuid.uuid4(), started_at=now, status="running", trigger=trigger,
                 property=settings.gsc_property, counts={})
    db.add(run)
    await db.flush()
    return run


# Stages that talk to the database (before the commit that ends URL collection): a
# deadline there may interrupt a query, so the session is rolled back before saving.
_DB_STAGES = frozenset({"start", "index build", "credential", "URL collection"})


def _n(rows: list | None) -> str:
    return "unavailable" if rows is None else str(len(rows))


def _counts(listed: dict[str, int], rows: list[dict]) -> dict:
    counts = {m: {"listed": listed.get(m, 0), "inspected": 0, "indexed": 0, "errors": 0}
              for m in SITEMAPS}
    for r in rows:
        c = counts.setdefault(r["sitemap"], {"listed": 0, "inspected": 0, "indexed": 0,
                                             "errors": 0})
        if r.get("error"):
            c["errors"] += 1
        else:
            c["inspected"] += 1
            if r.get("verdict") == "PASS":
                c["indexed"] += 1
    return counts


async def execute_run(db: AsyncSession, run: GscRun, *,
                      transport: httpx.AsyncBaseTransport | None = None,
                      sleep: Callable[[float], Awaitable[Any]] = asyncio.sleep,
                      now: datetime | None = None,
                      timeout: float | None = None) -> GscRun:
    """Fill ``run``: inspect the sitemap URLs, pull top queries and pages, save. Never
    raises for a Google, network or key problem: the run ends ``failed`` with a short
    reason instead, or ``partial`` (reason in ``error``) when inspection stopped before
    every chosen URL was tried. Commits once the URL list is read, so no transaction
    sits open through the inspection loop; the caller commits the final writes. A
    complete run then checks whether the tool sitemap steps up
    (``tool_sitemap_growth.maybe_step``).

    Everything before saving runs under one deadline (``timeout``, default
    ``run_timeout_seconds()``). Past it the run ends ``failed`` ("timed out during
    <stage>"), or ``partial`` with the URLs inspected so far. Each stage is logged at
    INFO with counts only, so a slow run shows where it is."""
    from src import tool_sitemap_growth

    now = now or datetime.now(timezone.utc)
    limit = float(timeout if timeout is not None else run_timeout_seconds())
    run_id = run.id
    rows: list[dict] = []
    listed: dict[str, int] = {}
    chosen: list[tuple[str, str]] = []
    stage = "start"
    # The tool sitemap size this run measures: the growth rule only counts runs taken
    # at the size in use (src/tool_sitemap_growth.py). The index is rebuilt here, so the
    # URLs read below (tool_urls, from the same cache) are the ones built at this size.
    tool_size: int | None = None
    reconnect_needed = False
    logger.info("Search Console report %s: started (%s, deadline %.0fs)", run.id,
                run.trigger, limit)
    deadline = asyncio.timeout(limit)
    try:
        async with deadline:
            from src.api.tool_pages_router import index_build
            stage = "index build"
            tool_size = (await index_build(db, fresh=True,
                                           lock_timeout=INDEX_LOCK_TIMEOUT)).size
            logger.info("Search Console report: index built (tool sitemap size %d)",
                        tool_size)
            stage = "credential"
            cred = await load_credential(db)
            hint = cred.access_hint(run.property)
            async with httpx.AsyncClient(timeout=_TIMEOUT, transport=transport,
                                         follow_redirects=False) as client:
                stage = "URL collection"
                urls = await collect_urls(db, client)
                await db.commit()  # the next statement opens a new transaction at the end
                for _, m in urls:
                    listed[m] = listed.get(m, 0) + 1
                chosen, run.sampled = choose_urls(urls, settings.gsc_inspect_budget,
                                                  week_seed(now))
                logger.info("Search Console report: URLs collected %d (tools %d, pages "
                            "%d); inspecting %d", len(urls), listed.get(TOOLS, 0),
                            listed.get(PAGES, 0), len(chosen))
                stage = "token"
                try:
                    token = await token_for(client, cred)
                except GscReconnectError:
                    # The connected account was revoked or expired: note it for the tile
                    # and, when the service account key is set, run on that instead.
                    reconnect_needed = True
                    if not enabled():
                        raise
                    logger.warning("Search Console report: Google refused the connected "
                                   "account's token (invalid_grant); using the service "
                                   "account for this run.")
                    cred = parse_service_account(settings.gsc_service_account_json)
                    hint = cred.access_hint(run.property)
                    token = await token_for(client, cred)
                logger.info("Search Console report: token ok (%s)",
                            "connected account" if isinstance(cred, GoogleAccount)
                            else "service account")
                stage = "top queries"
                run.top_queries = await _top(client, token, run.property, "query",
                                             now.date(), hint)
                stage = "top pages"
                run.top_pages = await _top(client, token, run.property, "page",
                                           now.date(), hint)
                logger.info("Search Console report: top queries done (%s queries, %s "
                            "pages)", _n(run.top_queries), _n(run.top_pages))
                stage = "inspection"
                _, stopped = await inspect_urls(client, token, run.property, chosen,
                                                Throttle(sleep=sleep), out=rows, hint=hint)
        if stopped is None and len(rows) < len(chosen):
            stopped = f"stopped after {len(rows)} of {len(chosen)} URLs"
        if stopped is not None:
            run.status, run.error = "partial", stopped[:300]
        else:
            run.status = "ok"
    except TimeoutError:
        if not deadline.expired():  # not the run's deadline: as any unexpected error
            status, error = "failed", "unexpected: TimeoutError"
        # Past URL collection with URLs inspected: keep them, as a quota stop does.
        elif rows:
            status = "partial"
            error = f"timed out during {stage} after {len(rows)} of {len(chosen)} URLs"
        else:
            status, error = "failed", f"timed out during {stage}"
        if stage in _DB_STAGES:
            # The deadline may have cut a query short: the transaction can't be trusted.
            # Nothing of the run's own was written yet; reload it as committed.
            await db.rollback()
            await db.refresh(run)
        run.status, run.error = status, error
        logger.warning("Search Console report %s %s: %s (deadline %.0fs)", run_id, status,
                       error, limit)
    except GscReconnectError as exc:
        run.status, run.error = "failed", str(exc)[:300]
        logger.warning("Search Console report failed: Google refused the connected "
                       "account's token (invalid_grant)")
    except (GscConfigError, GscApiError) as exc:
        run.status, run.error = "failed", str(exc)[:300]
        logger.warning("Search Console report failed: %s", run.error)
    except httpx.HTTPError as exc:
        run.status, run.error = "failed", f"network: {type(exc).__name__}"
        logger.warning("Search Console report failed: %s", run.error)
    except Exception as exc:  # noqa: BLE001 - never let one run take the loop down
        # Type name only: a traceback's locals could hold the token or the assertion.
        run.status, run.error = "failed", f"unexpected: {type(exc).__name__}"
        logger.warning("Search Console report failed: %s", run.error)
    logger.info("Search Console report: saving (%s, %d URL results)", run.status, len(rows))
    if reconnect_needed:
        await _note_reconnect_needed(db)
    for r in rows:
        db.add(GscUrlResult(run_id=run.id, url=r["url"][:2048], sitemap=r["sitemap"],
                            verdict=r.get("verdict"), coverage_state=r.get("coverage_state"),
                            indexing_state=r.get("indexing_state"),
                            robots_txt_state=r.get("robots_txt_state"),
                            page_fetch_state=r.get("page_fetch_state"),
                            last_crawl_time=r.get("last_crawl_time"), error=r.get("error")))
    run.counts = {**_counts(listed, rows), tool_sitemap_growth.SIZE_KEY: tool_size,
                  tool_sitemap_growth.SELECTION_KEY: tool_sitemap_growth.SELECTION_VERSION}
    run.finished_at = datetime.now(timezone.utc)
    await db.flush()
    if run.status == "ok":  # complete runs only: a partial run never steps
        try:
            async with db.begin_nested():  # a failed step can't spoil the run's commit
                await tool_sitemap_growth.maybe_step(db, now)
        except Exception as exc:  # noqa: BLE001 - the report stands without a step
            logger.warning("Tool sitemap growth check failed: %s", type(exc).__name__)
    if run.status in ("ok", "partial"):
        c = run.counts
        logger.info("Search Console report%s: tools %d/%d indexed, pages %d/%d indexed%s",
                    " (partial)" if run.status == "partial" else "",
                    c[TOOLS]["indexed"], c[TOOLS]["inspected"], c[PAGES]["indexed"],
                    c[PAGES]["inspected"], " (sampled)" if run.sampled else "")
    return run


async def run_report(db: AsyncSession, *, trigger: str = "scheduled", **kw: Any) -> dict:
    """Begin and finish one run in this session (the scheduler's path); commits."""
    if not await is_enabled(db):
        return {"status": "not_configured"}
    run = await begin_run(db, trigger=trigger)
    if run is None:
        return {"status": "busy"}
    run_id = run.id  # for the handlers below: no attribute reads on an expired object
    await db.commit()
    try:
        await execute_run(db, run, **kw)
        await db.commit()
    except asyncio.CancelledError:
        # Cancelled (shutdown, or the task was killed): end the row instead of leaving
        # it "running" with no trace, then let the cancellation go on.
        logger.warning("Search Console report %s: interrupted (cancelled)", run_id)
        await _end_in_session(db, run, run_id, "interrupted")
        raise
    except Exception as exc:  # noqa: BLE001 - type name only, as in execute_run
        logger.warning("Search Console report %s failed while saving: %s", run_id,
                       type(exc).__name__)
        await _end_in_session(db, run, run_id, f"unexpected: {type(exc).__name__}")
        raise
    return {"status": run.status, "run_id": str(run_id), "error": run.error}


async def _end_in_session(db: AsyncSession, run: GscRun, run_id: uuid.UUID,
                          reason: str) -> None:
    """Best effort: mark the run failed unless it already ended. Rolls the session back
    first (a cancel or error may have cut a query short), then writes in this session;
    failing that, in a fresh one (``end_run``). Never raises; a row neither can write
    is cleared by ``stale_after`` on the next start."""
    try:
        await db.rollback()
        await db.refresh(run)
        if run.status == "running":
            run.status, run.error = "failed", reason[:300]
            run.finished_at = datetime.now(timezone.utc)
        await db.commit()
    except Exception as exc:  # noqa: BLE001
        logger.warning("Search Console report %s: could not mark it ended in its session "
                       "(%s); trying a fresh one", run_id, type(exc).__name__)
        await end_run(run_id, reason)


async def end_run(run_id: uuid.UUID, reason: str) -> bool:
    """Best effort, in a fresh session: mark the run failed with ``reason`` if it is
    still ``running``. True when a row changed. Never raises."""
    from src.database import async_session

    try:
        async with async_session() as db:
            res = await db.execute(update(GscRun).where(
                GscRun.id == run_id, GscRun.status == "running",
            ).values(status="failed", error=reason[:300],
                     finished_at=datetime.now(timezone.utc)))
            await db.commit()
            return bool(res.rowcount)
    except Exception as exc:  # noqa: BLE001
        logger.warning("Search Console report %s: could not mark it ended (%s)", run_id,
                       type(exc).__name__)
        return False


async def finish_in_background(run_id: uuid.UUID) -> None:
    """The admin Refresh path: the row was committed by the request; fill it here. However
    the task ends (an error, a cancellation), the row does not stay ``running``."""
    from src.database import async_session

    try:
        async with async_session() as db:
            run = await db.get(GscRun, run_id)
            if run is None:
                return
            await execute_run(db, run)
            await db.commit()
    except asyncio.CancelledError:
        logger.warning("Search Console report %s: interrupted (cancelled)", run_id)
        await end_run(run_id, "interrupted")
        raise
    except Exception as exc:  # noqa: BLE001 - type name only, as in execute_run
        logger.warning("Search Console report (refresh) failed: %s", type(exc).__name__)
        await end_run(run_id, f"unexpected: {type(exc).__name__}")


async def is_due(db: AsyncSession, now: datetime) -> bool:
    """Weekly: no complete (``ok``) run in the last 7 days and no run at all in the last
    day. A failed or partial run doesn't count as the week's run: it is retried the
    next day (the quota resets daily), not every tick."""
    last_ok = (await db.execute(select(GscRun.started_at).where(GscRun.status == "ok")
                                .order_by(GscRun.started_at.desc()).limit(1))).scalar()
    last_any = (await db.execute(select(GscRun.started_at)
                                 .order_by(GscRun.started_at.desc()).limit(1))).scalar()
    if last_ok is not None and last_ok > now - WEEKLY:
        return False
    return last_any is None or last_any <= now - timedelta(days=1)


async def complete_run_today(db: AsyncSession, now: datetime | None = None) -> bool:
    """A complete run already started today (UTC): another would spend the day's
    2,000-inspection quota twice."""
    now = now or datetime.now(timezone.utc)
    day = now.astimezone(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    return (await db.execute(select(GscRun.id).where(
        GscRun.status == "ok", GscRun.started_at >= day).limit(1))).scalar() is not None


async def weekly_loop(tick: int = LOOP_TICK_SECONDS,
                      startup_delay: int = LOOP_STARTUP_DELAY_SECONDS) -> None:
    """The scheduler's loop (lock holder only). Skips everything while no Google account
    is connected and the service account key is unset."""
    from src.database import async_session

    logger.info("Search Console report loop started (service account set=%s)", enabled())
    await asyncio.sleep(startup_delay)
    while True:
        try:
            async with async_session() as db:
                if await is_enabled(db) and await is_due(db, datetime.now(timezone.utc)):
                    await run_report(db, trigger="scheduled")
        except asyncio.CancelledError:
            task = asyncio.current_task()
            if task is None or task.cancelling():
                raise  # the loop itself is being cancelled (shutdown)
            # A stray CancelledError from inside a run, not a cancel of this loop: an
            # ordinary failed tick (the run already marked its row).
            logger.warning("Search Console report tick failed: CancelledError")
        except Exception as exc:  # noqa: BLE001 - type name only, as in execute_run
            logger.warning("Search Console report tick failed: %s", type(exc).__name__)
        await asyncio.sleep(tick)


# --- reading ---------------------------------------------------------------------------

def tool_indexed_ratio(run: GscRun) -> float | None:
    """Share of the inspected tool-sitemap URLs that Google has indexed in ``run`` (an
    estimate when the run was sampled); None when none were inspected or the run is not
    complete (a partial run's share depends on where it stopped)."""
    if run.status != "ok":
        return None
    c = (run.counts or {}).get(TOOLS) or {}
    inspected = int(c.get("inspected") or 0)
    return (int(c.get("indexed") or 0) / inspected) if inspected else None


async def recent_tool_indexed_ratios(db: AsyncSession, n: int = 2) -> list[float | None]:
    """``tool_indexed_ratio`` for the last ``n`` complete runs, newest first (partial and
    failed runs are left out)."""
    runs = (await db.execute(select(GscRun).where(GscRun.status == "ok")
                             .order_by(GscRun.started_at.desc()).limit(n))).scalars().all()
    return [tool_indexed_ratio(r) for r in runs]


async def _results(db: AsyncSession, run_id: uuid.UUID) -> list[GscUrlResult]:
    return list((await db.execute(select(GscUrlResult).where(
        GscUrlResult.run_id == run_id))).scalars().all())


def _sitemaps(run: GscRun, rows: list[GscUrlResult]) -> dict:
    """Counts per sitemap, plus why the URLs not indexed aren't (most common first)."""
    reasons: dict[str, dict[str, int]] = {m: {} for m in SITEMAPS}
    for r in rows:
        if r.verdict == "PASS":
            continue
        why = "Inspection failed" if r.error else (r.coverage_state or r.verdict or "Unknown")
        bucket = reasons.setdefault(r.sitemap, {})
        bucket[why] = bucket.get(why, 0) + 1
    counts = run.counts or {}
    return {m: {**{k: int((counts.get(m) or {}).get(k) or 0) for k in
                   ("listed", "inspected", "indexed", "errors")},
                "not_indexed": dict(sorted(reasons.get(m, {}).items(), key=lambda kv: -kv[1]))}
            for m in SITEMAPS}


async def connection_status(db: AsyncSession) -> dict:
    """The Google account connection for the tile. Never a token."""
    from src.ad_platform_connections import encryption_ready

    conn = await connection(db)
    connected = _usable(conn)
    return {
        "connected": connected,
        "account_email": conn.account_name if connected else None,
        "connected_at": conn.connected_at if connected else None,
        "last_error": conn.last_error if conn is not None else None,
        "service_account": enabled(),
        "oauth_client_configured": oauth_client_ready(),
        # Connect works only with the Search Console OAuth client and the encryption key.
        "can_connect": oauth_client_ready() and encryption_ready(),
    }


async def report(db: AsyncSession) -> dict:
    """What the admin dashboard tile shows. ``last_run`` is the latest complete run; a
    newer run that was cut short is ``partial_run``, shown apart and never as current.
    ``tool_sitemap``: pages listed, the next step and the last step's date."""
    from src import tool_sitemap_growth
    from src.api.tool_pages_router import index_stats, indexed_pages

    out: dict = {"enabled": await is_enabled(db), "property": settings.gsc_property,
                 "budget": settings.gsc_inspect_budget, "running": False,
                 "last_run": None, "partial_run": None, "last_failure": None,
                 "connection": await connection_status(db)}
    listed = len(await indexed_pages(db))
    out["tool_sitemap"] = {**await tool_sitemap_growth.summary(db), "listed": listed,
                           **index_stats()}
    runs = (await db.execute(select(GscRun).order_by(GscRun.started_at.desc())
                             .limit(20))).scalars().all()
    out["running"] = any(r.status == "running" and r.started_at
                         > datetime.now(timezone.utc) - stale_after() for r in runs)
    ok = [r for r in runs if r.status == "ok"]
    failed = next((r for r in runs if r.status == "failed"), None)
    if failed is not None and (not ok or failed.started_at > ok[0].started_at):
        out["last_failure"] = {"at": failed.started_at, "error": failed.error}
    partial = next((r for r in runs if r.status == "partial"), None)
    if partial is not None and (not ok or partial.started_at > ok[0].started_at):
        out["partial_run"] = {
            "id": partial.id, "started_at": partial.started_at,
            "finished_at": partial.finished_at, "reason": partial.error,
            "sampled": bool(partial.sampled),
            "sitemaps": _sitemaps(partial, await _results(db, partial.id)),
        }
    if not ok:
        return out
    last = ok[0]
    rows = await _results(db, last.id)
    dropped: list[dict] = []
    if len(ok) > 1:
        before = {r.url for r in await _results(db, ok[1].id) if r.verdict == "PASS"}
        dropped = [{"url": r.url, "sitemap": r.sitemap,
                    "coverage_state": r.coverage_state or r.error}
                   for r in rows if r.url in before and r.verdict != "PASS"]
    out["last_run"] = {
        "id": last.id, "started_at": last.started_at, "finished_at": last.finished_at,
        "trigger": last.trigger, "sampled": bool(last.sampled),
        "sitemaps": _sitemaps(last, rows),
        "tool_indexed_ratio": tool_indexed_ratio(last),
        "top_queries": last.top_queries or [],
        "top_pages": last.top_pages or [],
        "dropped": sorted(dropped, key=lambda d: d["url"])[:100],
        "previous_run_at": ok[1].started_at if len(ok) > 1 else None,
    }
    return out
