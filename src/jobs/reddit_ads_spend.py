"""Reddit ad spend, pulled from the Reddit Ads API into ``ad_spend`` by the scheduler.

Runs on every main scheduler tick (6 hours) and re-reads the last 7 UTC days (today
so far included), so Reddit's late adjustments land and nothing is double counted:
each (day, campaign, ad) replaces the stored row, the same upsert as the CSV import
and the Google ingest (``src/api/ad_spend_router._save_rows``).

Credentials, first match wins (``load_creds``):
  1. the connection made on /admin-dashboard ("Connect Reddit Ads",
     src/api/ad_platform_router.py), kept encrypted in ad_platform_connections;
  2. the older env settings REDDIT_ADS_CLIENT_ID, REDDIT_ADS_CLIENT_SECRET,
     REDDIT_ADS_REFRESH_TOKEN and REDDIT_ADS_ACCOUNT_ID, all four set.
With neither, the job is a no-op.

Reddit Ads API v3, as its OpenAPI spec (https://ads-api.reddit.com/api/v3/openapi.json)
and quick-start guide (https://ads-api.reddit.com/docs/v3/guides/quick-start/authenticate)
describe it:
  * token: POST https://www.reddit.com/api/v1/access_token, HTTP Basic client id and
    secret, ``grant_type=refresh_token``; the response may carry a new refresh token.
  * report: POST /api/v3/ad_accounts/{id}/reports with
    ``{"data": {"starts_at", "ends_at" (YYYY-MM-DDTHH:00:00Z), "fields", "breakdowns"}}``;
    rows are in ``data.metrics``, more pages at ``pagination.next_url``. Times are UTC
    unless ``time_zone_id`` says otherwise. SPEND is micro-currency (divide by 1e6).
  * the report carries IDs only, so the names come from GET /ads and /campaigns.

Each run is an exact replace of its window: earlier API rows from the window's first
day on are deleted before the upsert, and so are hand-entered or CSV Reddit rows for
any (day, campaign) the API reports (``replace_window``).

Which ad tag a row is stored under: the ``utm_content`` on the ad's own link
(``click_url`` or ``click_url_query_parameters``) when it has one, else the ad name.
The campaign likewise: the link's ``utm_campaign``, else the campaign name. Network or
API errors are logged (counts and status codes only, never a token) and recorded as a
failed sync; they never raise into the scheduler.
"""
from __future__ import annotations

import hashlib
import logging
import re
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from decimal import ROUND_HALF_UP, Decimal
from urllib.parse import parse_qs, quote, urlsplit

import httpx

logger = logging.getLogger(__name__)

TOKEN_URL = "https://www.reddit.com/api/v1/access_token"
AUTHORIZE_URL = "https://www.reddit.com/api/v1/authorize"
REVOKE_URL = "https://www.reddit.com/api/v1/revoke_token"
# Ads API scopes (https://ads-api.reddit.com/api/v3/openapi.json, securitySchemes):
# adsread reads reports, accounts, ads, campaigns and ad groups; adsedit is what
# PATCH /campaigns/{id} and /ad_groups/{id} need (budget, spend cap, pause, resume).
READ_SCOPE = "adsread"
EDIT_SCOPE = "adsedit"
# What the consent asks for. A connection made when this was "adsread" alone keeps
# syncing; the dashboard asks the admin to reconnect before any edit.
SCOPE = f"{READ_SCOPE} {EDIT_SCOPE}"
# Every request this module makes goes to one of these hosts, over https.
ALLOWED_HOSTS = frozenset({"www.reddit.com", "ads-api.reddit.com"})
API_BASE = "https://ads-api.reddit.com/api/v3"
# Reddit asks API clients for a descriptive User-Agent.
USER_AGENT = "server:agentavow-ad-spend:v1"
LOOKBACK_DAYS = 7
_MAX_PAGES = 50
_PAGE_SIZE = 1000
_TIMEOUT = 30.0
# A rotated refresh token is kept in Redis (no TTL) under this prefix plus a short hash
# of the REDDIT_ADS_REFRESH_TOKEN it descends from, so setting a new token in the env
# (after re-authorizing) starts clean instead of reusing a dead rotated one.
ROTATED_TOKEN_KEY = "ag:ad_spend:reddit:refresh_token"
_ACCOUNT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
SYNC_ACTION = "admin.ad_spend.sync"
SOURCE = "reddit_ads"  # ad_spend.source for these rows (the column is 16 characters)


class RedditAdsError(Exception):
    """A Reddit API call failed. The message holds no token or response body."""


@dataclass
class Creds:
    """What one sync needs. ``source`` is "db" (the dashboard connection) or "env".
    ``rotated`` is set when Reddit hands back a new refresh token during the run."""

    client_id: str
    client_secret: str
    refresh_token: str
    account_id: str
    source: str
    rotated: str | None = None
    # Dashboard connection only: the row has no account name yet, so the sync looks
    # it up (``account_name`` holds what Reddit answered) and keeps it on the row.
    needs_name: bool = False
    account_name: str | None = None
    # The scopes Reddit reported with the last token refresh, when it reported any.
    scope: str | None = None

    def __repr__(self) -> str:  # never print a credential by accident
        return f"Creds(source={self.source!r}, account_id={self.account_id!r})"


def configured() -> bool:
    """True when the four env settings are set (the fallback credentials)."""
    from src.config import settings

    return all((settings.reddit_ads_client_id, settings.reddit_ads_client_secret,
                settings.reddit_ads_refresh_token, settings.reddit_ads_account_id))


def env_creds() -> Creds | None:
    from src.config import settings

    if not configured():
        return None
    return Creds(settings.reddit_ads_client_id, settings.reddit_ads_client_secret,
                 settings.reddit_ads_refresh_token, settings.reddit_ads_account_id, "env")


async def db_creds(db) -> Creds | None:
    """The dashboard connection's credentials, when it is fully connected (an account
    chosen). A value that does not decrypt is recorded on the row and treated as no
    connection, so the env fallback still runs."""
    from src.ad_platform_connections import REDDIT, ConnectionCryptoError, get_connection
    from src.ad_platform_connections import unseal as _unseal

    try:
        conn = await get_connection(db, REDDIT)
    except Exception:
        logger.warning("Could not read the Reddit Ads connection row.")
        return None
    if conn is None or conn.status != "connected":
        return None
    try:
        creds = Creds(_unseal(conn.client_id_enc), _unseal(conn.client_secret_enc),
                      _unseal(conn.refresh_token_enc), _unseal(conn.account_id_enc), "db")
    except ConnectionCryptoError as exc:
        logger.warning("Reddit Ads connection could not be decrypted: %s", exc)
        conn.last_error = "stored credentials do not decrypt; connect again"
        return None
    if not all((creds.client_id, creds.client_secret, creds.refresh_token,
                creds.account_id)):
        return None
    creds.needs_name = not (conn.account_name or "").strip()
    return creds


async def load_creds(db) -> Creds | None:
    """The dashboard connection first, then the env settings."""
    return await db_creds(db) or env_creds()


def checked_url(url: str) -> str:
    """``url`` when it is https on a Reddit host this module may call; else an error.
    All URLs here are built from constants, so this is a guard, not a filter."""
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in ALLOWED_HOSTS or parts.port:
        raise RedditAdsError("refused a URL outside the Reddit API hosts")
    return url


async def exchange_code(client: httpx.AsyncClient, client_id: str, client_secret: str,
                        code: str, redirect_uri: str) -> dict:
    """Trade the consent's ``code`` for tokens (HTTP Basic app id / secret). Returns
    the token JSON; raises RedditAdsError (status code only) on any failure."""
    resp = await client.post(
        checked_url(TOKEN_URL), auth=(client_id, client_secret),
        data={"grant_type": "authorization_code", "code": code,
              "redirect_uri": redirect_uri},
        headers={"User-Agent": USER_AGENT})
    if resp.status_code != 200:
        raise RedditAdsError(f"code exchange answered HTTP {resp.status_code}")
    try:
        body = resp.json()
    except ValueError as exc:
        raise RedditAdsError("code exchange answered something other than JSON") from exc
    if not isinstance(body, dict) or body.get("error"):
        raise RedditAdsError("code exchange was refused")
    return body


async def list_ad_accounts(client: httpx.AsyncClient, token: str) -> list[dict]:
    """``[{"id", "name"}]`` for every ad account in the consenting user's businesses
    (GET /me/businesses, then /businesses/{id}/ad_accounts)."""
    out: list[dict] = []
    seen: set[str] = set()
    for biz in await _paged(client, "GET", f"{API_BASE}/me/businesses", token, None,
                            ("data",)):
        biz_id = str(biz.get("id") or "")
        if not _ACCOUNT_ID_RE.match(biz_id):
            continue
        url = f"{API_BASE}/businesses/{quote(biz_id, safe='')}/ad_accounts"
        for acct in await _paged(client, "GET", url, token, None, ("data",)):
            acct_id = str(acct.get("id") or "")
            if _ACCOUNT_ID_RE.match(acct_id) and acct_id not in seen:
                seen.add(acct_id)
                out.append({"id": acct_id, "name": str(acct.get("name") or "")[:200]})
    return out


async def fetch_account_name(client: httpx.AsyncClient, token: str,
                             account_id: str) -> str:
    """The ad account's name (GET /ad_accounts/{id}); empty when the id is not valid,
    Reddit answers no name, or the call fails. Never raises."""
    if not _ACCOUNT_ID_RE.match(account_id or ""):
        return ""
    url = f"{API_BASE}/ad_accounts/{quote(account_id, safe='')}"
    try:
        resp = await client.get(checked_url(url), headers={
            "Authorization": f"Bearer {token}", "User-Agent": USER_AGENT})
        if resp.status_code != 200:
            logger.info("Reddit Ads: reading the ad account name answered HTTP %d.",
                        resp.status_code)
            return ""
        payload = resp.json()
    except (httpx.HTTPError, RedditAdsError, ValueError) as exc:
        logger.info("Reddit Ads: could not read the ad account name (%s).",
                    type(exc).__name__)
        return ""
    data = payload.get("data") if isinstance(payload, dict) else None
    name = data.get("name") if isinstance(data, dict) else None
    return name.strip()[:200] if isinstance(name, str) else ""


async def can_read_account(client: httpx.AsyncClient, token: str, account_id: str) -> bool:
    """True only when GET /ad_accounts/{id} with ``token`` answers 200 for that same
    account id. Fails closed: any error, other status or other id is False."""
    if not token or not _ACCOUNT_ID_RE.match(account_id or ""):
        return False
    url = f"{API_BASE}/ad_accounts/{quote(account_id, safe='')}"
    try:
        resp = await client.get(checked_url(url), headers={
            "Authorization": f"Bearer {token}", "User-Agent": USER_AGENT})
        if resp.status_code != 200:
            logger.info("Reddit Ads: reading the ad account answered HTTP %d.",
                        resp.status_code)
            return False
        payload = resp.json()
    except (httpx.HTTPError, RedditAdsError, ValueError) as exc:
        logger.info("Reddit Ads: could not read the ad account (%s).", type(exc).__name__)
        return False
    data = payload.get("data") if isinstance(payload, dict) else None
    return isinstance(data, dict) and str(data.get("id") or "") == account_id


def normalize_scope(value: object) -> str:
    """Reddit's ``scope`` (space or comma separated) as a sorted, space separated set
    of the scope names, cut to 200 characters (the column's width)."""
    if not isinstance(value, str):
        return ""
    names = sorted({p for p in re.split(r"[\s,]+", value)
                    if re.fullmatch(r"[a-z_]{1,40}", p)})
    return " ".join(names)[:200]


def can_edit(scope: str | None) -> bool:
    """True when ``scope`` (as stored on the connection) includes adsedit."""
    return EDIT_SCOPE in (scope or "").split()


def valid_account_id(value: str) -> bool:
    return bool(_ACCOUNT_ID_RE.match(value or ""))


async def revoke(client: httpx.AsyncClient, client_id: str, client_secret: str,
                 refresh_token: str) -> bool:
    """Ask Reddit to revoke a refresh token. Best effort: False on any failure."""
    try:
        resp = await client.post(
            checked_url(REVOKE_URL), auth=(client_id, client_secret),
            data={"token": refresh_token, "token_type_hint": "refresh_token"},
            headers={"User-Agent": USER_AGENT})
    except httpx.HTTPError:
        return False
    return resp.status_code in (200, 204)


def micros_to_usd(value: object) -> Decimal:
    """Reddit micro-currency (an integer, 1,000,000 per dollar) to dollars, rounded to
    the cent. None / missing is zero; a negative or unreadable value is a ValueError."""
    if value is None or value == "":
        return Decimal(0)
    if isinstance(value, bool):
        raise ValueError("spend is not a number")
    try:
        micros = Decimal(str(value))
    except ArithmeticError as exc:
        raise ValueError("spend is not a number") from exc
    if not micros.is_finite() or micros < 0:
        raise ValueError("spend is not a non-negative number")
    return (micros / Decimal(1_000_000)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def _count(value: object) -> int:
    try:
        n = int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return 0
    return max(n, 0)


def link_utm(ad: dict) -> dict[str, str]:
    """utm_* tags on an ad's link: ``click_url``'s query, then the
    ``click_url_query_parameters`` Reddit appends to it (those win)."""
    tags: dict[str, str] = {}
    url = ad.get("click_url")
    if isinstance(url, str):
        for k, v in parse_qs(urlsplit(url).query).items():
            if k.startswith("utm_") and v and v[0].strip():
                tags[k] = v[0].strip()
    for p in ad.get("click_url_query_parameters") or []:
        if isinstance(p, dict) and str(p.get("name", "")).startswith("utm_"):
            v = str(p.get("value") or "").strip()
            # A macro such as {{AD_ID}} is filled in by Reddit, not a tag of ours.
            if v and "{{" not in v:
                tags[str(p["name"])] = v
    return tags


def report_rows(metrics: list[dict], ads: dict[str, dict],
                campaigns: dict[str, dict]) -> tuple[list[dict], int]:
    """Report rows (``data.metrics``, broken down by AD_ID, CAMPAIGN_ID and DATE) to
    ad_spend upsert rows, summed per (day, campaign, ad tag) in micros before the one
    conversion to dollars. Returns ``(rows, skipped)``; a row without a readable date
    or spend is skipped."""
    from src.api.ad_spend_router import _COUNT_MAX, _clean_tag, ad_tag_for

    totals: dict[tuple[date, str, str], dict] = {}
    skipped = 0
    for m in metrics:
        if not isinstance(m, dict):
            skipped += 1
            continue
        try:
            day = date.fromisoformat(str(m.get("date") or "")[:10])
            spend_micros = Decimal(str(m.get("spend") or 0))
            micros_to_usd(spend_micros)  # validates
        except (ValueError, ArithmeticError):
            skipped += 1
            continue
        ad = ads.get(str(m.get("ad_id") or ""), {})
        camp_id = str(m.get("campaign_id") or ad.get("campaign_id") or "")
        camp = campaigns.get(camp_id, {})
        utm = link_utm(ad)
        campaign = _clean_tag(utm.get("utm_campaign") or camp.get("name") or camp_id)
        if not campaign:
            skipped += 1
            continue
        tag = (_clean_tag(utm["utm_content"]) if utm.get("utm_content")
               else ad_tag_for("reddit", ad.get("name") or m.get("ad_id") or ""))
        acc = totals.setdefault((day, campaign, tag), {
            "day": day, "utm_campaign": campaign, "utm_content": tag,
            "utm_source": "reddit", "micros": Decimal(0), "impressions": 0, "clicks": 0,
            "source": SOURCE,
        })
        acc["micros"] += spend_micros
        acc["impressions"] += _count(m.get("impressions"))
        acc["clicks"] += _count(m.get("clicks"))
    rows = []
    for acc in totals.values():
        micros = acc.pop("micros")
        acc["spend_usd"] = micros_to_usd(micros)
        acc["impressions"] = min(acc["impressions"], _COUNT_MAX)
        acc["clicks"] = min(acc["clicks"], _COUNT_MAX)
        rows.append(acc)
    return rows, skipped


def report_window(now: datetime) -> tuple[str, str]:
    """``(starts_at, ends_at)``: 00:00 UTC ``LOOKBACK_DAYS`` days ago to the current
    hour, in the hour-aligned form the report endpoint requires."""
    now = now.astimezone(timezone.utc)
    start = datetime.combine(now.date() - timedelta(days=LOOKBACK_DAYS),
                             datetime.min.time(), tzinfo=timezone.utc)
    end = now.replace(minute=0, second=0, microsecond=0)
    if end <= start:
        end = start + timedelta(hours=1)
    fmt = "%Y-%m-%dT%H:00:00Z"
    return start.strftime(fmt), end.strftime(fmt)


def rotated_token_key(settings_token: str) -> str:
    """The Redis key for a token rotated from ``settings_token`` (a short hash of it,
    never the token itself)."""
    digest = hashlib.sha256(settings_token.encode("utf-8")).hexdigest()[:12]
    return f"{ROTATED_TOKEN_KEY}:{digest}"


async def _stored_refresh_token(key: str) -> str | None:
    try:
        from src.redis_client import get_redis

        value = await get_redis().get(key)
    except Exception:
        return None
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    return value or None


async def _keep_rotated_token(key: str, token: str) -> None:
    try:
        from src.redis_client import get_redis

        await get_redis().set(key, token)
        logger.info("Reddit Ads returned a new refresh token; kept it for the next sync.")
    except Exception:
        logger.warning("Reddit Ads returned a new refresh token but it could not be kept; "
                       "if syncs start failing with 400/401, connect Reddit Ads "
                       "again on /admin-dashboard.")


async def _drop_stored_token(key: str) -> None:
    try:
        from src.redis_client import get_redis

        await get_redis().delete(key)
    except Exception:
        pass


async def _refresh(client: httpx.AsyncClient, refresh: str, creds: Creds) -> httpx.Response:
    return await client.post(
        checked_url(TOKEN_URL),
        auth=(creds.client_id, creds.client_secret),
        data={"grant_type": "refresh_token", "refresh_token": refresh},
        headers={"User-Agent": USER_AGENT},
    )


async def access_token(client: httpx.AsyncClient, creds: Creds | None = None) -> str:
    """A fresh access token.

    Env credentials: uses a token Reddit rotated earlier (kept in Redis) when there is
    one; if Reddit refuses that one (400/401), forgets it and tries the settings token.
    Dashboard credentials: a rotated token is put on ``creds.rotated`` and the caller
    stores it, encrypted, on the connection row."""
    creds = creds or env_creds()
    if creds is None:
        raise RedditAdsError("Reddit Ads is not connected")
    if creds.source == "db":
        refresh = creds.refresh_token
        resp = await _refresh(client, refresh, creds)
        key = None
    else:
        key = rotated_token_key(creds.refresh_token)
        stored = await _stored_refresh_token(key)
        refresh = stored or creds.refresh_token
        resp = await _refresh(client, refresh, creds)
        if stored and resp.status_code in (400, 401):
            logger.warning("Reddit Ads refused the kept refresh token (HTTP %d); dropped "
                           "it and trying REDDIT_ADS_REFRESH_TOKEN.", resp.status_code)
            await _drop_stored_token(key)
            refresh = creds.refresh_token
            resp = await _refresh(client, refresh, creds)
    if resp.status_code != 200:
        raise RedditAdsError(f"token refresh answered HTTP {resp.status_code}")
    try:
        body = resp.json()
    except ValueError as exc:
        raise RedditAdsError("token refresh answered something other than JSON") from exc
    token = body.get("access_token") if isinstance(body, dict) else None
    if not isinstance(token, str) or not token:
        raise RedditAdsError("token refresh answered no access token")
    granted = body.get("scope")
    if isinstance(granted, str) and granted.strip():
        creds.scope = normalize_scope(granted)
    new_refresh = body.get("refresh_token")
    if isinstance(new_refresh, str) and new_refresh and new_refresh != refresh:
        if key is None:
            creds.rotated = new_refresh
        else:
            await _keep_rotated_token(key, new_refresh)
    return token


def _check_next_url(url: object) -> str | None:
    """The next page's URL, followed only when it stays on the Ads API host (the
    bearer token goes with it)."""
    if not isinstance(url, str) or not url:
        return None
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.netloc != "ads-api.reddit.com":
        raise RedditAdsError("next page URL left the Ads API host")
    return url


async def _paged(client: httpx.AsyncClient, method: str, url: str, token: str,
                 body: dict | None, field: tuple[str, ...]) -> list[dict]:
    out: list[dict] = []
    headers = {"Authorization": f"Bearer {token}", "User-Agent": USER_AGENT}
    next_url: str | None = url
    params: dict | None = {"page.size": _PAGE_SIZE}
    for _ in range(_MAX_PAGES):
        if next_url is None:
            break
        resp = await client.request(method, checked_url(next_url), headers=headers,
                                    json=body, params=params)
        if resp.status_code != 200:
            raise RedditAdsError(f"{urlsplit(url).path} answered HTTP {resp.status_code}")
        try:
            payload = resp.json()
        except ValueError as exc:
            raise RedditAdsError(f"{urlsplit(url).path} answered non-JSON") from exc
        items: object = payload
        for key in field:
            items = items.get(key) if isinstance(items, dict) else None
        out.extend(i for i in (items or []) if isinstance(i, dict))
        pagination = payload.get("pagination") if isinstance(payload, dict) else None
        next_url = _check_next_url((pagination or {}).get("next_url"))
        params = None  # next_url is followed as given
    return out


def window_start(now: datetime) -> date:
    """The first UTC day the report covers (see ``report_window``)."""
    return now.astimezone(timezone.utc).date() - timedelta(days=LOOKBACK_DAYS)


async def replace_window(db, rows: list[dict], start: date) -> tuple[int, int]:
    """Clear what this sync replaces, before its upsert. Returns ``(stale, by_hand)``:
      * every earlier API row (source reddit_ads) from ``start`` on, so an ad renamed
        or removed since the last run leaves no stale row: each run is an exact
        replace of its window;
      * Reddit rows entered by hand or pasted from a CSV (source manual / csv) for a
        (day, campaign) the API now reports, so the same spend is not counted twice
        under two ad tags."""
    from sqlalchemy import delete, func, tuple_

    from src.models import AdSpend

    reddit = func.lower(func.coalesce(AdSpend.utm_source, "")) == "reddit"
    stale = (await db.execute(delete(AdSpend).where(
        AdSpend.source == SOURCE, AdSpend.day >= start, reddit))).rowcount or 0
    pairs = sorted({(r["day"], r["utm_campaign"]) for r in rows})
    by_hand = 0
    if pairs:
        by_hand = (await db.execute(delete(AdSpend).where(
            AdSpend.source.in_(("manual", "csv")), reddit,
            tuple_(AdSpend.day, AdSpend.utm_campaign).in_(pairs)))).rowcount or 0
    return stale, by_hand


async def fetch_rows(client: httpx.AsyncClient, now: datetime,
                     creds: Creds | None = None) -> tuple[list[dict], int]:
    """Read names and the report from Reddit; returns ``report_rows``' result."""
    creds = creds or env_creds()
    if creds is None:
        raise RedditAdsError("Reddit Ads is not connected")
    account = creds.account_id.strip()
    if not _ACCOUNT_ID_RE.match(account):
        raise RedditAdsError("the ad account id is not a valid ad account id")
    token = await access_token(client, creds)
    if creds.needs_name:
        creds.account_name = await fetch_account_name(client, token, account) or None
    base = f"{API_BASE}/ad_accounts/{account}"
    starts_at, ends_at = report_window(now)
    metrics = await _paged(client, "POST", f"{base}/reports", token, {"data": {
        "starts_at": starts_at, "ends_at": ends_at,
        "fields": ["SPEND", "IMPRESSIONS", "CLICKS"],
        "breakdowns": ["AD_ID", "CAMPAIGN_ID", "DATE"],
    }}, ("data", "metrics"))
    if not metrics:
        return [], 0
    ads = {str(a.get("id")): a for a in
           await _paged(client, "GET", f"{base}/ads", token, None, ("data",))}
    campaigns = {str(c.get("id")): c for c in
                 await _paged(client, "GET", f"{base}/campaigns", token, None, ("data",))}
    return report_rows(metrics, ads, campaigns)


async def run_reddit_ads_sync(db, *, transport: httpx.AsyncBaseTransport | None = None,
                              now: datetime | None = None) -> dict:
    """Pull the last 7 days of Reddit spend and upsert it (the caller commits).
    Returns a summary of counts; never raises for a network or API failure."""
    from src.api.ad_spend_router import _save_rows
    from src.audit import log_action

    creds = await load_creds(db)
    if creds is None:
        return {"status": "not_configured"}
    now = now or datetime.now(timezone.utc)
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT, transport=transport,
                                     follow_redirects=False) as client:
            rows, skipped = await fetch_rows(client, now, creds)
    except (httpx.HTTPError, RedditAdsError) as exc:
        reason = str(exc) if isinstance(exc, RedditAdsError) else type(exc).__name__
        logger.warning("Reddit ad spend sync failed: %s", reason)
        await _record_on_connection(db, creds, now, error=reason)
        await log_action(db, action=SYNC_ACTION, resource_type="ad_spend", details={
            "channel": "reddit", "source": SOURCE, "ok": False, "error": reason[:200],
            "credentials_from": creds.source})
        return {"status": "failed", "error": reason, "credentials_from": creds.source}
    await _record_on_connection(db, creds, now, error=None)
    stale, by_hand = await replace_window(db, rows, window_start(now))
    saved, problems = await _save_rows(db, rows)
    days = sorted({r["day"] for r in rows})
    summary = {"channel": "reddit", "source": SOURCE, "ok": True, "rows": len(rows),
               "imported": saved, "skipped": skipped + len(problems),
               "replaced_stale": stale, "replaced_by_hand": by_hand,
               "first_day": days[0].isoformat() if days else None,
               "last_day": days[-1].isoformat() if days else None,
               "credentials_from": creds.source}
    await log_action(db, action=SYNC_ACTION, resource_type="ad_spend", details=summary)
    logger.info("Reddit ad spend sync: %d rows, %d saved, %d skipped; replaced %d earlier "
                "API rows and %d hand-entered / CSV Reddit rows",
                len(rows), saved, summary["skipped"], stale, by_hand)
    return {"status": "ok", **summary}


async def _record_on_connection(db, creds: Creds, now: datetime, *, error: str | None) -> None:
    """For dashboard credentials: keep a rotated refresh token (encrypted) and the
    outcome (last_sync_at on success, last_error) on the connection row."""
    if creds.source != "db":
        return
    from src.ad_platform_connections import REDDIT, ConnectionCryptoError, get_connection
    from src.ad_platform_connections import seal as _seal

    conn = await get_connection(db, REDDIT)
    if conn is None:
        return
    if creds.rotated:
        try:
            conn.refresh_token_enc = _seal(creds.rotated)
            logger.info("Reddit Ads returned a new refresh token; kept it (encrypted).")
        except ConnectionCryptoError:
            logger.warning("Reddit Ads returned a new refresh token that could not be "
                           "stored; connect again if syncs start failing.")
    if creds.account_name and not (conn.account_name or "").strip():
        conn.account_name = creds.account_name
    if creds.scope:
        conn.granted_scope = creds.scope
    if error is None:
        conn.last_sync_at = now
        conn.last_error = None
    else:
        conn.last_error = error[:200]
    await db.flush()
