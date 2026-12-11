"""Reddit ad spend, pulled from the Reddit Ads API into ``ad_spend`` by the scheduler.

Runs on every main scheduler tick (6 hours) and re-reads the last 7 UTC days (today
so far included), so Reddit's late adjustments land and nothing is double counted:
each (day, campaign, ad) replaces the stored row, the same upsert as the CSV import
and the Google ingest (``src/api/ad_spend_router._save_rows``).

A no-op until REDDIT_ADS_CLIENT_ID, REDDIT_ADS_CLIENT_SECRET, REDDIT_ADS_REFRESH_TOKEN
and REDDIT_ADS_ACCOUNT_ID are all set (``scripts/ads/reddit_get_refresh_token.py``
gets the refresh token once).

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

Which ad tag a row is stored under: the ``utm_content`` on the ad's own link
(``click_url`` or ``click_url_query_parameters``) when it has one, else the ad name.
The campaign likewise: the link's ``utm_campaign``, else the campaign name. Network or
API errors are logged (counts and status codes only, never a token) and recorded as a
failed sync; they never raise into the scheduler.
"""
from __future__ import annotations

import logging
import re
from datetime import date, datetime, timedelta, timezone
from decimal import ROUND_HALF_UP, Decimal
from urllib.parse import parse_qs, urlsplit

import httpx

logger = logging.getLogger(__name__)

TOKEN_URL = "https://www.reddit.com/api/v1/access_token"
API_BASE = "https://ads-api.reddit.com/api/v3"
# Reddit asks API clients for a descriptive User-Agent.
USER_AGENT = "server:agentavow-ad-spend:v1"
LOOKBACK_DAYS = 7
_MAX_PAGES = 50
_PAGE_SIZE = 1000
_TIMEOUT = 30.0
# A rotated refresh token is kept here (Redis, no TTL) and used before the env value.
ROTATED_TOKEN_KEY = "ag:ad_spend:reddit:refresh_token"
_ACCOUNT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
SYNC_ACTION = "admin.ad_spend.sync"
SOURCE = "reddit_ads"  # ad_spend.source for these rows (the column is 16 characters)


class RedditAdsError(Exception):
    """A Reddit API call failed. The message holds no token or response body."""


def configured() -> bool:
    from src.config import settings

    return all((settings.reddit_ads_client_id, settings.reddit_ads_client_secret,
                settings.reddit_ads_refresh_token, settings.reddit_ads_account_id))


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


async def _stored_refresh_token() -> str | None:
    try:
        from src.redis_client import get_redis

        value = await get_redis().get(ROTATED_TOKEN_KEY)
    except Exception:
        return None
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    return value or None


async def _keep_rotated_token(token: str) -> None:
    try:
        from src.redis_client import get_redis

        await get_redis().set(ROTATED_TOKEN_KEY, token)
        logger.info("Reddit Ads returned a new refresh token; kept it for the next sync.")
    except Exception:
        logger.warning("Reddit Ads returned a new refresh token but it could not be kept; "
                       "if syncs start failing with 400/401, run "
                       "scripts/ads/reddit_get_refresh_token.py again.")


async def access_token(client: httpx.AsyncClient) -> str:
    from src.config import settings

    refresh = await _stored_refresh_token() or settings.reddit_ads_refresh_token
    resp = await client.post(
        TOKEN_URL,
        auth=(settings.reddit_ads_client_id, settings.reddit_ads_client_secret),
        data={"grant_type": "refresh_token", "refresh_token": refresh},
        headers={"User-Agent": USER_AGENT},
    )
    if resp.status_code != 200:
        raise RedditAdsError(f"token refresh answered HTTP {resp.status_code}")
    try:
        body = resp.json()
    except ValueError as exc:
        raise RedditAdsError("token refresh answered something other than JSON") from exc
    token = body.get("access_token") if isinstance(body, dict) else None
    if not isinstance(token, str) or not token:
        raise RedditAdsError("token refresh answered no access token")
    new_refresh = body.get("refresh_token")
    if isinstance(new_refresh, str) and new_refresh and new_refresh != refresh:
        await _keep_rotated_token(new_refresh)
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
        resp = await client.request(method, next_url, headers=headers, json=body,
                                    params=params)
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


async def fetch_rows(client: httpx.AsyncClient, now: datetime) -> tuple[list[dict], int]:
    """Read names and the report from Reddit; returns ``report_rows``' result."""
    from src.config import settings

    account = settings.reddit_ads_account_id.strip()
    if not _ACCOUNT_ID_RE.match(account):
        raise RedditAdsError("REDDIT_ADS_ACCOUNT_ID is not a valid ad account id")
    token = await access_token(client)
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

    if not configured():
        return {"status": "not_configured"}
    now = now or datetime.now(timezone.utc)
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT, transport=transport) as client:
            rows, skipped = await fetch_rows(client, now)
    except (httpx.HTTPError, RedditAdsError) as exc:
        reason = str(exc) if isinstance(exc, RedditAdsError) else type(exc).__name__
        logger.warning("Reddit ad spend sync failed: %s", reason)
        await log_action(db, action=SYNC_ACTION, resource_type="ad_spend", details={
            "channel": "reddit", "source": SOURCE, "ok": False, "error": reason[:200]})
        return {"status": "failed", "error": reason}
    saved, problems = await _save_rows(db, rows)
    days = sorted({r["day"] for r in rows})
    summary = {"channel": "reddit", "source": SOURCE, "ok": True, "rows": len(rows),
               "imported": saved, "skipped": skipped + len(problems),
               "first_day": days[0].isoformat() if days else None,
               "last_day": days[-1].isoformat() if days else None}
    await log_action(db, action=SYNC_ACTION, resource_type="ad_spend", details=summary)
    logger.info("Reddit ad spend sync: %d rows, %d saved, %d skipped",
                len(rows), saved, summary["skipped"])
    return {"status": "ok", **summary}
