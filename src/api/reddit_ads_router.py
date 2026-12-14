"""Reddit campaign controls on /admin-dashboard: list, set a daily budget, set or
remove a spend cap, pause and resume (full admins only).

Every call to Reddit uses the connection made with "Connect Reddit Ads"
(src/api/ad_platform_router.py): the refresh token stays encrypted in
ad_platform_connections and is used here, server-side only. No answer and no log line
carries a token, the app secret or a Reddit response body.

Reading works with any connection (the dashboard one, else the REDDIT_ADS_* env
fallback). Editing needs the dashboard connection with Reddit's ``adsedit`` scope; a
connection made before edits existed has ``adsread`` only and answers 409 "Reconnect
to allow edits" until the admin reconnects once.

Reddit Ads API v3 (https://ads-api.reddit.com/api/v3/openapi.json):
  * GET  /ad_accounts/{id}/campaigns, /ad_accounts/{id}/ad_groups   (adsread)
  * GET  /campaigns/{id}, /ad_groups/{id}                           (adsread)
  * PATCH /campaigns/{id}, /ad_groups/{id} with ``{"data": {...}}``  (adsedit)
Money is micro-currency (1,000,000 per dollar). Where the daily budget lives:
  * a campaign with budget optimization (``is_campaign_budget_optimization``) and
    ``goal_type`` DAILY_SPEND: the campaign's ``goal_value``;
  * otherwise each ad group with ``goal_type`` DAILY_SPEND: the ad group's
    ``goal_value``. "Set daily budget" on such a campaign sets its one ad group; a
    campaign with several ad groups is set per ad group.
``spend_cap`` is the campaign's lifetime cap (null = none). Pause and resume set
``configured_status`` to PAUSED or ACTIVE.

Bounds, checked here before Reddit is called: a daily budget is $5 to
REDDIT_ADS_MAX_DAILY_BUDGET_USD (default and hard ceiling $200), and for a campaign
budgeted per ad group the ad groups' daily budgets together stay within that too; a
spend cap is $5 to $10,000. Every change is audit-logged (src/audit.py) with the values
before and after, and every refused or failed attempt as ``..._refused`` with what was
asked and why. These routes take a dashboard sign-in only: any X-API-Key caller gets
403 (``require_admin_session``), an admin's key or an org key included.

Endpoints (under /api/v1):
  * GET  /admin/reddit-ads/campaigns            (with each ad group's ads)
  * POST /admin/reddit-ads/campaigns/{campaign_id}/daily-budget  {"daily_budget_usd"}
  * POST /admin/reddit-ads/ad-groups/{ad_group_id}/daily-budget  {"daily_budget_usd"}
  * POST /admin/reddit-ads/campaigns/{campaign_id}/spend-cap     {"spend_cap_usd": n|null}
  * POST /admin/reddit-ads/campaigns/{campaign_id}/status        {"status": "ACTIVE"|"PAUSED"}
New ad (duplicate an ad group, create an ad, launch) is src/api/reddit_ads_create_router.py.
"""
from __future__ import annotations

import logging
import math
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation
from typing import Literal
from urllib.parse import quote

import httpx
from fastapi import APIRouter, Depends, HTTPException, Path
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.ad_platform_connections import REDDIT, ConnectionCryptoError, get_connection, seal
from src.api.deps import require_admin_session
from src.api.rate_limit import rate_limit_reads, rate_limit_writes
from src.audit import log_action
from src.config import settings
from src.database import get_db
from src.jobs import reddit_ads_spend as reddit
from src.models import AuditLog, Entity

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/admin/reddit-ads", tags=["admin"])

DAILY_BUDGET_FLOOR_USD = 5
DAILY_BUDGET_CEILING_USD = 200
SPEND_CAP_FLOOR_USD = 5
SPEND_CAP_CEILING_USD = 10_000
RECONNECT_MESSAGE = ("Reconnect to allow edits: this Reddit Ads connection was allowed "
                     "to read only. Select \"Reconnect to allow edits\" under Connect "
                     "Reddit Ads and Allow on Reddit.")
DASHBOARD_ONLY_MESSAGE = ("Edits need the dashboard connection: select Connect Reddit "
                          "Ads on this page (the server's REDDIT_ADS_* settings only "
                          "read spend).")
_TIMEOUT = 20.0
_EDITABLE_STATUSES = ("ACTIVE", "PAUSED")
_ID_PATTERN = r"^[A-Za-z0-9_-]{1,64}$"
_MICROS = Decimal(1_000_000)
_KIND_NAMES = {"campaigns": "campaign", "ad_groups": "ad group", "ads": "ad"}
# Tests swap this for an httpx.MockTransport; production uses the real network.
HTTP_TRANSPORT: httpx.AsyncBaseTransport | None = None


def max_daily_budget_usd() -> int:
    """The highest daily budget this server allows: the setting, never above $200."""
    return max(DAILY_BUDGET_FLOOR_USD,
               min(int(settings.reddit_ads_max_daily_budget_usd), DAILY_BUDGET_CEILING_USD))


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=_TIMEOUT, transport=HTTP_TRANSPORT,
                             follow_redirects=False)


def _usd(micros: object) -> float | None:
    """Micro-currency to dollars (2 places); None when unset or unreadable."""
    if micros is None or isinstance(micros, bool):
        return None
    try:
        return float(reddit.micros_to_usd(micros))
    except ValueError:
        return None


def _to_micros(usd: Decimal) -> int:
    return int((usd * _MICROS).to_integral_value(rounding=ROUND_HALF_UP))


def _cents(value: float, what: str, low: int, high: int) -> Decimal:
    """``value`` as an exact dollars-and-cents Decimal within ``low``..``high``; 422
    otherwise. The range is checked first, so a huge or non-finite number never
    reaches Decimal.quantize."""
    if not isinstance(value, (int, float)) or not math.isfinite(value) \
            or value < low or value > high:
        raise HTTPException(status_code=422, detail=f"The {what} must be between "
                            f"${low:,} and ${high:,}.")
    try:
        d = Decimal(str(value))
        exact = d == d.quantize(Decimal("0.01"))
    except InvalidOperation:
        exact = False
    if not exact:
        raise HTTPException(status_code=422, detail=f"The {what} must be in dollars and "
                            "cents (at most two decimal places).")
    return d


# --- the Reddit session --------------------------------------------------------------


class _Reddit:
    """One request's worth of Reddit calls with one access token."""

    def __init__(self, client: httpx.AsyncClient, token: str, account_id: str):
        self.client = client
        self.token = token
        self.account_id = account_id

    def _headers(self) -> dict:
        return {"Authorization": f"Bearer {self.token}", "User-Agent": reddit.USER_AGENT}

    async def list(self, kind: str) -> list[dict]:
        url = (f"{reddit.API_BASE}/ad_accounts/{quote(self.account_id, safe='')}/"
               f"{kind}")
        return await reddit._paged(self.client, "GET", url, self.token, None, ("data",))

    async def get(self, kind: str, obj_id: str) -> dict:
        url = f"{reddit.API_BASE}/{kind}/{quote(obj_id, safe='')}"
        resp = await self.client.get(reddit.checked_url(url), headers=self._headers())
        what = _KIND_NAMES.get(kind, "object")
        if resp.status_code == 404:
            raise HTTPException(status_code=404, detail=f"Reddit has no such {what}.")
        _raise_for(resp, "read")
        data = _data(resp)
        if str(data.get("ad_account_id") or "") != self.account_id:
            # Only the connected ad account's campaigns are ours to change.
            raise HTTPException(status_code=404, detail=f"That is not a {what} of the "
                                "connected ad account.")
        return data

    async def get_path(self, path: str) -> dict:
        """GET ``API_BASE + path`` (built from constants and checked ids) as data."""
        resp = await self.client.get(reddit.checked_url(f"{reddit.API_BASE}{path}"),
                                     headers=self._headers())
        _raise_for(resp, "read")
        return _data(resp)

    async def post(self, path: str, payload: dict) -> dict:
        """POST ``{"data": payload}`` to ``API_BASE + path``; the created object."""
        resp = await self.client.post(reddit.checked_url(f"{reddit.API_BASE}{path}"),
                                      headers=self._headers(), json={"data": payload})
        _raise_for(resp, "create")
        return _data(resp)

    async def patch(self, kind: str, obj_id: str, changes: dict) -> dict:
        url = f"{reddit.API_BASE}/{kind}/{quote(obj_id, safe='')}"
        resp = await self.client.patch(reddit.checked_url(url), headers=self._headers(),
                                       json={"data": changes})
        _raise_for(resp, "change")
        return _data(resp)


def _data(resp: httpx.Response) -> dict:
    try:
        payload = resp.json()
    except ValueError:
        raise HTTPException(status_code=502, detail="Reddit answered something other "
                            "than JSON.")
    data = payload.get("data") if isinstance(payload, dict) else None
    return data if isinstance(data, dict) else {}


def _raise_for(resp: httpx.Response, verb: str) -> None:
    code = resp.status_code
    if 200 <= code < 300:
        return
    logger.warning("Reddit Ads: %s %s answered HTTP %d.", resp.request.method,
                   resp.request.url.path, code)
    if code in (401, 403):
        raise HTTPException(status_code=409, detail=RECONNECT_MESSAGE)
    if code in (400, 409, 422):
        raise HTTPException(status_code=422, detail=f"Reddit refused the {verb} "
                            f"(HTTP {code}). Check the campaign in Reddit Ads Manager.")
    raise HTTPException(status_code=502, detail=f"Reddit Ads answered HTTP {code}; try "
                        "again in a minute.")


async def _creds(db: AsyncSession, *, edit: bool) -> reddit.Creds:
    """The credentials for this request. ``edit``: only the dashboard connection, and
    only when Reddit granted it adsedit."""
    creds = await reddit.db_creds(db) if edit else await reddit.load_creds(db)
    if creds is None:
        if edit and reddit.configured():
            raise HTTPException(status_code=409, detail=DASHBOARD_ONLY_MESSAGE)
        raise HTTPException(status_code=409, detail="Reddit Ads is not connected.")
    if edit:
        conn = await get_connection(db, REDDIT)
        if conn is None or not reddit.can_edit(conn.granted_scope):
            raise HTTPException(status_code=409, detail=RECONNECT_MESSAGE)
    return creds


async def _keep_token_news(db: AsyncSession, creds: reddit.Creds) -> None:
    """A refresh token Reddit rotated, and the scopes it reported, kept on the
    dashboard connection (encrypted token) so the next call still works."""
    if creds.source != "db" or not (creds.rotated or creds.scope):
        return
    conn = await get_connection(db, REDDIT)
    if conn is None:
        return
    if creds.rotated:
        try:
            conn.refresh_token_enc = seal(creds.rotated)
        except ConnectionCryptoError:
            logger.warning("Reddit Ads returned a new refresh token that could not be "
                           "stored; connect again if calls start failing.")
    if creds.scope:
        conn.granted_scope = creds.scope
    await db.flush()


class _Open:
    """``async with _Open(db, edit=...) as api:`` a _Reddit ready to call."""

    def __init__(self, db: AsyncSession, *, edit: bool):
        self.db = db
        self.edit = edit
        self.creds: reddit.Creds | None = None
        self.client: httpx.AsyncClient | None = None

    async def __aenter__(self) -> _Reddit:
        self.creds = await _creds(self.db, edit=self.edit)
        account = self.creds.account_id.strip()
        if not reddit.valid_account_id(account):
            raise HTTPException(status_code=409, detail="The connected ad account id is "
                                "not valid. Disconnect and connect again.")
        self.client = _client()
        try:
            token = await reddit.access_token(self.client, self.creds)
        except (httpx.HTTPError, reddit.RedditAdsError) as exc:
            await self.client.aclose()
            reason = str(exc) if isinstance(exc, reddit.RedditAdsError) \
                else type(exc).__name__
            logger.warning("Reddit Ads: could not get an access token: %s", reason)
            raise HTTPException(status_code=502, detail="Reddit did not accept the "
                                "stored connection. Try again, or reconnect Reddit Ads.")
        await _keep_token_news(self.db, self.creds)
        # Commit a rotated refresh token now: Reddit has already retired the old one,
        # so a later failure in this request must not roll the new one back.
        await self.db.commit()
        if self.edit and self.creds.scope and not reddit.can_edit(self.creds.scope):
            await self.client.aclose()
            raise HTTPException(status_code=409, detail=RECONNECT_MESSAGE)
        return _Reddit(self.client, token, account)

    async def __aexit__(self, exc_type, exc, tb) -> None:
        if self.client is not None:
            await self.client.aclose()
        if isinstance(exc, httpx.HTTPError):
            logger.warning("Reddit Ads call failed: %s", type(exc).__name__)
            raise HTTPException(status_code=502, detail="Could not reach Reddit Ads; try "
                                "again in a minute.") from exc
        if isinstance(exc, reddit.RedditAdsError):
            logger.warning("Reddit Ads call failed: %s", exc)
            raise HTTPException(status_code=502, detail="Reddit Ads answered an error; "
                                "try again in a minute.") from exc


# --- what the dashboard sees ---------------------------------------------------------


def _live(obj: dict) -> bool:
    return str(obj.get("configured_status") or "").upper() not in ("ARCHIVED", "DELETED")


AD_CREATED_ACTION = "admin.reddit_ads.ad_created"


async def dashboard_ad_ids(db: AsyncSession) -> set[str]:
    """Ids of the ads this dashboard created (their ``ad_created`` audit entries): the
    only ads Launch may switch on."""
    rows = await db.execute(select(AuditLog.details["id"].astext).where(
        AuditLog.action == AD_CREATED_ACTION))
    return {str(r) for r in rows.scalars().all() if r}


def _ad_out(a: dict, launchable: set[str] | None = None) -> dict:
    status = str(a.get("configured_status") or "")
    ad_id = str(a.get("id") or "")
    return {"id": ad_id, "name": str(a.get("name") or "")[:200],
            "configured_status": a.get("configured_status"),
            "effective_status": a.get("effective_status"),
            "created_here": ad_id in (launchable or set()),
            "can_launch": status == "PAUSED" and ad_id in (launchable or set())}


def _group_out(g: dict, ads: list[dict] | None = None,
               launchable: set[str] | None = None) -> dict:
    daily = str(g.get("goal_type") or "") == "DAILY_SPEND"
    return {
        "id": str(g.get("id") or ""), "name": str(g.get("name") or "")[:200],
        "configured_status": g.get("configured_status"),
        "effective_status": g.get("effective_status"),
        "goal_type": g.get("goal_type"),
        "daily_budget_usd": _usd(g.get("goal_value")) if daily else None,
        "budget_editable": daily and not g.get("is_campaign_budget_optimization"),
        "is_campaign_budget_optimization": bool(g.get("is_campaign_budget_optimization")),
        "type": g.get("type") or "MANUAL",
        "ads": [_ad_out(a, launchable) for a in (ads or []) if _live(a)],
    }


def _budget_target(c: dict, groups: list[dict]) -> tuple[str, dict | None]:
    """Where "Set daily budget" on campaign ``c`` writes: ("campaign", c),
    ("ad_group", the one daily ad group), or (a reason, None)."""
    if c.get("is_campaign_budget_optimization"):
        if str(c.get("goal_type") or "") == "DAILY_SPEND":
            return "campaign", c
        return "lifetime_budget", None
    live = [g for g in groups if _live(g)]
    if len(live) == 1 and str(live[0].get("goal_type") or "") == "DAILY_SPEND":
        return "ad_group", live[0]
    if not live:
        return "no_ad_groups", None
    if len(live) > 1:
        return "per_ad_group", None
    return "lifetime_budget", None


def _campaign_out(c: dict, groups: list[dict],
                  ads_by_group: dict[str, list[dict]] | None = None,
                  launchable: set[str] | None = None) -> dict:
    target, obj = _budget_target(c, groups)
    status = str(c.get("configured_status") or "")
    return {
        "id": str(c.get("id") or ""), "name": str(c.get("name") or "")[:200],
        "objective": c.get("objective"),
        "configured_status": c.get("configured_status"),
        "effective_status": c.get("effective_status"),
        "budget_optimization": bool(c.get("is_campaign_budget_optimization")),
        "goal_type": c.get("goal_type"),
        # campaign | ad_group | per_ad_group | lifetime_budget | no_ad_groups
        "budget_target": target,
        "daily_budget_usd": _usd(obj.get("goal_value")) if obj is not None else None,
        "spend_cap_usd": _usd(c.get("spend_cap")),
        "can_pause": status == "ACTIVE", "can_resume": status == "PAUSED",
        "ad_groups": [_group_out(g, (ads_by_group or {}).get(str(g.get("id") or "")),
                                 launchable) for g in groups],
    }


@router.get("/campaigns", dependencies=[Depends(rate_limit_reads)])
async def list_campaigns(
    current_entity: Entity = Depends(require_admin_session),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """The connected ad account's campaigns with their ad groups and ads: status,
    objective, daily budget and spend cap (dollars), and whether edits are allowed."""
    limits = {"daily_budget_min_usd": DAILY_BUDGET_FLOOR_USD,
              "daily_budget_max_usd": max_daily_budget_usd(),
              "spend_cap_min_usd": SPEND_CAP_FLOOR_USD,
              "spend_cap_max_usd": SPEND_CAP_CEILING_USD}
    if await reddit.load_creds(db) is None:
        return {"connected": False, "can_edit": False, "edit_blocked_reason": None,
                "campaigns": [], **limits}
    opened = _Open(db, edit=False)
    async with opened as api:
        campaigns = await api.list("campaigns")
        groups = await api.list("ad_groups")
        ads = await api.list("ads")
    ads_by_group: dict[str, list[dict]] = {}
    for a in ads:
        ads_by_group.setdefault(str(a.get("ad_group_id") or ""), []).append(a)
    by_campaign: dict[str, list[dict]] = {}
    for g in groups:
        by_campaign.setdefault(str(g.get("campaign_id") or ""), []).append(g)
    from_dashboard = opened.creds is not None and opened.creds.source == "db"
    conn = await get_connection(db, REDDIT)
    editable = from_dashboard and conn is not None and reddit.can_edit(conn.granted_scope)
    reason = None if editable else (RECONNECT_MESSAGE if from_dashboard
                                    else DASHBOARD_ONLY_MESSAGE)
    launchable = await dashboard_ad_ids(db)
    out = [_campaign_out(c, by_campaign.get(str(c.get("id") or ""), []), ads_by_group,
                         launchable)
           for c in campaigns if _live(c)]
    out.sort(key=lambda c: (c["configured_status"] != "ACTIVE", c["name"].lower()))
    await db.commit()
    return {"connected": True, "can_edit": editable, "edit_blocked_reason": reason,
            "campaigns": out, **limits}


# --- edits ---------------------------------------------------------------------------


class DailyBudgetIn(BaseModel):
    daily_budget_usd: float = Field(..., description="US dollars per day, $5 to the "
                                    "server's maximum (at most $200).")


class SpendCapIn(BaseModel):
    spend_cap_usd: float | None = Field(..., description="Lifetime spend cap in US "
                                        "dollars ($5 to $10,000), or null to remove it.")


class StatusIn(BaseModel):
    status: Literal["ACTIVE", "PAUSED"]


def _daily_budget(value: float) -> Decimal:
    return _cents(value, "daily budget (a day)", DAILY_BUDGET_FLOOR_USD,
                  max_daily_budget_usd())


_CampaignId = Path(..., pattern=_ID_PATTERN, max_length=64)


async def _audit(db: AsyncSession, admin: Entity, action: str, details: dict) -> None:
    await log_action(db, action=f"admin.reddit_ads.{action}", entity_id=admin.id,
                     resource_type="reddit_ads", details=details)
    await db.commit()


def _requested(value: object) -> object:
    """A requested amount as the audit stores it: the number, or its text cut short
    when it is not a plain finite number."""
    if isinstance(value, (int, float)) and math.isfinite(value) and abs(value) < 1e12:
        return value
    return str(value)[:40]


async def _audit_refusal(db: AsyncSession, admin: Entity, action: str, details: dict,
                         exc: HTTPException) -> None:
    """An edit that was refused (bounds, scope, Reddit said no, Reddit unreachable) is
    audited too, with what was asked and why it did not happen. Never raises."""
    reason = exc.detail if isinstance(exc.detail, str) else "refused"
    try:
        await log_action(db, action=f"admin.reddit_ads.{action}_refused",
                         entity_id=admin.id, resource_type="reddit_ads",
                         details={**details, "status_code": exc.status_code,
                                  "reason": reason[:300]})
        await db.commit()
    except Exception:
        logger.warning("Reddit Ads: could not audit a refused %s.", action)


async def _audited(db: AsyncSession, admin: Entity, action: str, details: dict, run):
    try:
        return await run()
    except HTTPException as exc:
        await _audit_refusal(db, admin, action, details, exc)
        raise


async def _ad_group_total_check(api: _Reddit, group: dict, usd: Decimal) -> None:
    """A campaign budgeted per ad group may not, summed over its live daily ad groups,
    go over the per-day maximum because of this change."""
    campaign_id = str(group.get("campaign_id") or "")
    group_id = str(group.get("id") or "")
    others = Decimal(0)
    for g in await api.list("ad_groups"):
        if str(g.get("campaign_id") or "") != campaign_id or str(g.get("id")) == group_id:
            continue
        if not _live(g) or str(g.get("goal_type") or "") != "DAILY_SPEND":
            continue
        # Reddit may send micros as an integer or a string; one it can't read stops
        # the change rather than being counted as zero.
        try:
            others += reddit.micros_to_usd(g.get("goal_value"))
        except ValueError:
            raise HTTPException(status_code=409, detail="Reddit answered an unreadable "
                                "daily budget for another ad group in this campaign; "
                                "check it in Reddit Ads Manager.")
    total = others + usd
    top = max_daily_budget_usd()
    if total > top:
        raise HTTPException(status_code=422, detail=f"That would bring this campaign's "
                            f"ad groups to ${total:,.2f} a day in total, above the "
                            f"${top} a day limit.")


async def _set_budget(db: AsyncSession, admin: Entity, api: _Reddit, kind: str,
                      obj: dict, usd: Decimal, via_campaign: str | None = None) -> dict:
    obj_id = str(obj.get("id") or "")
    if not reddit.valid_account_id(obj_id):
        raise HTTPException(status_code=502, detail="Reddit answered an unusable id.")
    before = _usd(obj.get("goal_value"))
    after_obj = await api.patch(kind, obj_id, {"goal_value": _to_micros(usd)})
    after = _usd(after_obj.get("goal_value"))
    if after is None:
        after = float(usd)
    details = {"target": "campaign" if kind == "campaigns" else "ad_group",
               "id": obj_id, "name": str(obj.get("name") or "")[:200],
               "before": {"daily_budget_usd": before},
               "after": {"daily_budget_usd": after}}
    if via_campaign:
        details["campaign_id"] = via_campaign
    await _audit(db, admin, "daily_budget_set", details)
    return {"changed": True, "target": details["target"], "id": obj_id,
            "before": details["before"], "after": details["after"]}


@router.post("/campaigns/{campaign_id}/daily-budget",
             dependencies=[Depends(rate_limit_writes)])
async def set_campaign_daily_budget(
    body: DailyBudgetIn,
    campaign_id: str = _CampaignId,
    current_entity: Entity = Depends(require_admin_session),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Set a campaign's daily budget: the campaign's own (budget optimization) or its
    one ad group's. A campaign with several ad groups answers 409: set each ad group."""

    async def run() -> dict:
        usd = _daily_budget(body.daily_budget_usd)
        async with _Open(db, edit=True) as api:
            camp = await api.get("campaigns", campaign_id)
            groups = []
            if not camp.get("is_campaign_budget_optimization"):
                groups = [g for g in await api.list("ad_groups")
                          if str(g.get("campaign_id") or "") == campaign_id]
            target, obj = _budget_target(camp, groups)
            if obj is None:
                raise HTTPException(status_code=409, detail={
                    "per_ad_group": "This campaign's budget is set per ad group; set "
                                    "each ad group's daily budget.",
                    "lifetime_budget": "This campaign has a lifetime budget, not a daily "
                                       "one; change it in Reddit Ads Manager.",
                    "no_ad_groups": "This campaign has no ad groups to budget.",
                }.get(target, "This campaign has no daily budget to set."))
            if target == "campaign":
                return await _set_budget(db, current_entity, api, "campaigns", obj, usd)
            return await _set_budget(db, current_entity, api, "ad_groups", obj, usd,
                                     via_campaign=campaign_id)

    return await _audited(db, current_entity, "daily_budget", {
        "target": "campaign", "id": campaign_id,
        "requested": {"daily_budget_usd": _requested(body.daily_budget_usd)}}, run)


@router.post("/ad-groups/{ad_group_id}/daily-budget",
             dependencies=[Depends(rate_limit_writes)])
async def set_ad_group_daily_budget(
    body: DailyBudgetIn,
    ad_group_id: str = Path(..., pattern=_ID_PATTERN, max_length=64),
    current_entity: Entity = Depends(require_admin_session),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Set one ad group's daily budget (campaigns without budget optimization). The
    campaign's ad groups together stay within the per-day maximum."""

    async def run() -> dict:
        usd = _daily_budget(body.daily_budget_usd)
        async with _Open(db, edit=True) as api:
            group = await api.get("ad_groups", ad_group_id)
            if group.get("is_campaign_budget_optimization"):
                raise HTTPException(status_code=409, detail="This ad group's campaign "
                                    "holds the budget; set it on the campaign.")
            if str(group.get("goal_type") or "") != "DAILY_SPEND":
                raise HTTPException(status_code=409, detail="This ad group has a "
                                    "lifetime budget, not a daily one; change it in "
                                    "Reddit Ads Manager.")
            await _ad_group_total_check(api, group, usd)
            return await _set_budget(
                db, current_entity, api, "ad_groups", group, usd,
                via_campaign=str(group.get("campaign_id") or "") or None)

    return await _audited(db, current_entity, "daily_budget", {
        "target": "ad_group", "id": ad_group_id,
        "requested": {"daily_budget_usd": _requested(body.daily_budget_usd)}}, run)


@router.post("/campaigns/{campaign_id}/spend-cap",
             dependencies=[Depends(rate_limit_writes)])
async def set_campaign_spend_cap(
    body: SpendCapIn,
    campaign_id: str = _CampaignId,
    current_entity: Entity = Depends(require_admin_session),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Set a campaign's lifetime spend cap, or remove it (``spend_cap_usd: null``)."""

    async def run() -> dict:
        micros: int | None = None
        if body.spend_cap_usd is not None:
            micros = _to_micros(_cents(body.spend_cap_usd, "spend cap",
                                       SPEND_CAP_FLOOR_USD, SPEND_CAP_CEILING_USD))
        async with _Open(db, edit=True) as api:
            camp = await api.get("campaigns", campaign_id)
            before = _usd(camp.get("spend_cap"))
            if before is None and micros is None:
                return {"changed": False, "target": "campaign", "id": campaign_id,
                        "before": {"spend_cap_usd": None},
                        "after": {"spend_cap_usd": None}}
            after_obj = await api.patch("campaigns", campaign_id, {"spend_cap": micros})
            after = _usd(after_obj.get("spend_cap")) if "spend_cap" in after_obj else (
                None if micros is None else _usd(micros))
            details = {"target": "campaign", "id": campaign_id,
                       "name": str(camp.get("name") or "")[:200],
                       "before": {"spend_cap_usd": before},
                       "after": {"spend_cap_usd": after}}
            await _audit(db, current_entity,
                         "spend_cap_removed" if micros is None else "spend_cap_set",
                         details)
            return {"changed": True, "target": "campaign", "id": campaign_id,
                    "before": details["before"], "after": details["after"]}

    requested = None if body.spend_cap_usd is None else _requested(body.spend_cap_usd)
    return await _audited(db, current_entity, "spend_cap", {
        "target": "campaign", "id": campaign_id,
        "requested": {"spend_cap_usd": requested}}, run)


@router.post("/campaigns/{campaign_id}/status", dependencies=[Depends(rate_limit_writes)])
async def set_campaign_status(
    body: StatusIn,
    campaign_id: str = _CampaignId,
    current_entity: Entity = Depends(require_admin_session),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Pause (PAUSED) or resume (ACTIVE) a campaign. Archived or deleted campaigns
    are left alone."""

    async def run() -> dict:
        async with _Open(db, edit=True) as api:
            camp = await api.get("campaigns", campaign_id)
            before = str(camp.get("configured_status") or "")
            if before not in _EDITABLE_STATUSES:
                raise HTTPException(status_code=409, detail="Only active and paused "
                                    "campaigns can be paused or resumed here.")
            if before == body.status:
                return {"changed": False, "target": "campaign", "id": campaign_id,
                        "before": {"configured_status": before},
                        "after": {"configured_status": before}}
            after_obj = await api.patch("campaigns", campaign_id,
                                        {"configured_status": body.status})
            after = str(after_obj.get("configured_status") or body.status)
            details = {"target": "campaign", "id": campaign_id,
                       "name": str(camp.get("name") or "")[:200],
                       "before": {"configured_status": before},
                       "after": {"configured_status": after}}
            await _audit(db, current_entity,
                         "campaign_paused" if body.status == "PAUSED"
                         else "campaign_resumed", details)
            return {"changed": True, "target": "campaign", "id": campaign_id,
                    "before": details["before"], "after": details["after"]}

    return await _audited(db, current_entity, "campaign_status", {
        "target": "campaign", "id": campaign_id,
        "requested": {"configured_status": body.status}}, run)
