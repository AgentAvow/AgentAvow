"""Reddit campaign controls on /admin-dashboard (src/api/reddit_ads_router.py) and
"Reconnect to allow edits" (src/api/ad_platform_router.py): admin only, the $5-$200
daily budget bounds, audit entries with before and after, the missing-scope message,
and no token in any answer or log. No network: Reddit is an httpx.MockTransport."""
from __future__ import annotations

import copy
import json
import logging
import uuid
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
import pytest_asyncio
from cryptography.fernet import Fernet
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

import src.api.ad_platform_router as connect_mod
import src.api.reddit_ads_router as mod
from src import encryption
from src.ad_platform_connections import REDDIT, get_connection, seal
from src.api.auth_service import create_access_token
from src.config import Settings, settings
from src.database import get_db
from src.main import app
from src.models import AdPlatformConnection, AuditLog, Entity, EntityType

APP_ID = "AppId_" + "q" * 16
SECRET = "Sekret_" + "z" * 24
REFRESH = "ctlrefresh-" + "r" * 30
NEW_REFRESH = "ctlnewrefresh-" + "n" * 30
ROTATED = "ctlrotated-" + "o" * 30
ACCESS = "ctlaccess-" + "a" * 30
CODE = "ctlcode_" + "c" * 20
ACCOUNT = "a2_ctlaccount"
OTHER_ACCOUNT = "a2_someoneelse"
NEVER_SHOWN = (SECRET, REFRESH, NEW_REFRESH, ROTATED, ACCESS, CODE, APP_ID)
BASE = "/api/v1/admin/reddit-ads"
M = 1_000_000

CAMPAIGNS = {
    "c_cbo": {"id": "c_cbo", "name": "Budget optimized", "ad_account_id": ACCOUNT,
              "objective": "CLICKS", "configured_status": "ACTIVE",
              "effective_status": "ACTIVE", "is_campaign_budget_optimization": True,
              "goal_type": "DAILY_SPEND", "goal_value": 20 * M, "spend_cap": 500 * M},
    "c_one": {"id": "c_one", "name": "One ad group", "ad_account_id": ACCOUNT,
              "objective": "TRAFFIC", "configured_status": "PAUSED",
              "effective_status": "PAUSED", "is_campaign_budget_optimization": False,
              "goal_type": None, "goal_value": None, "spend_cap": None},
    "c_many": {"id": "c_many", "name": "Two ad groups", "ad_account_id": ACCOUNT,
               "objective": "CLICKS", "configured_status": "ACTIVE",
               "effective_status": "ACTIVE", "is_campaign_budget_optimization": False,
               "goal_type": None, "goal_value": None, "spend_cap": 100 * M},
    "c_old": {"id": "c_old", "name": "Archived", "ad_account_id": ACCOUNT,
              "objective": "CLICKS", "configured_status": "ARCHIVED",
              "effective_status": "ARCHIVED", "is_campaign_budget_optimization": False},
    "c_other": {"id": "c_other", "name": "Not ours", "ad_account_id": OTHER_ACCOUNT,
                "objective": "CLICKS", "configured_status": "ACTIVE",
                "is_campaign_budget_optimization": True, "goal_type": "DAILY_SPEND",
                "goal_value": 10 * M},
}
AD_GROUPS = {
    "g_one": {"id": "g_one", "name": "only", "campaign_id": "c_one",
              "ad_account_id": ACCOUNT, "configured_status": "ACTIVE",
              "effective_status": "CAMPAIGN_PAUSED", "goal_type": "DAILY_SPEND",
              "goal_value": 10 * M, "is_campaign_budget_optimization": False},
    "g_a": {"id": "g_a", "name": "a", "campaign_id": "c_many", "ad_account_id": ACCOUNT,
            "configured_status": "ACTIVE", "goal_type": "DAILY_SPEND",
            "goal_value": 15 * M, "is_campaign_budget_optimization": False},
    "g_b": {"id": "g_b", "name": "b", "campaign_id": "c_many", "ad_account_id": ACCOUNT,
            "configured_status": "ACTIVE", "goal_type": "LIFETIME_SPEND",
            "goal_value": 300 * M, "is_campaign_budget_optimization": False},
    "g_c": {"id": "g_c", "name": "c", "campaign_id": "c_many", "ad_account_id": ACCOUNT,
            "configured_status": "ACTIVE", "goal_type": "DAILY_SPEND",
            "goal_value": 150 * M, "is_campaign_budget_optimization": False},
}
ADS = {
    "ad_1": {"id": "ad_1", "name": "first ad", "ad_group_id": "g_one",
             "campaign_id": "c_one", "ad_account_id": ACCOUNT,
             "configured_status": "PAUSED", "effective_status": "PAUSED"},
}
PROFILES = [{"id": "t2_ctlprofile", "name": "agentavow"}]


class FakeRedditAds:
    """Reddit's token, revoke, accounts, campaigns, ad groups, ads, profiles and
    structured post job endpoints, with PATCH changing and POST adding objects."""

    def __init__(self):
        self.campaigns = copy.deepcopy(CAMPAIGNS)
        self.ad_groups = copy.deepcopy(AD_GROUPS)
        self.ads = copy.deepcopy(ADS)
        self.profiles = copy.deepcopy(PROFILES)
        self.jobs: dict[str, dict] = {}
        # Statuses a new post job reports, one per read (the last one repeats).
        self.job_statuses = ["PROCESSING", "SUCCESS"]
        self.post_status = 200
        # Called with each structured post job body (tests check the media URL there).
        self.on_post_job = None
        self.posted: list[tuple[str, dict]] = []
        self.refresh_scope: str | None = "adsread adsedit"
        self.exchange_scope = "adsread adsedit"
        self.accounts = [{"id": ACCOUNT, "name": "Ads"}]
        self.patch_status = 200
        self.new_refresh: str | None = None
        # Ad accounts GET /ad_accounts/{id} answers 200 for (the token can read them).
        self.readable = {ACCOUNT}
        self.account_read_raises = False
        self.exchange_access: str | None = ACCESS
        self.revoke_raises_for: set[str] = set()
        # Shared with tests that spy on the session: "refresh", "patch", "commit".
        self.events: list[str] = []
        self.calls: list[httpx.Request] = []

    def patches(self) -> list[tuple[str, dict]]:
        return [(r.url.path, json.loads(r.content)) for r in self.calls
                if r.method == "PATCH"]

    def __call__(self, req: httpx.Request) -> httpx.Response:
        self.calls.append(req)
        host, path = req.url.host, req.url.path
        assert req.url.scheme == "https"
        if host == "www.reddit.com" and path == "/api/v1/access_token":
            form = {k: v[0] for k, v in parse_qs(req.content.decode()).items()}
            if form["grant_type"] == "authorization_code":
                body = {"refresh_token": NEW_REFRESH, "scope": self.exchange_scope}
                if self.exchange_access:
                    body["access_token"] = self.exchange_access
                return httpx.Response(200, json=body)
            self.events.append("refresh")
            body: dict = {"access_token": ACCESS, "token_type": "bearer"}
            if self.refresh_scope is not None:
                body["scope"] = self.refresh_scope
            if self.new_refresh:
                body["refresh_token"] = self.new_refresh
            return httpx.Response(200, json=body)
        if host == "www.reddit.com" and path == "/api/v1/revoke_token":
            token = parse_qs(req.content.decode())["token"][0]
            if token in self.revoke_raises_for:
                raise httpx.ConnectError("down", request=req)
            return httpx.Response(204)
        assert host == "ads-api.reddit.com"
        assert req.headers["Authorization"] == f"Bearer {ACCESS}"
        if path.startswith("/api/v3/ad_accounts/") and path.count("/") == 4:
            if self.account_read_raises:
                raise httpx.ConnectError("down", request=req)
            acct = path.rsplit("/", 1)[1]
            if acct in self.readable:
                return httpx.Response(200, json={"data": {"id": acct, "name": "Ads"}})
            return httpx.Response(403, json={})
        if path == "/api/v3/me/businesses":
            return httpx.Response(200, json={"data": [{"id": "biz_1"}]})
        if path == "/api/v3/businesses/biz_1/ad_accounts":
            return httpx.Response(200, json={"data": self.accounts})
        if path == f"/api/v3/ad_accounts/{ACCOUNT}/campaigns":
            return httpx.Response(200, json={"data": [
                c for c in self.campaigns.values() if c["ad_account_id"] == ACCOUNT],
                "pagination": {"next_url": None}})
        if req.method == "POST":
            return self._post(req, path)
        if path == f"/api/v3/ad_accounts/{ACCOUNT}/ad_groups":
            return httpx.Response(200, json={"data": list(self.ad_groups.values()),
                                             "pagination": {"next_url": None}})
        if path == f"/api/v3/ad_accounts/{ACCOUNT}/ads":
            return httpx.Response(200, json={"data": list(self.ads.values()),
                                             "pagination": {"next_url": None}})
        if path == f"/api/v3/ad_accounts/{ACCOUNT}/profiles":
            return httpx.Response(200, json={"data": self.profiles,
                                             "pagination": {"next_url": None}})
        if path.startswith("/api/v3/structured_posts/jobs/"):
            job = self.jobs.get(path.rsplit("/", 1)[1])
            if job is None:
                return httpx.Response(404, json={})
            statuses = job["_statuses"]
            job["status"] = statuses.pop(0) if len(statuses) > 1 else statuses[0]
            if job["status"] == "SUCCESS":
                job["post_id"] = "t3_" + job["id"]
            return httpx.Response(200, json={"data": {
                k: v for k, v in job.items() if not k.startswith("_")}})
        for prefix, store in (("/api/v3/campaigns/", self.campaigns),
                              ("/api/v3/ad_groups/", self.ad_groups),
                              ("/api/v3/ads/", self.ads)):
            if path.startswith(prefix):
                obj = store.get(path[len(prefix):])
                if obj is None:
                    return httpx.Response(404, json={})
                if req.method == "GET":
                    return httpx.Response(200, json={"data": obj})
                if req.method == "PATCH":
                    self.events.append("patch")
                    if self.patch_status != 200:
                        return httpx.Response(self.patch_status, json={
                            "error": "nope", "echo": ACCESS})
                    obj.update(json.loads(req.content)["data"])
                    return httpx.Response(200, json={"data": obj})
        return httpx.Response(404, json={})

    def _post(self, req: httpx.Request, path: str) -> httpx.Response:
        body = json.loads(req.content)["data"]
        self.posted.append((path, body))
        self.events.append("post")
        if self.post_status != 200:
            return httpx.Response(self.post_status, json={"error": "nope", "echo": ACCESS})
        new_id = f"new{len(self.posted)}"
        if path == f"/api/v3/ad_accounts/{ACCOUNT}/ad_groups":
            obj = {**body, "id": "g_" + new_id, "ad_account_id": ACCOUNT,
                   "is_campaign_budget_optimization": bool(self.campaigns.get(
                       body.get("campaign_id"), {}).get("is_campaign_budget_optimization"))}
            self.ad_groups[obj["id"]] = obj
            return httpx.Response(200, json={"data": obj})
        if path == f"/api/v3/ad_accounts/{ACCOUNT}/ads":
            group = self.ad_groups[body["ad_group_id"]]
            obj = {**body, "id": "ad_" + new_id, "ad_account_id": ACCOUNT,
                   "campaign_id": group["campaign_id"], "effective_status": "PAUSED"}
            self.ads[obj["id"]] = obj
            return httpx.Response(200, json={"data": obj})
        if path.startswith("/api/v3/profiles/") and path.endswith("/structured_posts/jobs"):
            if self.on_post_job is not None:
                self.on_post_job(body)
            job = {"id": "job" + new_id, "status": "QUEUED",
                   "_statuses": list(self.job_statuses)}
            self.jobs[job["id"]] = job
            return httpx.Response(200, json={"data": {"id": job["id"], "status": "QUEUED"}})
        return httpx.Response(404, json={})


class FakeRedis:
    def __init__(self):
        self.data: dict[str, str] = {}

    async def get(self, key):
        return self.data.get(key)

    async def set(self, key, value, ex=None):
        self.data[key] = value

    async def getdel(self, key):
        return self.data.pop(key, None)

    async def delete(self, key):
        self.data.pop(key, None)


@pytest.fixture
def fake(monkeypatch):
    monkeypatch.setattr(settings, "webhook_encryption_key", Fernet.generate_key().decode())
    monkeypatch.setattr(encryption, "_fernet", None)
    for name in ("client_id", "client_secret", "refresh_token", "account_id"):
        monkeypatch.setattr(settings, f"reddit_ads_{name}", "")
    monkeypatch.setattr(settings, "reddit_ads_max_daily_budget_usd", 200)
    import src.redis_client

    redis = FakeRedis()
    monkeypatch.setattr(src.redis_client, "get_security_redis", lambda: redis)
    monkeypatch.setattr(src.redis_client, "get_redis", lambda: FakeRedis())
    f = FakeRedditAds()
    transport = httpx.MockTransport(f)
    monkeypatch.setattr(mod, "HTTP_TRANSPORT", transport)
    monkeypatch.setattr(connect_mod, "HTTP_TRANSPORT", transport)
    yield f
    encryption._fernet = None


@pytest_asyncio.fixture
async def client(db):
    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac
    app.dependency_overrides.clear()


async def _person(db, *, admin=False, viewer=False) -> Entity:
    eid = uuid.uuid4()
    e = Entity(id=eid, type=EntityType.HUMAN, display_name="P",
               email=f"rac-{eid.hex[:8]}@example.com", email_verified=True,
               did_web=f"did:web:agentgraph.co:users:{eid}", is_admin=admin,
               is_admin_viewer=viewer)
    db.add(e)
    await db.flush()
    return e


def _auth(e: Entity) -> dict:
    return {"Authorization": f"Bearer {create_access_token(e.id, 'human')}"}


async def _connect(db, scope: str | None = "adsedit adsread") -> AdPlatformConnection:
    conn = AdPlatformConnection(
        id=uuid.uuid4(), platform=REDDIT, status="connected",
        client_id_enc=seal(APP_ID), client_secret_enc=seal(SECRET),
        refresh_token_enc=seal(REFRESH), account_id_enc=seal(ACCOUNT),
        account_name="Ads", granted_scope=scope)
    db.add(conn)
    await db.flush()
    return conn


async def _audits(db, action: str) -> list[AuditLog]:
    return list((await db.execute(select(AuditLog).where(
        AuditLog.action == f"admin.reddit_ads.{action}"))).scalars().all())


EDIT_ROUTES = [
    ("POST", f"{BASE}/campaigns/c_cbo/daily-budget", {"daily_budget_usd": 25}),
    ("POST", f"{BASE}/ad-groups/g_a/daily-budget", {"daily_budget_usd": 25}),
    ("POST", f"{BASE}/campaigns/c_cbo/spend-cap", {"spend_cap_usd": None}),
    ("POST", f"{BASE}/campaigns/c_cbo/status", {"status": "PAUSED"}),
]


# --- admin only ---------------------------------------------------------------------


@pytest.mark.asyncio
async def test_every_route_is_full_admin_only(client, db, fake):
    await _connect(db)
    user = await _person(db)
    viewer = await _person(db, viewer=True)
    routes = [("GET", f"{BASE}/campaigns", None),
              ("POST", "/api/v1/admin/ad-spend/reddit/reconnect", None), *EDIT_ROUTES]
    for method, path, body in routes:
        r = await client.request(method, path, json=body)
        assert r.status_code == 401, (method, path)
        for who in (user, viewer):
            r = await client.request(method, path, json=body, headers=_auth(who))
            assert r.status_code == 403, (method, path, r.text)
    assert fake.calls == []
    assert fake.campaigns == CAMPAIGNS


# --- listing ------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_list_campaigns(client, db, fake, caplog):
    caplog.set_level(logging.DEBUG)
    await _connect(db)
    admin = await _person(db, admin=True)
    r = await client.get(f"{BASE}/campaigns", headers=_auth(admin))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["connected"] and body["can_edit"] and body["edit_blocked_reason"] is None
    assert body["daily_budget_min_usd"] == 5 and body["daily_budget_max_usd"] == 200
    by_id = {c["id"]: c for c in body["campaigns"]}
    # Archived campaigns are left out; the other account's campaign is never listed.
    assert set(by_id) == {"c_cbo", "c_one", "c_many"}
    cbo = by_id["c_cbo"]
    assert cbo["budget_target"] == "campaign" and cbo["daily_budget_usd"] == 20.0
    assert cbo["spend_cap_usd"] == 500.0 and cbo["objective"] == "CLICKS"
    assert cbo["can_pause"] and not cbo["can_resume"]
    one = by_id["c_one"]
    assert one["budget_target"] == "ad_group" and one["daily_budget_usd"] == 10.0
    assert one["spend_cap_usd"] is None and one["can_resume"]
    many = by_id["c_many"]
    assert many["budget_target"] == "per_ad_group" and many["daily_budget_usd"] is None
    groups = {g["id"]: g for g in many["ad_groups"]}
    assert groups["g_a"]["daily_budget_usd"] == 15.0 and groups["g_a"]["budget_editable"]
    assert groups["g_b"]["daily_budget_usd"] is None
    assert not groups["g_b"]["budget_editable"]
    for value in NEVER_SHOWN:
        assert value not in r.text and value not in caplog.text


@pytest.mark.asyncio
async def test_list_when_not_connected(client, db, fake):
    admin = await _person(db, admin=True)
    r = await client.get(f"{BASE}/campaigns", headers=_auth(admin))
    assert r.json()["connected"] is False and r.json()["campaigns"] == []
    assert fake.calls == []
    r = await client.post(f"{BASE}/campaigns/c_cbo/status", headers=_auth(admin),
                          json={"status": "PAUSED"})
    assert r.status_code == 409


# --- the edit scope -----------------------------------------------------------------


@pytest.mark.asyncio
async def test_read_only_connection_says_reconnect(client, db, fake):
    """A connection made before edits existed (no recorded scope) still lists, but
    every edit answers 409 "Reconnect to allow edits" without calling Reddit."""
    await _connect(db, scope=None)
    fake.refresh_scope = "adsread"  # what Reddit reports for a read-only grant
    admin = await _person(db, admin=True)
    status = (await client.get("/api/v1/admin/ad-spend/reddit",
                               headers=_auth(admin))).json()
    assert status["can_edit"] is False and status["edit_scope_missing"] is True
    listed = (await client.get(f"{BASE}/campaigns", headers=_auth(admin))).json()
    assert listed["can_edit"] is False
    assert listed["edit_blocked_reason"].startswith("Reconnect to allow edits")
    fake.calls.clear()
    for method, path, body in EDIT_ROUTES:
        r = await client.request(method, path, json=body, headers=_auth(admin))
        assert r.status_code == 409, (path, r.text)
        assert "Reconnect to allow edits" in r.json()["detail"]
    assert fake.calls == [] and fake.patches() == []


@pytest.mark.asyncio
async def test_scope_reported_by_reddit_wins(client, db, fake):
    """Reddit's token refresh says the grant is read-only: the edit stops before any
    PATCH and the stored scope is corrected."""
    await _connect(db)
    fake.refresh_scope = "adsread"
    admin = await _person(db, admin=True)
    r = await client.post(f"{BASE}/campaigns/c_cbo/status", headers=_auth(admin),
                          json={"status": "PAUSED"})
    assert r.status_code == 409 and "Reconnect to allow edits" in r.json()["detail"]
    assert fake.patches() == []
    assert (await get_connection(db, REDDIT)).granted_scope == "adsread"


@pytest.mark.asyncio
async def test_reddit_refusing_the_edit_says_reconnect(client, db, fake, caplog):
    caplog.set_level(logging.DEBUG)
    await _connect(db)
    fake.patch_status = 403
    admin = await _person(db, admin=True)
    r = await client.post(f"{BASE}/campaigns/c_cbo/status", headers=_auth(admin),
                          json={"status": "PAUSED"})
    assert r.status_code == 409 and "Reconnect to allow edits" in r.json()["detail"]
    assert await _audits(db, "campaign_paused") == []
    for value in NEVER_SHOWN:
        assert value not in r.text and value not in caplog.text


@pytest.mark.asyncio
async def test_env_credentials_can_list_but_not_edit(client, db, fake, monkeypatch):
    monkeypatch.setattr(settings, "reddit_ads_client_id", APP_ID)
    monkeypatch.setattr(settings, "reddit_ads_client_secret", SECRET)
    monkeypatch.setattr(settings, "reddit_ads_refresh_token", REFRESH)
    monkeypatch.setattr(settings, "reddit_ads_account_id", ACCOUNT)
    admin = await _person(db, admin=True)
    listed = (await client.get(f"{BASE}/campaigns", headers=_auth(admin))).json()
    assert listed["connected"] and listed["can_edit"] is False
    assert "Connect Reddit Ads" in listed["edit_blocked_reason"]
    r = await client.post(f"{BASE}/campaigns/c_cbo/status", headers=_auth(admin),
                          json={"status": "PAUSED"})
    assert r.status_code == 409 and fake.patches() == []


# --- daily budget -------------------------------------------------------------------


@pytest.mark.asyncio
async def test_daily_budget_bounds(client, db, fake, monkeypatch):
    await _connect(db)
    admin = await _person(db, admin=True)
    url = f"{BASE}/campaigns/c_cbo/daily-budget"
    for bad in (0, 4.99, 200.01, 1000, -5, 12.345):
        r = await client.post(url, headers=_auth(admin), json={"daily_budget_usd": bad})
        assert r.status_code == 422, bad
    assert fake.calls == []
    for good in (5, 200):
        r = await client.post(url, headers=_auth(admin), json={"daily_budget_usd": good})
        assert r.status_code == 200, r.text
    assert [p[1]["data"]["goal_value"] for p in fake.patches()] == [5 * M, 200 * M]

    # The server setting lowers the ceiling ...
    monkeypatch.setattr(settings, "reddit_ads_max_daily_budget_usd", 50)
    r = await client.post(url, headers=_auth(admin), json={"daily_budget_usd": 51})
    assert r.status_code == 422 and "$50" in r.json()["detail"]
    # ... but can never raise it above $200.
    monkeypatch.setattr(settings, "reddit_ads_max_daily_budget_usd", 500)
    assert mod.max_daily_budget_usd() == 200
    with pytest.raises(ValueError):
        Settings._check_reddit_ads_max_daily_budget(201)
    with pytest.raises(ValueError):
        Settings._check_reddit_ads_max_daily_budget(4)


@pytest.mark.asyncio
async def test_campaign_daily_budget_is_audited(client, db, fake):
    await _connect(db)
    admin = await _person(db, admin=True)
    r = await client.post(f"{BASE}/campaigns/c_cbo/daily-budget", headers=_auth(admin),
                          json={"daily_budget_usd": 35.5})
    assert r.status_code == 200, r.text
    assert r.json()["before"] == {"daily_budget_usd": 20.0}
    assert r.json()["after"] == {"daily_budget_usd": 35.5}
    assert fake.patches() == [("/api/v3/campaigns/c_cbo",
                               {"data": {"goal_value": 35_500_000}})]
    [entry] = await _audits(db, "daily_budget_set")
    assert entry.entity_id == admin.id
    assert entry.details["target"] == "campaign" and entry.details["id"] == "c_cbo"
    assert entry.details["before"] == {"daily_budget_usd": 20.0}
    assert entry.details["after"] == {"daily_budget_usd": 35.5}
    for value in NEVER_SHOWN:
        assert value not in json.dumps(entry.details)


@pytest.mark.asyncio
async def test_campaign_daily_budget_goes_to_its_one_ad_group(client, db, fake):
    await _connect(db)
    admin = await _person(db, admin=True)
    r = await client.post(f"{BASE}/campaigns/c_one/daily-budget", headers=_auth(admin),
                          json={"daily_budget_usd": 12})
    assert r.status_code == 200, r.text
    assert fake.patches() == [("/api/v3/ad_groups/g_one", {"data": {"goal_value": 12 * M}})]
    [entry] = await _audits(db, "daily_budget_set")
    assert entry.details["target"] == "ad_group"
    assert entry.details["campaign_id"] == "c_one"
    assert entry.details["before"] == {"daily_budget_usd": 10.0}


@pytest.mark.asyncio
async def test_campaign_with_several_ad_groups_is_set_per_ad_group(client, db, fake):
    await _connect(db)
    admin = await _person(db, admin=True)
    r = await client.post(f"{BASE}/campaigns/c_many/daily-budget", headers=_auth(admin),
                          json={"daily_budget_usd": 12})
    assert r.status_code == 409 and "per ad group" in r.json()["detail"]
    r = await client.post(f"{BASE}/ad-groups/g_a/daily-budget", headers=_auth(admin),
                          json={"daily_budget_usd": 30})
    assert r.status_code == 200
    assert r.json()["before"] == {"daily_budget_usd": 15.0}
    # A lifetime-budget ad group is not changed here.
    r = await client.post(f"{BASE}/ad-groups/g_b/daily-budget", headers=_auth(admin),
                          json={"daily_budget_usd": 30})
    assert r.status_code == 409
    assert fake.patches() == [("/api/v3/ad_groups/g_a", {"data": {"goal_value": 30 * M}})]


@pytest.mark.asyncio
async def test_other_ad_accounts_are_off_limits(client, db, fake):
    await _connect(db)
    admin = await _person(db, admin=True)
    for path, body in ((f"{BASE}/campaigns/c_other/daily-budget", {"daily_budget_usd": 9}),
                       (f"{BASE}/campaigns/c_other/status", {"status": "PAUSED"}),
                       (f"{BASE}/campaigns/nope/spend-cap", {"spend_cap_usd": None})):
        r = await client.post(path, headers=_auth(admin), json=body)
        assert r.status_code == 404, path
    r = await client.post(f"{BASE}/campaigns/bad%20id/status", headers=_auth(admin),
                          json={"status": "PAUSED"})
    assert r.status_code == 422
    assert fake.patches() == []


# --- spend cap ----------------------------------------------------------------------


@pytest.mark.asyncio
async def test_remove_and_set_spend_cap(client, db, fake):
    await _connect(db)
    admin = await _person(db, admin=True)
    url = f"{BASE}/campaigns/c_cbo/spend-cap"
    r = await client.post(url, headers=_auth(admin), json={"spend_cap_usd": None})
    assert r.status_code == 200, r.text
    assert r.json()["before"] == {"spend_cap_usd": 500.0}
    assert r.json()["after"] == {"spend_cap_usd": None}
    assert fake.patches() == [("/api/v3/campaigns/c_cbo", {"data": {"spend_cap": None}})]
    [removed] = await _audits(db, "spend_cap_removed")
    assert removed.details["before"] == {"spend_cap_usd": 500.0}
    assert removed.details["after"] == {"spend_cap_usd": None}

    # Removing it again changes nothing and logs nothing.
    r = await client.post(url, headers=_auth(admin), json={"spend_cap_usd": None})
    assert r.json()["changed"] is False and len(fake.patches()) == 1

    for bad in (4, 10_001, 2.505):
        r = await client.post(url, headers=_auth(admin), json={"spend_cap_usd": bad})
        assert r.status_code == 422, bad
    r = await client.post(url, headers=_auth(admin), json={"spend_cap_usd": 300})
    assert r.status_code == 200
    [cap] = await _audits(db, "spend_cap_set")
    assert cap.details["before"] == {"spend_cap_usd": None}
    assert cap.details["after"] == {"spend_cap_usd": 300.0}


# --- pause and resume ---------------------------------------------------------------


@pytest.mark.asyncio
async def test_pause_and_resume(client, db, fake):
    await _connect(db)
    admin = await _person(db, admin=True)
    url = f"{BASE}/campaigns/c_cbo/status"
    r = await client.post(url, headers=_auth(admin), json={"status": "PAUSED"})
    assert r.status_code == 200
    assert fake.campaigns["c_cbo"]["configured_status"] == "PAUSED"
    [paused] = await _audits(db, "campaign_paused")
    assert paused.details["before"] == {"configured_status": "ACTIVE"}
    assert paused.details["after"] == {"configured_status": "PAUSED"}
    # Already paused: no call, no entry.
    r = await client.post(url, headers=_auth(admin), json={"status": "PAUSED"})
    assert r.json()["changed"] is False and len(fake.patches()) == 1
    r = await client.post(url, headers=_auth(admin), json={"status": "ACTIVE"})
    assert r.status_code == 200
    [resumed] = await _audits(db, "campaign_resumed")
    assert resumed.details["after"] == {"configured_status": "ACTIVE"}
    # Only ACTIVE and PAUSED can be asked for; archived campaigns are left alone.
    r = await client.post(url, headers=_auth(admin), json={"status": "DELETED"})
    assert r.status_code == 422
    r = await client.post(f"{BASE}/campaigns/c_old/status", headers=_auth(admin),
                          json={"status": "ACTIVE"})
    assert r.status_code == 409
    assert len(fake.patches()) == 2


# --- tokens -------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_no_token_in_any_answer_or_log(client, db, fake, caplog):
    caplog.set_level(logging.DEBUG)
    await _connect(db)
    fake.new_refresh = ROTATED
    admin = await _person(db, admin=True)
    texts = [(await client.get(f"{BASE}/campaigns", headers=_auth(admin))).text,
             (await client.get("/api/v1/admin/ad-spend/reddit", headers=_auth(admin))).text]
    for method, path, body in EDIT_ROUTES:
        texts.append((await client.request(method, path, json=body,
                                           headers=_auth(admin))).text)
    fake.patch_status = 500
    texts.append((await client.post(f"{BASE}/campaigns/c_cbo/status", headers=_auth(admin),
                                    json={"status": "ACTIVE"})).text)
    entries = (await db.execute(select(AuditLog).where(
        AuditLog.action.like("admin.reddit_ads.%")))).scalars().all()
    texts.extend(json.dumps(e.details) for e in entries)
    for value in NEVER_SHOWN:
        for t in texts:
            assert value not in t
        assert value not in caplog.text
    # The rotated refresh token is kept, encrypted, and used next time.
    conn = await get_connection(db, REDDIT)
    assert ROTATED not in conn.refresh_token_enc
    from src.ad_platform_connections import unseal
    assert unseal(conn.refresh_token_enc) == ROTATED


# --- Reconnect to allow edits -------------------------------------------------------


async def _reconnect_state(client, admin) -> tuple[str, dict]:
    r = await client.post("/api/v1/admin/ad-spend/reddit/reconnect", headers=_auth(admin))
    assert r.status_code == 200, r.text
    q = {k: v[0] for k, v in parse_qs(urlsplit(r.json()["authorize_url"]).query).items()}
    return q["state"], q


@pytest.mark.asyncio
async def test_reconnect_adds_the_edit_scope(client, db, fake, caplog):
    caplog.set_level(logging.DEBUG)
    await _connect(db, scope=None)
    admin = await _person(db, admin=True)
    state, q = await _reconnect_state(client, admin)
    assert q["scope"] == "adsread adsedit" and q["client_id"] == APP_ID
    # Until Allow, the read-only connection keeps working.
    assert (await get_connection(db, REDDIT)).status == "connected"
    r = await client.get("/api/v1/admin/ad-spend/reddit/callback",
                         params={"state": state, "code": CODE})
    assert r.status_code == 303 and r.headers["location"].endswith("reddit=reconnected")
    conn = await get_connection(db, REDDIT)
    assert conn.status == "connected" and conn.granted_scope == "adsedit adsread"
    from src.ad_platform_connections import unseal
    assert unseal(conn.refresh_token_enc) == NEW_REFRESH
    assert unseal(conn.account_id_enc) == ACCOUNT
    [revoked] = [c for c in fake.calls if c.url.path == "/api/v1/revoke_token"]
    assert parse_qs(revoked.content.decode())["token"] == [REFRESH]
    status = (await client.get("/api/v1/admin/ad-spend/reddit", headers=_auth(admin))).json()
    assert status["can_edit"] is True and status["edit_scope_missing"] is False
    [entry] = (await db.execute(select(AuditLog).where(
        AuditLog.action == "admin.ad_spend.reddit.reconnected"))).scalars().all()
    assert entry.details["scope_before"] is None
    assert entry.details["scope_after"] == "adsedit adsread"
    for value in NEVER_SHOWN:
        assert value not in caplog.text and value not in str(status)


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["other_login", "read_raises", "no_access_token",
                                     "empty_account_list"])
async def test_reconnect_fails_closed(client, db, fake, failure):
    """The new token must itself read the connected ad account. Another login, an
    error, no access token or an empty account list: the NEW token is revoked, the old
    one kept, and the admin sees other_account."""
    await _connect(db, scope=None)
    if failure == "other_login":
        fake.readable = {"a2_unrelated"}
    elif failure == "read_raises":
        fake.account_read_raises = True
    elif failure == "no_access_token":
        fake.exchange_access = None
    else:
        fake.accounts = []
        fake.readable = set()
    admin = await _person(db, admin=True)
    state, _ = await _reconnect_state(client, admin)
    r = await client.get("/api/v1/admin/ad-spend/reddit/callback",
                         params={"state": state, "code": CODE})
    assert r.headers["location"].endswith("reason=other_account")
    conn = await get_connection(db, REDDIT)
    from src.ad_platform_connections import unseal
    assert unseal(conn.refresh_token_enc) == REFRESH and conn.granted_scope is None
    revoked = [parse_qs(c.content.decode())["token"][0] for c in fake.calls
               if c.url.path == "/api/v1/revoke_token"]
    assert revoked == [NEW_REFRESH]
    [entry] = (await db.execute(select(AuditLog).where(
        AuditLog.action == "admin.ad_spend.reddit.reconnect_refused"))).scalars().all()
    assert entry.entity_id == admin.id


@pytest.mark.asyncio
async def test_reconnect_keeps_new_token_when_revoking_the_old_fails(client, db, fake):
    """The new token is stored and committed before the old one is revoked; a failed
    revoke of the old one changes nothing."""
    await _connect(db, scope=None)
    fake.revoke_raises_for = {REFRESH}
    admin = await _person(db, admin=True)
    state, _ = await _reconnect_state(client, admin)
    r = await client.get("/api/v1/admin/ad-spend/reddit/callback",
                         params={"state": state, "code": CODE})
    assert r.headers["location"].endswith("reddit=reconnected")
    conn = await get_connection(db, REDDIT)
    from src.ad_platform_connections import unseal
    assert unseal(conn.refresh_token_enc) == NEW_REFRESH
    assert conn.granted_scope == "adsedit adsread"


@pytest.mark.asyncio
async def test_reconnect_that_still_gets_read_only_says_so(client, db, fake):
    await _connect(db, scope=None)
    fake.exchange_scope = "adsread"
    admin = await _person(db, admin=True)
    state, _ = await _reconnect_state(client, admin)
    r = await client.get("/api/v1/admin/ad-spend/reddit/callback",
                         params={"state": state, "code": CODE})
    assert r.headers["location"].endswith("reddit=read_only")
    assert (await get_connection(db, REDDIT)).granted_scope == "adsread"


@pytest.mark.asyncio
async def test_reconnect_needs_a_live_connection(client, db, fake):
    admin = await _person(db, admin=True)
    r = await client.post("/api/v1/admin/ad-spend/reddit/reconnect", headers=_auth(admin))
    assert r.status_code == 409


# --- dashboard sign-in only ---------------------------------------------------------


async def _api_key(db, owner: Entity, *, org: bool = False) -> str:
    from src.api.agent_service import generate_api_key, hash_api_key
    from src.models import APIKey, Organization

    org_id = None
    if org:
        o = Organization(id=uuid.uuid4(), name=f"org-{uuid.uuid4().hex[:6]}",
                         display_name="Org", created_by=owner.id)
        db.add(o)
        await db.flush()
        org_id = o.id
    key = generate_api_key()
    db.add(APIKey(id=uuid.uuid4(), entity_id=owner.id, key_hash=hash_api_key(key),
                  label="org" if org else "default", is_active=True,
                  organization_id=org_id))
    await db.flush()
    return key


@pytest.mark.asyncio
@pytest.mark.parametrize("org", [False, True])
async def test_admin_api_key_is_refused(client, db, fake, org):
    """An admin's own API key, or an org key an admin created, gets 403 on every
    Reddit money route, with or without a valid session alongside it."""
    await _connect(db)
    admin = await _person(db, admin=True)
    key = await _api_key(db, admin, org=org)
    routes = [("GET", f"{BASE}/campaigns", None),
              ("POST", "/api/v1/admin/ad-spend/reddit/reconnect", None), *EDIT_ROUTES]
    for method, path, body in routes:
        r = await client.request(method, path, json=body, headers={"X-API-Key": key})
        assert r.status_code == 403, (method, path, r.text)
        r = await client.request(method, path, json=body,
                                 headers={"X-API-Key": key, **_auth(admin)})
        assert r.status_code == 403, (method, path)
    assert fake.calls == []


# --- tokens rotated mid-request -----------------------------------------------------


@pytest.mark.asyncio
async def test_rotated_token_is_committed_before_the_edit(client, db, fake, monkeypatch):
    """Reddit rotates the refresh token, then the PATCH fails: the rotated token was
    already committed (before the PATCH), so a rollback cannot drop it."""
    await _connect(db)
    fake.new_refresh = ROTATED
    fake.patch_status = 500
    real_commit = db.commit

    async def spy_commit():
        fake.events.append("commit")
        await real_commit()

    monkeypatch.setattr(db, "commit", spy_commit)
    admin = await _person(db, admin=True)
    r = await client.post(f"{BASE}/campaigns/c_cbo/status", headers=_auth(admin),
                          json={"status": "PAUSED"})
    assert r.status_code == 502
    events = fake.events
    assert events.index("refresh") < events.index("commit") < events.index("patch")
    from src.ad_platform_connections import unseal
    assert unseal((await get_connection(db, REDDIT)).refresh_token_enc) == ROTATED
    [refused] = await _audits(db, "campaign_status_refused")
    assert refused.details["status_code"] == 502
    assert refused.details["requested"] == {"configured_status": "PAUSED"}


# --- huge numbers, totals across ad groups, refused attempts ------------------------


@pytest.mark.asyncio
async def test_huge_numbers_answer_422(client, db, fake):
    await _connect(db)
    admin = await _person(db, admin=True)
    for path, field in ((f"{BASE}/campaigns/c_cbo/daily-budget", "daily_budget_usd"),
                        (f"{BASE}/ad-groups/g_a/daily-budget", "daily_budget_usd"),
                        (f"{BASE}/campaigns/c_cbo/spend-cap", "spend_cap_usd")):
        for big in (1e308, 1e30, 123456789012.345):
            r = await client.post(path, headers=_auth(admin), json={field: big})
            assert r.status_code == 422, (path, big, r.text)
    assert fake.calls == []
    refused = await _audits(db, "daily_budget_refused") + \
        await _audits(db, "spend_cap_refused")
    assert len(refused) == 9 and all(e.details["status_code"] == 422 for e in refused)


@pytest.mark.asyncio
async def test_ad_groups_together_stay_within_the_daily_max(client, db, fake):
    """c_many budgets per ad group: g_c is $150/day (g_b is a lifetime budget and does
    not count), so g_a may go to $50/day but not $50.01."""
    await _connect(db)
    admin = await _person(db, admin=True)
    url = f"{BASE}/ad-groups/g_a/daily-budget"
    r = await client.post(url, headers=_auth(admin), json={"daily_budget_usd": 50.01})
    assert r.status_code == 422 and "$200.01" in r.json()["detail"]
    assert fake.patches() == []
    [refused] = await _audits(db, "daily_budget_refused")
    assert refused.entity_id == admin.id
    assert refused.details["id"] == "g_a"
    assert refused.details["requested"] == {"daily_budget_usd": 50.01}
    r = await client.post(url, headers=_auth(admin), json={"daily_budget_usd": 50})
    assert r.status_code == 200, r.text
    assert fake.patches() == [("/api/v3/ad_groups/g_a", {"data": {"goal_value": 50 * M}})]


@pytest.mark.asyncio
async def test_refused_edits_are_audited(client, db, fake):
    await _connect(db, scope=None)
    fake.refresh_scope = "adsread"
    admin = await _person(db, admin=True)
    r = await client.post(f"{BASE}/campaigns/c_cbo/spend-cap", headers=_auth(admin),
                          json={"spend_cap_usd": 250})
    assert r.status_code == 409
    [entry] = await _audits(db, "spend_cap_refused")
    assert entry.details["status_code"] == 409
    assert entry.details["reason"].startswith("Reconnect to allow edits")
    assert entry.details["requested"] == {"spend_cap_usd": 250}
    for value in NEVER_SHOWN:
        assert value not in json.dumps(entry.details)
