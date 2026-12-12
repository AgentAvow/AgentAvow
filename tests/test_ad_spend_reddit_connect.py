"""Connect Reddit Ads from /admin-dashboard (src/api/ad_platform_router.py): the OAuth
consent with a single-use state, credentials encrypted at rest, the sync reading the
dashboard connection before the env settings, Sync now and Disconnect. No network:
Reddit is an httpx.MockTransport."""
from __future__ import annotations

import base64
import logging
import time
import uuid
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
import pytest_asyncio
from cryptography.fernet import Fernet
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, text

import src.api.ad_platform_router as router_mod
import src.jobs.reddit_ads_spend as job
from src import encryption
from src.ad_platform_connections import REDDIT, get_connection
from src.api.auth_service import create_access_token
from src.config import settings
from src.database import get_db
from src.main import app
from src.models import AdSpend, Entity, EntityType

APP_ID = "AppId_" + "q" * 16
SECRET = "Sekret_" + "z" * 24
CODE = "consentcode_" + "c" * 20
REFRESH = "dbrefresh-" + "r" * 30
ROTATED = "dbrotated-" + "n" * 30
ACCESS = "dbaccess-" + "a" * 30
ENV_ID = "EnvAppId_" + "e" * 10
ENV_SECRET = "EnvSecret_" + "e" * 20
ENV_REFRESH = "envrefresh-" + "e" * 20
ACCOUNT = "a2_dbaccount"
ENV_ACCOUNT = "a2_envaccount"
SUFFIX = uuid.uuid4().hex[:6]
CAMPAIGN = f"2026-12-connect-{SUFFIX}"
NEVER_SHOWN = (SECRET, REFRESH, ROTATED, ACCESS, CODE, ENV_SECRET, ENV_REFRESH)
BASE = "/api/v1/admin/ad-spend/reddit"


def _basic(user: str, pw: str) -> str:
    return "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()


class FakeReddit:
    """Answers like Reddit's token, revoke, businesses and ads endpoints."""

    def __init__(self, accounts=None, exchange_status=200, new_refresh=None):
        self.accounts = [{"id": ACCOUNT, "name": "AgentAvow ads"}] if accounts is None \
            else accounts
        self.exchange_status = exchange_status
        self.new_refresh = new_refresh
        # What GET /ad_accounts/{id} answers as the name (None: a 404).
        self.account_names: dict[str, str | None] = {}
        self.calls: list[httpx.Request] = []

    def forms(self, grant: str) -> list[tuple[httpx.Request, dict]]:
        out = []
        for r in self.calls:
            if r.url.path == "/api/v1/access_token":
                form = {k: v[0] for k, v in parse_qs(r.content.decode()).items()}
                if form.get("grant_type") == grant:
                    out.append((r, form))
        return out

    def __call__(self, req: httpx.Request) -> httpx.Response:
        self.calls.append(req)
        host, path = req.url.host, req.url.path
        assert req.url.scheme == "https" and host in job.ALLOWED_HOSTS
        if host == "www.reddit.com" and path == "/api/v1/access_token":
            form = {k: v[0] for k, v in parse_qs(req.content.decode()).items()}
            if form["grant_type"] == "authorization_code":
                if self.exchange_status != 200:
                    return httpx.Response(self.exchange_status, json={"error": "invalid"})
                return httpx.Response(200, json={
                    "access_token": ACCESS, "refresh_token": REFRESH, "token_type": "bearer",
                    "expires_in": 86400, "scope": "adsread"})
            body = {"access_token": ACCESS, "token_type": "bearer", "expires_in": 86400}
            if self.new_refresh:
                body["refresh_token"] = self.new_refresh
            return httpx.Response(200, json=body)
        if host == "www.reddit.com" and path == "/api/v1/revoke_token":
            return httpx.Response(204)
        assert req.headers["Authorization"] == f"Bearer {ACCESS}"
        if path == "/api/v3/me/businesses":
            return httpx.Response(200, json={"data": [{"id": "biz_1"}],
                                             "pagination": {"next_url": None}})
        if path == "/api/v3/businesses/biz_1/ad_accounts":
            return httpx.Response(200, json={"data": self.accounts,
                                             "pagination": {"next_url": None}})
        for acct in (ACCOUNT, ENV_ACCOUNT):
            base = f"/api/v3/ad_accounts/{acct}"
            if path == base and req.method == "GET":
                if self.account_names.get(acct) is None:
                    return httpx.Response(404, json={})
                return httpx.Response(200, json={"data": {
                    "id": acct, "name": self.account_names[acct]}})
            if path == f"{base}/reports":
                return httpx.Response(200, json={"data": {"metrics": [
                    {"ad_id": "1", "campaign_id": "9", "date": "2026-12-08",
                     "spend": 3_000_000, "impressions": 10, "clicks": 1}]},
                    "pagination": {"next_url": None}})
            if path == f"{base}/ads":
                return httpx.Response(200, json={"data": [
                    {"id": "1", "name": f"ad-{acct}", "campaign_id": "9"}],
                    "pagination": {"next_url": None}})
            if path == f"{base}/campaigns":
                return httpx.Response(200, json={"data": [{"id": "9", "name": CAMPAIGN}],
                                                 "pagination": {"next_url": None}})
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
def env(monkeypatch):
    """Encryption key on, Redis faked, Reddit faked, no env Reddit credentials."""
    monkeypatch.setattr(settings, "webhook_encryption_key", Fernet.generate_key().decode())
    monkeypatch.setattr(encryption, "_fernet", None)
    for name in ("client_id", "client_secret", "refresh_token", "account_id"):
        monkeypatch.setattr(settings, f"reddit_ads_{name}", "")
    redis = FakeRedis()
    import src.redis_client

    # The OAuth state lives on the security Redis; the main one must stay untouched.
    main = FakeRedis()
    monkeypatch.setattr(src.redis_client, "get_security_redis", lambda: redis)
    monkeypatch.setattr(src.redis_client, "get_redis", lambda: main)
    fake = FakeReddit()
    fake.security_redis = redis
    fake.main_redis = main
    monkeypatch.setattr(router_mod, "HTTP_TRANSPORT", httpx.MockTransport(fake))
    yield fake
    encryption._fernet = None  # do not leak the test key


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
               email=f"rc-{eid.hex[:8]}@example.com", email_verified=True,
               did_web=f"did:web:agentgraph.co:users:{eid}", is_admin=admin,
               is_admin_viewer=viewer)
    db.add(e)
    await db.flush()
    return e


def _auth(e: Entity) -> dict:
    return {"Authorization": f"Bearer {create_access_token(e.id, 'human')}"}


async def _start(client, admin) -> str:
    r = await client.post(f"{BASE}/connect", headers=_auth(admin),
                          json={"client_id": APP_ID, "client_secret": SECRET})
    assert r.status_code == 200, r.text
    return parse_qs(urlsplit(r.json()["authorize_url"]).query)["state"][0]


async def _callback(client, **params) -> httpx.Response:
    return await client.get(f"{BASE}/callback", params=params)


def _redirect(r: httpx.Response) -> dict:
    assert r.status_code == 303
    loc = urlsplit(r.headers["location"])
    assert loc.path == "/admin-dashboard" and not loc.netloc
    return {k: v[0] for k, v in parse_qs(loc.query).items()}


async def _raw_row(db) -> str:
    """Every column of the stored connection as text, straight from Postgres."""
    row = (await db.execute(text(
        "SELECT row_to_json(c)::text FROM ad_platform_connections c "
        "WHERE platform = 'reddit'"))).scalar_one_or_none()
    return row or ""


# --- admin only ---------------------------------------------------------------------


@pytest.mark.asyncio
async def test_every_route_is_full_admin_only(client, db, env):
    user = await _person(db)
    viewer = await _person(db, viewer=True)
    routes = [("GET", BASE, None), ("POST", f"{BASE}/connect",
                                     {"client_id": APP_ID, "client_secret": SECRET}),
              ("POST", f"{BASE}/account", {"account_id": ACCOUNT}),
              ("POST", f"{BASE}/sync", None), ("DELETE", BASE, None)]
    for method, path, body in routes:
        r = await client.request(method, path, json=body)
        assert r.status_code == 401, (method, path)
        for who in (user, viewer):
            r = await client.request(method, path, json=body, headers=_auth(who))
            assert r.status_code == 403, (method, path)
    assert await get_connection(db, REDDIT) is None


# --- connect ------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_connect_returns_consent_url_and_stores_only_ciphertext(client, db, env):
    admin = await _person(db, admin=True)
    r = await client.post(f"{BASE}/connect", headers=_auth(admin),
                          json={"client_id": APP_ID, "client_secret": SECRET})
    assert r.status_code == 200
    assert SECRET not in r.text
    url = urlsplit(r.json()["authorize_url"])
    assert (url.scheme, url.netloc, url.path) == ("https", "www.reddit.com",
                                                  "/api/v1/authorize")
    q = {k: v[0] for k, v in parse_qs(url.query).items()}
    assert q["client_id"] == APP_ID and q["response_type"] == "code"
    assert q["duration"] == "permanent" and q["scope"] == "adsread adsedit"
    assert q["redirect_uri"] == \
        "https://agentavow.com/api/v1/admin/ad-spend/reddit/callback"
    assert len(q["state"]) >= 40
    raw = await _raw_row(db)
    assert '"status":"pending"' in raw
    assert APP_ID not in raw and SECRET not in raw and "enc:" in raw
    status = await client.get(BASE, headers=_auth(admin))
    assert status.json()["status"] == "pending"
    assert SECRET not in status.text and APP_ID not in status.text


@pytest.mark.asyncio
async def test_connect_refuses_without_encryption_key(client, db, env, monkeypatch):
    monkeypatch.setattr(settings, "webhook_encryption_key", None)
    monkeypatch.setattr(encryption, "_fernet", None)
    admin = await _person(db, admin=True)
    r = await client.post(f"{BASE}/connect", headers=_auth(admin),
                          json={"client_id": APP_ID, "client_secret": SECRET})
    assert r.status_code == 503
    assert await get_connection(db, REDDIT) is None


@pytest.mark.asyncio
async def test_connect_rejects_malformed_values(client, db, env):
    admin = await _person(db, admin=True)
    r = await client.post(f"{BASE}/connect", headers=_auth(admin),
                          json={"client_id": "has space", "client_secret": SECRET})
    assert r.status_code == 422
    r = await client.post(f"{BASE}/connect", headers=_auth(admin),
                          json={"client_id": APP_ID, "client_secret": "x"})
    assert r.status_code == 422 and "x" not in r.json()["detail"].split()


# --- callback -----------------------------------------------------------------------


@pytest.mark.asyncio
async def test_full_flow_one_account_connects(client, db, env, caplog):
    caplog.set_level(logging.DEBUG)
    admin = await _person(db, admin=True)
    state = await _start(client, admin)
    r = await _callback(client, state=state, code=CODE)
    assert _redirect(r) == {"reddit": "connected"}
    [(req, form)] = env.forms("authorization_code")
    assert req.headers["Authorization"] == _basic(APP_ID, SECRET)
    assert form["code"] == CODE and form["redirect_uri"] == settings.reddit_ads_redirect_uri
    raw = await _raw_row(db)
    for plain in (APP_ID, SECRET, REFRESH, ACCOUNT, ACCESS):
        assert plain not in raw
    status = (await client.get(BASE, headers=_auth(admin))).json()
    assert status["status"] == "connected"
    assert status["account_id"] == ACCOUNT and status["account_name"] == "AgentAvow ads"
    for value in NEVER_SHOWN:
        assert value not in str(status)
        assert value not in caplog.text


@pytest.mark.asyncio
async def test_state_lives_on_the_security_redis(client, db, env):
    """The OAuth state goes to the noeviction security Redis, never the main one, and
    records the admin who started the connect."""
    import json as _json

    admin = await _person(db, admin=True)
    state = await _start(client, admin)
    key = router_mod._state_key(state)
    assert key in env.security_redis.data
    assert not any(k.startswith(router_mod.STATE_KEY) for k in env.main_redis.data)
    assert _json.loads(env.security_redis.data[key])["admin_id"] == str(admin.id)
    assert state not in env.security_redis.data[key]  # the key is a hash of the state
    assert _redirect(await _callback(client, state=state, code=CODE))["reddit"] == \
        "connected"
    assert key not in env.security_redis.data  # consumed


@pytest.mark.asyncio
async def test_state_is_single_use(client, db, env):
    admin = await _person(db, admin=True)
    state = await _start(client, admin)
    assert _redirect(await _callback(client, state=state, code=CODE))["reddit"] == \
        "connected"
    again = _redirect(await _callback(client, state=state, code=CODE))
    assert again == {"reddit": "error", "reason": "state"}
    assert len(env.forms("authorization_code")) == 1


@pytest.mark.asyncio
async def test_unknown_or_missing_state_never_reaches_reddit(client, db, env):
    admin = await _person(db, admin=True)
    await _start(client, admin)
    for params in ({"code": CODE}, {"state": "x" * 43, "code": CODE},
                   {"state": "bad state!", "code": CODE}):
        assert _redirect(await _callback(client, **params))["reason"] == "state"
    assert env.calls == []


@pytest.mark.asyncio
async def test_expired_state_is_refused(client, db, env, monkeypatch):
    admin = await _person(db, admin=True)
    state = await _start(client, admin)
    later = time.time() + router_mod.STATE_TTL_SECONDS + 5
    monkeypatch.setattr(router_mod.time, "time", lambda: later)
    assert _redirect(await _callback(client, state=state, code=CODE))["reason"] == "state"
    assert env.calls == []


@pytest.mark.asyncio
async def test_state_bound_to_admin_who_is_no_longer_admin(client, db, env):
    admin = await _person(db, admin=True)
    state = await _start(client, admin)
    admin.is_admin = False
    await db.flush()
    assert _redirect(await _callback(client, state=state, code=CODE))["reason"] == \
        "not_admin"
    assert env.calls == []


@pytest.mark.asyncio
async def test_state_of_one_admin_cannot_finish_anothers_connect(client, db, env):
    first = await _person(db, admin=True)
    second = await _person(db, admin=True)
    stale = await _start(client, first)
    await _start(client, second)  # the second admin's connect replaced the first
    assert _redirect(await _callback(client, state=stale, code=CODE))["reason"] == \
        "not_started"
    assert env.calls == []


@pytest.mark.asyncio
async def test_declined_consent(client, db, env):
    admin = await _person(db, admin=True)
    state = await _start(client, admin)
    r = await _callback(client, state=state, error="access_denied")
    assert _redirect(r) == {"reddit": "error", "reason": "denied"}
    assert (await get_connection(db, REDDIT)).status == "pending"


@pytest.mark.asyncio
async def test_failed_code_exchange_stores_no_token(client, db, env, caplog):
    env.exchange_status = 401
    admin = await _person(db, admin=True)
    state = await _start(client, admin)
    r = await _callback(client, state=state, code=CODE)
    assert _redirect(r)["reason"] == "token_exchange"
    conn = await get_connection(db, REDDIT)
    assert conn.status == "pending" and conn.refresh_token_enc is None
    assert "HTTP 401" in conn.last_error
    for value in NEVER_SHOWN:
        assert value not in caplog.text


@pytest.mark.asyncio
async def test_several_accounts_admin_chooses(client, db, env):
    env.accounts = [{"id": ACCOUNT, "name": "Main"}, {"id": "a2_other", "name": "Other"}]
    admin = await _person(db, admin=True)
    state = await _start(client, admin)
    assert _redirect(await _callback(client, state=state, code=CODE))["reddit"] == \
        "connected"
    status = (await client.get(BASE, headers=_auth(admin))).json()
    assert status["status"] == "choose_account"
    assert {a["id"] for a in status["accounts"]} == {ACCOUNT, "a2_other"}
    raw = await _raw_row(db)
    assert "a2_other" not in raw
    r = await client.post(f"{BASE}/account", headers=_auth(admin),
                          json={"account_id": "a2_notmine"})
    assert r.status_code == 422
    r = await client.post(f"{BASE}/account", headers=_auth(admin),
                          json={"account_id": "a2_other"})
    assert r.status_code == 200
    assert r.json()["status"] == "connected" and r.json()["account_name"] == "Other"


@pytest.mark.asyncio
async def test_no_accounts_found_lets_the_admin_type_one(client, db, env):
    env.accounts = []
    admin = await _person(db, admin=True)
    state = await _start(client, admin)
    await _callback(client, state=state, code=CODE)
    assert (await client.get(BASE, headers=_auth(admin))).json()["status"] == \
        "choose_account"
    r = await client.post(f"{BASE}/account", headers=_auth(admin),
                          json={"account_id": ACCOUNT})
    assert r.json()["status"] == "connected" and r.json()["account_id"] == ACCOUNT


def _account_lookups(env) -> list[httpx.Request]:
    return [c for c in env.calls if c.method == "GET"
            and c.url.path.startswith("/api/v3/ad_accounts/")
            and c.url.path.count("/") == 4]


@pytest.mark.asyncio
async def test_picking_a_listed_account_uses_its_name_without_a_lookup(client, db, env):
    env.accounts = [{"id": ACCOUNT, "name": "Main"}, {"id": "a2_other", "name": "Other"}]
    admin = await _person(db, admin=True)
    await _callback(client, state=await _start(client, admin), code=CODE)
    env.calls.clear()
    r = await client.post(f"{BASE}/account", headers=_auth(admin),
                          json={"account_id": ACCOUNT})
    assert r.json()["account_name"] == "Main"
    assert env.calls == []  # the choice's own name, no call to Reddit


@pytest.mark.asyncio
async def test_typed_account_id_gets_its_name_from_reddit(client, db, env, caplog):
    caplog.set_level(logging.DEBUG)
    env.accounts = []
    env.account_names[ACCOUNT] = "AgentAvow ads"
    env.new_refresh = ROTATED
    admin = await _person(db, admin=True)
    await _callback(client, state=await _start(client, admin), code=CODE)
    r = await client.post(f"{BASE}/account", headers=_auth(admin),
                          json={"account_id": ACCOUNT})
    assert r.status_code == 200, r.text
    assert r.json()["account_name"] == "AgentAvow ads"
    [lookup] = _account_lookups(env)
    assert lookup.url.path == f"/api/v3/ad_accounts/{ACCOUNT}"
    assert lookup.headers["Authorization"] == f"Bearer {ACCESS}"
    # The refresh token Reddit rotated during the lookup is the one kept (encrypted).
    raw = await _raw_row(db)
    assert ROTATED not in raw
    env.calls.clear()
    await client.post(f"{BASE}/sync", headers=_auth(admin))
    assert env.forms("refresh_token")[0][1]["refresh_token"] == ROTATED
    for value in NEVER_SHOWN:
        assert value not in caplog.text


@pytest.mark.asyncio
async def test_listed_accounts_without_names_get_the_name_looked_up(client, db, env):
    env.accounts = [{"id": ACCOUNT, "name": ""}, {"id": "a2_other", "name": ""}]
    env.account_names[ACCOUNT] = "Looked up"
    admin = await _person(db, admin=True)
    await _callback(client, state=await _start(client, admin), code=CODE)
    r = await client.post(f"{BASE}/account", headers=_auth(admin),
                          json={"account_id": ACCOUNT})
    assert r.json()["account_name"] == "Looked up"


@pytest.mark.asyncio
async def test_single_account_without_a_name_is_looked_up_on_connect(client, db, env):
    env.accounts = [{"id": ACCOUNT, "name": ""}]
    env.account_names[ACCOUNT] = "Only one"
    admin = await _person(db, admin=True)
    await _callback(client, state=await _start(client, admin), code=CODE)
    status = (await client.get(BASE, headers=_auth(admin))).json()
    assert status["status"] == "connected" and status["account_name"] == "Only one"


@pytest.mark.asyncio
async def test_name_lookup_failure_still_connects_and_the_sync_backfills(client, db, env):
    env.accounts = []
    admin = await _person(db, admin=True)
    await _callback(client, state=await _start(client, admin), code=CODE)
    r = await client.post(f"{BASE}/account", headers=_auth(admin),
                          json={"account_id": ACCOUNT})
    assert r.json()["status"] == "connected"
    assert r.json()["account_name"] is None and r.json()["account_id"] == ACCOUNT

    env.account_names[ACCOUNT] = "Backfilled"
    env.calls.clear()
    r = await client.post(f"{BASE}/sync", headers=_auth(admin))
    assert r.json()["status"] == "ok"
    assert len(env.forms("refresh_token")) == 1  # the sync's one token, reused
    status = (await client.get(BASE, headers=_auth(admin))).json()
    assert status["account_name"] == "Backfilled"

    # Once named, later syncs do not look it up again.
    env.calls.clear()
    await client.post(f"{BASE}/sync", headers=_auth(admin))
    assert _account_lookups(env) == []


@pytest.mark.asyncio
async def test_connect_refused_while_connected(client, db, env):
    admin = await _person(db, admin=True)
    await _callback(client, state=await _start(client, admin), code=CODE)
    r = await client.post(f"{BASE}/connect", headers=_auth(admin),
                          json={"client_id": APP_ID, "client_secret": SECRET})
    assert r.status_code == 409


# --- the sync, Sync now and Disconnect ----------------------------------------------


@pytest.mark.asyncio
async def test_sync_prefers_dashboard_connection_then_env(client, db, env, monkeypatch,
                                                          caplog):
    caplog.set_level(logging.DEBUG)
    monkeypatch.setattr(settings, "reddit_ads_client_id", ENV_ID)
    monkeypatch.setattr(settings, "reddit_ads_client_secret", ENV_SECRET)
    monkeypatch.setattr(settings, "reddit_ads_refresh_token", ENV_REFRESH)
    monkeypatch.setattr(settings, "reddit_ads_account_id", ENV_ACCOUNT)
    admin = await _person(db, admin=True)
    await _callback(client, state=await _start(client, admin), code=CODE)
    env.calls.clear()
    env.new_refresh = ROTATED

    r = await client.post(f"{BASE}/sync", headers=_auth(admin))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "ok" and body["credentials_from"] == "db"
    assert body["imported"] == 1
    [(req, form)] = env.forms("refresh_token")
    assert req.headers["Authorization"] == _basic(APP_ID, SECRET)
    assert form["refresh_token"] == REFRESH
    assert any(f"/ad_accounts/{ACCOUNT}/reports" in c.url.path for c in env.calls)
    # The rotated token is kept on the row, encrypted.
    raw = await _raw_row(db)
    assert ROTATED not in raw and REFRESH not in raw
    status = (await client.get(BASE, headers=_auth(admin))).json()
    assert status["last_sync_at"] and status["last_error"] is None
    env.calls.clear()
    await client.post(f"{BASE}/sync", headers=_auth(admin))
    assert env.forms("refresh_token")[0][1]["refresh_token"] == ROTATED

    # Disconnect: the token is revoked at Reddit and the row is gone.
    env.calls.clear()
    r = await client.delete(BASE, headers=_auth(admin))
    assert r.json() == {"status": "not_connected", "revoked": True}
    [rev] = [c for c in env.calls if c.url.path == "/api/v1/revoke_token"]
    assert rev.headers["Authorization"] == _basic(APP_ID, SECRET)
    assert parse_qs(rev.content.decode())["token"] == [ROTATED]
    assert await get_connection(db, REDDIT) is None
    assert await _raw_row(db) == ""

    # With the row gone the env settings are the credentials again.
    env.calls.clear()
    out = await job.run_reddit_ads_sync(db, transport=httpx.MockTransport(env),
                                        now=datetime.now(timezone.utc))
    assert out["status"] == "ok" and out["credentials_from"] == "env"
    [(req, _)] = env.forms("refresh_token")
    assert req.headers["Authorization"] == _basic(ENV_ID, ENV_SECRET)
    assert any(f"/ad_accounts/{ENV_ACCOUNT}/reports" in c.url.path for c in env.calls)
    for value in NEVER_SHOWN:
        assert value not in caplog.text
        assert value not in body.__repr__()
    rows = (await db.execute(select(AdSpend).where(AdSpend.utm_campaign == CAMPAIGN))) \
        .scalars().all()
    assert rows


@pytest.mark.asyncio
async def test_pending_connection_does_not_replace_env(db, env, monkeypatch):
    """A connect started but never finished leaves the env credentials in charge."""
    from src.ad_platform_connections import seal
    from src.models import AdPlatformConnection

    monkeypatch.setattr(settings, "reddit_ads_client_id", ENV_ID)
    monkeypatch.setattr(settings, "reddit_ads_client_secret", ENV_SECRET)
    monkeypatch.setattr(settings, "reddit_ads_refresh_token", ENV_REFRESH)
    monkeypatch.setattr(settings, "reddit_ads_account_id", ENV_ACCOUNT)
    db.add(AdPlatformConnection(id=uuid.uuid4(), platform=REDDIT, status="pending",
                                client_id_enc=seal(APP_ID), client_secret_enc=seal(SECRET)))
    await db.flush()
    creds = await job.load_creds(db)
    assert creds.source == "env" and creds.client_id == ENV_ID
    assert SECRET not in repr(creds) and ENV_SECRET not in repr(creds)


@pytest.mark.asyncio
async def test_sync_failure_is_recorded_on_the_connection(client, db, env, monkeypatch):
    admin = await _person(db, admin=True)
    await _callback(client, state=await _start(client, admin), code=CODE)

    def broken(req):
        return httpx.Response(401, json={})

    monkeypatch.setattr(router_mod, "HTTP_TRANSPORT", httpx.MockTransport(broken))
    r = await client.post(f"{BASE}/sync", headers=_auth(admin))
    assert r.json()["status"] == "failed" and "HTTP 401" in r.json()["error"]
    assert "HTTP 401" in (await client.get(BASE, headers=_auth(admin))).json()["last_error"]


@pytest.mark.asyncio
async def test_sync_now_without_any_credentials(client, db, env):
    admin = await _person(db, admin=True)
    r = await client.post(f"{BASE}/sync", headers=_auth(admin))
    assert r.status_code == 409


@pytest.mark.asyncio
async def test_disconnect_when_nothing_connected(client, db, env):
    admin = await _person(db, admin=True)
    r = await client.delete(BASE, headers=_auth(admin))
    assert r.json() == {"status": "not_connected", "revoked": False}


def test_only_reddit_hosts_are_called():
    assert job.checked_url("https://ads-api.reddit.com/api/v3/x")
    for bad in ("http://www.reddit.com/api/v1/access_token", "https://evil.example/x",
                "https://ads-api.reddit.com.evil.example/x",
                "https://www.reddit.com:8443/api/v1/access_token"):
        with pytest.raises(job.RedditAdsError):
            job.checked_url(bad)


def test_callback_needs_no_bearer_but_is_documented():
    """The callback is the Reddit app's Redirect URL: it lives under /api/v1 and is in
    the committed API document."""
    import json
    from pathlib import Path

    doc = json.loads(Path("docs/api/openapi.json").read_text())
    assert "/api/v1/admin/ad-spend/reddit/callback" in doc["paths"]
