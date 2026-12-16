"""Connect Google Search Console from the admin tile (src/api/admin_gsc_router.py,
src/gsc_report.py): a read-only Google consent with a single-use state bound to the
admin, the granted scope checked, the refresh token sealed at rest, the stored
connection used before GSC_SERVICE_ACCOUNT_JSON, invalid_grant recorded as a failed run
that asks for a reconnect, and Disconnect. No network: Google is an
httpx.MockTransport."""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import time
import uuid
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
import pytest_asyncio
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, text

import src.api.admin_gsc_router as router_mod
from src import encryption
from src import gsc_report as g
from src.ad_platform_connections import GOOGLE_SEARCH_CONSOLE, get_connection, seal, unseal
from src.api.auth_service import create_access_token
from src.config import settings
from src.database import get_db
from src.main import app
from src.models import AdPlatformConnection, AuditLog, Entity, EntityType, GscRun

CLIENT_ID = "1234-gsc.apps.googleusercontent.com"
CLIENT_SECRET = "GOCSPX-" + "s" * 24
CODE = "4/0consentcode_" + "c" * 20
REFRESH = "1//0gscrefresh-" + "r" * 30
ACCESS = "ya29.gscaccess-" + "a" * 30
EMAIL = "owner@example.com"
SIGNIN_ID = "9999-signin.apps.googleusercontent.com"
SIGNIN_SECRET = "GOCSPX-signin-" + "x" * 16
# state -> the cookie value the connect answer set (what the browser would send back).
COOKIES: dict[str, str] = {}
NEVER_SHOWN = (CLIENT_SECRET, CODE, REFRESH, ACCESS)
BASE = "/api/v1/admin/search-console/google"
REPORT = "/api/v1/admin/search-console"
TOOL_URLS = [f"https://agentavow.com/check/github/o/r{i}" for i in range(2)]

_RSA = rsa.generate_private_key(public_exponent=65537, key_size=2048)
SA_KEY = base64.b64encode(json.dumps({
    "type": "service_account", "client_email": "gsc@proj.iam.gserviceaccount.com",
    "private_key": _RSA.private_bytes(serialization.Encoding.PEM,
                                      serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()).decode(),
}).encode()).decode()


class FakeGoogle:
    """Answers like Google's token, tokeninfo and revoke endpoints and Search Console."""

    def __init__(self):
        self.scope = g.SCOPE
        self.exchange_status = 200
        self.refresh_error: str | None = None
        self.send_refresh = True
        self.email: str | None = EMAIL
        self.calls: list[httpx.Request] = []

    def forms(self, url: str) -> list[dict]:
        return [{k: v[0] for k, v in parse_qs(r.content.decode()).items()}
                for r in self.calls if str(r.url) == url]

    def grants(self, grant: str) -> list[dict]:
        return [f for f in self.forms(g.TOKEN_URL) if f.get("grant_type") == grant]

    def __call__(self, req: httpx.Request) -> httpx.Response:
        self.calls.append(req)
        u = str(req.url)
        if u == g.TOKEN_URL:
            form = {k: v[0] for k, v in parse_qs(req.content.decode()).items()}
            if form["grant_type"] == "authorization_code":
                if self.exchange_status != 200:
                    return httpx.Response(self.exchange_status,
                                          json={"error": "invalid_grant"})
                body = {"access_token": ACCESS, "expires_in": 3599, "scope": self.scope,
                        "token_type": "Bearer"}
                if self.send_refresh:
                    body["refresh_token"] = REFRESH
                return httpx.Response(200, json=body)
            if form["grant_type"] == "refresh_token":
                if self.refresh_error:
                    return httpx.Response(400, json={
                        "error": self.refresh_error,
                        "error_description": "Token has been expired or revoked."})
                return httpx.Response(200, json={"access_token": ACCESS,
                                                 "expires_in": 3599, "scope": g.SCOPE})
            # A service account JWT grant.
            return httpx.Response(200, json={"access_token": "sa-token",
                                             "expires_in": 3600})
        if u == g.TOKENINFO_URL:
            info = {"scope": self.scope, "expires_in": 3500}
            if self.email:
                info["email"] = self.email
            return httpx.Response(200, json=info)
        if u == g.REVOKE_URL:
            return httpx.Response(200)
        if u == g.PAGES_SITEMAP_URL:
            return httpx.Response(200, text="<urlset><url><loc>https://agentavow.com/"
                                             "</loc></url></urlset>")
        if u == g.INSPECT_URL:
            return httpx.Response(200, json={"inspectionResult": {"indexStatusResult": {
                "verdict": "PASS", "coverageState": "Submitted and indexed"}}})
        if "searchAnalytics" in u:
            return httpx.Response(200, json={"rows": []})
        raise AssertionError(f"unexpected call {u}")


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
    """Encryption key on, Google client set, Redis and Google faked, no service account."""
    monkeypatch.setattr(settings, "webhook_encryption_key", Fernet.generate_key().decode())
    monkeypatch.setattr(encryption, "_fernet", None)
    monkeypatch.setattr(settings, "gsc_oauth_client_id", CLIENT_ID)
    monkeypatch.setattr(settings, "gsc_oauth_client_secret", CLIENT_SECRET)
    # The sign-in client is a different one and must never be used here.
    monkeypatch.setattr(settings, "google_client_id", SIGNIN_ID)
    monkeypatch.setattr(settings, "google_client_secret", SIGNIN_SECRET)
    monkeypatch.setattr(settings, "gsc_oauth_redirect_uri", None)
    monkeypatch.setattr(settings, "base_url", "https://agentavow.com")
    monkeypatch.setattr(settings, "gsc_service_account_json", None)
    COOKIES.clear()
    import src.redis_client

    security, main = FakeRedis(), FakeRedis()
    monkeypatch.setattr(src.redis_client, "get_security_redis", lambda: security)
    monkeypatch.setattr(src.redis_client, "get_redis", lambda: main)
    fake = FakeGoogle()
    fake.security_redis, fake.main_redis = security, main
    monkeypatch.setattr(router_mod, "HTTP_TRANSPORT", httpx.MockTransport(fake))

    async def fake_tool_urls(db):
        return list(TOOL_URLS)

    monkeypatch.setattr(g, "tool_urls", fake_tool_urls)
    g.forget_tokens()
    yield fake
    g.forget_tokens()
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
               email=f"gsc-{eid.hex[:8]}@example.com", email_verified=True,
               did_web=f"did:web:agentgraph.co:users:{eid}", is_admin=admin,
               is_admin_viewer=viewer)
    db.add(e)
    await db.flush()
    return e


def _auth(e: Entity) -> dict:
    return {"Authorization": f"Bearer {create_access_token(e.id, 'human')}"}


def _set_cookie(r: httpx.Response) -> tuple[str, str]:
    """(value, attributes lowercased) of the state cookie the answer sets."""
    [header] = [h for h in r.headers.get_list("set-cookie")
                if h.startswith(router_mod.STATE_COOKIE + "=")]
    first, _, attrs = header.partition(";")
    return first.split("=", 1)[1].strip('"'), attrs.lower()


async def _start(client, admin) -> tuple[str, dict]:
    r = await client.post(f"{BASE}/connect", headers=_auth(admin))
    assert r.status_code == 200, r.text
    q = {k: v[0] for k, v in parse_qs(urlsplit(r.json()["authorize_url"]).query).items()}
    COOKIES[q["state"]] = _set_cookie(r)[0]
    return q["state"], q


_SAME = object()


async def _callback(client, cookie=_SAME, **params) -> httpx.Response:
    """The callback as the browser that started the connect sends it (its cookie),
    unless ``cookie`` says otherwise (None: no cookie)."""
    if cookie is _SAME:
        cookie = COOKIES.get(params.get("state", ""))
    headers = {"Cookie": f"{router_mod.STATE_COOKIE}={cookie}"} if cookie else {}
    return await client.get(f"{BASE}/callback", params=params, headers=headers)


def _redirect(r: httpx.Response) -> dict:
    assert r.status_code == 303
    loc = urlsplit(r.headers["location"])
    assert loc.path == "/admin-dashboard" and not loc.netloc
    return {k: v[0] for k, v in parse_qs(loc.query).items()}


async def _raw_row(db) -> str:
    """Every column of the stored connection as text, straight from Postgres."""
    row = (await db.execute(text(
        "SELECT row_to_json(c)::text FROM ad_platform_connections c "
        "WHERE platform = 'google_search_console'"))).scalar_one_or_none()
    return row or ""


async def _connect(client, db) -> Entity:
    admin = await _person(db, admin=True)
    state, _ = await _start(client, admin)
    assert _redirect(await _callback(client, state=state, code=CODE)) == {"gsc": "connected"}
    return admin


async def _stored(db, refresh: str = REFRESH) -> None:
    db.add(AdPlatformConnection(
        id=uuid.uuid4(), platform=GOOGLE_SEARCH_CONSOLE, status="connected",
        client_id_enc=seal(CLIENT_ID), client_secret_enc=seal(""),
        refresh_token_enc=seal(refresh), account_name=EMAIL, granted_scope=g.SCOPE))
    await db.flush()


async def _nosleep(_):
    return None


# --- admin only ---------------------------------------------------------------------


@pytest.mark.asyncio
async def test_connect_and_disconnect_are_full_admin_only(client, db, env):
    user = await _person(db)
    viewer = await _person(db, viewer=True)
    for method, path in (("POST", f"{BASE}/connect"), ("DELETE", BASE)):
        assert (await client.request(method, path)).status_code == 401, path
        for who in (user, viewer):
            r = await client.request(method, path, headers=_auth(who))
            assert r.status_code == 403, (method, path)
    assert env.security_redis.data == {}


# --- connect ------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_consent_url_asks_for_read_only_search_console(client, db, env):
    admin = await _person(db, admin=True)
    r = await client.post(f"{BASE}/connect", headers=_auth(admin))
    assert r.status_code == 200 and CLIENT_SECRET not in r.text
    url = urlsplit(r.json()["authorize_url"])
    assert (url.scheme, url.netloc, url.path) == ("https", "accounts.google.com",
                                                  "/o/oauth2/v2/auth")
    q = {k: v[0] for k, v in parse_qs(url.query).items()}
    assert q["scope"] == "https://www.googleapis.com/auth/webmasters.readonly"
    assert q["client_id"] == CLIENT_ID and q["response_type"] == "code"
    assert q["access_type"] == "offline" and q["prompt"] == "consent"
    assert q["include_granted_scopes"] == "false"
    assert q["redirect_uri"] == \
        "https://agentavow.com/api/v1/admin/search-console/google/callback"
    assert len(q["state"]) >= 40
    assert r.json()["expires_in"] == router_mod.STATE_TTL_SECONDS
    assert SIGNIN_ID not in r.text


@pytest.mark.asyncio
async def test_redirect_uri_setting_overrides_base_url(client, db, env, monkeypatch):
    monkeypatch.setattr(settings, "base_url", "http://localhost:5173")
    admin = await _person(db, admin=True)
    _, q = await _start(client, admin)
    assert q["redirect_uri"] == \
        "http://localhost:5173/api/v1/admin/search-console/google/callback"
    monkeypatch.setattr(settings, "gsc_oauth_redirect_uri", "https://x.example/cb")
    _, q = await _start(client, admin)
    assert q["redirect_uri"] == "https://x.example/cb"


@pytest.mark.asyncio
async def test_connect_sets_a_browser_bound_cookie(client, db, env):
    admin = await _person(db, admin=True)
    r = await client.post(f"{BASE}/connect", headers=_auth(admin))
    state = parse_qs(urlsplit(r.json()["authorize_url"]).query)["state"][0]
    value, attrs = _set_cookie(r)
    assert value == hashlib.sha256(state.encode()).hexdigest() and state not in value
    assert "httponly" in attrs and "secure" in attrs and "samesite=lax" in attrs
    assert "max-age=600" in attrs
    assert "path=/api/v1/admin/search-console/google/callback" in attrs


@pytest.mark.asyncio
async def test_callback_without_or_with_another_browsers_cookie(client, db, env):
    admin = await _person(db, admin=True)
    state, _ = await _start(client, admin)
    other, _ = await _start(client, admin)
    for cookie in (None, "", COOKIES[other], "0" * 64):
        r = await _callback(client, cookie=cookie, state=state, code=CODE)
        assert _redirect(r) == {"gsc": "error", "reason": "browser"}
    assert env.calls == []
    # The state was not used up by the refused tries: the right browser still finishes.
    r = await _callback(client, state=state, code=CODE)
    assert _redirect(r) == {"gsc": "connected"}
    # And the cookie is cleared on the way back.
    [cleared] = [h for h in r.headers.get_list("set-cookie")
                 if h.startswith(router_mod.STATE_COOKIE + "=")]
    assert "max-age=0" in cleared.lower()
    assert "path=/api/v1/admin/search-console/google/callback" in cleared.lower()


@pytest.mark.asyncio
async def test_connect_refuses_without_encryption_key_or_client(client, db, env,
                                                                monkeypatch):
    admin = await _person(db, admin=True)
    monkeypatch.setattr(settings, "webhook_encryption_key", None)
    monkeypatch.setattr(encryption, "_fernet", None)
    r = await client.post(f"{BASE}/connect", headers=_auth(admin))
    assert r.status_code == 503 and "WEBHOOK_ENCRYPTION_KEY" in r.json()["detail"]
    monkeypatch.setattr(settings, "webhook_encryption_key", Fernet.generate_key().decode())
    monkeypatch.setattr(encryption, "_fernet", None)
    # No Search Console client: the sign-in client is set, but is never a fallback.
    monkeypatch.setattr(settings, "gsc_oauth_client_secret", None)
    r = await client.post(f"{BASE}/connect", headers=_auth(admin))
    assert r.status_code == 503
    assert "Search Console OAuth client not configured" in r.json()["detail"]
    assert env.security_redis.data == {}
    c = (await client.get(REPORT, headers=_auth(admin))).json()["connection"]
    assert c["oauth_client_configured"] is False and c["can_connect"] is False


@pytest.mark.asyncio
async def test_full_flow_stores_only_ciphertext(client, db, env, caplog):
    caplog.set_level(logging.DEBUG)
    admin = await _connect(client, db)
    [form] = env.grants("authorization_code")
    assert form["code"] == CODE and form["client_id"] == CLIENT_ID
    assert form["client_secret"] == CLIENT_SECRET
    assert form["redirect_uri"] == \
        "https://agentavow.com/api/v1/admin/search-console/google/callback"
    # tokeninfo is posted, so the access token stays out of every URL.
    assert all(ACCESS not in str(c.url) for c in env.calls)
    raw = await _raw_row(db)
    assert raw and "enc:" in raw
    for plain in (REFRESH, ACCESS, CLIENT_SECRET, CLIENT_ID):
        assert plain not in raw
    conn = await get_connection(db, GOOGLE_SEARCH_CONSOLE)
    assert conn.status == "connected" and unseal(conn.refresh_token_enc) == REFRESH
    assert unseal(conn.client_secret_enc) == ""
    assert unseal(conn.client_id_enc) == CLIENT_ID
    assert not any(SIGNIN_ID in c.content.decode() or SIGNIN_SECRET in c.content.decode()
                   for c in env.calls)
    assert conn.connected_by == admin.id and conn.granted_scope == g.SCOPE
    r = await client.get(REPORT, headers=_auth(admin))
    body = r.json()
    assert body["enabled"] is True
    c = body["connection"]
    assert c["connected"] is True and c["account_email"] == EMAIL
    assert c["connected_at"] and c["service_account"] is False and c["can_connect"]
    [entry] = (await db.execute(select(AuditLog).where(
        AuditLog.action == "admin.gsc.google.connected"))).scalars().all()
    assert entry.entity_id == admin.id
    for value in NEVER_SHOWN:
        assert value not in r.text
        assert value not in caplog.text
        assert value not in json.dumps(entry.details)


@pytest.mark.asyncio
async def test_email_is_optional(client, db, env):
    env.email = None
    admin = await _connect(client, db)
    c = (await client.get(REPORT, headers=_auth(admin))).json()["connection"]
    assert c["connected"] is True and c["account_email"] is None


@pytest.mark.asyncio
async def test_state_lives_on_the_security_redis_and_is_single_use(client, db, env):
    admin = await _person(db, admin=True)
    state, _ = await _start(client, admin)
    key = router_mod._state_key(state)
    assert key in env.security_redis.data and env.main_redis.data == {}
    assert json.loads(env.security_redis.data[key])["admin_id"] == str(admin.id)
    assert state not in env.security_redis.data[key]
    assert _redirect(await _callback(client, state=state, code=CODE))["gsc"] == "connected"
    assert key not in env.security_redis.data
    again = _redirect(await _callback(client, state=state, code=CODE))
    assert again == {"gsc": "error", "reason": "state"}
    assert len(env.grants("authorization_code")) == 1


@pytest.mark.asyncio
async def test_unknown_missing_or_expired_state_never_reaches_google(client, db, env,
                                                                     monkeypatch):
    admin = await _person(db, admin=True)
    state, _ = await _start(client, admin)
    for params in ({"code": CODE}, {"state": "x" * 43, "code": CODE},
                   {"state": "bad state!", "code": CODE}):
        # Even with a cookie that matches it, an unknown state goes nowhere.
        cookie = hashlib.sha256(params.get("state", "").encode()).hexdigest()
        r = await _callback(client, cookie=cookie, **params)
        assert _redirect(r)["reason"] == "state"
    later = time.time() + router_mod.STATE_TTL_SECONDS + 5
    monkeypatch.setattr(router_mod.time, "time", lambda: later)
    assert _redirect(await _callback(client, state=state, code=CODE))["reason"] == "state"
    assert env.calls == []
    assert await get_connection(db, GOOGLE_SEARCH_CONSOLE) is None


@pytest.mark.asyncio
async def test_state_of_an_admin_who_is_no_longer_admin(client, db, env):
    admin = await _person(db, admin=True)
    state, _ = await _start(client, admin)
    admin.is_admin = False
    await db.flush()
    assert _redirect(await _callback(client, state=state, code=CODE))["reason"] == \
        "not_admin"
    assert env.calls == []


@pytest.mark.asyncio
async def test_declined_and_refused_code(client, db, env, caplog):
    caplog.set_level(logging.DEBUG)
    admin = await _person(db, admin=True)
    state, _ = await _start(client, admin)
    r = await _callback(client, state=state, error="access_denied")
    assert _redirect(r) == {"gsc": "error", "reason": "denied"}
    env.exchange_status = 400
    state, _ = await _start(client, admin)
    assert _redirect(await _callback(client, state=state, code=CODE))["reason"] == \
        "token_exchange"
    assert await get_connection(db, GOOGLE_SEARCH_CONSOLE) is None
    assert CODE not in caplog.text


@pytest.mark.asyncio
async def test_scope_not_granted_stores_nothing_and_revokes(client, db, env):
    env.scope = "openid https://www.googleapis.com/auth/userinfo.email"
    admin = await _person(db, admin=True)
    state, _ = await _start(client, admin)
    assert _redirect(await _callback(client, state=state, code=CODE)) == \
        {"gsc": "error", "reason": "scope"}
    assert await get_connection(db, GOOGLE_SEARCH_CONSOLE) is None
    assert env.forms(g.REVOKE_URL) == [{"token": REFRESH}]


@pytest.mark.asyncio
async def test_no_refresh_token(client, db, env):
    env.send_refresh = False
    admin = await _person(db, admin=True)
    state, _ = await _start(client, admin)
    assert _redirect(await _callback(client, state=state, code=CODE))["reason"] == \
        "no_refresh_token"
    assert await get_connection(db, GOOGLE_SEARCH_CONSOLE) is None


@pytest.mark.asyncio
async def test_callback_refuses_to_store_without_encryption_key(client, db, env,
                                                               monkeypatch):
    admin = await _person(db, admin=True)
    state, _ = await _start(client, admin)
    monkeypatch.setattr(settings, "webhook_encryption_key", None)
    monkeypatch.setattr(encryption, "_fernet", None)
    assert _redirect(await _callback(client, state=state, code=CODE))["reason"] == "crypto"
    assert await get_connection(db, GOOGLE_SEARCH_CONSOLE) is None
    assert env.grants("authorization_code") == []


@pytest.mark.asyncio
async def test_connecting_again_replaces_the_token(client, db, env):
    await _stored(db, refresh="1//old-" + "o" * 20)
    await _connect(client, db)
    rows = (await db.execute(select(AdPlatformConnection).where(
        AdPlatformConnection.platform == GOOGLE_SEARCH_CONSOLE))).scalars().all()
    assert len(rows) == 1 and unseal(rows[0].refresh_token_enc) == REFRESH
    # Revoking the old token would end the new grant too (same client and account).
    assert env.forms(g.REVOKE_URL) == []


# --- disconnect ---------------------------------------------------------------------


@pytest.mark.asyncio
async def test_disconnect_revokes_and_deletes(client, db, env):
    admin = await _connect(client, db)
    r = await client.delete(BASE, headers=_auth(admin))
    assert r.status_code == 200 and r.json() == {"status": "not_connected", "revoked": True}
    assert env.forms(g.REVOKE_URL) == [{"token": REFRESH}]
    assert await get_connection(db, GOOGLE_SEARCH_CONSOLE) is None
    body = (await client.get(REPORT, headers=_auth(admin))).json()
    assert body["enabled"] is False and body["connection"]["connected"] is False
    r = await client.delete(BASE, headers=_auth(admin))
    assert r.json() == {"status": "not_connected", "revoked": False}


@pytest.mark.asyncio
async def test_disconnect_when_revoke_fails_still_deletes(client, db, env, monkeypatch):
    admin = await _connect(client, db)

    def down(req):
        raise httpx.ConnectError("down")

    monkeypatch.setattr(router_mod, "HTTP_TRANSPORT", httpx.MockTransport(down))
    r = await client.delete(BASE, headers=_auth(admin))
    assert r.status_code == 200 and r.json()["revoked"] is False
    assert await get_connection(db, GOOGLE_SEARCH_CONSOLE) is None


# --- the report's credential -------------------------------------------------------


@pytest.mark.asyncio
async def test_connected_account_comes_before_the_service_account(db, env, monkeypatch):
    monkeypatch.setattr(settings, "gsc_service_account_json", SA_KEY)
    assert isinstance(await g.load_credential(db), g.ServiceAccount)
    await _stored(db)
    cred = await g.load_credential(db)
    assert isinstance(cred, g.GoogleAccount) and cred.email == EMAIL
    assert REFRESH not in repr(cred)
    out = await g.run_report(db, transport=httpx.MockTransport(env), sleep=_nosleep)
    assert out["status"] == "ok"
    [form] = env.grants("refresh_token")
    assert form["refresh_token"] == REFRESH and form["client_id"] == CLIENT_ID
    assert not env.grants("urn:ietf:params:oauth:grant-type:jwt-bearer")
    auth = {c.headers.get("Authorization") for c in env.calls if str(c.url) == g.INSPECT_URL}
    assert auth == {f"Bearer {ACCESS}"}


@pytest.mark.asyncio
async def test_feature_on_with_either_credential(db, env, monkeypatch):
    assert not await g.is_enabled(db)
    assert (await g.run_report(db))["status"] == "not_configured"
    await _stored(db)
    assert await g.is_enabled(db)
    monkeypatch.setattr(settings, "gsc_service_account_json", SA_KEY)
    assert await g.is_enabled(db)


@pytest.mark.asyncio
async def test_access_token_is_cached_until_near_expiry(env):
    acct = g.GoogleAccount(REFRESH, EMAIL)
    async with httpx.AsyncClient(transport=httpx.MockTransport(env)) as c:
        assert await g.oauth_access_token(c, acct, now=1000.0) == ACCESS
        assert await g.oauth_access_token(c, acct, now=1000.0 + 3000) == ACCESS
        assert len(env.grants("refresh_token")) == 1
        # Within five minutes of Google's expiry: mint a new one.
        assert await g.oauth_access_token(c, acct, now=1000.0 + 3400) == ACCESS
        assert len(env.grants("refresh_token")) == 2


@pytest.mark.asyncio
async def test_invalid_grant_fails_the_run_and_asks_for_reconnect(client, db, env,
                                                                  caplog):
    caplog.set_level(logging.DEBUG)
    await _stored(db)
    env.refresh_error = "invalid_grant"
    out = await g.run_report(db, transport=httpx.MockTransport(env), sleep=_nosleep)
    assert out["status"] == "failed"
    assert "invalid_grant" in out["error"] and "Connect Google Search Console" in out["error"]
    conn = await get_connection(db, GOOGLE_SEARCH_CONSOLE)
    assert "invalid_grant" in conn.last_error
    admin = await _person(db, admin=True)
    body = (await client.get(REPORT, headers=_auth(admin))).json()
    assert "invalid_grant" in body["last_failure"]["error"]
    assert "invalid_grant" in body["connection"]["last_error"]
    for value in NEVER_SHOWN:
        assert value not in caplog.text and value not in json.dumps(body)


@pytest.mark.asyncio
async def test_invalid_grant_falls_back_to_the_service_account(db, env, monkeypatch):
    await _stored(db)
    monkeypatch.setattr(settings, "gsc_service_account_json", SA_KEY)
    env.refresh_error = "invalid_grant"
    out = await g.run_report(db, transport=httpx.MockTransport(env), sleep=_nosleep)
    assert out["status"] == "ok" and out["error"] is None
    assert len(env.grants("refresh_token")) == 1
    assert len(env.grants("urn:ietf:params:oauth:grant-type:jwt-bearer")) == 1
    auth = {c.headers.get("Authorization") for c in env.calls if str(c.url) == g.INSPECT_URL}
    assert auth == {"Bearer sa-token"}
    # The connection still says to connect again.
    assert "invalid_grant" in (await get_connection(db, GOOGLE_SEARCH_CONSOLE)).last_error


@pytest.mark.asyncio
async def test_other_refresh_errors_fail_without_reconnect_note(db, env):
    await _stored(db)
    env.refresh_error = "invalid_client"
    out = await g.run_report(db, transport=httpx.MockTransport(env), sleep=_nosleep)
    assert out["status"] == "failed" and "connected account (400" in out["error"]
    assert (await get_connection(db, GOOGLE_SEARCH_CONSOLE)).last_error is None


@pytest.mark.asyncio
async def test_access_refused_names_the_google_account(db, env):
    await _stored(db)

    def handler(req):
        if str(req.url) in (g.TOKEN_URL, g.PAGES_SITEMAP_URL):
            return env(req)
        return httpx.Response(403, json={"error": {"message": "User does not have access"}})

    out = await g.run_report(db, transport=httpx.MockTransport(handler), sleep=_nosleep)
    assert out["status"] == "failed" and "403" in out["error"]
    assert f"{EMAIL} needs access to" in out["error"]


@pytest.mark.asyncio
async def test_unreadable_connection_falls_back_or_fails_clearly(db, env, monkeypatch):
    await _stored(db)
    # A new key: the stored token no longer decrypts.
    monkeypatch.setattr(settings, "webhook_encryption_key", Fernet.generate_key().decode())
    monkeypatch.setattr(encryption, "_fernet", None)
    with pytest.raises(g.GscConfigError, match="does not decrypt"):
        await g.load_credential(db)
    monkeypatch.setattr(settings, "gsc_service_account_json", SA_KEY)
    assert isinstance(await g.load_credential(db), g.ServiceAccount)


@pytest.mark.asyncio
async def test_refresh_route_runs_with_a_connected_account(client, db, env, monkeypatch):
    admin = await _person(db, admin=True)
    r = await client.post(f"{REPORT}/refresh", headers=_auth(admin))
    assert r.status_code == 409 and "Connect Google Search Console" in r.json()["detail"]
    await _stored(db)
    started = []

    async def fake_finish(run_id):
        started.append(run_id)

    monkeypatch.setattr(g, "finish_in_background", fake_finish)
    r = await client.post(f"{REPORT}/refresh", headers=_auth(admin))
    assert r.status_code == 202 and len(started) == 1
    assert (await db.get(GscRun, uuid.UUID(r.json()["run_id"]))).status == "running"
