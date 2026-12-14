"""Linking a GitHub App installation (src/api/github_app_router.py) needs GitHub's
user authorization during installation: the setup callback checks the OAuth state,
exchanges the code for a user token, and accepts the installation only when
GET /user/installations lists it. /connect then takes the opaque single-use state
the callback handed to My Tools, for the account that started the install only.
No network: GitHub is an httpx.MockTransport, Redis a dict."""
from __future__ import annotations

import logging
import uuid
from unittest.mock import AsyncMock
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, text

import src.api.github_app_router as gh
from src.api.auth_service import create_access_token
from src.config import settings
from src.database import get_db
from src.main import app
from src.models import Entity, EntityType, GitHubAppInstallation, RepoClaim

BASE = "/api/v1/account/github-app"
CLIENT_ID = "Iv1.testclientid0001"
CLIENT_SECRET = "appsecret_" + "s" * 30
CODE = "installcode_" + "c" * 20
USER_TOKEN = "ghu_" + "t" * 36
INSTALL_ID = "555001"
NEVER_SHOWN = (CLIENT_SECRET, CODE, USER_TOKEN)


class FakeRedis:
    def __init__(self):
        self.data: dict[str, str] = {}
        self.ttls: dict[str, int] = {}

    async def set(self, key, value, ex=None):
        self.data[key] = value
        self.ttls[key] = ex

    async def getdel(self, key):
        return self.data.pop(key, None)


class FakeGitHub:
    """Answers like GitHub's OAuth token, /user, /user/installations and token
    revoke endpoints."""

    def __init__(self):
        # Installations the user can see: id -> account. Default: an org install.
        self.installations: dict[str, dict] = {
            INSTALL_ID: {"login": "acme", "type": "Organization", "id": 9001}}
        self.user = {"id": 4242, "login": "alice"}
        # org -> (state, role) of the user's membership; missing org -> 404.
        self.memberships: dict[str, tuple[str, str]] = {"acme": ("active", "admin")}
        self.exchange: dict | None = None  # override the code-exchange body
        self.calls: list[httpx.Request] = []

    def paths(self) -> list[str]:
        return [f"{r.method} {r.url.host}{r.url.path}" for r in self.calls]

    def __call__(self, req: httpx.Request) -> httpx.Response:
        self.calls.append(req)
        host, path = req.url.host, req.url.path
        if host == "github.com" and path == "/login/oauth/access_token":
            if self.exchange is not None:
                return httpx.Response(200, json=self.exchange)
            form = parse_qs(req.content.decode())
            if form.get("code") != [CODE] or form.get("client_secret") != [CLIENT_SECRET]:
                return httpx.Response(200, json={"error": "bad_verification_code"})
            return httpx.Response(200, json={"access_token": USER_TOKEN,
                                             "token_type": "bearer"})
        if host == "api.github.com" and path == f"/applications/{CLIENT_ID}/token":
            return httpx.Response(204)
        assert req.headers["Authorization"] == f"Bearer {USER_TOKEN}"
        if path == "/user/installations":
            items = [{"id": int(i), "account": a} for i, a in self.installations.items()]
            per_page = int(req.url.params["per_page"])
            page = int(req.url.params["page"])
            chunk = items[(page - 1) * per_page: page * per_page]
            return httpx.Response(200, json={"total_count": len(items),
                                             "installations": chunk})
        if path == "/user":
            return httpx.Response(200, json=self.user)
        if path.startswith("/user/memberships/orgs/"):
            org = path.rsplit("/", 1)[1]
            if org not in self.memberships:
                return httpx.Response(404, json={"message": "Not Found"})
            state, role = self.memberships[org]
            return httpx.Response(200, json={"state": state, "role": role,
                                             "organization": {"login": org}})
        return httpx.Response(404, json={})


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setattr(settings, "github_app_slug", "agentavow-test")
    monkeypatch.setattr(settings, "github_app_client_id", CLIENT_ID)
    monkeypatch.setattr(settings, "github_app_client_secret", CLIENT_SECRET)
    import src.redis_client

    redis = FakeRedis()
    monkeypatch.setattr(src.redis_client, "get_security_redis", lambda: redis)
    fake = FakeGitHub()
    fake.redis = redis
    monkeypatch.setattr(gh, "HTTP_TRANSPORT", httpx.MockTransport(fake))
    return fake


@pytest_asyncio.fixture
async def client(db):
    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac
    app.dependency_overrides.clear()


async def _person(db) -> Entity:
    eid = uuid.uuid4()
    e = Entity(id=eid, type=EntityType.HUMAN, display_name="P",
               email=f"ghapp-{eid.hex[:8]}@example.com", email_verified=True,
               did_web=f"did:web:agentgraph.co:users:{eid}")
    db.add(e)
    await db.flush()
    return e


def _auth(e: Entity) -> dict:
    return {"Authorization": f"Bearer {create_access_token(e.id, 'human')}"}


def _query(url: str) -> dict:
    return {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}


async def _install_state(client, who: Entity) -> str:
    r = await client.get(f"{BASE}/install-url", headers=_auth(who))
    assert r.status_code == 200, r.text
    url = r.json()["url"]
    assert url.startswith("https://github.com/apps/agentavow-test/installations/new?")
    return _query(url)["state"]


async def _callback(client, **params) -> dict:
    r = await client.get(f"{BASE}/setup", params=params)
    assert r.status_code == 302
    loc = r.headers["location"]
    assert urlsplit(loc).path == "/tools"
    for secret in NEVER_SHOWN:
        assert secret not in loc
    return _query(loc)


async def _connect_state(client, who: Entity, installation_id: str = INSTALL_ID) -> str:
    state = await _install_state(client, who)
    q = await _callback(client, installation_id=installation_id, setup_action="install",
                        code=CODE, state=state)
    assert q.get("gh_setup") == "install" and "gh_connect" in q, q
    return q["gh_connect"]


async def _rows(db, who: Entity) -> list[GitHubAppInstallation]:
    return list((await db.execute(select(GitHubAppInstallation).where(
        GitHubAppInstallation.entity_id == who.id))).scalars().all())


# --- /connect refuses anything unproven -----------------------------------------------


@pytest.mark.asyncio
async def test_connect_refuses_a_raw_installation_id(client, db, env):
    me = await _person(db)
    r = await client.post(f"{BASE}/connect", headers=_auth(me),
                          json={"installation_id": INSTALL_ID})
    assert r.status_code == 403
    assert "Reconnect through GitHub" in r.json()["detail"]
    r = await client.post(f"{BASE}/connect", headers=_auth(me),
                          json={"state": "x" * 43, "installation_id": INSTALL_ID})
    assert r.status_code == 403
    assert await _rows(db, me) == []
    assert env.calls == []


@pytest.mark.asyncio
async def test_connect_accepts_a_proven_state_for_its_account(client, db, env):
    me = await _person(db)
    st = await _connect_state(client, me)
    r = await client.post(f"{BASE}/connect", headers=_auth(me), json={"state": st})
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["installation_id"] == INSTALL_ID
    assert body["account_login"] == "acme" and body["account_type"] == "Organization"
    (row,) = await _rows(db, me)
    assert row.installation_id == INSTALL_ID and row.revoked_at is None
    # The user token was revoked once the check was done.
    assert f"DELETE api.github.com/applications/{CLIENT_ID}/token" in env.paths()


@pytest.mark.asyncio
async def test_connect_state_works_for_the_starting_account_only(client, db, env):
    me, other = await _person(db), await _person(db)
    st = await _connect_state(client, me)
    r = await client.post(f"{BASE}/connect", headers=_auth(other), json={"state": st})
    assert r.status_code == 403
    assert await _rows(db, other) == []


@pytest.mark.asyncio
async def test_connect_state_is_single_use(client, db, env):
    me = await _person(db)
    st = await _connect_state(client, me)
    assert (await client.post(f"{BASE}/connect", headers=_auth(me),
                              json={"state": st})).status_code == 201
    r = await client.post(f"{BASE}/connect", headers=_auth(me), json={"state": st})
    assert r.status_code == 403


@pytest.mark.asyncio
async def test_connect_state_expires(client, db, env, monkeypatch):
    me = await _person(db)
    st = await _connect_state(client, me)
    assert set(env.redis.ttls.values()) == {gh.STATE_TTL_SECONDS}
    real_now = gh._now()
    monkeypatch.setattr(gh, "_now", lambda: real_now + gh.STATE_TTL_SECONDS + 5)
    r = await client.post(f"{BASE}/connect", headers=_auth(me), json={"state": st})
    assert r.status_code == 403
    assert await _rows(db, me) == []


# --- the setup callback ---------------------------------------------------------------


@pytest.mark.asyncio
async def test_callback_refuses_an_installation_the_user_cannot_access(client, db, env):
    me = await _person(db)
    state = await _install_state(client, me)
    q = await _callback(client, installation_id="999999", setup_action="install",
                        code=CODE, state=state)
    assert q == {"gh_setup": "error", "gh_reason": "no_access"}
    assert env.redis.data == {}  # nothing left to connect with


async def _setup_for(client, who, installation_id=INSTALL_ID) -> dict:
    state = await _install_state(client, who)
    return await _callback(client, installation_id=installation_id,
                           setup_action="install", code=CODE, state=state)


@pytest.mark.asyncio
async def test_org_admin_is_accepted(client, db, env):
    me = await _person(db)
    q = await _setup_for(client, me)
    assert "gh_connect" in q
    assert "GET api.github.com/user/memberships/orgs/acme" in env.paths()


@pytest.mark.asyncio
@pytest.mark.parametrize("membership", [("active", "member"), ("pending", "admin"), None])
async def test_org_member_who_is_not_an_active_admin_is_refused(client, db, env, membership):
    me = await _person(db)
    if membership is None:
        env.memberships.clear()
    else:
        env.memberships["acme"] = membership
    q = await _setup_for(client, me)
    assert q == {"gh_setup": "error", "gh_reason": "not_org_admin", "gh_org": "acme"}
    assert env.redis.data == {}
    # The token is revoked whatever the outcome.
    assert f"DELETE api.github.com/applications/{CLIENT_ID}/token" in env.paths()


@pytest.mark.asyncio
async def test_own_user_install_is_accepted(client, db, env):
    me = await _person(db)
    env.installations = {INSTALL_ID: {"login": "Alice", "type": "User", "id": 4242}}
    q = await _setup_for(client, me)
    st = q["gh_connect"]
    r = await client.post(f"{BASE}/connect", headers=_auth(me), json={"state": st})
    assert r.status_code == 201, r.text
    assert r.json()["account_type"] == "User"
    assert not any("/memberships/" in p for p in env.paths())


@pytest.mark.asyncio
async def test_another_users_install_is_refused(client, db, env):
    me = await _person(db)
    env.installations = {INSTALL_ID: {"login": "bob", "type": "User", "id": 7777}}
    q = await _setup_for(client, me)
    assert q == {"gh_setup": "error", "gh_reason": "no_access"}
    assert env.redis.data == {}


@pytest.mark.asyncio
async def test_exchange_error_answer_is_a_clean_refusal(client, db, env):
    me = await _person(db)
    env.exchange = {"error": "bad_verification_code",
                    "error_description": "The code passed is incorrect or expired."}
    q = await _setup_for(client, me)
    assert q == {"gh_setup": "error", "gh_reason": "github"}
    assert env.paths() == ["POST github.com/login/oauth/access_token"]


@pytest.mark.asyncio
async def test_non_json_answers_are_a_clean_refusal(client, db, env, monkeypatch):
    me = await _person(db)

    def not_json(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="<html>oops</html>")

    monkeypatch.setattr(gh, "HTTP_TRANSPORT", httpx.MockTransport(not_json))
    q = await _setup_for(client, me)
    assert q == {"gh_setup": "error", "gh_reason": "github"}


@pytest.mark.asyncio
async def test_installation_found_past_the_first_page(client, db, env):
    me = await _person(db)
    others = {str(100000 + n): {"login": f"org{n}", "type": "Organization", "id": n}
              for n in range(150)}
    env.installations = {**others,
                         INSTALL_ID: {"login": "acme", "type": "Organization", "id": 9001}}
    q = await _setup_for(client, me)
    assert "gh_connect" in q
    pages = [r.url.params["page"] for r in env.calls if r.url.path == "/user/installations"]
    assert pages == ["1", "2"]


@pytest.mark.asyncio
async def test_callback_needs_the_state_from_install_url(client, db, env):
    me = await _person(db)
    # No state, an unknown one, and a reused one: GitHub is never asked.
    for params in ({}, {"state": "u" * 43}):
        q = await _callback(client, installation_id=INSTALL_ID, code=CODE, **params)
        assert q == {"gh_setup": "error", "gh_reason": "start_over"}
    assert env.calls == []
    state = await _install_state(client, me)
    await _callback(client, installation_id=INSTALL_ID, code=CODE, state=state)
    q = await _callback(client, installation_id=INSTALL_ID, code=CODE, state=state)
    assert q == {"gh_setup": "error", "gh_reason": "start_over"}


@pytest.mark.asyncio
async def test_callback_without_a_code_asks_to_authorize(client, db, env):
    me = await _person(db)
    state = await _install_state(client, me)
    q = await _callback(client, installation_id=INSTALL_ID, state=state)
    assert q == {"gh_setup": "error", "gh_reason": "authorize"}
    assert env.calls == []


@pytest.mark.asyncio
async def test_install_url_needs_the_app_client_credentials(client, db, env, monkeypatch):
    me = await _person(db)
    monkeypatch.setattr(settings, "github_app_client_secret", None)
    r = await client.get(f"{BASE}/install-url", headers=_auth(me))
    assert r.status_code == 503


# --- after a proper connect -----------------------------------------------------------


@pytest.mark.asyncio
async def test_claim_repo_works_after_a_proper_connect(client, db, env, monkeypatch):
    me = await _person(db)
    st = await _connect_state(client, me)
    assert (await client.post(f"{BASE}/connect", headers=_auth(me),
                              json={"state": st})).status_code == 201
    monkeypatch.setattr(gh, "_installation_repos", AsyncMock(
        return_value=[{"full_name": "acme/secret-sauce", "private": True}]))
    monkeypatch.setattr(gh, "_scan_one_repo_bg", AsyncMock(return_value=None))
    r = await client.post(f"{BASE}/claim-repo", headers=_auth(me),
                          json={"owner": "acme", "repo": "secret-sauce"})
    assert r.status_code == 201, r.text
    claim = (await db.execute(select(RepoClaim).where(
        RepoClaim.entity_id == me.id, RepoClaim.full_name == "acme/secret-sauce",
    ))).scalar_one()
    assert claim.status == "verified" and claim.is_private is True
    assert claim.proof_method == "app"


@pytest.mark.asyncio
async def test_no_token_or_code_is_stored_or_logged(client, db, env, caplog):
    caplog.set_level(logging.DEBUG)
    me = await _person(db)
    st = await _connect_state(client, me)
    # Inspect the pending connect record before /connect consumes it.
    stored = " ".join(env.redis.data.values()) + " ".join(env.redis.data.keys())
    assert st not in stored  # the key is a hash of the state
    r = await client.post(f"{BASE}/connect", headers=_auth(me), json={"state": st})
    assert r.status_code == 201
    row_json = (await db.execute(text(
        "SELECT coalesce(json_agg(row_to_json(i))::text, '') "
        "FROM github_app_installations i WHERE entity_id = :e"), {"e": me.id})).scalar_one()
    for secret in NEVER_SHOWN:
        assert secret not in stored
        assert secret not in row_json
        assert secret not in caplog.text
        assert secret not in r.text
