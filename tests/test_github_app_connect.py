"""Linking GitHub App installations (src/api/github_app_router.py) goes through
GitHub's OAuth sign-in: /authorize-url hands out a state bound to the signed-in
account, GitHub sends it back to the setup callback with a code, and the callback
exchanges the code, lists GET /user/installations and keeps only installations on
the user's own account or on an org they are an active admin of. /connect then
takes the opaque single-use state the callback handed to My Tools, for the account
that started only. A callback without a valid state (GitHub's install or configure
return) links nothing. No network: GitHub is an httpx.MockTransport, Redis a dict."""
from __future__ import annotations

import logging
import uuid
from unittest.mock import AsyncMock
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select, text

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
        # Extra fields per installation id (e.g. app_id).
        self.extra: dict[str, dict] = {}
        self.user = {"id": 4242, "login": "alice"}
        # org -> (state, role) of the user's membership; missing org -> 404.
        self.memberships: dict[str, tuple[str, str]] = {"acme": ("active", "admin")}
        self.exchange: dict | None = None  # override the code-exchange body
        self.installations_status = 200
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
            if self.installations_status != 200:
                return httpx.Response(self.installations_status, json={})
            items = [{"id": int(i), "account": a, **self.extra.get(i, {})}
                     for i, a in self.installations.items()]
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
    monkeypatch.setattr(settings, "github_app_id", None)
    monkeypatch.setattr(settings, "base_url", "https://agentavow.test")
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


async def _authorize_state(client, who: Entity) -> str:
    r = await client.get(f"{BASE}/authorize-url", headers=_auth(who))
    assert r.status_code == 200, r.text
    url = r.json()["url"]
    assert url.startswith("https://github.com/login/oauth/authorize?")
    return _query(url)["state"]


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


async def _setup_for(client, who) -> dict:
    state = await _authorize_state(client, who)
    return await _callback(client, code=CODE, state=state)


async def _connect_state(client, who: Entity) -> str:
    q = await _setup_for(client, who)
    assert q.get("gh_setup") == "connect" and "gh_connect" in q, q
    return q["gh_connect"]


async def _connect(client, who: Entity) -> httpx.Response:
    st = await _connect_state(client, who)
    return await client.post(f"{BASE}/connect", headers=_auth(who), json={"state": st})


async def _rows(db, who: Entity) -> list[GitHubAppInstallation]:
    return list((await db.execute(select(GitHubAppInstallation).where(
        GitHubAppInstallation.entity_id == who.id))).scalars().all())


# --- /authorize-url ---------------------------------------------------------------------


@pytest.mark.asyncio
async def test_authorize_url_carries_a_state_bound_to_the_account(client, db, env):
    me = await _person(db)
    r = await client.get(f"{BASE}/authorize-url", headers=_auth(me))
    assert r.status_code == 200, r.text
    q = _query(r.json()["url"])
    assert q["client_id"] == CLIENT_ID
    assert q["redirect_uri"] == "https://agentavow.test/api/v1/account/github-app/setup"
    assert gh._STATE_RE.match(q["state"])
    assert CLIENT_SECRET not in r.text
    (stored,) = env.redis.data.values()
    assert str(me.id) in stored and '"flow": "authorize"' in stored
    assert set(env.redis.ttls.values()) == {gh.STATE_TTL_SECONDS}
    assert env.calls == []


@pytest.mark.asyncio
async def test_authorize_url_needs_sign_in_and_the_app_credentials(client, db, env,
                                                                   monkeypatch):
    assert (await client.get(f"{BASE}/authorize-url")).status_code in (401, 403)
    me = await _person(db)
    monkeypatch.setattr(settings, "github_app_client_secret", None)
    assert (await client.get(f"{BASE}/authorize-url", headers=_auth(me))).status_code == 503
    assert (await client.get(f"{BASE}/install-url", headers=_auth(me))).status_code == 503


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
    r = await _connect(client, me)
    assert r.status_code == 201, r.text
    (body,) = r.json()["installations"]
    assert body["installation_id"] == INSTALL_ID
    assert body["account_login"] == "acme" and body["account_type"] == "Organization"
    (row,) = await _rows(db, me)
    assert row.installation_id == INSTALL_ID and row.revoked_at is None
    # The user token was revoked once the check was done.
    assert f"DELETE api.github.com/applications/{CLIENT_ID}/token" in env.paths()


@pytest.mark.asyncio
async def test_a_state_for_another_account_is_refused(client, db, env):
    me, other = await _person(db), await _person(db)
    st = await _connect_state(client, me)
    r = await client.post(f"{BASE}/connect", headers=_auth(other), json={"state": st})
    assert r.status_code == 403
    assert await _rows(db, other) == []
    assert await _rows(db, me) == []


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


@pytest.mark.asyncio
async def test_a_revoked_row_comes_back_only_through_a_proven_connect(client, db, env):
    me = await _person(db)
    db.add(GitHubAppInstallation(entity_id=me.id, installation_id=INSTALL_ID,
                                 account_login="acme", account_type="Organization",
                                 revoked_at=func.now()))
    await db.flush()
    r = await client.post(f"{BASE}/connect", headers=_auth(me),
                          json={"installation_id": INSTALL_ID})
    assert r.status_code == 403
    (row,) = await _rows(db, me)
    assert row.revoked_at is not None
    assert (await _connect(client, me)).status_code == 201
    (row,) = await _rows(db, me)
    await db.refresh(row)
    assert row.revoked_at is None


# --- the callback with a valid state ---------------------------------------------------


@pytest.mark.asyncio
async def test_only_qualifying_installations_are_linked(client, db, env):
    me = await _person(db)
    env.installations = {
        "1001": {"login": "alice", "type": "User", "id": 4242},      # own account
        "1002": {"login": "acme", "type": "Organization", "id": 9001},  # org admin
        "1003": {"login": "beta", "type": "Organization", "id": 9002},  # plain member
        "1004": {"login": "bob", "type": "User", "id": 7777},        # someone else
        "1005": {"login": "pend", "type": "Organization", "id": 9003},  # pending admin
    }
    env.memberships = {"acme": ("active", "admin"), "beta": ("active", "member"),
                       "pend": ("pending", "admin")}
    r = await _connect(client, me)
    assert r.status_code == 201, r.text
    got = {i["installation_id"]: i["account_type"] for i in r.json()["installations"]}
    assert got == {"1001": "User", "1002": "Organization"}
    assert sorted(row.installation_id for row in await _rows(db, me)) == ["1001", "1002"]
    # The own account needs no membership call; each org does.
    assert "GET api.github.com/user/memberships/orgs/alice" not in env.paths()
    assert "GET api.github.com/user/memberships/orgs/beta" in env.paths()


@pytest.mark.asyncio
async def test_installation_id_and_setup_action_in_the_url_are_not_proof(client, db, env):
    me = await _person(db)
    env.installations = {"1001": {"login": "alice", "type": "User", "id": 4242}}
    state = await _authorize_state(client, me)
    q = await _callback(client, code=CODE, state=state, installation_id="999999",
                        setup_action="update")
    st = q["gh_connect"]
    r = await client.post(f"{BASE}/connect", headers=_auth(me), json={"state": st})
    assert [i["installation_id"] for i in r.json()["installations"]] == ["1001"]


@pytest.mark.asyncio
async def test_an_install_state_coming_back_works_the_same_way(client, db, env):
    me = await _person(db)
    state = await _install_state(client, me)
    q = await _callback(client, installation_id=INSTALL_ID, setup_action="install",
                        code=CODE, state=state)
    assert q["gh_setup"] == "connect" and "gh_connect" in q


@pytest.mark.asyncio
async def test_a_user_install_matches_by_numeric_id_not_login(client, db, env):
    me = await _person(db)
    # Same login (renamed account taken over), different id: refused.
    env.installations = {INSTALL_ID: {"login": "alice", "type": "User", "id": 1}}
    q = await _setup_for(client, me)
    assert q == {"gh_setup": "install_needed"}
    assert env.redis.data == {}


@pytest.mark.asyncio
async def test_no_qualifying_installation_asks_to_install(client, db, env):
    me = await _person(db)
    env.installations = {}
    q = await _setup_for(client, me)
    assert q == {"gh_setup": "install_needed"}
    assert env.redis.data == {}
    assert f"DELETE api.github.com/applications/{CLIENT_ID}/token" in env.paths()


@pytest.mark.asyncio
@pytest.mark.parametrize("membership", [("active", "member"), ("pending", "admin"), None])
async def test_org_member_who_is_not_an_active_admin_is_refused(client, db, env, membership):
    me = await _person(db)
    if membership is None:
        env.memberships.clear()
    else:
        env.memberships["acme"] = membership
    q = await _setup_for(client, me)
    assert q == {"gh_setup": "install_needed", "gh_org": "acme"}
    assert env.redis.data == {}
    # The token is revoked whatever the outcome.
    assert f"DELETE api.github.com/applications/{CLIENT_ID}/token" in env.paths()


@pytest.mark.asyncio
async def test_another_apps_installation_is_ignored(client, db, env, monkeypatch):
    me = await _person(db)
    monkeypatch.setattr(settings, "github_app_id", "77")
    env.installations = {"1001": {"login": "alice", "type": "User", "id": 4242},
                         "1002": {"login": "alice", "type": "User", "id": 4242}}
    env.extra = {"1001": {"app_id": 77}, "1002": {"app_id": 88}}
    r = await _connect(client, me)
    assert [i["installation_id"] for i in r.json()["installations"]] == ["1001"]


@pytest.mark.asyncio
async def test_installations_past_the_first_page_are_found(client, db, env):
    me = await _person(db)
    others = {str(100000 + n): {"login": f"org{n}", "type": "Organization", "id": n}
              for n in range(150)}
    env.installations = {**others,
                         INSTALL_ID: {"login": "acme", "type": "Organization", "id": 9001}}
    r = await _connect(client, me)
    assert [i["installation_id"] for i in r.json()["installations"]] == [INSTALL_ID]
    pages = [r.url.params["page"] for r in env.calls if r.url.path == "/user/installations"]
    assert pages == ["1", "2"]


@pytest.mark.asyncio
async def test_exchange_error_answer_is_a_clean_refusal(client, db, env):
    me = await _person(db)
    env.exchange = {"error": "bad_verification_code",
                    "error_description": "The code passed is incorrect or expired."}
    q = await _setup_for(client, me)
    assert q == {"gh_setup": "error", "gh_reason": "github"}
    assert env.paths() == ["POST github.com/login/oauth/access_token"]
    assert env.redis.data == {}


@pytest.mark.asyncio
async def test_installations_list_error_is_a_clean_refusal(client, db, env):
    me = await _person(db)
    env.installations_status = 502
    q = await _setup_for(client, me)
    assert q == {"gh_setup": "error", "gh_reason": "github"}
    assert f"DELETE api.github.com/applications/{CLIENT_ID}/token" in env.paths()
    assert env.redis.data == {}


@pytest.mark.asyncio
async def test_non_json_answers_are_a_clean_refusal(client, db, env, monkeypatch):
    me = await _person(db)

    def not_json(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="<html>oops</html>")

    monkeypatch.setattr(gh, "HTTP_TRANSPORT", httpx.MockTransport(not_json))
    q = await _setup_for(client, me)
    assert q == {"gh_setup": "error", "gh_reason": "github"}


@pytest.mark.asyncio
async def test_callback_without_a_code_asks_to_authorize(client, db, env):
    me = await _person(db)
    state = await _authorize_state(client, me)
    q = await _callback(client, state=state, error="access_denied")
    assert q == {"gh_setup": "error", "gh_reason": "authorize"}
    assert env.calls == []


# --- the callback without a valid state ------------------------------------------------


@pytest.mark.asyncio
async def test_callback_without_a_state_links_nothing(client, db, env):
    me = await _person(db)
    # GitHub's install/configure return: a code, maybe an installation id, no state.
    for params in ({"code": CODE},
                   {"code": CODE, "installation_id": INSTALL_ID, "setup_action": "update"},
                   {"code": CODE, "installation_id": INSTALL_ID, "setup_action": "install",
                    "state": "u" * 43},
                   {"installation_id": INSTALL_ID, "setup_action": "install"}):
        q = await _callback(client, **params)
        assert q == {"gh_setup": "installed"}
    # The stateless code was never exchanged.
    assert env.calls == []
    assert env.redis.data == {}
    assert await _rows(db, me) == []


@pytest.mark.asyncio
async def test_a_used_state_counts_as_no_state(client, db, env):
    me = await _person(db)
    state = await _authorize_state(client, me)
    assert "gh_connect" in await _callback(client, code=CODE, state=state)
    calls = len(env.calls)
    q = await _callback(client, code=CODE, state=state)
    assert q == {"gh_setup": "installed"}
    assert len(env.calls) == calls


@pytest.mark.asyncio
async def test_an_install_request_links_nothing(client, db, env):
    me = await _person(db)
    state = await _install_state(client, me)
    q = await _callback(client, setup_action="request", state=state)
    assert q == {"gh_setup": "request"}
    assert env.redis.data == {}  # the state was used up
    assert env.calls == []


# --- after a proper connect -----------------------------------------------------------


@pytest.mark.asyncio
async def test_claim_repo_works_after_a_proper_connect(client, db, env, monkeypatch):
    me = await _person(db)
    assert (await _connect(client, me)).status_code == 201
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
