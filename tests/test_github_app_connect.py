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

    async def get(self, key):
        return self.data.get(key)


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


def _browser_cookie(r: httpx.Response) -> str:
    """The browser-binding nonce from Set-Cookie, checking its attributes."""
    (header,) = [h for h in r.headers.get_list("set-cookie")
                 if h.startswith(f"{gh.BROWSER_COOKIE}=")]
    attrs = [a.strip().lower() for a in header.split(";")]
    assert "httponly" in attrs and "secure" in attrs and "samesite=lax" in attrs
    assert f"path={gh._COOKIE_PATH}".lower() in attrs
    return header.split(";", 1)[0].split("=", 1)[1]


async def _authorize(client, who: Entity) -> tuple[str, str]:
    """(state, browser nonce) from /authorize-url."""
    r = await client.get(f"{BASE}/authorize-url", headers=_auth(who))
    assert r.status_code == 200, r.text
    url = r.json()["url"]
    assert url.startswith("https://github.com/login/oauth/authorize?")
    return _query(url)["state"], _browser_cookie(r)


async def _install(client, who: Entity) -> tuple[str, str]:
    r = await client.get(f"{BASE}/install-url", headers=_auth(who))
    assert r.status_code == 200, r.text
    url = r.json()["url"]
    assert url.startswith("https://github.com/apps/agentavow-test/installations/new?")
    return _query(url)["state"], _browser_cookie(r)


async def _callback(client, nonce: str | None = None, **params) -> dict:
    headers = {"Cookie": f"{gh.BROWSER_COOKIE}={nonce}"} if nonce else {}
    r = await client.get(f"{BASE}/setup", params=params, headers=headers)
    assert r.status_code == 302
    loc = r.headers["location"]
    assert urlsplit(loc).path == "/tools"
    for secret in NEVER_SHOWN:
        assert secret not in loc
    # The browser cookie is cleared whatever the outcome.
    cleared = [h for h in r.headers.get_list("set-cookie")
               if h.startswith(f"{gh.BROWSER_COOKIE}=")]
    assert cleared and ("max-age=0" in cleared[0].lower() or "expires=" in cleared[0].lower())
    return _query(loc)


async def _setup_for(client, who) -> dict:
    state, nonce = await _authorize(client, who)
    return await _callback(client, nonce, code=CODE, state=state)


async def _connect_state(client, who: Entity) -> str:
    q = await _setup_for(client, who)
    assert q.get("gh_setup") == "connect" and "gh_connect" in q, q
    return q["gh_connect"]


async def _options(client, who: Entity, st: str) -> list[dict]:
    r = await client.post(f"{BASE}/connect-options", headers=_auth(who), json={"state": st})
    assert r.status_code == 200, r.text
    return r.json()["installations"]


async def _connect(client, who: Entity, pick=None) -> httpx.Response:
    """The whole connect: sign-in, callback, checklist, then link ``pick`` (default:
    whatever the checklist ticks)."""
    st = await _connect_state(client, who)
    opts = await _options(client, who, st)
    if pick is None:
        pick = [o["installation_id"] for o in opts if o["checked"]]
    return await client.post(f"{BASE}/connect", headers=_auth(who),
                             json={"state": st, "installation_ids": pick})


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
    # Bound to this browser: only the nonce's hash is stored.
    nonce = _browser_cookie(r)
    assert nonce not in stored and gh._nonce_hash(nonce) in stored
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
    r = await client.post(f"{BASE}/connect-options", headers=_auth(other),
                          json={"state": st})
    assert r.status_code == 403
    r = await client.post(f"{BASE}/connect", headers=_auth(other),
                          json={"state": st, "installation_ids": [INSTALL_ID]})
    assert r.status_code == 403
    assert await _rows(db, other) == []
    assert await _rows(db, me) == []


@pytest.mark.asyncio
async def test_connect_state_is_single_use(client, db, env):
    me = await _person(db)
    st = await _connect_state(client, me)
    pick = {"state": st, "installation_ids": [INSTALL_ID]}
    # Listing the options doesn't use it up; connecting does.
    assert len(await _options(client, me, st)) == 1
    assert (await client.post(f"{BASE}/connect", headers=_auth(me),
                              json=pick)).status_code == 201
    r = await client.post(f"{BASE}/connect", headers=_auth(me), json=pick)
    assert r.status_code == 403
    r = await client.post(f"{BASE}/connect-options", headers=_auth(me), json={"state": st})
    assert r.status_code == 403


@pytest.mark.asyncio
async def test_connect_needs_an_explicit_pick(client, db, env):
    me = await _person(db)
    st = await _connect_state(client, me)
    for body in ({"state": st}, {"state": st, "installation_ids": []}):
        r = await client.post(f"{BASE}/connect", headers=_auth(me), json=body)
        assert r.status_code == 400
    assert await _rows(db, me) == []
    # The refusal didn't use up the state.
    r = await client.post(f"{BASE}/connect", headers=_auth(me),
                          json={"state": st, "installation_ids": [INSTALL_ID]})
    assert r.status_code == 201


@pytest.mark.asyncio
async def test_connect_state_expires(client, db, env, monkeypatch):
    me = await _person(db)
    st = await _connect_state(client, me)
    assert set(env.redis.ttls.values()) == {gh.STATE_TTL_SECONDS}
    real_now = gh._now()
    monkeypatch.setattr(gh, "_now", lambda: real_now + gh.STATE_TTL_SECONDS + 5)
    r = await client.post(f"{BASE}/connect", headers=_auth(me),
                          json={"state": st, "installation_ids": [INSTALL_ID]})
    assert r.status_code == 403
    assert await _rows(db, me) == []


TWO_ORGS = {
    "1001": {"login": "alice", "type": "User", "id": 4242},
    "1002": {"login": "acme", "type": "Organization", "id": 9001},
}


@pytest.mark.asyncio
async def test_only_the_picked_installations_are_linked(client, db, env):
    me = await _person(db)
    env.installations = dict(TWO_ORGS)
    r = await _connect(client, me, pick=["1002"])
    assert r.status_code == 201, r.text
    assert [i["installation_id"] for i in r.json()["installations"]] == ["1002"]
    assert [row.installation_id for row in await _rows(db, me)] == ["1002"]


@pytest.mark.asyncio
async def test_a_picked_id_outside_the_proven_set_is_refused(client, db, env):
    me = await _person(db)
    env.installations = dict(TWO_ORGS)
    r = await _connect(client, me, pick=["1001", "999999"])
    assert r.status_code == 403
    assert await _rows(db, me) == []  # nothing linked, not even the proven one


@pytest.mark.asyncio
async def test_a_revoked_row_comes_back_only_when_picked(client, db, env):
    me = await _person(db)
    env.installations = dict(TWO_ORGS)
    for inst_id, login in (("1001", "alice"), ("1002", "acme")):
        db.add(GitHubAppInstallation(entity_id=me.id, installation_id=inst_id,
                                     account_login=login, revoked_at=func.now()))
    await db.flush()
    # A raw id brings nothing back.
    r = await client.post(f"{BASE}/connect", headers=_auth(me),
                          json={"installation_id": "1001"})
    assert r.status_code == 403
    st = await _connect_state(client, me)
    opts = {o["installation_id"]: o for o in await _options(client, me, st)}
    assert set(opts) == {"1001", "1002"}
    assert all(o["checked"] and not o["connected"] for o in opts.values())
    r = await client.post(f"{BASE}/connect", headers=_auth(me),
                          json={"state": st, "installation_ids": ["1001"]})
    assert r.status_code == 201, r.text
    rows = {row.installation_id: row for row in await _rows(db, me)}
    for row in rows.values():
        await db.refresh(row)
    assert rows["1001"].revoked_at is None
    assert rows["1002"].revoked_at is not None  # not picked: stays revoked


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
    state, nonce = await _authorize(client, me)
    q = await _callback(client, nonce, code=CODE, state=state, installation_id="999999",
                        setup_action="update")
    st = q["gh_connect"]
    assert [o["installation_id"] for o in await _options(client, me, st)] == ["1001"]
    r = await client.post(f"{BASE}/connect", headers=_auth(me),
                          json={"state": st, "installation_ids": ["999999"]})
    assert r.status_code == 403


@pytest.mark.asyncio
async def test_an_install_state_coming_back_works_the_same_way(client, db, env):
    me = await _person(db)
    state, nonce = await _install(client, me)
    q = await _callback(client, nonce, installation_id=INSTALL_ID, setup_action="install",
                        code=CODE, state=state)
    assert q["gh_setup"] == "connect" and "gh_connect" in q


@pytest.mark.asyncio
async def test_a_state_back_in_another_browser_counts_as_no_state(client, db, env):
    me = await _person(db)
    for flow in (_authorize, _install):
        state, nonce = await flow(client, me)
        for cookie in (None, "z" * 43):  # no cookie, or another browser's
            st2, _ = await flow(client, me)
            q = await _callback(client, cookie, code=CODE, state=st2)
            assert q == {"gh_setup": "installed"}
        # The right cookie still works for its own state.
        assert "gh_connect" in await _callback(client, nonce, code=CODE, state=state)
    # Mismatches never reached GitHub; only the two good callbacks did.
    exchanges = [p for p in env.paths() if p.endswith("/login/oauth/access_token")]
    assert len(exchanges) == 2


@pytest.mark.asyncio
async def test_a_membership_403_counts_as_not_an_admin(client, db, env, monkeypatch):
    me = await _person(db)
    real = env.__call__

    def forbid_memberships(req: httpx.Request) -> httpx.Response:
        if req.url.path.startswith("/user/memberships/orgs/"):
            env.calls.append(req)
            return httpx.Response(403, json={"message": "Resource not accessible"})
        return real(req)

    monkeypatch.setattr(gh, "HTTP_TRANSPORT", httpx.MockTransport(forbid_memberships))
    q = await _setup_for(client, me)
    assert q == {"gh_setup": "install_needed", "gh_org": "acme"}
    assert env.redis.data == {}


@pytest.mark.asyncio
async def test_an_installation_without_an_account_type_is_skipped(client, db, env):
    me = await _person(db)
    env.installations = {"1001": {"login": "alice", "id": 4242},
                         "1002": {"login": "alice", "type": "Bot", "id": 4242},
                         "1003": {"login": "alice", "type": "User", "id": 4242}}
    r = await _connect(client, me)
    assert [i["installation_id"] for i in r.json()["installations"]] == ["1003"]


@pytest.mark.asyncio
async def test_an_oversized_github_answer_is_a_clean_refusal(client, db, env, monkeypatch):
    me = await _person(db)
    real = env.__call__

    def huge(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/user/installations":
            env.calls.append(req)
            return httpx.Response(200, content=b"[" + b" " * (gh.MAX_GH_BODY_BYTES + 10)
                                  + b"]")
        return real(req)

    monkeypatch.setattr(gh, "HTTP_TRANSPORT", httpx.MockTransport(huge))
    q = await _setup_for(client, me)
    assert q == {"gh_setup": "error", "gh_reason": "github"}
    assert f"DELETE api.github.com/applications/{CLIENT_ID}/token" in env.paths()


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
    state, nonce = await _authorize(client, me)
    q = await _callback(client, nonce, state=state, error="access_denied")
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
    state, nonce = await _authorize(client, me)
    assert "gh_connect" in await _callback(client, nonce, code=CODE, state=state)
    calls = len(env.calls)
    q = await _callback(client, nonce, code=CODE, state=state)
    assert q == {"gh_setup": "installed"}
    assert len(env.calls) == calls


@pytest.mark.asyncio
async def test_an_install_request_links_nothing(client, db, env):
    me = await _person(db)
    state, nonce = await _install(client, me)
    q = await _callback(client, nonce, setup_action="request", state=state)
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


async def _claim(db, who: Entity, full_name: str, status: str = "pending",
                 proof_method: str | None = None, surface: str = "github") -> RepoClaim:
    owner, repo = full_name.split("/")
    c = RepoClaim(entity_id=who.id, surface=surface, owner=owner, repo=repo,
                  full_name=full_name, status=status, verify_code="v" * 16,
                  proof_method=proof_method, is_private=False)
    db.add(c)
    await db.flush()
    return c


@pytest.mark.asyncio
async def test_connect_reverifies_pending_claims_on_reachable_repos(client, db, env,
                                                                    monkeypatch):
    me, other = await _person(db), await _person(db)
    reachable = await _claim(db, me, "Acme/Secret-Sauce")  # case differs from GitHub
    unreachable = await _claim(db, me, "acme/elsewhere")
    theirs = await _claim(db, other, "acme/secret-sauce")
    topic = await _claim(db, me, "acme/public-tool", status="verified",
                         proof_method="topic")
    repos = AsyncMock(return_value=[
        {"full_name": "acme/secret-sauce", "private": True},
        {"full_name": "acme/public-tool", "private": False},
    ])
    monkeypatch.setattr(gh, "_installation_repos", repos)
    scan = AsyncMock(return_value=None)
    monkeypatch.setattr(gh, "_scan_one_repo_bg", scan)
    r = await _connect(client, me)
    assert r.status_code == 201, r.text
    # The claim takes GitHub's spelling, which is the name its scan is stored under.
    assert r.json()["reverified"] == ["acme/secret-sauce"]
    repos.assert_awaited_once_with(INSTALL_ID)
    # The private repo has no stored result yet, so it's scanned now.
    scan.assert_awaited_once_with(INSTALL_ID, me.id, "acme", "secret-sauce")
    for c in (reachable, unreachable, theirs, topic):
        await db.refresh(c)
    assert (reachable.owner, reachable.repo, reachable.full_name) == (
        "acme", "secret-sauce", "acme/secret-sauce")
    assert reachable.status == "verified" and reachable.proof_method == "app"
    assert reachable.is_private is True and reachable.verified_at is not None
    assert unreachable.status == "pending"
    assert theirs.status == "pending" and theirs.proof_method is None
    assert topic.status == "verified" and topic.proof_method == "topic"
    # No duplicate claim row was made for the case-different name.
    n = (await db.execute(select(func.count()).select_from(RepoClaim).where(
        RepoClaim.entity_id == me.id))).scalar_one()
    assert n == 3


@pytest.mark.asyncio
async def test_connect_leaves_an_already_verified_claim_alone(client, db, env, monkeypatch):
    me = await _person(db)
    topic = await _claim(db, me, "acme/public-tool", status="verified", proof_method="topic")
    repos = AsyncMock(return_value=[{"full_name": "acme/public-tool", "private": False}])
    monkeypatch.setattr(gh, "_installation_repos", repos)
    listed = AsyncMock(return_value=None)
    monkeypatch.setattr(gh, "_auto_list_bg", listed)
    r = await _connect(client, me)
    assert r.status_code == 201, r.text
    assert r.json()["reverified"] == [] and r.json()["claimed"] == []
    # Covered repos are always looked up now: connecting claims them.
    repos.assert_awaited_once_with(INSTALL_ID)
    await db.refresh(topic)
    assert topic.status == "verified" and topic.proof_method == "topic"
    listed.assert_not_awaited()


@pytest.mark.asyncio
async def test_connect_claims_every_covered_repo_and_lists_only_public_ones(
        client, db, env, monkeypatch):
    from src.models import CommunityScan, PrivateScanResult

    me = await _person(db)
    monkeypatch.setattr(gh, "_installation_repos", AsyncMock(return_value=[
        {"full_name": "acme/open-tool", "private": False},
        {"full_name": "acme/secret-sauce", "private": True},
    ]))
    scan = AsyncMock(return_value=None)
    monkeypatch.setattr(gh, "_scan_one_repo_bg", scan)
    listed = AsyncMock(return_value=None)
    monkeypatch.setattr(gh, "_auto_list_bg", listed)
    r = await _connect(client, me)
    assert r.status_code == 201, r.text
    assert sorted(r.json()["claimed"]) == ["acme/open-tool", "acme/secret-sauce"]
    claims = {c.full_name: c for c in (await db.execute(select(RepoClaim).where(
        RepoClaim.entity_id == me.id))).scalars().all()}
    assert set(claims) == {"acme/open-tool", "acme/secret-sauce"}
    for c in claims.values():
        assert c.status == "verified" and c.proof_method == "app"
    assert claims["acme/open-tool"].is_private is False
    assert claims["acme/secret-sauce"].is_private is True
    # The private repo is scanned privately; only the public one is listed.
    scan.assert_awaited_once_with(INSTALL_ID, me.id, "acme", "secret-sauce")
    listed.assert_awaited_once_with(claims["acme/open-tool"].id)
    assert (await db.execute(select(func.count()).select_from(CommunityScan).where(
        func.lower(CommunityScan.repo) == "secret-sauce"))).scalar_one() == 0
    assert (await db.execute(select(func.count()).select_from(PrivateScanResult).where(
        PrivateScanResult.published.is_(True)))).scalar_one() == 0


@pytest.mark.asyncio
async def test_a_removed_claim_stays_removed_until_claimed_by_hand(client, db, env,
                                                                   monkeypatch):
    import src.github_auth as ga
    import src.scanner.scan as scan_mod
    from src.jobs.app_scan import scan_installation

    me = await _person(db)
    monkeypatch.setattr(gh, "_installation_repos", AsyncMock(return_value=[
        {"full_name": "acme/secret-sauce", "private": True}]))
    monkeypatch.setattr(gh, "_scan_one_repo_bg", AsyncMock(return_value=None))
    monkeypatch.setattr(gh, "_auto_list_bg", AsyncMock(return_value=None))
    r = await _connect(client, me)
    assert r.status_code == 201 and r.json()["claimed"] == ["acme/secret-sauce"], r.text

    async def _mine():
        return (await db.execute(select(RepoClaim).where(
            RepoClaim.entity_id == me.id))).scalars().all()

    (claim,) = await _mine()
    r = await client.delete(f"/api/v1/account/claims/{claim.id}", headers=_auth(me))
    assert r.status_code == 204, r.text
    assert await _mine() == []

    # Neither a reconnect nor the daily pass claims it again.
    r = await _connect(client, me)
    assert r.status_code == 201 and r.json()["claimed"] == [], r.text
    monkeypatch.setattr(ga, "mint_installation_token", AsyncMock(return_value="inst-tok"))
    monkeypatch.setattr(scan_mod, "scan_repo", AsyncMock(side_effect=AssertionError("no scan")))
    (inst,) = await _rows(db, me)
    summary = await scan_installation(db, inst)
    assert summary["claimed"] == [] and summary["scanned"] == 0
    assert await _mine() == []

    # Claiming it by hand works, and clears the marker.
    r = await client.post(f"{BASE}/claim-repo", headers=_auth(me),
                          json={"owner": "acme", "repo": "secret-sauce"})
    assert r.status_code == 201, r.text
    (claim,) = await _mine()
    assert claim.status == "verified" and claim.proof_method == "app"
    from src.api.account_claims_router import opted_out
    left = await opted_out(db, me.id)
    assert left.names == set() and left.ids == set()


@pytest.mark.asyncio
async def test_connect_runs_only_a_few_listings_itself(client, db, env, monkeypatch):
    from src.api.account_claims_router import AUTO_LIST_INLINE

    me = await _person(db)
    n = AUTO_LIST_INLINE + 2
    monkeypatch.setattr(gh, "_installation_repos", AsyncMock(return_value=[
        {"full_name": f"acme/pub{i}", "private": False, "id": 100 + i} for i in range(n)]))
    listed = AsyncMock(return_value=None)
    monkeypatch.setattr(gh, "_auto_list_bg", listed)
    r = await _connect(client, me)
    assert r.status_code == 201 and len(r.json()["claimed"]) == n, r.text
    assert listed.await_count == AUTO_LIST_INLINE
    # The rest stay queued for the scheduler's drain.
    states = (await db.execute(select(RepoClaim.auto_list, RepoClaim.github_repo_id).where(
        RepoClaim.entity_id == me.id))).all()
    assert sorted(s for s, _ in states) == ["pending"] * n
    assert sorted(i for _, i in states) == [100 + i for i in range(n)]


@pytest.mark.asyncio
async def test_connect_claims_at_most_the_cap_per_installation(client, db, env, monkeypatch):
    from src.jobs.app_scan import _MAX_REPOS_PER_INSTALL

    me = await _person(db)
    many = [{"full_name": f"acme/r{i}", "private": True}
            for i in range(_MAX_REPOS_PER_INSTALL + 3)]
    pending = await _claim(db, me, f"acme/r{_MAX_REPOS_PER_INSTALL + 2}")  # past the cap
    monkeypatch.setattr(gh, "_installation_repos", AsyncMock(return_value=many))
    monkeypatch.setattr(gh, "_scan_one_repo_bg", AsyncMock(return_value=None))
    monkeypatch.setattr(gh, "_auto_list_bg", AsyncMock(return_value=None))
    r = await _connect(client, me)
    assert r.status_code == 201, r.text
    assert len(r.json()["claimed"]) == _MAX_REPOS_PER_INSTALL
    # A claim the owner already made is verified again even past the cap.
    assert r.json()["reverified"] == [pending.full_name]


@pytest.mark.asyncio
async def test_claim_repo_lists_a_public_repo_but_never_a_private_one(client, db, env,
                                                                      monkeypatch):
    me = await _person(db)
    assert (await _connect(client, me)).status_code == 201
    monkeypatch.setattr(gh, "_installation_repos", AsyncMock(return_value=[
        {"full_name": "acme/open-tool", "private": False},
        {"full_name": "acme/secret-sauce", "private": True},
    ]))
    monkeypatch.setattr(gh, "_scan_one_repo_bg", AsyncMock(return_value=None))
    listed = AsyncMock(return_value=None)
    monkeypatch.setattr(gh, "_auto_list_bg", listed)
    for repo in ("secret-sauce", "open-tool"):
        r = await client.post(f"{BASE}/claim-repo", headers=_auth(me),
                              json={"owner": "acme", "repo": repo})
        assert r.status_code == 201, r.text
    public = (await db.execute(select(RepoClaim).where(
        RepoClaim.entity_id == me.id, RepoClaim.full_name == "acme/open-tool"))).scalar_one()
    listed.assert_awaited_once_with(public.id)


@pytest.mark.asyncio
async def test_connect_still_links_when_the_repo_list_fails(client, db, env, monkeypatch):
    me = await _person(db)
    c = await _claim(db, me, "acme/secret-sauce")
    monkeypatch.setattr(gh, "_installation_repos", AsyncMock(side_effect=RuntimeError("x")))
    r = await _connect(client, me)
    assert r.status_code == 201 and r.json()["reverified"] == []
    await db.refresh(c)
    assert c.status == "pending"
    assert len(await _rows(db, me)) == 1


@pytest.mark.asyncio
async def test_connect_scans_only_private_repos_without_a_stored_result(client, db, env,
                                                                        monkeypatch):
    from src.models import PrivateScanResult

    me = await _person(db)
    await _claim(db, me, "acme/new-private")
    await _claim(db, me, "acme/old-private")
    await _claim(db, me, "acme/public-one")
    db.add(PrivateScanResult(entity_id=me.id, owner="acme", repo="old-private",
                             full_name="acme/old-private", trust_score=80))
    await db.flush()
    monkeypatch.setattr(gh, "_installation_repos", AsyncMock(return_value=[
        {"full_name": "acme/new-private", "private": True},
        {"full_name": "acme/old-private", "private": True},
        {"full_name": "acme/public-one", "private": False},
    ]))
    scan = AsyncMock(return_value=None)
    monkeypatch.setattr(gh, "_scan_one_repo_bg", scan)
    r = await _connect(client, me)
    assert r.status_code == 201, r.text
    assert sorted(r.json()["reverified"]) == [
        "acme/new-private", "acme/old-private", "acme/public-one"]
    scan.assert_awaited_once_with(INSTALL_ID, me.id, "acme", "new-private")


@pytest.mark.asyncio
async def test_unpicked_or_revoked_installations_do_not_reverify(client, db, env,
                                                                 monkeypatch):
    me = await _person(db)
    # A second proven installation the owner leaves unticked, and an old revoked row.
    env.installations["555002"] = {"login": "beta", "type": "Organization", "id": 9002}
    env.memberships["beta"] = ("active", "admin")
    db.add(GitHubAppInstallation(entity_id=me.id, installation_id="555003",
                                 account_login="gamma", account_type="Organization",
                                 revoked_at=func.now()))
    beta = await _claim(db, me, "beta/tool")
    gamma = await _claim(db, me, "gamma/tool")
    seen: list[str] = []

    async def repos(inst_id):
        seen.append(inst_id)
        return [{"full_name": "beta/tool", "private": False},
                {"full_name": "gamma/tool", "private": False}] if inst_id != INSTALL_ID else []

    monkeypatch.setattr(gh, "_installation_repos", repos)
    r = await _connect(client, me, pick=[INSTALL_ID])
    assert r.status_code == 201, r.text
    assert r.json()["reverified"] == []
    assert seen == [INSTALL_ID]
    for c in (beta, gamma):
        await db.refresh(c)
        assert c.status == "pending"


@pytest.mark.asyncio
async def test_one_failing_claim_does_not_fail_the_connect(client, db, env, monkeypatch):
    import src.jobs.app_scan as app_scan

    me = await _person(db)
    bad = await _claim(db, me, "acme/bad")
    good = await _claim(db, me, "acme/good")
    real = app_scan._ensure_verified_claim

    async def flaky(db_, entity_id, owner, repo, full_name, is_private=None, **kw):
        await real(db_, entity_id, owner, repo, full_name, is_private=is_private, **kw)
        if repo == "bad":
            raise RuntimeError("boom")  # after the write: the savepoint must undo it

    monkeypatch.setattr(app_scan, "_ensure_verified_claim", flaky)
    monkeypatch.setattr(gh, "_installation_repos", AsyncMock(return_value=[
        {"full_name": "acme/bad", "private": False},
        {"full_name": "acme/good", "private": False},
    ]))
    r = await _connect(client, me)
    assert r.status_code == 201, r.text
    assert r.json()["reverified"] == ["acme/good"]
    await db.refresh(bad)
    await db.refresh(good)
    assert bad.status == "pending"
    assert good.status == "verified"
    assert len(await _rows(db, me)) == 1


@pytest.mark.asyncio
async def test_claim_repo_prefers_the_github_claim_over_an_openclaw_one(client, db, env,
                                                                       monkeypatch):
    me = await _person(db)
    assert (await _connect(client, me)).status_code == 201
    skill = await _claim(db, me, "acme/tool", surface="openclaw")
    repo = await _claim(db, me, "acme/tool")
    monkeypatch.setattr(gh, "_installation_repos", AsyncMock(
        return_value=[{"full_name": "acme/tool", "private": False}]))
    monkeypatch.setattr(gh, "_scan_one_repo_bg", AsyncMock(return_value=None))
    r = await client.post(f"{BASE}/claim-repo", headers=_auth(me),
                          json={"owner": "acme", "repo": "tool"})
    assert r.status_code == 201, r.text
    await db.refresh(skill)
    await db.refresh(repo)
    assert repo.status == "verified" and repo.proof_method == "app"
    assert skill.status == "pending"


def _repo_pages(total: int, seen: list[int]):
    def handler(req: httpx.Request) -> httpx.Response:
        assert req.url.path == "/installation/repositories"
        assert req.headers["Authorization"] == "Bearer inst-token"
        per_page, page = int(req.url.params["per_page"]), int(req.url.params["page"])
        seen.append(page)
        start = (page - 1) * per_page
        names = range(start, min(start + per_page, total))
        return httpx.Response(200, json={"total_count": total, "repositories": [
            {"full_name": f"acme/r{i}", "private": i % 2 == 0} for i in names]})
    return handler


@pytest.mark.asyncio
async def test_installation_repos_follows_pages_past_100(monkeypatch):
    import src.github_auth

    monkeypatch.setattr(src.github_auth, "mint_installation_token",
                        AsyncMock(return_value="inst-token"))
    seen: list[int] = []
    monkeypatch.setattr(gh, "HTTP_TRANSPORT", httpx.MockTransport(_repo_pages(250, seen)))
    repos = await gh._installation_repos(INSTALL_ID)
    assert seen == [1, 2, 3]
    # GitHub's numeric repo id rides along (None when the answer has none).
    assert len(repos) == 250 and repos[-1] == {"full_name": "acme/r249", "private": False,
                                               "id": None}


@pytest.mark.asyncio
async def test_installation_repos_stops_at_the_page_cap_and_logs(monkeypatch, caplog):
    import src.github_auth

    monkeypatch.setattr(src.github_auth, "mint_installation_token",
                        AsyncMock(return_value="inst-token"))
    seen: list[int] = []
    monkeypatch.setattr(gh, "HTTP_TRANSPORT", httpx.MockTransport(_repo_pages(5000, seen)))
    caplog.set_level(logging.WARNING)
    repos = await gh._installation_repos(INSTALL_ID)
    assert seen == list(range(1, gh._MAX_REPO_PAGES + 1))
    assert len(repos) == gh._MAX_REPO_PAGES * 100
    assert "page cap" in caplog.text


@pytest.mark.asyncio
async def test_claim_repo_upgrades_an_existing_pending_claim(client, db, env, monkeypatch):
    me = await _person(db)
    assert (await _connect(client, me)).status_code == 201
    pending = await _claim(db, me, "Acme/Secret-Sauce")
    monkeypatch.setattr(gh, "_installation_repos", AsyncMock(
        return_value=[{"full_name": "acme/secret-sauce", "private": True}]))
    monkeypatch.setattr(gh, "_scan_one_repo_bg", AsyncMock(return_value=None))
    r = await client.post(f"{BASE}/claim-repo", headers=_auth(me),
                          json={"owner": "acme", "repo": "secret-sauce"})
    assert r.status_code == 201, r.text
    rows = (await db.execute(select(RepoClaim).where(
        RepoClaim.entity_id == me.id))).scalars().all()
    assert [c.id for c in rows] == [pending.id]
    await db.refresh(pending)
    assert pending.status == "verified" and pending.proof_method == "app"
    assert pending.is_private is True
    assert pending.full_name == "acme/secret-sauce"  # GitHub's spelling


# --- private repos whose scan never lands (12-14) ----------------------------------


async def _private_result(db, who: Entity, full_name: str, score: int = 80):
    from src.models import PrivateScanResult

    owner, repo = full_name.split("/")
    db.add(PrivateScanResult(entity_id=who.id, owner=owner, repo=repo,
                             full_name=full_name, trust_score=score))
    await db.flush()


async def _listed(client, who: Entity) -> dict[str, dict]:
    r = await client.get("/api/v1/account/claims", headers=_auth(who))
    assert r.status_code == 200, r.text
    return {c["full_name"]: c for c in r.json()["claims"]}


async def _verified_private(db, who: Entity, full_name: str, minutes_ago: float = 0):
    c = await _claim(db, who, full_name, status="verified", proof_method="app")
    c.is_private = True
    await db.execute(text(
        "UPDATE repo_claims SET is_private = true, "
        "verified_at = now() - make_interval(secs => :s) WHERE id = :i"),
        {"s": minutes_ago * 60, "i": c.id})
    await db.flush()
    await db.refresh(c)
    return c


@pytest.mark.asyncio
async def test_claims_list_matches_a_result_stored_in_another_case(client, db, env):
    me = await _person(db)
    # The claim was typed by hand in lower case; the App scan stored GitHub's spelling.
    await _verified_private(db, me, "kenneives/news-digest", minutes_ago=60)
    await _private_result(db, me, "KenneIves/news-digest", score=77)
    row = (await _listed(client, me))["kenneives/news-digest"]
    assert row["scanned"] is True and row["score"] == 77
    assert row["scan_state"] == "scanned"


@pytest.mark.asyncio
async def test_a_private_repo_with_no_result_reads_scanning_then_failed(client, db, env):
    me = await _person(db)
    await _verified_private(db, me, "acme/fresh", minutes_ago=2)
    await _verified_private(db, me, "acme/stuck", minutes_ago=11)
    await _claim(db, me, "acme/public-tool", status="verified", proof_method="topic")
    await _claim(db, me, "acme/pending-one")
    rows = await _listed(client, me)
    assert rows["acme/fresh"]["scan_state"] == "scanning"
    assert rows["acme/stuck"]["scan_state"] == "failed"
    assert rows["acme/stuck"]["scanned"] is False
    # Additive: only verified private claims carry a state.
    assert rows["acme/public-tool"]["scan_state"] is None
    assert rows["acme/pending-one"]["scan_state"] is None


@pytest.mark.asyncio
async def test_retry_rescans_a_stuck_repo_and_restarts_the_clock(client, db, env,
                                                                 monkeypatch):
    me = await _person(db)
    assert (await _connect(client, me)).status_code == 201
    await _verified_private(db, me, "kenneives/news-digest", minutes_ago=30)
    assert (await _listed(client, me))["kenneives/news-digest"]["scan_state"] == "failed"
    monkeypatch.setattr(gh, "_installation_repos", AsyncMock(
        return_value=[{"full_name": "KenneIves/news-digest", "private": True}]))
    scan = AsyncMock(return_value=None)
    monkeypatch.setattr(gh, "_scan_one_repo_bg", scan)
    # My Tools' Retry sends the claim's own (lower-case) names.
    r = await client.post(f"{BASE}/claim-repo", headers=_auth(me),
                          json={"owner": "kenneives", "repo": "news-digest"})
    assert r.status_code == 201, r.text
    assert r.json()["full_name"] == "KenneIves/news-digest"
    scan.assert_awaited_once_with(INSTALL_ID, me.id, "KenneIves", "news-digest")
    rows = await _listed(client, me)
    assert list(rows) == ["KenneIves/news-digest"]  # renamed, not duplicated
    assert rows["KenneIves/news-digest"]["scan_state"] == "scanning"


@pytest.mark.asyncio
async def test_reconnect_queues_a_scan_for_a_case_different_private_claim(client, db, env,
                                                                          monkeypatch):
    me = await _person(db)
    await _claim(db, me, "kenneives/news-digest")  # pending, typed in lower case
    await _claim(db, me, "kenneives/old-one")
    await _private_result(db, me, "KenneIves/old-one")  # already scanned, other case
    monkeypatch.setattr(gh, "_installation_repos", AsyncMock(return_value=[
        {"full_name": "KenneIves/news-digest", "private": True},
        {"full_name": "KenneIves/old-one", "private": True},
    ]))
    scan = AsyncMock(return_value=None)
    monkeypatch.setattr(gh, "_scan_one_repo_bg", scan)
    r = await _connect(client, me)
    assert r.status_code == 201, r.text
    assert sorted(r.json()["reverified"]) == ["KenneIves/news-digest", "KenneIves/old-one"]
    scan.assert_awaited_once_with(INSTALL_ID, me.id, "KenneIves", "news-digest")
    rows = await _listed(client, me)
    assert rows["KenneIves/news-digest"]["scan_state"] == "scanning"
    assert rows["KenneIves/old-one"]["scanned"] is True


@pytest.mark.asyncio
async def test_background_scan_logs_start_finish_and_failure(monkeypatch, caplog):
    import src.jobs.app_scan as app_scan

    caplog.set_level(logging.INFO, logger=gh.logger.name)
    monkeypatch.setattr(app_scan, "scan_one_repo", AsyncMock(return_value=0))
    await gh._scan_one_repo_bg(INSTALL_ID, uuid.uuid4(), "acme", "ok-repo")
    assert "starting background scan of acme/ok-repo" in caplog.text
    assert "background scan of acme/ok-repo finished" in caplog.text

    caplog.clear()
    monkeypatch.setattr(app_scan, "scan_one_repo",
                        AsyncMock(side_effect=RuntimeError("ghs_" + "x" * 36)))
    await gh._scan_one_repo_bg(INSTALL_ID, uuid.uuid4(), "acme", "bad-repo")
    failures = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(failures) == 1
    assert "acme/bad-repo failed (RuntimeError)" in failures[0].getMessage()
    assert "ghs_" not in caplog.text  # the exception text (could hold a token) isn't logged


async def _private_rows(db, who: Entity) -> list:
    from src.models import PrivateScanResult

    return (await db.execute(select(PrivateScanResult).where(
        PrivateScanResult.entity_id == who.id))).scalars().all()


@pytest.mark.asyncio
async def test_removing_a_claim_drops_its_result_in_any_case(client, db, env):
    me, other = await _person(db), await _person(db)
    c = await _verified_private(db, me, "kenneives/news-digest", minutes_ago=60)
    await _private_result(db, me, "KenneIves/news-digest")
    await _private_result(db, other, "KenneIves/news-digest")  # someone else's: kept
    r = await client.delete(f"/api/v1/account/claims/{c.id}", headers=_auth(me))
    assert r.status_code == 204, r.text
    assert await _private_rows(db, me) == []
    assert len(await _private_rows(db, other)) == 1


@pytest.mark.asyncio
async def test_report_publish_and_unpublish_find_the_result_in_any_case(client, db, env,
                                                                       monkeypatch):
    import src.api.public_scan_router as psr
    from src.models import CommunityScan

    me = await _person(db)
    await _verified_private(db, me, "kenneives/news-digest", minutes_ago=60)
    await _private_result(db, me, "KenneIves/news-digest", score=71)
    captured: list[tuple[str, str]] = []

    async def capture(owner, repo, data, db_, surface="github"):
        captured.append((owner, repo))
        db_.add(CommunityScan(owner=owner, repo=repo, full_name=f"{owner}/{repo}",
                              trust_score=71))
        await db_.flush()

    monkeypatch.setattr(psr, "_capture_community_scan", capture)
    base = "/api/v1/account/private-report/kenneives/news-digest"
    r = await client.get(base, headers=_auth(me))
    assert r.status_code == 200 and r.json()["repo"] == "KenneIves/news-digest"
    r = await client.post(f"{base}/publish", headers=_auth(me))
    assert r.status_code == 200 and r.json()["published"] is True
    assert captured == [("KenneIves", "news-digest")]  # listed under GitHub's spelling
    r = await client.post(f"{base}/unpublish", headers=_auth(me))
    assert r.status_code == 200 and r.json()["published"] is False
    left = (await db.execute(select(func.count()).select_from(CommunityScan).where(
        func.lower(CommunityScan.full_name) == "kenneives/news-digest"))).scalar_one()
    assert left == 0
    assert (await _private_rows(db, me))[0].published is False


@pytest.mark.asyncio
async def test_disconnect_drops_claims_and_results_in_any_case(client, db, env,
                                                               monkeypatch):
    me, other = await _person(db), await _person(db)
    assert (await _connect(client, me)).status_code == 201
    await _verified_private(db, me, "kenneives/news-digest", minutes_ago=60)
    await _private_result(db, me, "KenneIves/news-digest")
    await _verified_private(db, other, "kenneives/news-digest", minutes_ago=60)
    await _private_result(db, other, "KenneIves/news-digest")
    monkeypatch.setattr(gh, "_installation_repos", AsyncMock(
        return_value=[{"full_name": "KenneIves/news-digest", "private": True}]))
    inst = (await _rows(db, me))[0]
    r = await client.delete(f"{BASE}/{inst.id}", headers=_auth(me))
    assert r.status_code == 204, r.text
    assert await _private_rows(db, me) == []
    mine = (await db.execute(select(func.count()).select_from(RepoClaim).where(
        RepoClaim.entity_id == me.id))).scalar_one()
    assert mine == 0
    assert len(await _private_rows(db, other)) == 1


@pytest.mark.asyncio
async def test_claim_repo_and_retry_are_under_the_scan_limit(client, db, env, monkeypatch):
    from fastapi import HTTPException

    from src.api.rate_limit import rate_limit_scans

    me = await _person(db)
    assert (await _connect(client, me)).status_code == 201
    monkeypatch.setattr(gh, "_installation_repos", AsyncMock(
        return_value=[{"full_name": "acme/secret-sauce", "private": True}]))
    scan = AsyncMock(return_value=None)
    monkeypatch.setattr(gh, "_scan_one_repo_bg", scan)

    async def over_limit():
        raise HTTPException(status_code=429, detail="Scan rate limit exceeded")

    app.dependency_overrides[rate_limit_scans] = over_limit
    try:
        r = await client.post(f"{BASE}/claim-repo", headers=_auth(me),
                              json={"owner": "acme", "repo": "secret-sauce"})
    finally:
        app.dependency_overrides.pop(rate_limit_scans, None)
    assert r.status_code == 429
    scan.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_store_that_fails_part_way_leaves_nothing_behind(db, monkeypatch):
    from types import SimpleNamespace

    import src.api.public_scan_router as psr
    import src.github_auth as ga
    import src.jobs.app_scan as app_scan
    import src.scanner.scan as scan_mod

    me = await _person(db)
    monkeypatch.setattr(ga, "mint_installation_token", AsyncMock(return_value="inst-tok"))
    monkeypatch.setattr(scan_mod, "scan_repo", AsyncMock(
        return_value=SimpleNamespace(error=None)))
    monkeypatch.setattr(psr, "_scan_result_to_dict", lambda _r: {"trust_score": 80})
    # Fails after the result row was flushed.
    monkeypatch.setattr(app_scan, "_maybe_notify", AsyncMock(side_effect=RuntimeError("x")))
    assert await app_scan.scan_one_repo(db, INSTALL_ID, me.id, "acme", "half") == 0
    assert await _private_rows(db, me) == []
    claims = (await db.execute(select(func.count()).select_from(RepoClaim).where(
        RepoClaim.entity_id == me.id))).scalar_one()
    assert claims == 0
    # The session is still usable for the caller's commit.
    await db.flush()


@pytest.mark.asyncio
async def test_a_background_scan_that_stalls_is_cut_off_and_logged(monkeypatch, caplog):
    import asyncio

    import src.jobs.app_scan as app_scan

    async def hang(*_a, **_k):
        await asyncio.sleep(60)

    caplog.set_level(logging.INFO, logger=gh.logger.name)
    monkeypatch.setattr(gh, "BACKGROUND_SCAN_TIMEOUT_SECONDS", 0.05)
    monkeypatch.setattr(app_scan, "scan_one_repo", hang)
    await gh._scan_one_repo_bg(INSTALL_ID, uuid.uuid4(), "acme", "slow-repo")
    warnings = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert warnings == ["scan_one_repo: background scan of acme/slow-repo timed out after 0s"]


@pytest.mark.asyncio
async def test_no_token_or_code_is_stored_or_logged(client, db, env, caplog):
    caplog.set_level(logging.DEBUG)
    me = await _person(db)
    st = await _connect_state(client, me)
    # Inspect the pending connect record before /connect consumes it.
    stored = " ".join(env.redis.data.values()) + " ".join(env.redis.data.keys())
    assert st not in stored  # the key is a hash of the state
    r = await client.post(f"{BASE}/connect", headers=_auth(me),
                          json={"state": st, "installation_ids": [INSTALL_ID]})
    assert r.status_code == 201
    row_json = (await db.execute(text(
        "SELECT coalesce(json_agg(row_to_json(i))::text, '') "
        "FROM github_app_installations i WHERE entity_id = :e"), {"e": me.id})).scalar_one()
    for secret in NEVER_SHOWN:
        assert secret not in stored
        assert secret not in row_json
        assert secret not in caplog.text
        assert secret not in r.text
