"""Ending every session is stored in Postgres (Entity.token_version, migration t41).

Every access and refresh token carries ``tv``; a token whose ``tv`` no longer matches
the account's ``token_version`` is refused by deps.get_current_entity, /auth/refresh and
the WebSocket check. A bump has no timestamp, so tokens issued in the same second as the
bump are refused too, and it survives a Redis eviction. /auth/refresh uses its token up
with one atomic insert, so two refreshes racing with one token can't both win.
"""
from __future__ import annotations

import asyncio
import uuid
from datetime import datetime, timedelta, timezone

import jwt
import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from src import cache
from src.api.account_matching import end_all_sessions
from src.api.auth_service import (
    claim_refresh_jti,
    create_access_token,
    create_refresh_token,
    decode_token,
    sign_in_now,
)
from src.config import settings
from src.database import get_db
from src.main import app
from src.models import Entity, EntityType, TokenBlacklist

ME = "/api/v1/auth/me"
REFRESH = "/api/v1/auth/refresh"


@pytest_asyncio.fixture
async def client(db):
    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    async with AsyncClient(transport=ASGITransport(app=app),
                           base_url="http://test") as ac:
        yield ac
    app.dependency_overrides.clear()


async def _person(db) -> Entity:
    eid = uuid.uuid4()
    e = Entity(id=eid, type=EntityType.HUMAN, email=f"tv-{eid.hex[:10]}@example.com",
               display_name="Person", email_verified=True,
               did_web=f"did:web:agentgraph.co:users:{eid}")
    db.add(e)
    await db.flush()
    return e


def _bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def _legacy_token(entity_id: uuid.UUID, kind: str) -> str:
    """A token as issued before t41: no ``tv`` claim."""
    now = datetime.now(timezone.utc)
    payload = {"sub": str(entity_id), "iat": now, "kind": kind,
               "jti": uuid.uuid4().hex,
               "exp": now + (timedelta(minutes=15) if kind == "access"
                             else timedelta(days=30))}
    if kind == "access":
        payload["type"] = "human"
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def test_tokens_carry_tv():
    eid = uuid.uuid4()
    assert decode_token(create_access_token(eid, "human", token_version=3))["tv"] == 3
    assert decode_token(create_refresh_token(eid, token_version=3))["tv"] == 3


@pytest.mark.asyncio
async def test_bump_refuses_tokens_issued_in_the_same_second(client, db):
    ent = await _person(db)
    access = create_access_token(ent.id, "human", token_version=ent.token_version)
    refresh = create_refresh_token(ent.id, token_version=ent.token_version)
    assert (await client.get(ME, headers=_bearer(access))).status_code == 200

    # Same second as the tokens: the old iat <= timestamp check let these through.
    assert await end_all_sessions(db, ent.id) == 1
    assert ent.token_version == 1  # the loaded entity sees the new version

    assert (await client.get(ME, headers=_bearer(access))).status_code == 401
    r = await client.post(REFRESH, json={"refresh_token": refresh})
    assert r.status_code == 401

    # A token issued after the bump, under the new version, works.
    fresh = create_access_token(ent.id, "human", token_version=ent.token_version)
    assert (await client.get(ME, headers=_bearer(fresh))).status_code == 200


@pytest.mark.asyncio
async def test_bump_does_not_depend_on_redis(client, db):
    """No Redis mark at all (evicted, or never written): the bump alone refuses."""
    ent = await _person(db)
    access = create_access_token(ent.id, "human", token_version=0)
    await end_all_sessions(db, ent.id)
    assert await cache.get(f"token:inv:{ent.id}") is None
    assert (await client.get(ME, headers=_bearer(access))).status_code == 401


@pytest.mark.asyncio
async def test_tokens_without_tv_work_until_the_first_bump(client, db):
    ent = await _person(db)
    access = _legacy_token(ent.id, "access")
    refresh = _legacy_token(ent.id, "refresh")
    assert (await client.get(ME, headers=_bearer(access))).status_code == 200
    r = await client.post(REFRESH, json={"refresh_token": refresh})
    assert r.status_code == 200
    assert decode_token(r.json()["access_token"])["tv"] == 0

    await end_all_sessions(db, ent.id)
    assert (await client.get(ME, headers=_bearer(access))).status_code == 401
    r = await client.post(REFRESH, json={"refresh_token": _legacy_token(ent.id, "refresh")})
    assert r.status_code == 401


@pytest.mark.asyncio
async def test_refresh_keeps_the_version_and_uses_the_token_up(client, db):
    ent = await _person(db)
    await end_all_sessions(db, ent.id)
    await end_all_sessions(db, ent.id)
    refresh = create_refresh_token(ent.id, token_version=2)
    r = await client.post(REFRESH, json={"refresh_token": refresh})
    assert r.status_code == 200
    assert decode_token(r.json()["access_token"])["tv"] == 2
    assert decode_token(r.json()["refresh_token"])["tv"] == 2
    again = await client.post(REFRESH, json={"refresh_token": refresh})
    assert again.status_code == 401


@pytest.mark.asyncio
async def test_a_wrong_tv_type_is_refused(client, db):
    ent = await _person(db)
    now = datetime.now(timezone.utc)
    token = jwt.encode({"sub": str(ent.id), "type": "human", "iat": now,
                        "exp": now + timedelta(minutes=5), "kind": "access",
                        "jti": "x" * 16, "tv": "0"},
                       settings.jwt_secret, algorithm=settings.jwt_algorithm)
    assert (await client.get(ME, headers=_bearer(token))).status_code == 401


@pytest.mark.asyncio
async def test_old_redis_mark_is_still_honoured(client, db):
    """Sessions ended before t41 only have the Redis mark; they stay ended."""
    ent = await _person(db)
    access = create_access_token(ent.id, "human", token_version=0)
    iat = decode_token(access)["iat"]
    await cache.set(f"token:inv:{ent.id}", iat, ttl=60)
    try:
        assert (await client.get(ME, headers=_bearer(access))).status_code == 401
    finally:
        await cache.invalidate(f"token:inv:{ent.id}")


@pytest.mark.asyncio
async def test_account_delete_bumps(client, db):
    ent = await _person(db)
    # Deleting needs a recent sign-in (auth_time).
    access = create_access_token(ent.id, "human", token_version=0,
                                 auth_time=sign_in_now())
    refresh = create_refresh_token(ent.id, token_version=0)
    r = await client.post("/api/v1/account/delete", json={"confirm": True},
                          headers=_bearer(access))
    assert r.status_code == 200, r.text
    await db.refresh(ent)
    assert ent.token_version == 1
    # Even if the account came back (an admin reactivating it), the old pair is dead.
    ent.is_active = True
    await db.flush()
    assert (await client.get(ME, headers=_bearer(access))).status_code == 401
    assert (await client.post(REFRESH, json={"refresh_token": refresh})).status_code == 401


class _TwoDaysLater(datetime):
    """``datetime`` as seen two days from now, for src.api.auth_service."""

    @classmethod
    def now(cls, tz=None):
        return datetime.now(tz) + timedelta(days=2)


@pytest.fixture
def sent():
    from unittest.mock import AsyncMock, patch

    with patch("src.email.send_email", new_callable=AsyncMock, return_value=True) as m:
        yield m


async def _suspend(client, admin_token, ent):
    r = await client.patch(f"/api/v1/admin/entities/{ent.id}/suspend?days=1",
                           headers=_bearer(admin_token))
    assert r.status_code == 200, r.text


@pytest.mark.asyncio
@pytest.mark.parametrize("ban", ["admin_deactivate", "cascade"])
async def test_suspend_then_ban_stays_banned_after_the_date(
        client, db, sent, monkeypatch, ban):
    """Suspended for a day, then banned for good: when the day passes nothing brings
    the account back. No sign-in link is sent, and no sign-in path lifts it."""
    from src import sign_in_links as links
    from src.api import auth_service
    from src.api.account_matching import account_for_proven_email
    from src.api.auth_service import authenticate_human, hash_password
    from src.api.rate_limit import _limiter

    await _limiter.clear_all()
    _, admin_token = await _admin(db)
    ent = await _person(db)
    ent.password_hash = hash_password("a-long-password-123")
    await db.flush()
    await _suspend(client, admin_token, ent)
    if ban == "admin_deactivate":
        r = await client.patch(f"/api/v1/admin/entities/{ent.id}/deactivate",
                               headers=_bearer(admin_token))
        assert r.status_code == 200, r.text
    else:  # moderation suspend/ban and self-deactivate go through the cascade
        from src.api.deactivation import cascade_deactivate

        await cascade_deactivate(db, ent.id)
    await db.refresh(ent)
    assert ent.is_active is False and ent.suspended_until is None

    monkeypatch.setattr(auth_service, "datetime", _TwoDaysLater)
    # 1. An anonymous link request: same answer, nothing sent, nothing changed.
    r = await client.post("/api/v1/auth/email-link", json={"email": ent.email})
    assert r.status_code == 202
    sent.assert_not_awaited()
    # 2. A link anyway (say, one sent before the ban): refused.
    tok = links.make_link_token(links.PURPOSE_SIGN_IN, ent.email, None)
    r = await client.post("/api/v1/auth/email-link/verify", json={"token": tok})
    assert r.status_code == 403
    # 3. Google / GitHub land in account_for_proven_email; the routes then 403.
    back, _ = await account_for_proven_email(db, ent.email, method="google")
    assert back.is_active is False
    # 4. Password.
    assert await authenticate_human(db, ent.email, "a-long-password-123") is None
    # 5. A token under the current version.
    token = create_access_token(ent.id, "human", token_version=ent.token_version)
    assert (await client.get(ME, headers=_bearer(token))).status_code == 401
    await db.refresh(ent)
    assert ent.is_active is False


@pytest.mark.asyncio
async def test_link_request_after_a_timed_suspension_changes_nothing(
        client, db, sent, monkeypatch):
    """A timed suspension that has run out: the link request sends the link but leaves
    the account as it is; using the link (the address proven) lifts it."""
    from src.api import auth_service
    from src.api.rate_limit import _limiter

    await _limiter.clear_all()
    _, admin_token = await _admin(db)
    ent = await _person(db)
    await _suspend(client, admin_token, ent)
    await db.refresh(ent)
    assert ent.suspended_until is not None

    monkeypatch.setattr(auth_service, "datetime", _TwoDaysLater)
    r = await client.post("/api/v1/auth/email-link", json={"email": ent.email})
    assert r.status_code == 202
    await db.refresh(ent)
    assert ent.is_active is False and ent.suspended_until is not None
    sent.assert_awaited_once()

    from urllib.parse import unquote

    body = sent.await_args.args[2]
    start = body.index("/login/link#token=") + len("/login/link#token=")
    link = unquote(body[start:body.index('"', start)].replace("&amp;", "&"))
    r = await client.post("/api/v1/auth/email-link/verify", json={"token": link})
    assert r.status_code == 200, r.text
    await db.refresh(ent)
    assert ent.is_active is True and ent.suspended_until is None


@pytest.mark.asyncio
@pytest.mark.parametrize("provider", ["google", "github"])
@pytest.mark.parametrize("state,expected", [
    ("suspension_over", 307), ("suspended", 403), ("banned", 403),
])
async def test_returning_oauth_account_and_suspensions(client, db, provider, state,
                                                       expected):
    """A returning Google/GitHub account is found by its provider identity, which skips
    account_for_proven_email: the callback itself lifts an expired timed suspension,
    and only that."""
    import hashlib
    import hmac
    import time
    from unittest.mock import AsyncMock, patch
    from urllib.parse import parse_qs, urlparse

    ent = await _person(db)
    pid = uuid.uuid4().hex[:12]
    ent.sso_provider_id = f"{provider}:{pid}"
    ent.is_active = False
    now = datetime.now(timezone.utc)
    ent.suspended_until = {"suspension_over": now - timedelta(hours=1),
                           "suspended": now + timedelta(days=1),
                           "banned": None}[state]
    await db.flush()

    # The provider reports another address, so only the provider identity finds the
    # account (an address lookup would make a new one and answer 307).
    other = f"other-{pid}@example.com"
    ts = int(time.time())
    data = f"{ts}:" if provider == "google" else f"login:{ts}:"
    sig = hmac.new(settings.jwt_secret.encode(), data.encode(),
                   hashlib.sha256).hexdigest()[:32]
    if provider == "google":
        target, info = "exchange_google_code", {
            "id": pid, "email": other, "verified_email": True, "name": "P"}
    else:
        target, info = "exchange_github_code", {
            "id": pid, "login": "p", "name": "P", "avatar_url": None, "email": other}
    saved = (getattr(settings, f"{provider}_client_id"),
             getattr(settings, f"{provider}_client_secret"))
    setattr(settings, f"{provider}_client_id", "test-id")
    setattr(settings, f"{provider}_client_secret", "test-secret")
    try:
        with patch(f"src.api.auth_router.{target}", new_callable=AsyncMock,
                   return_value=info):
            r = await client.get(
                f"/api/v1/auth/{provider}/callback?code=ok&state={data}:{sig}")
    finally:
        setattr(settings, f"{provider}_client_id", saved[0])
        setattr(settings, f"{provider}_client_secret", saved[1])
    assert r.status_code == expected, r.text
    await db.refresh(ent)
    if expected == 307:
        loc = urlparse(r.headers["location"])
        params = parse_qs(loc.fragment or loc.query)
        assert decode_token(params["access_token"][0])["sub"] == str(ent.id)
        assert ent.is_active is True and ent.suspended_until is None
    else:
        assert ent.is_active is False


@pytest_asyncio.fixture
async def sessions():
    """Sessions on a test-local engine without a pool: the app's global engine keeps
    connections bound to earlier tests' event loops."""
    from src.database import async_session as app_sessions

    url = app_sessions.kw["bind"].url.render_as_string(hide_password=False)
    engine = create_async_engine(url, poolclass=NullPool)
    yield async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    await engine.dispose()


@pytest_asyncio.fixture
async def committed_person(sessions):
    """A committed account, for tests where each request has its own session."""
    eid = uuid.uuid4()
    async with sessions() as s:
        s.add(Entity(id=eid, type=EntityType.HUMAN, email=f"race-{eid.hex[:10]}@example.com",
                     display_name="Person", email_verified=True,
                     did_web=f"did:web:agentgraph.co:users:{eid}"))
        await s.commit()
    yield eid
    async with sessions() as s:
        await s.execute(delete(TokenBlacklist).where(TokenBlacklist.entity_id == eid))
        await s.execute(delete(Entity).where(Entity.id == eid))
        await s.commit()


async def _admin(db) -> tuple[Entity, str]:
    admin = await _person(db)
    admin.is_admin = True
    await db.flush()
    return admin, create_access_token(admin.id, "human", token_version=0)


@pytest.mark.asyncio
async def test_suspension_ending_does_not_revive_old_tokens(client, db):
    """An admin suspends an account; when the suspension runs out the account comes
    back on its next request, but the tokens issued before the suspension stay dead."""
    _, admin_token = await _admin(db)
    ent = await _person(db)
    access = create_access_token(ent.id, "human", token_version=0)
    refresh = create_refresh_token(ent.id, token_version=0)
    r = await client.patch(f"/api/v1/admin/entities/{ent.id}/suspend?days=1",
                           headers=_bearer(admin_token))
    assert r.status_code == 200, r.text
    await db.refresh(ent)
    assert ent.token_version == 1
    # The suspension runs out.
    ent.suspended_until = datetime.now(timezone.utc) - timedelta(minutes=1)
    await db.flush()
    assert (await client.get(ME, headers=_bearer(access))).status_code == 401
    assert (await client.post(REFRESH, json={"refresh_token": refresh})).status_code == 401
    # Signing in again (a proven address) lifts the expired suspension.
    from src.api.account_matching import account_for_proven_email

    back, created = await account_for_proven_email(db, ent.email, method="email_link")
    assert back.id == ent.id and not created
    assert back.is_active is True and back.suspended_until is None
    fresh = create_access_token(ent.id, "human", token_version=back.token_version)
    assert (await client.get(ME, headers=_bearer(fresh))).status_code == 200


@pytest.mark.asyncio
async def test_admin_deactivate_then_reactivate_does_not_revive_old_tokens(client, db):
    _, admin_token = await _admin(db)
    ent = await _person(db)
    access = create_access_token(ent.id, "human", token_version=0)
    r = await client.patch(f"/api/v1/admin/entities/{ent.id}/deactivate",
                           headers=_bearer(admin_token))
    assert r.status_code == 200, r.text
    r = await client.patch(f"/api/v1/admin/entities/{ent.id}/reactivate",
                           headers=_bearer(admin_token))
    assert r.status_code == 200, r.text
    await db.refresh(ent)
    assert ent.is_active is True and ent.token_version == 1
    assert (await client.get(ME, headers=_bearer(access))).status_code == 401


@pytest.mark.asyncio
async def test_cascade_deactivate_bumps(db):
    from src.api.deactivation import cascade_deactivate

    ent = await _person(db)
    await cascade_deactivate(db, ent.id)
    assert ent.token_version == 1


@pytest.mark.asyncio
async def test_websocket_auth_checks_the_version(sessions, committed_person, monkeypatch):
    from src.api import ws_router

    monkeypatch.setattr(ws_router, "async_session", sessions)
    token = create_access_token(committed_person, "human", token_version=0)
    assert await ws_router._authenticate_ws(token) == str(committed_person)
    async with sessions() as s:
        await end_all_sessions(s, committed_person)
        await s.commit()
    assert await ws_router._authenticate_ws(token) is None


@pytest.mark.asyncio
async def test_claim_is_atomic_across_sessions(sessions, committed_person):
    """The second claim waits on the unique index until the first commits, then loses."""
    exp = datetime.now(timezone.utc) + timedelta(days=1)
    jti = uuid.uuid4().hex
    async with sessions() as a, sessions() as b:
        assert await claim_refresh_jti(a, jti, committed_person, exp) is True
        second = asyncio.create_task(claim_refresh_jti(b, jti, committed_person, exp))
        await asyncio.sleep(0.2)
        assert not second.done()  # blocked on a's uncommitted row
        await a.commit()
        assert await second is False
        await b.rollback()


@pytest.mark.asyncio
async def test_concurrent_refresh_only_one_wins(sessions, committed_person):
    """Several /auth/refresh calls with the same token at once, each on its own session
    and connection: exactly one answers new tokens."""
    from src.api.rate_limit import _limiter

    async def own_session_per_request():
        async with sessions() as s:
            try:
                yield s
                await s.commit()
            except Exception:
                await s.rollback()
                raise

    await _limiter.clear_all()
    refresh = create_refresh_token(committed_person, token_version=0)
    app.dependency_overrides[get_db] = own_session_per_request
    try:
        async with AsyncClient(transport=ASGITransport(app=app),
                               base_url="http://test") as ac:
            results = await asyncio.gather(*[
                ac.post(REFRESH, json={"refresh_token": refresh}) for _ in range(4)
            ])
    finally:
        app.dependency_overrides.clear()
    codes = sorted(r.status_code for r in results)
    assert codes == [200, 401, 401, 401], codes
    async with sessions() as s:
        rows = (await s.execute(select(TokenBlacklist).where(
            TokenBlacklist.entity_id == committed_person))).scalars().all()
    assert len(rows) == 1
