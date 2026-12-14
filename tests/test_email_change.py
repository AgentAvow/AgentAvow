"""Changing an account's email by link (src/api/email_change_router.py): asking needs a
recent sign-in; the link goes to the new address and the change happens only when it
is confirmed by a session of the account that asked; the same answer whether or not
the address is free; sessions end; the old address gets one notice with an undo link;
limits per account, per IP and per new address; Google/GitHub keep finding the account
by provider id; the old address gets no more mail."""
from __future__ import annotations

import time
import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, patch
from urllib.parse import unquote

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from src import sign_in_links as links
from src.api.auth_service import (
    create_access_token,
    create_refresh_token,
    decode_token,
    sign_in_now,
)
from src.config import settings
from src.database import get_db
from src.main import app
from src.models import (
    AlertWebhook,
    APIKey,
    AuditLog,
    DigestSend,
    DigestSubscriber,
    EmailWatch,
    Entity,
    EntityType,
    LinkedAccount,
    PasswordResetToken,
    ToolWatch,
    WebhookSubscription,
)

ASK = "/api/v1/account/email-change"
CONFIRM = "/api/v1/account/email-change/confirm"
PREVIEW = "/api/v1/account/email-change/preview"
UNDO = "/api/v1/account/email-change/undo"
REFRESH = "/api/v1/auth/refresh"
ME = "/api/v1/auth/me"
GENERIC = "We sent a link to the new address. Your email changes when you click it."


@pytest_asyncio.fixture
async def client(db):
    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test",
                           follow_redirects=False) as ac:
        yield ac
    app.dependency_overrides.clear()


@pytest.fixture(autouse=True)
def _own_client_ip(monkeypatch):
    """Each test talks from its own client IP, so the per-IP limits never carry over
    from other tests (or parallel workers sharing Redis). Account and address keys are
    already unique per test."""
    ip = f"10.{uuid.uuid4().int % 250}.{uuid.uuid4().int % 250}.{uuid.uuid4().int % 250}"
    monkeypatch.setattr("src.api.email_change_router._get_client_ip", lambda request: ip)


@pytest.fixture
def sent():
    with patch("src.email.send_email", new_callable=AsyncMock, return_value=True) as m:
        yield m


def _addr(tag: str) -> str:
    return f"{tag}-{uuid.uuid4().hex[:8]}@example.com"


async def _person(db, email, *, verified=True, sso=None,
                  etype=EntityType.HUMAN) -> Entity:
    eid = uuid.uuid4()
    e = Entity(id=eid, type=etype, email=email, display_name="Person",
               email_verified=verified, sso_provider_id=sso,
               did_web=f"did:web:agentgraph.co:users:{eid}")
    db.add(e)
    await db.flush()
    return e


def _auth(e: Entity, *, signed_in_ago: int | None = 0) -> dict:
    """A session of ``e``; ``signed_in_ago`` seconds since its sign-in (None: a token
    without auth_time)."""
    at = None if signed_in_ago is None else sign_in_now() - signed_in_ago
    tok = create_access_token(e.id, e.type.value, token_version=e.token_version or 0,
                              auth_time=at)
    return {"Authorization": f"Bearer {tok}"}


def _token_from(body: str, marker: str = "/settings/email#token=") -> str:
    start = body.index(marker) + len(marker)
    end = body.index('"', start)
    return unquote(body[start:end].replace("&amp;", "&"))


async def _confirm(client, e, tok):
    return await client.post(CONFIRM, json={"token": tok}, headers=_auth(e))


async def _ask(client, e, email, status=202):
    r = await client.post(ASK, json={"email": email}, headers=_auth(e))
    assert r.status_code == status, r.text
    if status == 202:
        assert r.json() == {"message": GENERIC}
    return r


# ── the token ─────────────────────────────────────────────────────────────────


def test_change_tokens_are_bound_to_their_purpose():
    tok = links.make_link_token(links.PURPOSE_EMAIL_CHANGE, "n@example.com",
                                extra={"a": "x", "o": "y", "v": 3})
    data = links.read_link_token(links.PURPOSE_EMAIL_CHANGE, tok, 3600)
    assert data["email"] == "n@example.com"
    assert data["extra"] == {"a": "x", "o": "y", "v": 3}
    assert links.read_link_token(links.PURPOSE_SIGN_IN, tok, 3600) is None
    # A sign-in token can't change an email either.
    sign_in = links.make_link_token(links.PURPOSE_SIGN_IN, "n@example.com")
    assert links.read_link_token(links.PURPOSE_EMAIL_CHANGE, sign_in, 3600) is None


# ── the whole flow ────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_change_happens_only_on_click(client, sent, db):
    old, new = _addr("old"), _addr("new")
    e = await _person(db, old)
    before = _auth(e)
    await _ask(client, e, new.upper())
    assert sent.await_count == 1
    to, subject, body = sent.await_args.args[:3]
    assert to == new
    assert subject == "Confirm your new AgentAvow email"
    assert "Confirm new email" in body and new not in body and old not in body
    # It names the account that asked, masked.
    assert f"Someone signed in as {old[0]}•••@example.com" in body
    assert "Only confirm if that&#x27;s you" in body
    assert sent.await_args.kwargs.get("private") is True
    # Nothing changed yet.
    await db.refresh(e)
    assert e.email == old

    r = await _confirm(client, e, _token_from(body))
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["email"] == new
    await db.refresh(e)
    assert e.email == new and e.email_verified is True
    # The old session is over; the one the confirm answered works.
    assert (await client.get(ME, headers=before)).status_code == 401
    me = await client.get(ME, headers={"Authorization": f"Bearer {data['access_token']}"})
    assert me.status_code == 200 and me.json()["email"] == new
    assert decode_token(data["refresh_token"])["tv"] == e.token_version
    # One notice to the old address, naming the new one masked.
    assert sent.await_count == 2
    to, subject, body = sent.await_args.args[:3]
    assert to == old
    assert subject == "Your AgentAvow email was changed"
    assert new[0] + "•••@example.com" in body and new not in body
    assert "security@agentavow.com" in body
    assert "/settings/email/undo#token=" in body
    assert "A linked Google or GitHub sign-in still opens the account." in body
    assert "API keys and webhooks on the account are unchanged." in body
    # The confirming session keeps its sign-in time (not renewed).
    assert decode_token(data["access_token"])["auth_time"] <= sign_in_now()
    actions = set((await db.execute(
        select(AuditLog.action).where(AuditLog.entity_id == e.id))).scalars())
    assert {"account.email_change.requested", "account.email_changed"} <= actions


@pytest.mark.asyncio
async def test_link_works_once_and_expires(client, sent, db, monkeypatch):
    e = await _person(db, _addr("old"))
    await _ask(client, e, _addr("new"))
    tok = _token_from(sent.await_args.args[2])
    monkeypatch.setattr(time, "time", lambda: datetime.now(timezone.utc).timestamp()
                        + settings.email_change_ttl_minutes * 60 + 120)
    assert (await _confirm(client, e, tok)).status_code == 400
    monkeypatch.undo()
    assert (await _confirm(client, e, tok)).status_code == 200
    again = await _confirm(client, e, tok)
    assert again.status_code == 400
    assert "expired or was already used" in again.json()["detail"]
    assert (await _confirm(client, e, "garbage")).status_code == 400


@pytest.mark.asyncio
async def test_a_second_link_dies_after_the_first_is_used(client, sent, db):
    e = await _person(db, _addr("old"))
    first, second = _addr("a"), _addr("b")
    await _ask(client, e, first)
    t1 = _token_from(sent.await_args.args[2])
    await _ask(client, e, second)
    t2 = _token_from(sent.await_args.args[2])
    assert (await _confirm(client, e, t1)).status_code == 200
    assert (await _confirm(client, e, t2)).status_code == 400
    await db.refresh(e)
    assert e.email == first


@pytest.mark.asyncio
async def test_ending_every_session_kills_a_pending_link(client, sent, db):
    from src.api.account_matching import end_all_sessions

    e = await _person(db, _addr("old"))
    await _ask(client, e, _addr("new"))
    tok = _token_from(sent.await_args.args[2])
    await end_all_sessions(db, e.id)
    assert (await _confirm(client, e, tok)).status_code == 400


# ── no enumeration ────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_taken_address_gets_the_same_answer_and_no_link(client, sent, db):
    e = await _person(db, _addr("old"))
    other = await _person(db, _addr("taken"))
    r_taken = await _ask(client, e, other.email)
    r_free = await _ask(client, e, _addr("free"))
    assert r_taken.json() == r_free.json()
    # The taken address got a note, not a link; nothing moved.
    taken_call = sent.await_args_list[0]
    assert taken_call.args[0] == other.email
    assert "/settings/email#token=" not in taken_call.args[2]
    assert "already has its own account" in taken_call.args[2]
    await db.refresh(e)
    assert e.email != other.email


@pytest.mark.asyncio
async def test_address_taken_after_the_request_is_refused_generically(client, sent, db):
    e = await _person(db, _addr("old"))
    new = _addr("new")
    await _ask(client, e, new)
    tok = _token_from(sent.await_args.args[2])
    await _person(db, new)
    r = await _confirm(client, e, tok)
    assert r.status_code == 400
    assert "expired or was already used" in r.json()["detail"]
    await db.refresh(e)
    assert e.email != new


@pytest.mark.asyncio
async def test_same_address_and_api_keys_are_refused(client, sent, db):
    e = await _person(db, _addr("old"))
    r = await _ask(client, e, e.email.upper(), status=400)
    assert r.json()["detail"] == "That's already your email."
    r = await client.post(ASK, json={"email": _addr("x")},
                          headers={**_auth(e), "X-API-Key": await _api_key(db, e)})
    assert r.status_code == 403
    assert (await client.post(ASK, json={"email": _addr("x")})).status_code == 401
    assert sent.await_count == 0


@pytest.mark.asyncio
async def test_unconfirmed_old_address_gets_no_notice(client, sent, db):
    e = await _person(db, _addr("old"), verified=False)
    await _ask(client, e, _addr("new"))
    tok = _token_from(sent.await_args.args[2])
    assert (await _confirm(client, e, tok)).status_code == 200
    assert sent.await_count == 1


# ── limits ────────────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_requests_are_limited_per_account(client, sent, db, monkeypatch):
    monkeypatch.setattr(settings, "email_change_per_account_per_hour", 2)
    e = await _person(db, _addr("old"))
    await _ask(client, e, _addr("a"))
    await _ask(client, e, _addr("b"))
    await _ask(client, e, _addr("c"), status=429)
    # Another account on the same IP is not held up by the first one's limit.
    f = await _person(db, _addr("f"))
    await _ask(client, f, _addr("d"))


@pytest.mark.asyncio
async def test_requests_are_limited_per_ip(client, sent, db, monkeypatch):
    monkeypatch.setattr(settings, "email_change_per_ip_per_hour", 2)
    for _ in range(2):
        e = await _person(db, _addr("p"))
        await _ask(client, e, _addr("n"))
    e = await _person(db, _addr("p"))
    await _ask(client, e, _addr("n"), status=429)


# ── what moves with the account ───────────────────────────────────────────────


@pytest.mark.asyncio
async def test_new_address_email_watches_move_in(client, sent, db):
    e = await _person(db, _addr("old"))
    new = _addr("new")
    ew = EmailWatch(email=new, surface="npm", owner="npm", repo="left-pad",
                    unsubscribe_token=uuid.uuid4().hex,
                    confirmed_at=datetime.now(timezone.utc))
    db.add(ew)
    await db.flush()
    db.add(ToolWatch(email_watch_id=ew.id, surface="npm", owner="npm", repo="left-pad"))
    await db.flush()
    await _ask(client, e, new)
    tok = _token_from(sent.await_args.args[2])
    assert (await _confirm(client, e, tok)).status_code == 200
    mine = (await db.execute(select(ToolWatch).where(
        ToolWatch.watcher_id == e.id))).scalars().all()
    assert [(w.owner, w.repo) for w in mine] == [("npm", "left-pad")]


@pytest.mark.asyncio
async def test_digest_goes_to_the_new_address(client, sent, db):
    from src.jobs.monthly_digest import digest_recipients

    e = await _person(db, _addr("old"))
    new = _addr("new")
    await _ask(client, e, new)
    tok = _token_from(sent.await_args.args[2])
    assert (await _confirm(client, e, tok)).status_code == 200
    addrs = {r.email for r in await digest_recipients(db) if r.entity_id == e.id}
    assert addrs == {new}


@pytest.mark.asyncio
async def test_google_identity_still_finds_the_account(client, sent, db):
    """auth_router looks Google/GitHub sign-ins up by provider id before the address,
    so a linked provider login keeps opening the account after the change."""
    e = await _person(db, _addr("old"), sso="google:12345")
    await _ask(client, e, _addr("new"))
    tok = _token_from(sent.await_args.args[2])
    assert (await _confirm(client, e, tok)).status_code == 200
    await db.refresh(e)
    assert e.sso_provider_id == "google:12345"
    found = await db.scalar(select(Entity).where(Entity.sso_provider_id == "google:12345"))
    assert found.id == e.id


# ── a stolen session isn't enough ─────────────────────────────────────────────


@pytest.mark.asyncio
async def test_asking_needs_a_recent_sign_in(client, sent, db):
    e = await _person(db, _addr("old"))
    for headers in (_auth(e, signed_in_ago=16 * 60), _auth(e, signed_in_ago=None)):
        r = await client.post(ASK, json={"email": _addr("n")}, headers=headers)
        assert r.status_code == 403
        assert r.headers.get("x-reauth-required") == "true"
        assert "sign in again" in r.json()["detail"]
    await _ask(client, e, _addr("n"))
    assert sent.await_count == 1


@pytest.mark.asyncio
async def test_refresh_keeps_the_sign_in_time(client, db):
    e = await _person(db, _addr("old"))
    at = sign_in_now() - 3600
    old = create_refresh_token(e.id, token_version=e.token_version or 0, auth_time=at)
    r = await client.post(REFRESH, json={"refresh_token": old})
    assert r.status_code == 200, r.text
    assert decode_token(r.json()["access_token"])["auth_time"] == at
    assert decode_token(r.json()["refresh_token"])["auth_time"] == at
    # A refresh token without one stays without one.
    bare = create_refresh_token(e.id, token_version=e.token_version or 0)
    r = await client.post(REFRESH, json={"refresh_token": bare})
    assert "auth_time" not in decode_token(r.json()["access_token"])


@pytest.mark.asyncio
async def test_email_link_sign_in_sets_the_sign_in_time(client, sent, db):
    e = await _person(db, _addr("old"))
    await client.post("/api/v1/auth/email-link", json={"email": e.email})
    tok = _token_from(sent.await_args.args[2], "/login/link#token=")
    r = await client.post("/api/v1/auth/email-link/verify", json={"token": tok})
    assert r.status_code == 200
    at = decode_token(r.json()["access_token"])["auth_time"]
    assert abs(sign_in_now() - at) < 5
    assert decode_token(r.json()["refresh_token"])["auth_time"] == at


# ── confirming needs the account's own session ────────────────────────────────


@pytest.mark.asyncio
async def test_confirm_needs_the_session_of_the_account_that_asked(client, sent, db):
    e = await _person(db, _addr("old"))
    new = _addr("new")
    await _ask(client, e, new)
    tok = _token_from(sent.await_args.args[2])
    # Nobody signed in: refused, the link still works afterwards.
    assert (await client.post(CONFIRM, json={"token": tok})).status_code == 401
    # Signed in to another account: refused too.
    other = await _person(db, _addr("other"))
    r = await _confirm(client, other, tok)
    assert r.status_code == 403
    assert r.json()["detail"] == "Sign in to the account that asked for this, then press Confirm."
    await db.refresh(other)
    assert other.email != new
    # An API key can't confirm.
    r = await client.post(CONFIRM, json={"token": tok},
                          headers={**_auth(e), "X-API-Key": await _api_key(db, e)})
    assert r.status_code == 403
    assert (await _confirm(client, e, tok)).status_code == 200


@pytest.mark.asyncio
async def test_preview_names_the_account_masked(client, sent, db):
    old, new = _addr("old"), _addr("new")
    e = await _person(db, old)
    await _ask(client, e, new)
    tok = _token_from(sent.await_args.args[2])
    r = await client.post(PREVIEW, json={"token": tok})
    assert r.status_code == 200
    assert r.json() == {"current": old[0] + "•••@example.com",
                        "new": new[0] + "•••@example.com"}
    assert (await client.post(PREVIEW, json={"token": "garbage"})).status_code == 400
    # Previewing doesn't use the link up.
    assert (await _confirm(client, e, tok)).status_code == 200


# ── undo from the old address ─────────────────────────────────────────────────


def _later() -> datetime:
    """A created_at after the change. (In a test everything shares one transaction,
    whose now() is from before it.)"""
    return datetime.now(timezone.utc) + timedelta(seconds=5)


async def _changed(client, sent, db, e, new):
    await _ask(client, e, new)
    assert (await _confirm(client, e, _token_from(sent.await_args.args[2]))).status_code == 200
    return _token_from(sent.await_args.args[2], "/settings/email/undo#token=")


@pytest.mark.asyncio
async def test_undo_moves_the_email_back_once(client, sent, db):
    old, new = _addr("old"), _addr("new")
    e = await _person(db, old, sso="github:1")
    undo = await _changed(client, sent, db, e, new)
    after_change = _auth(e)
    # Since the change: a Google link and an API key appeared.
    await db.execute(Entity.__table__.update().where(Entity.id == e.id)
                     .values(sso_provider_id="google:attacker"))
    key = APIKey(entity_id=e.id, key_hash=uuid.uuid4().hex * 2, label="x", is_active=True,
                 created_at=_later())
    db.add(key)
    await db.flush()

    r = await client.post(UNDO, json={"token": undo})
    assert r.status_code == 200, r.text
    assert r.json()["email"] == old
    await db.refresh(e)
    await db.refresh(key)
    assert e.email == old and e.email_verified is True
    assert e.sso_provider_id is None
    assert key.is_active is False
    assert (await client.get(ME, headers=after_change)).status_code == 401
    me = await client.get(ME, headers={"Authorization": f"Bearer {r.json()['access_token']}"})
    assert me.status_code == 200 and me.json()["email"] == old
    assert (await client.post(UNDO, json={"token": undo})).status_code == 400
    # A change token isn't an undo token.
    assert (await client.post(UNDO, json={"token": "garbage"})).status_code == 400


@pytest.mark.asyncio
async def test_undo_keeps_the_owners_own_provider_link(client, sent, db):
    e = await _person(db, _addr("old"), sso="github:1")
    undo = await _changed(client, sent, db, e, _addr("new"))
    assert (await client.post(UNDO, json={"token": undo})).status_code == 200
    await db.refresh(e)
    assert e.sso_provider_id == "github:1"


@pytest.mark.asyncio
async def test_undo_expires(client, sent, db, monkeypatch):
    e = await _person(db, _addr("old"))
    undo = await _changed(client, sent, db, e, _addr("new"))
    monkeypatch.setattr(time, "time", lambda: datetime.now(timezone.utc).timestamp()
                        + settings.email_change_undo_ttl_hours * 3600 + 120)
    assert (await client.post(UNDO, json={"token": undo})).status_code == 400


# ── the old address gets nothing more ─────────────────────────────────────────


@pytest.mark.asyncio
async def test_old_address_sign_ups_and_pending_tokens_go(client, sent, db):
    old = _addr("old")
    e = await _person(db, old)
    db.add(DigestSubscriber(email=old))
    db.add(PasswordResetToken(entity_id=e.id, token=uuid.uuid4().hex,
                              expires_at=datetime(2999, 1, 1, tzinfo=timezone.utc)))
    await db.flush()
    await _changed(client, sent, db, e, _addr("new"))
    assert await db.scalar(select(DigestSubscriber).where(DigestSubscriber.email == old)) is None
    reset = await db.scalar(select(PasswordResetToken).where(PasswordResetToken.entity_id == e.id))
    await db.refresh(reset)
    assert reset.is_used is True


@pytest.mark.asyncio
async def test_no_second_digest_this_month_at_the_new_address(client, sent, db):
    from src.email_events import recipient_hash
    from src.jobs.monthly_digest import digest_recipients, period_for

    old = _addr("old")
    e = await _person(db, old)
    now = datetime.now(timezone.utc)
    db.add(DigestSend(period=period_for(now), recipient_hash=recipient_hash(old),
                      entity_id=e.id, status="sent", unsubscribe_token_hash="x" * 64))
    await db.flush()
    await _changed(client, sent, db, e, _addr("new"))
    assert [r for r in await digest_recipients(db, now) if r.entity_id == e.id] == []


# ── the per-address cap ───────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_new_address_cap_is_per_account_with_a_global_ceiling(client, sent, db,
                                                                     monkeypatch):
    monkeypatch.setattr(settings, "email_change_new_address_per_day", 1)
    assert settings.email_change_new_address_per_day_all == 10
    monkeypatch.setattr(settings, "email_change_new_address_per_day_all", 2)
    monkeypatch.setattr(settings, "email_change_per_ip_per_hour", 100)
    target = _addr("target")
    a = await _person(db, _addr("a"))
    await _ask(client, a, target)
    await _ask(client, a, target)  # same answer, nothing sent
    assert sent.await_count == 1
    b = await _person(db, _addr("b"))
    await _ask(client, b, target)  # another account still gets through
    assert sent.await_count == 2
    c = await _person(db, _addr("c"))
    await _ask(client, c, target)  # past the overall ceiling: nothing sent
    assert sent.await_count == 2


@pytest.mark.asyncio
async def test_every_account_needs_a_recent_sign_in(client, sent, db):
    e = await _person(db, _addr("old"), verified=False)
    r = await client.post(ASK, json={"email": _addr("n")},
                          headers=_auth(e, signed_in_ago=None))
    assert r.status_code == 403 and r.headers.get("x-reauth-required") == "true"


@pytest.mark.asyncio
async def test_preview_refuses_a_dead_link(client, sent, db):
    from src.api.account_matching import end_all_sessions

    e = await _person(db, _addr("old"))
    await _ask(client, e, _addr("new"))
    tok = _token_from(sent.await_args.args[2])
    await end_all_sessions(db, e.id)
    r = await client.post(PREVIEW, json={"token": tok})
    assert r.status_code == 400 and "expired or was already used" in r.json()["detail"]

    f = await _person(db, _addr("old"))
    await _ask(client, f, _addr("new"))
    tok = _token_from(sent.await_args.args[2])
    f.is_active = False
    await db.flush()
    assert (await client.post(PREVIEW, json={"token": tok})).status_code == 400


@pytest.mark.asyncio
async def test_undo_folds_in_an_account_made_at_the_old_address_since(client, sent, db):
    """The locked-out owner signs in with the old address before pressing undo: the
    new empty account there doesn't block the undo."""
    old, new = _addr("old"), _addr("new")
    e = await _person(db, old)
    undo = await _changed(client, sent, db, e, new)
    trap = await _person(db, old)
    trap.created_at = _later()
    db.add(ToolWatch(watcher_id=trap.id, surface="npm", owner="npm", repo="kept"))
    await db.flush()
    r = await client.post(UNDO, json={"token": undo})
    assert r.status_code == 200, r.text
    await db.refresh(e)
    await db.refresh(trap)
    assert e.email == old
    assert trap.is_active is False and trap.email is None
    moved = (await db.execute(select(ToolWatch).where(
        ToolWatch.watcher_id == e.id))).scalars().all()
    assert [(w.owner, w.repo) for w in moved] == [("npm", "kept")]


@pytest.mark.asyncio
async def test_undo_refused_when_the_holder_predates_the_change(client, sent, db):
    old = _addr("old")
    e = await _person(db, old)
    undo = await _changed(client, sent, db, e, _addr("new"))
    holder = await _person(db, old)
    holder.created_at = datetime.now(timezone.utc) - timedelta(days=30)
    await db.flush()
    r = await client.post(UNDO, json={"token": undo})
    assert r.status_code == 400 and "belongs to another account" in r.json()["detail"]
    await db.refresh(holder)
    assert holder.is_active is True


@pytest.mark.asyncio
async def test_a_second_change_cant_replace_the_first_undo_link(client, sent, db):
    """The oldest live undo link wins: a second change (say, by whoever took the
    account) sends its old address a notice with no undo link, and the first owner's
    link still works and moves the email all the way back."""
    a, b, c = _addr("a"), _addr("b"), _addr("c")
    e = await _person(db, a)
    first_undo = await _changed(client, sent, db, e, b)
    await _ask(client, e, c)
    assert (await _confirm(client, e, _token_from(sent.await_args.args[2]))).status_code == 200
    to, _, notice = sent.await_args.args[:3]
    assert to == b
    assert "/settings/email/undo#token=" not in notice
    assert "contact us at security@agentavow.com" in notice
    r = await client.post(UNDO, json={"token": first_undo})
    assert r.status_code == 200, r.text
    await db.refresh(e)
    assert e.email == a
    # Used once, and the live undo is cleared: the next change gets a link again.
    assert (await client.post(UNDO, json={"token": first_undo})).status_code == 400
    await _changed(client, sent, db, e, _addr("d"))


@pytest.mark.asyncio
async def test_an_undo_token_that_isnt_the_live_one_is_refused(client, sent, db):
    e = await _person(db, _addr("a"))
    await _changed(client, sent, db, e, _addr("b"))
    forged_time = links.make_link_token(links.PURPOSE_EMAIL_UNDO, _addr("x"), extra={
        "a": str(e.id), "s": "", "t": 1})
    assert (await client.post(UNDO, json={"token": forged_time})).status_code == 400


@pytest.mark.asyncio
async def test_undo_works_when_redis_is_down(client, sent, db, monkeypatch):
    class Down:
        async def set(self, *a, **k):
            raise ConnectionError

        async def get(self, *a, **k):
            raise ConnectionError

        async def delete(self, *a, **k):
            raise ConnectionError

    e = await _person(db, _addr("a"))
    monkeypatch.setattr("src.redis_client.get_security_redis", lambda: Down())
    undo = await _changed(client, sent, db, e, _addr("b"))
    assert (await client.post(UNDO, json={"token": undo})).status_code == 200


@pytest.mark.asyncio
async def test_undo_reactivates_an_account_turned_off_since(client, sent, db):
    old = _addr("old")
    e = await _person(db, old)
    undo = await _changed(client, sent, db, e, _addr("new"))
    r = await client.post("/api/v1/account/deactivate", headers=_auth(e))
    assert r.status_code == 200, r.text
    r = await client.post(UNDO, json={"token": undo})
    assert r.status_code == 200, r.text
    await db.refresh(e)
    assert e.is_active is True and e.email == old


@pytest.mark.asyncio
async def test_undo_leaves_an_admin_deactivation_alone(client, sent, db):
    from src.audit import log_action

    e = await _person(db, _addr("old"))
    undo = await _changed(client, sent, db, e, _addr("new"))
    e.is_active = False
    await log_action(db, action="account.self_deactivate", entity_id=e.id)
    admin = await _person(db, _addr("admin"))
    await log_action(db, action="admin.entity.suspend", entity_id=admin.id,
                     resource_type="entity", resource_id=e.id)
    await db.flush()
    assert (await client.post(UNDO, json={"token": undo})).status_code == 400
    await db.refresh(e)
    assert e.is_active is False


@pytest.mark.asyncio
async def test_undo_removes_webhooks_and_linked_accounts_added_since(client, sent, db):
    e = await _person(db, _addr("old"))
    before = WebhookSubscription(entity_id=e.id, callback_url="https://a.example/s",
                                 secret_hash="1" * 64, event_types=["x"], is_active=True)
    db.add(before)
    await db.flush()
    undo = await _changed(client, sent, db, e, _addr("new"))
    later = _later()
    hook = AlertWebhook(entity_id=e.id, url="https://x.example/hook", created_at=later)
    sub = WebhookSubscription(entity_id=e.id, callback_url="https://x.example/s",
                              secret_hash="0" * 64, event_types=["x"], is_active=True,
                              created_at=later)
    link = LinkedAccount(entity_id=e.id, provider="github", provider_user_id="9",
                         created_at=later)
    db.add_all([hook, sub, link])
    await db.flush()
    hook_id, link_id = hook.id, link.id
    assert (await client.post(UNDO, json={"token": undo})).status_code == 200
    assert await db.get(AlertWebhook, hook_id, populate_existing=True) is None
    assert await db.get(LinkedAccount, link_id, populate_existing=True) is None
    await db.refresh(sub)
    assert sub.is_active is False
    # What was there before the change stays.
    await db.refresh(before)
    assert before.is_active is True


@pytest.mark.asyncio
async def test_undo_notifies_the_address_it_moves_away_from(client, sent, db):
    old, new = _addr("old"), _addr("new")
    e = await _person(db, old)
    undo = await _changed(client, sent, db, e, new)
    notice = sent.await_args.args[2]
    assert "Don&#x27;t sign up again with this address first." in notice
    assert "within 3 days" in notice
    assert (await client.post(UNDO, json={"token": undo})).status_code == 200
    to, subject, body = sent.await_args.args[:3]
    assert to == new
    assert subject == "Your AgentAvow email was moved back"
    assert f"moved back to {old[0]}•••@example.com" in body
    assert "security@agentavow.com" in body and old not in body


@pytest.mark.asyncio
async def test_confirm_email_warns_about_the_undo_window(client, sent, db):
    e = await _person(db, _addr("old"))
    await _ask(client, e, _addr("new"))
    assert "For 3 days, your old address can undo this change." in sent.await_args.args[2]


async def _api_key(db, e) -> str:
    from src.api.agent_service import hash_api_key

    plain = "ag_test_" + uuid.uuid4().hex
    db.add(APIKey(entity_id=e.id, key_hash=hash_api_key(plain), label="t", is_active=True))
    await db.flush()
    return plain


@pytest.mark.asyncio
@pytest.mark.parametrize("path,body", [
    ("/api/v1/account/delete", {"confirm": True}),
    ("/api/v1/account/deactivate", None),
])
async def test_sensitive_actions_refuse_api_keys(client, sent, db, path, body):
    """An API key can't delete or deactivate, also with another account's fresh
    session alongside it; nor can a token whose subject isn't the account."""
    a = await _person(db, _addr("a"))
    b = await _person(db, _addr("b"))
    key = await _api_key(db, a)
    for headers in ({"X-API-Key": key},
                    {"X-API-Key": key, **_auth(b)}):
        r = await client.post(path, json=body, headers=headers)
        assert r.status_code == 403, (headers.keys(), r.text)
    for ent in (a, b):
        await db.refresh(ent)
        assert ent.is_active is True


@pytest.mark.asyncio
async def test_session_claims_must_belong_to_the_account():
    from fastapi import HTTPException
    from fastapi.security import HTTPAuthorizationCredentials

    from src.api.deps import get_session_claims

    a, b = uuid.uuid4(), uuid.uuid4()
    tok = create_access_token(b, "human", auth_time=sign_in_now())
    creds = HTTPAuthorizationCredentials(scheme="Bearer", credentials=tok)

    class Current:
        id = a

    with pytest.raises(HTTPException) as exc:
        await get_session_claims(creds, None, Current())
    assert exc.value.status_code == 401
    Current.id = b
    assert (await get_session_claims(creds, None, Current()))["sub"] == str(b)


@pytest.mark.asyncio
async def test_deactivating_needs_a_recent_sign_in(client, sent, db):
    e = await _person(db, _addr("old"))
    r = await client.post("/api/v1/account/deactivate",
                          headers=_auth(e, signed_in_ago=16 * 60))
    assert r.status_code == 403 and r.headers.get("x-reauth-required") == "true"
    await db.refresh(e)
    assert e.is_active is True


@pytest.mark.asyncio
async def test_deleting_the_account_needs_a_recent_sign_in(client, sent, db):
    e = await _person(db, _addr("old"))
    r = await client.post("/api/v1/account/delete", json={"confirm": True},
                          headers=_auth(e, signed_in_ago=16 * 60))
    assert r.status_code == 403 and r.headers.get("x-reauth-required") == "true"
    await db.refresh(e)
    assert e.is_active is True
    r = await client.post("/api/v1/account/delete", json={"confirm": True},
                          headers=_auth(e))
    assert r.status_code == 200, r.text


# ── a full change for an admin made the old way, from a stale session ────────
#
# The owner's case (12-11): an older admin account (a password once, confirmed address)
# whose session is hours old. The request answers 403 + X-Reauth-Required; the person
# signs in again with an emailed link; the request is sent again and goes through; the
# confirm link moves the account, which stays an admin.


@pytest.mark.asyncio
async def test_full_change_for_an_old_admin_account_after_signing_in_again(
        client, sent, db):
    from src.api.auth_service import hash_password

    old, new = _addr("admin-old"), _addr("admin-new")
    admin = await _person(db, old)
    admin.is_admin = True
    admin.password_hash = hash_password("an-old-password-123")
    await db.flush()

    # Its sessions are old: one from before auth_time existed, one an hour old. A
    # refresh keeps the original sign-in time, so it doesn't help.
    for ago in (None, 3600):
        r = await client.post(ASK, json={"email": new}, headers=_auth(admin, signed_in_ago=ago))
        assert r.status_code == 403 and r.headers["x-reauth-required"] == "true"
    stale_refresh = create_refresh_token(admin.id, token_version=admin.token_version or 0,
                                         auth_time=sign_in_now() - 3600)
    refreshed = (await client.post(REFRESH, json={"refresh_token": stale_refresh})).json()
    r = await client.post(ASK, json={"email": new},
                          headers={"Authorization": f"Bearer {refreshed['access_token']}"})
    assert r.status_code == 403
    sent.assert_not_awaited()

    # Sign in again with an emailed link (the re-auth kind the site asks for).
    r = await client.post("/api/v1/auth/email-link",
                          json={"email": old, "next": "/settings", "reauth": True})
    assert r.status_code == 202
    body = sent.await_args.args[2]
    marker = "/login/link#token="
    link = unquote(body[body.index(marker) + len(marker):body.index('"', body.index(marker))]
                   .replace("&amp;", "&"))
    signed = (await client.post("/api/v1/auth/email-link/verify", json={"token": link})).json()
    assert signed["next"] == "/settings" and signed["new_account"] is False
    fresh = {"Authorization": f"Bearer {signed['access_token']}"}

    # The same request again now goes through, and the link goes to the new address.
    r = await client.post(ASK, json={"email": new}, headers=fresh)
    assert r.status_code == 202, r.text
    to, subject, body = sent.await_args.args[:3]
    assert to == new and subject == "Confirm your new AgentAvow email"

    r = await client.post(CONFIRM, json={"token": _token_from(body)}, headers=fresh)
    assert r.status_code == 200, r.text
    assert r.json()["email"] == new
    me = await client.get(ME, headers={"Authorization": f"Bearer {r.json()['access_token']}"})
    assert me.status_code == 200 and me.json()["email"] == new
    await db.refresh(admin)
    assert admin.email == new and admin.is_admin is True and admin.email_verified is True
    # No second account anywhere.
    assert await db.scalar(select(Entity).where(Entity.email == old)) is None


@pytest.mark.asyncio
async def test_an_account_deleted_in_settings_no_longer_holds_its_address(client, sent, db):
    """The empty account made at the new address, deleted from its own Settings: its
    row stays (anonymized) but frees the address, so the change goes through."""
    owner, new = await _person(db, _addr("owner")), _addr("freed")
    empty = await _person(db, new)
    r = await client.post("/api/v1/account/delete", json={"confirm": True},
                          headers=_auth(empty))
    assert r.status_code == 200, r.text
    await db.refresh(empty)
    assert empty.email is None
    sent.reset_mock()
    await _ask(client, owner, new.upper())
    to, subject = sent.await_args.args[:2]
    assert to == new and subject == "Confirm your new AgentAvow email"


@pytest.mark.asyncio
async def test_a_deactivated_account_still_holds_its_address(client, sent, db):
    """Deactivating (by the person or an admin) keeps the address on the row, so a change
    to it gets the 'already has an account' note and nothing changes. Only deleting the
    account frees it."""
    owner, new = await _person(db, _addr("owner")), _addr("held")
    held = await _person(db, new)
    held.is_active = False
    await db.flush()
    await _ask(client, owner, new)
    to, subject = sent.await_args.args[:2]
    assert to == new and subject == "Your AgentAvow email wasn't changed"
