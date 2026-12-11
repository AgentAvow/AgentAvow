"""Changing an account's email by link (src/api/email_change_router.py): the link goes
to the new address and the change happens only when it is used; the same answer
whether or not the address is free; sessions end; the old address gets one notice;
limits per account and per IP; Google/GitHub keep finding the account by provider id."""
from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone
from unittest.mock import AsyncMock, patch
from urllib.parse import unquote

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from src import sign_in_links as links
from src.api.auth_service import create_access_token, decode_token
from src.config import settings
from src.database import get_db
from src.main import app
from src.models import AuditLog, EmailWatch, Entity, EntityType, ToolWatch

ASK = "/api/v1/account/email-change"
CONFIRM = "/api/v1/account/email-change/confirm"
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


def _auth(e: Entity) -> dict:
    tok = create_access_token(e.id, e.type.value, token_version=e.token_version or 0)
    return {"Authorization": f"Bearer {tok}"}


def _token_from(body: str) -> str:
    marker = "/settings/email#token="
    start = body.index(marker) + len(marker)
    end = body.index('"', start)
    return unquote(body[start:end].replace("&amp;", "&"))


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
    assert sent.await_args.kwargs.get("private") is True
    # Nothing changed yet.
    await db.refresh(e)
    assert e.email == old

    r = await client.post(CONFIRM, json={"token": _token_from(body)})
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
    assert (await client.post(CONFIRM, json={"token": tok})).status_code == 400
    monkeypatch.undo()
    assert (await client.post(CONFIRM, json={"token": tok})).status_code == 200
    again = await client.post(CONFIRM, json={"token": tok})
    assert again.status_code == 400
    assert "expired or was already used" in again.json()["detail"]
    assert (await client.post(CONFIRM, json={"token": "garbage"})).status_code == 400


@pytest.mark.asyncio
async def test_a_second_link_dies_after_the_first_is_used(client, sent, db):
    e = await _person(db, _addr("old"))
    first, second = _addr("a"), _addr("b")
    await _ask(client, e, first)
    t1 = _token_from(sent.await_args.args[2])
    await _ask(client, e, second)
    t2 = _token_from(sent.await_args.args[2])
    assert (await client.post(CONFIRM, json={"token": t1})).status_code == 200
    assert (await client.post(CONFIRM, json={"token": t2})).status_code == 400
    await db.refresh(e)
    assert e.email == first


@pytest.mark.asyncio
async def test_ending_every_session_kills_a_pending_link(client, sent, db):
    from src.api.account_matching import end_all_sessions

    e = await _person(db, _addr("old"))
    await _ask(client, e, _addr("new"))
    tok = _token_from(sent.await_args.args[2])
    await end_all_sessions(db, e.id)
    assert (await client.post(CONFIRM, json={"token": tok})).status_code == 400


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
    r = await client.post(CONFIRM, json={"token": tok})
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
                          headers={**_auth(e), "X-API-Key": "anything"})
    assert r.status_code == 403
    assert (await client.post(ASK, json={"email": _addr("x")})).status_code == 401
    assert sent.await_count == 0


@pytest.mark.asyncio
async def test_unconfirmed_old_address_gets_no_notice(client, sent, db):
    e = await _person(db, _addr("old"), verified=False)
    await _ask(client, e, _addr("new"))
    tok = _token_from(sent.await_args.args[2])
    assert (await client.post(CONFIRM, json={"token": tok})).status_code == 200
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
    assert (await client.post(CONFIRM, json={"token": tok})).status_code == 200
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
    assert (await client.post(CONFIRM, json={"token": tok})).status_code == 200
    addrs = {r.email for r in await digest_recipients(db) if r.entity_id == e.id}
    assert addrs == {new}


@pytest.mark.asyncio
async def test_google_identity_still_finds_the_account(client, sent, db):
    """auth_router looks Google/GitHub sign-ins up by provider id before the address,
    so a linked provider login keeps opening the account after the change."""
    e = await _person(db, _addr("old"), sso="google:12345")
    await _ask(client, e, _addr("new"))
    tok = _token_from(sent.await_args.args[2])
    assert (await client.post(CONFIRM, json={"token": tok})).status_code == 200
    await db.refresh(e)
    assert e.sso_provider_id == "google:12345"
    found = await db.scalar(select(Entity).where(Entity.sso_provider_id == "google:12345"))
    assert found.id == e.id
