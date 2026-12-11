""""Email me a link" sign-in: one-time links bound to their purpose, no account
enumeration, limits, account matching by verified email (also for Google and GitHub),
and the 30-day session."""
from __future__ import annotations

import hashlib
import hmac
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
from src.api.auth_service import decode_token, hash_password
from src.config import settings
from src.database import get_db
from src.main import app
from src.models import AuditLog, Entity, EntityType, UsedSignInLink

URL = "/api/v1/auth/email-link"
VERIFY = "/api/v1/auth/email-link/verify"


# ── pure: the next path and the token ─────────────────────────────────────────


@pytest.mark.parametrize("raw,expected", [
    ("/tools", "/tools"),
    ("/check/npm/left-pad?watch=1#x", "/check/npm/left-pad?watch=1#x"),
    ("//evil.com", None),
    ("/\\evil.com", None),
    ("https://evil.com/", None),
    ("javascript:alert(1)", None),
    ("tools", None),
    ("/a b", None),
    ("/a\nb", None),
    ("/login", None),
    ("/login/link?token=x", None),
    ("/rebrand/login", None),
    ("/" + "a" * 600, None),
    ("", None),
    (None, None),
])
def test_safe_next(raw, expected):
    assert links.safe_next(raw) == expected


def test_token_round_trip_and_purpose_binding():
    tok = links.make_link_token(links.PURPOSE_SIGN_IN, " Person@Example.com ", "/tools")
    data = links.read_link_token(links.PURPOSE_SIGN_IN, tok, 3600)
    assert data["email"] == "person@example.com"
    assert data["next"] == "/tools"
    # The address is not readable from the token.
    assert "person" not in unquote(tok).lower()
    # Another purpose can't read it, and an unknown purpose is refused outright.
    with pytest.raises(ValueError):
        links.read_link_token("watch_confirm", tok, 3600)


def test_token_tampered_or_expired_is_refused():
    tok = links.make_link_token(links.PURPOSE_SIGN_IN, "a@example.com")
    flipped = tok[:-5] + ("A" if tok[-5] != "A" else "B") + tok[-4:]
    assert links.read_link_token(links.PURPOSE_SIGN_IN, flipped, 3600) is None
    assert links.read_link_token(links.PURPOSE_SIGN_IN, "", 3600) is None
    assert links.read_link_token(links.PURPOSE_SIGN_IN, "x" * 5000, 3600) is None
    with patch("time.time", return_value=time.time() + 7200):
        assert links.read_link_token(links.PURPOSE_SIGN_IN, tok, 3600) is None


def test_unsafe_next_is_dropped_when_minting():
    tok = links.make_link_token(links.PURPOSE_SIGN_IN, "a@example.com", "//evil.com")
    assert links.read_link_token(links.PURPOSE_SIGN_IN, tok, 3600)["next"] is None


def test_watch_confirm_tokens_are_not_sign_in_tokens():
    from src.api import watch_email_router as w

    tok = w.make_confirm_token("a@example.com", "npm", "npm", "x", False)
    assert links.read_link_token(links.PURPOSE_SIGN_IN, tok, 3600) is None


# ── API ───────────────────────────────────────────────────────────────────────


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


def _token_from(body: str) -> str:
    marker = "/login/link?token="
    start = body.index(marker) + len(marker)
    end = body.index('"', start)
    return unquote(body[start:end].replace("&amp;", "&"))


async def _person(db, email, *, verified=True, password=None, active=True,
                  etype=EntityType.HUMAN) -> Entity:
    eid = uuid.uuid4()
    e = Entity(id=eid, type=etype, email=email, display_name="Person",
               email_verified=verified, is_active=active,
               password_hash=hash_password(password) if password else None,
               did_web=f"did:web:agentgraph.co:users:{eid}")
    db.add(e)
    await db.flush()
    return e


async def _ask(client, email, **kw):
    r = await client.post(URL, json={"email": email, **kw})
    assert r.status_code == 202, r.text
    assert r.json() == {"message": "If that address can sign in, we sent a link. "
                                   "Check your email."}
    return r


@pytest.mark.asyncio
async def test_new_address_gets_a_create_account_link_and_signs_in(client, sent, db):
    email = f"new-{uuid.uuid4().hex[:8]}@example.com"
    await _ask(client, email.upper(), next="/tools")
    to, subject, body = sent.await_args.args[:3]
    assert to == email
    assert subject == "Confirm and create your AgentAvow account"
    assert "Confirm and create my account" in body
    assert sent.await_args.kwargs.get("private") is True
    # Nothing was stored for the address before the click.
    assert await db.scalar(select(Entity).where(Entity.email == email)) is None

    r = await client.post(VERIFY, json={"token": _token_from(body)})
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["new_account"] is True and data["next"] == "/tools"
    ent = await db.scalar(select(Entity).where(Entity.email == email))
    assert ent.email_verified is True and ent.password_hash is None
    assert decode_token(data["access_token"])["sub"] == str(ent.id)
    actions = set((await db.execute(
        select(AuditLog.action).where(AuditLog.entity_id == ent.id))).scalars())
    assert {"auth.register.email_link", "auth.login.email_link"} <= actions


@pytest.mark.asyncio
async def test_link_works_once(client, sent, db):
    await _ask(client, "once@example.com")
    tok = _token_from(sent.await_args.args[2])
    assert (await client.post(VERIFY, json={"token": tok})).status_code == 200
    again = await client.post(VERIFY, json={"token": tok})
    assert again.status_code == 400
    assert "expired or was already used" in again.json()["detail"]
    # Only a hash of the used link is kept.
    row = (await db.execute(select(UsedSignInLink))).scalars().one()
    assert row.token_hash == hashlib.sha256(tok.encode()).hexdigest()
    assert row.purpose == "sign_in"


@pytest.mark.asyncio
async def test_expired_or_forged_link_is_refused(client, sent, db, monkeypatch):
    await _ask(client, "late@example.com")
    tok = _token_from(sent.await_args.args[2])
    monkeypatch.setattr(time, "time", lambda: datetime.now(timezone.utc).timestamp()
                        + settings.sign_in_link_ttl_minutes * 60 + 120)
    assert (await client.post(VERIFY, json={"token": tok})).status_code == 400
    monkeypatch.undo()
    assert (await client.post(VERIFY, json={"token": "garbage"})).status_code == 400
    assert await db.scalar(select(Entity).where(Entity.email == "late@example.com")) is None


@pytest.mark.asyncio
async def test_existing_account_gets_a_sign_in_link(client, sent, db):
    ent = await _person(db, f"old-{uuid.uuid4().hex[:8]}@example.com")
    await _ask(client, ent.email)
    subject, body = sent.await_args.args[1:3]
    assert subject == "Your AgentAvow sign-in link"
    r = await client.post(VERIFY, json={"token": _token_from(body)})
    assert r.status_code == 200
    assert r.json()["new_account"] is False
    assert decode_token(r.json()["access_token"])["sub"] == str(ent.id)


@pytest.mark.asyncio
async def test_link_confirms_an_unconfirmed_account_and_removes_its_password(
        client, sent, db):
    """Someone made a password account with this address and never confirmed it: the
    person who proves the inbox wins, the password goes, old sessions end."""
    from src import cache

    ent = await _person(db, f"squat-{uuid.uuid4().hex[:8]}@example.com",
                        verified=False, password="squatter-password-123")
    await _ask(client, ent.email)
    r = await client.post(VERIFY, json={"token": _token_from(sent.await_args.args[2])})
    assert r.status_code == 200
    await db.refresh(ent)
    assert ent.email_verified is True and ent.password_hash is None
    inv = await cache.get(f"token:inv:{ent.id}")
    assert inv is not None and inv < time.time()
    # The new session itself still works.
    me = await client.get("/api/v1/auth/me",
                          headers={"Authorization": f"Bearer {r.json()['access_token']}"})
    assert me.status_code == 200


@pytest.mark.asyncio
async def test_no_enumeration_and_nothing_sent_to_accounts_that_cant_sign_in(
        client, sent, db):
    gone = await _person(db, "gone@example.com", active=False)
    bot = await _person(db, "bot@example.com", etype=EntityType.AGENT)
    for addr in (gone.email, bot.email):
        await _ask(client, addr)
    sent.assert_not_awaited()
    await _ask(client, "nobody-yet@example.com")
    assert sent.await_count == 1


@pytest.mark.asyncio
async def test_deactivated_account_cant_use_a_link(client, sent, db):
    ent = await _person(db, "later-off@example.com")
    await _ask(client, ent.email)
    ent.is_active = False
    await db.flush()
    r = await client.post(VERIFY, json={"token": _token_from(sent.await_args.args[2])})
    assert r.status_code == 403


@pytest.mark.asyncio
async def test_per_address_limit(client, sent, monkeypatch):
    monkeypatch.setattr(settings, "sign_in_link_per_address_per_hour", 2)
    for addr in ("lim@example.com", "LIM@example.com"):
        await _ask(client, addr)
    r = await client.post(URL, json={"email": "Lim@Example.com"})
    assert r.status_code == 429
    assert sent.await_count == 2
    await _ask(client, "other@example.com")


@pytest.mark.asyncio
async def test_per_ip_limit(client, sent, monkeypatch):
    monkeypatch.setattr(settings, "sign_in_link_per_ip_per_hour", 2)
    for i in range(2):
        await _ask(client, f"ip{i}@example.com")
    assert (await client.post(URL, json={"email": "ip9@example.com"})).status_code == 429


@pytest.mark.asyncio
async def test_unsafe_next_never_comes_back(client, sent):
    await _ask(client, "nx@example.com", next="//evil.example/steal")
    r = await client.post(VERIFY, json={"token": _token_from(sent.await_args.args[2])})
    assert r.status_code == 200 and r.json()["next"] is None


@pytest.mark.asyncio
async def test_send_failure_is_502(client, db):
    with patch("src.email.send_email", new_callable=AsyncMock, return_value=False):
        r = await client.post(URL, json={"email": "fail@example.com"})
    assert r.status_code == 502


@pytest.mark.asyncio
async def test_turned_off_is_404(client, sent, monkeypatch):
    monkeypatch.setattr(settings, "sign_in_link_enabled", False)
    assert (await client.post(URL, json={"email": "a@example.com"})).status_code == 404
    assert (await client.post(VERIFY, json={"token": "x"})).status_code == 404


@pytest.mark.asyncio
async def test_token_never_logged(client, sent, caplog):
    import logging

    caplog.set_level(logging.DEBUG)
    await _ask(client, "logcheck@example.com")
    tok = _token_from(sent.await_args.args[2])
    await client.post(VERIFY, json={"token": tok})
    assert tok not in caplog.text
    assert "logcheck@example.com" not in caplog.text


# ── session length ────────────────────────────────────────────────────────────


def test_refresh_token_lasts_30_days_by_default():
    from src.api.auth_service import create_refresh_token
    from src.config import Settings

    assert Settings.model_fields["jwt_refresh_token_expire_days"].default == 30
    payload = decode_token(create_refresh_token(uuid.uuid4()))
    days = (payload["exp"] - payload["iat"]) / 86400
    assert round(days) == settings.jwt_refresh_token_expire_days


# ── Google and GitHub: same account per verified email ────────────────────────


def _google_state() -> str:
    data = f"{int(time.time())}:"
    sig = hmac.new(settings.jwt_secret.encode(), data.encode(),
                   hashlib.sha256).hexdigest()[:32]
    return f"{data}:{sig}"


def _github_state() -> str:
    data = f"login:{int(time.time())}:"
    sig = hmac.new(settings.jwt_secret.encode(), data.encode(),
                   hashlib.sha256).hexdigest()[:32]
    return f"{data}:{sig}"


@pytest.fixture
def oauth_on(monkeypatch):
    for k in ("google_client_id", "google_client_secret",
              "github_client_id", "github_client_secret"):
        monkeypatch.setattr(settings, k, "test-" + k)


def _sub(location: str) -> str:
    from urllib.parse import parse_qs, urlsplit

    return decode_token(parse_qs(urlsplit(location).query)["access_token"][0])["sub"]


async def _google(client, info):
    with patch("src.api.auth_router.exchange_google_code", new_callable=AsyncMock,
               return_value=info):
        return await client.get(
            f"/api/v1/auth/google/callback?code=c&state={_google_state()}")


@pytest.mark.asyncio
async def test_google_verified_attaches_to_confirmed_account(client, db, oauth_on):
    ent = await _person(db, "g-same@example.com", password="pw-123456789")
    r = await _google(client, {"id": "g-1", "email": "G-Same@example.com",
                               "verified_email": True, "name": "G"})
    assert r.status_code == 307 and _sub(r.headers["location"]) == str(ent.id)
    await db.refresh(ent)
    assert ent.sso_provider_id == "google:g-1"
    assert ent.password_hash is not None  # a confirmed account keeps its password here


@pytest.mark.asyncio
async def test_google_verified_wins_over_an_unconfirmed_account(client, db, oauth_on):
    ent = await _person(db, "g-squat@example.com", verified=False, password="pw-123456789")
    r = await _google(client, {"id": "g-2", "email": "g-squat@example.com",
                               "verified_email": True})
    assert r.status_code == 307 and _sub(r.headers["location"]) == str(ent.id)
    await db.refresh(ent)
    assert ent.email_verified is True and ent.password_hash is None


@pytest.mark.asyncio
async def test_google_unverified_never_attaches_by_email(client, db, oauth_on):
    await _person(db, "g-unv@example.com")
    r = await _google(client, {"id": "g-3", "email": "g-unv@example.com",
                               "verified_email": False})
    assert r.status_code == 400
    # With no account at the address, it makes a new one, email unconfirmed.
    r = await _google(client, {"id": "g-4", "email": "g-fresh@example.com"})
    assert r.status_code == 307
    fresh = await db.scalar(select(Entity).where(Entity.email == "g-fresh@example.com"))
    assert fresh.email_verified is False


@pytest.mark.asyncio
async def test_google_identity_found_even_after_the_address_changed(client, db, oauth_on):
    ent = await _person(db, "g-old@example.com")
    ent.sso_provider_id = "google:g-5"
    await db.flush()
    r = await _google(client, {"id": "g-5", "email": "g-new@example.com",
                               "verified_email": True})
    assert r.status_code == 307 and _sub(r.headers["location"]) == str(ent.id)


@pytest.mark.asyncio
async def test_github_attaches_by_verified_email_and_confirms(client, db, oauth_on):
    ent = await _person(db, "gh-squat@example.com", verified=False, password="pw-123456789")
    with patch("src.api.auth_router.exchange_github_code", new_callable=AsyncMock,
               return_value={"id": 99, "login": "u", "email": "gh-squat@example.com",
                             "_access_token": "t"}):
        r = await client.get(
            f"/api/v1/auth/github/callback?code=c&state={_github_state()}")
    assert r.status_code == 307 and _sub(r.headers["location"]) == str(ent.id)
    await db.refresh(ent)
    assert ent.email_verified is True and ent.password_hash is None
    assert ent.sso_provider_id == "github:99"
