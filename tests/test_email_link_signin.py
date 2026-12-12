""""Email me a link" sign-in: one-time links bound to their purpose, no account
enumeration, limits, account matching by verified email (also for Google and GitHub),
and the 30-day session."""
from __future__ import annotations

import hashlib
import hmac
import re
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
    marker = "/login/link#token="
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
    data = r.json()
    assert set(data) == {"message", "request_id"}
    assert data["message"] == "Check your email for a sign-in link and a 6-digit code."
    assert re.fullmatch(r"[A-Za-z0-9_-]{32}", data["request_id"])
    return r


@pytest.mark.asyncio
async def test_new_address_gets_a_create_account_link_and_signs_in(client, sent, db):
    email = f"new-{uuid.uuid4().hex[:8]}@example.com"
    await _ask(client, email.upper(), next="/tools")
    to, subject, body = sent.await_args.args[:3]
    assert to == email
    assert re.fullmatch(r"\d{3} \d{3} is your code to create your AgentAvow account", subject)
    assert "Create my account" in body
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
    assert row.token_hash == links.token_hash("sign_in", tok)
    assert row.token_hash != hashlib.sha256(tok.encode()).hexdigest()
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
    assert re.fullmatch(r"\d{3} \d{3} is your AgentAvow sign-in code", subject)
    r = await client.post(VERIFY, json={"token": _token_from(body)})
    assert r.status_code == 200
    assert r.json()["new_account"] is False
    assert decode_token(r.json()["access_token"])["sub"] == str(ent.id)


@pytest.mark.asyncio
async def test_link_confirms_an_unconfirmed_account_and_removes_its_password(
        client, sent, db):
    """Someone made a password account with this address and never confirmed it: the
    person who proves the inbox wins, the password goes, old sessions end."""
    from src.api.auth_service import create_access_token

    ent = await _person(db, f"squat-{uuid.uuid4().hex[:8]}@example.com",
                        verified=False, password="squatter-password-123")
    # The squatter's session, issued before the owner proves the inbox.
    squatter = create_access_token(ent.id, ent.type.value, token_version=0)
    await _ask(client, ent.email)
    r = await client.post(VERIFY, json={"token": _token_from(sent.await_args.args[2])})
    assert r.status_code == 200
    await db.refresh(ent)
    assert ent.email_verified is True and ent.password_hash is None
    assert ent.token_version == 1
    assert decode_token(r.json()["access_token"])["tv"] == 1
    old = await client.get("/api/v1/auth/me",
                           headers={"Authorization": f"Bearer {squatter}"})
    assert old.status_code == 401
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
async def test_per_address_limit_is_silent_and_per_network(client, sent, monkeypatch):
    """Past the per-address limit the answer is the same 202 and nothing is sent (never
    a 429 someone could use to keep another person locked out), and another network
    still gets a link."""
    monkeypatch.setattr(settings, "sign_in_link_per_address_per_hour", 2)
    for addr in ("lim@example.com", "LIM@example.com"):
        await _ask(client, addr)
    await _ask(client, "Lim@Example.com")  # 202, same text
    assert sent.await_count == 2
    await _ask(client, "other@example.com")
    assert sent.await_count == 3
    with patch("src.api.email_link_router._get_client_ip", return_value="198.51.100.7"):
        await _ask(client, "lim@example.com")
    assert sent.await_count == 4


@pytest.mark.asyncio
async def test_overall_per_address_cap(client, sent, monkeypatch):
    monkeypatch.setattr(settings, "sign_in_link_per_address_per_day_all", 2)
    for ip in ("198.51.100.1", "203.0.113.1", "192.0.2.1"):
        with patch("src.api.email_link_router._get_client_ip", return_value=ip):
            await _ask(client, "capped@example.com")
    assert sent.await_count == 2


def test_network_of():
    from src.api.email_link_router import network_of

    assert network_of("198.51.100.77") == "198.51.100.0/24"
    assert network_of("2001:db8::1") == "2001:db8::/64"
    assert network_of("not-an-ip") == "not-an-ip"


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
async def test_send_failure_still_answers_the_same(client, db):
    with patch("src.email.send_email", new_callable=AsyncMock, return_value=False) as m:
        await _ask(client, "fail@example.com")
    m.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize("extra", [".", "!", "=", "==", "\n", " ", "%"])
async def test_a_used_link_cant_come_back_with_a_character_added(client, sent, extra):
    await _ask(client, f"respell-{abs(hash(extra))}@example.com")
    tok = _token_from(sent.await_args.args[2])
    assert (await client.post(VERIFY, json={"token": tok})).status_code == 200
    r = await client.post(VERIFY, json={"token": tok + extra})
    assert r.status_code == 400
    # A token in any but its one canonical spelling is refused outright.
    assert links.read_link_token(links.PURPOSE_SIGN_IN, tok + extra, 3600) is None


def test_canonical_tokens_only():
    tok = links.make_link_token(links.PURPOSE_SIGN_IN, "a@example.com")
    assert links.canonical_token_bytes(tok) is not None
    for bad in (tok + ".", tok[:-1], tok + "A", tok.replace("-", "+"), "", "a\nb"):
        if bad != tok:
            assert links.canonical_token_bytes(bad) is None, bad


@pytest.mark.asyncio
async def test_used_records_outlive_their_links_by_a_day(db):
    from datetime import timedelta

    now = datetime.now(timezone.utc)
    db.add(UsedSignInLink(token_hash="a" * 64, purpose="sign_in",
                          expires_at=now - timedelta(hours=2)))
    db.add(UsedSignInLink(token_hash="b" * 64, purpose="sign_in",
                          expires_at=now - timedelta(days=2)))
    await db.flush()
    tok = links.make_link_token(links.PURPOSE_SIGN_IN, "keep@example.com")
    assert await links.mark_used(db, "sign_in", tok, now + timedelta(hours=1))
    left = set((await db.execute(select(UsedSignInLink.token_hash))).scalars())
    assert "a" * 64 in left and "b" * 64 not in left


@pytest.mark.asyncio
async def test_preview_shows_the_masked_address_and_doesnt_use_the_link(client, sent):
    await _ask(client, "preview.person@example.com")
    tok = _token_from(sent.await_args.args[2])
    r = await client.post(URL + "/preview", json={"token": tok})
    assert r.status_code == 200 and r.json() == {"email": "p•••@example.com"}
    assert (await client.post(VERIFY, json={"token": tok})).status_code == 200
    assert (await client.post(URL + "/preview", json={"token": "junk"})).status_code == 400


def test_the_link_carries_the_token_in_the_fragment():
    from src.api.email_link_router import sign_in_url

    url = sign_in_url("abc=")
    assert "/login/link#token=abc%3D" in url and "?" not in url


@pytest.mark.asyncio
async def test_two_first_sign_ins_at_once_share_one_account(db):
    """The second sign-in's lookup ran before the first one's insert: it falls back to
    the row the first one made instead of failing."""
    from src.api import account_matching as am

    first = await _person(db, "race@example.com")
    real = am.get_entity_by_email
    calls = {"n": 0}

    async def _late(db_, email):
        calls["n"] += 1
        return None if calls["n"] == 1 else await real(db_, email)

    with patch.object(am, "get_entity_by_email", _late):
        ent, created = await am.account_for_proven_email(db, "race@example.com",
                                                         method="email_link")
    assert ent.id == first.id and created is False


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

    parts = urlsplit(location)
    assert "access_token" not in parts.query  # tokens only in the fragment
    return decode_token(parse_qs(parts.fragment)["access_token"][0])["sub"]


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
@pytest.mark.parametrize("flag", [False, None, "true"])
async def test_google_unverified_address_is_refused(client, db, oauth_on, flag):
    await _person(db, "g-unv@example.com")
    info = {"id": "g-3", "email": "g-unv@example.com"}
    if flag is not None:
        info["verified_email"] = flag
    assert (await _google(client, info)).status_code == 400
    info = {"id": "g-4", "email": "g-fresh@example.com"}
    if flag is not None:
        info["verified_email"] = flag
    assert (await _google(client, info)).status_code == 400
    assert await db.scalar(select(Entity).where(
        Entity.email == "g-fresh@example.com")) is None


@pytest.mark.asyncio
async def test_confirming_an_unproven_account_cuts_off_what_was_attached(
        client, sent, db):
    """Someone made an account with this address, never proved it, and attached a key,
    a sign-in link and a webhook. The person who proves the address gets an account
    with all of that cut off."""
    from src.api.auth_service import create_access_token
    from src.models import AlertWebhook, APIKey, LinkedAccount

    ent = await _person(db, "squat2@example.com", verified=False, password="pw-123456789")
    ent.sso_provider_id = "google:attacker"
    key = APIKey(id=uuid.uuid4(), entity_id=ent.id, key_hash="h" * 64, label="k",
                 is_active=True)
    db.add(key)
    db.add(AlertWebhook(entity_id=ent.id, url="https://attacker.example/hook"))
    db.add(LinkedAccount(id=uuid.uuid4(), entity_id=ent.id, provider="github",
                         provider_user_id="1", provider_username="x"))
    await db.flush()
    old_token = create_access_token(ent.id, "human")
    time.sleep(1.1)  # sessions issued before the confirm second end

    await _ask(client, ent.email)
    r = await client.post(VERIFY, json={"token": _token_from(sent.await_args.args[2])})
    assert r.status_code == 200
    await db.refresh(ent)
    await db.refresh(key)
    assert ent.email_verified and ent.password_hash is None
    assert ent.sso_provider_id is None
    assert key.is_active is False and key.revoked_at is not None
    assert (await db.execute(select(AlertWebhook).where(
        AlertWebhook.entity_id == ent.id))).scalars().all() == []
    assert (await db.execute(select(LinkedAccount).where(
        LinkedAccount.entity_id == ent.id))).scalars().all() == []
    me = await client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {old_token}"})
    assert me.status_code == 401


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


# ── the 6-digit code ──────────────────────────────────────────────────────────

CODE = "/api/v1/auth/email-link/code"


def _code_from(body: str) -> str:
    m = re.search(r"monospace[^>]*>(\d{3}) (\d{3})</div>", body)
    assert m, "no code in the email"
    return m.group(1) + m.group(2)


async def _ask_code(client, sent, email):
    rid = (await _ask(client, email)).json()["request_id"]
    body = sent.await_args.args[2]
    return rid, _code_from(body), _token_from(body)


def _wrong(code: str) -> str:
    return f"{(int(code) + 1) % 1_000_000:06d}"


def test_email_copy_has_the_code_and_no_session_or_ttl_lines():
    from src.api.email_link_router import render_sign_in_email

    for new in (True, False):
        _, html = render_sign_in_email("https://x.test/login/link#token=t",
                                       new_account=new, code="012345")
        assert "Or type this code on the page where you asked to sign in:" in html and "012 345" in html
        assert "never ask you for it" not in html
        assert "30 days" not in html and "works once" not in html


def test_codes_and_request_ids():
    from src import sign_in_codes as sc

    assert all(re.fullmatch(r"\d{6}", sc.new_code()) for _ in range(50))
    assert re.fullmatch(sc.REQUEST_ID_PATTERN[1:-1], sc.new_request_id())
    assert sc.normalize_code(" 123 456 ") == "123456"
    assert sc.normalize_code("123-456") == "123456"
    for bad in ("12345", "1234567", "12a456", "١٢٣٤٥٦", ""):
        assert sc.normalize_code(bad) is None


@pytest.mark.asyncio
async def test_code_signs_in_the_browser_that_asked(client, sent, db):
    email = f"code-{uuid.uuid4().hex[:8]}@example.com"
    rid, code, _ = await _ask_code(client, sent, email)
    r = await client.post(CODE, json={"request_id": rid,
                                      "code": f"{code[:3]} {code[3:]}"})
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["new_account"] is True
    ent = await db.scalar(select(Entity).where(Entity.email == email))
    assert decode_token(data["access_token"])["sub"] == str(ent.id)
    actions = set((await db.execute(
        select(AuditLog.action).where(AuditLog.entity_id == ent.id))).scalars())
    assert "auth.login.email_code" in actions
    # Works once.
    again = await client.post(CODE, json={"request_id": rid, "code": code})
    assert again.status_code == 400


@pytest.mark.asyncio
async def test_code_carries_next(client, sent):
    r = await _ask(client, "nextcode@example.com", next="/tools")
    rid, body = r.json()["request_id"], sent.await_args.args[2]
    r = await client.post(CODE, json={"request_id": rid, "code": _code_from(body)})
    assert r.status_code == 200 and r.json()["next"] == "/tools"


@pytest.mark.asyncio
async def test_five_wrong_codes_kill_it(client, sent):
    rid, code, tok = await _ask_code(client, sent, "brute@example.com")
    for _ in range(settings.sign_in_code_max_attempts):
        r = await client.post(CODE, json={"request_id": rid, "code": _wrong(code)})
        assert r.status_code == 400
    r = await client.post(CODE, json={"request_id": rid, "code": code})
    assert r.status_code == 400
    # The link still works: a dead code doesn't lock the person out.
    assert (await client.post(VERIFY, json={"token": tok})).status_code == 200


@pytest.mark.asyncio
async def test_four_wrong_then_right_still_works(client, sent):
    rid, code, _ = await _ask_code(client, sent, "typo@example.com")
    for _ in range(settings.sign_in_code_max_attempts - 1):
        await client.post(CODE, json={"request_id": rid, "code": _wrong(code)})
    assert (await client.post(CODE, json={"request_id": rid, "code": code})
            ).status_code == 200


@pytest.mark.asyncio
async def test_code_only_works_with_its_own_request_id(client, sent):
    rid_a, code_a, _ = await _ask_code(client, sent, "a-code@example.com")
    rid_b, code_b, _ = await _ask_code(client, sent, "b-code@example.com")
    if code_a != code_b:
        r = await client.post(CODE, json={"request_id": rid_b, "code": code_a})
        assert r.status_code == 400
    from src.sign_in_codes import new_request_id

    r = await client.post(CODE, json={"request_id": new_request_id(), "code": code_a})
    assert r.status_code == 400
    # Both still work with their own request id.
    assert (await client.post(CODE, json={"request_id": rid_a, "code": code_a})
            ).status_code == 200
    assert (await client.post(CODE, json={"request_id": rid_b, "code": code_b})
            ).status_code == 200


@pytest.mark.asyncio
async def test_code_after_link_fails(client, sent):
    rid, code, tok = await _ask_code(client, sent, "linkfirst@example.com")
    assert (await client.post(VERIFY, json={"token": tok})).status_code == 200
    r = await client.post(CODE, json={"request_id": rid, "code": code})
    assert r.status_code == 400
    assert "wrong, expired or already used" in r.json()["detail"]


@pytest.mark.asyncio
async def test_link_after_code_fails(client, sent):
    rid, code, tok = await _ask_code(client, sent, "codefirst@example.com")
    assert (await client.post(CODE, json={"request_id": rid, "code": code})
            ).status_code == 200
    assert (await client.post(VERIFY, json={"token": tok})).status_code == 400


@pytest.mark.asyncio
async def test_expired_code_fails(client, sent, monkeypatch):
    rid, code, _ = await _ask_code(client, sent, "latecode@example.com")
    monkeypatch.setattr(time, "time", lambda: datetime.now(timezone.utc).timestamp()
                        + settings.sign_in_link_ttl_minutes * 60 + 120)
    r = await client.post(CODE, json={"request_id": rid, "code": code})
    assert r.status_code == 400


@pytest.mark.asyncio
async def test_code_record_expires_with_the_link(client, sent):
    from src import sign_in_codes as sc
    from src.redis_client import get_redis

    rid, _, _ = await _ask_code(client, sent, "ttl@example.com")
    ttl = await get_redis().ttl(sc._record_key(rid))
    assert 0 < ttl <= settings.sign_in_link_ttl_minutes * 60


@pytest.mark.asyncio
async def test_redis_holds_no_code_request_id_or_address(client, sent):
    from src import sign_in_codes as sc
    from src.redis_client import get_redis

    rid, code, tok = await _ask_code(client, sent, "stored@example.com")
    key = sc._record_key(rid)
    raw = " ".join(f"{k}={v}" for k, v in (await get_redis().hgetall(key)).items())
    assert raw and rid not in key and rid not in raw
    assert code not in raw and tok not in raw and "stored@example.com" not in raw


@pytest.mark.asyncio
async def test_request_id_reveals_nothing(client, sent, db):
    """Known, unknown, unable-to-sign-in and limited addresses get answers of the same
    shape, each with a fresh random request id."""
    gone = await _person(db, "gone-code@example.com", active=False)
    known = await _person(db, "known-code@example.com")
    answers = [(await _ask(client, a)).json()
               for a in (known.email, "nobody-code@example.com", gone.email)]
    assert len({a["request_id"] for a in answers}) == 3
    assert len({a["message"] for a in answers}) == 1
    assert [set(a) for a in answers] == [{"message", "request_id"}] * 3
    # Nothing was sent for the deactivated one, so its request id signs nothing in.
    r = await client.post(CODE, json={"request_id": answers[2]["request_id"],
                                      "code": "000000"})
    assert r.status_code == 400


@pytest.mark.asyncio
async def test_code_tries_limited_per_ip(client, sent, monkeypatch):
    monkeypatch.setattr(settings, "sign_in_code_per_ip_per_hour", 3)
    from src.sign_in_codes import new_request_id

    for _ in range(3):
        r = await client.post(CODE, json={"request_id": new_request_id(),
                                          "code": "123456"})
        assert r.status_code == 400
    r = await client.post(CODE, json={"request_id": new_request_id(), "code": "123456"})
    assert r.status_code == 429


@pytest.mark.asyncio
@pytest.mark.parametrize("payload", [
    {"request_id": "short", "code": "123456"},
    {"request_id": "x" * 32 + "!", "code": "123456"},
    {"request_id": "a" * 32, "code": "1" * 40},
])
async def test_malformed_code_requests_are_422(client, payload):
    assert (await client.post(CODE, json=payload)).status_code == 422


@pytest.mark.asyncio
async def test_code_and_request_id_never_logged(client, sent, caplog):
    import logging

    caplog.set_level(logging.DEBUG)
    rid, code, _ = await _ask_code(client, sent, "logcode@example.com")
    await client.post(CODE, json={"request_id": rid, "code": _wrong(code)})
    await client.post(CODE, json={"request_id": rid, "code": code})
    assert rid not in caplog.text
    assert f"{code[:3]} {code[3:]}" not in caplog.text
    assert "logcode@example.com" not in caplog.text


@pytest.mark.asyncio
async def test_code_turned_off_is_404(client, monkeypatch):
    monkeypatch.setattr(settings, "sign_in_link_enabled", False)
    r = await client.post(CODE, json={"request_id": "a" * 32, "code": "123456"})
    assert r.status_code == 404


def test_text_fallback_carries_link_and_code():
    from src.api.email_link_router import render_sign_in_email

    with patch("src.email._TEMPLATE_DIR", new=__import__("pathlib").Path("/nonexistent")):
        _, text = render_sign_in_email("https://x.test/l", new_account=False, code="123456")
    assert "https://x.test/l" in text and "type this code on the page where you asked to sign in: 123 456" in text


@pytest.mark.asyncio
async def test_wrong_codes_per_address_kill_its_codes_across_requests(client, sent,
                                                                      monkeypatch):
    """Wrong tries add up per address across request ids (2 asks x 5 tries); past the
    cap a fresh right code for that address fails, its link still works, and another
    address is untouched."""
    monkeypatch.setattr(settings, "sign_in_link_per_address_per_hour", 10)
    cap = settings.sign_in_code_wrong_per_address_per_day
    assert cap == 10
    email = f"many-{uuid.uuid4().hex[:8]}@example.com"
    wrong = 0
    while wrong < cap:
        rid, code, _ = await _ask_code(client, sent, email)
        for _ in range(min(settings.sign_in_code_max_attempts - 1, cap - wrong)):
            r = await client.post(CODE, json={"request_id": rid, "code": _wrong(code)})
            assert r.status_code == 400
            wrong += 1
    rid, code, tok = await _ask_code(client, sent, email)
    assert (await client.post(CODE, json={"request_id": rid, "code": code})
            ).status_code == 400
    assert (await client.post(VERIFY, json={"token": tok})).status_code == 200
    other_rid, other_code, _ = await _ask_code(client, sent, "unrelated-code@example.com")
    assert (await client.post(CODE, json={"request_id": other_rid, "code": other_code})
            ).status_code == 200


@pytest.mark.asyncio
async def test_parallel_right_codes_sign_in_exactly_once(client, sent):
    import asyncio

    rid, code, _ = await _ask_code(client, sent, "race-code@example.com")
    results = await asyncio.gather(*[
        client.post(CODE, json={"request_id": rid, "code": code}) for _ in range(10)])
    assert sorted(r.status_code for r in results) == [200] + [400] * 9


@pytest.mark.asyncio
async def test_parallel_takes_hand_out_the_token_once():
    import asyncio

    from src import sign_in_codes as sc

    rid, code = sc.new_request_id(), sc.new_code()
    assert await sc.store_code(rid, code, "tok", "par@example.com", 600)
    got = await asyncio.gather(*[sc.take_code(rid, code) for _ in range(10)])
    assert got.count("tok") == 1 and got.count(None) == 9


def test_private_subjects_never_reach_logs():
    from src.email_queue import subject_for_log

    assert subject_for_log("482 913 is your AgentAvow sign-in code", True) == "<private subject>"
    assert subject_for_log("AgentAvow monthly", False) == "AgentAvow monthly"


# ── re-auth (Settings, Change email): never creates an account ───────────────


@pytest.mark.asyncio
async def test_reauth_link_for_an_address_with_no_account_creates_nothing(client, sent, db):
    email = f"wrong-{uuid.uuid4().hex[:8]}@example.com"
    # The same 202 as ever: the flag tells nobody whether an account exists.
    await _ask(client, email, next="/settings", reauth=True)
    subject, body = sent.await_args.args[1:3]
    # It never offers to create an account.
    assert re.fullmatch(r"\d{3} \d{3} is your AgentAvow sign-in code", subject)
    assert "Create my account" not in body
    r = await client.post(VERIFY, json={"token": _token_from(body)})
    assert r.status_code == 409
    assert r.json()["detail"] == "That's not the account you were changing."
    assert await db.scalar(select(Entity).where(Entity.email == email)) is None


@pytest.mark.asyncio
async def test_reauth_code_for_an_address_with_no_account_creates_nothing(client, sent, db):
    email = f"wrong-{uuid.uuid4().hex[:8]}@example.com"
    rid = (await _ask(client, email, reauth=True)).json()["request_id"]
    code = _code_from(sent.await_args.args[2])
    r = await client.post(CODE, json={"request_id": rid, "code": code})
    assert r.status_code == 409
    assert await db.scalar(select(Entity).where(Entity.email == email)) is None


@pytest.mark.asyncio
async def test_reauth_link_signs_in_to_the_existing_account(client, sent, db):
    ent = await _person(db, f"me-{uuid.uuid4().hex[:8]}@example.com")
    await _ask(client, ent.email, next="/settings", reauth=True)
    r = await client.post(VERIFY, json={"token": _token_from(sent.await_args.args[2])})
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["new_account"] is False and data["next"] == "/settings"
    assert decode_token(data["access_token"])["sub"] == str(ent.id)


@pytest.mark.asyncio
async def test_without_reauth_a_new_address_still_creates_its_account(client, sent, db):
    email = f"first-{uuid.uuid4().hex[:8]}@example.com"
    await _ask(client, email, reauth=False)
    r = await client.post(VERIFY, json={"token": _token_from(sent.await_args.args[2])})
    assert r.status_code == 200 and r.json()["new_account"] is True
    assert await db.scalar(select(Entity).where(Entity.email == email)) is not None


def test_mask_shows_first_letter_and_domain_only():
    from src.api.email_link_router import mask_email

    # web/src/rebrand/lib/reauth.ts maskEmail masks the same way.
    assert mask_email("kenne@agentgraph.co") == "k•••@agentgraph.co"


PLAIN = "/api/v1/auth/email-link/plain"


@pytest.mark.asyncio
async def test_reauth_answer_and_mail_are_the_same_with_or_without_an_account(
        client, sent, db):
    """No enumeration through the flag: the 202 body has the same shape and message,
    and one sign-in email goes out the same way, account or not."""
    ent = await _person(db, f"has-{uuid.uuid4().hex[:8]}@example.com")
    none = f"none-{uuid.uuid4().hex[:8]}@example.com"
    answers, subjects = [], []
    for addr in (ent.email, none):
        r = await _ask(client, addr, reauth=True)
        body = r.json()
        answers.append((r.status_code, sorted(body), body["message"]))
        assert sent.await_args.args[0] == addr
        assert sent.await_args.kwargs.get("private") is True
        subjects.append(re.sub(r"\d", "0", sent.await_args.args[1]))
    assert answers[0] == answers[1]
    assert subjects[0] == subjects[1] == "000 000 is your AgentAvow sign-in code"
    assert sent.await_count == 2


@pytest.mark.asyncio
async def test_reauth_sends_nothing_to_accounts_that_cant_sign_in(client, sent, db):
    gone = await _person(db, f"gone-{uuid.uuid4().hex[:8]}@example.com", active=False)
    bot = await _person(db, f"bot-{uuid.uuid4().hex[:8]}@example.com",
                        etype=EntityType.AGENT)
    for addr in (gone.email, bot.email):
        await _ask(client, addr, reauth=True)
    sent.assert_not_awaited()


@pytest.mark.asyncio
async def test_reauth_409_uses_the_link_and_code_up(client, sent, db):
    """The 409 is final for that link: pressing again answers 400 (used), for the link
    and for its code."""
    email = f"wrong-{uuid.uuid4().hex[:8]}@example.com"
    rid = (await _ask(client, email, reauth=True)).json()["request_id"]
    body = sent.await_args.args[2]
    tok, code = _token_from(body), _code_from(body)
    assert (await client.post(VERIFY, json={"token": tok})).status_code == 409
    assert (await client.post(VERIFY, json={"token": tok})).status_code == 400
    assert (await client.post(CODE, json={"request_id": rid, "code": code})).status_code == 400
    assert await db.scalar(select(Entity).where(Entity.email == email)) is None


@pytest.mark.asyncio
async def test_after_409_a_normal_link_can_be_sent_and_creates_the_account(
        client, sent, db):
    email = f"wrong-{uuid.uuid4().hex[:8]}@example.com"
    await _ask(client, email, next="/settings", reauth=True)
    tok = _token_from(sent.await_args.args[2])
    assert (await client.post(VERIFY, json={"token": tok})).status_code == 409
    r = await client.post(PLAIN, json={"token": tok})
    assert r.status_code == 202 and set(r.json()) == {"message", "request_id"}
    to, subject, body = sent.await_args.args[:3]
    assert to == email and "create your AgentAvow account" in subject
    r = await client.post(VERIFY, json={"token": _token_from(body)})
    assert r.status_code == 200 and r.json()["new_account"] is True
    assert r.json()["next"] == "/settings"


@pytest.mark.asyncio
async def test_plain_link_only_from_a_reauth_link(client, sent):
    await _ask(client, f"plain-{uuid.uuid4().hex[:8]}@example.com")
    tok = _token_from(sent.await_args.args[2])
    assert (await client.post(PLAIN, json={"token": tok})).status_code == 400
    assert (await client.post(PLAIN, json={"token": "garbage"})).status_code == 400
    assert sent.await_count == 1
