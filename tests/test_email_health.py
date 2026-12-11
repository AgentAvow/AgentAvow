"""Email health: every send is recorded (no address, a hash and the domain), Resend's
signed webhook adds delivered / bounced / complained / failed, 3 bounces or a complaint
pause the address (but not the emails people ask for), and the admin dashboard."""
from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import json
import time
import uuid
from unittest.mock import AsyncMock, patch

import httpx
import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from src import email_events as ev
from src.api.auth_service import create_access_token
from src.api.resend_webhook_router import verify_svix_signature
from src.config import settings
from src.database import get_db
from src.main import app
from src.models import EmailAddressHealth, EmailEvent, Entity, EntityType

KEY = b"0123456789abcdef0123456789abcdef"
SECRET = "whsec_" + base64.b64encode(KEY).decode()
HOOK = "/api/v1/email/resend/webhook"


def _sign(body: bytes, msg_id: str = "msg_1", ts: int | None = None, key: bytes = KEY):
    ts = int(time.time()) if ts is None else ts
    sig = base64.b64encode(hmac.new(key, f"{msg_id}.{ts}.".encode() + body,
                                    hashlib.sha256).digest()).decode()
    return {"svix-id": msg_id, "svix-timestamp": str(ts), "svix-signature": f"v1,{sig}",
            "content-type": "application/json"}


# ── pure ──────────────────────────────────────────────────────────────────────


def test_svix_signature():
    body = b'{"type":"email.delivered"}'
    h = _sign(body)
    args = (h["svix-id"], h["svix-timestamp"], h["svix-signature"], body)
    assert verify_svix_signature(SECRET, *args)
    # One of several signatures may match (key rotation).
    assert verify_svix_signature(SECRET, h["svix-id"], h["svix-timestamp"],
                                 "v1,bm9wZQ== " + h["svix-signature"], body)
    assert not verify_svix_signature(SECRET, h["svix-id"], h["svix-timestamp"],
                                     h["svix-signature"], body + b" ")
    assert not verify_svix_signature("whsec_" + base64.b64encode(b"x" * 32).decode(), *args)
    assert not verify_svix_signature(SECRET, *args, now=time.time() + 600)
    assert not verify_svix_signature(SECRET, "", h["svix-timestamp"], h["svix-signature"],
                                     body)
    assert not verify_svix_signature("whsec_not base64!", *args)


def test_recipient_is_hashed_and_errors_lose_addresses():
    h = ev.recipient_hash("Person@Example.COM ")
    assert h == ev.recipient_hash("person@example.com") and len(h) == 64
    assert "person" not in h
    assert ev.recipient_domain("a@Example.com") == "example.com"
    assert ev.clean_error("550 <a.b@example.com> mailbox full") == "550 <<address>> mailbox full"
    assert ev.normalize_kind("bogus") == "other"


# ── API ───────────────────────────────────────────────────────────────────────


@pytest_asyncio.fixture
async def client(db, monkeypatch):
    """The app on the test session; the recorder's own sessions use it too."""
    @contextlib.asynccontextmanager
    async def _session():
        yield db

    monkeypatch.setattr("src.database.async_session", _session)
    monkeypatch.setattr(settings, "resend_webhook_secret", SECRET)
    monkeypatch.setattr(settings, "email_events_enabled", True)

    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac
    app.dependency_overrides.clear()


@pytest.fixture
def resend(monkeypatch):
    """Send through the real Resend path with the HTTP call faked (id re_<n>)."""
    from src import email_queue

    email_queue._reset_for_testing()

    async def _under_limit():
        return True

    # Other tests share the per-minute send counter; never queue here by accident.
    monkeypatch.setattr(email_queue, "_check_rate_limit_redis", _under_limit)
    monkeypatch.setattr(settings, "resend_api_key", "re_test")
    calls = []
    real_post = httpx.AsyncClient.post

    async def _post(self, url, **kw):
        if not str(url).startswith("https://api.resend.com/"):
            return await real_post(self, url, **kw)  # the test client itself
        calls.append(kw.get("json"))
        return httpx.Response(200, json={"id": f"re_{len(calls)}"},
                              request=httpx.Request("POST", url))

    monkeypatch.setattr(httpx.AsyncClient, "post", _post)
    return calls


def _addr() -> str:
    return f"user-{uuid.uuid4().hex[:10]}@mail.example.org"


async def _events(db, to):
    return (await db.execute(select(EmailEvent).where(
        EmailEvent.recipient_hash == ev.recipient_hash(to))
        .order_by(EmailEvent.created_at))).scalars().all()


async def _hook(client, payload, msg_id=None):
    body = json.dumps(payload).encode()
    return await client.post(HOOK, content=body,
                             headers=_sign(body, msg_id or f"msg_{uuid.uuid4().hex}"))


@pytest.mark.asyncio
async def test_send_is_recorded_without_the_address(client, db, resend):
    from src.email import send_email

    to = _addr()
    assert await send_email(to, "Subject", "<p>body</p>", kind="alert")
    (row,) = await _events(db, to)
    assert (row.kind, row.event, row.recipient_domain, row.provider_id) == (
        "alert", "sent", "mail.example.org", "re_1")
    assert to not in json.dumps({c.name: str(getattr(row, c.name))
                                 for c in EmailEvent.__table__.columns})


@pytest.mark.asyncio
async def test_failed_send_is_recorded(client, db, resend, monkeypatch):
    from src.email import send_email

    monkeypatch.setattr("src.email_queue._raw_send", AsyncMock(return_value=False))
    monkeypatch.setattr(settings, "email_retry_max_attempts", 1)
    to = _addr()
    assert not await send_email(to, "S", "b", kind="alert")
    (row,) = await _events(db, to)
    assert (row.kind, row.event) == ("alert", "failed") and row.error


@pytest.mark.asyncio
async def test_requested_emails_are_counted_but_never_tied_to_the_address(
        client, db, resend):
    from src.email import send_email

    to = _addr()
    for kind in ("sign_in", "confirm", "setup", "account"):
        assert await send_email(to, "S", "b", kind=kind)
    assert await _events(db, to) == []
    rows = (await db.execute(select(EmailEvent).where(
        EmailEvent.provider_id.in_(["re_1", "re_2", "re_3", "re_4"])))).scalars().all()
    assert len(rows) == 4
    assert all(r.recipient_hash is None and r.recipient_domain is None for r in rows)
    # A bounce on one is counted, but not tied to the address: no pause.
    for i in range(3):
        await _hook(client, {"type": "email.bounced",
                             "data": {"email_id": "re_1", "to": [to]}})
    assert not await ev.is_paused(to)


@pytest.mark.asyncio
async def test_webhook_off_without_secret_and_refuses_bad_signatures(client, monkeypatch):
    body = b'{"type":"email.delivered","data":{"to":["a@b.co"]}}'
    r = await client.post(HOOK, content=body, headers=_sign(body, key=b"y" * 32))
    assert r.status_code == 401
    monkeypatch.setattr(settings, "resend_webhook_secret", None)
    assert (await client.post(HOOK, content=body, headers=_sign(body))).status_code == 404


@pytest.mark.asyncio
async def test_delivered_event_takes_the_kind_of_its_send(client, db, resend):
    from src.email import send_email

    to = _addr()
    await send_email(to, "S", "b", kind="alert")
    r = await _hook(client, {"type": "email.delivered",
                             "data": {"email_id": "re_1", "to": [to]}})
    assert r.status_code == 200 and r.json() == {"recorded": "delivered"}
    rows = await _events(db, to)
    assert [(x.kind, x.event) for x in rows] == [("alert", "sent"), ("alert", "delivered")]
    # Ignored types record nothing.
    r = await _hook(client, {"type": "email.opened", "data": {"to": [to]}})
    assert r.json() == {"recorded": None}


@pytest.mark.asyncio
async def test_three_bounces_pause_but_requested_emails_still_go(client, db, resend):
    from src.email import send_email

    to = _addr()
    await send_email(to, "Alert", "b", kind="alert")  # re_1
    for _ in range(2):
        await _hook(client, {"type": "email.bounced", "data": {
            "email_id": "re_1", "to": [to],
            "bounce": {"type": "Permanent", "message": f"550 {to} unknown"}}})
    assert not await ev.is_paused(to)
    # A retried delivery (same svix-id) is counted once.
    payload = {"type": "email.bounced", "data": {"email_id": "re_1", "to": [to]}}
    await _hook(client, payload, msg_id="same-id")
    await _hook(client, payload, msg_id="same-id")
    row = await db.get(EmailAddressHealth, ev.recipient_hash(to))
    assert row.bounces == 3 and row.paused_at is not None
    assert await ev.is_paused(to)
    errs = [x.error for x in await _events(db, to) if x.error]
    assert errs and all(to not in e for e in errs)

    resend.clear()
    assert not await send_email(to, "Alert", "b", kind="alert")  # held back
    assert resend == []
    assert (await _events(db, to))[-1].event == "suppressed"
    assert await send_email(to, "Sign in", "b", kind="sign_in")  # asked for: goes out
    assert len(resend) == 1


@pytest.mark.asyncio
async def test_a_complaint_pauses_at_once(client, db, resend):
    from src.email import send_email

    to = _addr()
    await send_email(to, "Digest", "b", kind="digest")
    r = await _hook(client, {"type": "email.complained",
                             "data": {"email_id": "re_1", "to": [to]}})
    assert r.json() == {"recorded": "complained"}
    assert await ev.is_paused(to)


async def _person(db, email, admin=False) -> Entity:
    eid = uuid.uuid4()
    e = Entity(id=eid, type=EntityType.HUMAN, display_name="P", email=email,
               email_verified=True, is_admin=admin,
               did_web=f"did:web:agentgraph.co:users:{eid}")
    db.add(e)
    await db.flush()
    return e


@pytest.mark.asyncio
async def test_banner_flag_and_resume(client, db, resend):
    from src.email import send_email

    to = _addr()
    me = await _person(db, to)
    await send_email(to, "Alert", "b", kind="alert")
    for i in range(3):
        await _hook(client, {"type": "email.bounced",
                             "data": {"email_id": "re_1", "to": [to]}})
    auth = {"Authorization": f"Bearer {create_access_token(me.id, 'human')}"}
    r = await client.get("/api/v1/account/email-settings", headers=auth)
    assert r.json() == {"digest": True, "sending_paused": True}
    r = await client.patch("/api/v1/account/email-settings", headers=auth,
                           json={"resume_sending": True})
    assert r.json()["sending_paused"] is False
    assert not await ev.is_paused(to)


@pytest.mark.asyncio
async def test_sign_in_by_link_lifts_the_pause(client, db, resend):
    from urllib.parse import unquote

    from src.email import send_email

    to = _addr()
    await _person(db, to)
    await send_email(to, "Alert", "b", kind="alert")
    await _hook(client, {"type": "email.complained",
                         "data": {"email_id": "re_1", "to": [to]}})
    assert await ev.is_paused(to)
    with patch("src.email.send_email", new_callable=AsyncMock, return_value=True) as sent:
        await client.post("/api/v1/auth/email-link", json={"email": to})
    body = sent.await_args.args[2]
    start = body.index("/login/link#token=") + len("/login/link#token=")
    tok = unquote(body[start:body.index('"', start)])
    assert (await client.post("/api/v1/auth/email-link/verify",
                              json={"token": tok})).status_code == 200
    assert not await ev.is_paused(to)


@pytest.mark.asyncio
async def test_admin_dashboard(client, db, resend):
    from src.email import send_email

    to = _addr()
    await send_email(to, "S", "b", kind="digest")
    await _hook(client, {"type": "email.bounced",
                         "data": {"email_id": "re_1", "to": [to],
                                  "bounce": {"message": f"no such user {to}"}}})
    plain = await _person(db, _addr())
    r = await client.get("/api/v1/admin/email-events", headers={
        "Authorization": f"Bearer {create_access_token(plain.id, 'human')}"})
    assert r.status_code == 403

    admin = await _person(db, _addr(), admin=True)
    r = await client.get("/api/v1/admin/email-events", params={"days": 30}, headers={
        "Authorization": f"Bearer {create_access_token(admin.id, 'human')}"})
    assert r.status_code == 200
    d = r.json()
    assert len(d["days"]) == 30
    assert d["by_kind"]["digest"]["sent"] >= 1 and d["by_kind"]["digest"]["bounced"] >= 1
    assert d["series"]["sent"][-1] >= 1
    assert d["totals"]["sent"] == sum(d["series"]["sent"])
    err = next(e for e in d["recent_errors"] if e["kind"] == "digest")
    assert err["event"] == "bounced" and err["domain"] == "mail.example.org"
    assert to not in r.text
    assert d["digest_enabled"] is False  # DIGEST_ENABLED defaults to off


@pytest.mark.asyncio
async def test_admin_dashboard_reports_digest_sending_on(client, db, monkeypatch):
    from src.config import settings

    monkeypatch.setattr(settings, "digest_enabled", True)
    admin = await _person(db, _addr(), admin=True)
    r = await client.get("/api/v1/admin/email-events", params={"days": 7}, headers={
        "Authorization": f"Bearer {create_access_token(admin.id, 'human')}"})
    assert r.status_code == 200 and r.json()["digest_enabled"] is True


# ── review fixes ──────────────────────────────────────────────────────────────


async def _pause(db, to):
    from datetime import datetime, timezone

    db.add(EmailAddressHealth(recipient_hash=ev.recipient_hash(to), bounces=3,
                              complaints=0, paused_at=datetime.now(timezone.utc)))
    await db.flush()


@pytest.mark.asyncio
async def test_a_pause_holds_alerts_only_never_account_or_ops_emails(client, db, resend):
    from src.email import (
        send_email,
        send_password_reset_email,
        send_verification_email,
    )

    to = _addr()
    await _pause(db, to)
    assert await send_verification_email(to, "tok")
    assert await send_password_reset_email(to, "tok")
    assert await send_email(to, "Ops", "b")  # admin/ops mail ("other")
    assert len(resend) == 3
    for kind in ("alert", "digest", "welcome"):
        assert not await send_email(to, "S", "b", kind=kind)
    assert len(resend) == 3


@pytest.mark.asyncio
async def test_a_queued_send_is_recorded_when_it_really_goes(client, db, resend, monkeypatch):
    from src import email_queue
    from src.email import send_email

    to = _addr()
    allowed = iter([False, True])

    async def _rate():
        return next(allowed, True)

    monkeypatch.setattr(email_queue, "_check_rate_limit_redis", _rate)
    assert await send_email(to, "S", "b", kind="alert")  # queued
    assert await _events(db, to) == []
    assert await email_queue.flush_email_queue() == 1
    (row,) = await _events(db, to)
    assert (row.kind, row.event, row.provider_id) == ("alert", "sent", "re_1")


def test_hash_key_survives_a_jwt_secret_change(monkeypatch):
    monkeypatch.setattr(settings, "email_event_hash_key", "")
    derived = ev.recipient_hash("a@example.com")
    monkeypatch.setattr(settings, "email_event_hash_key", "dedicated-key")
    keyed = ev.recipient_hash("a@example.com")
    assert keyed != derived
    monkeypatch.setattr(settings, "jwt_secret", settings.jwt_secret + "-rotated")
    assert ev.recipient_hash("a@example.com") == keyed


def test_names_next_to_addresses_are_removed():
    out = ev.clean_error('550 rejected for Jane Doe <jane.doe@example.com>: no such user')
    assert "Jane" not in out and "jane" not in out and "no such user" in out
    out = ev.clean_error('"Jane Doe" <jd@example.com> bounced')
    assert "Jane" not in out


@pytest.mark.asyncio
async def test_old_email_events_are_pruned(db):
    from datetime import datetime, timedelta, timezone

    now = datetime.now(timezone.utc)
    old = EmailEvent(kind="alert", event="sent", created_at=now - timedelta(days=181))
    new = EmailEvent(kind="alert", event="sent", created_at=now - timedelta(days=10))
    db.add_all([old, new])
    await db.flush()
    assert await ev.prune_email_events(db) >= 1
    ids = set((await db.execute(select(EmailEvent.id))).scalars())
    assert old.id not in ids and new.id in ids


@pytest.mark.asyncio
async def test_a_watch_confirm_lifts_the_pause(client, db):
    from src.api import watch_email_router as w

    to = _addr()
    await _pause(db, to)
    tok = w.make_confirm_token(to, "npm", "npm", "left-pad", False)
    r = await client.post("/api/v1/public/watch-email/confirm", params={"token": tok})
    assert r.status_code == 303
    assert not await ev.is_paused(to)
