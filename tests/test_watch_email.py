""""Watch this tool" by email, no account: double opt-in, alerts from the same re-scan
loop as account watches, one-click unsubscribe, limits."""
from __future__ import annotations

import contextlib
import time
from unittest.mock import AsyncMock, patch
from urllib.parse import parse_qs, unquote, urlsplit

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select

from src.api import watch_email_router as mod
from src.config import settings
from src.database import get_db
from src.main import app
from src.models import EmailWatch, ToolWatch

URL = "/api/v1/public/watch-email"
ADDRESS = "Watcher.One@Example.com"
SAFE = {"decision": "safe", "decision_final": True,
        "decision_reason": "no blocking findings", "certified": False}
DNC = {"decision": "do_not_connect", "decision_final": True,
       "decision_reason": "a known-malicious dependency", "certified": False}


@pytest_asyncio.fixture
async def client(db):
    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac
    app.dependency_overrides.clear()


@pytest.fixture
def sent():
    with patch("src.email.send_email", new_callable=AsyncMock, return_value=True) as m:
        yield m


def _confirm_path(body: str) -> str:
    """The confirm link in a confirm email, as a path + query for the test client."""
    marker = "/api/v1/public/watch-email/confirm?token="
    start = body.index(marker)
    end = body.index('"', start)
    return body[start:end].replace("&amp;", "&")


async def _subscribe(client, sent, **kw) -> str:
    payload = {"email": ADDRESS, "surface": "npm", "owner": "npm", "repo": "left-pad", **kw}
    resp = await client.post(URL, json=payload)
    assert resp.status_code == 202, resp.text
    assert resp.json() == {"status": "sent"}
    return _confirm_path(sent.await_args.args[2])


async def _rows(db, model):
    return (await db.execute(select(model))).scalars().all()


# ── subscribe ──────────────────────────────────────────────────────────────────
@pytest.mark.asyncio
async def test_subscribe_sends_one_confirm_email_and_stores_nothing(client, db, sent):
    path = await _subscribe(client, sent)
    sent.assert_awaited_once()
    (to, subject, body), kwargs = sent.await_args
    assert to == ADDRESS.lower()
    assert kwargs == {"private": True}
    assert "left-pad" in subject and "Confirm" in subject
    assert "Start watching" in body
    # The address never shows in the link: the token is encrypted.
    assert "watcher.one" not in path.lower()
    assert await _rows(db, EmailWatch) == []
    assert await _rows(db, ToolWatch) == []


@pytest.mark.asyncio
@pytest.mark.parametrize("email", [
    "", "not-an-address", "a@b", "a@example.com\r\nBcc: x@example.com",
    "x" * 250 + "@example.com",
])
async def test_bad_address_is_422(client, sent, email):
    resp = await client.post(URL, json={"email": email, "surface": "npm", "repo": "x"})
    assert resp.status_code == 422
    sent.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("body", [
    {"surface": "a2a", "repo": "https://x.example/card"},
    {"surface": "github", "owner": "", "repo": "only-repo"},
    {"surface": "mcp", "repo": "not a url"},
])
async def test_target_that_cannot_be_watched_is_400(client, sent, body):
    resp = await client.post(URL, json={"email": "a@example.com", **body})
    assert resp.status_code == 400
    sent.assert_not_awaited()


@pytest.mark.asyncio
async def test_per_address_limit_ignores_case(client, sent, monkeypatch):
    monkeypatch.setattr(settings, "watch_email_per_address_per_day", 2)
    monkeypatch.setattr(settings, "watch_email_per_ip_per_hour", 50)
    for email in ("same@example.com", "SAME@example.com"):
        r = await client.post(URL, json={"email": email, "surface": "npm", "repo": "x"})
        assert r.status_code == 202
    r = await client.post(URL, json={"email": "Same@Example.com", "surface": "npm", "repo": "x"})
    assert r.status_code == 429
    assert sent.await_count == 2
    r = await client.post(URL, json={"email": "other@example.com", "surface": "npm", "repo": "x"})
    assert r.status_code == 202


@pytest.mark.asyncio
async def test_per_ip_hourly_limit(client, sent, monkeypatch):
    monkeypatch.setattr(settings, "watch_email_per_ip_per_hour", 3)
    for i in range(3):
        r = await client.post(URL, json={"email": f"p{i}@example.com", "surface": "npm",
                                         "repo": "x"})
        assert r.status_code == 202
    r = await client.post(URL, json={"email": "p9@example.com", "surface": "npm", "repo": "x"})
    assert r.status_code == 429
    assert sent.await_count == 3


@pytest.mark.asyncio
async def test_turned_off_is_404(client, sent, monkeypatch):
    monkeypatch.setattr(settings, "watch_email_enabled", False)
    r = await client.post(URL, json={"email": "a@example.com", "surface": "npm", "repo": "x"})
    assert r.status_code == 404
    sent.assert_not_awaited()


@pytest.mark.asyncio
async def test_send_failure_is_502(client, monkeypatch):
    with patch("src.email.send_email", new_callable=AsyncMock, return_value=False):
        r = await client.post(URL, json={"email": "a@example.com", "surface": "npm",
                                         "repo": "x"})
    assert r.status_code == 502


# ── confirm ─────────────────────────────────────────────────────────────────────
@pytest.mark.asyncio
async def test_confirm_stores_the_watch_and_lands_on_the_tool_page(client, db, sent):
    path = await _subscribe(client, sent, digest=True)
    r = await client.get(path)
    assert r.status_code == 303
    base = settings.base_url.rstrip("/")
    assert r.headers["location"] == f"{base}/check/pkg/npm/left-pad?watch=confirmed"
    (ew,) = await _rows(db, EmailWatch)
    assert (ew.email, ew.surface, ew.owner, ew.repo, ew.digest) == (
        ADDRESS.lower(), "npm", "npm", "left-pad", True)
    assert len(ew.unsubscribe_token) >= 32
    (tw,) = await _rows(db, ToolWatch)
    assert tw.email_watch_id == ew.id and tw.watcher_id is None and tw.active

    # A second click changes nothing.
    assert (await client.get(path)).status_code == 303
    assert len(await _rows(db, EmailWatch)) == 1
    assert len(await _rows(db, ToolWatch)) == 1


@pytest.mark.asyncio
async def test_mcp_confirm_lands_on_the_live_check_page(client, db, sent):
    path = await _subscribe(client, sent, surface="mcp", owner="",
                            repo="https://mcp.example.com/mcp?key=secret")
    r = await client.get(path)
    assert r.status_code == 303
    loc = urlsplit(r.headers["location"])
    assert loc.path == "/check/mcp"
    assert parse_qs(loc.query) == {"endpoint": ["https://mcp.example.com/mcp"],
                                   "watch": ["confirmed"]}
    (ew,) = await _rows(db, EmailWatch)
    assert ew.repo == "https://mcp.example.com/mcp"  # query (a token) dropped


@pytest.mark.asyncio
async def test_forged_or_expired_confirm_link_stores_nothing(client, db, sent, monkeypatch):
    path = await _subscribe(client, sent)
    token = unquote(path.split("token=", 1)[1])
    r = await client.get(URL + "/confirm", params={"token": token[:-4] + "AAAA"})
    assert r.status_code == 400
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() + 49 * 3600)
    r = await client.get(path)
    assert r.status_code == 400
    assert "expired" in r.text
    assert await _rows(db, EmailWatch) == []


@pytest.mark.asyncio
async def test_confirm_takes_a_baseline_from_another_watch_of_the_tool(client, db, sent):
    import uuid
    from datetime import datetime, timezone

    from src.models import Entity
    owner = Entity(id=uuid.uuid4(), type="human", display_name="o",
                   email=f"o-{uuid.uuid4().hex[:8]}@example.com", did_web=f"did:web:{uuid.uuid4()}")
    db.add(owner)
    await db.flush()
    db.add(ToolWatch(watcher_id=owner.id, surface="npm", owner="npm", repo="left-pad",
                     last_score=88, last_decision="safe", last_certified=False,
                     last_checked_at=datetime.now(timezone.utc)))
    await db.commit()
    await client.get(await _subscribe(client, sent))
    tw = (await db.execute(select(ToolWatch).where(ToolWatch.email_watch_id.is_not(None)))
          ).scalar_one()
    assert (tw.last_score, tw.last_decision) == (88, "safe")


# ── alerts ─────────────────────────────────────────────────────────────────────
@pytest.fixture
def rescan(db, monkeypatch):
    """Run the real watch re-scan loop over the test session, with the scan faked."""
    from src.api.watch_router import WatchScan
    from src.jobs import scheduler

    state = {"scan": WatchScan(90, "sha256:a", {}), "decision": SAFE}

    @contextlib.asynccontextmanager
    async def _session():
        yield db

    async def _scan(surface, owner, repo, db_):
        return state["scan"]

    async def _none(*a, **kw):
        return None

    async def _not_held():
        return False

    monkeypatch.setattr("src.database.async_session", _session)
    monkeypatch.setattr("src.api.watch_router.scan_watch_target_detail", _scan)
    monkeypatch.setattr("src.api.public_scan_router._get_cached_behavioral", _none)
    monkeypatch.setattr("src.scanner.behavioral.trigger.cached_scan_data", _none)
    monkeypatch.setattr("src.scanner.behavioral.trigger.on_watch_rescan", _none)
    monkeypatch.setattr("src.jobs.watch_alert_hold.score_alerts_held", _not_held)
    monkeypatch.setattr(scheduler, "_watch_decision", lambda data, block: state["decision"])
    notes = AsyncMock()
    monkeypatch.setattr("src.api.notification_router.create_notification", notes)

    async def run():
        await scheduler._run_watch_rescan()

    return state, run, notes


@pytest.mark.asyncio
async def test_subscribe_confirm_then_an_alert_emails_with_unsubscribe(client, db, sent, rescan):
    from src.api.watch_router import WatchScan

    state, run, notes = rescan
    await client.get(await _subscribe(client, sent))
    sent.reset_mock()

    await run()  # first re-scan: sets the baseline silently
    sent.assert_not_awaited()

    state["scan"] = WatchScan(30, "sha256:a", {})
    state["decision"] = DNC
    await run()  # answer worse + score drop
    sent.assert_awaited_once()
    (to, subject, body), kwargs = sent.await_args
    assert to == ADDRESS.lower()
    assert kwargs["private"] is True
    assert "Do not connect" in subject
    (ew,) = await _rows(db, EmailWatch)
    unsub = mod.unsubscribe_url(ew.unsubscribe_token)
    assert kwargs["headers"] == {"List-Unsubscribe": f"<{unsub}>",
                                 "List-Unsubscribe-Post": "List-Unsubscribe=One-Click"}
    assert unsub in body and "Unsubscribe" in body
    assert "Manage your watches" not in body  # no account to manage
    assert f"{settings.base_url.rstrip('/')}/check/pkg/npm/left-pad" in body
    notes.assert_not_awaited()  # no account: no in-app notification


@pytest.mark.asyncio
async def test_alert_footer_carries_the_postal_address_when_set(client, db, sent, rescan,
                                                                  monkeypatch):
    from src.api.watch_router import WatchScan

    monkeypatch.setattr(settings, "email_postal_address", "1 Example St, Town, ST 00000")
    state, run, _ = rescan
    await client.get(await _subscribe(client, sent))
    await run()
    state["scan"] = WatchScan(30, "sha256:a", {})
    state["decision"] = DNC
    sent.reset_mock()
    await run()
    assert "1 Example St, Town, ST 00000" in sent.await_args.args[2]


@pytest.mark.asyncio
async def test_unconfirmed_address_never_gets_an_alert(client, db, sent, rescan):
    from src.api.watch_router import WatchScan

    state, run, _ = rescan
    await _subscribe(client, sent)  # never confirmed
    sent.reset_mock()
    await run()
    state["scan"] = WatchScan(30, "sha256:b", {})
    state["decision"] = DNC
    await run()
    sent.assert_not_awaited()


# ── unsubscribe ────────────────────────────────────────────────────────────────
@pytest.mark.asyncio
async def test_unsubscribe_link_stops_the_emails(client, db, sent, rescan):
    from src.api.watch_router import WatchScan

    state, run, _ = rescan
    await client.get(await _subscribe(client, sent))
    (ew,) = await _rows(db, EmailWatch)
    r = await client.get(URL + "/unsubscribe", params={"token": ew.unsubscribe_token})
    assert r.status_code == 303
    assert r.headers["location"].endswith("/check/pkg/npm/left-pad?watch=stopped")
    assert await _rows(db, EmailWatch) == []
    assert await _rows(db, ToolWatch) == []

    sent.reset_mock()
    await run()
    state["scan"] = WatchScan(30, "sha256:b", {})
    state["decision"] = DNC
    await run()
    sent.assert_not_awaited()

    # The link again: already gone, still a friendly answer.
    r = await client.get(URL + "/unsubscribe", params={"token": ew.unsubscribe_token})
    assert r.status_code == 200 and "unsubscribed" in r.text


@pytest.mark.asyncio
async def test_one_click_post_unsubscribes(client, db, sent):
    await client.get(await _subscribe(client, sent))
    (ew,) = await _rows(db, EmailWatch)
    r = await client.post(URL + "/unsubscribe", params={"token": ew.unsubscribe_token},
                          content="List-Unsubscribe=One-Click",
                          headers={"content-type": "application/x-www-form-urlencoded"})
    assert r.status_code == 200
    assert r.json() == {"status": "unsubscribed"}
    assert (await db.execute(select(func.count()).select_from(EmailWatch))).scalar() == 0
    # Unknown token: same answer.
    r = await client.post(URL + "/unsubscribe", params={"token": "nope"})
    assert r.status_code == 200


@pytest.mark.asyncio
async def test_unsubscribe_works_even_when_new_watches_are_off(client, db, sent, monkeypatch):
    await client.get(await _subscribe(client, sent))
    (ew,) = await _rows(db, EmailWatch)
    monkeypatch.setattr(settings, "watch_email_enabled", False)
    r = await client.post(URL + "/unsubscribe", params={"token": ew.unsubscribe_token})
    assert r.status_code == 200
    assert await _rows(db, EmailWatch) == []


# ── helpers ──────────────────────────────────────────────────────────────────────
def test_confirm_token_round_trip_and_tamper():
    t = mod.make_confirm_token("a@example.com", "github", "o", "r", True)
    assert mod.read_confirm_token(t) == {"e": "a@example.com", "s": "github", "o": "o",
                                         "r": "r", "d": True}
    assert "a@example.com" not in t
    assert mod.read_confirm_token(t[:-2] + "xx") is None
    assert mod.read_confirm_token("") is None


def test_account_watch_emails_keep_their_footer():
    from src.email import render_watch_notification

    _, body = render_watch_notification("drop", "o", "r", 90, 40)
    assert "Manage your watches" in body
    assert "Unsubscribe" not in body
