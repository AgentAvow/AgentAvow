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
# What a browser sends when the button on our own confirm page is pressed.
OUR_PAGE = {"Sec-Fetch-Site": "same-origin"}
ADDRESS = "Watcher.One@Example.com"
SAFE = {"decision": "safe", "decision_final": True,
        "decision_reason": "no blocking findings", "certified": False}
DNC = {"decision": "do_not_connect", "decision_final": True,
       "decision_reason": "a known-malicious dependency", "certified": False}


@pytest_asyncio.fixture
async def client(db, _clear_unsubscribe_marks):
    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac
    app.dependency_overrides.clear()


@pytest_asyncio.fixture
async def _clear_unsubscribe_marks():
    """Unsubscribe marks live in Redis (db 15) for two days; start each test that uses
    the API clean (the pure tests below need no Redis: the unit CI job has none)."""
    from src.redis_client import get_redis

    async def _clear():
        r = get_redis()
        keys = [k async for k in r.scan_iter("watch_email:unsub:*")]
        if keys:
            await r.delete(*keys)

    await _clear()
    yield
    await _clear()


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


async def _confirm(client, path):
    """Open the confirm link (a page) and press its button (a POST)."""
    page = await client.get(path)
    assert page.status_code == 200 and "Start watching" in page.text
    return await client.post(path, headers=OUR_PAGE)


async def _rows(db, model):
    return (await db.execute(select(model))).scalars().all()


async def _legacy(db, email=ADDRESS.lower(), surface="npm", owner="npm", repo="left-pad",
                  digest=False):
    """A watch made by email before accounts existed (#619): an EmailWatch row and its
    ToolWatch, as the old confirm stored them. Confirming now makes an account watch."""
    import secrets as _s

    ew = EmailWatch(email=email, surface=surface, owner=owner, repo=repo, digest=digest,
                    unsubscribe_token=_s.token_urlsafe(32))
    db.add(ew)
    await db.flush()
    db.add(ToolWatch(watcher_id=None, email_watch_id=ew.id, surface=surface, owner=owner,
                     repo=repo))
    await db.commit()
    return ew


async def _account(db, email=ADDRESS.lower()):
    from src.models import Entity

    return (await db.execute(select(Entity).where(Entity.email == email))).scalar_one()


def _signed_in_to(location: str) -> tuple[str, str]:
    """(entity id, next) from a sign-in redirect to the site's /auth/callback."""
    from src.api.auth_service import decode_token

    assert "access_token" not in urlsplit(location).query  # only in the fragment
    q = parse_qs(urlsplit(location).fragment)
    assert urlsplit(location).path == "/auth/callback"
    return decode_token(q["access_token"][0])["sub"], q["next"][0]


# ── subscribe ──────────────────────────────────────────────────────────────────
@pytest.mark.asyncio
async def test_subscribe_sends_one_confirm_email_and_stores_nothing(client, db, sent):
    path = await _subscribe(client, sent)
    sent.assert_awaited_once()
    (to, subject, body), kwargs = sent.await_args
    assert to == ADDRESS.lower()
    assert kwargs == {"private": True, "kind": "confirm"}
    assert subject == mod.CONFIRM_SUBJECT  # fixed: nothing typed goes in a subject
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
async def test_confirm_makes_the_account_watches_and_signs_in(client, db, sent):
    path = await _subscribe(client, sent, digest=True)
    # Opening the link (or a mail scanner opening it) changes nothing.
    page = await client.get(path)
    assert page.status_code == 200
    assert '<form method="post" action="/api/v1/public/watch-email/confirm?token=' in page.text
    assert "npm package left-pad" in page.text
    assert await _rows(db, ToolWatch) == []
    r = await client.post(path, headers=OUR_PAGE)
    assert r.status_code == 303
    sub, nxt = _signed_in_to(r.headers["location"])
    assert nxt == "/account?watch=confirmed"
    acct = await _account(db)
    assert str(acct.id) == sub and acct.email_verified and acct.password_hash is None
    assert acct.digest_opt_out is False
    (tw,) = await _rows(db, ToolWatch)
    assert (tw.watcher_id, tw.email_watch_id, tw.surface, tw.owner, tw.repo) == (
        acct.id, None, "npm", "npm", "left-pad")
    assert tw.active and len(tw.unsubscribe_token) >= 32
    assert await _rows(db, EmailWatch) == []  # no email-only copy any more

    # A second press signs nobody in and changes nothing: to the tool's page.
    again = await client.post(path, headers=OUR_PAGE)
    assert again.status_code == 303
    base = settings.base_url.rstrip("/")
    assert again.headers["location"] == f"{base}/check/pkg/npm/left-pad?watch=added"
    # The same link with a character added is refused outright.
    token = unquote(path.split("token=", 1)[1])
    for extra in (".", "=", "!"):
        r = await client.post(URL + "/confirm", params={"token": token + extra},
                              headers=OUR_PAGE)
        assert r.status_code == 400
    assert len(await _rows(db, ToolWatch)) == 1


@pytest.mark.asyncio
async def test_confirm_for_an_existing_account_adds_to_it(client, db, sent):
    import uuid

    from src.models import Entity, EntityType

    acct = Entity(id=uuid.uuid4(), type=EntityType.HUMAN, display_name="Has account",
                  email=ADDRESS.lower(), email_verified=True,
                  did_web=f"did:web:test:{uuid.uuid4().hex[:8]}")
    db.add(acct)
    await db.commit()
    r = await _confirm(client, await _subscribe(client, sent))
    # An existing account gets the watch, but the 48-hour link doesn't sign anyone in.
    assert r.status_code == 303
    assert r.headers["location"].endswith("/check/pkg/npm/left-pad?watch=added")
    (tw,) = await _rows(db, ToolWatch)
    assert tw.watcher_id == acct.id


@pytest.mark.asyncio
async def test_confirm_from_elsewhere_adds_the_watch_but_signs_nobody_in(client, db, sent):
    path = await _subscribe(client, sent)
    r = await client.post(path, headers={"Origin": "https://elsewhere.example"})
    assert r.status_code == 303
    assert "/auth/callback" not in r.headers["location"]
    assert r.headers["location"].endswith("?watch=confirmed")
    (tw,) = await _rows(db, ToolWatch)
    assert tw.watcher_id is not None


@pytest.mark.asyncio
async def test_origin_of_our_site_counts_as_our_page(client, db, sent):
    from urllib.parse import urlsplit as _us

    base = _us(settings.base_url)
    path = await _subscribe(client, sent)
    r = await client.post(path, headers={"Origin": f"{base.scheme}://{base.netloc}"})
    assert urlsplit(r.headers["location"]).path == "/auth/callback"


@pytest.mark.asyncio
async def test_old_form_unticked_digest_stays_off_new_form_is_on(client, db, sent):
    import json as _json

    from src.models import Entity

    # A link made by the old form (no "v"), box unticked.
    old = mod._fernet().encrypt(_json.dumps(
        {"e": "oldform@example.com", "s": "npm", "o": "npm", "r": "left-pad", "d": False},
        separators=(",", ":")).encode()).decode()
    r = await client.post(URL + "/confirm", params={"token": old}, headers=OUR_PAGE)
    assert r.status_code == 303
    ent = (await db.execute(select(Entity).where(Entity.email == "oldform@example.com"))
           ).scalar_one()
    assert ent.digest_opt_out is True
    # The current form: the account gets the digest (the form says so).
    await _confirm(client, await _subscribe(client, sent))
    assert (await _account(db)).digest_opt_out is False


@pytest.mark.asyncio
async def test_mcp_confirm_stores_the_endpoint_without_its_query(client, db, sent):
    path = await _subscribe(client, sent, surface="mcp", owner="",
                            repo="https://mcp.example.com/mcp?key=secret")
    r = await _confirm(client, path)
    assert r.status_code == 303
    (tw,) = await _rows(db, ToolWatch)
    assert (tw.owner, tw.repo) == ("mcp", "https://mcp.example.com/mcp")


@pytest.mark.asyncio
async def test_forged_or_expired_confirm_link_stores_nothing(client, db, sent, monkeypatch):
    path = await _subscribe(client, sent)
    token = unquote(path.split("token=", 1)[1])
    for method in (client.get, client.post):
        r = await method(URL + "/confirm", params={"token": token[:-4] + "AAAA"})
        assert r.status_code == 400
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() + 49 * 3600)
    for method in (client.get, client.post):
        r = await method(path)
        assert r.status_code == 400
        assert "expired" in r.text
    assert await _rows(db, EmailWatch) == []
    assert await _rows(db, ToolWatch) == []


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
async def test_old_email_watch_alert_emails_with_unsubscribe(client, db, sent, rescan):
    from src.api.watch_router import WatchScan

    state, run, notes = rescan
    await _legacy(db)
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
    await _legacy(db)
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
    ew = await _legacy(db)
    # Opening the footer link (or a scanner opening it) changes nothing.
    page = await client.get(URL + "/unsubscribe", params={"token": ew.unsubscribe_token})
    assert page.status_code == 200 and "Unsubscribe" in page.text
    assert len(await _rows(db, EmailWatch)) == 1
    r = await client.post(URL + "/unsubscribe",
                          params={"token": ew.unsubscribe_token, "page": "1"})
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
    ew = await _legacy(db)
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
    ew = await _legacy(db)
    monkeypatch.setattr(settings, "watch_email_enabled", False)
    r = await client.post(URL + "/unsubscribe", params={"token": ew.unsubscribe_token})
    assert r.status_code == 200
    assert await _rows(db, EmailWatch) == []


# ── helpers ──────────────────────────────────────────────────────────────────────
def test_confirm_token_round_trip_and_tamper():
    t = mod.make_confirm_token("a@example.com", "github", "o", "r", True)
    data = mod.read_confirm_token(t)
    assert abs(data.pop("issued") - time.time()) < 5
    assert data == {"e": "a@example.com", "s": "github", "o": "o", "r": "r", "d": True, "v": 2}
    assert "a@example.com" not in t
    assert mod.read_confirm_token(t[:-2] + "xx") is None
    assert mod.read_confirm_token("") is None


def test_account_watch_emails_keep_their_footer():
    from src.email import render_watch_notification

    _, body = render_watch_notification("drop", "o", "r", 90, 40)
    assert "Manage your watches" in body
    assert "Unsubscribe" not in body


# ── review fixes ───────────────────────────────────────────────────────────────
@pytest.mark.asyncio
async def test_confirm_link_replayed_after_unsubscribe_does_not_bring_it_back(client, db, sent):
    path = await _subscribe(client, sent)
    await _confirm(client, path)
    (tw,) = await _rows(db, ToolWatch)
    r = await client.post(URL + "/unsubscribe", params={"token": tw.unsubscribe_token})
    assert r.status_code == 200
    assert await _rows(db, ToolWatch) == []
    r = await client.post(path)  # the old confirm link, still inside its 48 hours
    assert r.status_code == 400
    assert await _rows(db, ToolWatch) == []


@pytest.mark.asyncio
async def test_new_confirm_link_after_unsubscribe_works(client, db, sent, monkeypatch):
    await _confirm(client, await _subscribe(client, sent))
    (tw,) = await _rows(db, ToolWatch)
    await client.post(URL + "/unsubscribe", params={"token": tw.unsubscribe_token})
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() + 5)  # asked again, later
    r = await _confirm(client, await _subscribe(client, sent))
    assert r.status_code == 303
    assert len(await _rows(db, ToolWatch)) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("owner, repo", [
    ("ow ner", "r"), ("o", "r<x>"), ("o", 'r"x'), ("o" * 40, "r"), ("o", "r" * 101),
    ("o", ".."), ("o", "a/b"),
])
async def test_github_names_outside_githubs_rules_are_refused(client, sent, owner, repo):
    r = await client.post(URL, json={"email": "a@example.com", "surface": "github",
                                     "owner": owner, "repo": repo})
    assert r.status_code == 400
    sent.assert_not_awaited()


@pytest.mark.asyncio
async def test_package_names_with_markup_are_refused(client, sent):
    r = await client.post(URL, json={"email": "a@example.com", "surface": "npm",
                                     "repo": "x<script>"})
    assert r.status_code == 400
    sent.assert_not_awaited()


@pytest.mark.asyncio
async def test_first_alert_never_reports_a_change_from_before_subscribing(
        client, db, sent, rescan):
    """Another watch's stale baseline (Safe, 88) is not copied: the email watch starts
    from the tool as it is at its first re-scan, so no alert for the earlier change."""
    import uuid
    from datetime import datetime, timedelta, timezone

    from src.api.watch_router import WatchScan
    from src.models import Entity

    state, run, _ = rescan
    acct = Entity(id=uuid.uuid4(), type="human", display_name="o", password_hash="x",
                  email=f"o-{uuid.uuid4().hex[:8]}@example.com",
                  did_web=f"did:web:test:{uuid.uuid4().hex[:8]}")
    db.add(acct)
    await db.flush()
    old = datetime.now(timezone.utc) - timedelta(days=3)
    db.add(ToolWatch(watcher_id=acct.id, surface="npm", owner="npm", repo="left-pad",
                     last_score=88, last_decision="safe", last_certified=False,
                     last_checked_at=old, last_attempt_at=old))
    await db.commit()
    await _confirm(client, await _subscribe(client, sent))
    sent.reset_mock()
    state["scan"] = WatchScan(30, "sha256:a", {})
    state["decision"] = DNC
    await run()
    # The older watch alerts (its own baseline); the new one does not.
    assert all(c.args[0] != ADDRESS.lower() for c in sent.await_args_list)
    new_acct = await _account(db)
    tw = (await db.execute(select(ToolWatch).where(ToolWatch.watcher_id == new_acct.id))
          ).scalar_one()
    assert (tw.last_score, tw.last_decision) == (30, "do_not_connect")


@pytest.mark.asyncio
async def test_failing_watches_do_not_starve_a_healthy_one(db, rescan):
    """More than a pass's worth of watches whose scans fail must not hold the front
    of the queue: each attempt is stamped, so the healthy watch gets its turn."""
    import uuid

    from src.api.watch_router import WatchScan
    from src.models import Entity

    state, run, _ = rescan
    acct = Entity(id=uuid.uuid4(), type="human", display_name="o", password_hash="x",
                  email=f"o-{uuid.uuid4().hex[:8]}@example.com",
                  did_web=f"did:web:test:{uuid.uuid4().hex[:8]}")
    db.add(acct)
    await db.flush()
    for i in range(205):
        db.add(ToolWatch(watcher_id=acct.id, surface="npm", owner="npm", repo=f"bad-{i}"))
    await db.commit()
    # The healthy watch was checked fine a day ago; the failing ones never succeed,
    # so they have no last_checked_at and would sort first forever.
    from datetime import datetime, timedelta, timezone
    day_ago = datetime.now(timezone.utc) - timedelta(days=1)
    healthy = ToolWatch(watcher_id=acct.id, surface="npm", owner="npm", repo="good",
                        last_checked_at=day_ago, last_attempt_at=day_ago)
    db.add(healthy)
    await db.commit()

    async def _scan(surface, owner, repo, db_):
        return WatchScan(80, None, {}) if repo == "good" else WatchScan(None, None)

    import src.api.watch_router as wr
    wr_scan = wr.scan_watch_target_detail
    wr.scan_watch_target_detail = _scan
    try:
        for _ in range(3):
            await run()
    finally:
        wr.scan_watch_target_detail = wr_scan
    await db.refresh(healthy)
    assert healthy.last_checked_at > day_ago and healthy.last_score == 80
    bad_tried = (await db.execute(select(func.count()).select_from(ToolWatch).where(
        ToolWatch.repo.like("bad-%"), ToolWatch.last_attempt_at.is_not(None)))).scalar()
    assert bad_tried == 205


def test_alert_html_escapes_the_tool_name():
    from src.email import render_watch_notification

    for kind in ("drop", "improve", "drift", "skills", "answer", "answer_improve"):
        _, body = render_watch_notification(
            kind, "mcp", 'https://x.example/a"b<i>c', 90, 40,
            page_url='https://agentavow.com/check/mcp?endpoint=a"b<i>')
        assert "<i>" not in body and 'a"b' not in body, kind
