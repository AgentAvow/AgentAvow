"""Watches belong to accounts: the free limit, pause and stop, old email watches moving
into the account at sign-in, one-click unsubscribe on account alert emails, the digest
switch, and deleting the account."""
from __future__ import annotations

import contextlib
import secrets
import uuid
from unittest.mock import AsyncMock, patch
from urllib.parse import unquote

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from src.api.account_watches import (
    active_watch_count,
    at_watch_limit,
    attach_email_watches,
    watch_for_account,
)
from src.api.auth_service import create_access_token, sign_in_now
from src.config import settings
from src.database import get_db
from src.main import app
from src.models import AuditLog, EmailWatch, Entity, EntityType, RepoClaim, ToolWatch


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


@pytest.fixture
def no_scan(monkeypatch):
    from src.api.watch_router import WatchScan

    async def _scan(surface, owner, repo, db_):
        return WatchScan(80, None, {})

    monkeypatch.setattr("src.api.watch_router.scan_watch_target_detail", _scan)


async def _person(db, email=None, *, verified=True) -> Entity:
    eid = uuid.uuid4()
    e = Entity(id=eid, type=EntityType.HUMAN, display_name="P",
               email=email or f"p-{eid.hex[:8]}@example.com", email_verified=verified,
               did_web=f"did:web:agentgraph.co:users:{eid}")
    db.add(e)
    await db.flush()
    return e


def _auth(e: Entity) -> dict:
    # A fresh sign-in (auth_time): deleting the account asks for one.
    tok = create_access_token(e.id, "human", auth_time=sign_in_now())
    return {"Authorization": f"Bearer {tok}"}


async def _watch(client, e, repo):
    return await client.post("/api/v1/watches", headers=_auth(e),
                             json={"surface": "npm", "owner": "npm", "repo": repo})


# ── the free limit, pause and stop ──────────────────────────────────────────────


@pytest.mark.asyncio
async def test_free_limit_and_paused_watches_dont_count(client, db, no_scan, monkeypatch):
    monkeypatch.setattr(settings, "free_watch_limit", 2)
    me = await _person(db)
    a = (await _watch(client, me, "a")).json()
    assert (await _watch(client, me, "b")).status_code == 201
    r = await _watch(client, me, "c")
    assert r.status_code == 409
    assert r.json()["detail"] == "You're watching 2 tools. Stop one, or ask us about teams."
    # Watching one you already watch is fine at the limit.
    assert (await _watch(client, me, "a")).status_code == 201

    # Pause one: it stays listed (with include_paused) and frees a place.
    r = await client.patch(f"/api/v1/watches/{a['id']}", headers=_auth(me),
                           json={"active": False})
    assert r.status_code == 200 and r.json()["active"] is False
    listed = (await client.get("/api/v1/watches", headers=_auth(me))).json()
    assert {w["repo"] for w in listed} == {"b"}
    listed = (await client.get("/api/v1/watches", params={"include_paused": True},
                               headers=_auth(me))).json()
    assert {w["repo"] for w in listed} == {"a", "b"}
    assert (await _watch(client, me, "c")).status_code == 201

    # Resuming at the limit is refused.
    r = await client.patch(f"/api/v1/watches/{a['id']}", headers=_auth(me),
                           json={"active": True})
    assert r.status_code == 409

    # Stop: deletes it.
    assert (await client.delete(f"/api/v1/watches/{a['id']}",
                                headers=_auth(me))).status_code == 204
    assert await db.get(ToolWatch, uuid.UUID(a["id"])) is None


@pytest.mark.asyncio
async def test_cant_pause_someone_elses_watch(client, db, no_scan):
    me, other = await _person(db), await _person(db)
    w = (await _watch(client, me, "mine")).json()
    r = await client.patch(f"/api/v1/watches/{w['id']}", headers=_auth(other),
                           json={"active": False})
    assert r.status_code == 404


@pytest.mark.asyncio
async def test_new_account_watches_get_an_unsubscribe_code(client, db, no_scan):
    me = await _person(db)
    w = (await _watch(client, me, "coded")).json()
    row = await db.get(ToolWatch, uuid.UUID(w["id"]))
    assert row.unsubscribe_token and len(row.unsubscribe_token) >= 32


@pytest.mark.asyncio
async def test_paused_watches_are_not_rescanned(db, monkeypatch):
    from src.jobs import scheduler

    me = await _person(db)
    db.add(ToolWatch(watcher_id=me.id, surface="npm", owner="npm", repo="paused",
                     active=False))
    await db.commit()

    @contextlib.asynccontextmanager
    async def _session():
        yield db

    scanned = []

    async def _scan(surface, owner, repo, db_):
        scanned.append(repo)
        from src.api.watch_router import WatchScan
        return WatchScan(None, None)

    async def _none(*a, **kw):
        return None

    async def _not_held():
        return False

    monkeypatch.setattr("src.database.async_session", _session)
    monkeypatch.setattr("src.api.watch_router.scan_watch_target_detail", _scan)
    monkeypatch.setattr("src.scanner.behavioral.trigger.cached_scan_data", _none)
    monkeypatch.setattr("src.jobs.watch_alert_hold.score_alerts_held", _not_held)
    await scheduler._run_watch_rescan()
    assert "paused" not in scanned


# ── the confirm link at the limit ────────────────────────────────────────────


@pytest.mark.asyncio
async def test_watch_confirm_at_the_limit_signs_in_but_adds_nothing(
        client, db, sent, monkeypatch):

    monkeypatch.setattr(settings, "free_watch_limit", 1)
    me = await _person(db, "full@example.com")
    db.add(ToolWatch(watcher_id=me.id, surface="npm", owner="npm", repo="first"))
    await db.commit()
    r = await client.post("/api/v1/public/watch-email",
                          json={"email": "full@example.com", "surface": "npm",
                                "repo": "second"})
    assert r.status_code == 202
    body = sent.await_args.args[2]
    marker = "/api/v1/public/watch-email/confirm?token="
    start = body.index(marker)
    path = body[start:body.index('"', start)].replace("&amp;", "&")
    r = await client.post(path, headers={"Sec-Fetch-Site": "same-origin"})
    # An existing account isn't signed in by the link: a page says why nothing was added.
    assert r.status_code == 409 and "Stop one, or ask us about teams" in r.text
    repos = {w.repo for w in (await db.execute(
        select(ToolWatch).where(ToolWatch.watcher_id == me.id))).scalars()}
    assert repos == {"first"}


# ── old email watches move into the account ────────────────────────────────────


async def _email_watch(db, email, repo):
    ew = EmailWatch(email=email, surface="npm", owner="npm", repo=repo,
                    unsubscribe_token=secrets.token_urlsafe(32))
    db.add(ew)
    await db.flush()
    db.add(ToolWatch(watcher_id=None, email_watch_id=ew.id, surface="npm", owner="npm",
                     repo=repo, last_score=70))
    await db.flush()
    return ew


@pytest.mark.asyncio
async def test_old_email_watches_move_in_at_sign_in_keeping_their_codes(client, db, sent):
    email = "mover@example.com"
    ew1 = await _email_watch(db, email, "one")
    await _email_watch(db, email, "two")
    me = await _person(db, email)
    db.add(ToolWatch(watcher_id=me.id, surface="npm", owner="npm", repo="two"))
    await db.commit()

    # Sign in by emailed link.
    await client.post("/api/v1/auth/email-link", json={"email": email})
    body = sent.await_args.args[2]
    start = body.index("/login/link#token=") + len("/login/link#token=")
    tok = unquote(body[start:body.index('"', start)])
    assert (await client.post("/api/v1/auth/email-link/verify",
                              json={"token": tok})).status_code == 200

    assert (await db.execute(select(EmailWatch))).scalars().all() == []
    mine = {w.repo: w for w in (await db.execute(
        select(ToolWatch).where(ToolWatch.watcher_id == me.id))).scalars()}
    assert set(mine) == {"one", "two"}  # "two" was already watched: no duplicate
    assert mine["one"].unsubscribe_token == ew1.unsubscribe_token
    assert mine["one"].last_score == 70  # its baseline came along
    assert (await db.execute(select(ToolWatch).where(
        ToolWatch.email_watch_id.is_not(None)))).scalars().all() == []
    actions = set((await db.execute(select(AuditLog.action).where(
        AuditLog.entity_id == me.id))).scalars())
    assert "watch.moved_to_account" in actions
    # Neither old watch ticked the digest box: it stays off for this account.
    await db.refresh(me)
    assert me.digest_opt_out is True


@pytest.mark.asyncio
async def test_duplicate_email_watch_wakes_and_codes_the_account_watch(db):
    email = "dup@example.com"
    ew = await _email_watch(db, email, "dup")
    ew.digest = True
    me = await _person(db, email)
    mine = ToolWatch(watcher_id=me.id, surface="npm", owner="npm", repo="dup",
                     active=False)
    db.add(mine)
    await db.flush()
    await attach_email_watches(db, me)
    await db.refresh(mine)
    assert mine.active is True
    assert mine.unsubscribe_token == ew.unsubscribe_token
    await db.refresh(me)
    assert me.digest_opt_out is False  # the box was ticked


@pytest.mark.asyncio
async def test_claim_auto_watch_respects_pause_and_skips_the_limit(db, monkeypatch):
    from src.api.account_claims_router import _ensure_watch

    monkeypatch.setattr(settings, "free_watch_limit", 1)
    me = await _person(db)
    paused = ToolWatch(watcher_id=me.id, surface="github", owner="o", repo="paused",
                       active=False)
    db.add(paused)
    await db.flush()
    await _ensure_watch(db, me.id, "github", "o", "paused", False)
    await db.refresh(paused)
    assert paused.active is False  # left as the owner set it
    await _ensure_watch(db, me.id, "github", "o", "first", False)
    # Past the free limit: a verified claim on your own tool still gets its watch.
    await _ensure_watch(db, me.id, "github", "o", "second", False)
    repos = {w.repo for w in (await db.execute(
        select(ToolWatch).where(ToolWatch.watcher_id == me.id))).scalars()}
    assert repos == {"paused", "first", "second"}


# ── a maker's own tools: outside the free limit ──────────────────────────────


async def _claim(db, e, repo, status, surface="npm", owner="npm") -> RepoClaim:
    c = RepoClaim(entity_id=e.id, surface=surface, owner=owner, repo=repo,
                  full_name=f"{owner}/{repo}", status=status,
                  verify_code=secrets.token_hex(8))
    db.add(c)
    await db.flush()
    return c


@pytest.mark.asyncio
async def test_verified_claim_at_the_limit_still_gets_its_watch(db, monkeypatch):
    """The App proof path (_ensure_verified_claim) at the free limit: the claim is
    verified and its tool is watched, and that watch takes no place in the limit."""
    from src.jobs.app_scan import _ensure_verified_claim

    monkeypatch.setattr(settings, "free_watch_limit", 1)
    me = await _person(db)
    db.add(ToolWatch(watcher_id=me.id, surface="npm", owner="npm", repo="other"))
    await db.flush()
    assert await at_watch_limit(db, me.id)

    await _ensure_verified_claim(db, me.id, "me", "mine", "me/mine", is_private=False)
    w = (await db.execute(select(ToolWatch).where(
        ToolWatch.watcher_id == me.id, ToolWatch.repo == "mine"))).scalar_one()
    assert w.active and w.surface == "github" and w.owner == "me"
    assert await active_watch_count(db, me.id) == 1  # only "other" counts

    # A re-scan of the verified claim never re-adds a watch the owner stopped.
    await db.delete(w)
    await db.flush()
    await _ensure_verified_claim(db, me.id, "me", "mine", "me/mine")
    assert (await db.execute(select(ToolWatch).where(
        ToolWatch.watcher_id == me.id, ToolWatch.repo == "mine"))).first() is None


@pytest.mark.asyncio
async def test_app_claim_of_a_private_or_unknown_repo_adds_no_watch(db):
    from src.jobs.app_scan import _ensure_verified_claim

    me = await _person(db)
    await _ensure_verified_claim(db, me.id, "me", "secret", "me/secret", is_private=True)
    await _ensure_verified_claim(db, me.id, "me", "unknown", "me/unknown")
    assert (await db.execute(select(ToolWatch).where(
        ToolWatch.watcher_id == me.id))).first() is None


@pytest.mark.asyncio
async def test_app_rescan_verifying_a_pending_claim_without_visibility_adds_no_watch(db):
    """A re-scan (is_private unknown) that turns a pending claim verified doesn't trust
    the stored is_private, which may be stale: no watch. With the visibility known, it
    does add one."""
    from src.jobs.app_scan import _ensure_verified_claim

    me = await _person(db)
    stale = await _claim(db, me, "was-public", "pending", surface="github", owner="me")
    assert stale.is_private is False  # stored value, possibly out of date
    await _ensure_verified_claim(db, me.id, "me", "was-public", "me/was-public")
    await db.refresh(stale)
    assert stale.status == "verified"
    assert (await db.execute(select(ToolWatch).where(
        ToolWatch.watcher_id == me.id))).first() is None

    await _claim(db, me, "known", "pending", surface="github", owner="me")
    await _ensure_verified_claim(db, me.id, "me", "known", "me/known", is_private=False)
    repos = {w.repo for w in (await db.execute(
        select(ToolWatch).where(ToolWatch.watcher_id == me.id))).scalars()}
    assert repos == {"known"}


@pytest.mark.asyncio
async def test_pending_claim_doesnt_bypass_the_limit(client, db, no_scan, monkeypatch):
    monkeypatch.setattr(settings, "free_watch_limit", 1)
    me = await _person(db)
    assert (await _watch(client, me, "a")).status_code == 201
    await _claim(db, me, "pending-pkg", "pending")
    assert (await _watch(client, me, "pending-pkg")).status_code == 409
    w, outcome = await watch_for_account(db, me.id, "npm", "npm", "pending-pkg")
    assert (w, outcome) == (None, "limit")
    # Someone else's verified claim on the tool doesn't help either.
    other = await _person(db)
    await _claim(db, other, "theirs", "verified")
    assert (await _watch(client, me, "theirs")).status_code == 409


@pytest.mark.asyncio
async def test_count_excludes_claimed_tools_until_the_claim_is_no_longer_verified(
        client, db, no_scan, monkeypatch):
    monkeypatch.setattr(settings, "free_watch_limit", 1)
    me = await _person(db)
    claim = await _claim(db, me, "mine", "verified")
    # Your own tool can be watched (and resumed) at the limit, and isn't counted.
    assert (await _watch(client, me, "a")).status_code == 201
    mine = (await _watch(client, me, "mine")).json()
    assert await active_watch_count(db, me.id) == 1
    assert (await _watch(client, me, "b")).status_code == 409  # the limit still holds
    r = await client.patch(f"/api/v1/watches/{mine['id']}", headers=_auth(me),
                           json={"active": False})
    assert r.status_code == 200
    r = await client.patch(f"/api/v1/watches/{mine['id']}", headers=_auth(me),
                           json={"active": True})
    assert r.status_code == 200 and r.json()["active"] is True

    # Reset to pending: the watch stays, and counts toward the limit again.
    claim.status = "pending"
    await db.flush()
    assert await db.get(ToolWatch, uuid.UUID(mine["id"])) is not None
    assert await active_watch_count(db, me.id) == 2
    # Claim removed: same.
    claim.status = "verified"
    await db.flush()
    assert await active_watch_count(db, me.id) == 1
    await db.delete(claim)
    await db.flush()
    assert await active_watch_count(db, me.id) == 2
    assert await db.get(ToolWatch, uuid.UUID(mine["id"])) is not None


@pytest.mark.asyncio
async def test_unconfirmed_account_doesnt_take_email_watches(db):
    await _email_watch(db, "unconf@example.com", "x")
    me = await _person(db, "unconf@example.com", verified=False)
    assert await attach_email_watches(db, me) == 0
    assert len((await db.execute(select(EmailWatch))).scalars().all()) == 1


# ── account alert emails: one-click unsubscribe ────────────────────────────────


@pytest.mark.asyncio
async def test_account_alert_email_has_a_one_click_unsubscribe(client, db, sent, monkeypatch):
    from src.api.watch_router import WatchScan
    from src.jobs import scheduler

    me = await _person(db)
    db.add(ToolWatch(watcher_id=me.id, surface="npm", owner="npm", repo="acct-tool"))
    await db.commit()

    @contextlib.asynccontextmanager
    async def _session():
        yield db

    state = {"scan": WatchScan(90, "sha256:a", {}),
             "decision": {"decision": "safe", "decision_final": True,
                          "decision_reason": "fine", "certified": False}}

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
    monkeypatch.setattr(scheduler, "_watch_decision", lambda d, b: state["decision"])
    monkeypatch.setattr("src.api.notification_router.create_notification", AsyncMock())

    await scheduler._run_watch_rescan()
    state["scan"] = WatchScan(30, "sha256:a", {})
    state["decision"] = {"decision": "do_not_connect", "decision_final": True,
                         "decision_reason": "bad", "certified": False}
    sent.reset_mock()
    await scheduler._run_watch_rescan()
    sent.assert_awaited_once()
    (to, _subject, body), kwargs = sent.await_args
    assert to == me.email
    (tw,) = (await db.execute(select(ToolWatch))).scalars().all()
    assert tw.unsubscribe_token
    from src.api.watch_email_router import unsubscribe_url
    unsub = unsubscribe_url(tw.unsubscribe_token)
    assert kwargs["headers"]["List-Unsubscribe"] == f"<{unsub}>"
    assert unsub.replace("&", "&amp;") in body or unsub in body
    assert "Manage your watches" in body

    # The link: a page, then the button stops this watch.
    page = await client.get("/api/v1/public/watch-email/unsubscribe",
                            params={"token": tw.unsubscribe_token})
    assert page.status_code == 200 and "Stop this watch" in page.text
    r = await client.post("/api/v1/public/watch-email/unsubscribe",
                          params={"token": tw.unsubscribe_token})
    assert r.status_code == 200
    assert (await db.execute(select(ToolWatch))).scalars().all() == []


# ── digest switch ─────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_digest_is_on_by_default_and_can_be_turned_off(client, db):
    me = await _person(db)
    r = await client.get("/api/v1/account/email-settings", headers=_auth(me))
    assert r.status_code == 200 and r.json()["digest"] is True
    r = await client.patch("/api/v1/account/email-settings", headers=_auth(me),
                           json={"digest": False})
    assert r.json()["digest"] is False
    await db.refresh(me)
    assert me.digest_opt_out is True
    r = await client.get("/api/v1/account/email-settings", headers=_auth(me))
    assert r.json()["digest"] is False


# ── delete account ────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_delete_account(client, db, sent, no_scan):
    me = await _person(db, "leaving@example.com")
    me.sso_provider_id = "github:1"
    await db.flush()
    await _watch(client, me, "w1")
    await _email_watch(db, "leaving@example.com", "old")
    await db.commit()

    r = await client.post("/api/v1/account/delete", headers=_auth(me), json={})
    assert r.status_code == 400  # the confirm step

    r = await client.post("/api/v1/account/delete", headers=_auth(me),
                          json={"confirm": True})
    assert r.status_code == 200
    await db.refresh(me)
    assert (me.email, me.sso_provider_id, me.password_hash, me.is_active) == (
        None, None, None, False)
    assert me.display_name == "Deleted account"
    assert (await db.execute(select(ToolWatch))).scalars().all() == []
    assert (await db.execute(select(EmailWatch))).scalars().all() == []
    sent.assert_awaited_once()
    to, subject = sent.await_args.args[:2]
    assert to == "leaving@example.com"
    assert subject == "Your AgentAvow account was deleted"
    assert sent.await_args.kwargs.get("private") is True
    # Signed out everywhere.
    assert (await client.get("/api/v1/auth/me", headers=_auth(me))).status_code == 401

    # The address can start over.
    sent.reset_mock()
    await client.post("/api/v1/auth/email-link", json={"email": "leaving@example.com"})
    assert sent.await_args.args[1].endswith(" is your code to create your AgentAvow account")
