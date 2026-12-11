"""The monthly email about unsafe tools: the footer sign-up (double opt-in, no
enumeration), who gets the digest, once per address per month, the one-click Turn off,
and what the email says."""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import AsyncMock, patch
from urllib.parse import unquote

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select

from src.api.scan_catalog_router import CatalogRow
from src.config import settings
from src.database import get_db
from src.jobs import monthly_digest as md
from src.main import app
from src.models import (
    CommunityScan,
    DigestSend,
    DigestSubscriber,
    DncReview,
    EmailAddressHealth,
    EmailWatch,
    Entity,
    EntityType,
)

SUBSCRIBE = "/api/v1/digest/subscribe"
NOW = datetime(2027, 1, 1, 16, 30, tzinfo=timezone.utc)
CONTENT = {
    "month": "December", "start": datetime(2026, 12, 1, tzinfo=timezone.utc),
    "end": datetime(2027, 1, 1, tzinfo=timezone.utc), "count": 3,
    "items": [{
        "name": "npm package evil-pkg", "page_url": "https://agentavow.com/check/pkg/npm/evil-pkg",
        "trust_score": 12, "decision_reason": "a known-malicious package",
        "adoption": {"count": 48200, "unit": "downloads/wk", "score_0_100": 61},
    }],
}


# --- pure: the email, the schedule --------------------------------------------------


def test_email_has_both_scores_answer_plugin_and_turn_off():
    subject, html = md.render_digest_email(
        CONTENT, unsubscribe_url="https://agentavow.com/api/v1/digest/unsubscribe?token=abc",
        first=True, account=True)
    assert subject == "AgentAvow monthly: 3 new tools that read Do not connect"
    assert "In December we found 3 new tools that read Do not connect." in html
    assert "Do not connect" in html and "a known-malicious package" in html
    # Both scores: the trust score (with its bar) and the adoption score.
    assert ">Trust</div>" in html and ">12<span" in html
    assert ">Adoption</div>" in html and ">61<span" in html and "48.2k downloads/wk" in html
    assert "adoption-gauge-060.png" in html
    assert "https://agentavow.com/check/pkg/npm/evil-pkg" in html
    assert "Get every install checked automatically" in html
    assert "Did you know" in html and any(t in html for t in (
        md.PLUGIN_TIPS[i].replace('"', "&quot;") for i in range(len(md.PLUGIN_TIPS))))
    assert ("asks before you install it, and stops calls to a server that&#x27;s already "
            "connected") in html
    assert md.WHY_ACCOUNT.replace("'", "&#x27;") in html
    assert "digest/unsubscribe?token=abc" in html and "Turn off" in html
    low = html.lower()
    assert "letter grade" not in low and "reputation" not in low


def test_why_line_only_in_the_first_and_subscriber_wording():
    _, later = md.render_digest_email(CONTENT, unsubscribe_url="u", first=False, account=True)
    assert "You&#x27;re getting this because" not in later
    _, sub = md.render_digest_email(CONTENT, unsubscribe_url="u", first=True, account=False)
    assert md.WHY_SUBSCRIBER.replace("'", "&#x27;") in sub
    assert "Email settings" not in sub


def test_turn_off_headers_are_rfc8058():
    h = md.turn_off_headers("tok")
    assert h["List-Unsubscribe-Post"] == "List-Unsubscribe=One-Click"
    assert h["List-Unsubscribe"].startswith("<") and "/api/v1/digest/unsubscribe?token=tok" \
        in h["List-Unsubscribe"]


def test_report_window_and_schedule():
    assert md.report_window(NOW) == (datetime(2026, 12, 1, tzinfo=timezone.utc),
                                     datetime(2027, 1, 1, tzinfo=timezone.utc))
    assert md.period_for(NOW) == "2027-01"
    assert md.is_due(NOW)
    assert not md.is_due(NOW.replace(hour=15))
    assert md.is_due(NOW.replace(day=3, hour=1))  # catches up after a missed day
    assert not md.is_due(NOW.replace(day=4))
    assert not md.is_due(NOW.replace(day=15))


def test_digest_is_off_by_default():
    from src.config import Settings

    assert Settings.model_fields["digest_enabled"].default is False


def test_footer_signup_only_when_signed_out():
    """The footer box renders behind the signed-out check (frontend logic; tsc covers
    the types)."""
    root = Path(__file__).resolve().parents[1] / "web" / "src" / "rebrand"
    layout = (root / "RebrandLayout.tsx").read_text()
    assert "showDigestSignup(" in layout and "<DigestSignup" in layout
    rule = (root / "lib" / "digestSignup.ts").read_text()
    assert "export function showDigestSignup" in rule and "!isLoading && !user" in rule
    box = (root / "components" / "DigestSignup.tsx").read_text()
    assert "/digest/subscribe" in box and "Monthly email: new unsafe tools we found" in box


# --- API: the footer sign-up ---------------------------------------------------------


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


def _confirm_path(html: str) -> str:
    marker = "/api/v1/digest/confirm?token="
    start = html.index(marker)
    end = html.index('"', start)
    return html[start:end].replace("&amp;", "&")


async def _person(db, email, *, verified=True, active=True, opt_out=False,
                  etype=EntityType.HUMAN, suspended_until=None) -> Entity:
    eid = uuid.uuid4()
    e = Entity(id=eid, type=etype, email=email, display_name="Person",
               email_verified=verified, is_active=active, digest_opt_out=opt_out,
               suspended_until=suspended_until,
               did_web=f"did:web:agentgraph.co:users:{eid}")
    db.add(e)
    await db.flush()
    return e


@pytest.mark.asyncio
async def test_subscribe_same_answer_for_every_address(client, db, sent):
    await _person(db, "has.account@example.com")
    answers = []
    for email in ("new.person@example.com", "has.account@example.com"):
        r = await client.post(SUBSCRIBE, json={"email": email})
        assert r.status_code == 202
        answers.append(r.json())
    # A bot filling the hidden field: the same answer, nothing sent.
    r = await client.post(SUBSCRIBE, json={"email": "bot@example.com", "website": "x"})
    assert r.status_code == 202
    answers.append(r.json())
    assert answers[0] == answers[1] == answers[2]
    assert sent.await_count == 2
    assert all(c.kwargs["kind"] == "digest_confirm" for c in sent.await_args_list)
    # Nothing is stored before the click.
    assert await db.scalar(select(func.count()).select_from(DigestSubscriber)) == 0


@pytest.mark.asyncio
async def test_subscribe_per_address_limit_answers_the_same(client, sent):
    for _ in range(settings.digest_signup_per_address_per_day + 2):
        r = await client.post(SUBSCRIBE, json={"email": "Repeat@Example.com"})
        assert r.status_code == 202
    assert sent.await_count == settings.digest_signup_per_address_per_day


@pytest.mark.asyncio
async def test_double_opt_in_and_single_use(client, db, sent):
    await client.post(SUBSCRIBE, json={"email": "Footer.Person@Example.com"})
    path = _confirm_path(sent.await_args.args[2])
    assert "footer.person" not in unquote(path).lower()  # the address is encrypted
    page = await client.get(path)
    assert page.status_code == 200 and "Yes, send me the monthly email" in page.text
    assert await db.scalar(select(func.count()).select_from(DigestSubscriber)) == 0
    r = await client.post(path)
    assert r.status_code == 200 and "You&#x27;re signed up" in r.text
    rows = (await db.execute(select(DigestSubscriber))).scalars().all()
    assert [s.email for s in rows] == ["footer.person@example.com"]
    again = await client.post(path)
    assert again.status_code == 400 and "already used" in again.text
    assert await db.scalar(select(func.count()).select_from(DigestSubscriber)) == 1


@pytest.mark.asyncio
async def test_confirm_link_expires(client, sent):
    await client.post(SUBSCRIBE, json={"email": "late@example.com"})
    path = _confirm_path(sent.await_args.args[2])
    # As if the link's 48 hours had run out: a TTL already in the past.
    with patch("src.api.digest_router._ttl_seconds", return_value=-60):
        assert (await client.get(path)).status_code == 400
        assert (await client.post(path)).status_code == 400


@pytest.mark.asyncio
async def test_confirm_for_an_account_turns_its_digest_on(client, db, sent):
    person = await _person(db, "opted.out@example.com", opt_out=True)
    await client.post(SUBSCRIBE, json={"email": "Opted.Out@example.com"})
    r = await client.post(_confirm_path(sent.await_args.args[2]))
    assert r.status_code == 200
    await db.refresh(person)
    assert person.digest_opt_out is False
    assert await db.scalar(select(func.count()).select_from(DigestSubscriber)) == 0


# --- recipients ------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_recipients(db):
    from src.email_events import recipient_hash

    on = await _person(db, "on@example.com")
    await _person(db, "off@example.com", opt_out=True)
    await _person(db, "gone@example.com", active=False)
    await _person(db, "unconfirmed@example.com", verified=False)
    await _person(db, "suspended@example.com",
                  suspended_until=NOW + timedelta(days=3))
    await _person(db, "agent@example.com", etype=EntityType.AGENT)
    await _person(db, "bounced@example.com")
    db.add(EmailAddressHealth(recipient_hash=recipient_hash("bounced@example.com"),
                              bounces=3, paused_at=NOW))
    db.add(DigestSubscriber(email="footer@example.com"))
    db.add(DigestSubscriber(email="on@example.com"))  # an account wins: one email
    db.add(EmailWatch(email="watcher@example.com", surface="npm", owner="npm",
                      repo="x", digest=True, unsubscribe_token="t1"))
    db.add(EmailWatch(email="nodigest@example.com", surface="npm", owner="npm",
                      repo="x", digest=False, unsubscribe_token="t2"))
    await db.flush()
    got = {r.email: r for r in await md.digest_recipients(db, NOW)}
    assert set(got) == {"on@example.com", "footer@example.com", "watcher@example.com"}
    assert got["on@example.com"].account and got["on@example.com"].entity_id == on.id
    assert not got["footer@example.com"].account


# --- sending: once per address per month, Turn off -----------------------------------


@pytest.fixture
def content():
    with patch.object(md, "build_digest_content", AsyncMock(return_value=CONTENT)):
        yield


@pytest.fixture
def digest_on():
    old = settings.digest_enabled
    settings.digest_enabled = True
    yield
    settings.digest_enabled = old


@pytest.mark.asyncio
async def test_off_sends_nothing(db, sent, content):
    await _person(db, "on@example.com")
    assert (await md.run_monthly_digest(db, NOW))["status"] == "disabled"
    assert sent.await_count == 0


@pytest.mark.asyncio
async def test_once_per_address_per_month(db, sent, content, digest_on):
    await _person(db, "a@example.com")
    db.add(DigestSubscriber(email="b@example.com"))
    await db.flush()
    first = await md.run_monthly_digest(db, NOW)
    assert first["sent"] == 2 and sent.await_count == 2
    for call in sent.await_args_list:
        assert call.kwargs["kind"] == "digest"
        assert call.kwargs["headers"]["List-Unsubscribe-Post"] == "List-Unsubscribe=One-Click"
        assert "You&#x27;re getting this because" in call.args[2]  # the first one says why
    # A re-run (after a crash, or a second tick) sends nobody anything.
    again = await md.run_monthly_digest(db, NOW + timedelta(hours=2))
    assert again["sent"] == 0 and again["skipped"] == 2 and sent.await_count == 2
    # Next month: sent again, without the why line.
    nxt = await md.run_monthly_digest(db, datetime(2027, 2, 1, 17, tzinfo=timezone.utc))
    assert nxt["sent"] == 2
    assert all("You&#x27;re getting this because" not in c.args[2]
               for c in sent.await_args_list[2:])


@pytest.mark.asyncio
async def test_failed_send_is_retried_on_rerun(db, content, digest_on):
    await _person(db, "a@example.com")
    with patch("src.email.send_email", AsyncMock(return_value=False)):
        assert (await md.run_monthly_digest(db, NOW))["failed"] == 1
    with patch("src.email.send_email", AsyncMock(return_value=True)) as ok:
        assert (await md.run_monthly_digest(db, NOW))["sent"] == 1
        assert ok.await_count == 1
    rows = (await db.execute(select(DigestSend))).scalars().all()
    assert [r.status for r in rows] == ["sent"]


def _token_from(html: str) -> str:
    marker = "/api/v1/digest/unsubscribe?token="
    start = html.index(marker) + len(marker)
    return unquote(html[start:html.index('"', start)])


@pytest.mark.asyncio
async def test_turn_off_one_click_post_no_sign_in(client, db, sent, content, digest_on):
    person = await _person(db, "a@example.com")
    await md.run_monthly_digest(db, NOW)
    token = _token_from(sent.await_args.args[2])
    # Opening the link changes nothing.
    page = await client.get("/api/v1/digest/unsubscribe", params={"token": token})
    assert page.status_code == 200 and "Turn off" in page.text
    await db.refresh(person)
    assert person.digest_opt_out is False
    # The mail app's RFC 8058 one-click POST.
    r = await client.post("/api/v1/digest/unsubscribe", params={"token": token},
                          content="List-Unsubscribe=One-Click",
                          headers={"Content-Type": "application/x-www-form-urlencoded"})
    assert r.status_code == 200 and r.json() == {"status": "unsubscribed"}
    await db.refresh(person)
    assert person.digest_opt_out is True
    assert await md.digest_recipients(db, NOW) == []


@pytest.mark.asyncio
async def test_turn_off_button_for_a_footer_signup(client, db, sent, content, digest_on):
    db.add(DigestSubscriber(email="b@example.com"))
    await db.flush()
    await md.run_monthly_digest(db, NOW)
    token = _token_from(sent.await_args.args[2])
    r = await client.post("/api/v1/digest/unsubscribe", params={"token": token, "page": "1"})
    assert r.status_code == 200 and "monthly email is off" in r.text
    assert await db.scalar(select(func.count()).select_from(DigestSubscriber)) == 0
    # An unknown or used code: still 200, nothing to do.
    r = await client.post("/api/v1/digest/unsubscribe", params={"token": "nope"})
    assert r.status_code == 200


# --- content ------------------------------------------------------------------------------


def _row(name, *, score=10, reason="a known-malicious package", adoption=None):
    return CatalogRow(surface="npm", name=name, trust_score=score, decision="do_not_connect",
                      decision_reason=reason, adoption_score=adoption, scan_source="live")


@pytest.mark.asyncio
async def test_content_lists_only_checked_finds_by_adoption(db):
    in_month = datetime(2026, 12, 10, tzinfo=timezone.utc)
    for name, adoption in (("pkg-a", 20), ("pkg-b", 80), ("pkg-c", 50), ("pkg-old", 99)):
        db.add(CommunityScan(
            surface="npm", owner="npm", repo=name, full_name=f"npm/{name}", trust_score=10,
            decision="do_not_connect", decision_reason="a known-malicious package",
            adoption_score=adoption,
            first_scanned_at=in_month if name != "pkg-old" else in_month - timedelta(days=60)))
    rows = [_row("pkg-a"), _row("pkg-b"), _row("pkg-c"), _row("pkg-old")]
    from src.api.scan_catalog_router import page_key

    key_c = page_key(rows[2])
    # pkg-c: a person confirmed it. pkg-a: needs no judgment. pkg-b: nobody checked it.
    db.add(DncReview(page_key=key_c, page_path=rows[2].page_path, surface="npm",
                     name="pkg-c", decision_at_review="do_not_connect",
                     reason_at_review="a known-malicious package", verdict="confirmed"))
    await db.flush()

    async def kind(row):
        return "known_malicious" if row.name == "pkg-a" else None

    with patch("src.api.trust_index_router.catalog_rows", AsyncMock(return_value=rows)), \
            patch("src.api.trust_index_router.auto_kind", side_effect=kind):
        got = await md.build_digest_content(db, NOW)
    assert got["month"] == "December"
    assert got["count"] == 3  # every new find counts
    # Listed: only the checked ones, most adopted first; never the unchecked pkg-b.
    assert [i["name"] for i in got["items"]] == ["npm package pkg-c", "npm package pkg-a"]
    assert got["items"][0]["adoption"]["score_0_100"] == 50
    assert got["items"][0]["trust_score"] == 10


@pytest.mark.asyncio
async def test_weekly_count_is_only_checked_new_finds_in_the_last_7_days(db):
    """The hosted connector's weekly line: new Do not connect finds in the last 7 days
    that a person confirmed or that need no judgment. Never the unchecked ones."""
    now = datetime(2026, 12, 10, 12, tzinfo=timezone.utc)
    ages = {"wk-a": 2, "wk-b": 3, "wk-c": 6, "wk-old": 8}
    for name, days in ages.items():
        db.add(CommunityScan(
            surface="npm", owner="npm", repo=name, full_name=f"npm/{name}", trust_score=10,
            decision="do_not_connect", decision_reason="a known-malicious package",
            first_scanned_at=now - timedelta(days=days)))
    rows = [_row(n) for n in ages]
    from src.api.scan_catalog_router import page_key

    # wk-c: a person confirmed it. wk-a and wk-old: need no judgment. wk-b: unchecked.
    db.add(DncReview(page_key=page_key(rows[2]), page_path=rows[2].page_path,
                     surface="npm", name="wk-c", decision_at_review="do_not_connect",
                     reason_at_review="a known-malicious package", verdict="confirmed"))
    await db.flush()

    async def kind(row):
        return "known_malicious" if row.name in ("wk-a", "wk-old") else None

    with patch("src.api.trust_index_router.catalog_rows", AsyncMock(return_value=rows)), \
            patch("src.api.trust_index_router.auto_kind", side_effect=kind):
        assert await md.new_dnc_finds_count(db, now) == 2  # wk-a and wk-c


def test_digest_confirm_tokens_are_not_sign_in_tokens():
    from src import sign_in_links as links

    tok = links.make_link_token(links.PURPOSE_DIGEST_CONFIRM, "a@example.com")
    assert links.read_link_token(links.PURPOSE_SIGN_IN, tok, 3600) is None
    assert links.read_link_token(links.PURPOSE_DIGEST_CONFIRM, tok, 3600)["email"] == \
        "a@example.com"


@pytest.mark.asyncio
async def test_admin_preview_goes_to_the_admin_only(client, db, sent, content):
    from src.api.auth_service import create_access_token

    admin = await _person(db, "boss@example.com")
    admin.is_admin = True
    person = await _person(db, "someone@example.com")
    await db.flush()
    url = "/api/v1/admin/digest/preview"
    r = await client.post(url, headers={
        "Authorization": f"Bearer {create_access_token(person.id, 'human')}"})
    assert r.status_code == 403 and sent.await_count == 0
    r = await client.post(url, params={"variant": "subscriber"}, headers={
        "Authorization": f"Bearer {create_access_token(admin.id, 'human')}"})
    assert r.status_code == 200 and r.json()["sent"] is True
    assert sent.await_count == 1
    call = sent.await_args
    assert call.args[0] == "boss@example.com" and call.args[1].startswith("[Preview] ")
    assert call.kwargs["kind"] == "digest"
    assert md.WHY_SUBSCRIBER.replace("'", "&#x27;") in call.args[2]


def test_one_tool_reads_right():
    one = {**CONTENT, "count": 1}
    subject, html = md.render_digest_email(one, unsubscribe_url="u", first=False, account=True)
    assert subject == "AgentAvow monthly: 1 new tool that reads Do not connect"
    assert "In December we found 1 new tool that reads Do not connect. Here it is." in html


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["deactivated", "suspended", "agent"])
async def test_confirm_for_an_ineligible_account_stores_nothing(client, db, sent, kind):
    kw = {"deactivated": {"active": False},
          "suspended": {"suspended_until": datetime.now(timezone.utc) + timedelta(days=3)},
          "agent": {"etype": EntityType.AGENT}}[kind]
    ent = await _person(db, "blocked@example.com", opt_out=True, **kw)
    await client.post(SUBSCRIBE, json={"email": "blocked@example.com"})
    r = await client.post(_confirm_path(sent.await_args.args[2]))
    assert r.status_code == 200 and "You&#x27;re signed up" in r.text  # the same page
    assert await db.scalar(select(func.count()).select_from(DigestSubscriber)) == 0
    await db.refresh(ent)
    assert ent.digest_opt_out is True


@pytest.mark.asyncio
async def test_signups_matching_an_account_follow_the_account(db):
    await _person(db, "gone@example.com", active=False)
    await _person(db, "susp@example.com", suspended_until=NOW + timedelta(days=3))
    await _person(db, "bot@example.com", etype=EntityType.AGENT)
    await _person(db, "off@example.com", opt_out=True)
    for e in ("gone@example.com", "susp@example.com", "bot@example.com", "off@example.com",
              "free@example.com"):
        db.add(DigestSubscriber(email=e))
    db.add(EmailWatch(email="gone@example.com", surface="npm", owner="npm", repo="y",
                      digest=True, unsubscribe_token="t3"))
    await db.flush()
    got = [r.email for r in await md.digest_recipients(db, NOW)]
    assert got == ["free@example.com"]


@pytest.mark.asyncio
async def test_no_confirm_to_an_address_that_complained(client, db, sent):
    from src.email_events import recipient_hash

    db.add(EmailAddressHealth(recipient_hash=recipient_hash("spam.click@example.com"),
                              complaints=1, paused_at=NOW))
    await db.flush()
    r = await client.post(SUBSCRIBE, json={"email": "Spam.Click@example.com"})
    ok = await client.post(SUBSCRIBE, json={"email": "fine@example.com"})
    assert r.status_code == ok.status_code == 202 and r.json() == ok.json()
    assert sent.await_count == 1 and sent.await_args.args[0] == "fine@example.com"
