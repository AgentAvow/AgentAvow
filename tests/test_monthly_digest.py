"""The monthly Trust Index email: the footer sign-up (double opt-in, no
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
    EmailAddressHealth,
    EmailWatch,
    Entity,
    EntityType,
)

SUBSCRIBE = "/api/v1/digest/subscribe"
NOW = datetime(2027, 1, 1, 16, 30, tzinfo=timezone.utc)
def _it(name, score, decision, reason, adoption, *, certified=False, files=None,
        surface="npm"):
    page = (f"https://agentavow.com/check/pkg/npm/{name}" if surface == "npm"
            else f"https://agentavow.com/check/{name}")
    return {"name": f"npm package {name}" if surface == "npm" else name, "page_url": page,
            "trust_score": score, "decision": decision, "decision_reason": reason,
            "adoption": adoption, "certified": certified, "files": files}


CONTENT = {
    "month": "December", "start": datetime(2026, 12, 1, tzinfo=timezone.utc),
    "end": datetime(2027, 1, 1, tzinfo=timezone.utc), "count": 520, "listed_count": 520,
    "min_items": 3, "skip": False, "skip_reason": "",
    "items": [
        _it("evil-pkg", 12, "do_not_connect", "a known-malicious package",
            {"count": 48200, "unit": "downloads/wk", "score_0_100": 61}),
        _it("wallet-drain", 20, "do_not_connect", "Sends your wallet key to a remote server",
            {"count": 838, "unit": "downloads/wk", "score_0_100": 33}),
        _it("typo-chalk", 8, "do_not_connect", "a known-malicious package", None),
    ],
    "checked": 20655,
    "risk": [{"id": "secrets", "name": "Exposed secrets", "tools": 1900, "pct": 9.2},
             {"id": "code_execution", "name": "Unsafe code execution", "tools": 930,
              "pct": 4.5}],
    "relied": [
        _it("browser-use/browser-use", 48, "review", "2 high findings",
            {"count": 122854, "unit": "stars", "score_0_100": 56}, surface="github"),
        _it("microsoft/playwright-mcp", 87, "safe", "nothing found",
            {"count": 40881, "unit": "stars", "score_0_100": 51}, certified=True,
            surface="github"),
    ],
    "certified_count": 41,
    "certified": [
        _it("microsoft/playwright-mcp", 87, "safe", "nothing found",
            {"count": 40881, "unit": "stars", "score_0_100": 51}, certified=True, files=31,
            surface="github"),
        _it("kirbah/mcp-youtube", 100, "safe", "nothing found",
            {"count": 36, "unit": "stars", "score_0_100": 18}, certified=True, files=12,
            surface="github"),
    ],
}


# --- pure: the email, the schedule --------------------------------------------------


def test_email_has_every_section_both_scores_plugin_and_turn_off():
    subject, html = md.render_digest_email(
        CONTENT, unsubscribe_url="https://agentavow.com/api/v1/digest/unsubscribe?token=abc",
        first=True, account=True)
    assert subject == ("AgentAvow Trust Index, December 2026: 520 new Do not connect finds, "
                       "the 3 most used inside")
    assert ("In December we found 520 new tools that read Do not connect. Here are the 3 "
            "most used.") in html
    # The header and the stats row.
    assert "Trust Index &middot; December" in html
    assert "The state of agent tool safety this month" in html
    assert "every answer is signed, so you can check it yourself" in html
    assert ">520</div>" in html and ">41</div>" in html and ">20,655</div>" in html
    assert "tools checked since Dec 1" in html
    # Do not connect this month: answer, reason, both scores, the report link.
    assert "Do not connect this month" in html and "a known-malicious package" in html
    assert "npm package evil-pkg" in html and "https://agentavow.com/check/pkg/npm/evil-pkg" \
        in html
    assert ">Trust</td>" in html and ">Adoption</td>" in html
    assert ">12</td>" in html and ">61</td>" in html and "48.2k downloads/wk" in html
    assert "adoption-gauge-060.png" in html
    assert "Not measured yet" in html  # typo-chalk has no adoption data
    assert "+517 more: see every tool that reads Do not connect" in html
    # Where the risk is: the categories' display names.
    assert "Where the risk is" in html and "Exposed secrets" in html and "9.2%" in html
    assert "Unsafe code execution" in html
    # Most relied upon, with each tool's answer and both scores.
    assert "Most relied upon \u00b7 by adoption" in html
    assert "Review before you connect" in html and "browser-use/browser-use" in html
    assert ">56</td>" in html and ">48</td>" in html
    # Newly Certified: the rosette, the why line, the rule.
    assert "AgentAvow Certified \u00b7 the earned mark" in html
    assert "certified-rosette.png" in html
    assert ("No critical or high findings in 31 files. Passed all six Certified checks."
            in html)
    assert md.certified_rule() in html.replace("&#x27;", "'")
    assert "Safe to connect at 81 or higher" in html
    assert "+39 more newly Certified" in html
    # Tip, plugin button, Trust Index link.
    assert "Get the plugin for Claude Code and Codex" in html
    base = settings.base_url.rstrip("/")
    assert f'href="{base}/claude-code"' in html
    assert "Use Claude or ChatGPT? Add the AgentAvow connector" in html
    assert f'href="{base}/get"' in html and f'href="{base}/chatgpt"' in html
    assert "See the full Trust Index" in html
    assert f'href="{settings.base_url.rstrip("/")}/index"' in html
    assert "Did you know" in html and any(t in html for t in (
        md.PLUGIN_TIPS[i].replace('"', "&quot;") for i in range(len(md.PLUGIN_TIPS))))
    assert ("asks before you install it, and stops calls to a server that&#x27;s already "
            "connected") in html
    assert md.WHY_ACCOUNT.replace("'", "&#x27;") in html
    assert "digest/unsubscribe?token=abc" in html and "Turn off" in html
    assert "would NOT be sent" not in html
    low = html.lower()
    assert "letter grade" not in low and "reputation" not in low


def test_certified_is_only_the_rosette_never_a_text_tag():
    _, html = md.render_digest_email(CONTENT, unsubscribe_url="u", first=False, account=True)
    import re

    # Certified appears as the rosette image (its alt text) and in prose, never as a
    # tag or pill: no element whose whole text is "Certified" / "Cert".
    assert not re.search(r">\s*cert(ified)?\s*<", html, re.I)
    assert "Safe to connect \u00b7 Certified" not in html
    assert html.count("certified-rosette.png") >= 3  # stats tile, card, list rows


def test_subject_and_count_line_agree():
    for n, k, subject, tail in (
            (520, 5, "520 new Do not connect finds, the 5 most used inside",
             "Here are the 5 most used."),
            (4, 4, "4 new Do not connect finds, all inside",
             "Here they are, most used first."),
            (1, 1, "1 new Do not connect find", "Here it is.")):
        c = {**CONTENT, "count": n, "items": CONTENT["items"][:1] * k}
        got, html = md.render_digest_email(c, unsubscribe_url="u", first=False, account=True)
        assert got == "AgentAvow Trust Index, December 2026: " + subject
        tools = "tool that reads" if n == 1 else "tools that read"
        assert f"In December we found {n:,} new {tools} Do not connect. {tail}" in html
        # One per card: the Do not connect cards, Most relied upon, newly Certified.
        assert html.count("Full report &rarr;") == (
            k + len(CONTENT["relied"]) + len(CONTENT["certified"]))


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
    assert "/digest/subscribe" in box and "Monthly email: the Trust Index, with new unsafe tools, the most relied upon and newly Certified" in box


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


def _row(name, *, score=10, reason="a known-malicious package", adoption=None,
         decision="do_not_connect", surface="npm", certified=False, count=None):
    full = name if surface == "github" else None
    return CatalogRow(surface=surface, name=name, full_name=full, trust_score=score,
                      decision=decision, decision_reason=reason, adoption_score=adoption,
                      adoption_count=count, adoption_unit="stars" if count else None,
                      certified_mark=certified, scan_source="live")


def _scan(name, *, first, last=None, decision="do_not_connect", adoption=None, score=10,
          surface="npm", snapshot=None):
    owner, repo = (name.split("/") if surface == "github" else ("npm", name))
    return CommunityScan(
        surface=surface, owner=owner, repo=repo,
        full_name=name if surface == "github" else f"npm:{name}", trust_score=score,
        decision=decision, decision_reason="r", adoption_score=adoption,
        page_snapshot=snapshot, first_scanned_at=first, last_scanned_at=last or first)


@pytest.mark.asyncio
async def test_content_names_every_final_new_find_by_adoption_no_review_needed(db):
    """Owner, 2026-12-11: every new tool whose final answer reads Do not connect is
    named, without a person confirming it. A provisional answer (sandbox still running)
    and a tool first checked before the month are not."""
    in_month = datetime(2026, 12, 10, tzinfo=timezone.utc)
    names = {"pkg-a": 20, "pkg-b": 80, "pkg-c": 50, "pkg-old": 99, "pkg-wait": 95}
    for name, adoption in names.items():
        db.add(_scan(name, adoption=adoption, first=in_month if name != "pkg-old"
                     else in_month - timedelta(days=60)))
    await db.flush()
    rows = [_row(n) for n in ("pkg-a", "pkg-b", "pkg-c", "pkg-old")]
    rows.append(_row("pkg-wait", reason="a high finding; sandbox still running"))
    with patch("src.api.trust_index_router.catalog_rows", AsyncMock(return_value=rows)):
        got = await md.build_digest_content(db, NOW)
    assert got["month"] == "December"
    assert got["count"] == got["listed_count"] == 3
    assert [i["name"] for i in got["items"]] == [
        "npm package pkg-b", "npm package pkg-c", "npm package pkg-a"]
    assert got["items"][0]["adoption"]["score_0_100"] == 80
    assert got["items"][0]["trust_score"] == 10
    assert got["skip"] is False


@pytest.mark.asyncio
async def test_content_sections_from_real_rows(db):
    """Where the risk is, Most relied upon and newly Certified come from the stored
    scans: page snapshots, adoption and the scan history's first Certified point."""
    from src.models import ScanHistory

    in_month = datetime(2026, 12, 10, tzinfo=timezone.utc)
    before = in_month - timedelta(days=60)
    crit = {"items": [{"category": "secret", "severity": "critical", "name": "key"},
                      {"category": "unsafe_exec", "severity": "high", "name": "exec"}],
            "files_scanned": 40}
    secret_only = {"items": [{"category": "secret", "severity": "high", "name": "key"},
                             {"category": "unsafe_exec", "severity": "high",
                              "shipped": False, "name": "a test file"}]}
    for n in ("d-1", "d-2", "d-3"):
        db.add(_scan(n, first=in_month, snapshot=crit if n == "d-1" else secret_only))
    db.add(_scan("acme/new-cert", surface="github", first=in_month, decision="safe",
                 score=92, snapshot={"items": [], "files_scanned": 31}))
    db.add(_scan("acme/old-cert", surface="github", first=before, last=in_month,
                 decision="safe", score=95, snapshot={"items": [], "files_scanned": 12}))
    db.add(_scan("acme/long-cert", surface="github", first=before, last=in_month,
                 decision="safe", score=99))
    # old-cert earned the mark this month; long-cert has had it since before.
    db.add(ScanHistory(surface="github", owner="acme", repo="old-cert",
                       full_name="acme/old-cert", trust_score=70, certified=False,
                       scanned_at=before))
    db.add(ScanHistory(surface="github", owner="acme", repo="old-cert",
                       full_name="acme/old-cert", trust_score=95, certified=True,
                       scanned_at=in_month))
    db.add(ScanHistory(surface="github", owner="acme", repo="long-cert",
                       full_name="acme/long-cert", trust_score=99, certified=True,
                       scanned_at=before))
    # new-cert: first checked this month and earned the mark this month.
    db.add(ScanHistory(surface="github", owner="acme", repo="new-cert",
                       full_name="acme/new-cert", trust_score=92, certified=True,
                       scanned_at=in_month))
    # fresh-nohist: first checked this month, Certified in the catalog, but no
    # Certified point in the scan history this month: not newly Certified.
    db.add(_scan("acme/fresh-nohist", surface="github", first=in_month, decision="safe",
                 score=93))
    # Tools checked since Dec 1: latest check on or after the month's start, up to the
    # send (late-after counts); a tool last checked before it and x402 don't.
    db.add(_scan("stale", first=before, last=before, decision="review", score=60))
    db.add(_scan("late-after", first=before, last=NOW, decision="review", score=60))
    x402 = _scan("pay", first=in_month, decision="review", score=50)
    x402.surface, x402.owner, x402.full_name = "x402", "x402", "x402:pay"
    db.add(x402)
    await db.flush()
    rows = [_row("d-1", adoption=10), _row("d-2"), _row("d-3"),
            _row("acme/new-cert", surface="github", decision="safe", score=92,
                 certified=True, adoption=30, count=500),
            _row("acme/old-cert", surface="github", decision="safe", score=95,
                 certified=True, adoption=70, count=90000),
            _row("acme/long-cert", surface="github", decision="safe", score=99,
                 certified=True, adoption=90, count=900000),
            _row("acme/popular", surface="github", decision="review", score=55,
                 reason="2 high findings", adoption=80, count=400000),
            _row("acme/fresh-nohist", surface="github", decision="safe", score=93,
                 certified=True, adoption=95, count=5)]
    with patch("src.api.trust_index_router.catalog_rows", AsyncMock(return_value=rows)):
        got = await md.build_digest_content(db, NOW)
    # d-1..3, new-cert, old-cert, long-cert, fresh-nohist and late-after.
    assert got["count"] == 3 and got["checked"] == 8
    # The risk shares are over each tool's latest check (the same 8 tools here).
    assert got["risk_base"] == 8
    risk = {r["name"]: r for r in got["risk"]}
    assert risk["Exposed secrets"]["tools"] == 3 and risk["Exposed secrets"]["pct"] == 37.5
    # The unshipped exec finding in d-2 / d-3 does not count.
    assert risk["Unsafe code execution"]["tools"] == 1
    assert [r["name"] for r in got["risk"]][0] == "Exposed secrets"
    assert [i["name"] for i in got["relied"]] == [
        "acme/fresh-nohist", "acme/long-cert", "acme/popular"]
    assert [i["decision"] for i in got["relied"]] == ["safe", "safe", "review"]
    assert got["relied"][1]["certified"] is True and got["relied"][2]["certified"] is False
    assert got["certified_count"] == 2
    assert [i["name"] for i in got["certified"]] == ["acme/old-cert", "acme/new-cert"]
    assert got["certified"][0]["files"] == 12
    assert md.certified_why(got["certified"][1]) == (
        "No critical or high findings in 31 files. Passed all six Certified checks.")
    _, html = md.render_digest_email(got, unsubscribe_url="u", first=False, account=True)
    assert "acme/old-cert" in html and "Exposed secrets" in html and "37.5%" in html
    assert "Share of 8 tools with a critical or high finding of each kind, based on each " \
        "tool&#x27;s latest check." in html
    assert ">8</div>" in html and "tools checked since Dec 1" in html


@pytest.mark.asyncio
async def test_thin_month_is_skipped_and_recorded(db, sent, digest_on):
    from src.models import AuditLog

    await _person(db, "a@example.com")
    in_month = datetime(2026, 12, 10, tzinfo=timezone.utc)
    for n in ("t-1", "t-2"):
        db.add(_scan(n, first=in_month))
    await db.flush()
    rows = [_row("t-1"), _row("t-2")]
    with patch("src.api.trust_index_router.catalog_rows", AsyncMock(return_value=rows)):
        content = await md.build_digest_content(db, NOW)
        assert content["skip"] is True and content["count"] == 2
        got = await md.run_monthly_digest(db, NOW)
    assert got["status"] == "skipped_thin" and got["count"] == 2
    assert "minimum 3" in got["reason"]
    assert sent.await_count == 0
    logged = (await db.execute(select(AuditLog).where(
        AuditLog.action == "digest.skipped"))).scalars().all()
    assert len(logged) == 1 and logged[0].details["count"] == 2
    assert await db.scalar(select(func.count()).select_from(DigestSend)) == 0


@pytest.mark.asyncio
async def test_min_items_is_a_setting(db, monkeypatch):
    monkeypatch.setattr(settings, "digest_min_items", 2)
    in_month = datetime(2026, 12, 10, tzinfo=timezone.utc)
    for n in ("m-1", "m-2"):
        db.add(_scan(n, first=in_month))
    await db.flush()
    with patch("src.api.trust_index_router.catalog_rows",
               AsyncMock(return_value=[_row("m-1"), _row("m-2")])):
        assert (await md.build_digest_content(db, NOW))["skip"] is False


@pytest.mark.asyncio
async def test_weekly_count_is_every_final_new_find_in_the_last_7_days(db):
    """The hosted connector's weekly line follows the digest's rule: every new tool in
    the last 7 days whose final answer reads Do not connect, no review needed."""
    now = datetime(2026, 12, 10, 12, tzinfo=timezone.utc)
    ages = {"wk-a": 2, "wk-b": 3, "wk-c": 6, "wk-old": 8, "wk-wait": 1}
    for name, days in ages.items():
        db.add(_scan(name, first=now - timedelta(days=days)))
    await db.flush()
    rows = [_row(n) for n in ages if n != "wk-wait"]
    rows.append(_row("wk-wait", reason="a high finding; waiting for a sandbox slot"))
    with patch("src.api.trust_index_router.catalog_rows", AsyncMock(return_value=rows)):
        assert await md.new_dnc_finds_count(db, now) == 3  # wk-a, wk-b, wk-c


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


@pytest.mark.asyncio
async def test_admin_preview_of_a_thin_month_sends_with_a_banner(client, db, sent):
    from src.api.auth_service import create_access_token

    admin = await _person(db, "boss@example.com")
    admin.is_admin = True
    await db.flush()
    thin = {**CONTENT, "count": 2, "items": CONTENT["items"][:2], "skip": True,
            "skip_reason": "only 2 Do not connect tools to name (minimum 3)"}
    with patch.object(md, "build_digest_content", AsyncMock(return_value=thin)):
        r = await client.post("/api/v1/admin/digest/preview", headers={
            "Authorization": f"Bearer {create_access_token(admin.id, 'human')}"})
    assert r.status_code == 200
    body = r.json()
    assert body["sent"] is True and body["would_send"] is False
    assert "minimum 3" in body["skip_reason"]
    html = sent.await_args.args[2]
    assert ("[Preview] This month would NOT be sent: only 2 named tools (minimum 3)"
            in html)
    # The banner sits at the top, before the header.
    assert html.index("would NOT be sent") < html.index("The state of agent tool safety")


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


def test_subject_is_unique_per_month_and_preview_keeps_its_prefix():
    nov = {**CONTENT, "month": "November", "start": datetime(2026, 11, 1, tzinfo=timezone.utc)}
    a, _ = md.render_digest_email(CONTENT, unsubscribe_url="u", first=False, account=True)
    b, _ = md.render_digest_email(nov, unsubscribe_url="u", first=False, account=True)
    assert a.startswith("AgentAvow Trust Index, December 2026: ")
    assert b.startswith("AgentAvow Trust Index, November 2026: ") and a != b
    nxt = {**CONTENT, "start": datetime(2027, 12, 1, tzinfo=timezone.utc)}
    assert md.digest_subject(nxt) != a  # same month, next year
    assert md.digest_subject(CONTENT, preview=True) == "[Preview] " + a


def test_every_card_is_one_link_to_its_full_report():
    """Owner, 2026-12-11: the whole card is the tap target, not a small text link."""
    import re

    _, html = md.render_digest_email(CONTENT, unsubscribe_url="u", first=False, account=True)
    cards = re.findall(r'<a href="([^"]*)" class="ag-card" style="display:block;[^"]*">',
                       html)
    urls = ([i["page_url"] for i in CONTENT["items"]]
            + [i["page_url"] for i in CONTENT["relied"]]
            + [i["page_url"] for i in CONTENT["certified"]])
    assert cards == urls
    # Each card holds its own "Full report" cue and no link of its own inside.
    for chunk in html.split('class="ag-card"')[1:]:
        body = chunk.split("</a>", 1)[0]
        assert "Full report &rarr;" in body and "<a " not in body


def test_dnc_line_names_every_app():
    line = md.DNC_LINE
    assert "asks before you install it, and stops calls to a server that's already " \
        "connected" in line
    for where in ("In Claude Code,", "In Codex it stops the install and tells you why",
                  "Claude and ChatGPT", "is this safe to connect?"):
        assert where in line
    assert "blocks" not in line.lower()
    assert line.count(". ") <= 2  # three short sentences at most


def test_why_lines_say_what_the_email_is():
    for why in (md.WHY_ACCOUNT, md.WHY_SUBSCRIBER):
        assert "Trust Index" in why and "most relied-upon" in why and "newly Certified" in why
        assert "about unsafe tools, and nothing else" not in why
    assert "Checked a server yourself" not in " ".join(md.PLUGIN_TIPS)


def test_footer_does_not_repeat_what_the_email_is():
    """The why line already says what the email is; the footer is only the links
    (Kenne, 12-11)."""
    for first in (True, False):
        for account in (True, False):
            _, html = md.render_digest_email(CONTENT, unsubscribe_url="u", first=first,
                                             account=account)
            assert "The monthly Trust Index email from AgentAvow" not in html
            assert html.count("relied-upon ones and newly Certified tools") == (1 if first else 0)
            assert ">Turn off this email</a> (no sign-in)</p>" in html or (
                account and ">Turn off this email</a> (no sign-in) &middot; " in html)
            assert ("Email settings</a>" in html) is account


def test_tips_say_the_plugin_checks_automatically():
    tips = " ".join(md.PLUGIN_TIPS)
    assert "only that server, is allowed" not in tips
    assert "With our plugins, your agents check automatically." in tips
