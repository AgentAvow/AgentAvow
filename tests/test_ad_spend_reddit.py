"""Reddit ad spend: the scheduler's Reddit Ads API pull (src/jobs/reddit_ads_spend.py)
and the dashboard's "last synced" readout. No network: Reddit is an httpx.MockTransport
serving responses shaped like the v3 OpenAPI spec's examples."""
from __future__ import annotations

import json
import logging
import uuid
from datetime import datetime, timedelta, timezone
from decimal import Decimal

import httpx
import pytest
from sqlalchemy import select

import src.jobs.reddit_ads_spend as job
from src.api.ad_spend_router import last_synced
from src.audit import log_action
from src.config import settings
from src.models import AdSpend, AuditLog

NOW = datetime(2026, 12, 10, 14, 37, tzinfo=timezone.utc)
ACCOUNT = "a2_testaccount"
REFRESH = "refresh-" + "r" * 30
ACCESS = "access-" + "a" * 30
SUFFIX = uuid.uuid4().hex[:6]
CAMPAIGN = f"2026-12-reddit-test-{SUFFIX}"

# GET /ad_accounts/{id}/campaigns
CAMPAIGNS = {"data": [
    {"id": "111", "name": CAMPAIGN},
    {"id": "222", "name": f"2026-12-reddit-chatgpt-{SUFFIX}"},
], "pagination": {"next_url": None}}
# GET /ad_accounts/{id}/ads, page 1 and 2 (paging is followed via next_url).
ADS_1 = {"data": [
    # Tag from the link's query string.
    {"id": "9001", "name": "R1 creative v2", "campaign_id": "111",
     "click_url": f"https://agentavow.com/r?utm_source=reddit&utm_campaign={CAMPAIGN}"
                  "&utm_content=r1-fake-servers"},
    # Tag from click_url_query_parameters; the {{AD_ID}} macro is ignored.
    {"id": "9002", "name": "automatic", "campaign_id": "111",
     "click_url": "https://agentavow.com/r",
     "click_url_query_parameters": [{"name": "utm_content", "value": "r2-automatic"},
                                    {"name": "utm_medium", "value": "{{AD_ID}}"}]},
], "pagination": {"next_url": "https://ads-api.reddit.com/api/v3/ad_accounts/"
                              f"{ACCOUNT}/ads?page.token=abc%3D"}}
ADS_2 = {"data": [
    # No utm tags on the link: the ad name is the tag, the campaign name the campaign.
    {"id": "9003", "name": "c1-chatgpt", "campaign_id": "222",
     "click_url": "https://agentavow.com/chatgpt"},
], "pagination": {"next_url": None}}
# POST /ad_accounts/{id}/reports, breakdowns AD_ID + CAMPAIGN_ID + DATE. Spend is
# micro-currency.
REPORT = {"data": {"metrics": [
    {"ad_id": "9001", "campaign_id": "111", "date": "2026-12-08",
     "spend": 12_345_678, "impressions": 4000, "clicks": 31},
    {"ad_id": "9002", "campaign_id": "111", "date": "2026-12-08",
     "spend": 5_000_000, "impressions": 1500, "clicks": 9},
    {"ad_id": "9003", "campaign_id": "222", "date": "2026-12-09",
     "spend": 2_005_000, "impressions": 800, "clicks": 4},
    {"ad_id": "9003", "campaign_id": "222", "date": None, "spend": 1, "impressions": 1},
], "metrics_updated_at": "2026-12-10T13:50:54.167000+00:00"},
    "pagination": {"next_url": None}}


class FakeReddit:
    """Records the requests; answers like Reddit."""

    def __init__(self, report=REPORT, token_status=200, new_refresh=None, refused=()):
        self.report = report
        self.token_status = token_status
        self.new_refresh = new_refresh
        self.refused = set(refused)  # refresh tokens Reddit answers 401 to
        self.calls: list[httpx.Request] = []
        self.refresh_tokens_seen: list[str] = []

    def __call__(self, req: httpx.Request) -> httpx.Response:
        self.calls.append(req)
        path = req.url.path
        if req.url.host == "www.reddit.com" and path == "/api/v1/access_token":
            from urllib.parse import parse_qs

            sent = parse_qs(req.content.decode())["refresh_token"][0]
            self.refresh_tokens_seen.append(sent)
            if sent in self.refused:
                return httpx.Response(401, json={"message": "Unauthorized"})
            if self.token_status != 200:
                return httpx.Response(self.token_status, json={"message": "Unauthorized"})
            body = {"access_token": ACCESS, "token_type": "bearer", "expires_in": 86400,
                    "scope": "adsread"}
            if self.new_refresh:
                body["refresh_token"] = self.new_refresh
            return httpx.Response(200, json=body)
        assert req.headers["Authorization"] == f"Bearer {ACCESS}"
        base = f"/api/v3/ad_accounts/{ACCOUNT}"
        if path == f"{base}/reports":
            return httpx.Response(200, json=self.report)
        if path == f"{base}/campaigns":
            return httpx.Response(200, json=CAMPAIGNS)
        if path == f"{base}/ads":
            return httpx.Response(200, json=ADS_2 if "page.token" in str(req.url) else ADS_1)
        return httpx.Response(404, json={})


@pytest.fixture
def reddit_on(monkeypatch):
    monkeypatch.setattr(settings, "reddit_ads_client_id", "cid")
    monkeypatch.setattr(settings, "reddit_ads_client_secret", "csecret")
    monkeypatch.setattr(settings, "reddit_ads_refresh_token", REFRESH)
    monkeypatch.setattr(settings, "reddit_ads_account_id", ACCOUNT)
    fake = FakeRedis()
    import src.redis_client

    monkeypatch.setattr(src.redis_client, "get_redis", lambda: fake)
    return fake


class FakeRedis:
    def __init__(self):
        self.data: dict[str, str] = {}

    async def get(self, key):
        return self.data.get(key)

    async def set(self, key, value):
        self.data[key] = value

    async def delete(self, key):
        self.data.pop(key, None)


async def _rows(db) -> list[AdSpend]:
    return list((await db.execute(
        select(AdSpend).where(AdSpend.utm_campaign.like(f"%{SUFFIX}"))
        .order_by(AdSpend.day, AdSpend.utm_content)
        .execution_options(populate_existing=True))).scalars().all())


# --- pure parts ---------------------------------------------------------------------


@pytest.mark.parametrize("micros, usd", [
    (12_345_678, Decimal("12.35")),   # rounds half up to the cent
    (5_000_000, Decimal("5.00")),
    (2_005_000, Decimal("2.01")),
    (4_999, Decimal("0.00")),
    (5_000, Decimal("0.01")),
    ("7000000", Decimal("7.00")),
    (None, Decimal("0")),
    (0, Decimal("0.00")),
])
def test_micros_to_usd(micros, usd):
    assert job.micros_to_usd(micros) == usd


@pytest.mark.parametrize("bad", [-1, "abc", True, float("nan")])
def test_micros_to_usd_rejects_bad_values(bad):
    with pytest.raises(ValueError):
        job.micros_to_usd(bad)


def test_report_window_is_hour_aligned_utc_last_7_days():
    assert job.report_window(NOW) == ("2026-12-03T00:00:00Z", "2026-12-10T14:00:00Z")


def test_report_rows_map_tags_and_sum_in_micros():
    ads = {a["id"]: a for a in ADS_1["data"] + ADS_2["data"]}
    camps = {c["id"]: c for c in CAMPAIGNS["data"]}
    # Two rows for the same day and ad sum before the one rounding.
    metrics = REPORT["data"]["metrics"] + [
        {"ad_id": "9003", "campaign_id": "222", "date": "2026-12-09", "spend": 2_005_000,
         "impressions": 1, "clicks": "2"}]
    rows, skipped = job.report_rows(metrics, ads, camps)
    assert skipped == 1  # the row with no date
    by_tag = {r["utm_content"]: r for r in rows}
    assert set(by_tag) == {"r1-fake-servers", "r2-automatic", "c1-chatgpt"}
    assert by_tag["r1-fake-servers"]["spend_usd"] == Decimal("12.35")
    assert by_tag["c1-chatgpt"]["spend_usd"] == Decimal("4.01")
    assert by_tag["c1-chatgpt"]["impressions"] == 801 and by_tag["c1-chatgpt"]["clicks"] == 6
    assert by_tag["c1-chatgpt"]["utm_campaign"] == f"2026-12-reddit-chatgpt-{SUFFIX}"
    assert all(r["utm_source"] == "reddit" and r["source"] == "reddit_ads" for r in rows)


def test_unknown_ad_falls_back_to_ids():
    rows, skipped = job.report_rows(
        [{"ad_id": "77", "campaign_id": "88", "date": "2026-12-01", "spend": 1_000_000}],
        {}, {})
    assert skipped == 0
    assert rows[0]["utm_campaign"] == "88" and rows[0]["utm_content"] == "77"


def test_configured_needs_all_four(monkeypatch, reddit_on):
    assert job.configured()
    monkeypatch.setattr(settings, "reddit_ads_refresh_token", "")
    assert not job.configured()


# --- the sync -----------------------------------------------------------------------


@pytest.mark.asyncio
async def test_no_op_when_unset(db, monkeypatch):
    for f in ("reddit_ads_client_id", "reddit_ads_client_secret",
              "reddit_ads_refresh_token", "reddit_ads_account_id"):
        monkeypatch.setattr(settings, f, "")
    fake = FakeReddit()
    out = await job.run_reddit_ads_sync(db, transport=httpx.MockTransport(fake), now=NOW)
    assert out == {"status": "not_configured"}
    assert fake.calls == []
    assert await _rows(db) == []


@pytest.mark.asyncio
async def test_sync_saves_rows_and_rerun_replaces(db, reddit_on, caplog):
    fake = FakeReddit()
    caplog.set_level(logging.DEBUG)
    out = await job.run_reddit_ads_sync(db, transport=httpx.MockTransport(fake), now=NOW)
    assert out["status"] == "ok" and out["imported"] == 3 and out["skipped"] == 1

    # The token request: Basic auth, refresh grant, a User-Agent.
    tok = fake.calls[0]
    assert tok.headers["Authorization"].startswith("Basic ")
    assert "grant_type=refresh_token" in tok.content.decode()
    assert tok.headers["User-Agent"] == job.USER_AGENT
    # The report request body, as the v3 spec describes it.
    rep = next(c for c in fake.calls if c.url.path.endswith("/reports"))
    assert json.loads(rep.content) == {"data": {
        "starts_at": "2026-12-03T00:00:00Z", "ends_at": "2026-12-10T14:00:00Z",
        "fields": ["SPEND", "IMPRESSIONS", "CLICKS"],
        "breakdowns": ["AD_ID", "CAMPAIGN_ID", "DATE"]}}
    # Ads paging followed next_url.
    assert sum(c.url.path.endswith("/ads") for c in fake.calls) == 2

    rows = await _rows(db)
    assert [(str(r.day), r.utm_content, r.spend_usd) for r in rows] == [
        ("2026-12-08", "r1-fake-servers", Decimal("12.35")),
        ("2026-12-08", "r2-automatic", Decimal("5.00")),
        ("2026-12-09", "c1-chatgpt", Decimal("2.01")),
    ]
    assert all(r.source == "reddit_ads" and r.utm_source == "reddit" for r in rows)

    # Reddit revises a day; the next run replaces, never adds.
    revised = json.loads(json.dumps(REPORT))
    revised["data"]["metrics"][0]["spend"] = 13_000_000
    fake2 = FakeReddit(report=revised)
    await job.run_reddit_ads_sync(db, transport=httpx.MockTransport(fake2), now=NOW)
    rows = await _rows(db)
    assert len(rows) == 3
    assert rows[0].spend_usd == Decimal("13.00")

    audit = (await db.execute(select(AuditLog).where(
        AuditLog.action == job.SYNC_ACTION))).scalars().all()
    assert len(audit) == 2 and all(a.details["ok"] for a in audit)
    everything = str([a.details for a in audit]) + caplog.text
    for secret in (REFRESH, ACCESS, "csecret"):
        assert secret not in everything


@pytest.mark.asyncio
async def test_rotated_refresh_token_is_kept_under_a_hash_of_the_settings_token(
    db, reddit_on,
):
    rotated = "rotated-" + "z" * 30
    fake = FakeReddit(new_refresh=rotated)
    await job.run_reddit_ads_sync(db, transport=httpx.MockTransport(fake), now=NOW)
    key = job.rotated_token_key(REFRESH)
    assert reddit_on.data == {key: rotated}
    assert REFRESH not in key and key.startswith(job.ROTATED_TOKEN_KEY + ":")
    # The next run uses the rotated one.
    fake2 = FakeReddit()
    await job.run_reddit_ads_sync(db, transport=httpx.MockTransport(fake2), now=NOW)
    assert fake2.refresh_tokens_seen == [rotated]


@pytest.mark.asyncio
async def test_new_settings_token_starts_clean(db, reddit_on, monkeypatch):
    reddit_on.data[job.rotated_token_key(REFRESH)] = "old-rotated"
    monkeypatch.setattr(settings, "reddit_ads_refresh_token", "brand-new-" + "n" * 30)
    fake = FakeReddit()
    out = await job.run_reddit_ads_sync(db, transport=httpx.MockTransport(fake), now=NOW)
    assert out["status"] == "ok"
    assert fake.refresh_tokens_seen == ["brand-new-" + "n" * 30]


@pytest.mark.asyncio
async def test_refused_stored_token_is_dropped_and_settings_token_used(db, reddit_on):
    key = job.rotated_token_key(REFRESH)
    reddit_on.data[key] = "dead-rotated"
    fake = FakeReddit(refused={"dead-rotated"})
    out = await job.run_reddit_ads_sync(db, transport=httpx.MockTransport(fake), now=NOW)
    assert out["status"] == "ok" and out["imported"] == 3
    assert fake.refresh_tokens_seen == ["dead-rotated", REFRESH]
    assert key not in reddit_on.data


@pytest.mark.asyncio
async def test_settings_token_refused_is_not_retried(db, reddit_on):
    fake = FakeReddit(refused={REFRESH})
    out = await job.run_reddit_ads_sync(db, transport=httpx.MockTransport(fake), now=NOW)
    assert out["status"] == "failed"
    assert fake.refresh_tokens_seen == [REFRESH]


@pytest.mark.asyncio
async def test_each_run_replaces_its_window_and_hand_entered_reddit_days(db, reddit_on):
    from datetime import date

    def add(day, campaign, content, source, utm_source="reddit", spend="9.00"):
        db.add(AdSpend(id=uuid.uuid4(), day=date.fromisoformat(day), utm_campaign=campaign,
                       utm_content=content, utm_source=utm_source,
                       spend_usd=Decimal(spend), source=source))

    other = f"2026-12-reddit-safe-{SUFFIX}"
    add("2026-12-07", CAMPAIGN, "r3-verify", "reddit_ads")     # ad gone: stale, in window
    add("2026-11-20", CAMPAIGN, "r3-verify", "reddit_ads")     # before the window: kept
    add("2026-12-08", CAMPAIGN, "r1-fake-servers", "manual")  # API reports this day: replaced
    add("2026-12-08", CAMPAIGN, "", "csv", utm_source="Reddit")  # same, campaign-level CSV
    add("2026-12-08", other, "p1-safe", "manual")             # campaign the API didn't report
    add("2026-12-09", CAMPAIGN, "r1-fake-servers", "manual")  # day the API didn't report
    await db.flush()

    out = await job.run_reddit_ads_sync(
        db, transport=httpx.MockTransport(FakeReddit()), now=NOW)
    assert out["replaced_stale"] == 1 and out["replaced_by_hand"] == 2
    got = {(str(r.day), r.utm_campaign, r.utm_content, r.source) for r in await _rows(db)}
    assert got == {
        ("2026-11-20", CAMPAIGN, "r3-verify", "reddit_ads"),
        ("2026-12-08", CAMPAIGN, "r1-fake-servers", "reddit_ads"),
        ("2026-12-08", CAMPAIGN, "r2-automatic", "reddit_ads"),
        ("2026-12-09", f"2026-12-reddit-chatgpt-{SUFFIX}", "c1-chatgpt", "reddit_ads"),
        ("2026-12-08", other, "p1-safe", "manual"),
        ("2026-12-09", CAMPAIGN, "r1-fake-servers", "manual"),
    }


@pytest.mark.asyncio
async def test_failed_sync_deletes_nothing(db, reddit_on):
    from datetime import date

    db.add(AdSpend(id=uuid.uuid4(), day=date(2026, 12, 8), utm_campaign=CAMPAIGN,
                   utm_content="r1-fake-servers", utm_source="reddit",
                   spend_usd=Decimal("9.00"), source="manual"))
    await db.flush()
    fake = FakeReddit(token_status=500)
    out = await job.run_reddit_ads_sync(db, transport=httpx.MockTransport(fake), now=NOW)
    assert out["status"] == "failed"
    assert len(await _rows(db)) == 1


@pytest.mark.asyncio
async def test_token_failure_is_logged_not_raised(db, reddit_on, caplog):
    fake = FakeReddit(token_status=401)
    out = await job.run_reddit_ads_sync(db, transport=httpx.MockTransport(fake), now=NOW)
    assert out["status"] == "failed" and "401" in out["error"]
    assert await _rows(db) == []
    (entry,) = (await db.execute(select(AuditLog).where(
        AuditLog.action == job.SYNC_ACTION))).scalars().all()
    assert entry.details["ok"] is False
    assert REFRESH not in caplog.text and "csecret" not in caplog.text


@pytest.mark.asyncio
async def test_network_error_is_logged_not_raised(db, reddit_on):
    def boom(req):
        raise httpx.ConnectError("no route", request=req)

    out = await job.run_reddit_ads_sync(db, transport=httpx.MockTransport(boom), now=NOW)
    assert out == {"status": "failed", "error": "ConnectError", "credentials_from": "env"}


@pytest.mark.asyncio
async def test_next_url_off_host_is_refused(db, reddit_on):
    evil = json.loads(json.dumps(REPORT))
    evil["pagination"]["next_url"] = "https://attacker.example/steal"
    fake = FakeReddit(report=evil)
    out = await job.run_reddit_ads_sync(db, transport=httpx.MockTransport(fake), now=NOW)
    assert out["status"] == "failed"
    assert all(c.url.host != "attacker.example" for c in fake.calls)


@pytest.mark.asyncio
async def test_bad_account_id_never_reaches_reddit(db, reddit_on, monkeypatch):
    monkeypatch.setattr(settings, "reddit_ads_account_id", "../me")
    fake = FakeReddit()
    out = await job.run_reddit_ads_sync(db, transport=httpx.MockTransport(fake), now=NOW)
    assert out["status"] == "failed" and fake.calls == []


def test_scheduler_runs_the_job_and_commits_only_when_it_ran():
    """Job 2c: run_reddit_ads_sync answers not_configured (no network) when neither the
    dashboard connection nor the env settings exist, and the scheduler commits only
    when it ran."""
    import inspect

    import src.jobs.scheduler as sched

    text = inspect.getsource(sched._scheduler_loop)
    run = text.index("out = await run_reddit_ads_sync(session)")
    gate = text.index('if out.get("status") != "not_configured":', run)
    assert gate < text.index("await session.commit()", gate)


# --- last synced --------------------------------------------------------------------


@pytest.mark.asyncio
async def test_last_synced_per_channel(db):
    assert await last_synced(db) == {"google": None, "reddit": None}
    await log_action(db, action="admin.ad_spend.ingest", resource_type="ad_spend",
                     details={"channel": "google", "ok": True, "source": "google_ads",
                              "rows": 6, "imported": 6})
    await log_action(db, action=job.SYNC_ACTION, resource_type="ad_spend",
                     details={"channel": "reddit", "ok": False, "error": "HTTP 401"})
    out = await last_synced(db)
    assert out["google"]["label"] == "Google Ads Script" and out["google"]["rows"] == 6
    assert out["google"]["failed_at"] is None
    assert out["reddit"]["at"] is None and out["reddit"]["failed_at"]

    # A success, then a newer failure: shows both.
    entry = await log_action(db, action=job.SYNC_ACTION, resource_type="ad_spend",
                             details={"channel": "reddit", "ok": True, "source": "reddit_ads",
                                      "rows": 3, "imported": 3})
    entry.created_at = datetime.now(timezone.utc) - timedelta(hours=1)
    fail = await log_action(db, action=job.SYNC_ACTION, resource_type="ad_spend",
                            details={"channel": "reddit", "ok": False, "error": "x"})
    fail.created_at = datetime.now(timezone.utc)
    await db.flush()
    out = await last_synced(db)
    assert out["reddit"]["label"] == "Reddit Ads API" and out["reddit"]["rows"] == 3
    assert out["reddit"]["failed_at"] is not None


# --- the one-time refresh token helper -----------------------------------------------


def _helper():
    import importlib.util
    from pathlib import Path

    path = Path(__file__).resolve().parent.parent / "scripts/ads/reddit_get_refresh_token.py"
    spec = importlib.util.spec_from_file_location("reddit_get_refresh_token", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_helper_consent_url_is_permanent_read_only():
    from urllib.parse import parse_qs, urlsplit

    url = _helper().consent_url("cid", "http://localhost:8765/callback", "st8")
    parts = urlsplit(url)
    assert parts.netloc == "www.reddit.com" and parts.path == "/api/v1/authorize"
    q = {k: v[0] for k, v in parse_qs(parts.query).items()}
    assert q == {"client_id": "cid", "response_type": "code", "state": "st8",
                 "redirect_uri": "http://localhost:8765/callback",
                 "duration": "permanent", "scope": "adsread"}


def test_helper_checks_state_and_strips_fragment_marker():
    h = _helper()
    assert h.code_from_redirect(
        "http://localhost:8765/callback?state=st8&code=abc123", "st8") == "abc123"
    with pytest.raises(SystemExit):
        h.code_from_redirect("http://localhost:8765/callback?state=other&code=abc", "st8")
    with pytest.raises(SystemExit):
        h.code_from_redirect("http://localhost:8765/callback?state=st8&error=access_denied",
                             "st8")


def test_helper_token_post_follows_no_redirect():
    import urllib.request

    h = _helper()
    req = urllib.request.Request(h.TOKEN_URL, data=b"x", method="POST")
    assert h._NoRedirect().redirect_request(req, None, 302, "Found", {},
                                            "https://elsewhere.example/") is None
