"""Reddit "New ad" on /admin-dashboard (src/api/reddit_ads_create_router.py): image
checks, the destination URL allowlist, duplicate an ad group and create an ad (both
PAUSED), Launch, admin-session only, audit entries with inputs and the image hash (not
the bytes), and no token in any answer or log. Reddit is the fake from
tests/test_reddit_ads_controls.py (an httpx.MockTransport); no network."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import logging
import re

import pytest
from fastapi import HTTPException
from PIL import Image
from sqlalchemy import select

import src.api.reddit_ads_create_router as create_mod
import src.redis_client
from src.config import settings
from src.models import AuditLog
from tests import test_reddit_ads_controls as controls
from tests.test_reddit_ads_controls import (
    ACCOUNT,
    BASE,
    NEVER_SHOWN,
    FakeRedis,
    M,
    _api_key,
    _audits,
    _auth,
    _connect,
    _person,
)

# The controls module's fixtures: the fake Reddit Ads API and the app client.
fake = controls.fake
client = controls.client
# The real security Redis (db 15 in tests), for the Idempotency-Key test; the controls
# fixture swaps in a fake that lacks what the middleware needs.
_REAL_SECURITY_REDIS = src.redis_client.get_security_redis

GOOD_URL = "https://agentavow.com/check?utm_source=reddit&utm_campaign=r1&lead=safe"


def _image(fmt: str = "PNG", size: tuple[int, int] = (1200, 628)) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", size, (10, 120, 110)).save(buf, format=fmt)
    return buf.getvalue()


@pytest.fixture
def redis(fake, monkeypatch):
    """One Redis for the whole test (the controls fixture hands out a new one per
    call), so a held image survives between requests."""
    shared = FakeRedis()
    monkeypatch.setattr(src.redis_client, "get_redis", lambda: shared)
    monkeypatch.setattr(settings, "base_url", "https://agentavow.com")
    monkeypatch.setattr(create_mod, "POLL_INTERVAL_SECONDS", 0)
    return shared


async def _created_here(db, admin, ad_id: str) -> None:
    """An ``ad_created`` audit entry, as the dashboard writes when it creates an ad."""
    db.add(AuditLog(entity_id=admin.id, action="admin.reddit_ads.ad_created",
                    resource_type="reddit_ads", details={"id": ad_id}))
    await db.flush()


async def _upload(client, who, data: bytes, ctype: str = "image/png"):
    return await client.post(f"{BASE}/images", content=data,
                             headers={**_auth(who), "Content-Type": ctype})


def _ad_body(image_id: str, **over) -> dict:
    return {"ad_group_id": "g_one", "image_id": image_id,
            "headline": "Is this MCP server safe to connect?",
            "call_to_action": "Learn More", "destination_url": GOOD_URL, **over}


# --- validation (no Reddit) -----------------------------------------------------------


@pytest.mark.parametrize("url", [
    "https://agentavow.com/",
    "https://agentavow.com",
    "https://agentavow.com/check",
    "https://agentavow.com/tools/x?utm_source=reddit&utm_medium=paid",
    "https://agentavow.com/?lead=dnc",
    "https://agentavow.com/a/b-c_d.e~f?utm_content=img-1&lead=safe",
])
def test_destination_url_allowed(url):
    out = create_mod.validate_destination_url(url)
    assert out.startswith("https://agentavow.com/")


@pytest.mark.parametrize("url", [
    "http://agentavow.com/",
    "https://evil.com/",
    "https://agentavow.com.evil.com/",
    "https://www.agentavow.com/",
    "https://user@agentavow.com/",
    "https://agentavow.com:8443/",
    "https://agentavow.com/?ref=x",
    "https://agentavow.com/?lead=other",
    "https://agentavow.com/?utm_source=a&utm_source=b",
    "https://agentavow.com/?utm_source=a%20b",
    "https://agentavow.com/?utm_source=<script>",
    "https://agentavow.com/?next=https://evil.com",
    "https://agentavow.com//evil.com/",
    "https://agentavow.com/a/../b",
    "https://agentavow.com/#frag",
    "https://agentavow.com/ path",
    "https://agentavow.com\\@evil.com/",
    "javascript:alert(1)",
    "//agentavow.com/",
    "https://agentavow.com/?utm_source",
    "https://agentavow.com/?utm_source=a;b",
    "",
    "https://agentavow.com/" + "a" * 600,
])
def test_destination_url_refused(url):
    with pytest.raises(HTTPException) as exc:
        create_mod.validate_destination_url(url)
    assert exc.value.status_code == 422


def test_image_checks():
    meta, clean = create_mod.inspect_image(_image(), "image/png")
    assert (meta["width"], meta["height"]) == (1200, 628)
    assert len(meta["sha256"]) == 64 and "data" not in meta
    assert meta["sha256"] == hashlib.sha256(clean).hexdigest()
    assert meta["bytes"] == len(clean)
    assert create_mod.inspect_image(_image("JPEG", (1080, 1080)), "image/jpeg")[0]["width"] \
        == 1080
    for data, ctype, code in (
        (_image(size=(1000, 1000)), "image/png", 422),       # wrong dimensions
        (_image("JPEG"), "image/png", 422),                  # JPEG sent as PNG
        (_image(), "image/gif", 415),                        # type not allowed
        (b"\x89PNG\r\n\x1a\n" + b"junk" * 50, "image/png", 422),  # not readable
        (b"", "image/png", 422),
        (b"\x89PNG\r\n\x1a\n" + b"0" * create_mod.MAX_IMAGE_BYTES, "image/png", 413),
    ):
        with pytest.raises(HTTPException) as exc:
            create_mod.inspect_image(data, ctype)
        assert exc.value.status_code == code


def test_headline_and_cta_checks():
    assert create_mod.validate_headline("  Hi  ") == "Hi"
    for bad in ("", "   ", "a" * 301, "two\nlines"):
        with pytest.raises(HTTPException):
            create_mod.validate_headline(bad)
    assert create_mod.validate_headline("a" * 300)
    assert create_mod.validate_cta("Sign Up") == "Sign Up"
    with pytest.raises(HTTPException):
        create_mod.validate_cta("Click here")


# --- admin session only ---------------------------------------------------------------


def _routes(image_id: str = "x" * 32) -> list[tuple[str, str, dict | None]]:
    return [("GET", f"{BASE}/new-ad", None),
            ("POST", f"{BASE}/ad-groups/g_a/duplicate",
             {"name": "copy", "daily_budget_usd": 10}),
            ("POST", f"{BASE}/ads", _ad_body(image_id)),
            ("POST", f"{BASE}/ads/ad_1/launch", None)]


@pytest.mark.asyncio
async def test_admin_session_only(client, db, fake, redis):
    await _connect(db)
    user = await _person(db)
    viewer = await _person(db, viewer=True)
    admin = await _person(db, admin=True)
    key = await _api_key(db, admin, org=False)
    for method, path, body in _routes():
        assert (await client.request(method, path, json=body)).status_code == 401
        for headers in (_auth(user), _auth(viewer), {"X-API-Key": key},
                        {"X-API-Key": key, **_auth(admin)}):
            r = await client.request(method, path, json=body, headers=headers)
            assert r.status_code == 403, (method, path, r.text)
    for headers in ({}, _auth(user), {"X-API-Key": key}):
        r = await client.post(f"{BASE}/images", content=_image(),
                              headers={**headers, "Content-Type": "image/png"})
        assert r.status_code in (401, 403)
    assert fake.calls == [] and redis.data == {}


# --- upload ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_upload_holds_the_image_briefly(client, db, fake, redis):
    admin = await _person(db, admin=True)
    data = _image()
    r = await _upload(client, admin, data)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["width"] == 1200 and body["height"] == 628
    assert body["expires_in_seconds"] == 30 * 60
    held = json.loads(redis.data[create_mod._IMAGE_KEY + body["image_id"]])
    kept = base64.b64decode(held["data"])
    # The re-encoded bytes are what is kept and hashed.
    assert hashlib.sha256(kept).hexdigest() == body["sha256"] and body["bytes"] == len(kept)
    # Not reachable from outside without a media token.
    r = await client.get(f"/api/v1/reddit-ad-media/{body['image_id']}")
    assert r.status_code == 404
    for data, ctype, code in ((_image(size=(800, 800)), "image/png", 422),
                              (_image(), "text/plain", 415),
                              (b"\x89PNG\r\n\x1a\n" + b"0" * (3 * 1024 * 1024),
                               "image/png", 413)):
        r = await _upload(client, admin, data, ctype)
        assert r.status_code == code, r.text
    assert fake.calls == []


# --- duplicate an ad group ------------------------------------------------------------


@pytest.mark.asyncio
async def test_duplicate_ad_group_is_paused_and_audited(client, db, fake, redis):
    await _connect(db)
    fake.ad_groups["g_one"].update(
        bid_strategy="MANUAL_BIDDING", bid_type="CPC", bid_value=2 * M,
        targeting={"placement": "FEED", "communities": ["mcp"]},
        schedule=[{"day": 1, "start_hour": 9, "end_hour": 17}],
        start_time="2020-01-01T00:00:00Z", effective_status="ACTIVE")
    admin = await _person(db, admin=True)
    r = await client.post(f"{BASE}/ad-groups/g_one/duplicate", headers=_auth(admin),
                          json={"name": "  copy of only ", "daily_budget_usd": 12.5})
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["configured_status"] == "PAUSED" and out["name"] == "copy of only"
    path, sent = fake.posted[-1]
    assert path == f"/api/v3/ad_accounts/{ACCOUNT}/ad_groups"
    assert sent["configured_status"] == "PAUSED" and sent["campaign_id"] == "c_one"
    assert sent["targeting"] == {"placement": "FEED", "communities": ["mcp"]}
    assert sent["schedule"] and sent["bid_type"] == "CPC" and sent["bid_value"] == 2 * M
    assert sent["goal_type"] == "DAILY_SPEND" and sent["goal_value"] == 12_500_000
    assert "start_time" not in sent and "id" not in sent  # past start dropped
    assert "effective_status" not in sent and "ad_account_id" not in sent
    [entry] = await _audits(db, "ad_group_duplicated")
    assert entry.entity_id == admin.id
    assert entry.details["source_ad_group_id"] == "g_one"
    assert entry.details["daily_budget_usd"] == 12.5 and entry.details["id"] == out["id"]


@pytest.mark.asyncio
async def test_duplicate_ad_group_bounds(client, db, fake, redis):
    await _connect(db)
    admin = await _person(db, admin=True)
    url = f"{BASE}/ad-groups/g_a/duplicate"
    for body in ({"name": "copy", "daily_budget_usd": 4.99},
                 {"name": "copy", "daily_budget_usd": 201},
                 {"name": "copy"},                            # budget missing
                 {"name": "x", "daily_budget_usd": 10},       # name too short
                 # g_a $15 + g_c $150 already: $40 more goes past $200 a day.
                 {"name": "copy", "daily_budget_usd": 40}):
        r = await client.post(url, headers=_auth(admin), json=body)
        assert r.status_code == 422, (body, r.text)
    assert fake.posted == []
    assert len(await _audits(db, "ad_group_duplicate_refused")) == 5
    r = await client.post(url, headers=_auth(admin),
                          json={"name": "copy", "daily_budget_usd": 35})
    assert r.status_code == 200, r.text


@pytest.mark.asyncio
async def test_duplicate_in_a_budget_optimized_campaign(client, db, fake, redis):
    await _connect(db)
    fake.ad_groups["g_cbo"] = {
        "id": "g_cbo", "name": "cbo group", "campaign_id": "c_cbo",
        "ad_account_id": ACCOUNT, "configured_status": "ACTIVE",
        "goal_type": "DAILY_SPEND", "goal_value": None,
        "is_campaign_budget_optimization": True, "bid_strategy": "MAXIMIZE_VOLUME",
        "bid_type": "CPC"}
    admin = await _person(db, admin=True)
    url = f"{BASE}/ad-groups/g_cbo/duplicate"
    r = await client.post(url, headers=_auth(admin),
                          json={"name": "copy", "daily_budget_usd": 10})
    assert r.status_code == 422
    r = await client.post(url, headers=_auth(admin), json={"name": "copy"})
    assert r.status_code == 200, r.text
    assert fake.posted[-1][1]["goal_value"] is None


@pytest.mark.asyncio
async def test_other_accounts_ad_group_is_off_limits(client, db, fake, redis):
    await _connect(db)
    fake.ad_groups["g_x"] = {"id": "g_x", "campaign_id": "c_other",
                             "ad_account_id": "a2_someoneelse",
                             "configured_status": "ACTIVE"}
    admin = await _person(db, admin=True)
    r = await client.post(f"{BASE}/ad-groups/g_x/duplicate", headers=_auth(admin),
                          json={"name": "copy", "daily_budget_usd": 10})
    assert r.status_code == 404 and fake.posted == []


# --- create an ad ---------------------------------------------------------------------


@pytest.mark.asyncio
async def test_create_ad_is_paused_and_audited_with_a_hash(client, db, fake, redis,
                                                         caplog):
    caplog.set_level(logging.DEBUG)
    await _connect(db)
    admin = await _person(db, admin=True)
    data = _image("JPEG", (1080, 1080))
    up = (await _upload(client, admin, data, "image/jpeg")).json()
    seen: dict = {}

    def on_post_job(body):
        # While Reddit makes the post, the one-off media URL serves the held image.
        media = body["creative"]["image"]["media"]
        token = media["url"].rsplit("/", 1)[1]
        seen["url"] = media["url"]
        seen["image_id"] = redis.data.get(create_mod._MEDIA_KEY + token)
        seen["creative"] = body["creative"]

    fake.on_post_job = on_post_job
    r = await client.post(f"{BASE}/ads", headers=_auth(admin), json=_ad_body(
        up["image_id"], destination_url="https://agentavow.com/check?lead=dnc"))
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["configured_status"] == "PAUSED" and out["post_id"].startswith("t3_")
    assert seen["url"].startswith("https://agentavow.com/api/v1/reddit-ad-media/")
    assert seen["image_id"] == up["image_id"]
    assert seen["creative"]["destination"] == {
        "type": "URL", "url": "https://agentavow.com/check?lead=dnc",
        "call_to_action": "Learn More"}
    assert seen["creative"]["headline"] == "Is this MCP server safe to connect?"
    ad = fake.ads[out["id"]]
    assert ad["configured_status"] == "PAUSED" and ad["ad_group_id"] == "g_one"
    assert ad["click_url"] == "https://agentavow.com/check?lead=dnc"
    # The media URL and the held image are gone once the ad exists.
    assert not any(k.startswith(("ag:reddit_ads:media:", "ag:reddit_ads:image:"))
                   for k in redis.data)
    r = await client.get(seen["url"].replace("https://agentavow.com", ""))
    assert r.status_code == 404
    [entry] = await _audits(db, "ad_created")
    d = entry.details
    assert d["image"]["sha256"] == up["sha256"] and d["image"]["bytes"] == up["bytes"]
    assert d["destination_url"] == "https://agentavow.com/check?lead=dnc"
    assert d["configured_status"] == "PAUSED" and d["headline"]
    dumped = json.dumps(d)
    assert base64.b64encode(data).decode()[:40] not in dumped
    for value in NEVER_SHOWN:
        assert value not in r.text and value not in dumped and value not in caplog.text


@pytest.mark.asyncio
async def test_media_route_serves_only_during_the_fetch(client, db, fake, redis):
    admin = await _person(db, admin=True)
    data = _image()
    up = (await _upload(client, admin, data)).json()
    token = "t" * 43
    redis.data[create_mod._MEDIA_KEY + token] = up["image_id"]
    r = await client.get(f"/api/v1/reddit-ad-media/{token}")
    held = json.loads(redis.data[create_mod._IMAGE_KEY + up["image_id"]])
    assert r.status_code == 200 and r.content == base64.b64decode(held["data"])
    assert hashlib.sha256(r.content).hexdigest() == up["sha256"]
    assert r.headers["content-type"] == "image/png"
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["content-security-policy"] == "default-src 'none'; sandbox"
    assert r.headers["x-content-type-options"] == "nosniff"
    del redis.data[create_mod._MEDIA_KEY + token]
    assert (await client.get(f"/api/v1/reddit-ad-media/{token}")).status_code == 404
    assert (await client.get("/api/v1/reddit-ad-media/short")).status_code == 422


@pytest.mark.asyncio
async def test_create_ad_refuses_bad_input_without_calling_reddit(client, db, fake, redis):
    await _connect(db)
    admin = await _person(db, admin=True)
    other = await _person(db, admin=True)
    image_id = (await _upload(client, admin, _image())).json()["image_id"]
    cases = [
        _ad_body(image_id, destination_url="https://example.com/"),
        _ad_body(image_id, destination_url="https://agentavow.com/?ref=reddit"),
        _ad_body(image_id, destination_url="https://agentavow.com/?lead=maybe"),
        _ad_body(image_id, headline="a" * 301),
        _ad_body(image_id, call_to_action="Click Here"),
        _ad_body("y" * 32),  # no such image
    ]
    fake.calls.clear()
    for body in cases:
        r = await client.post(f"{BASE}/ads", headers=_auth(admin), json=body)
        assert r.status_code in (404, 422), (body, r.text)
    # Another admin can't use this admin's held image.
    r = await client.post(f"{BASE}/ads", headers=_auth(other), json=_ad_body(image_id))
    assert r.status_code == 404
    assert fake.calls == [] and fake.posted == []
    refused = await _audits(db, "ad_create_refused")
    assert len(refused) == len(cases) + 1
    assert any(e.details.get("destination_url") == "https://example.com/" for e in refused)


@pytest.mark.asyncio
async def test_create_ad_when_reddit_cannot_make_the_post(client, db, fake, redis):
    await _connect(db)
    admin = await _person(db, admin=True)
    image_id = (await _upload(client, admin, _image())).json()["image_id"]
    fake.job_statuses = ["CLIENT_ERROR"]
    r = await client.post(f"{BASE}/ads", headers=_auth(admin), json=_ad_body(image_id))
    assert r.status_code == 422
    # No ad was created; the image is kept for another try, the media URL is gone.
    assert set(fake.ads) == {"ad_1"}
    assert create_mod._IMAGE_KEY + image_id in redis.data
    assert not any(k.startswith(create_mod._MEDIA_KEY) for k in redis.data)
    assert len(await _audits(db, "ad_create_refused")) == 1


@pytest.mark.asyncio
async def test_create_ad_needs_https_base_url(client, db, fake, redis, monkeypatch):
    await _connect(db)
    monkeypatch.setattr(settings, "base_url", "http://localhost:5173")
    admin = await _person(db, admin=True)
    image_id = (await _upload(client, admin, _image())).json()["image_id"]
    r = await client.post(f"{BASE}/ads", headers=_auth(admin), json=_ad_body(image_id))
    assert r.status_code == 409 and "BASE_URL" in r.json()["detail"]
    assert not [p for p, _ in fake.posted if "structured_posts" in p]


# --- launch ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_launch_sets_ad_and_paused_group_active(client, db, fake, redis):
    await _connect(db)
    fake.ad_groups["g_one"]["configured_status"] = "PAUSED"
    admin = await _person(db, admin=True)
    await _created_here(db, admin, "ad_1")
    r = await client.post(f"{BASE}/ads/ad_1/launch", headers=_auth(admin))
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["changed"] and out["ad_group_activated"]
    assert out["campaign_status"] == "PAUSED"  # c_one stays paused; the UI says so
    assert fake.ads["ad_1"]["configured_status"] == "ACTIVE"
    assert fake.ad_groups["g_one"]["configured_status"] == "ACTIVE"
    assert fake.campaigns["c_one"]["configured_status"] == "PAUSED"
    [entry] = await _audits(db, "ad_launched")
    assert entry.details["before"] == {"configured_status": "PAUSED"}
    assert entry.details["ad_group_activated"] is True
    assert entry.details["ad_group_daily_budget_usd"] == 10.0
    # An ad that is already live is refused.
    fake.calls.clear()
    r = await client.post(f"{BASE}/ads/ad_1/launch", headers=_auth(admin))
    assert r.status_code == 409 and "already live" in r.json()["detail"]
    assert fake.patches() == []


@pytest.mark.asyncio
async def test_launch_refusals(client, db, fake, redis):
    await _connect(db)
    fake.ads["ad_old"] = {"id": "ad_old", "ad_group_id": "g_one", "campaign_id": "c_one",
                          "ad_account_id": ACCOUNT, "configured_status": "ARCHIVED"}
    fake.ads["ad_x"] = {"id": "ad_x", "ad_account_id": "a2_someoneelse",
                        "configured_status": "PAUSED"}
    admin = await _person(db, admin=True)
    for ad_id in ("ad_old", "ad_x", "nope"):
        await _created_here(db, admin, ad_id)
    assert (await client.post(f"{BASE}/ads/ad_old/launch",
                              headers=_auth(admin))).status_code == 409
    assert (await client.post(f"{BASE}/ads/ad_x/launch",
                              headers=_auth(admin))).status_code == 404
    assert (await client.post(f"{BASE}/ads/nope/launch",
                              headers=_auth(admin))).status_code == 404
    assert fake.patches() == []
    assert len(await _audits(db, "ad_launch_refused")) == 3


@pytest.mark.asyncio
async def test_read_only_connection_cannot_create(client, db, fake, redis):
    await _connect(db, scope=None)
    fake.refresh_scope = "adsread"
    admin = await _person(db, admin=True)
    await _created_here(db, admin, "ad_1")
    image_id = (await _upload(client, admin, _image())).json()["image_id"]
    for method, path, body in _routes(image_id)[1:]:
        r = await client.request(method, path, json=body, headers=_auth(admin))
        assert r.status_code == 409 and "Reconnect" in r.json()["detail"], path
    assert fake.posted == [] and fake.patches() == []


# --- listing and tokens ---------------------------------------------------------------


@pytest.mark.asyncio
async def test_options_and_listing_show_ads(client, db, fake, redis):
    await _connect(db)
    admin = await _person(db, admin=True)
    opts = (await client.get(f"{BASE}/new-ad", headers=_auth(admin))).json()
    assert opts["profiles"] == [{"id": "t2_ctlprofile", "name": "agentavow"}]
    assert "Learn More" in opts["calls_to_action"] and opts["headline_max"] == 300
    assert opts["image_sizes"] == ["1200x628", "1080x1080"]
    listed = (await client.get(f"{BASE}/campaigns", headers=_auth(admin))).json()
    one = next(c for c in listed["campaigns"] if c["id"] == "c_one")
    assert one["ad_groups"][0]["ads"] == [{
        "id": "ad_1", "name": "first ad", "configured_status": "PAUSED",
        "effective_status": "PAUSED", "created_here": False, "can_launch": False}]
    # Only ads this dashboard created can be launched from it.
    await _created_here(db, admin, "ad_1")
    listed = (await client.get(f"{BASE}/campaigns", headers=_auth(admin))).json()
    one = next(c for c in listed["campaigns"] if c["id"] == "c_one")
    assert one["ad_groups"][0]["ads"][0]["can_launch"] is True


@pytest.mark.asyncio
async def test_no_token_in_any_answer_or_log(client, db, fake, redis, caplog):
    caplog.set_level(logging.DEBUG)
    await _connect(db)
    admin = await _person(db, admin=True)
    image_id = (await _upload(client, admin, _image())).json()["image_id"]
    texts = []
    for method, path, body in _routes(image_id):
        texts.append((await client.request(method, path, json=body,
                                           headers=_auth(admin))).text)
    fake.post_status = 500
    fake.patch_status = 500
    image_id = (await _upload(client, admin, _image())).json()["image_id"]
    for method, path, body in _routes(image_id)[1:]:
        texts.append((await client.request(method, path, json=body,
                                           headers=_auth(admin))).text)
    entries = (await db.execute(select(AuditLog).where(
        AuditLog.action.like("admin.reddit_ads.%")))).scalars().all()
    texts.extend(json.dumps(e.details) for e in entries)
    for value in NEVER_SHOWN:
        for t in texts:
            assert value not in t
        assert value not in caplog.text


# --- security review follow-ups -------------------------------------------------------


@pytest.mark.asyncio
async def test_launch_only_for_ads_created_here(client, db, fake, redis):
    await _connect(db)
    admin = await _person(db, admin=True)
    r = await client.post(f"{BASE}/ads/ad_1/launch", headers=_auth(admin))
    assert r.status_code == 409 and "created on this dashboard" in r.json()["detail"]
    assert fake.calls == [] and fake.patches() == []
    assert len(await _audits(db, "ad_launch_refused")) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("group_change", [
    {"goal_value": 250 * M},                                   # over the $200 max
    {"goal_type": "LIFETIME_SPEND"},                           # can't be checked
    {"goal_value": "not-a-number"},                            # unreadable
    {"goal_value": None},                                      # missing
])
async def test_launch_refuses_a_paused_group_it_cannot_clear(client, db, fake, redis,
                                                             group_change):
    await _connect(db)
    fake.ad_groups["g_one"].update(configured_status="PAUSED", **group_change)
    admin = await _person(db, admin=True)
    await _created_here(db, admin, "ad_1")
    r = await client.post(f"{BASE}/ads/ad_1/launch", headers=_auth(admin))
    assert r.status_code == 409, r.text
    assert fake.patches() == []
    assert fake.ads["ad_1"]["configured_status"] == "PAUSED"


@pytest.mark.asyncio
async def test_launch_counts_the_campaigns_other_ad_groups(client, db, fake, redis):
    """g_a ($15) is paused; with g_c ($150, sent as a string) and a third $40 group
    the campaign would run $205 a day: refused. At $35 it is $200: allowed."""
    await _connect(db)
    fake.ad_groups["g_a"]["configured_status"] = "PAUSED"
    fake.ad_groups["g_c"]["goal_value"] = str(150 * M)
    fake.ad_groups["g_d"] = {"id": "g_d", "campaign_id": "c_many",
                             "ad_account_id": ACCOUNT, "configured_status": "ACTIVE",
                             "goal_type": "DAILY_SPEND", "goal_value": 40 * M}
    fake.ads["ad_2"] = {"id": "ad_2", "name": "two", "ad_group_id": "g_a",
                        "campaign_id": "c_many", "ad_account_id": ACCOUNT,
                        "configured_status": "PAUSED"}
    admin = await _person(db, admin=True)
    await _created_here(db, admin, "ad_2")
    r = await client.post(f"{BASE}/ads/ad_2/launch", headers=_auth(admin))
    assert r.status_code == 422 and "$205.00" in r.json()["detail"]
    assert fake.patches() == []
    fake.ad_groups["g_d"]["goal_value"] = 35 * M
    r = await client.post(f"{BASE}/ads/ad_2/launch", headers=_auth(admin))
    assert r.status_code == 200, r.text
    assert fake.ad_groups["g_a"]["configured_status"] == "ACTIVE"


@pytest.mark.asyncio
async def test_launch_in_a_budget_optimized_campaign_checks_the_campaign(client, db,
                                                                         fake, redis):
    await _connect(db)
    fake.ad_groups["g_cbo"] = {"id": "g_cbo", "campaign_id": "c_cbo",
                               "ad_account_id": ACCOUNT, "configured_status": "PAUSED",
                               "goal_type": "DAILY_SPEND", "goal_value": None,
                               "is_campaign_budget_optimization": True}
    fake.ads["ad_3"] = {"id": "ad_3", "name": "three", "ad_group_id": "g_cbo",
                        "campaign_id": "c_cbo", "ad_account_id": ACCOUNT,
                        "configured_status": "PAUSED"}
    fake.campaigns["c_cbo"]["goal_value"] = 300 * M
    admin = await _person(db, admin=True)
    await _created_here(db, admin, "ad_3")
    r = await client.post(f"{BASE}/ads/ad_3/launch", headers=_auth(admin))
    assert r.status_code == 409 and "$300.00" in r.json()["detail"]
    fake.campaigns["c_cbo"]["goal_value"] = 20 * M
    r = await client.post(f"{BASE}/ads/ad_3/launch", headers=_auth(admin))
    assert r.status_code == 200, r.text


@pytest.mark.asyncio
async def test_budget_total_reads_string_micros(client, db, fake, redis):
    """Reddit sends goal_value as a string: it still counts toward the daily max
    (#674 follow-up), for budget edits and duplicates alike."""
    await _connect(db)
    fake.ad_groups["g_c"]["goal_value"] = str(150 * M)
    admin = await _person(db, admin=True)
    r = await client.post(f"{BASE}/ad-groups/g_a/daily-budget", headers=_auth(admin),
                          json={"daily_budget_usd": 51})
    assert r.status_code == 422 and "$201.00" in r.json()["detail"]
    r = await client.post(f"{BASE}/ad-groups/g_a/duplicate", headers=_auth(admin),
                          json={"name": "copy", "daily_budget_usd": 40})
    assert r.status_code == 422
    fake.ad_groups["g_c"]["goal_value"] = "garbage"
    r = await client.post(f"{BASE}/ad-groups/g_a/daily-budget", headers=_auth(admin),
                          json={"daily_budget_usd": 10})
    assert r.status_code == 409 and fake.patches() == []


def _jpeg_with_metadata() -> bytes:
    img = Image.new("RGB", (1200, 628), (200, 10, 10))
    exif = Image.Exif()
    exif[0x010F] = "SecretCamera"   # Make
    exif[0x8825] = {2: (1.0, 2.0, 3.0)}  # GPS info
    buf = io.BytesIO()
    img.save(buf, format="JPEG", exif=exif.tobytes(), icc_profile=b"ICCPROFILE" * 10,
             comment=b"hidden comment")
    return buf.getvalue() + b"TRAILING-PAYLOAD"


def _png_with_text() -> bytes:
    from PIL import PngImagePlugin

    info = PngImagePlugin.PngInfo()
    info.add_text("Comment", "hidden text chunk")
    buf = io.BytesIO()
    Image.new("RGBA", (1080, 1080), (0, 0, 0, 0)).save(buf, format="PNG", pnginfo=info)
    return buf.getvalue()


def test_images_are_reencoded_without_metadata():
    meta, clean = create_mod.inspect_image(_jpeg_with_metadata(), "image/jpeg")
    for marker in (b"SecretCamera", b"hidden comment", b"TRAILING-PAYLOAD", b"Exif"):
        assert marker not in clean
    with Image.open(io.BytesIO(clean)) as img:
        assert img.format == "JPEG" and img.size == (1200, 628)
        assert img.info.get("icc_profile") == b"ICCPROFILE" * 10  # only ICC is kept
        assert not img.getexif()
    assert meta["sha256"] == hashlib.sha256(clean).hexdigest()
    meta, clean = create_mod.inspect_image(_png_with_text(), "image/png")
    assert b"hidden text chunk" not in clean and b"tEXt" not in clean
    with Image.open(io.BytesIO(clean)) as img:
        assert img.format == "PNG" and img.size == (1080, 1080)


@pytest.mark.asyncio
async def test_upload_serves_reencoded_bytes(client, db, fake, redis):
    admin = await _person(db, admin=True)
    up = (await _upload(client, admin, _jpeg_with_metadata(), "image/jpeg")).json()
    held = json.loads(redis.data[create_mod._IMAGE_KEY + up["image_id"]])
    kept = base64.b64decode(held["data"])
    assert b"SecretCamera" not in kept and b"TRAILING-PAYLOAD" not in kept
    token = "m" * 43
    redis.data[create_mod._MEDIA_KEY + token] = up["image_id"]
    r = await client.get(f"/api/v1/reddit-ad-media/{token}")
    assert r.content == kept and hashlib.sha256(r.content).hexdigest() == up["sha256"]


@pytest.mark.asyncio
async def test_hostile_images_answer_422_and_are_audited(client, db, fake, redis,
                                                         monkeypatch):
    admin = await _person(db, admin=True)
    good = _image()
    truncated = good[:60]  # a PNG header and IHDR, then nothing
    r = await _upload(client, admin, truncated)
    assert r.status_code == 422, r.text

    def boom(*_a, **_k):
        raise RuntimeError("pillow internals")

    monkeypatch.setattr(create_mod.Image, "open", boom)
    r = await _upload(client, admin, good)
    assert r.status_code == 422, r.text
    r = await _upload(client, admin, good, "text/plain")
    assert r.status_code == 415
    refused = await _audits(db, "image_upload_refused")
    assert len(refused) == 3
    assert {e.details["status_code"] for e in refused} == {422, 415}
    assert all("data" not in e.details for e in refused)


@pytest.mark.asyncio
@pytest.mark.parametrize("url", ["https://[agentavow.com/", "https://agentavow.com:99999/",
                                 "https://agentavow.com:abc/"])
async def test_unparseable_urls_answer_422_and_are_audited(client, db, fake, redis, url):
    with pytest.raises(HTTPException) as exc:
        create_mod.validate_destination_url(url)
    assert exc.value.status_code == 422
    await _connect(db)
    admin = await _person(db, admin=True)
    image_id = (await _upload(client, admin, _image())).json()["image_id"]
    r = await client.post(f"{BASE}/ads", headers=_auth(admin),
                          json=_ad_body(image_id, destination_url=url))
    assert r.status_code == 422, r.text
    [entry] = await _audits(db, "ad_create_refused")
    assert entry.details["destination_url"] == url


@pytest.mark.asyncio
async def test_create_is_capped_below_the_proxy_timeout(client, db, fake, redis,
                                                       monkeypatch):
    assert create_mod.CREATE_DEADLINE_SECONDS < 120  # nginx's proxy_read_timeout
    await _connect(db)
    monkeypatch.setattr(create_mod, "CREATE_DEADLINE_SECONDS", 0.2)
    monkeypatch.setattr(create_mod, "POLL_INTERVAL_SECONDS", 0.05)
    monkeypatch.setattr(create_mod, "POLL_TRIES", 1000)
    fake.job_statuses = ["PROCESSING"]
    admin = await _person(db, admin=True)
    image_id = (await _upload(client, admin, _image())).json()["image_id"]
    r = await client.post(f"{BASE}/ads", headers=_auth(admin), json=_ad_body(image_id))
    assert r.status_code == 504, r.text
    assert set(fake.ads) == {"ad_1"}
    assert create_mod._IMAGE_KEY + image_id in redis.data  # kept for a retry
    assert not any(k.startswith(create_mod._MEDIA_KEY) for k in redis.data)
    [entry] = await _audits(db, "ad_create_refused")
    assert entry.details["status_code"] == 504


@pytest.mark.asyncio
async def test_retry_with_the_same_key_creates_one_ad(client, db, fake, redis,
                                                     monkeypatch):
    monkeypatch.setattr(src.redis_client, "get_security_redis", _REAL_SECURITY_REDIS)
    await _connect(db)
    admin = await _person(db, admin=True)
    image_id = (await _upload(client, admin, _image())).json()["image_id"]
    headers = {**_auth(admin), "Idempotency-Key": f"newad-{image_id}"}
    first = await client.post(f"{BASE}/ads", headers=headers, json=_ad_body(image_id))
    assert first.status_code == 200, first.text
    second = await client.post(f"{BASE}/ads", headers=headers, json=_ad_body(image_id))
    assert second.status_code == 200 and second.json() == first.json()
    assert second.headers.get("idempotent-replayed") == "true"
    assert len([p for p, _ in fake.posted if p.endswith("/ads")]) == 1
    assert len(await _audits(db, "ad_created")) == 1


def test_nginx_gives_the_upload_and_create_routes_room():
    from pathlib import Path

    conf = (Path(__file__).resolve().parents[1] / "nginx/nginx.conf").read_text()
    for route, body_size, timeout in (("/api/v1/admin/reddit-ads/images", "4m", "60s"),
                                      ("/api/v1/admin/reddit-ads/ads", None, "120s")):
        blocks = re.findall(r"location = " + re.escape(route) + r" \{(.*?)\n        \}",
                            conf, re.S)
        assert len(blocks) == 2, route  # the agentgraph.co and agentavow.com servers
        for block in blocks:
            assert "limit_req zone=api burst=50 nodelay;" in block
            assert "proxy_pass $backend;" in block
            assert "proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;" in block
            assert "proxy_set_header X-Request-ID $request_id;" in block
            assert f"proxy_read_timeout {timeout};" in block
            if body_size:
                assert f"client_max_body_size {body_size};" in block
            else:
                assert "client_max_body_size" not in block
    # The create cap stays below this route's proxy timeout.
    assert create_mod.CREATE_DEADLINE_SECONDS < 120
