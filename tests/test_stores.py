"""Stores send their whole catalog (``/api/v1/stores``): store keys, sync auth, dedupe,
per-store daily caps, the feed's SSRF guard and size cap, the coverage math, and the
store lane's place in the catalog-growth queue."""
from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import httpx
import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

import src.api.directory_lookup_router as dl
import src.stores as svc
from src.api.scan_catalog_router import CatalogRow
from src.catalog_growth.state import interleave_sources, merge_pending
from src.config import settings
from src.database import get_db
from src.main import app
from src.models import Store, StoreCatalogEntry

ROWS = [
    CatalogRow(surface="github", name="Acme/Widget", full_name="Acme/Widget",
               trust_score=91, decision="safe", decision_reason="ok"),
    CatalogRow(surface="npm", name="left-pad-x", trust_score=58, decision="review",
               decision_reason="2 medium findings."),
]
NOW = datetime(2026, 12, 15, 12, 0, tzinfo=timezone.utc)


@pytest.fixture(autouse=True)
def _rows():
    dl.invalidate_index()
    boom = AsyncMock(side_effect=AssertionError("a sync must never scan inline"))
    with patch("src.api.scan_catalog_router.browse_listed_rows",
               new=AsyncMock(return_value=ROWS)), \
            patch("src.scanner.scan.scan_package", new=boom), \
            patch("src.api.public_scan_router.public_scan", new=boom):
        yield
    dl.invalidate_index()


@pytest.fixture
def caps(monkeypatch):
    def set_caps(per_day: int = 200, max_items: int = 10_000, per_account: int = 5):
        monkeypatch.setattr(settings, "store_catalog_queue_per_day", per_day)
        monkeypatch.setattr(settings, "store_catalog_max_items", max_items)
        monkeypatch.setattr(settings, "store_max_per_account", per_account)
    set_caps()
    return set_caps


@pytest_asyncio.fixture
async def client(db):
    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac
    app.dependency_overrides.clear()


async def _token(client: AsyncClient, name: str) -> str:
    email = f"{name}-{uuid.uuid4().hex[:8]}@example.com"
    await client.post("/api/v1/auth/register", json={
        "email": email, "password": "Str0ngP@ss", "display_name": name})
    r = await client.post("/api/v1/auth/login",
                          json={"email": email, "password": "Str0ngP@ss"})
    return r.json()["access_token"]


def _bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


async def _store(client: AsyncClient, token: str, name: str = "Tool Shelf") -> dict:
    r = await client.post("/api/v1/stores", headers=_bearer(token),
                          json={"name": name, "website": "https://shelf.example.com"})
    assert r.status_code == 201, r.text
    return r.json()


def _sync(client: AsyncClient, store: dict, body: dict, key: str | None = None, **params):
    return client.post(f"/api/v1/stores/{store['id']}/catalog", json=body,
                       params=params, headers={"X-Store-Key": key or store["store_key"]})


# --- store key ------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_create_needs_sign_in_and_keeps_only_the_hash(client, db, caps):
    r = await client.post("/api/v1/stores",
                          json={"name": "x", "website": "https://x.example.com"})
    assert r.status_code == 401
    token = await _token(client, "storeowner")
    s = await _store(client, token)
    assert s["store_key"].startswith(svc.KEY_PREFIX)
    row = await db.get(Store, uuid.UUID(s["id"]))
    assert row.key_hash == hashlib.sha256(s["store_key"].encode()).hexdigest()
    assert s["store_key"] not in (row.key_hash, row.name, row.website)
    listed = (await client.get("/api/v1/stores", headers=_bearer(token))).json()
    assert [x["id"] for x in listed["stores"]] == [s["id"]]
    assert "store_key" not in listed["stores"][0]


@pytest.mark.asyncio
async def test_create_refuses_a_non_https_website_and_caps_stores(client, caps):
    caps(per_account=1)
    token = await _token(client, "capowner")
    r = await client.post("/api/v1/stores", headers=_bearer(token),
                          json={"name": "x", "website": "http://x.example.com"})
    assert r.status_code == 422
    await _store(client, token)
    r = await client.post("/api/v1/stores", headers=_bearer(token),
                          json={"name": "y", "website": "https://y.example.com"})
    assert r.status_code == 409


@pytest.mark.asyncio
async def test_sync_needs_this_stores_key(client, caps):
    a = await _store(client, await _token(client, "owna"), "A")
    b = await _store(client, await _token(client, "ownb"), "B")
    body = {"ids": ["acme/widget"]}
    r = await client.post(f"/api/v1/stores/{a['id']}/catalog", json=body)
    assert r.status_code == 401
    assert (await _sync(client, a, body, key="as_store_wrong")).status_code == 401
    assert (await _sync(client, a, body, key=b["store_key"])).status_code == 401
    r = await client.post(f"/api/v1/stores/{uuid.uuid4()}/catalog", json=body,
                          headers={"X-Store-Key": a["store_key"]})
    assert r.status_code == 401
    assert (await _sync(client, a, body)).status_code == 200


@pytest.mark.asyncio
async def test_rotate_key_retires_the_old_one(client, caps):
    token = await _token(client, "rotator")
    s = await _store(client, token)
    r = await client.post(f"/api/v1/stores/{s['id']}/rotate-key", headers=_bearer(token))
    assert r.status_code == 200
    new = r.json()["store_key"]
    assert new != s["store_key"]
    assert (await _sync(client, s, {"ids": ["acme/widget"]})).status_code == 401
    assert (await _sync(client, s, {"ids": ["acme/widget"]}, key=new)).status_code == 200
    other = await _token(client, "notowner")
    r = await client.post(f"/api/v1/stores/{s['id']}/rotate-key", headers=_bearer(other))
    assert r.status_code == 404


# --- sync: dedupe, statuses, caps ------------------------------------------------------

@pytest.mark.asyncio
async def test_sync_dedupes_and_reports_coverage_at_once(client, db, caps):
    s = await _store(client, await _token(client, "deduper"))
    ids = ["Acme/Widget", "https://github.com/acme/widget", "github:ACME/widget",
           "npm/left-pad-x", "npm:left-pad-x", "pypi/brand-new-thing", "not a tool", "",
           "not a tool"]
    r = await _sync(client, s, {"ids": ids})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["received"] == len(ids)
    assert body["unique"] == 4
    assert body["counts"] == {"total": 4, "checked": 2, "queued": 1, "waiting": 0,
                              "unsupported": 1}
    by_id = {i["id"]: i for i in body["items"]}
    assert by_id["Acme/Widget"]["status"] == "checked"
    assert by_id["Acme/Widget"]["report_url"].endswith("/check/Acme/Widget")
    assert by_id["pypi/brand-new-thing"]["status"] == "queued"
    assert by_id["pypi/brand-new-thing"]["coordinate"] == "pypi:brand-new-thing"
    assert by_id["not a tool"]["status"] == "unsupported"
    # A second sync of the same ids adds nothing.
    r = await _sync(client, s, {"ids": ids})
    assert r.json()["counts"]["total"] == 4
    n = len((await db.execute(select(StoreCatalogEntry).where(
        StoreCatalogEntry.store_id == uuid.UUID(s["id"])))).scalars().all())
    assert n == 4


@pytest.mark.asyncio
async def test_daily_cap_queues_a_share_and_the_rest_waits(client, caps):
    caps(per_day=2)
    s = await _store(client, await _token(client, "capper"))
    ids = [f"npm/unchecked-{i}" for i in range(5)]
    body = (await _sync(client, s, {"ids": ids})).json()
    assert body["counts"]["queued"] == 2 and body["counts"]["waiting"] == 3
    assert [i["status"] for i in body["items"]] == ["queued"] * 2 + ["waiting"] * 3
    # Same day, more ids: the cap is per day, not per sync.
    body = (await _sync(client, s, {"ids": ids + ["npm/unchecked-9"]})).json()
    assert body["counts"]["queued"] == 2 and body["counts"]["waiting"] == 4


def _entry(status: str, queued_at: datetime | None = None) -> StoreCatalogEntry:
    e = StoreCatalogEntry(match_key=uuid.uuid4().hex, raw_id="x", kind="npm",
                          scan_surface="npm")
    if status == "unsupported":
        e.kind = None
    elif status == "checked":
        e.checked_at = NOW
    elif status == "queued":
        e.queued_at = queued_at or NOW
    return e


def test_promote_resets_at_the_utc_day():
    yesterday = NOW - timedelta(days=1)
    entries = [_entry("queued", yesterday), _entry("queued", yesterday)] + [
        _entry("waiting") for _ in range(3)]
    assert svc.promote(entries, yesterday, 2) == 0   # yesterday's cap already used
    assert svc.promote(entries, NOW, 2) == 2
    assert svc.promote(entries, NOW, 2) == 0
    assert svc.counts(entries)["waiting"] == 1


@pytest.mark.asyncio
async def test_catalog_size_cap_and_replace(client, caps):
    caps(max_items=3)
    s = await _store(client, await _token(client, "sizer"))
    r = await _sync(client, s, {"ids": [f"npm/p{i}" for i in range(4)]})
    assert r.status_code == 413
    assert (await _sync(client, s, {"ids": ["npm/p0", "npm/p1", "npm/p2"]})).status_code == 200
    # Adding a 4th without replace overflows; with replace the old ones drop.
    assert (await _sync(client, s, {"ids": ["npm/p3"]})).status_code == 413
    r = await _sync(client, s, {"ids": ["npm/p3"], "replace": True})
    assert r.status_code == 200
    assert r.json()["removed"] == 3 and r.json()["counts"]["total"] == 1


@pytest.mark.asyncio
async def test_sync_pages_its_items(client, caps):
    s = await _store(client, await _token(client, "pager"))
    ids = [f"npm/pg-{i}" for i in range(7)]
    body = (await _sync(client, s, {"ids": ids}, page=2, page_size=3)).json()
    assert [i["id"] for i in body["items"]] == ids[3:6]
    r = await client.get(f"/api/v1/stores/{s['id']}/catalog",
                         params={"status": "queued", "page_size": 2},
                         headers={"X-Store-Key": s["store_key"]})
    assert r.status_code == 200
    assert len(r.json()["items"]) == 2 and r.json()["counts"]["total"] == 7


# --- feeds: SSRF guard, size cap ------------------------------------------------------

@pytest.mark.asyncio
@pytest.mark.parametrize("url", [
    "http://feed.example.com/catalog.json", "https://127.0.0.1/feed",
    "https://localhost/feed", "https://10.0.0.5/feed", "https://[::1]/feed",
    "https://169.254.169.254/latest/meta-data", "https://user:pw@feed.example.com/x",
    "file:///etc/passwd",
])
async def test_feed_url_is_ssrf_guarded(client, caps, url):
    s = await _store(client, await _token(client, "ssrf"))
    r = await _sync(client, s, {"feed_url": url})
    assert r.status_code == 400, r.text
    assert "feed_url refused" in r.json()["detail"]


@pytest.mark.asyncio
async def test_ids_or_feed_not_both(client, caps):
    s = await _store(client, await _token(client, "both"))
    r = await _sync(client, s, {"ids": ["npm/x"], "feed_url": "https://f.example.com/"})
    assert r.status_code == 422
    assert (await _sync(client, s, {})).status_code == 422


@pytest.mark.asyncio
async def test_feed_sync_is_the_whole_catalog_and_is_saved(client, db, caps):
    s = await _store(client, await _token(client, "feeder"))
    await _sync(client, s, {"ids": ["npm/old-one"]})
    with patch("src.stores.fetch_feed", new=AsyncMock(return_value=["acme/widget",
                                                                     "npm/new-one"])):
        r = await _sync(client, s, {"feed_url": "https://feed.example.com/c.json"})
    assert r.status_code == 200, r.text
    assert r.json()["removed"] == 1 and r.json()["counts"]["total"] == 2
    row = await db.get(Store, uuid.UUID(s["id"]))
    assert row.feed_url == "https://feed.example.com/c.json"


def _client(handler) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


@pytest.fixture
def public_feed_host(monkeypatch):
    """Let feed.example.com through without DNS; every other host meets the guard."""
    real = svc.check_feed_url

    def check(url: str) -> str:
        return url if url.startswith("https://feed.example.com/") else real(url)
    monkeypatch.setattr(svc, "check_feed_url", check)


@pytest.mark.asyncio
async def test_fetch_feed_reads_json_and_text(public_feed_host):
    st = SimpleNamespace(store_feed_max_bytes=10_000, store_feed_timeout_seconds=5)

    def handler(req):
        if req.url.path == "/a.json":
            return httpx.Response(200, json={"ids": ["npm/a", {"id": "npm/b"}, 3]})
        return httpx.Response(200, text="# tools\nnpm/c\n\n  pypi/d  \n",
                              headers={"content-type": "text/plain"})
    async with _client(handler) as c:
        assert await svc.fetch_feed("https://feed.example.com/a.json", settings=st,
                                    client=c) == ["npm/a", "npm/b"]
        assert await svc.fetch_feed("https://feed.example.com/b.txt", settings=st,
                                    client=c) == ["npm/c", "pypi/d"]


@pytest.mark.asyncio
async def test_fetch_feed_caps_size_and_rechecks_redirects(public_feed_host):
    st = SimpleNamespace(store_feed_max_bytes=100, store_feed_timeout_seconds=5)

    def handler(req):
        if req.url.path == "/big":
            return httpx.Response(200, text="npm/x\n" * 100)
        if req.url.path == "/hop":
            return httpx.Response(302, headers={"location": "https://127.0.0.1/admin"})
        return httpx.Response(404)
    async with _client(handler) as c:
        with pytest.raises(svc.FeedError, match="larger than 100 bytes"):
            await svc.fetch_feed("https://feed.example.com/big", settings=st, client=c)
        with pytest.raises(svc.FeedError, match="internal"):
            await svc.fetch_feed("https://feed.example.com/hop", settings=st, client=c)
        with pytest.raises(svc.FeedError, match="HTTP 404"):
            await svc.fetch_feed("https://feed.example.com/none", settings=st, client=c)


# --- coverage --------------------------------------------------------------------------

def _cov_settings(mode: str = "on", per_day: int = 2):
    return SimpleNamespace(store_catalog_queue_per_day=per_day, catalog_discovery="off",
                           catalog_refresh=mode)


def test_coverage_math():
    entries = ([_entry("checked") for _ in range(4)] + [_entry("queued") for _ in range(2)]
               + [_entry("waiting") for _ in range(3)] + [_entry("unsupported")])
    cov = svc.coverage(entries, now=NOW, settings=_cov_settings(), last_sync_at=NOW)
    assert cov["counts"] == {"total": 10, "checked": 4, "queued": 2, "waiting": 3,
                             "unsupported": 1}
    assert cov["supported"] == 9
    assert cov["percent_covered"] == 44.4          # 4 of the 9 we can check
    assert cov["remaining"] == 5
    assert cov["eta_days"] == 1 + 2                 # queued today, then 3 waiting at 2/day
    assert cov["eta_at"] == NOW + timedelta(days=3)
    paused = svc.coverage(entries, now=NOW, settings=_cov_settings("off"), last_sync_at=None)
    assert paused["eta_days"] is None and "paused" in paused["eta_note"]
    done = svc.coverage([_entry("checked")], now=NOW, settings=_cov_settings(),
                        last_sync_at=None)
    assert done["percent_covered"] == 100.0 and done["eta_days"] == 0
    assert svc.coverage([_entry("unsupported")], now=NOW, settings=_cov_settings(),
                        last_sync_at=None)["percent_covered"] is None


@pytest.mark.asyncio
async def test_coverage_route_auth(client, caps):
    token = await _token(client, "covowner")
    s = await _store(client, token)
    await _sync(client, s, {"ids": ["acme/widget", "npm/unknown-z"]})
    url = f"/api/v1/stores/{s['id']}/coverage"
    by_key = await client.get(url, headers={"X-Store-Key": s["store_key"]})
    assert by_key.status_code == 200
    body = by_key.json()
    assert body["percent_covered"] == 50.0 and body["counts"]["queued"] == 1
    assert body["last_sync_at"] is not None
    assert (await client.get(url, headers=_bearer(token))).json() == body
    assert (await client.get(url)).status_code == 401
    other = await _token(client, "covother")
    assert (await client.get(url, headers=_bearer(other))).status_code == 404
    assert (await client.get(url, headers={"X-Store-Key": "nope"})).status_code == 401


# --- the store lane of the scan queue ---------------------------------------------------

def test_store_lane_runs_after_every_catalog_item_and_stores_take_turns():
    new = [{"key": f"/n{i}", "priority": 2, "source": "npm", "adoption": 5}
           for i in range(2)]
    changed = [{"key": "/c", "priority": 1, "source": "npm"}]
    big = [{"key": f"/a{i}", "priority": svc.PRIORITY_STORE, "source": "store",
            "lane": "store:a"} for i in range(3)]
    small = [{"key": "/b0", "priority": svc.PRIORITY_STORE, "source": "store",
              "lane": "store:b"}]
    q = merge_pending([], big + small + new + changed)
    keys = [i["key"] for i in q]
    assert keys[:3] == ["/c", "/n0", "/n1"]
    assert keys[3:] == ["/a0", "/b0", "/a1", "/a2"]  # store b does not wait behind a
    # A store item never displaces a higher-priority entry for the same page.
    dup = merge_pending(new, [{"key": "/n0", "priority": svc.PRIORITY_STORE,
                               "lane": "store:a"}])
    assert next(i for i in dup if i["key"] == "/n0")["priority"] == 2
    assert interleave_sources([]) == []


@pytest.mark.asyncio
async def test_lane_items_queue_only_unchecked_and_respect_failures(client, db, caps):
    caps(per_day=3)
    s = await _store(client, await _token(client, "laner"))
    await _sync(client, s, {"ids": ["npm/listed-already", "npm/to-scan", "npm/failed-one",
                                    "pypi/later-1", "not a tool"]})

    class Index:
        def has(self, key, *, surface=None, name=""):
            return key == "/check/pkg/npm/listed-already"

    items = await svc.lane_items(
        db, Index(), failed={"/check/pkg/npm/failed-one": "2026-12-15T00:00:00+00:00"},
        retry_after_iso="2026-11-15T00:00:00+00:00", now=datetime.now(timezone.utc),
        settings=settings)
    assert [i["key"] for i in items] == ["/check/pkg/npm/to-scan"]
    item = items[0]
    assert item["priority"] == svc.PRIORITY_STORE and item["lane"] == f"store:{s['id']}"
    assert (item["surface"], item["owner"], item["repo"]) == ("npm", "npm", "to-scan")
    cov = (await client.get(f"/api/v1/stores/{s['id']}/coverage",
                            headers={"X-Store-Key": s["store_key"]})).json()
    # listed-already is now checked. It still used one of today's 3 slots, so
    # pypi/later-1 keeps waiting for tomorrow.
    assert cov["counts"]["checked"] == 1
    assert cov["counts"]["queued"] == 2 and cov["counts"]["waiting"] == 1
