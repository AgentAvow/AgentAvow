"""Stores send their whole catalog (``/api/v1/stores``): who may create a store, store
keys, sync auth, dedupe and order, the per-store daily budget and the per-run lane cap,
the feed's SSRF guard, size and encoding limits, the coverage math, and the store
lane's place in the catalog-growth queue."""
from __future__ import annotations

import gzip
import hashlib
import threading
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import httpx
import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import event, select, update

import src.api.directory_lookup_router as dl
import src.stores as svc
from src.api.scan_catalog_router import CatalogRow
from src.catalog_growth.state import interleave_sources, merge_pending
from src.config import settings
from src.database import get_db
from src.main import app
from src.models import Entity, Store, StoreCatalogEntry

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
    """Store caps, with catalog growth on (refresh daily) unless a test says off."""
    def set_caps(per_day: int = 200, max_items: int = 10_000, per_account: int = 5,
                 lane_per_run: int = 50, growth: str = "on"):
        monkeypatch.setattr(settings, "store_catalog_queue_per_day", per_day)
        monkeypatch.setattr(settings, "store_catalog_max_items", max_items)
        monkeypatch.setattr(settings, "store_max_per_account", per_account)
        monkeypatch.setattr(settings, "store_lane_max_items_per_run", lane_per_run)
        monkeypatch.setattr(settings, "catalog_refresh", growth)
        monkeypatch.setattr(settings, "catalog_discovery", "off")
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


async def _token(client: AsyncClient, db, name: str, verified: bool = True) -> str:
    email = f"{name}-{uuid.uuid4().hex[:8]}@example.com"
    await client.post("/api/v1/auth/register", json={
        "email": email, "password": "Str0ngP@ss", "display_name": name})
    if verified:
        await db.execute(update(Entity).where(Entity.email == email)
                         .values(email_verified=True))
        await db.flush()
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


async def _new_store(client, db, name: str = "owner") -> dict:
    return await _store(client, await _token(client, db, name))


def _sync(client: AsyncClient, store: dict, body: dict, key: str | None = None, **params):
    return client.post(f"/api/v1/stores/{store['id']}/catalog", json=body,
                       params=params, headers={"X-Store-Key": key or store["store_key"]})


def _catalog(client, store: dict, **params):
    return client.get(f"/api/v1/stores/{store['id']}/catalog", params=params,
                      headers={"X-Store-Key": store["store_key"]})


class _Statements:
    """SQL sent on the test's connection, for checking the row locks."""

    def __init__(self, db) -> None:
        self.engine = db.bind.sync_engine
        self.sql: list[str] = []

    def __enter__(self):
        event.listen(self.engine, "before_cursor_execute", self._add)
        return self

    def __exit__(self, *exc):
        event.remove(self.engine, "before_cursor_execute", self._add)

    def _add(self, conn, cursor, statement, *args):
        self.sql.append(" ".join(statement.split()))

    def locked(self, table: str) -> bool:
        return any(s.startswith("SELECT") and f"FROM {table}" in s and "FOR UPDATE" in s
                   for s in self.sql)


# --- who may create a store, and the store key ----------------------------------------

@pytest.mark.asyncio
async def test_create_needs_a_verified_person_and_keeps_only_the_hash(client, db, caps):
    r = await client.post("/api/v1/stores",
                          json={"name": "x", "website": "https://x.example.com"})
    assert r.status_code == 401
    unverified = await _token(client, db, "unverified", verified=False)
    r = await client.post("/api/v1/stores", headers=_bearer(unverified),
                          json={"name": "x", "website": "https://x.example.com"})
    assert r.status_code == 403
    token = await _token(client, db, "storeowner")
    s = await _store(client, token)
    assert s["store_key"].startswith(svc.KEY_PREFIX)
    row = await db.get(Store, uuid.UUID(s["id"]))
    assert row.key_hash == hashlib.sha256(s["store_key"].encode()).hexdigest()
    assert s["store_key"] not in (row.key_hash, row.name, row.website)
    listed = (await client.get("/api/v1/stores", headers=_bearer(token))).json()
    assert [x["id"] for x in listed["stores"]] == [s["id"]]
    assert "store_key" not in listed["stores"][0]


@pytest.mark.asyncio
async def test_agents_and_api_keys_cannot_create_or_rotate(client, db, caps):
    r = await client.post("/api/v1/agents/register",
                          json={"display_name": "StoreBot", "capabilities": ["chat"]})
    assert r.status_code == 201, r.text
    agent_key = r.json()["api_key"]
    body = {"name": "x", "website": "https://x.example.com"}
    r = await client.post("/api/v1/stores", headers={"X-API-Key": agent_key}, json=body)
    assert r.status_code in (401, 403)
    # A person's own API key is refused too: create and rotate need the session.
    token = await _token(client, db, "keyholder")
    personal = (await client.post("/api/v1/account/api-keys", headers=_bearer(token),
                                  json={"label": "k"})).json()["key"]
    r = await client.post("/api/v1/stores", headers={"X-API-Key": personal}, json=body)
    assert r.status_code == 403
    s = await _store(client, token)
    r = await client.post(f"/api/v1/stores/{s['id']}/rotate-key",
                          headers={"X-API-Key": personal})
    assert r.status_code == 403


@pytest.mark.asyncio
async def test_create_refuses_a_non_https_website_and_caps_stores(client, db, caps):
    caps(per_account=1)
    token = await _token(client, db, "capowner")
    r = await client.post("/api/v1/stores", headers=_bearer(token),
                          json={"name": "x", "website": "http://x.example.com"})
    assert r.status_code == 422
    await _store(client, token)
    r = await client.post("/api/v1/stores", headers=_bearer(token),
                          json={"name": "y", "website": "https://y.example.com"})
    assert r.status_code == 409


@pytest.mark.asyncio
async def test_create_counts_under_the_account_lock(client, db, caps):
    token = await _token(client, db, "locker")
    with _Statements(db) as st:
        await _store(client, token)
    assert st.locked("entities")


@pytest.mark.asyncio
async def test_sync_needs_this_stores_key(client, db, caps):
    a = await _new_store(client, db, "owna")
    b = await _new_store(client, db, "ownb")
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
async def test_rotate_key_retires_the_old_one(client, db, caps):
    token = await _token(client, db, "rotator")
    s = await _store(client, token)
    r = await client.post(f"/api/v1/stores/{s['id']}/rotate-key", headers=_bearer(token))
    assert r.status_code == 200
    new = r.json()["store_key"]
    assert new != s["store_key"]
    assert (await _sync(client, s, {"ids": ["acme/widget"]})).status_code == 401
    assert (await _sync(client, s, {"ids": ["acme/widget"]}, key=new)).status_code == 200
    other = await _token(client, db, "notowner")
    r = await client.post(f"/api/v1/stores/{s['id']}/rotate-key", headers=_bearer(other))
    assert r.status_code == 404


def test_sync_route_documents_that_idempotency_key_is_ignored_for_store_keys():
    op = app.openapi()["paths"]["/api/v1/stores/{store_id}/catalog"]["post"]
    assert "Idempotency-Key is ignored" in op["description"]


# --- sync: dedupe, order, statuses, caps ------------------------------------------------

@pytest.mark.asyncio
async def test_sync_dedupes_and_reports_coverage_at_once(client, db, caps):
    s = await _new_store(client, db, "deduper")
    ids = ["Acme/Widget", "https://github.com/acme/widget", "github:ACME/widget",
           "npm/left-pad-x", "npm:left-pad-x", "pypi/brand-new-thing", "not a tool", "",
           "not a tool"]
    r = await _sync(client, s, {"ids": ids})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["received"] == len(ids)
    assert body["unique"] == 4
    assert body["counts"] == {"total": 4, "checked": 2, "queued": 1, "paused": 0,
                              "waiting": 0, "unsupported": 1}
    by_id = {i["id"]: i for i in body["items"]}
    assert by_id["Acme/Widget"]["status"] == "checked"
    assert by_id["Acme/Widget"]["report_url"].endswith("/check/Acme/Widget")
    assert by_id["pypi/brand-new-thing"]["status"] == "queued"
    assert by_id["pypi/brand-new-thing"]["coordinate"] == "pypi:brand-new-thing"
    assert by_id["not a tool"]["status"] == "unsupported"
    r = await _sync(client, s, {"ids": ids})
    assert r.json()["counts"]["total"] == 4
    n = len((await db.execute(select(StoreCatalogEntry).where(
        StoreCatalogEntry.store_id == uuid.UUID(s["id"])))).scalars().all())
    assert n == 4


@pytest.mark.asyncio
async def test_catalog_keeps_the_order_the_store_sent(client, db, caps):
    s = await _new_store(client, db, "orderer")
    await _sync(client, s, {"ids": ["npm/zeta", "npm/alpha", "npm/mid"]})
    await _sync(client, s, {"ids": ["npm/beta", "npm/alpha"]})
    items = (await _catalog(client, s)).json()["items"]
    assert [i["id"] for i in items] == ["npm/zeta", "npm/alpha", "npm/mid", "npm/beta"]


@pytest.mark.asyncio
async def test_queued_reads_paused_while_catalog_growth_is_off(client, db, caps):
    caps(growth="off")
    s = await _new_store(client, db, "pauser")
    body = (await _sync(client, s, {"ids": ["npm/p-1", "acme/widget"]})).json()
    assert body["counts"]["paused"] == 1 and body["counts"]["queued"] == 0
    assert {i["id"]: i["status"] for i in body["items"]}["npm/p-1"] == "paused"
    cov = (await client.get(f"/api/v1/stores/{s['id']}/coverage",
                            headers={"X-Store-Key": s["store_key"]})).json()
    assert cov["counts"]["paused"] == 1 and cov["eta_days"] is None
    assert "paused" in cov["eta_note"]


@pytest.mark.asyncio
async def test_daily_cap_queues_a_share_and_the_rest_waits(client, db, caps):
    caps(per_day=2)
    s = await _new_store(client, db, "capper")
    ids = [f"npm/unchecked-{i}" for i in range(5)]
    body = (await _sync(client, s, {"ids": ids})).json()
    assert body["counts"]["queued"] == 2 and body["counts"]["waiting"] == 3
    assert [i["status"] for i in body["items"]] == ["queued"] * 2 + ["waiting"] * 3
    body = (await _sync(client, s, {"ids": ids + ["npm/unchecked-9"]})).json()
    assert body["counts"]["queued"] == 2 and body["counts"]["waiting"] == 4


@pytest.mark.asyncio
async def test_a_replace_sync_does_not_free_the_days_budget(client, db, caps):
    caps(per_day=2)
    s = await _new_store(client, db, "replacer")
    await _sync(client, s, {"ids": ["npm/r-1", "npm/r-2"]})
    body = (await _sync(client, s, {"ids": ["npm/r-3", "npm/r-4"],
                                    "replace": True})).json()
    assert body["removed"] == 2
    assert body["counts"]["queued"] == 0 and body["counts"]["waiting"] == 2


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


def test_promote_budget_resets_at_the_utc_day():
    yesterday = NOW - timedelta(days=1)
    store = Store(queue_day=yesterday.date(), queue_day_count=2)
    entries = [_entry("waiting") for _ in range(3)]
    assert svc.promote(store, entries, yesterday, 2) == 0   # yesterday's budget is spent
    assert svc.promote(store, entries, NOW, 2) == 2
    assert (store.queue_day, store.queue_day_count) == (NOW.date(), 2)
    assert svc.promote(store, entries, NOW, 2) == 0
    assert svc.counts(entries)["waiting"] == 1


@pytest.mark.asyncio
async def test_catalog_size_cap_and_replace(client, db, caps):
    caps(max_items=3)
    s = await _new_store(client, db, "sizer")
    r = await _sync(client, s, {"ids": [f"npm/p{i}" for i in range(4)]})
    assert r.status_code == 413
    assert (await _sync(client, s, {"ids": ["npm/p0", "npm/p1", "npm/p2"]})).status_code == 200
    assert (await _sync(client, s, {"ids": ["npm/p3"]})).status_code == 413
    r = await _sync(client, s, {"ids": ["npm/p3"], "replace": True})
    assert r.status_code == 200
    assert r.json()["removed"] == 3 and r.json()["counts"]["total"] == 1


@pytest.mark.asyncio
async def test_too_many_raw_ids_are_refused_before_reading_them(db, caps):
    caps(max_items=3)
    store = Store(owner_entity_id=uuid.uuid4(), name="n", website="https://n.example.com",
                  key_hash="0" * 64)
    with patch.object(svc, "normalize", side_effect=AssertionError("read an id")):
        with pytest.raises(svc.CatalogTooLargeError):
            await svc.sync_catalog(db, store, ["npm/a"] * 7, replace=False,
                                   settings=settings, index={})
    calls = []

    def counting(raw):
        calls.append(raw)
        return svc.Normalized(match_key=raw, raw_id=raw)
    with patch.object(svc, "normalize", side_effect=counting):
        out = svc.dedupe([f"npm/{i}" for i in range(6)], limit=3)
    assert len(out) == 4 and len(calls) == 4   # stops one past the cap


@pytest.mark.asyncio
async def test_sync_pages_its_items(client, db, caps):
    s = await _new_store(client, db, "pager")
    ids = [f"npm/pg-{i}" for i in range(7)]
    body = (await _sync(client, s, {"ids": ids}, page=2, page_size=3)).json()
    assert [i["id"] for i in body["items"]] == ids[3:6]
    r = await _catalog(client, s, status="queued", page_size=2)
    assert r.status_code == 200
    assert len(r.json()["items"]) == 2 and r.json()["counts"]["total"] == 7


@pytest.mark.asyncio
async def test_reads_that_stamp_checked_take_the_store_lock(client, db, caps):
    s = await _new_store(client, db, "readlock")
    await _sync(client, s, {"ids": ["acme/widget"]})
    for path in ("coverage", "catalog"):
        with _Statements(db) as st:
            r = await client.get(f"/api/v1/stores/{s['id']}/{path}",
                                 headers={"X-Store-Key": s["store_key"]})
        assert r.status_code == 200
        assert st.locked("stores"), path


# --- feeds: SSRF guard, ports, size, encoding --------------------------------------------

@pytest.mark.asyncio
@pytest.mark.parametrize("url", [
    "http://feed.example.com/catalog.json", "https://127.0.0.1/feed",
    "https://localhost/feed", "https://10.0.0.5/feed", "https://[::1]/feed",
    "https://169.254.169.254/latest/meta-data", "https://user:pw@feed.example.com/x",
    "file:///etc/passwd", "https://feed.example.com:8080/x", "https://feed.example.com:22/",
])
async def test_feed_url_is_ssrf_guarded_with_one_generic_message(client, db, caps, url):
    s = await _new_store(client, db, "ssrf")
    r = await _sync(client, s, {"feed_url": url})
    assert r.status_code == 400, r.text
    assert r.json()["detail"] == f"feed_url refused: {svc.FEED_URL_REFUSED}"


@pytest.mark.asyncio
async def test_ids_or_feed_not_both(client, db, caps):
    s = await _new_store(client, db, "both")
    r = await _sync(client, s, {"ids": ["npm/x"], "feed_url": "https://f.example.com/"})
    assert r.status_code == 422
    assert (await _sync(client, s, {})).status_code == 422


@pytest.mark.asyncio
async def test_feed_sync_is_the_whole_catalog_and_is_saved(client, db, caps):
    s = await _new_store(client, db, "feeder")
    await _sync(client, s, {"ids": ["npm/old-one"]})
    with patch("src.stores.check_feed_url", side_effect=lambda u: u), \
            patch("src.stores.fetch_feed",
                  new=AsyncMock(return_value=["acme/widget", "npm/new-one"])):
        r = await _sync(client, s, {"feed_url": "https://feed.example.com/c.json"})
    assert r.status_code == 200, r.text
    assert r.json()["removed"] == 1 and r.json()["counts"]["total"] == 2
    row = await db.get(Store, uuid.UUID(s["id"]))
    assert row.feed_url == "https://feed.example.com/c.json"


class _StreamTransport(httpx.AsyncBaseTransport):
    """Like httpx.MockTransport, but the answer stays an unread stream (MockTransport
    reads it first), as a real connection's does: fetch_feed reads raw bytes."""

    def __init__(self, handler) -> None:
        self.handler = handler

    async def handle_async_request(self, request):
        r = self.handler(request)
        return httpx.Response(r.status_code, headers=r.headers,
                              stream=httpx.ByteStream(r.content), request=request)


def _client(handler) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=_StreamTransport(handler))


@pytest.fixture
def public_feed_host(monkeypatch):
    """Let feed.example.com through without DNS; every other host meets the guard."""
    real = svc.check_feed_url

    def check(url: str) -> str:
        return url if url.startswith("https://feed.example.com/") else real(url)
    monkeypatch.setattr(svc, "check_feed_url", check)


ST = SimpleNamespace(store_feed_max_bytes=10_000, store_feed_timeout_seconds=5,
                     store_catalog_max_items=10_000)


@pytest.mark.asyncio
async def test_fetch_feed_reads_json_and_text_uncompressed(public_feed_host):
    seen = []

    def handler(req):
        seen.append(req.headers.get("accept-encoding"))
        if req.url.path == "/a.json":
            return httpx.Response(200, json={"ids": ["npm/a", {"id": "npm/b"}, 3]})
        return httpx.Response(200, text="# tools\nnpm/c\n\n  pypi/d  \n",
                              headers={"content-type": "text/plain"})
    async with _client(handler) as c:
        assert await svc.fetch_feed("https://feed.example.com/a.json", settings=ST,
                                    client=c) == ["npm/a", "npm/b"]
        assert await svc.fetch_feed("https://feed.example.com/b.txt", settings=ST,
                                    client=c) == ["npm/c", "pypi/d"]
    assert seen == ["identity", "identity"]


@pytest.mark.asyncio
async def test_fetch_feed_refuses_compressed_answers(public_feed_host):
    inner = gzip.compress(b"npm/x\n" * 50_000)       # 300 KB of ids
    nested = gzip.compress(inner)                      # a few hundred bytes on the wire

    def handler(req):
        return httpx.Response(200, content=nested,
                              headers={"content-encoding": "gzip, gzip",
                                       "content-type": "text/plain"})
    async with _client(handler) as c:
        with pytest.raises(svc.FeedError, match="uncompressed"):
            await svc.fetch_feed("https://feed.example.com/z", settings=ST, client=c)


@pytest.mark.asyncio
async def test_fetch_feed_caps_size_and_hides_fetch_details(public_feed_host):
    st = SimpleNamespace(store_feed_max_bytes=100, store_feed_timeout_seconds=5,
                         store_catalog_max_items=10_000)

    def handler(req):
        if req.url.path == "/big":
            return httpx.Response(200, text="npm/x\n" * 100)
        if req.url.path == "/hop":
            return httpx.Response(302, headers={"location": "https://127.0.0.1/admin"})
        if req.url.path == "/boom":
            raise httpx.ConnectError("refused", request=req)
        return httpx.Response(404)
    async with _client(handler) as c:
        with pytest.raises(svc.FeedError, match="larger than 100 bytes"):
            await svc.fetch_feed("https://feed.example.com/big", settings=st, client=c)
        for path in ("/hop", "/boom", "/none"):
            with pytest.raises(svc.FeedError) as ei:
                await svc.fetch_feed(f"https://feed.example.com{path}", settings=st,
                                     client=c)
            assert str(ei.value) == svc.FEED_UNREACHABLE


def test_parse_feed_stops_one_past_the_limit():
    assert len(svc.parse_feed(b"\n".join(b"npm/x%d" % i for i in range(100)),
                              "text/plain", limit=5)) == 6
    assert len(svc.parse_feed(b'["a","b","c","d"]', "application/json", limit=2)) == 3


@pytest.mark.asyncio
async def test_pinned_transport_resolves_off_the_event_loop(monkeypatch):
    import src.ssrf as ssrf

    loop_thread = threading.current_thread()
    where = []

    def resolve(host, *, field_name="url"):
        where.append(threading.current_thread())
        raise ValueError("feed resolves to a blocked internal address")
    monkeypatch.setattr(ssrf, "resolve_and_validate", resolve)
    async with ssrf.ssrf_safe_async_client() as c:
        with pytest.raises(ValueError):
            await c.get("https://feed.example.com/x")
    assert where and where[0] is not loop_thread
    assert where[0].name.startswith("ssrf-dns")


@pytest.mark.asyncio
async def test_hung_dns_does_not_starve_the_default_thread_pool(monkeypatch):
    """More hung lookups than the loop's default pool has threads: an unrelated
    asyncio.to_thread call (what asyncpg, Redis and httpx resolution share) still
    runs at once, because the guard's lookups use their own pool."""
    import asyncio
    import os

    import src.ssrf as ssrf

    release = threading.Event()

    def hung(host, *, field_name="url"):
        release.wait(10)
        return []
    monkeypatch.setattr(ssrf, "resolve_and_validate", hung)
    default_size = min(32, (os.cpu_count() or 1) + 4)
    async with ssrf.ssrf_safe_async_client() as c:
        tasks = [asyncio.create_task(c.get(f"https://h{i}.example.com/"))
                 for i in range(default_size + 2)]
        await asyncio.sleep(0.05)
        try:
            assert await asyncio.wait_for(asyncio.to_thread(lambda: "ok"), 2) == "ok"
        finally:
            release.set()
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)


class _SlowTransport(httpx.AsyncBaseTransport):
    def __init__(self) -> None:
        self.now = self.peak = 0

    async def handle_async_request(self, request):
        import asyncio

        self.now += 1
        self.peak = max(self.peak, self.now)
        await asyncio.sleep(0.05)
        self.now -= 1
        return httpx.Response(200, headers={"content-type": "text/plain"},
                              stream=httpx.ByteStream(b"npm/a\n"), request=request)


@pytest.mark.asyncio
async def test_feed_fetches_are_limited_per_process(public_feed_host, monkeypatch):
    import asyncio

    monkeypatch.setattr(svc, "_FEED_SLOTS", {})
    st = SimpleNamespace(store_feed_max_bytes=10_000, store_feed_timeout_seconds=5,
                         store_catalog_max_items=10_000, store_feed_concurrency=2)
    t = _SlowTransport()
    async with httpx.AsyncClient(transport=t) as c:
        out = await asyncio.gather(*[
            svc.fetch_feed(f"https://feed.example.com/{i}", settings=st, client=c)
            for i in range(6)])
    assert out == [["npm/a"]] * 6
    assert t.peak == 2


@pytest.mark.asyncio
async def test_waiting_for_a_feed_slot_counts_against_the_timeout(public_feed_host,
                                                                  monkeypatch):
    monkeypatch.setattr(svc, "_FEED_SLOTS", {})
    st = SimpleNamespace(store_feed_max_bytes=10_000, store_feed_timeout_seconds=0.2,
                         store_catalog_max_items=10_000, store_feed_concurrency=1)
    slot = svc.feed_slots(st)
    await slot.acquire()
    try:
        with pytest.raises(svc.FeedError) as ei:
            await svc.fetch_feed("https://feed.example.com/x", settings=st,
                                 client=_client(lambda r: httpx.Response(200)))
        assert str(ei.value) == svc.FEED_UNREACHABLE
    finally:
        slot.release()


# --- coverage ---------------------------------------------------------------------------

def _cov_settings(refresh: str = "on", discover: str = "off", per_day: int = 200,
                  lane: int = 50):
    return SimpleNamespace(store_catalog_queue_per_day=per_day, catalog_discovery=discover,
                           catalog_refresh=refresh, store_lane_max_items_per_run=lane)


def test_coverage_math_follows_lane_throughput():
    entries = ([_entry("checked") for _ in range(4)] + [_entry("queued") for _ in range(2)]
               + [_entry("waiting") for _ in range(3)] + [_entry("unsupported")])
    cov = svc.coverage(entries, now=NOW, settings=_cov_settings(lane=2), last_sync_at=NOW)
    assert cov["counts"] == {"total": 10, "checked": 4, "queued": 2, "paused": 0,
                             "waiting": 3, "unsupported": 1}
    assert cov["supported"] == 9
    assert cov["percent_covered"] == 44.4          # 4 of the 9 we can check
    assert cov["remaining"] == 5
    # The lane moves 2 a run, one run a day (refresh): 5 left -> 3 days.
    assert cov["lane_per_day"] == 2.0 and cov["eta_days"] == 3
    assert cov["eta_kind"] == "best_case"
    assert cov["eta_at"] == NOW + timedelta(days=3)
    # Shared by 4 stores: 50/4 = 12.5 a day; the store's own cap (200) is not the limit.
    shared = svc.coverage([_entry("waiting") for _ in range(100)], now=NOW,
                          settings=_cov_settings(), last_sync_at=None, active_stores=4)
    assert shared["lane_per_day"] == 12.5 and shared["eta_days"] == 8
    # Discovery alone runs weekly: 50 a week.
    weekly = svc.coverage([_entry("waiting") for _ in range(100)], now=NOW,
                          settings=_cov_settings(refresh="off", discover="on"),
                          last_sync_at=None)
    assert weekly["eta_days"] == 14
    # Never faster than the store's daily cap.
    capped = svc.coverage([_entry("waiting") for _ in range(10)], now=NOW,
                          settings=_cov_settings(per_day=2), last_sync_at=None)
    assert capped["lane_per_day"] == 2.0 and capped["eta_days"] == 5
    paused = svc.coverage(entries, now=NOW, settings=_cov_settings("off"), last_sync_at=None)
    assert paused["eta_days"] is None and "paused" in paused["eta_note"]
    assert paused["counts"]["paused"] == 2 and paused["counts"]["queued"] == 0
    no_lane = svc.coverage(entries, now=NOW, settings=_cov_settings(lane=0),
                           last_sync_at=None)
    assert no_lane["eta_days"] is None
    done = svc.coverage([_entry("checked")], now=NOW, settings=_cov_settings(),
                        last_sync_at=None)
    assert done["percent_covered"] == 100.0 and done["eta_days"] == 0
    assert svc.coverage([_entry("unsupported")], now=NOW, settings=_cov_settings(),
                        last_sync_at=None)["percent_covered"] is None


@pytest.mark.asyncio
async def test_coverage_route_auth(client, db, caps):
    token = await _token(client, db, "covowner")
    s = await _store(client, token)
    await _sync(client, s, {"ids": ["acme/widget", "npm/unknown-z"]})
    url = f"/api/v1/stores/{s['id']}/coverage"
    by_key = await client.get(url, headers={"X-Store-Key": s["store_key"]})
    assert by_key.status_code == 200
    body = by_key.json()
    assert body["percent_covered"] == 50.0 and body["counts"]["queued"] == 1
    assert body["last_sync_at"] is not None and body["eta_days"] >= 1
    by_owner = (await client.get(url, headers=_bearer(token))).json()
    assert {k: v for k, v in by_owner.items() if k != "eta_at"} == {
        k: v for k, v in body.items() if k != "eta_at"}
    assert (await client.get(url)).status_code == 401
    other = await _token(client, db, "covother")
    assert (await client.get(url, headers=_bearer(other))).status_code == 404
    assert (await client.get(url, headers={"X-Store-Key": "nope"})).status_code == 401


# --- the store lane of the scan queue ----------------------------------------------------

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
    assert keys[3:] == ["/a0", "/b0", "/a1", "/a2"]
    dup = merge_pending(new, [{"key": "/n0", "priority": svc.PRIORITY_STORE,
                               "lane": "store:a"}])
    assert next(i for i in dup if i["key"] == "/n0")["priority"] == 2
    assert interleave_sources([]) == []


class _Index:
    def __init__(self, listed=()):
        self.listed = set(listed)

    def has(self, key, *, surface=None, name=""):
        return key in self.listed


@pytest.mark.asyncio
async def test_lane_items_queue_only_unchecked_and_respect_failures(client, db, caps):
    caps(per_day=4)
    s = await _new_store(client, db, "laner")
    await _sync(client, s, {"ids": ["npm/graded-now", "npm/listed-ungraded", "npm/to-scan",
                                    "npm/failed-one", "pypi/later-1", "not a tool"]})
    graded = CatalogRow(surface="npm", name="graded-now", trust_score=80, decision="safe",
                        decision_reason="ok")
    items = await svc.lane_items(
        db, _Index(["/check/pkg/npm/listed-ungraded"]),
        failed={"/check/pkg/npm/failed-one": "2026-12-15T00:00:00+00:00"},
        retry_after_iso="2026-11-15T00:00:00+00:00", now=datetime.now(timezone.utc),
        settings=settings, answers={"/check/pkg/npm/graded-now": graded})
    assert [i["key"] for i in items] == ["/check/pkg/npm/to-scan"]
    item = items[0]
    assert item["priority"] == svc.PRIORITY_STORE and item["lane"] == f"store:{s['id']}"
    assert (item["surface"], item["owner"], item["repo"]) == ("npm", "npm", "to-scan")
    cov = (await client.get(f"/api/v1/stores/{s['id']}/coverage",
                            headers={"X-Store-Key": s["store_key"]})).json()
    # Checked means a graded answer (the mark_checked rule): graded-now is checked;
    # listed-ungraded is listed in the catalog without an answer, so it is not.
    # graded-now still used one of today's 4 slots, so pypi/later-1 keeps waiting.
    assert cov["counts"]["checked"] == 1
    assert cov["counts"]["queued"] == 3 and cov["counts"]["waiting"] == 1


@pytest.mark.asyncio
async def test_lane_locks_stores_skip_locked_before_writing(client, db, caps):
    s = await _new_store(client, db, "lanelock")
    await _sync(client, s, {"ids": ["npm/lk-1", "npm/lk-2"]})
    with _Statements(db) as st:
        await svc.lane_items(db, _Index(), failed={}, retry_after_iso="2026-01-01",
                             now=NOW, settings=settings, answers={})
    lock = next(i for i, q in enumerate(st.sql)
                if q.startswith("SELECT stores.id FROM stores")
                and "FOR UPDATE SKIP LOCKED" in q)
    write = next(i for i, q in enumerate(st.sql)
                 if q.startswith("UPDATE store_catalog_entries SET lane_at"))
    assert lock < write


@pytest.mark.asyncio
async def test_lane_takes_at_most_the_run_cap_with_stores_taking_turns(client, db, caps):
    caps(lane_per_run=3)
    a = await _new_store(client, db, "lanea")
    b = await _new_store(client, db, "laneb")
    await _sync(client, a, {"ids": [f"npm/a-{i}" for i in range(5)]})
    await _sync(client, b, {"ids": [f"npm/b-{i}" for i in range(2)]})
    kw = dict(failed={}, retry_after_iso="2026-01-01", settings=settings)
    first = [i["repo"] for i in await svc.lane_items(db, _Index(), now=NOW, **kw)]
    # Round-robin: each store's first entry before anyone's second.
    assert len(first) == 3 and sorted(first[:2]) == ["a-0", "b-0"]
    second = [i["repo"] for i in await svc.lane_items(
        db, _Index(), now=NOW + timedelta(hours=1), **kw)]
    # Entries not handed out yet go before ones already handed out.
    assert len(second) == 3 and "a-2" in second and "a-0" not in second
    caps(lane_per_run=0)
    assert await svc.lane_items(db, _Index(), now=NOW, **kw) == []


@pytest.mark.asyncio
async def test_lane_reads_with_a_sql_limit(client, db, caps):
    caps(lane_per_run=2)
    s = await _new_store(client, db, "limiter")
    await _sync(client, s, {"ids": [f"npm/l-{i}" for i in range(6)]})
    with _Statements(db) as st:
        await svc.lane_items(db, _Index(), failed={}, retry_after_iso="2026-01-01",
                             now=NOW, settings=settings)
    picks = [q for q in st.sql if "row_number()" in q.lower()]
    assert picks and all("LIMIT" in q for q in picks)
