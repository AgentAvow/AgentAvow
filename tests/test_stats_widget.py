"""Private phone-widget stats (src/api/stats_widget_router.py, migration t56).

Pins:
  * only full admins create or revoke keys; a read-only viewer may list (their own,
    empty); each admin sees and revokes only their own; at most 3 active keys;
  * the plaintext key is in the create answer only: never in the list, the database,
    the audit trail or the logs;
  * GET /api/v1/stats/widget answers counts only (exact field set), no-store, with a
    valid key; a missing, wrong, revoked or query-string key gets the same 401;
  * it is rate-limited, writes last_used_at at most once a minute, audits each read
    with the key prefix, and reuses the admin dashboard's numbers;
  * the create POST is never replayed from the idempotency store.
"""
from __future__ import annotations

import hashlib
import logging
import uuid
from datetime import datetime, timedelta, timezone

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

import src.api.stats_widget_router as sw
from src.database import get_db
from src.main import app
from src.models import AuditLog, Entity, StatsWidgetKey

V1 = "/api/v1"
KEYS = f"{V1}/admin/stats-widget-keys"
WIDGET = f"{V1}/stats/widget"
PW = "Str0ngP@ss"

ALLOWED_FIELDS = {
    "checks_today", "checks_7d", "new_plugin_installs_today", "new_claims_today",
    "new_watches_today", "mcp_calls_today", "trend_7d", "as_of",
}

FAKE_PAYLOAD = {
    "checks_today": 4, "checks_7d": 20, "new_plugin_installs_today": 2,
    "new_claims_today": 1, "new_watches_today": 3, "mcp_calls_today": 9,
    "trend_7d": [1, 2, 3, 4, 3, 3, 4], "as_of": "2026-12-15T12:00:00+00:00",
}


def _auth(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


async def _clear_caches() -> None:
    from src import cache

    await cache.invalidate(sw.PAYLOAD_CACHE_KEY)
    await cache.invalidate_pattern("admin:metrics:*")


@pytest_asyncio.fixture
async def client(db):
    async def override_get_db():
        yield db

    await _clear_caches()
    app.dependency_overrides[get_db] = override_get_db
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac
    app.dependency_overrides.clear()
    await _clear_caches()


@pytest.fixture
def fake_compute(monkeypatch):
    calls = {"n": 0}

    async def _compute(db):
        calls["n"] += 1
        return dict(FAKE_PAYLOAD)

    monkeypatch.setattr(sw, "_compute", _compute)
    return calls


async def _user(client: AsyncClient, db, tag: str, *, admin=False, viewer=False):
    email = f"{tag}-{uuid.uuid4().hex[:8]}@example.com"
    r = await client.post(f"{V1}/auth/register", json={
        "email": email, "password": PW, "display_name": f"{tag.title()} Person"})
    assert r.status_code in (200, 201), r.text
    r = await client.post(f"{V1}/auth/login", json={"email": email, "password": PW})
    token = r.json()["access_token"]
    me = (await client.get(f"{V1}/auth/me", headers=_auth(token))).json()
    entity = await db.get(Entity, uuid.UUID(me["id"]))
    entity.is_admin = admin
    entity.is_admin_viewer = viewer
    await db.flush()
    return token, entity


async def _create(client, jwt: str, label: str = "My phone", **headers):
    return await client.post(KEYS, json={"label": label}, headers={**_auth(jwt), **headers})


def _generic(body: dict) -> dict:
    """The 401 body without the per-request ids."""
    return {k: v for k, v in body.items() if k not in ("request_id", "trace_id")}


# --- Key management ----------------------------------------------------------------


@pytest.mark.asyncio
async def test_non_admin_cannot_create_or_revoke(client, db):
    user_jwt, _ = await _user(client, db, "user")
    assert (await _create(client, user_jwt)).status_code == 403
    assert (await client.get(KEYS, headers=_auth(user_jwt))).status_code == 403
    assert (await client.delete(f"{KEYS}/{uuid.uuid4()}",
                                headers=_auth(user_jwt))).status_code == 403
    assert (await client.post(KEYS, json={"label": "x"})).status_code in (401, 403)


@pytest.mark.asyncio
async def test_viewer_lists_but_cannot_create(client, db):
    viewer_jwt, _ = await _user(client, db, "viewer", viewer=True)
    assert (await _create(client, viewer_jwt)).status_code == 403
    r = await client.get(KEYS, headers=_auth(viewer_jwt))
    assert r.status_code == 200
    assert r.json()["keys"] == []


@pytest.mark.asyncio
async def test_admin_creates_and_plaintext_is_returned_once(client, db):
    jwt, admin = await _user(client, db, "admin", admin=True)
    r = await _create(client, jwt, "Kitchen phone")
    assert r.status_code == 201, r.text
    assert r.headers["cache-control"] == "no-store"
    body = r.json()
    token = body["token"]
    assert token.startswith("agw_") and len(token) >= 40
    assert body["prefix"] == token[:12] and body["label"] == "Kitchen phone"

    # Only the hash and the prefix are stored.
    row = await db.scalar(select(StatsWidgetKey).where(StatsWidgetKey.id == uuid.UUID(body["id"])))
    assert row.entity_id == admin.id
    assert row.key_hash == hashlib.sha256(token.encode()).hexdigest()
    assert token not in {row.key_hash, row.key_prefix, row.label}

    # The list never carries the key.
    listed = await client.get(KEYS, headers=_auth(jwt))
    assert listed.status_code == 200
    assert listed.headers["cache-control"] == "no-store"
    assert token not in listed.text
    (item,) = listed.json()["keys"]
    assert set(item) == {"id", "label", "prefix", "created_at", "last_used_at", "revoked_at"}
    assert item["prefix"] == body["prefix"]


@pytest.mark.asyncio
async def test_blank_label_is_refused(client, db):
    jwt, _ = await _user(client, db, "admin", admin=True)
    assert (await _create(client, jwt, "   ")).status_code == 422


@pytest.mark.asyncio
async def test_at_most_three_active_keys(client, db):
    jwt, _ = await _user(client, db, "admin", admin=True)
    ids = []
    for i in range(3):
        r = await _create(client, jwt, f"k{i}")
        assert r.status_code == 201
        ids.append(r.json()["id"])
    assert (await _create(client, jwt, "k3")).status_code == 409
    assert (await client.delete(f"{KEYS}/{ids[0]}", headers=_auth(jwt))).status_code == 200
    assert (await _create(client, jwt, "k3")).status_code == 201


@pytest.mark.asyncio
async def test_each_admin_sees_and_revokes_only_their_own(client, db):
    a_jwt, _ = await _user(client, db, "admina", admin=True)
    b_jwt, _ = await _user(client, db, "adminb", admin=True)
    a_key = (await _create(client, a_jwt, "A phone")).json()
    assert (await client.get(KEYS, headers=_auth(b_jwt))).json()["keys"] == []
    r = await client.delete(f"{KEYS}/{a_key['id']}", headers=_auth(b_jwt))
    assert r.status_code == 404
    row = await db.get(StatsWidgetKey, uuid.UUID(a_key["id"]))
    assert row.revoked_at is None


# --- The stats call ------------------------------------------------------------------


@pytest.mark.asyncio
async def test_stats_with_a_valid_key(client, db, fake_compute):
    jwt, admin = await _user(client, db, "admin", admin=True)
    token = (await _create(client, jwt)).json()["token"]
    r = await client.get(WIDGET, headers=_auth(token))
    assert r.status_code == 200, r.text
    assert r.headers["cache-control"] == "no-store"
    assert set(r.json()) == ALLOWED_FIELDS
    assert r.json()["checks_today"] == 4

    row = await db.scalar(select(StatsWidgetKey).where(StatsWidgetKey.entity_id == admin.id))
    assert row.last_used_at is not None
    audits = (await db.execute(select(AuditLog).where(
        AuditLog.action == "stats_widget.read", AuditLog.resource_id == row.id))).scalars().all()
    assert len(audits) == 1
    assert audits[0].details == {"key_prefix": row.key_prefix}


@pytest.mark.asyncio
async def test_response_has_only_the_allowed_fields_from_real_numbers(client, db):
    """No stub: the real computation over the dashboard's aggregation."""
    jwt, _ = await _user(client, db, "admin", admin=True)
    token = (await _create(client, jwt)).json()["token"]
    r = await client.get(WIDGET, headers=_auth(token))
    assert r.status_code == 200, r.text
    body = r.json()
    assert set(body) == ALLOWED_FIELDS
    assert len(body["trend_7d"]) == 7
    assert all(isinstance(n, int) for n in body["trend_7d"])
    assert body["checks_7d"] == sum(body["trend_7d"])
    assert body["checks_today"] == body["trend_7d"][-1]
    for k in ALLOWED_FIELDS - {"trend_7d", "as_of", "new_plugin_installs_today"}:
        assert isinstance(body[k], int), k


@pytest.mark.asyncio
async def test_numbers_match_the_admin_dashboard(db, monkeypatch):
    from src.api import metrics_dashboard_router as md
    from src.scan_kind import CHECK_KINDS

    today = {"scan_kinds": {"checks": {"repo": 2, "package": 1}},
             "claims": {"created_window": 5}, "watches": {"created_window": 6},
             "mcp": {"calls_window": 7}}
    week = {"days": [f"d{i}" for i in range(7)],
            "scan_kinds": {"checks": {"repo": 10, "package": 4}},
            "series": {f"scan_kind:{k}": [0] * 7 for k in CHECK_KINDS}}
    week["series"]["scan_kind:repo"] = [1, 1, 1, 1, 2, 2, 2]
    week["series"]["scan_kind:package"] = [0, 0, 1, 1, 0, 1, 1]

    async def _agg(_db, window, include_today=True):
        assert include_today is True
        return today if window == "today" else week

    async def _installs(days):
        return {"installs_new": [8]}

    monkeypatch.setattr(md, "cached_aggregate", _agg)
    monkeypatch.setattr("src.install_activity.install_series", _installs)
    out = await sw._compute(db)
    assert out["checks_today"] == 3 and out["checks_7d"] == 14
    assert out["trend_7d"] == [1, 1, 2, 2, 2, 3, 3]
    assert (out["new_claims_today"], out["new_watches_today"], out["mcp_calls_today"]) == (5, 6, 7)
    assert out["new_plugin_installs_today"] == 8


@pytest.mark.asyncio
async def test_payload_is_cached(client, db, fake_compute):
    jwt, _ = await _user(client, db, "admin", admin=True)
    token = (await _create(client, jwt)).json()["token"]
    for _ in range(3):
        assert (await client.get(WIDGET, headers=_auth(token))).status_code == 200
    assert fake_compute["n"] == 1


@pytest.mark.asyncio
async def test_missing_wrong_and_revoked_keys_get_the_same_401(client, db, fake_compute):
    jwt, _ = await _user(client, db, "admin", admin=True)
    created = (await _create(client, jwt)).json()
    token = created["token"]
    assert (await client.delete(f"{KEYS}/{created['id']}", headers=_auth(jwt))).status_code == 200

    cases = {
        "missing": await client.get(WIDGET),
        "wrong": await client.get(WIDGET, headers=_auth("agw_" + "x" * 43)),
        "garbage": await client.get(WIDGET, headers=_auth("nope")),
        "revoked": await client.get(WIDGET, headers=_auth(token)),
        "not bearer": await client.get(WIDGET, headers={"Authorization": f"Basic {token}"}),
        "query string": await client.get(WIDGET, params={"token": token, "key": token}),
        "admin jwt": await client.get(WIDGET, headers=_auth(jwt)),
    }
    bodies = set()
    for name, r in cases.items():
        assert r.status_code == 401, name
        assert r.headers.get("www-authenticate") == "Bearer", name
        assert r.headers.get("cache-control") == "no-store", name
        bodies.add(repr(sorted(_generic(r.json()).items())))
    assert len(bodies) == 1, bodies
    assert fake_compute["n"] == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["demoted", "deactivated"])
async def test_owner_no_longer_an_active_admin_gets_401(client, db, fake_compute, change):
    jwt, admin = await _user(client, db, "admin", admin=True)
    token = (await _create(client, jwt)).json()["token"]
    assert (await client.get(WIDGET, headers=_auth(token))).status_code == 200
    missing = await client.get(WIDGET)
    if change == "demoted":
        admin.is_admin = False
    else:
        admin.is_active = False
    await db.flush()
    r = await client.get(WIDGET, headers=_auth(token))
    assert r.status_code == 401
    assert _generic(r.json()) == _generic(missing.json())


@pytest.mark.asyncio
async def test_ending_all_sessions_revokes_widget_keys(client, db, fake_compute):
    from src.api.account_matching import end_all_sessions

    jwt, admin = await _user(client, db, "admin", admin=True)
    token = (await _create(client, jwt)).json()["token"]
    await end_all_sessions(db, admin.id)
    row = await db.scalar(select(StatsWidgetKey).where(StatsWidgetKey.entity_id == admin.id))
    await db.refresh(row)
    assert row.revoked_at is not None
    assert (await client.get(WIDGET, headers=_auth(token))).status_code == 401


@pytest.mark.asyncio
async def test_create_locks_the_owner_row():
    """The cap holds under concurrent creates: a create holds a row lock on the owner's
    entities row until its transaction ends, so a second create waits for the first."""
    from sqlalchemy import delete
    from sqlalchemy.exc import DBAPIError
    from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
    from starlette.requests import Request
    from starlette.responses import Response

    from src.models import EntityType
    from tests.conftest import DB_URL

    engine = create_async_engine(DB_URL)
    eid = uuid.uuid4()
    try:
        async with AsyncSession(engine) as setup:
            setup.add(Entity(id=eid, type=EntityType.HUMAN, display_name="Lock",
                             email=f"lock-{eid.hex[:8]}@example.com", is_admin=True,
                             did_web=f"did:web:agentgraph.co:users:{eid}"))
            await setup.commit()
        async with AsyncSession(engine) as a, AsyncSession(engine) as b:
            owner = await a.get(Entity, eid)
            req = Request({"type": "http", "method": "POST", "path": KEYS, "headers": [],
                           "client": ("203.0.113.9", 1)})
            await sw.create_stats_widget_key(
                sw.StatsWidgetKeyCreate(label="one"), req, Response(), owner, a)
            # FOR NO KEY UPDATE: the key row's foreign key alone takes only FOR KEY
            # SHARE, which this does not conflict with; the create's FOR UPDATE does.
            with pytest.raises(DBAPIError):
                await b.execute(select(Entity.id).where(Entity.id == eid)
                                .with_for_update(nowait=True, key_share=True))
            await b.rollback()
            await a.rollback()
    finally:
        async with AsyncSession(engine) as cleanup:
            await cleanup.execute(delete(Entity).where(Entity.id == eid))
            await cleanup.commit()
        await engine.dispose()


@pytest.mark.asyncio
async def test_revoke_answer_is_no_store(client, db):
    jwt, _ = await _user(client, db, "admin", admin=True)
    created = (await _create(client, jwt)).json()
    r = await client.delete(f"{KEYS}/{created['id']}", headers=_auth(jwt))
    assert r.status_code == 200
    assert r.headers["cache-control"] == "no-store"


@pytest.mark.asyncio
async def test_no_token_in_logs_or_audit(client, db, fake_compute, caplog):
    caplog.set_level(logging.DEBUG)
    jwt, _ = await _user(client, db, "admin", admin=True)
    created = (await _create(client, jwt)).json()
    token = created["token"]
    await client.get(WIDGET, headers=_auth(token))
    await client.get(WIDGET, headers=_auth(token + "x"))
    await client.delete(f"{KEYS}/{created['id']}", headers=_auth(jwt))
    await client.get(WIDGET, headers=_auth(token))

    assert token not in caplog.text
    secret_part = token[len("agw_"):]
    assert secret_part not in caplog.text
    audits = (await db.execute(select(AuditLog).where(
        AuditLog.resource_id == uuid.UUID(created["id"])))).scalars().all()
    assert {a.action for a in audits} == {
        "stats_widget_key.create", "stats_widget.read", "stats_widget_key.revoke"}
    for a in audits:
        assert token not in repr(a.details) and secret_part not in repr(a.details)
        assert a.details["key_prefix"] == created["prefix"]


@pytest.mark.asyncio
async def test_rate_limited(client, db, fake_compute, monkeypatch):
    monkeypatch.setattr(sw, "RATE_LIMIT_PER_MINUTE", 3)
    jwt, _ = await _user(client, db, "admin", admin=True)
    token = (await _create(client, jwt)).json()["token"]
    # A private in-memory window: other test sessions sharing Redis db 15 clear rl:*
    # keys, which would make the shared Redis window flaky here.
    from src.api.rate_limit import RedisRateLimiter

    private = RedisRateLimiter()

    async def _check(key, limit, window_seconds=60):
        return private._check_fallback(key, limit, window_seconds)

    monkeypatch.setattr(sw._limiter, "check", _check)
    codes = [(await client.get(WIDGET, headers=_auth(token))).status_code for _ in range(4)]
    assert codes == [200, 200, 200, 429]
    # Bad keys spend the same budget, so guessing is throttled too.
    assert (await client.get(WIDGET, headers=_auth("agw_guess"))).status_code == 429


@pytest.mark.asyncio
async def test_last_used_at_at_most_once_a_minute(client, db, fake_compute):
    jwt, admin = await _user(client, db, "admin", admin=True)
    token = (await _create(client, jwt)).json()["token"]
    await client.get(WIDGET, headers=_auth(token))
    row = await db.scalar(select(StatsWidgetKey).where(StatsWidgetKey.entity_id == admin.id))
    first = row.last_used_at
    await client.get(WIDGET, headers=_auth(token))
    await db.refresh(row)
    assert row.last_used_at == first

    row.last_used_at = datetime.now(timezone.utc) - timedelta(minutes=2)
    await db.flush()
    stale = row.last_used_at
    await client.get(WIDGET, headers=_auth(token))
    await db.refresh(row)
    assert row.last_used_at > stale


@pytest.mark.asyncio
async def test_create_is_not_idempotency_replayed(client, db):
    jwt, admin = await _user(client, db, "admin", admin=True)
    key = f"stats-widget-{uuid.uuid4().hex}"
    a = await _create(client, jwt, "one", **{"Idempotency-Key": key})
    b = await _create(client, jwt, "one", **{"Idempotency-Key": key})
    assert a.status_code == b.status_code == 201
    assert a.json()["token"] != b.json()["token"]
    assert "idempotent-replayed" not in {k.lower() for k in b.headers}
    rows = (await db.execute(select(StatsWidgetKey).where(
        StatsWidgetKey.entity_id == admin.id))).scalars().all()
    assert len(rows) == 2
