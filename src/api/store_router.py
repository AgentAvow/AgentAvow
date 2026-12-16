"""Stores: send us your whole catalog and see your coverage.

A person signed in on the site (a human account with a verified email; not an API
key, not an agent) creates a store and gets a store key (shown once, kept hashed).
The store's server sends its catalog with that key (``X-Store-Key``) as tool ids, or
as a ``feed_url`` we read now and, when ``STORE_FEED_SYNC_ENABLED`` is on, daily.
Every sync answers with a coverage report at once; unchecked tools join a
low-priority lane of the catalog-growth scan queue (``src/stores.py``).

The store key is not an account API key: it syncs and reads this one store, nothing
else. The owner's session (or personal API key) can also read the catalog and
coverage; creating a store and rotating its key need the session.

``Idempotency-Key``: a caller that sends only the store key has no account, so the
idempotency middleware (``src/idempotency.py``, ADR 0007) ignores the header for it:
a retried sync runs again. That is safe, since a sync is an upsert: sending the same
catalog twice leaves the same catalog.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Annotated, Literal
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from pydantic import BaseModel, Field, field_validator, model_validator
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from src import stores as svc
from src.api.deps import get_current_entity, get_optional_entity, get_session_entity
from src.api.rate_limit import rate_limit_reads, rate_limit_writes
from src.config import settings
from src.database import get_db
from src.models import Entity, EntityType, Store, StoreCatalogEntry

router = APIRouter(prefix="/stores", tags=["stores"])

# A hard ceiling for one request body; the per-store cap (STORE_CATALOG_MAX_ITEMS) is
# checked at run time and is usually lower.
SYNC_MAX_IDS = 50_000
PAGE_SIZE_MAX = 500

NOT_A_PERSON = ("Stores are created by a person signed in on the site with a verified "
                "email, not by an agent or an API key.")

StoreId = Annotated[str, Field(max_length=svc.MAX_ID_LENGTH)]

_IDEMPOTENCY_NOTE = (
    " Idempotency-Key is ignored for a caller that sends only X-Store-Key: a retry "
    "runs the sync again, which is safe because a sync is an upsert.")


# --- models ---------------------------------------------------------------------------

class CreateStoreRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    website: str = Field(..., min_length=8, max_length=512,
                         description="The store's public https:// site.")

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("name is required")
        return v

    @field_validator("website")
    @classmethod
    def _website(cls, v: str) -> str:
        v = v.strip()
        p = urlsplit(v)
        if p.scheme != "https" or not p.hostname or p.username or p.password:
            raise ValueError("website must be an https:// URL")
        return v


class StoreOut(BaseModel):
    id: str
    name: str
    website: str
    feed_url: str | None = None
    created_at: datetime | None = None
    last_sync_at: datetime | None = None
    last_feed_at: datetime | None = None
    last_feed_error: str | None = None


class StoreCreated(StoreOut):
    store_key: str = Field(..., description="Shown once. Send it as X-Store-Key.")


class StoreKeyRotated(BaseModel):
    id: str
    store_key: str = Field(..., description="Shown once; the old key stops working.")


class StoreList(BaseModel):
    stores: list[StoreOut]


class CatalogSyncRequest(BaseModel):
    ids: list[StoreId] | None = Field(
        None, max_length=SYNC_MAX_IDS,
        description="Tool ids in the lookup's formats: 'owner/repo', 'npm/chalk', "
                    "'pypi/requests', 'crates/serde', 'hf/org/model', 'docker/nginx', "
                    "or an MCP server's https URL.")
    feed_url: str | None = Field(
        None, max_length=2048,
        description="A public https URL on port 443 that answers the catalog "
                    "uncompressed (a JSON list of ids, {\"ids\": [...]}, or one id per "
                    "line). Read now and saved for the daily re-read; a feed is "
                    "always the whole catalog.")
    replace: bool = Field(
        False, description="Drop catalog entries this sync did not send. Always true "
                           "for a feed_url.")

    @model_validator(mode="after")
    def _one_source(self) -> CatalogSyncRequest:
        if (self.ids is None) == (self.feed_url is None):
            raise ValueError("Send either ids or feed_url")
        return self


Status = Literal["checked", "queued", "paused", "waiting", "unsupported"]


class CatalogItem(BaseModel):
    id: str = Field(..., description="The id as the store sent it.")
    status: Status = Field(
        ..., description="checked: we have an answer. queued: in the scan queue. "
                         "paused: in the scan queue, which is paused right now. "
                         "waiting: joins the queue on a later day (per-store daily "
                         "cap). unsupported: not an id we can check.")
    kind: str | None = None
    coordinate: str | None = None
    report_url: str | None = None


class CatalogCounts(BaseModel):
    total: int
    checked: int
    queued: int
    paused: int
    waiting: int
    unsupported: int


class CatalogPage(BaseModel):
    store_id: str
    counts: CatalogCounts
    page: int
    page_size: int
    items: list[CatalogItem]


class CatalogSyncReport(CatalogPage):
    synced_at: datetime
    received: int = Field(..., description="Ids in this sync, before dedupe.")
    unique: int = Field(..., description="Distinct tools in this sync.")
    removed: int = Field(0, description="Entries dropped (replace or feed).")


class CoverageOut(BaseModel):
    store_id: str
    percent_covered: float | None = Field(
        None, description="Checked tools over the tools we can check, 0-100.")
    counts: CatalogCounts
    supported: int
    remaining: int = Field(..., description="Queued, paused and waiting.")
    queue_per_day: int = Field(..., description="Tools this store may queue per day.")
    lane_per_day: float = Field(
        ..., description="Tools a day the scan queue checks for this store now: its "
                         "share of the store lane, at most queue_per_day.")
    eta_days: int | None = None
    eta_at: datetime | None = None
    eta_kind: Literal["best_case"] = Field(
        "best_case", description="The ETA is a best case: it assumes every queued tool "
                                 "is scanned in the run it is handed to. Store tools "
                                 "wait behind catalog work, so it can take longer.")
    eta_note: str | None = None
    last_sync_at: datetime | None = None


# --- helpers --------------------------------------------------------------------------

def _out(s: Store) -> dict:
    return dict(id=str(s.id), name=s.name, website=s.website, feed_url=s.feed_url,
                created_at=s.created_at, last_sync_at=s.last_sync_at,
                last_feed_at=s.last_feed_at, last_feed_error=s.last_feed_error)


def _require_person(entity: Entity) -> None:
    if entity.type != EntityType.HUMAN or not entity.email_verified:
        raise HTTPException(403, NOT_A_PERSON)


async def _get_store(db: AsyncSession, store_id: str) -> Store | None:
    try:
        sid = uuid.UUID(store_id)
    except ValueError:
        return None
    return await db.get(Store, sid)


async def _store_by_key(store_id: str, x_store_key: str | None,
                        db: AsyncSession) -> Store:
    if not x_store_key:
        raise HTTPException(401, "Send the store key as X-Store-Key",
                            headers={"WWW-Authenticate": "X-Store-Key"})
    store = await _get_store(db, store_id)
    # Same answer for an unknown store and a wrong key.
    if store is None or not svc.key_matches(store, x_store_key):
        raise HTTPException(401, "Invalid store key")
    return store


async def _owned_store(store_id: str, entity: Entity, db: AsyncSession) -> Store:
    store = await _get_store(db, store_id)
    if store is None or store.owner_entity_id != entity.id:
        raise HTTPException(404, "Store not found")
    return store


async def _reader(store_id: str, x_store_key: str | None, entity: Entity | None,
                  db: AsyncSession) -> Store:
    """The store key, or the owner signed in."""
    if x_store_key:
        return await _store_by_key(store_id, x_store_key, db)
    if entity is None:
        raise HTTPException(401, "Send the store key as X-Store-Key, or sign in")
    return await _owned_store(store_id, entity, db)


async def _read_entries(db: AsyncSession, store: Store, now: datetime
                        ) -> list[StoreCatalogEntry]:
    """The store's entries with ``checked_at`` brought up to date, under the store's
    row lock (the lock a sync and the lane take too)."""
    await svc.lock_store(db, store.id)
    entries = await svc.load_entries(db, store.id)
    svc.mark_checked(entries, await svc.answer_index(db), now)
    return entries


def _item(e: StoreCatalogEntry, paused: bool) -> CatalogItem:
    from src.api.directory_lookup_router import parse_tool_id

    report = None
    if e.kind is not None:
        t = parse_tool_id(e.raw_id)
        report = t.report_url if t is not None else None
    return CatalogItem(id=e.raw_id, status=svc.entry_status(e, paused), kind=e.kind,
                       coordinate=e.coordinate, report_url=report)


def _page(items: list, page: int, page_size: int) -> list:
    start = (page - 1) * page_size
    return items[start:start + page_size]


# --- routes ---------------------------------------------------------------------------

@router.post("", status_code=201, response_model=StoreCreated)
async def create_store(
    body: CreateStoreRequest,
    entity: Entity = Depends(get_session_entity),
    db: AsyncSession = Depends(get_db),
    _: None = Depends(rate_limit_writes),
):
    """Create a store and get its store key. The key is shown once: store it. Needs a
    person signed in on the site with a verified email."""
    _require_person(entity)
    # The account's row lock makes the count and the insert one step, so two
    # concurrent creates cannot both pass the cap.
    await db.execute(select(Entity.id).where(Entity.id == entity.id).with_for_update())
    have = await db.scalar(select(func.count()).select_from(Store)
                           .where(Store.owner_entity_id == entity.id))
    cap = int(settings.store_max_per_account)
    if (have or 0) >= cap:
        raise HTTPException(409, f"An account may have at most {cap} stores")
    raw, digest = svc.new_store_key()
    store = Store(owner_entity_id=entity.id, name=body.name, website=body.website,
                  key_hash=digest)
    db.add(store)
    await db.flush()
    await db.refresh(store)
    return {**_out(store), "store_key": raw}


@router.get("", response_model=StoreList)
async def list_stores(
    entity: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
    _: None = Depends(rate_limit_reads),
):
    """The caller's stores (never their keys)."""
    rows = (await db.execute(select(Store).where(Store.owner_entity_id == entity.id)
                             .order_by(Store.created_at))).scalars().all()
    return {"stores": [_out(s) for s in rows]}


@router.post("/{store_id}/rotate-key", response_model=StoreKeyRotated)
async def rotate_store_key(
    store_id: str,
    entity: Entity = Depends(get_session_entity),
    db: AsyncSession = Depends(get_db),
    _: None = Depends(rate_limit_writes),
):
    """A new store key, shown once. The old key stops working at once. Needs the
    owner signed in on the site."""
    _require_person(entity)
    store = await _owned_store(store_id, entity, db)
    raw, digest = svc.new_store_key()
    store.key_hash = digest
    await db.flush()
    return {"id": str(store.id), "store_key": raw}


@router.post("/{store_id}/catalog", response_model=CatalogSyncReport,
             description=(
                 "Send the store's catalog (ids, or a feed_url). Answers the coverage "
                 "at once: counts over the whole catalog, and this sync's tools with "
                 "their status, a page at a time. Unchecked tools join the scan queue, "
                 "a daily share per store." + _IDEMPOTENCY_NOTE))
async def sync_catalog(
    store_id: str,
    body: CatalogSyncRequest,
    page: int = Query(1, ge=1),
    page_size: int = Query(100, ge=1, le=PAGE_SIZE_MAX),
    x_store_key: str | None = Header(None),
    db: AsyncSession = Depends(get_db),
    _: None = Depends(rate_limit_writes),
):
    store = await _store_by_key(store_id, x_store_key, db)
    now = datetime.now(timezone.utc)
    replace = body.replace
    if body.feed_url is not None:
        try:
            # fetch_feed runs the URL guard on every hop, the first one included,
            # under its timeout and the per-process limit on feed fetches.
            raws = await svc.fetch_feed(body.feed_url, settings=settings)
        except svc.FeedError as exc:
            raise HTTPException(400, f"feed_url refused: {exc}") from None
        store.feed_url = body.feed_url
        store.last_feed_at = now
        store.last_feed_error = None
        replace = True
    else:
        raws = list(body.ids or [])
    try:
        res = await svc.sync_catalog(db, store, raws, replace=replace, now=now,
                                     settings=settings)
    except svc.CatalogTooLargeError as exc:
        raise HTTPException(413, str(exc)) from None
    paused = not svc.lane_running(settings)
    return CatalogSyncReport(
        store_id=str(store.id), counts=CatalogCounts(**res.counts), page=page,
        page_size=page_size,
        items=[_item(e, paused) for e in _page(res.entries, page, page_size)],
        synced_at=now, received=res.received, unique=len(res.entries),
        removed=res.removed)


@router.get("/{store_id}/catalog", response_model=CatalogPage)
async def get_catalog(
    store_id: str,
    status: Status | None = Query(None),
    page: int = Query(1, ge=1),
    page_size: int = Query(100, ge=1, le=PAGE_SIZE_MAX),
    x_store_key: str | None = Header(None),
    entity: Entity | None = Depends(get_optional_entity),
    db: AsyncSession = Depends(get_db),
    _: None = Depends(rate_limit_reads),
):
    """The store's catalog with each tool's status, in the order the store first sent
    it, a page at a time."""
    store = await _reader(store_id, x_store_key, entity, db)
    entries = await _read_entries(db, store, datetime.now(timezone.utc))
    paused = not svc.lane_running(settings)
    shown = [e for e in entries
             if status is None or svc.entry_status(e, paused) == status]
    return CatalogPage(store_id=str(store.id),
                       counts=CatalogCounts(**svc.counts(entries, paused)),
                       page=page, page_size=page_size,
                       items=[_item(e, paused) for e in _page(shown, page, page_size)])


@router.get("/{store_id}/coverage", response_model=CoverageOut)
async def get_coverage(
    store_id: str,
    x_store_key: str | None = Header(None),
    entity: Entity | None = Depends(get_optional_entity),
    db: AsyncSession = Depends(get_db),
    _: None = Depends(rate_limit_reads),
):
    """How much of the store's catalog has an answer, what is queued, a best-case ETA
    for the rest (from the store lane's throughput; see eta_kind), and the last sync
    time."""
    store = await _reader(store_id, x_store_key, entity, db)
    now = datetime.now(timezone.utc)
    entries = await _read_entries(db, store, now)
    await db.flush()
    cov = svc.coverage(entries, now=now, settings=settings, last_sync_at=store.last_sync_at,
                       active_stores=await svc.active_lane_stores(db))
    cov["counts"] = CatalogCounts(**cov["counts"])
    return CoverageOut(store_id=str(store.id), **cov)
