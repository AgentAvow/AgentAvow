"""Stores send us their whole catalog; we check what is missing over time.

A store (a directory, registry or AI app store) already reads our answers through the
cache-only lookup (``directory_lookup_router``). Here it writes: it sends its catalog
as tool ids (the formats the lookup reads) or a ``feed_url`` we re-read daily. Each
sync normalizes and dedupes the ids, upserts the store's catalog entries and reports
coverage at once.

Unchecked entries join a low-priority lane of the catalog-growth scan queue
(``src/catalog_growth``: ``lane_items`` is merged into pending.json by each ``on``
run, at ``PRIORITY_STORE``, after every new or changed catalog tool). Two caps:

* per store: at most ``store_catalog_queue_per_day`` entries join the lane per UTC
  day (a counter on the store, so dropping entries never frees the day's share); the
  rest wait for a later day;
* per run: one catalog run takes at most ``store_lane_max_items_per_run`` entries from
  all stores together, read with a SQL LIMIT, stores taking turns (round-robin by
  store, the least recently handed out first).

Live checks from users never go through this queue at all. While catalog growth is
off, queued entries read as ``paused``.

"Checked" means the lookup has an answer for the tool (the same index the lookup and
Browse read), so a store's coverage and its widgets always agree.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import math
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Literal
from urllib.parse import urljoin, urlsplit

from sqlalchemy import and_, delete, exists, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from src.models import Store, StoreCatalogEntry

logger = logging.getLogger(__name__)

# After the catalog-growth priorities (0-1 changed, 2 new, 3 skipped-with-URL).
PRIORITY_STORE = 5
SOURCE = "store"
KEY_PREFIX = "as_store_"
MAX_ID_LENGTH = 512
# A sync (or feed) may send at most this many times the catalog cap in raw ids;
# anything longer is refused before a single id is read.
RAW_IDS_FACTOR = 2

EntryStatus = Literal["checked", "queued", "paused", "waiting", "unsupported"]
STATUSES: tuple[str, ...] = ("checked", "queued", "paused", "waiting", "unsupported")

E = StoreCatalogEntry


class CatalogTooLargeError(ValueError):
    """The sync would leave the store with more entries than the cap."""


class FeedError(ValueError):
    """The feed could not be read. The message is safe to show the store."""


FEED_URL_REFUSED = ("feed_url must be a public https:// URL on port 443, "
                    "without credentials")
FEED_UNREACHABLE = "the feed could not be fetched"


# --- keys -----------------------------------------------------------------------------

def hash_key(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def new_store_key() -> tuple[str, str]:
    """(plaintext key, its SHA-256 hex). The plaintext is shown once, never stored."""
    raw = f"{KEY_PREFIX}{secrets.token_hex(24)}"
    return raw, hash_key(raw)


def key_matches(store: Store, raw: str | None) -> bool:
    if not raw:
        return False
    return hmac.compare_digest(store.key_hash, hash_key(raw))


# --- normalizing ids ------------------------------------------------------------------

@dataclass(frozen=True)
class Normalized:
    match_key: str
    raw_id: str
    kind: str | None = None
    coordinate: str | None = None
    page_key: str | None = None
    scan_surface: str | None = None
    scan_owner: str | None = None
    scan_repo: str | None = None


def normalize(raw: str) -> Normalized:
    """One id, read the lookup's way (``parse_tool_id``), plus the catalog-growth work
    item that would scan it (``row_key_and_target``: the catalog's own page key)."""
    from src.api.directory_lookup_router import parse_tool_id
    from src.catalog_growth.index import row_key_and_target

    s = (raw or "").strip()
    target = parse_tool_id(s) if len(s) <= MAX_ID_LENGTH else None
    if target is None:
        return Normalized(match_key=f"invalid:{s[:MAX_ID_LENGTH]}", raw_id=s[:MAX_ID_LENGTH])
    coord = target.coordinate
    if target.kind == "github":
        key, scan = row_key_and_target("github", coord, coord)
    elif target.kind == "mcp":
        ep = coord[len("mcp:"):]
        key, scan = row_key_and_target("mcp", ep, None, ep)
    else:
        key, scan = row_key_and_target(target.kind, coord.partition(":")[2])
    return Normalized(
        match_key=target.key, raw_id=s, kind=target.kind, coordinate=coord,
        page_key=key if scan else None,
        scan_surface=scan[0] if scan else None,
        scan_owner=scan[1] if scan else None,
        scan_repo=scan[2] if scan else None,
    )


def dedupe(raws: list[str], limit: int | None = None) -> list[Normalized]:
    """Normalized ids, first occurrence kept, blanks dropped, input order kept. Stops
    once it holds ``limit + 1`` distinct ids (enough to know the cap is passed)."""
    seen: set[str] = set()
    out: list[Normalized] = []
    for raw in raws:
        if limit is not None and len(out) > limit:
            break
        if not isinstance(raw, str) or not raw.strip():
            continue
        n = normalize(raw)
        if n.match_key in seen:
            continue
        seen.add(n.match_key)
        out.append(n)
    return out


# --- status ---------------------------------------------------------------------------

def entry_status(e: StoreCatalogEntry, paused: bool = False) -> EntryStatus:
    if e.kind is None or e.scan_surface is None:
        return "unsupported"
    if e.checked_at is not None:
        return "checked"
    if e.queued_at is not None:
        return "paused" if paused else "queued"
    return "waiting"


def _graded(index: dict, match_key: str) -> bool:
    from src.trust_tiers import DECISION_BY_VALUE

    row = index.get(match_key)
    return (row is not None and row.trust_score is not None
            and row.decision in DECISION_BY_VALUE)


def mark_checked(entries: list[StoreCatalogEntry], index: dict, now: datetime) -> int:
    """Stamp ``checked_at`` on entries the lookup now has an answer for. Call it under
    the store's row lock (``lock_store``)."""
    n = 0
    for e in entries:
        if e.checked_at is None and e.kind is not None and _graded(index, e.match_key):
            e.checked_at = now
            n += 1
    return n


def _budget_left(store: Store, now: datetime, cap: int) -> int:
    today = now.astimezone(timezone.utc).date()
    used = (store.queue_day_count or 0) if store.queue_day == today else 0
    return max(0, cap - used)


def _spend(store: Store, now: datetime, n: int) -> None:
    today = now.astimezone(timezone.utc).date()
    if store.queue_day != today:
        store.queue_day, store.queue_day_count = today, 0
    store.queue_day_count = (store.queue_day_count or 0) + n


def promote(store: Store, entries: list[StoreCatalogEntry], now: datetime, cap: int) -> int:
    """Move waiting entries into the lane, in ``entries`` order, while the store has
    budget left today. The budget is the store's own counter, so entries dropped later
    never give it back. Returns how many joined."""
    budget = _budget_left(store, now, cap)
    n = 0
    for e in entries:
        if n >= budget:
            break
        if entry_status(e) == "waiting":
            e.queued_at = now
            n += 1
    if n:
        _spend(store, now, n)
    return n


def counts(entries: list[StoreCatalogEntry], paused: bool = False) -> dict[str, int]:
    out = {s: 0 for s in STATUSES}
    for e in entries:
        out[entry_status(e, paused)] += 1
    out["total"] = len(entries)
    return out


async def answer_index(db: AsyncSession) -> dict:
    from src.api.directory_lookup_router import _answer_index

    return await _answer_index(db)


async def lock_store(db: AsyncSession, store_id: Any) -> None:
    """The store's row lock: syncs, reads that stamp ``checked_at`` and the lane take
    it, so no two of them change one store's entries at once."""
    await db.execute(select(Store.id).where(Store.id == store_id).with_for_update())


async def load_entries(db: AsyncSession, store_id: Any) -> list[StoreCatalogEntry]:
    return list((await db.execute(
        select(E).where(E.store_id == store_id).order_by(E.seq, E.created_at, E.match_key)
    )).scalars().all())


# --- sync -----------------------------------------------------------------------------

@dataclass
class SyncResult:
    received: int
    entries: list[StoreCatalogEntry]   # this sync's entries, in the order sent
    removed: int
    counts: dict[str, int]             # over the store's whole catalog


async def sync_catalog(
    db: AsyncSession, store: Store, raws: list[str], *, replace: bool,
    now: datetime | None = None, settings: Any = None, index: dict | None = None,
) -> SyncResult:
    """Upsert ``raws`` into the store's catalog. ``replace`` drops entries this sync
    did not send (a feed is always the whole catalog). Raises
    ``CatalogTooLargeError``."""
    if settings is None:
        from src.config import settings as _s
        settings = _s
    now = now or datetime.now(timezone.utc)
    cap_items = int(settings.store_catalog_max_items)
    too_large = f"At most {cap_items} tools per store catalog"
    if len(raws) > RAW_IDS_FACTOR * cap_items:
        raise CatalogTooLargeError(too_large)
    items = dedupe(raws, limit=cap_items)
    if len(items) > cap_items:
        raise CatalogTooLargeError(too_large)
    await lock_store(db, store.id)
    existing = {e.match_key: e for e in await load_entries(db, store.id)}
    sent = {n.match_key for n in items}
    kept = len(sent) + (0 if replace else sum(1 for k in existing if k not in sent))
    if kept > cap_items:
        raise CatalogTooLargeError(too_large)

    removed = 0
    if replace:
        gone = [k for k in existing if k not in sent]
        if gone:
            removed = len(gone)
            await db.execute(delete(E).where(E.store_id == store.id,
                                             E.match_key.in_(gone)))
            for k in gone:
                existing.pop(k)

    next_seq = max((e.seq or 0 for e in existing.values()), default=0) + 1
    ordered: list[StoreCatalogEntry] = []
    for n in items:
        e = existing.get(n.match_key)
        if e is None:
            e = E(store_id=store.id, match_key=n.match_key, seq=next_seq, raw_id=n.raw_id,
                  kind=n.kind, coordinate=n.coordinate, page_key=n.page_key,
                  scan_surface=n.scan_surface, scan_owner=n.scan_owner,
                  scan_repo=n.scan_repo, created_at=now, last_seen_at=now)
            next_seq += 1
            db.add(e)
            existing[n.match_key] = e
        else:
            e.raw_id = n.raw_id
            e.last_seen_at = now
        ordered.append(e)

    index = index if index is not None else await answer_index(db)
    everything = sorted(existing.values(), key=lambda x: x.seq or 0)
    mark_checked(everything, index, now)
    # This sync's order first (what the store just sent), then older entries.
    rest = [e for e in everything if e.match_key not in sent]
    promote(store, ordered + rest, now, int(settings.store_catalog_queue_per_day))
    store.last_sync_at = now
    await db.flush()
    return SyncResult(received=len(raws), entries=ordered, removed=removed,
                      counts=counts(everything, paused=not lane_running(settings)))


# --- coverage -------------------------------------------------------------------------

def lane_runs_per_day(settings: Any) -> float:
    """Catalog runs a day that read the store lane: the refresh job daily, discovery
    weekly. 0 when both are below ``on`` or the per-run lane cap is 0."""
    from src.catalog_growth.state import mode_for

    if int(getattr(settings, "store_lane_max_items_per_run", 50)) <= 0:
        return 0.0
    return ((1.0 if mode_for("refresh", settings) == "on" else 0.0)
            + (1.0 / 7 if mode_for("discover", settings) == "on" else 0.0))


def lane_running(settings: Any) -> bool:
    return lane_runs_per_day(settings) > 0


async def active_lane_stores(db: AsyncSession) -> int:
    """Stores with at least one tool still to check (they share the lane)."""
    return int(await db.scalar(
        select(func.count(func.distinct(E.store_id))).where(
            E.checked_at.is_(None), E.kind.is_not(None), E.scan_surface.is_not(None))
    ) or 0)


def coverage(entries: list[StoreCatalogEntry], *, now: datetime, settings: Any,
             last_sync_at: datetime | None, active_stores: int = 1) -> dict:
    """Percent covered (checked over the tools we can check), queued, and an ETA.

    The ETA follows the lane's real throughput: ``store_lane_max_items_per_run`` per
    catalog run times the runs a day, shared evenly by the stores with tools still to
    check, and never more than the store's own daily cap. It is a best case
    (``eta_kind``): it assumes every tool handed to the queue is scanned that run,
    while store tools wait behind catalog work inside each run's scan budget. It is
    null while catalog growth is off (queued tools read as ``paused`` then)."""
    paused = not lane_running(settings)
    c = counts(entries, paused=paused)
    supported = c["total"] - c["unsupported"]
    pct = round(100.0 * c["checked"] / supported, 1) if supported else None
    remaining = c["queued"] + c["paused"] + c["waiting"]
    cap = max(1, int(settings.store_catalog_queue_per_day))
    lane_per_day = (int(getattr(settings, "store_lane_max_items_per_run", 50))
                    * lane_runs_per_day(settings))
    rate = min(float(cap), lane_per_day / max(1, active_stores))
    eta_days: int | None
    eta_at: datetime | None = None
    note: str | None = None
    if remaining == 0:
        eta_days = 0
    elif paused or rate <= 0:
        eta_days = None
        note = "The scan queue is paused; queued tools are checked once it resumes."
    else:
        # The epsilon keeps float noise (50/7 a day) from adding a day.
        eta_days = max(1, math.ceil(remaining / rate - 1e-9))
        eta_at = now + timedelta(days=eta_days)
    return {
        "percent_covered": pct, "counts": c, "supported": supported,
        "remaining": remaining, "queue_per_day": cap,
        "lane_per_day": round(rate, 2), "eta_days": eta_days, "eta_at": eta_at,
        "eta_kind": "best_case", "eta_note": note, "last_sync_at": last_sync_at,
    }


# --- the store lane of the catalog-growth queue ----------------------------------------

def _supported_open():
    return and_(E.checked_at.is_(None), E.kind.is_not(None), E.scan_surface.is_not(None),
                E.page_key.is_not(None))


async def _promote_all(db: AsyncSession, now: datetime, cap: int) -> None:
    """Today's share of waiting entries joins the lane, store by store, each under its
    row lock (a store a sync holds right now is skipped until the next run)."""
    waiting = exists().where(E.store_id == Store.id, E.queued_at.is_(None), _supported_open())
    stores = (await db.execute(
        select(Store).where(waiting).with_for_update(skip_locked=True))).scalars().all()
    for store in stores:
        budget = _budget_left(store, now, cap)
        if budget <= 0:
            continue
        ids = (select(E.id).where(E.store_id == store.id, E.queued_at.is_(None),
                                  _supported_open())
               .order_by(E.seq).limit(budget))
        res = await db.execute(update(E).where(E.id.in_(ids)).values(queued_at=now)
                               .execution_options(synchronize_session=False))
        if res.rowcount:
            _spend(store, now, int(res.rowcount))


async def lane_items(
    db: AsyncSession, catalog_index: Any, *, failed: dict[str, str], retry_after_iso: str,
    now: datetime | None = None, settings: Any = None, answers: dict | None = None,
) -> list[dict]:
    """Work items for at most ``store_lane_max_items_per_run`` queued entries across
    all stores (after promoting today's share of waiting ones). SQL picks them, LIMIT
    included, round-robin by store and least recently handed out first, so memory
    stays bounded whatever the table holds.

    An entry with a graded answer (``answers``: the lookup's index, the rule
    ``mark_checked`` uses) is stamped checked. One the catalog lists without an
    answer yet is not handed out (the catalog's own jobs own it) and not stamped.
    Entries that failed a scan since ``retry_after_iso`` are skipped this run. Every
    entry looked at goes to the back of its store's turn.

    Writes only rows of stores whose row lock it holds (taken with SKIP LOCKED, the
    lock a sync takes first), so the lane never waits on, or deadlocks with, a sync;
    a store being synced right now gets its turn next run. Commits."""
    if settings is None:
        from src.config import settings as _s
        settings = _s
    now = now or datetime.now(timezone.utc)
    limit = int(getattr(settings, "store_lane_max_items_per_run", 50))
    if limit <= 0:
        return []
    await _promote_all(db, now, int(getattr(settings, "store_catalog_queue_per_day", 200)))

    rn = func.row_number().over(
        partition_by=E.store_id, order_by=(E.lane_at.asc().nulls_first(), E.seq)).label("rn")
    sub = (select(E.id, E.store_id, E.match_key, E.page_key, E.scan_surface, E.scan_owner,
                  E.scan_repo, E.lane_at, rn)
           .where(E.queued_at.is_not(None), _supported_open()).subquery())
    picked = (await db.execute(
        select(sub).order_by(sub.c.rn, sub.c.lane_at.asc().nulls_first(), sub.c.store_id)
        .limit(limit))).all()
    # The stores' row locks first (the order a sync takes them in), skipping any a sync
    # holds; then only those stores' rows are written.
    held: set[Any] = set()
    if picked:
        held = set((await db.execute(
            select(Store.id).where(Store.id.in_({r.store_id for r in picked}))
            .order_by(Store.id).with_for_update(skip_locked=True))).scalars().all())
    rows = [r for r in picked if r.store_id in held]
    if answers is None:
        answers = await answer_index(db) if rows else {}

    out: list[dict] = []
    checked: list[Any] = []
    for r in rows:
        if _graded(answers, r.match_key):
            checked.append(r.id)
            continue
        if catalog_index.has(r.page_key, surface=r.scan_surface, name=r.scan_repo or ""):
            continue
        last_fail = failed.get(r.page_key)
        if last_fail and last_fail > retry_after_iso:
            continue
        out.append({
            "key": r.page_key, "surface": r.scan_surface, "owner": r.scan_owner,
            "repo": r.scan_repo, "reason": "store", "source": SOURCE,
            "lane": f"store:{r.store_id}", "priority": PRIORITY_STORE, "adoption": 0,
        })
    # By id, so a row a sync deleted meanwhile is simply not updated.
    if rows:
        await db.execute(update(E).where(E.id.in_(sorted(r.id for r in rows)))
                         .values(lane_at=now).execution_options(synchronize_session=False))
    if checked:
        await db.execute(update(E).where(E.id.in_(checked), E.checked_at.is_(None))
                         .values(checked_at=now).execution_options(synchronize_session=False))
    await db.commit()
    return out


# --- feeds ----------------------------------------------------------------------------

_REDIRECTS = (301, 302, 303, 307, 308)
_MAX_REDIRECTS = 3

# One semaphore per event loop (tests run many loops; the app runs one per worker),
# sized by ``store_feed_concurrency``: at most that many feed fetches at once.
_FEED_SLOTS: dict[int, tuple[asyncio.AbstractEventLoop, asyncio.Semaphore]] = {}


def feed_slots(settings: Any) -> asyncio.Semaphore:
    loop = asyncio.get_running_loop()
    entry = _FEED_SLOTS.get(id(loop))
    if entry is None or entry[0] is not loop:
        _FEED_SLOTS.clear()
        size = max(1, int(getattr(settings, "store_feed_concurrency", 2)))
        entry = (loop, asyncio.Semaphore(size))
        _FEED_SLOTS[id(loop)] = entry
    return entry[1]


def check_feed_url(url: str) -> str:
    """The SSRF guard for a feed URL: https on port 443 only, no internal or
    rebinding addresses, no credentials. Raises ``FeedError`` with one generic
    message. Blocking (DNS): call in a thread."""
    from src.ssrf import validate_url_https

    if not isinstance(url, str) or len(url) > 2048:
        raise FeedError(FEED_URL_REFUSED)
    try:
        p = urlsplit(url)
        port = p.port
    except ValueError:
        raise FeedError(FEED_URL_REFUSED) from None
    if p.username or p.password or port not in (None, 443):
        raise FeedError(FEED_URL_REFUSED)
    try:
        return validate_url_https(url, field_name="feed_url")
    except ValueError:
        raise FeedError(FEED_URL_REFUSED) from None


def parse_feed(body: bytes, content_type: str = "", limit: int | None = None) -> list[str]:
    """A JSON list of ids (strings, or objects with an ``id``), a JSON object with
    ``ids``, or plain text with one id per line (``#`` lines skipped). Stops after
    ``limit + 1`` ids (enough for the caller to refuse the feed)."""
    text = body.decode("utf-8", errors="replace").lstrip("﻿")
    stripped = text.lstrip()
    out: list[str] = []
    stop = None if limit is None else limit + 1
    if "json" in content_type.lower() or stripped.startswith(("[", "{")):
        try:
            doc = json.loads(text)
        except (ValueError, RecursionError):
            raise FeedError("the feed is not valid JSON") from None
        if isinstance(doc, dict):
            doc = doc.get("ids")
        if not isinstance(doc, list):
            raise FeedError("the feed JSON must be a list of ids or an object with 'ids'")
        for item in doc:
            if stop is not None and len(out) >= stop:
                break
            if isinstance(item, str):
                out.append(item)
            elif isinstance(item, dict) and isinstance(item.get("id"), str):
                out.append(item["id"])
        return out
    for ln in text.splitlines():
        if stop is not None and len(out) >= stop:
            break
        s = ln.strip()
        if s and not s.startswith("#"):
            out.append(s)
    return out


async def fetch_feed(url: str, *, settings: Any = None, client: Any = None) -> list[str]:
    """Read a store's feed through the SSRF-safe client: at most
    ``store_feed_concurrency`` fetches at once per process (the route and the daily
    job both come through here), every hop re-checked (hop 0 included, DNS in the
    guard's own thread pool), port 443 only, no compression
    (``Accept-Encoding: identity``; any other ``Content-Encoding`` is refused and the
    raw bytes are read, never decoded), the body capped at ``store_feed_max_bytes``
    and the whole fetch (DNS and the wait for a slot included) at
    ``store_feed_timeout_seconds``. Raises ``FeedError`` with a generic message."""
    if settings is None:
        from src.config import settings as _s
        settings = _s
    max_bytes = int(settings.store_feed_max_bytes)
    timeout = float(settings.store_feed_timeout_seconds)
    max_ids = RAW_IDS_FACTOR * int(getattr(settings, "store_catalog_max_items", 10_000))

    async def _go(c: Any) -> list[str]:
        nonlocal url
        from src.ssrf import run_dns

        for hop in range(_MAX_REDIRECTS + 1):
            try:
                await run_dns(check_feed_url, url)
            except FeedError:
                if hop == 0:
                    raise
                raise FeedError(FEED_UNREACHABLE) from None
            async with c.stream("GET", url, headers={
                    "Accept": "application/json, text/plain",
                    "Accept-Encoding": "identity"}) as resp:
                loc = resp.headers.get("location")
                if resp.status_code in _REDIRECTS and loc:
                    url = urljoin(url, loc)
                    continue
                if resp.status_code != 200:
                    raise FeedError(FEED_UNREACHABLE)
                enc = resp.headers.get("content-encoding", "").strip().lower()
                if enc not in ("", "identity"):
                    raise FeedError("the feed must be sent uncompressed")
                declared = resp.headers.get("content-length")
                if declared and declared.isdigit() and int(declared) > max_bytes:
                    raise FeedError(f"the feed is larger than {max_bytes} bytes")
                buf = bytearray()
                async for chunk in resp.aiter_raw():
                    buf += chunk
                    if len(buf) > max_bytes:
                        raise FeedError(f"the feed is larger than {max_bytes} bytes")
                return parse_feed(bytes(buf), resp.headers.get("content-type", ""),
                                  limit=max_ids)
        raise FeedError(FEED_UNREACHABLE)

    try:
        # The wait for a slot counts against the timeout too: a busy process answers
        # "could not be fetched" instead of queueing requests without end.
        async with asyncio.timeout(timeout), feed_slots(settings):
            if client is not None:
                return await _go(client)
            from src.ssrf import ssrf_safe_async_client

            async with ssrf_safe_async_client(timeout=timeout,
                                              follow_redirects=False) as c:
                return await _go(c)
    except FeedError:
        raise
    except Exception:
        logger.debug("feed fetch failed", exc_info=True)
        raise FeedError(FEED_UNREACHABLE) from None


async def sync_feed(db: AsyncSession, store: Store, *, settings: Any = None,
                    now: datetime | None = None) -> SyncResult | None:
    """Re-read one store's feed and sync it as the whole catalog. Records the error on
    the store instead of raising. None when it failed."""
    now = now or datetime.now(timezone.utc)
    store.last_feed_at = now
    try:
        ids = await fetch_feed(store.feed_url, settings=settings)
        res = await sync_catalog(db, store, ids, replace=True, now=now, settings=settings)
    except (FeedError, CatalogTooLargeError) as exc:
        store.last_feed_error = str(exc)[:200]
        return None
    store.last_feed_error = None
    return res


async def run_daily_feeds(settings: Any = None) -> dict:
    """The daily job: re-read every store's feed (``store_feed_sync_enabled``)."""
    if settings is None:
        from src.config import settings as _s
        settings = _s
    if not settings.store_feed_sync_enabled:
        return {"enabled": False}
    from src.database import async_session

    async with async_session() as db:
        ids = (await db.execute(
            select(Store.id).where(Store.feed_url.is_not(None)))).scalars().all()
    done = failed = 0
    for sid in ids:
        async with async_session() as db:
            try:
                store = await db.get(Store, sid)
                if store is None or not store.feed_url:
                    continue
                res = await sync_feed(db, store, settings=settings)
                await db.commit()
                if res is None:
                    failed += 1
                else:
                    done += 1
            except Exception:
                await db.rollback()
                failed += 1
                logger.exception("store feed sync failed for store %s", sid)
    logger.info("store feeds: %d synced, %d failed", done, failed)
    return {"enabled": True, "synced": done, "failed": failed}
