"""Stores send us their whole catalog; we check what is missing over time.

A store (a directory, registry or AI app store) already reads our answers through the
cache-only lookup (``directory_lookup_router``). Here it writes: it sends its catalog
as tool ids (the formats the lookup reads) or a ``feed_url`` we re-read daily. Each
sync normalizes and dedupes the ids, upserts the store's catalog entries and reports
coverage at once.

Unchecked entries join a low-priority lane of the catalog-growth scan queue
(``src/catalog_growth``: ``lane_items`` is merged into pending.json by each ``on``
run, at ``PRIORITY_STORE``, after every new or changed catalog tool). At most
``store_catalog_queue_per_day`` entries per store join the lane per UTC day; the rest
wait for a later day. Stores take turns inside the lane (``state.interleave_sources``
reads the ``lane`` field), so one large catalog cannot hold it. Live checks from users
never go through this queue at all.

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
from urllib.parse import urljoin

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from src.models import Store, StoreCatalogEntry

logger = logging.getLogger(__name__)

# After the catalog-growth priorities (0-1 changed, 2 new, 3 skipped-with-URL).
PRIORITY_STORE = 5
SOURCE = "store"
KEY_PREFIX = "as_store_"
MAX_ID_LENGTH = 512

EntryStatus = Literal["checked", "queued", "waiting", "unsupported"]
STATUSES: tuple[str, ...] = ("checked", "queued", "waiting", "unsupported")


class CatalogTooLargeError(ValueError):
    """The sync would leave the store with more entries than the cap."""


class FeedError(ValueError):
    """The feed could not be read (blocked URL, too large, timeout, bad format)."""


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


def dedupe(raws: list[str]) -> list[Normalized]:
    """Normalized ids, first occurrence kept, blanks dropped, input order kept."""
    seen: set[str] = set()
    out: list[Normalized] = []
    for raw in raws:
        if not isinstance(raw, str) or not raw.strip():
            continue
        n = normalize(raw)
        if n.match_key in seen:
            continue
        seen.add(n.match_key)
        out.append(n)
    return out


# --- status ---------------------------------------------------------------------------

def entry_status(e: StoreCatalogEntry) -> EntryStatus:
    if e.kind is None or e.scan_surface is None:
        return "unsupported"
    if e.checked_at is not None:
        return "checked"
    if e.queued_at is not None:
        return "queued"
    return "waiting"


def _graded(index: dict, match_key: str) -> bool:
    from src.trust_tiers import DECISION_BY_VALUE

    row = index.get(match_key)
    return (row is not None and row.trust_score is not None
            and row.decision in DECISION_BY_VALUE)


def mark_checked(entries: list[StoreCatalogEntry], index: dict, now: datetime) -> int:
    """Stamp ``checked_at`` on entries the lookup now has an answer for."""
    n = 0
    for e in entries:
        if e.checked_at is None and e.kind is not None and _graded(index, e.match_key):
            e.checked_at = now
            n += 1
    return n


def day_start(now: datetime) -> datetime:
    return now.astimezone(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)


def promote(entries: list[StoreCatalogEntry], now: datetime, cap: int) -> int:
    """Move waiting entries into the lane, in ``entries`` order, until the store has
    queued ``cap`` today. Returns how many joined."""
    start = day_start(now)
    today = sum(1 for e in entries if e.queued_at is not None and e.queued_at >= start)
    budget = max(0, cap - today)
    n = 0
    for e in entries:
        if n >= budget:
            break
        if entry_status(e) == "waiting":
            e.queued_at = now
            n += 1
    return n


def counts(entries: list[StoreCatalogEntry]) -> dict[str, int]:
    out = {s: 0 for s in STATUSES}
    for e in entries:
        out[entry_status(e)] += 1
    out["total"] = len(entries)
    return out


async def answer_index(db: AsyncSession) -> dict:
    from src.api.directory_lookup_router import _answer_index

    return await _answer_index(db)


async def load_entries(db: AsyncSession, store_id: Any) -> list[StoreCatalogEntry]:
    return list((await db.execute(
        select(StoreCatalogEntry).where(StoreCatalogEntry.store_id == store_id)
        .order_by(StoreCatalogEntry.created_at, StoreCatalogEntry.match_key)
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
    did not send (a feed is always the whole catalog). Raises ``CatalogTooLargeError``."""
    if settings is None:
        from src.config import settings as _s
        settings = _s
    now = now or datetime.now(timezone.utc)
    items = dedupe(raws)
    cap_items = int(settings.store_catalog_max_items)
    if len(items) > cap_items:
        raise CatalogTooLargeError(f"At most {cap_items} tools per store catalog")
    # One sync per store at a time: the row lock orders concurrent upserts.
    await db.execute(select(Store.id).where(Store.id == store.id).with_for_update())
    existing = {e.match_key: e for e in await load_entries(db, store.id)}
    sent = {n.match_key for n in items}
    kept = len(sent) + (0 if replace else sum(1 for k in existing if k not in sent))
    if kept > cap_items:
        raise CatalogTooLargeError(f"At most {cap_items} tools per store catalog")

    removed = 0
    if replace:
        gone = [k for k in existing if k not in sent]
        if gone:
            removed = len(gone)
            await db.execute(delete(StoreCatalogEntry).where(
                StoreCatalogEntry.store_id == store.id,
                StoreCatalogEntry.match_key.in_(gone)))
            for k in gone:
                existing.pop(k)

    ordered: list[StoreCatalogEntry] = []
    for n in items:
        e = existing.get(n.match_key)
        if e is None:
            e = StoreCatalogEntry(
                store_id=store.id, match_key=n.match_key, raw_id=n.raw_id, kind=n.kind,
                coordinate=n.coordinate, page_key=n.page_key, scan_surface=n.scan_surface,
                scan_owner=n.scan_owner, scan_repo=n.scan_repo, created_at=now,
                last_seen_at=now)
            db.add(e)
            existing[n.match_key] = e
        else:
            e.raw_id = n.raw_id
            e.last_seen_at = now
        ordered.append(e)

    index = index if index is not None else await answer_index(db)
    everything = list(existing.values())
    mark_checked(everything, index, now)
    # This sync's order first (what the store just sent), then older entries.
    rest = [e for e in everything if e.match_key not in sent]
    promote(ordered + rest, now, int(settings.store_catalog_queue_per_day))
    store.last_sync_at = now
    await db.flush()
    return SyncResult(received=len(raws), entries=ordered, removed=removed,
                      counts=counts(everything))


# --- coverage -------------------------------------------------------------------------

def lane_running(settings: Any) -> bool:
    from src.catalog_growth.state import mode_for

    return mode_for("discover", settings) == "on" or mode_for("refresh", settings) == "on"


def coverage(entries: list[StoreCatalogEntry], *, now: datetime, settings: Any,
             last_sync_at: datetime | None) -> dict:
    """Percent covered (checked over the tools we can check), queued, and an ETA.

    The ETA assumes the lane moves the store's daily cap each day: queued entries
    within a day, then ``ceil(waiting / cap)`` more days. It is null when the
    catalog-growth queue is not running (both switches below ``on``)."""
    c = counts(entries)
    supported = c["total"] - c["unsupported"]
    pct = round(100.0 * c["checked"] / supported, 1) if supported else None
    remaining = c["queued"] + c["waiting"]
    cap = max(1, int(settings.store_catalog_queue_per_day))
    eta_days: int | None
    eta_at: datetime | None
    note: str | None = None
    if remaining == 0:
        eta_days, eta_at = 0, None
    elif not lane_running(settings):
        eta_days, eta_at = None, None
        note = "The scan queue is paused; queued tools are checked once it resumes."
    else:
        eta_days = (1 if c["queued"] else 0) + math.ceil(c["waiting"] / cap)
        eta_at = now + timedelta(days=eta_days)
    return {
        "percent_covered": pct, "counts": c, "supported": supported,
        "remaining": remaining, "queue_per_day": cap, "eta_days": eta_days,
        "eta_at": eta_at, "eta_note": note, "last_sync_at": last_sync_at,
    }


# --- the store lane of the catalog-growth queue ----------------------------------------

async def lane_items(
    db: AsyncSession, catalog_index: Any, *, failed: dict[str, str], retry_after_iso: str,
    now: datetime | None = None, settings: Any = None,
) -> list[dict]:
    """Work items for every store's queued entries (after promoting today's share of
    waiting ones). Entries the catalog already lists are stamped checked and skipped;
    entries that failed a scan since ``retry_after_iso`` wait. Commits."""
    if settings is None:
        from src.config import settings as _s
        settings = _s
    now = now or datetime.now(timezone.utc)
    cap = int(getattr(settings, "store_catalog_queue_per_day", 200))
    out: list[dict] = []
    store_ids = (await db.execute(select(Store.id))).scalars().all()
    for sid in store_ids:
        entries = await load_entries(db, sid)
        for e in entries:
            if (e.checked_at is None and e.page_key
                    and catalog_index.has(e.page_key, surface=e.scan_surface,
                                          name=e.scan_repo or "")):
                e.checked_at = now
        promote(entries, now, cap)
        for e in entries:
            if entry_status(e) != "queued":
                continue
            last_fail = failed.get(e.page_key or "")
            if last_fail and last_fail > retry_after_iso:
                continue
            out.append({
                "key": e.page_key, "surface": e.scan_surface, "owner": e.scan_owner,
                "repo": e.scan_repo, "reason": "store", "source": SOURCE,
                "lane": f"store:{sid}", "priority": PRIORITY_STORE, "adoption": 0,
            })
    await db.commit()
    return out


# --- feeds ----------------------------------------------------------------------------

_REDIRECTS = (301, 302, 303, 307, 308)
_MAX_REDIRECTS = 3


def check_feed_url(url: str) -> str:
    """The SSRF guard for a feed URL: https only, no internal or rebinding addresses,
    no credentials. Raises ``FeedError``. Blocking (DNS): call in a thread."""
    from urllib.parse import urlsplit

    from src.ssrf import validate_url_https

    if not isinstance(url, str) or len(url) > 2048:
        raise FeedError("feed_url is too long")
    p = urlsplit(url)
    if p.username or p.password:
        raise FeedError("feed_url must not carry credentials")
    try:
        return validate_url_https(url, field_name="feed_url")
    except ValueError as exc:
        raise FeedError(str(exc)) from None


def parse_feed(body: bytes, content_type: str = "") -> list[str]:
    """A JSON list of ids (strings, or objects with an ``id``), a JSON object with
    ``ids``, or plain text with one id per line (``#`` lines skipped)."""
    text = body.decode("utf-8", errors="replace").lstrip("﻿")
    stripped = text.lstrip()
    if "json" in content_type.lower() or stripped.startswith(("[", "{")):
        try:
            doc = json.loads(text)
        except ValueError:
            raise FeedError("feed is not valid JSON") from None
        if isinstance(doc, dict):
            doc = doc.get("ids")
        if not isinstance(doc, list):
            raise FeedError("feed JSON must be a list of ids or an object with 'ids'")
        out: list[str] = []
        for item in doc:
            if isinstance(item, str):
                out.append(item)
            elif isinstance(item, dict) and isinstance(item.get("id"), str):
                out.append(item["id"])
        return out
    return [ln.strip() for ln in text.splitlines()
            if ln.strip() and not ln.strip().startswith("#")]


async def fetch_feed(url: str, *, settings: Any = None, client: Any = None) -> list[str]:
    """Read a store's feed through the SSRF-safe client: every hop re-checked, the
    body capped at ``store_feed_max_bytes`` and the whole fetch at
    ``store_feed_timeout_seconds``. Raises ``FeedError``."""
    if settings is None:
        from src.config import settings as _s
        settings = _s
    max_bytes = int(settings.store_feed_max_bytes)
    timeout = float(settings.store_feed_timeout_seconds)

    async def _go(c: Any) -> list[str]:
        nonlocal url
        for _ in range(_MAX_REDIRECTS + 1):
            await asyncio.to_thread(check_feed_url, url)
            async with c.stream("GET", url, headers={
                    "Accept": "application/json, text/plain"}) as resp:
                loc = resp.headers.get("location")
                if resp.status_code in _REDIRECTS and loc:
                    url = urljoin(url, loc)
                    continue
                if resp.status_code != 200:
                    raise FeedError(f"feed answered HTTP {resp.status_code}")
                declared = resp.headers.get("content-length")
                if declared and declared.isdigit() and int(declared) > max_bytes:
                    raise FeedError(f"feed is larger than {max_bytes} bytes")
                buf = bytearray()
                async for chunk in resp.aiter_bytes():
                    buf += chunk
                    if len(buf) > max_bytes:
                        raise FeedError(f"feed is larger than {max_bytes} bytes")
                return parse_feed(bytes(buf), resp.headers.get("content-type", ""))
        raise FeedError("feed redirected too many times")

    try:
        async with asyncio.timeout(timeout):
            if client is not None:
                return await _go(client)
            from src.ssrf import ssrf_safe_async_client

            async with ssrf_safe_async_client(timeout=timeout,
                                              follow_redirects=False) as c:
                return await _go(c)
    except FeedError:
        raise
    except TimeoutError:
        raise FeedError("feed timed out") from None
    except ValueError as exc:  # a blocked hop from the pinned transport
        raise FeedError(str(exc)[:200]) from None
    except Exception as exc:
        logger.debug("feed fetch failed", exc_info=True)
        raise FeedError(f"feed could not be fetched ({type(exc).__name__})") from None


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
