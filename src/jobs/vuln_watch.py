"""Vulnerability watch, lane 1: new advisories -> stored answers they may change (#689).

Design and decisions: ``docs/research/vuln-watch-design-2026-12.md`` (Kenne, #690).
Each tick:

1. reads OSV's per-ecosystem ``modified_id.csv`` (newest first) down to the cursor
   saved last tick, and hydrates the new or changed records (capped);
2. matches each record's affected packages against stored answers: repo scans by
   their dependency index (``scan_dependencies``, #697) and package rows by name;
3. ranks the matches: ``now`` (critical severity, known-malicious ``MAL-``, or a CVE on
   CISA's KEV list) before ``daily`` (everything else);
4. adds them to the pending re-scan list (Redis, capped at ``vuln_watch_max_pending``)
   and emails the admin a short digest of what is new.

Approval-first (decision 1): this job never re-scans and never changes an answer. A
separate, reviewed step re-scans the approved rows. Fail-open throughout: a feed or
DB error skips that part of the tick and keeps the cursor, so nothing is lost.
Off unless ``vuln_watch_enabled``.
"""
from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import asdict, dataclass

import httpx

from src.scanner.lockfiles import ECO_CRATES, ECO_GO, ECO_NPM, ECO_PYPI, Dep
from src.scanner.supply_chain import (
    OSV_VULN_URL,
    _cve_ids,
    fetch_kev_ids,
    is_malicious,
    pinned_version_is_fixed,
    severity_for_vuln,
)

logger = logging.getLogger(__name__)

MODIFIED_CSV_URL = "https://storage.googleapis.com/osv-vulnerabilities/{eco}/modified_id.csv"
WATCHED_ECOSYSTEMS = (ECO_NPM, ECO_PYPI, ECO_CRATES, ECO_GO)
# Stored package rows (community_scans.surface) per OSV ecosystem.
_PACKAGE_SURFACE = {ECO_NPM: "npm", ECO_PYPI: "pypi", ECO_CRATES: "crates"}
CURSOR_KEY = "vulnwatch:cursor:{eco}"
PENDING_KEY = "vulnwatch:pending"
_MAX_NEW_PER_ECO = 500     # changed ids read per ecosystem per tick
_MAX_HYDRATE = 300         # records fetched per tick, all ecosystems
_HTTP_TIMEOUT = 20.0


@dataclass(frozen=True)
class Candidate:
    """One stored answer an advisory may change."""

    full_name: str
    surface: str
    advisory: str
    package: str          # "eco:name@version" that matched ("eco:name" for a package row)
    priority: str         # "now" | "daily"
    reason: str           # "KEV CVE-…" | "critical" | "known-malicious" | "<severity>"
    dev: bool = False


# --------------------------------------------------------------------------- pure

def parse_modified_csv(text: str, cursor: str | None, limit: int = _MAX_NEW_PER_ECO
                       ) -> tuple[list[str], str | None]:
    """(ids modified after ``cursor``, new cursor). The file is newest first:
    ``<RFC3339 timestamp>,<id>`` per line. With no cursor (first run) nothing is
    returned and the cursor is set to the newest line, so a first tick never floods."""
    ids: list[str] = []
    newest: str | None = None
    for line in text.splitlines():
        ts, _, vid = line.strip().partition(",")
        if not ts or not vid:
            continue
        if newest is None:
            newest = ts
        if cursor is None or ts <= cursor:
            break
        ids.append(vid.split("/")[-1])
        if len(ids) >= limit:
            break
    return ids, (newest or cursor)


def rank(record: dict, kev_ids: frozenset[str] | set[str]) -> tuple[str, str]:
    """(priority, reason): KEV, known-malicious and critical re-scan now (decision 3)."""
    kev = sorted(_cve_ids(record) & set(kev_ids))
    if kev:
        return "now", f"KEV {kev[0]}"
    if is_malicious(record):
        return "now", "known-malicious"
    sev = severity_for_vuln(record)
    return ("now", "critical") if sev == "critical" else ("daily", sev or "unknown")


def affected_packages(record: dict, ecosystem: str) -> list[str]:
    """Package names in ``ecosystem`` the record lists as affected."""
    out: list[str] = []
    for aff in record.get("affected") or []:
        pkg = (aff or {}).get("package") or {}
        if pkg.get("ecosystem") == ecosystem and pkg.get("name"):
            if pkg["name"] not in out:
                out.append(pkg["name"])
    return out


def is_affected(record: dict, ecosystem: str, name: str, version: str) -> bool:
    """Keeps OSV's match unless the record shows beyond doubt the version is fixed."""
    return not pinned_version_is_fixed(record, Dep(ecosystem, name, version))


def merge_pending(existing: list[dict], new: list[Candidate], cap: int) -> list[dict]:
    """Pending list: one entry per (full_name, advisory), ``now`` first, then oldest
    first within a priority; capped (decision 2)."""
    seen = {(e.get("full_name"), e.get("advisory")) for e in existing}
    merged = list(existing)
    for c in new:
        if (c.full_name, c.advisory) not in seen:
            seen.add((c.full_name, c.advisory))
            merged.append(asdict(c))
    merged.sort(key=lambda e: 0 if e.get("priority") == "now" else 1)  # stable
    return merged[:cap]


# --------------------------------------------------------------------------- I/O

async def _fetch_changed(client: httpx.AsyncClient, redis, eco: str) -> list[str]:
    key = CURSOR_KEY.format(eco=eco)
    cursor = await redis.get(key)
    if isinstance(cursor, bytes):
        cursor = cursor.decode()
    resp = await client.get(MODIFIED_CSV_URL.format(eco=eco), timeout=_HTTP_TIMEOUT)
    resp.raise_for_status()
    ids, new_cursor = parse_modified_csv(resp.text, cursor)
    if new_cursor and new_cursor != cursor:
        await redis.set(key, new_cursor)
    return ids


async def _hydrate(client: httpx.AsyncClient, vid: str) -> dict | None:
    try:
        resp = await client.get(OSV_VULN_URL.format(vuln_id=vid), timeout=_HTTP_TIMEOUT)
        return resp.json() if resp.status_code == 200 else None
    except (httpx.HTTPError, ValueError):
        return None


async def match_record(db, record: dict, eco: str, kev_ids) -> list[Candidate]:
    """Stored answers this record may change: repo scans whose dependency index pins an
    affected version, and stored package rows of an affected package."""
    from sqlalchemy import func, select

    from src.models import CommunityScan, ScanDependency

    vid = str(record.get("id", ""))
    priority, reason = rank(record, kev_ids)
    names = affected_packages(record, eco)
    if not vid or not names:
        return []
    from src.package_names import canonical_package_name
    from src.scanner.dependency_index import index_name
    from src.scanner.supply_chain import _RANGE_READABLE_ECOSYSTEMS

    out: list[Candidate] = []
    # A version this ecosystem's ranges can't be read for (Go) always "matches"; list
    # those only when they're urgent, so they don't push readable hits off the list.
    if eco not in _RANGE_READABLE_ECOSYSTEMS and priority != "now":
        dep_names: list[str] = []
    else:
        dep_names = sorted({index_name(eco, n) for n in names})
    deps = [] if not dep_names else (await db.execute(select(
        ScanDependency.full_name, ScanDependency.surface, ScanDependency.name,
        ScanDependency.version, ScanDependency.dev,
    ).where(ScanDependency.ecosystem == eco, ScanDependency.name.in_(dep_names)))).all()
    for full_name, surface, name, version, dev in deps:
        # A dev-only dep is never graded; it can only change what a scan shows when
        # the CVE is known-exploited (ADR 0011). Anything else would be a no-op re-scan.
        if dev and not reason.startswith("KEV"):
            continue
        if is_affected(record, eco, name, version):
            out.append(Candidate(full_name, surface, vid, f"{eco}:{name}@{version}",
                                 priority, reason, bool(dev)))
    surface = _PACKAGE_SURFACE.get(eco)
    if surface:
        rows = (await db.execute(select(CommunityScan.full_name).where(
            CommunityScan.surface == surface,
            func.lower(CommunityScan.repo).in_(
                sorted({canonical_package_name(surface, n).lower() for n in names})),
        ))).all()
        for (full_name,) in rows:
            out.append(Candidate(full_name, surface, vid, f"{eco}:{full_name}",
                                 priority, reason))
    return out


async def run_tick(db, redis, client: httpx.AsyncClient, *, max_pending: int = 50
                   ) -> list[Candidate]:
    """One pass. Returns the candidates newly found (already merged into the list)."""
    kev = await fetch_kev_ids(client) or frozenset()
    found: list[Candidate] = []
    budget = _MAX_HYDRATE
    for eco in WATCHED_ECOSYSTEMS:
        try:
            ids = await _fetch_changed(client, redis, eco)
        except Exception:  # noqa: BLE001 — one feed down never stops the others
            logger.warning("vuln watch: %s feed unreadable", eco, exc_info=True)
            continue
        for vid in ids[:budget]:
            record = await _hydrate(client, vid)
            budget -= 1
            if record:
                try:
                    found.extend(await match_record(db, record, eco, kev))
                except Exception:  # noqa: BLE001
                    logger.warning("vuln watch: match failed for %s", vid, exc_info=True)
        if budget <= 0:
            break
    if found:
        raw = await redis.get(PENDING_KEY)
        existing = json.loads(raw) if raw else []
        await redis.set(PENDING_KEY, json.dumps(merge_pending(existing, found, max_pending)))
    return found


def select_approved(pending: list[dict], spec: str) -> tuple[list[dict], list[dict]]:
    """(approved, still pending) for an approval spec: ``all``, ``now`` (every ``now``
    entry), advisory ids ``GHSA-…,MAL-…`` (every entry for that advisory), or 1-based
    positions ``1,3,5`` as the list prints them. Prefer ids: positions refer to the list
    at run time, and a watch pass in between can shift them."""
    spec = (spec or "").strip().lower()
    if spec == "all":
        return list(pending), []
    if spec == "now":
        return ([e for e in pending if e.get("priority") == "now"],
                [e for e in pending if e.get("priority") != "now"])
    picks: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if part.isdigit():
            if 1 <= int(part) <= len(pending):
                picks.add(int(part) - 1)
        elif part:
            picks.update(i for i, e in enumerate(pending)
                         if str(e.get("advisory") or "").lower() == part)
    return ([e for i, e in enumerate(pending) if i in picks],
            [e for i, e in enumerate(pending) if i not in picks])


def unmatched_parts(pending: list[dict], spec: str) -> list[str]:
    """Parts of an approval spec that pick nothing (a typo'd advisory id, a position
    past the end), so the script can say so instead of a bare "0 of 0"."""
    spec = (spec or "").strip()
    if spec.lower() in ("all", "now"):
        return []
    ids = {str(e.get("advisory") or "").lower() for e in pending}
    out = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if part.isdigit():
            if not 1 <= int(part) <= len(pending):
                out.append(part)
        elif part.lower() not in ids:
            out.append(part)
    return out


def pending_pair(e: dict) -> tuple[str, str]:
    """What identifies a pending entry: the stored answer and the advisory."""
    return (str(e.get("full_name") or ""), str(e.get("advisory") or ""))


async def remove_pending(redis, pairs: set[tuple[str, str]]) -> list[dict]:
    """Take ``pairs`` off the pending list and return what remains. Re-reads the list
    right before writing, so entries the watch pass added meanwhile (an approval run
    re-scans for minutes) are kept: never write back a copy read earlier."""
    raw = await redis.get(PENDING_KEY)
    current = json.loads(raw) if raw else []
    rest = [e for e in current if pending_pair(e) not in pairs]
    if len(rest) != len(current):
        await redis.set(PENDING_KEY, json.dumps(rest))
    return rest


_DECISION_RANK = {"safe": 0, "review": 1, "do_not_connect": 2}


def got_worse(before: str | None, after: str | None) -> bool:
    return _DECISION_RANK.get(after or "", -1) > _DECISION_RANK.get(before or "", 99)


def got_better(before: str | None, after: str | None) -> bool:
    return _DECISION_RANK.get(after or "", 99) < _DECISION_RANK.get(before or "", -1)


def digest_html(found: list[Candidate]) -> str:
    rows = "".join(
        f"<li><b>{c.priority}</b> {c.full_name}: {c.advisory} ({c.reason}) via "
        f"{c.package}{' (dev)' if c.dev else ''}</li>" for c in found[:50])
    more = f"<p>and {len(found) - 50} more</p>" if len(found) > 50 else ""
    return (f"<p>{len(found)} stored answers may change because of new advisories. "
            f"They are on the pending re-scan list for approval.</p><ul>{rows}</ul>{more}")


async def vuln_watch_loop() -> None:
    """Scheduler loop. Gated on ``vuln_watch_enabled`` each tick."""
    from src.config import settings

    while True:
        interval = max(60, int(getattr(settings, "vuln_watch_interval_seconds", 600)))
        if getattr(settings, "vuln_watch_enabled", False):
            try:
                from src.database import async_session
                from src.redis_client import get_redis

                async with async_session() as db, httpx.AsyncClient(
                        headers={"User-Agent": "AgentAvow-VulnWatch"}) as client:
                    found = await run_tick(
                        db, get_redis(), client,
                        max_pending=int(getattr(settings, "vuln_watch_max_pending", 50)))
                if found:
                    from src.email import send_email
                    await send_email(settings.admin_email,
                                     f"Vulnerability watch: {len(found)} stored answers "
                                     "may change", digest_html(found))
            except Exception:  # noqa: BLE001 — a bad tick never kills the loop
                logger.warning("vuln watch tick failed", exc_info=True)
        await asyncio.sleep(interval)
