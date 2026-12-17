"""Public scan catalog — browseable index of every scan we've run.

Surfaces the launch-scan datasets (x402 / MCP / npm / PyPI / OpenClaw)
as a single paginated catalog so journalists, partners, and any reader
can browse the receipts behind the State of Agent Security 2026 numbers.

The launch scans live as JSON reports under data/launch-scans/ and
data/. This router reads them lazily, normalizes into a unified row
shape, caches the aggregated index in memory, and serves paginated /
filtered views.

Living-record proof: AgentGraph publishes the trail, not a frozen PDF.
"""
from __future__ import annotations

import asyncio
import contextlib
import copy
import json
import logging
import re
import sys
import threading
import time
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, Query, Response
from pydantic import BaseModel, Field, model_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.api.deps import get_current_entity, require_admin
from src.api.rate_limit import rate_limit_reads
from src.database import get_db
from src.models import Entity
from src.trust_tiers import TIER_FLOORS

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/public/scan-catalog", tags=["public-scan"])

_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
_DATA_DIR = _PROJECT_ROOT / "data" / "launch-scans"
# Files the API itself writes (the skill-rows overlay). Separate from _DATA_DIR, which
# prod mounts read-only; this one is mounted writable (docker-compose.prod.yml).
_OVERLAY_DIR = _PROJECT_ROOT / "data" / "catalog-overlays"

_CATALOG_CACHE: dict[str, Any] | None = None
_CATALOG_BUILD_LOCK = threading.Lock()

# Per-process caches for the two hot public reads (the list and /flagged-stat). Each
# uvicorn worker has its own copy; a write in one worker invalidates only that
# worker's cache, the others pick the change up when the TTL lapses.
COMMUNITY_ROWS_TTL_SECONDS = 60
# Past its TTL the cached community rows are still served (and one background refill
# starts) for up to this long, so a visitor never waits on the DB read. Older than this
# (the refill keeps failing), a request reads the rows itself.
COMMUNITY_ROWS_MAX_STALE_SECONDS = 600
# Memory guard on the community read (one row per scanned tool; prod is well under it).
COMMUNITY_ROWS_MAX = 50_000
FLAGGED_STAT_TTL_SECONDS = 120
CATALOG_CACHE_CONTROL = "public, max-age=60"

# (rows, expires_at) — rows are categorized once at fill time and never mutated after.
_COMMUNITY_CACHE: tuple[list[CatalogRow], float] | None = None
# (catalog, community_rows, response, expires_at). The inputs are kept so a hit is only
# served for the same catalog object and equal community rows.
_FLAGGED_STAT_CACHE: tuple[dict[str, Any], list[CatalogRow], dict[str, Any], float] | None = None
_COMMUNITY_LOCKS: dict[int, tuple[asyncio.AbstractEventLoop, asyncio.Lock]] = {}
# Bumped when a write marks the rows stale: a refill that read the DB before the write
# stores its rows already expired, so the next request starts another refill.
_COMMUNITY_GEN = 0
_COMMUNITY_TASK: tuple[asyncio.AbstractEventLoop, asyncio.Task[None]] | None = None

# Fully computed list responses for the default views, keyed by (surface, sort, limit).
# Value: (catalog, community fill, response, expires_at). A hit needs the same catalog
# object and the same community-rows fill (a refill or an invalidation makes a new one).
_VIEW_CACHE: dict[tuple[Any, ...], tuple[dict[str, Any], tuple[Any, ...], Any, float]] = {}
# (surface, sort) pairs whose first page is cached: the home page's MCP teaser
# (score-desc, limit 6), Browse's unfiltered first page (mcp, adoption, limit 30) and a
# bare request (sort=default). Every other query takes the uncached path.
_DEFAULT_VIEWS = frozenset({("mcp", "score-desc"), ("mcp", "adoption"), (None, "default")})

# The list's sort keys (a whitelist: the Query pattern 422s anything else). Each key's
# natural direction is the one Browse opens it in; ``dir`` flips it.
SORT_NATURAL_DIR: dict[str, str] = {
    "name": "asc",       # A-Z
    "adoption": "desc",  # most used first
    "checked": "desc",   # newest check first
    "answer": "asc",     # Safe to connect first
    "score": "desc",     # highest trust first
}
# Legacy spellings of the score key with its direction (links and callers in the wild).
_SORT_ALIASES: dict[str, tuple[str, str]] = {
    "score-desc": ("score", "desc"),
    "score-asc": ("score", "asc"),
}
SORT_PATTERN = "^(default|" + "|".join([*_SORT_ALIASES, *SORT_NATURAL_DIR]) + ")$"
_ANSWER_RANK = {"safe": 0, "review": 1, "do_not_connect": 2}

# /flagged-stat is refreshed off the request path: a request that finds it stale serves
# the cached value and starts one background refresh; a lifespan timer also refreshes it
# every FLAGGED_STAT_REFRESH_SECONDS so steady-state requests never compute.
FLAGGED_STAT_REFRESH_SECONDS = 100
# Bumped by every invalidation, so a refresh that started before a write never stores.
_FLAGGED_STAT_GEN = 0
_FLAGGED_STAT_TASK: tuple[asyncio.AbstractEventLoop, asyncio.Task[None]] | None = None
_FLAGGED_STAT_TIMER: asyncio.Task[None] | None = None


def _now() -> float:
    return time.monotonic()


def _community_lock() -> asyncio.Lock:
    """One lock per running event loop (an asyncio.Lock is bound to the loop it first
    waits on; tests run each case in a fresh loop)."""
    loop = asyncio.get_running_loop()
    entry = _COMMUNITY_LOCKS.get(id(loop))
    if entry is None or entry[0] is not loop:
        _COMMUNITY_LOCKS.clear()
        entry = (loop, asyncio.Lock())
        _COMMUNITY_LOCKS[id(loop)] = entry
    return entry[1]


def invalidate_community_rows_cache() -> None:
    """Drop the cached community rows, the /flagged-stat response and the default-view
    list responses (this process). Call after writing a CommunityScan row."""
    global _COMMUNITY_CACHE
    _COMMUNITY_CACHE = None
    _drop_derived_caches()


def mark_community_rows_stale() -> None:
    """A community scan was written: keep serving the cached rows (and the figures built
    from them) and refresh them in the background, so the next visitor does not wait on
    a full re-read. This worker shows the new row once the refill lands (about a second).
    Outside an event loop it falls back to a hard invalidation."""
    global _COMMUNITY_CACHE, _COMMUNITY_GEN
    _COMMUNITY_GEN += 1
    cached = _COMMUNITY_CACHE
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        invalidate_community_rows_cache()
        return
    if cached is None:
        return
    _COMMUNITY_CACHE = (cached[0], _now())  # expired now: next read serves it + refills
    _schedule_community_refill()


def _drop_derived_caches() -> None:
    global _FLAGGED_STAT_CACHE, _FLAGGED_STAT_GEN
    _FLAGGED_STAT_CACHE = None
    _FLAGGED_STAT_GEN += 1
    _VIEW_CACHE.clear()


class CatalogSandbox(BaseModel):
    """Read-only summary of the behavioral (sandbox) block the public scan cached for
    this coordinate — present only when a run exists in cache."""
    ran: bool
    exercised: bool | None = None  # MCP server launched OK (None: not an MCP plan)
    findings: int = 0
    unexpected_egress: int = 0
    timed_out: bool = False  # the run hit its time limit: partial, never "clean"


class CatalogFinding(BaseModel):
    severity: str
    name: str


class CatalogOtherAnswer(BaseModel):
    """The second answer a GitHub repo row carries when the repo is a graded collection
    of agent skills (owner decision 2026-12-04, option A: the worse answer leads). When
    the repo's own answer leads, this is its skill's ("Its skill: ..."); when the skill's
    worse answer leads, this is the repository's own ("The repository itself: ...")."""
    subject: str  # "skill" | "repository"
    decision: str | None = None
    trust_score: int | None = None
    page_path: str


class CatalogRow(BaseModel):
    surface: str  # x402 | mcp | npm | pypi
    name: str
    repository_url: str | None = None
    full_name: str | None = None  # owner/repo for repo-based surfaces
    endpoint_url: str | None = None  # for x402 surface
    trust_score: int | None = None
    # Legacy letter grade WITH the A+ certified gate (roadmap §7); deprecated.
    grade: str | None = Field(
        None, json_schema_extra={"deprecated": True},
        description="Deprecated legacy field; read trust_score and certified_mark.")
    # The Certified display mark (src.scanner.verdict.certified_mark) for this row: a
    # stored A+ written under the mark rule. Lists read this, never ``grade``.
    certified_mark: bool | None = None
    critical: int | None = None
    high: int | None = None
    findings_count: int | None = None
    primary_language: str | None = None
    category: str | None = None  # derived purpose facet for browse curation
    adoption_score: int | None = None   # 0-100 (community_scans only, loop-populated)
    adoption_count: int | None = None   # headline number (downloads/wk, stars)
    adoption_unit: str | None = None
    is_mcp_server: bool | None = None
    scan_error: str | None = None
    skipped: str | None = None
    # x402-specific
    has_x402_header: bool | None = None
    http_status: int | None = None
    # Scored from the public Bazaar listing (src/scanner/x402_scan.py); never the code.
    price_usd: str | None = None
    testnet_only: bool | None = None
    # Medium / low counts and the top findings (severity + name) of a scored x402 row,
    # so a listing-only result shows what it found below high. None on other surfaces.
    medium: int | None = None
    low: int | None = None
    top_findings: list[CatalogFinding] | None = None
    # behavioral sandbox summary (npm/pypi/docker rows with a cached run; else None)
    sandbox: CatalogSandbox | None = None
    # The three-phrase headline (safe | review | do_not_connect) + its reason, decided
    # from the row's score and blocking critical/high counts (src.scanner.verdict).
    # None for a row with no trust score (skipped / errored / x402 probe).
    decision: str | None = None
    decision_reason: str | None = None
    # The tool page this row links to (a port of Browse's listingHref, without the
    # /rebrand prefix), e.g. /check/owner/repo or /check/pkg/npm/name. Browse lists ONE
    # row per page: a live scan for the page replaces launch-corpus rows for it, and
    # duplicate corpus rows collapse (see _dedupe_static / _supersede). None for a row
    # with no page (an x402 endpoint, a registry entry with no repo).
    page_path: str | None = None
    # When this row's data was scanned. A live (community) row carries its last scan; a
    # launch-corpus row carries its own date when the file stores one, else None.
    last_scanned_at: datetime | None = None
    # "live": a community_scans row (re-scanned by the catalog loop); "launch": the
    # one-time launch corpus files, replaced by a live row once one exists.
    scan_source: str | None = None
    # A GitHub repo that is a collection of agent skills: the answer that does NOT lead
    # (see CatalogOtherAnswer), shown as a second line. None on every other row.
    other_answer: CatalogOtherAnswer | None = None

    @model_validator(mode="after")
    def _fill_decision(self) -> CatalogRow:
        if self.page_path is None:
            self.page_path = page_path_for(
                self.surface, self.name, self.full_name, self.endpoint_url)
        if self.certified_mark is None:
            self.certified_mark = self.grade == "A+"
        if self.trust_score is not None and self.decision is None:
            from src.scanner.verdict import decide
            findings: dict[str, Any] = {}
            if isinstance(self.critical, int):
                findings["critical"] = self.critical
            if isinstance(self.high, int):
                findings["high"] = self.high
            d = decide({"trust_score": self.trust_score, "findings": findings})
            self.decision, self.decision_reason = d.decision, d.reason
        return self


_ROW_FIELDS: tuple[str, ...] = tuple(CatalogRow.model_fields)
# Fields whose values repeat across rows (a few distinct reasons, errors, languages,
# dates): one shared object per distinct value within a load (see _compact).
_POOLED_FIELDS = frozenset({
    "surface", "grade", "primary_language", "category", "adoption_unit", "scan_error",
    "skipped", "price_usd", "decision", "decision_reason", "scan_source", "last_scanned_at",
})


class StoredRow:
    """A catalog row as the per-worker caches hold it: the same fields as ``CatalogRow``,
    read and written by attribute, in a slotted object.

    A pydantic ``CatalogRow`` costs about 3.4 KB per row (an instance ``__dict__`` and a
    fields-set ``set`` for 32 fields, nearly all None), so ~59k cached rows held ~200 MB
    per uvicorn worker. This object is ~290 bytes. Rows are validated as ``CatalogRow``
    when they are built (the validator fills page_path / certified_mark / decision) and
    stored as ``StoredRow``; a response page turns its rows back into ``CatalogRow``
    (``to_model``), so the API output is unchanged. ``model_copy`` and ``model_dump`` work
    as on the pydantic model. ``top_findings`` is kept as (severity, name) tuples and
    read back as ``CatalogFinding`` models."""

    __slots__ = tuple(f for f in _ROW_FIELDS if f != "top_findings") + ("_findings",)
    __hash__ = None  # type: ignore[assignment]  # mutable, like the pydantic model

    def __init__(self, **values: Any) -> None:
        for f in _ROW_FIELDS:
            setattr(self, f, values.get(f))

    @property
    def top_findings(self) -> list[CatalogFinding] | None:
        fs = self._findings
        if fs is None:
            return None
        return [CatalogFinding.model_construct(severity=s, name=n) for s, n in fs]

    @top_findings.setter
    def top_findings(self, value: Any) -> None:
        if value is None:
            self._findings = None
            return
        out = []
        for f in value:
            if isinstance(f, CatalogFinding):
                out.append((f.severity, f.name))
            else:
                f = CatalogFinding.model_validate(f)
                out.append((f.severity, f.name))
        self._findings = tuple(out)

    def _values(self) -> tuple[Any, ...]:
        return tuple(getattr(self, s) for s in StoredRow.__slots__)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, StoredRow):
            return NotImplemented
        return self._values() == other._values()

    def __repr__(self) -> str:
        set_ = ", ".join(f"{f}={getattr(self, f)!r}" for f in _ROW_FIELDS
                         if getattr(self, f) is not None)
        return f"StoredRow({set_})"

    def model_copy(self, *, update: dict[str, Any] | None = None,
                   deep: bool = False) -> StoredRow:
        """A copy with ``update`` applied, unvalidated (as ``BaseModel.model_copy``)."""
        new = object.__new__(StoredRow)
        for s in StoredRow.__slots__:
            v = getattr(self, s)
            setattr(new, s, copy.deepcopy(v) if deep else v)
        for k, v in (update or {}).items():
            setattr(new, k, v)
        return new

    def to_model(self) -> CatalogRow:
        """The pydantic row, field for field (no re-validation: the values were
        validated when the row was built)."""
        return CatalogRow.model_construct(**{f: getattr(self, f) for f in _ROW_FIELDS})

    def model_dump(self, **kwargs: Any) -> dict[str, Any]:
        return self.to_model().model_dump(**kwargs)

    def model_dump_json(self, **kwargs: Any) -> str:
        return self.to_model().model_dump_json(**kwargs)


def _compact(row: CatalogRow | StoredRow, pool: dict[Any, Any] | None = None) -> StoredRow:
    """``row`` as a ``StoredRow``. Values of ``_POOLED_FIELDS`` (and finding tuples) are
    shared through ``pool``, so ten thousand rows with the same scan error hold one
    string. A datetime is pooled by its ISO text, so a shared value serializes the same."""
    if isinstance(row, StoredRow):
        return row
    values = row.__dict__
    out = object.__new__(StoredRow)
    for f in _ROW_FIELDS:
        v = values.get(f)
        if pool is not None and v is not None and f in _POOLED_FIELDS:
            k = ("dt", v.isoformat()) if isinstance(v, datetime) else v
            v = pool.setdefault(k, v)
        setattr(out, f, v)
    if pool is not None and out._findings:
        out._findings = tuple(pool.setdefault(t, t) for t in out._findings)
    return out


def as_catalog_row(row: CatalogRow | StoredRow) -> CatalogRow:
    """The pydantic ``CatalogRow`` for a cached row (a ``CatalogRow`` passes through)."""
    return row.to_model() if isinstance(row, StoredRow) else row


def _release_free_heap() -> None:
    """Hand freed heap memory back to the OS after a catalog (re)build. glibc keeps
    freed chunks in its arenas (a build runs in a worker thread, so in a thread arena)
    and RSS stays at the build's peak; ``malloc_trim(0)`` returns them. Linux/glibc
    only; a no-op elsewhere and on any error."""
    if not sys.platform.startswith("linux"):
        return
    try:
        import ctypes

        ctypes.CDLL("libc.so.6").malloc_trim(0)
    except Exception:
        logger.debug("malloc_trim unavailable", exc_info=True)


_PKG_SURFACES = ("npm", "pypi", "crates", "huggingface", "docker")
_HTTP_RE = re.compile(r"^https?://", re.IGNORECASE)


def page_path_for(
    surface: str | None, name: str | None, full_name: str | None,
    endpoint_url: str | None = None,
) -> str | None:
    """The /check page a catalog row links to. A Python port of ``listingHref`` in
    web/src/rebrand/pages/Browse.tsx (keep the two in step): packages go to
    /check/pkg/<surface>/<name>, a skill to /check/skill/<owner>/<repo>, an MCP row with
    an http(s) endpoint to the live MCP check, anything else with owner/repo to
    /check/<owner>/<repo>. None when the row has no page."""
    from urllib.parse import quote

    s = (surface or "").lower()
    if s in _PKG_SURFACES and name:
        # One page per PyPI project (PEP 503): two spellings are one row in Browse.
        from src.package_names import canonical_package_name
        return f"/check/pkg/{s}/{canonical_package_name(s, name)}"
    if s == "openclaw" and full_name and "/" in full_name:
        return f"/check/skill/{full_name}"
    if s == "mcp":
        ep = next((v for v in (endpoint_url, name, full_name) if v and _HTTP_RE.match(v)), None)
        if ep:
            # encodeURIComponent's unreserved set
            return "/check/mcp?endpoint=" + quote(ep, safe="-_.!~*'()")
    if full_name and "/" in full_name:
        return f"/check/{full_name}"
    return None


def _path_key(path: str | None) -> str | None:
    """Case-fold a page path where the page is case-insensitive: a GitHub owner/repo
    (repo and skill pages). Package names and MCP endpoints keep their case (a registry
    may list Left-Pad and left-pad as two packages)."""
    if not path:
        return None
    if path.startswith(("/check/pkg/", "/check/mcp?")):
        return path
    return path.lower()


def page_key(row: CatalogRow) -> str | None:
    """The identity two rows share when they open the same page (see _path_key)."""
    return _path_key(row.page_path)


_SANDBOX_SURFACES = ("npm", "pypi", "docker")


def _sandbox_candidate_keys(row: CatalogRow) -> list[str]:
    """Cache keys a row's behavioral block may live under: the plain install plan and,
    when the row is an MCP server / docker image, the exerciser plan. A declared-egress
    variant (hash suffix) needs the scan's ``.agentavow.yml`` and is not resolvable from
    a catalog row, so such rows read as "no sandbox" here."""
    from src.api.public_scan_router import _behavioral_cache_key

    surface = (row.surface or "").lower()
    if surface not in _SANDBOX_SURFACES or not row.name:
        return []
    keys = [_behavioral_cache_key(surface, row.name)]
    plan = "docker" if surface == "docker" else (f"{surface}-mcp" if row.is_mcp_server else None)
    if plan:
        keys.append(_behavioral_cache_key(surface, row.name, None, plan))
    return keys


def _sandbox_summary(block: Any) -> CatalogSandbox | None:
    if not isinstance(block, dict) or not block.get("ran"):
        return None
    ex = block.get("exercise") if isinstance(block.get("exercise"), dict) else None
    return CatalogSandbox(
        ran=True,
        exercised=(bool(ex.get("launch_ok")) if ex is not None else None),
        findings=len([f for f in (block.get("findings") or []) if isinstance(f, dict)]),
        unexpected_egress=len(block.get("unexpected_egress") or []),
        timed_out=bool(block.get("timed_out") or (ex or {}).get("timed_out")),
    )


async def _attach_sandbox(rows: list[CatalogRow]) -> list[CatalogRow]:
    """Decorate one page of rows with their cached sandbox summary in ONE Redis round
    trip (MGET over every candidate key). Rows come from the shared in-memory catalog,
    so decorated rows are copies — the cache must never hold a stale sandbox mark.
    Best-effort: any failure leaves every row's ``sandbox`` None."""
    per_row = [_sandbox_candidate_keys(r) for r in rows]
    keys = [k for ks in per_row for k in ks]
    if not keys:
        return rows
    try:
        from src.redis_client import get_redis
        raw = await get_redis().mget(keys)
    except Exception:
        return rows
    blocks: dict[str, Any] = {}
    for key, val in zip(keys, raw or []):
        if not val:
            continue
        try:
            blocks[key] = json.loads(val)
        except Exception:
            continue
    out: list[CatalogRow] = []
    for row, ks in zip(rows, per_row):
        summary = next((s for s in (_sandbox_summary(blocks.get(k)) for k in ks) if s), None)
        out.append(row.model_copy(update={"sandbox": summary}) if summary else row)
    return out


# Purpose-category rules (first match wins) — a coarse, honest facet derived from the
# name/surface/language we already have, so browse can be filtered by what a tool DOES
# (not just its surface). Unmatched tools fall through to "Library".
_CATEGORY_RULES: list[tuple[str, tuple[str, ...]]] = [
    ("LLM provider SDK", ("openai", "anthropic", "gemini", "mistral", "cohere",
                          "litellm", "bedrock", "vertexai", "together-ai")),
    ("AI framework", ("langchain", "langgraph", "llama-index", "llama_index", "llamaindex",
                      "crewai", "crew-ai", "autogen", "semantic-kernel", "semantic_kernel",
                      "haystack", "dspy", "instructor", "agent", "pydantic-ai", "swarm")),
    ("Data & ML", ("numpy", "pandas", "torch", "tensorflow", "scikit", "sklearn",
                   "transformers", "datasets", "tiktoken", "scipy", "matplotlib", "spacy")),
    ("Web & scraping", ("playwright", "puppeteer", "cheerio", "scrapy", "scrape", "crawl",
                        "selenium", "beautifulsoup", "requests", "httpx", "aiohttp",
                        "axios", "node-fetch", "undici", "urllib")),
    ("Web framework", ("fastapi", "flask", "django", "express", "uvicorn", "starlette",
                       "nestjs", "koa", "hono", "gin", "fiber")),
    ("Security", ("sigstore", "crypto", "jwt", "oauth", "bcrypt", "vault", "secret", "auth")),
    ("Dev tooling", ("cli", "commander", "dotenv", "chalk", "eslint", "prettier", "vite",
                     "webpack", "rollup", "pytest", "typer", "click", "rich")),
]


def _categorize(row: CatalogRow) -> str:
    """Coarse purpose facet from the name/surface/language we already have. Surface
    buckets first (skill/MCP/x402), then keyword rules, else 'Library'."""
    s = (row.surface or "").lower()
    if s == "openclaw":
        return "Agent skill"
    if s == "huggingface":
        return "AI model"
    if s == "docker":
        return "Container image"
    if s == "mcp" or row.is_mcp_server:
        return "MCP server"
    if s == "x402":
        return "x402 endpoint"
    hay = f"{row.name or ''} {row.full_name or ''}".lower()
    if "mcp" in hay or "modelcontextprotocol" in hay:
        return "MCP server"
    for cat, kws in _CATEGORY_RULES:
        if any(k in hay for k in kws):
            return cat
    return "Library"


class CatalogSummary(BaseModel):
    """Corpus-wide counts. Severity counters use the EXCLUSIVE buckets from
    `_severity_bucket` (the same partition the list's `severity=` filter applies):

    - `by_surface_critical` / `repo_scans_with_critical`: rows with >=1 critical finding.
    - `by_surface_high` / `repo_scans_with_high`: rows with >=1 high finding and NO
      critical ("high-only"). A row with both is counted under critical only.
    - `by_surface_scanned` / `repo_scans_scanned`: rows that have a verdict (a trust
      score; not skipped / errored). This is the honest denominator for any "% of
      scanned tools" figure.
    - `by_surface_skipped` / `repo_scans_skipped`: rows the scanner never graded.
    - `repo_scans_total` / `by_surface`: every row in the corpus, graded or not.
    """
    total_scans: int
    by_surface: dict[str, int]
    by_category: dict[str, int] = {}
    by_surface_critical: dict[str, int] = {}
    by_surface_high: dict[str, int] = {}
    by_surface_scanned: dict[str, int] = {}
    by_surface_skipped: dict[str, int] = {}
    repo_scans_total: int
    repo_scans_scanned: int = 0
    repo_scans_skipped: int = 0
    repo_scans_with_critical: int
    repo_scans_with_high: int
    x402_endpoints_total: int
    # Deprecated: endpoints whose old live probe saw an x402 header. Rows are now scored
    # from their listing (no probe yet), so this reads 0; kept for existing callers.
    x402_compliant: int
    # x402 listings scored from their public Bazaar listing (scan_x402.py --score).
    x402_scored: int = 0


class CatalogResponse(BaseModel):
    summary: CatalogSummary
    rows: list[CatalogRow]
    total: int  # filtered total (for pagination)
    offset: int
    limit: int
    surfaces: list[str] = ["x402", "mcp", "npm", "pypi"]


def _row_grade(
    score: int | None, stored: str | None = None, critical: int | None = None,
) -> str | None:
    """The letter grade to show in the catalog. Prefer a STORED gated grade; else
    derive from score with the A+ certified gate applied (uncertified → capped at
    A) and the critical cap (an open critical → capped at B). This is what keeps
    Browse from showing A+ on a repo-only 96+ scan, or A over an open critical."""
    if stored:
        return stored
    if score is None:
        return None
    from src.api.public_scan_router import _display_grade
    return _display_grade(score, None, critical or 0)


# Prod first served the certified_mark rule (#119, 308d7e64) at about 05:44Z; before
# that a stored A+ followed raw ``certified.eligible`` (it could sit on a pending
# sandbox or a thin-coverage scan). A stored A+ written earlier is not trusted as the
# mark: it reads A until the row is re-scanned (fail closed), unless the cached scan it
# came from still passes ``certified_mark()`` at the same score (_mark_from_cached_scan).
CERTIFIED_MARK_SINCE = datetime(2026, 10, 9, 6, 0, tzinfo=timezone.utc)


def _stored_grade_for_mark(grade: str | None, scanned_at: datetime | None) -> str | None:
    if grade != "A+":
        return grade
    if scanned_at is None:
        return "A"
    if scanned_at.tzinfo is None:
        scanned_at = scanned_at.replace(tzinfo=timezone.utc)
    return grade if scanned_at >= CERTIFIED_MARK_SINCE else "A"


def _is_pre_rule_a_plus(grade: str | None, scanned_at: datetime | None) -> bool:
    """A stored A+ that ``_stored_grade_for_mark`` would demote (written before the rule)."""
    return grade == "A+" and _stored_grade_for_mark(grade, scanned_at) == "A"


async def _mark_from_cached_scan(owner: str, repo: str, trust_score: int | None) -> bool:
    """Re-check a pre-rule stored A+ against the scan it was written from.

    The 7-day stale copy of the public scan cache holds the scan data; the mark is
    ``certified_mark()`` on its static part, which is exactly what the scan path stores
    the A+ from. Fail closed: no cached scan, a different score (the row and the cache
    disagree), or any error means no mark. Read-only; nothing is written back."""
    try:
        from src import cache
        from src.api.public_scan_router import _STALE_CACHE_PREFIX
        from src.scanner.verdict import certified_mark

        data = await cache.get(f"{_STALE_CACHE_PREFIX}{owner}/{repo}")
        if not isinstance(data, dict) or data.get("trust_score") != trust_score:
            return False
        static = {k: v for k, v in data.items() if k != "behavioral"}
        return certified_mark(static)
    except Exception:
        logger.debug("cached mark check failed for %s/%s", owner, repo, exc_info=True)
        return False


async def _mark_as_page_shows(owner: str, repo: str, trust_score: int | None) -> bool | None:
    """The Certified mark the row's own result page shows right now, from the cached
    scan plus the sandbox state (``_badge_view``: a pending or missing sandbox run
    means no mark). None when no cached scan with this score exists (nothing to check
    against); False on any error (fail closed). Read-only: never starts a run."""
    try:
        from src import cache
        from src.api.public_scan_router import (
            _CACHE_PREFIX,
            _STALE_CACHE_PREFIX,
            _badge_view,
        )

        key = f"{owner}/{repo}"
        data = await cache.get(f"{_CACHE_PREFIX}{key}") or await cache.get(
            f"{_STALE_CACHE_PREFIX}{key}")
        if not isinstance(data, dict) or data.get("trust_score") != trust_score:
            return None
        static = {k: v for k, v in data.items()
                  if k not in ("behavioral", "decision", "certified_mark")}
        return (await _badge_view(static, trust_score, (owner, repo)))[1]
    except Exception:
        logger.debug("page mark check failed for %s/%s", owner, repo, exc_info=True)
        return False


_DECISIONS = frozenset({"safe", "review", "do_not_connect"})


def _stored_decision(row: Any) -> str | None:
    """A community row's stored ``decision`` when it is a valid answer and the row has
    a score; else None (the CatalogRow validator recomputes it)."""
    d = getattr(row, "decision", None)
    if d in _DECISIONS and getattr(row, "trust_score", None) is not None:
        return d
    return None


def _guard_stale_score(score: int | None, critical: int | None) -> int | None:
    """Safety net for pre-calibration stored/seed rows. A row still reading Trusted
    (>=81) while carrying a critical is impossible under the fixed scorer — floor it so
    Browse can never show a 100-with-a-critical while the corpus re-scans. Correct rows
    (score<81, or no critical) pass through unchanged; re-scanned rows overwrite this."""
    if score is not None and (critical or 0) > 0 and score >= 81:
        return 45
    return score


# Exclusive severity buckets. ONE definition, shared by the summary counters, the
# list's `severity=` filter and the /flagged-stat headline, so no two numbers on the
# site can disagree about what "flagged" means.
BUCKET_NA = "n/a"          # x402 compliance probe: not a code scan, no severity
BUCKET_SKIPPED = "skipped"  # no verdict: fetch skipped, scan error, or never scored
BUCKET_CRITICAL = "critical"
BUCKET_HIGH = "high"       # >=1 high finding and NO critical ("high-only")
BUCKET_CLEAN = "clean"     # a verdict with no high or critical finding
_VERDICT_BUCKETS = (BUCKET_CRITICAL, BUCKET_HIGH, BUCKET_CLEAN)


def _is_skipped(r: CatalogRow) -> bool:
    """The scanner never graded this row (fetch skipped or scan error)."""
    return bool(r.skipped or r.scan_error)


def _severity_bucket(r: CatalogRow) -> str:
    """Put a row in exactly one bucket.

    A row with both a critical and a high finding lands in `critical` only. Counting
    `critical` and `high` as two independent `if` branches double-counted every such
    row in the headline stat (969 rows on 2026-10-01); this partition is what fixes it.
    Rows without a verdict (skipped / errored / no trust score) are `skipped` and must
    never sit in a "% of scanned" denominator.
    """
    if r.surface == "x402":
        return BUCKET_NA
    if _is_skipped(r) or r.trust_score is None:
        return BUCKET_SKIPPED
    if (r.critical or 0) > 0:
        return BUCKET_CRITICAL
    if (r.high or 0) > 0:
        return BUCKET_HIGH
    return BUCKET_CLEAN


def _flagged_counts(rows: Iterable[CatalogRow]) -> dict[str, Any]:
    """Exclusive severity counts over `rows` (x402 rows are ignored). Pure, so the
    endpoint and its tests share one implementation. Keys:

    - `scanned_total`: rows with a verdict (the denominator of every pct here)
    - `critical`: >=1 critical finding
    - `high_only`: >=1 high finding, no critical
    - `flagged`: critical + high_only (every row with a high-or-critical, counted once)
    - `clean`: a verdict with no high or critical finding (scanned_total - flagged)
    - `skipped`: rows with no verdict; `total` = scanned_total + skipped
    - `pct`: flagged / scanned_total as a whole percent (None when nothing scanned);
      `flagged_pct` / `critical_pct` carry one decimal
    """
    c = {"scanned_total": 0, "critical": 0, "high_only": 0, "clean": 0, "skipped": 0}
    for r in rows:
        b = _severity_bucket(r)
        if b == BUCKET_NA:
            continue
        if b == BUCKET_SKIPPED:
            c["skipped"] += 1
            continue
        c["scanned_total"] += 1
        if b == BUCKET_CRITICAL:
            c["critical"] += 1
        elif b == BUCKET_HIGH:
            c["high_only"] += 1
        else:
            c["clean"] += 1
    n = c["scanned_total"]
    c["flagged"] = c["critical"] + c["high_only"]
    c["total"] = n + c["skipped"]
    c["pct"] = round(c["flagged"] / n * 100) if n else None
    c["flagged_pct"] = round(c["flagged"] / n * 100, 1) if n else None
    c["critical_pct"] = round(c["critical"] / n * 100, 1) if n else None
    return c


def _raw_decision(raw: dict, score: int | None) -> dict[str, Any]:
    """The answer a launch-scan row stored at scan time (``decision`` /
    ``decision_reason``, written by scripts/launch_scans/_common.summarize_scan_result
    from decide() over the full result). Empty when absent, invalid or the row has no
    score, so the CatalogRow validator recomputes it from score + counts."""
    d = raw.get("decision")
    if score is None or d not in _DECISIONS:
        return {}
    reason = raw.get("decision_reason")
    return {"decision": d, "decision_reason": reason if isinstance(reason, str) else None}


def _int_or_none(v: Any) -> int | None:
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def _x402_top_findings(raw: dict) -> list[CatalogFinding]:
    """The scorer's top findings (scan_x402.py --score), at most five, well-formed only."""
    out: list[CatalogFinding] = []
    for f in raw.get("top_findings") or []:
        if not isinstance(f, dict):
            continue
        sev, name = f.get("severity"), f.get("name")
        if isinstance(sev, str) and isinstance(name, str) and name.strip():
            out.append(CatalogFinding(severity=sev, name=name[:200]))
        if len(out) >= 5:
            break
    return out


def _parse_when(v: Any) -> datetime | None:
    """An ISO-8601 date or datetime from a launch-scan file, as an aware datetime."""
    if not isinstance(v, str) or not v.strip():
        return None
    try:
        dt = datetime.fromisoformat(v.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _launch_meta(raw: dict) -> dict[str, Any]:
    """A launch-corpus row's source and its own scan date (``scanned_at``, written by
    rescore_corpus.py on every re-score; older rows have none)."""
    when = None
    for k in ("scanned_at", "scan_date", "checked_at"):
        when = _parse_when(raw.get(k))
        if when:
            break
    return {"scan_source": "launch", "last_scanned_at": when}


def _normalize_row(surface: str, raw: dict) -> CatalogRow:
    """Convert a per-surface raw record into the unified row shape."""
    if surface == "x402":
        url = raw.get("endpoint_url", "")
        score = raw.get("trust_score")
        score = score if isinstance(score, int) and not isinstance(score, bool) else None
        return CatalogRow(
            surface="x402",
            name=url,
            endpoint_url=url,
            has_x402_header=raw.get("has_x402_header"),
            http_status=raw.get("http_status"),
            # A row scored from its listing (scan_x402.py --score) carries a score and
            # the answer decide() gave over the full result; an old probe row has none.
            trust_score=score,
            critical=raw.get("critical") if score is not None else None,
            high=raw.get("high") if score is not None else None,
            price_usd=raw.get("price_usd") if isinstance(raw.get("price_usd"), str) else None,
            testnet_only=bool(raw.get("testnet_only")) if score is not None else None,
            medium=_int_or_none(raw.get("medium")) if score is not None else None,
            low=_int_or_none(raw.get("low")) if score is not None else None,
            top_findings=_x402_top_findings(raw) if score is not None else None,
            scan_error=raw.get("error") if isinstance(raw.get("error"), str) else None,
            **_launch_meta(raw),
            **_raw_decision(raw, score),
        )
    if surface == "openclaw":
        # OpenClaw uses different field names — `repo` for owner/name,
        # `critical_count` / `high_count` instead of `critical` / `high`,
        # `error` instead of `scan_error`.
        full_name = raw.get("repo", "")
        oc_err = raw.get("error")
        # A fetch failure (empty/private/unreachable repo) is UNSCANNABLE — it is not
        # a 0/Blocked grade. Null the score so it reads "fetch error", not "Blocked".
        oc_score = None if oc_err else raw.get("trust_score")
        oc_score = _guard_stale_score(oc_score, raw.get("critical_count"))
        return CatalogRow(
            surface="openclaw",
            name=full_name,
            full_name=full_name,
            repository_url=f"https://github.com/{full_name}" if full_name else None,
            trust_score=oc_score,
            grade=_row_grade(oc_score, critical=raw.get("critical_count")),
            critical=raw.get("critical_count"),
            high=raw.get("high_count"),
            findings_count=raw.get("findings_count"),
            primary_language=raw.get("primary_language"),
            scan_error=oc_err,
            **_launch_meta(raw),
            **_raw_decision(raw, oc_score),
            adoption_count=raw.get("adoption_count") or raw.get("stars"),
            adoption_unit=raw.get("adoption_unit") or ("stars" if raw.get("stars") else None),
            adoption_score=raw.get("adoption_score"),
        )
    # mcp / npm / pypi all share repo-scan shape
    err = raw.get("scan_error")
    # Same rule: a scan that couldn't fetch the repo is unscannable, not a 0. Failed
    # fetches were stored as trust_score=0 and rendered as Blocked — null them here.
    score = None if err else raw.get("trust_score")
    score = _guard_stale_score(score, raw.get("critical"))
    return CatalogRow(
        surface=surface,
        name=raw.get("name", "") or raw.get("full_name", ""),
        repository_url=raw.get("repository_url"),
        full_name=raw.get("full_name"),
        trust_score=score,
        grade=_row_grade(score, critical=raw.get("critical")),
        critical=raw.get("critical"),
        high=raw.get("high"),
        findings_count=raw.get("findings_count"),
        primary_language=raw.get("primary_language"),
        is_mcp_server=raw.get("is_mcp_server"),
        scan_error=err,
        skipped=raw.get("skipped"),
        **_launch_meta(raw),
        **_raw_decision(raw, score),
        # Adoption signal: prefer a stored adoption_count (community rows), else fall
        # back to repo stars the scanner captured, so Browse shows adoption for the
        # static corpus too (was blank for everything but community scans).
        adoption_count=raw.get("adoption_count") or raw.get("stars"),
        adoption_unit=raw.get("adoption_unit") or ("stars" if raw.get("stars") else None),
        adoption_score=raw.get("adoption_score"),
    )


def _load_surface(
    surface: str, path: Path, results_key: str = "results",
    failed: set[str] | None = None, pool: dict[Any, Any] | None = None,
) -> list[StoredRow]:
    if not path.exists():
        logger.warning("scan_catalog: missing %s", path)
        return []
    try:
        data = json.loads(path.read_text())
    except Exception as e:
        logger.error("scan_catalog: failed to parse %s: %s", path, e)
        if failed is not None:
            failed.add(path.name)
        return []
    results = data.get(results_key, data) if isinstance(data, dict) else data
    if not isinstance(results, list):
        return []
    # Each row is validated as a CatalogRow and stored compact at once, so the build
    # never holds every row as a pydantic model (see StoredRow).
    pool = {} if pool is None else pool
    rows = [_compact(_normalize_row(surface, r), pool) for r in results if isinstance(r, dict)]
    # A file-level scan date (openclaw-results.json carries one) dates every row
    # that has none of its own.
    file_when = _parse_when(data.get("scan_date")) if isinstance(data, dict) else None
    if file_when is not None:
        for r in rows:
            if r.last_scanned_at is None:
                r.last_scanned_at = file_when
    return rows


# The launch-scan files the static catalog is built from: (surface, file, list key).
# OpenClaw's 500-skills scan uses a top-level 'repos' key instead of 'results'.
_CATALOG_SOURCES: tuple[tuple[str, str, str], ...] = (
    ("x402", "x402-results.json", "results"),
    ("mcp", "mcp-registry-results.json", "results"),
    ("npm", "npm-agents-results.json", "results"),
    ("pypi", "pypi-agents-results.json", "results"),
    ("openclaw", "openclaw-results.json", "repos"),
)


# Remote endpoints for launch-corpus MCP registry rows that were skipped for having no
# readable code: {"endpoints": {"<registry name>": "https://host/path"}}. Written by
# src.catalog_growth only after a live tool-definition scan of that endpoint landed in
# community_scans, so such a row opens the endpoint's page and the live scan replaces it
# (one row per page) instead of a "not checked" row sitting beside the live one.
_MCP_ENDPOINTS_FILE = "mcp-endpoints.json"
# Launch skill rows reclassified or dropped after their skill scan failed for good
# (written by the catalog re-scan loop; src/api/catalog_skill_rows.py).
_SKILL_ROWS_FILE = "skill-rows.json"


def load_mcp_endpoints(path: Path | None = None) -> dict[str, str]:
    """The registry-name -> endpoint overlay; https URLs in endpoint-identity form only
    (no credentials, query or fragment). {} when absent or unreadable."""
    from src.ssrf import mcp_endpoint_identity

    try:
        doc = json.loads((path or _DATA_DIR / _MCP_ENDPOINTS_FILE).read_text())
    except FileNotFoundError:
        return {}
    except Exception:
        logger.warning("scan_catalog: unreadable %s", _MCP_ENDPOINTS_FILE)
        return {}
    eps = doc.get("endpoints") if isinstance(doc, dict) else None
    out: dict[str, str] = {}
    for name, url in (eps or {}).items() if isinstance(eps, dict) else []:
        if not (isinstance(name, str) and isinstance(url, str)
                and url.lower().startswith("https://")):
            continue
        try:
            if mcp_endpoint_identity(url) != url:
                continue
        except ValueError:
            continue
        out[name] = url
    return out


def _apply_mcp_endpoints(rows: list[CatalogRow], endpoints: dict[str, str]) -> None:
    """Give a skipped MCP corpus row with no page its scanned endpoint's page (in place)."""
    if not endpoints:
        return
    for r in rows:
        if r.surface == "mcp" and r.page_path is None and r.name in endpoints:
            r.endpoint_url = endpoints[r.name]
            r.page_path = page_path_for(r.surface, r.name, r.full_name, r.endpoint_url)


def _load_rows(failed: set[str] | None = None) -> list[StoredRow]:
    rows: list[StoredRow] = []
    pool: dict[Any, Any] = {}
    for surface, fname, key in _CATALOG_SOURCES:
        rows += _load_surface(surface, _DATA_DIR / fname, results_key=key, failed=failed,
                              pool=pool)
    _apply_mcp_endpoints(rows, load_mcp_endpoints())
    # Skill rows whose skill scan can't run (no SKILL.md: listed as the repo instead;
    # repo deleted: dropped). See src/api/catalog_skill_rows.py.
    from src.api.catalog_skill_rows import apply_overlay, load_overlay
    return apply_overlay(rows, load_overlay())


def _source_signature() -> tuple[tuple[str, int | None, int | None], ...]:
    """(file, mtime_ns, size) for every catalog source file; a missing file reads
    (file, None, None). The host re-score scripts rewrite these files atomically
    (tmp + rename), so any rewrite changes the signature."""
    out: list[tuple[str, int | None, int | None]] = []
    files = [(fname, _DATA_DIR / fname) for fname in
             [f for _s, f, _k in _CATALOG_SOURCES] + [_MCP_ENDPOINTS_FILE, _SKILL_ROWS_FILE]]
    files.append(("overlays/" + _SKILL_ROWS_FILE, _OVERLAY_DIR / _SKILL_ROWS_FILE))
    for fname, path in files:
        try:
            st = path.stat()
            out.append((fname, st.st_mtime_ns, st.st_size))
        except OSError:
            out.append((fname, None, None))
    return tuple(out)


def _build_catalog(rows: list[CatalogRow] | None = None) -> dict[str, Any]:
    """Assemble the cached catalog (rows + summary + facets). `rows` defaults to the
    launch-scan files on disk; tests pass fixture rows directly.

    A catalog built from disk carries ``source_sig``, the signature of the files it was
    read from (taken BEFORE reading, so a rewrite during the read triggers another
    rebuild). ``reload_catalog_if_sources_changed`` compares it to the files now on
    disk. A fixture-built catalog has none and is never reloaded."""
    source_sig: tuple[Any, ...] | None = None
    if rows is None:
        source_sig = _source_signature()
        failed: set[str] = set()
        rows = _load_rows(failed)
        if failed:
            # A file that did not parse must not be remembered as read: mark it so the
            # next check sees a difference and retries.
            source_sig = tuple(
                (f, -1, -1) if f in failed else (f, m, s) for f, m, s in source_sig)

    # One row per page URL inside the corpus too: registry name variants of one repo
    # (io.github.SceneView/mcp, io.github.sceneview/mcp) and several skills of one repo
    # all open the same page, so Browse lists that page once.
    rows = _dedupe_static(rows)
    static_by_key: dict[str, CatalogRow] = {}
    for r in rows:
        k = page_key(r)
        if k is not None:
            static_by_key[k] = r

    # Categorize the static corpus ONCE at build time (cached) — doing it per request
    # over ~37k rows was a real CPU cost. Community rows (small, fresh) categorize per
    # request in the handler.
    static_cats: dict[str, int] = {}
    for r in rows:
        r.category = _categorize(r)
        static_cats[r.category] = static_cats.get(r.category, 0) + 1

    surfaces = ("x402", "mcp", "npm", "pypi", "openclaw")
    by_surface = {s: 0 for s in surfaces}
    by_surface_critical = {s: 0 for s in surfaces}
    by_surface_high = {s: 0 for s in surfaces}
    by_surface_scanned = {s: 0 for s in surfaces}
    by_surface_skipped = {s: 0 for s in surfaces}
    # Exclusive buckets (see _severity_bucket): a row counts under critical OR high,
    # never both, and only rows with a verdict count as scanned.
    for r in rows:
        by_surface[r.surface] = by_surface.get(r.surface, 0) + 1
        b = _severity_bucket(r)
        if b == BUCKET_CRITICAL:
            by_surface_critical[r.surface] = by_surface_critical.get(r.surface, 0) + 1
        elif b == BUCKET_HIGH:
            by_surface_high[r.surface] = by_surface_high.get(r.surface, 0) + 1
        if b in _VERDICT_BUCKETS:
            by_surface_scanned[r.surface] = by_surface_scanned.get(r.surface, 0) + 1
        elif b == BUCKET_SKIPPED:
            by_surface_skipped[r.surface] = by_surface_skipped.get(r.surface, 0) + 1

    repo_rows = [r for r in rows if r.surface != "x402"]
    repo_counts = _flagged_counts(repo_rows)
    x402_rows = [r for r in rows if r.surface == "x402"]
    x402_compliant = sum(1 for r in x402_rows if r.has_x402_header)

    summary = CatalogSummary(
        total_scans=len(rows),
        by_surface=by_surface,
        by_surface_critical=by_surface_critical,
        by_surface_high=by_surface_high,
        by_surface_scanned=by_surface_scanned,
        by_surface_skipped=by_surface_skipped,
        repo_scans_total=len(repo_rows),
        repo_scans_scanned=repo_counts["scanned_total"],
        repo_scans_skipped=repo_counts["skipped"],
        repo_scans_with_critical=repo_counts["critical"],
        repo_scans_with_high=repo_counts["high_only"],
        x402_endpoints_total=len(x402_rows),
        x402_compliant=x402_compliant,
        x402_scored=sum(1 for r in x402_rows if r.trust_score is not None),
    )
    # Sorted score list for percentile lookups ("safer than X% of scanned tools").
    scores = sorted(r.trust_score for r in rows if r.trust_score is not None)
    return {"rows": rows, "summary": summary, "static_cats": static_cats, "scores": scores,
            "source_sig": source_sig, "static_by_key": static_by_key}


def _get_catalog() -> dict[str, Any]:
    global _CATALOG_CACHE
    cached = _CATALOG_CACHE
    if cached is not None:
        return cached
    # The startup warm-up builds this in a thread; a request arriving mid-build waits
    # for that build instead of starting a second one.
    with _CATALOG_BUILD_LOCK:
        if _CATALOG_CACHE is None:
            _CATALOG_CACHE = _build_catalog()
            _release_free_heap()
        return _CATALOG_CACHE


def reload_catalog_if_sources_changed() -> bool:
    """Rebuild this process's static catalog when a launch-scan file on disk changed
    since it was built. Blocking (a rebuild reads every file, ~6s): run it in a thread.
    The old catalog keeps serving until the new one is swapped in; the view and
    /flagged-stat caches are keyed on the catalog object, so the swap retires them.

    This is how a host re-score run reaches Browse: the backend mounts
    data/launch-scans read-only, and every uvicorn worker runs this from its
    /flagged-stat timer (every FLAGGED_STAT_REFRESH_SECONDS). No HTTP call is needed,
    and unlike the old POST /refresh (which reached one worker) it covers all of them.
    Returns True when it rebuilt."""
    global _CATALOG_CACHE
    cached = _CATALOG_CACHE
    if cached is None or cached.get("source_sig") is None:
        return False  # nothing built yet (the first read builds it) or a fixture catalog
    if _source_signature() == cached["source_sig"]:
        return False
    with _CATALOG_BUILD_LOCK:
        if _CATALOG_CACHE is not cached:
            return False  # rebuilt meanwhile (another thread or an admin refresh)
        fresh = _build_catalog()
        _CATALOG_CACHE = fresh
        # Entries for the old catalog can never hit again; drop them so it is freed.
        _VIEW_CACHE.clear()
    logger.info("scan_catalog: source files changed, rebuilt (%d rows)", len(fresh["rows"]))
    return True


async def _community_rows(db: AsyncSession) -> list[CatalogRow]:
    """On-demand scans users have run, persisted so the catalog grows over time.
    Best-effort — a DB hiccup must never break the static catalog.

    Cached per process for COMMUNITY_ROWS_TTL_SECONDS. Past the TTL the cached rows are
    still returned (for up to COMMUNITY_ROWS_MAX_STALE_SECONDS) and one background refill
    starts (stale-while-revalidate), so no request waits on the DB read. With nothing
    cached (first call, or a hard invalidation) the caller reads the rows; concurrent
    cold callers share one DB read. Returns a new list each call (callers may append to
    it); the rows are categorized at fill time, so callers never need to mutate them. An
    error result is not cached."""
    cached = _COMMUNITY_CACHE
    if cached is not None:
        now = _now()
        if cached[1] > now:
            return list(cached[0])
        if now - cached[1] <= COMMUNITY_ROWS_MAX_STALE_SECONDS:
            _schedule_community_refill()
            return list(cached[0])
    return await _refill_community_rows(db)


async def _refill_community_rows(db: AsyncSession, *, force: bool = False) -> list[CatalogRow]:
    """Read the community rows into the cache (one reader at a time per worker). Unless
    ``force``, a cache another caller filled meanwhile is returned as is."""
    global _COMMUNITY_CACHE
    async with _community_lock():
        cached = _COMMUNITY_CACHE
        if not force and cached is not None and cached[1] > _now():
            return list(cached[0])
        gen = _COMMUNITY_GEN
        rows = await _fetch_community_rows(db)
        if rows is None:
            return list(cached[0]) if cached is not None else []
        for r in rows:
            if r.category is None:
                r.category = _categorize(r)
        # A write that landed during the read: store the rows already expired, so the
        # next request refills again and picks the write up.
        expires = _now() + COMMUNITY_ROWS_TTL_SECONDS if gen == _COMMUNITY_GEN else _now()
        _COMMUNITY_CACHE = (rows, expires)
        return list(rows)


_REFILL_SESSIONS: Any = None


def _refill_sessionmaker() -> Any:
    """Sessions for the background refill on their own unpooled engine: its connection
    is opened and closed by the refill itself and never handed back to the app's pool,
    so a refill cut short (a worker shutting down, a test's event loop closing) cannot
    leave a connection bound to a dead loop for a request to pick up."""
    global _REFILL_SESSIONS
    if _REFILL_SESSIONS is None:
        from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
        from sqlalchemy.pool import NullPool

        from src.config import settings

        engine = create_async_engine(settings.database_url, poolclass=NullPool)
        _REFILL_SESSIONS = async_sessionmaker(engine, class_=AsyncSession,
                                              expire_on_commit=False)
    return _REFILL_SESSIONS


async def _background_community_refill() -> None:
    """Refill the community rows off the request path. Never raises."""
    try:
        async with _refill_sessionmaker()() as db:
            await _refill_community_rows(db, force=True)
    except Exception:
        logger.warning("community rows background refill failed", exc_info=True)


def _schedule_community_refill() -> asyncio.Task[None]:
    """Start a background refill unless one is already running on this event loop."""
    global _COMMUNITY_TASK
    loop = asyncio.get_running_loop()
    cur = _COMMUNITY_TASK
    if cur is not None and cur[0] is loop and not cur[1].done():
        return cur[1]
    task = loop.create_task(_background_community_refill(), name="community-rows-refill")
    _COMMUNITY_TASK = (loop, task)
    return task


async def community_mark_grade(c: Any) -> str | None:
    """The stored grade of a community row with the Certified-mark rule applied, as
    Browse lists it: a pre-rule A+ counts only if its cached scan still earns the mark,
    and an A+ shows only when the row's own page shows the mark (sandbox final and
    clean). Reads the cache only; never scans. Shared with the account rows
    (src/api/tool_summary.py) so a watch or claim shows the same mark as Browse."""
    scanned_at = getattr(c, "last_scanned_at", None)
    stored_grade = _stored_grade_for_mark(c.grade, scanned_at)
    if _is_pre_rule_a_plus(c.grade, scanned_at) and (
        await _mark_from_cached_scan(c.owner, c.repo, c.trust_score)
    ):
        stored_grade = "A+"
    if stored_grade == "A+":
        # A stored A+ is written from the static scan, before the sandbox has
        # run. The list shows the mark only when the row's own page does
        # (sandbox final and clean); a row with no cached scan to check keeps
        # its stored mark. Re-evaluated every COMMUNITY_ROWS_TTL_SECONDS, so a
        # row gains the mark once its sandbox run lands.
        page_mark = await _mark_as_page_shows(c.owner, c.repo, c.trust_score)
        if page_mark is False:
            stored_grade = "A"
    return stored_grade


def community_row_coords(
    surface: str | None, repo: str, full_name: str,
) -> tuple[str, str, str | None, str | None]:
    """(surface, name, repository_url, endpoint_url) of a community_scans row as the
    catalog lists it. Routes by the row's real surface (default github for pre-t18
    rows): npm/pypi/... -> package name, mcp -> endpoint URL, else the repo. Shared with
    src.catalog_growth so its "already in the catalog" check keys rows the same way."""
    surf = (surface or "github").lower()
    if surf in _PKG_SURFACES:
        return surf, repo, None, None
    if surf == "mcp":
        return surf, repo, None, repo
    return surf, full_name, f"https://github.com/{full_name}", None


async def _known_malicious_answers(db: AsyncSession, scanned: list[Any]) -> dict[Any, tuple]:
    """{row id: (decision, reason)} for package rows whose stored version is on our
    known-malicious list (``known_malicious.listed_answer``), read at list time so a
    version listed after its scan reads Do not connect without a re-scan. Only rows
    whose NAME is listed (a handful) have their deferred page snapshot loaded for the
    version. Never raises."""
    from src.models import CommunityScan
    from src.scanner import known_malicious

    try:
        pkg = known_malicious.PACKAGE_SURFACES
        ids = [c.id for c in scanned
               if getattr(c, "id", None) is not None
               and (getattr(c, "surface", None) or "").lower() in pkg
               and getattr(c, "decision", None) != "do_not_connect"
               and known_malicious.is_listed_name(c.surface, c.repo)]
        if not ids:
            return {}
        snaps = dict((await db.execute(
            select(CommunityScan.id, CommunityScan.page_snapshot)
            .where(CommunityScan.id.in_(ids)))).all())
        by_id = {c.id: c for c in scanned}
        out: dict[Any, tuple] = {}
        for i in ids:
            snap = snaps.get(i) if isinstance(snaps.get(i), dict) else {}
            got = known_malicious.listed_answer(by_id[i].surface, by_id[i].repo,
                                                snap.get("package_version"))
            if got is not None:
                out[i] = got
        return out
    except Exception:  # noqa: BLE001 — the stored answers stand
        logger.debug("known-malicious catalog check failed", exc_info=True)
        return {}


async def _fetch_community_rows(db: AsyncSession) -> list[CatalogRow] | None:
    """One DB read of the community rows; None on a DB error."""
    from src.models import CommunityScan

    try:
        # Every row (the old 2,000-newest cap silently dropped the rest from Browse and
        # its totals). The ceiling only guards memory; reaching it is logged.
        result = await db.execute(
            select(CommunityScan).order_by(CommunityScan.last_scanned_at.desc())
            .limit(COMMUNITY_ROWS_MAX)
        )
        scanned = result.scalars().all()
        if len(scanned) >= COMMUNITY_ROWS_MAX:
            logger.warning("community_scans: %d rows reached the catalog read ceiling",
                           len(scanned))
        out: list[StoredRow] = []
        seen: set[str] = set()
        pool: dict[Any, Any] = {}
        listed = await _known_malicious_answers(db, scanned)
        for c in scanned:
            surf, name, repository_url, endpoint_url = community_row_coords(
                getattr(c, "surface", None), c.repo, c.full_name)
            # Newest first: two rows that open the same page (a case-only duplicate,
            # Chris221/x vs chris221/x) are the same tool, so only the latest is listed.
            path = page_path_for(surf, name, c.full_name, endpoint_url)
            pkey = _path_key(path)
            if pkey is not None:
                if pkey in seen:
                    continue
                seen.add(pkey)
            stored_grade = await community_mark_grade(c)
            # A version on our known-malicious list reads Do not connect (read time).
            answer = listed.get(getattr(c, "id", None)) or (
                _stored_decision(c),
                getattr(c, "decision_reason", None) if _stored_decision(c) else None)
            out.append(_compact(
                CatalogRow(
                    surface=surf,
                    name=name,
                    full_name=c.full_name,
                    repository_url=repository_url,
                    endpoint_url=endpoint_url,
                    trust_score=c.trust_score,
                    grade=_row_grade(c.trust_score, stored_grade),
                    # The answer decided at scan time over the full result, as the
                    # row's own page shows it; None on a pre-t24 row, which the
                    # validator recomputes from score + counts.
                    decision=answer[0],
                    decision_reason=answer[1],
                    critical=c.critical,
                    high=c.high,
                    findings_count=c.findings_count,
                    primary_language=c.primary_language,
                    adoption_score=getattr(c, "adoption_score", None),
                    adoption_count=getattr(c, "adoption_count", None),
                    adoption_unit=getattr(c, "adoption_unit", None),
                    page_path=path,
                    last_scanned_at=getattr(c, "last_scanned_at", None),
                    scan_source="live",
                ), pool))
        return out
    except Exception:
        logger.warning("community_scans fetch failed", exc_info=True)
        return None


@router.get("", response_model=CatalogResponse, dependencies=[Depends(rate_limit_reads)])
async def scan_catalog(
    surface: str | None = Query(
        None, pattern="^(x402|mcp|npm|pypi|github|crates|huggingface|docker|openclaw|community)$",
    ),
    q: str | None = Query(None, max_length=200),
    severity: str | None = Query(None, pattern="^(critical|high|clean|skipped)$"),
    grade: str | None = Query(
        None, pattern="^(certified|verified|trusted|standard|minimal|restricted|A|B|C)$",
    ),
    category: str | None = Query(None, max_length=40),
    decision: str | None = Query(None, pattern="^(safe|review|do_not_connect)$"),
    sort: str = Query(
        "default", pattern=SORT_PATTERN,
        description=(
            "Sort key. name (A-Z first), adoption (most used first), checked (newest "
            "first), answer (Safe to connect first), score (highest first); "
            "score-desc / score-asc are the score key with its direction. default is "
            "the Browse rank and ignores dir."
        ),
    ),
    direction: str | None = Query(
        None, alias="dir", pattern="^(asc|desc)$",
        description=(
            "Flip a sort key: asc or desc. Omitted, each key takes its natural "
            "direction (see sort). Rows with no value for the key sort last either way."
        ),
    ),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: AsyncSession = Depends(get_db),
    response: Response = None,  # type: ignore[assignment]  # injected by FastAPI
) -> CatalogResponse:
    """Return a paginated, filterable catalog of every scan — the static launch
    corpus plus community (on-demand) scans that grow the dataset over time."""
    if response is not None:
        response.headers["Cache-Control"] = CATALOG_CACHE_CONTROL
    key = _default_view_key(surface, q, severity, grade, category, decision, sort, limit, offset,
                            direction)
    if key is not None:
        return await _cached_default_view(key, db)
    return await _catalog_view(surface, q, severity, grade, category, decision, sort, limit,
                               offset, db, direction=direction)


def _default_view_key(
    surface: Any, q: Any, severity: Any, grade: Any, category: Any, decision: Any,
    sort: Any, limit: Any, offset: Any, direction: Any = None,
) -> tuple[Any, ...] | None:
    """(surface, sort, limit) for a default view's first page, else None. A direct call
    passes Query() objects for omitted params; anything that is not a plain value
    takes the uncached path. An explicit ``dir`` is never cached."""
    def _val(v: Any) -> str | None:
        return v if isinstance(v, str) and v else None

    if any(_val(v) for v in (q, severity, grade, category, decision, direction)):
        return None
    if not isinstance(limit, int) or not isinstance(offset, int) or offset != 0:
        return None
    if (_val(surface), sort) not in _DEFAULT_VIEWS:
        return None
    return (_val(surface), sort, limit)


async def _cached_default_view(key: tuple[Any, ...], db: AsyncSession) -> CatalogResponse:
    """Serve a default view from the per-process cache (no filtering, sorting or summary
    work on a hit). The entry is valid for the catalog object and community-rows fill it
    was computed from (a fill is served stale for at most COMMUNITY_ROWS_MAX_STALE_SECONDS
    past its TTL while it refills). Callers get a deep copy."""
    surface, sort, limit = key
    catalog = _get_catalog()
    await _community_rows(db)  # refills the shared rows when their TTL has lapsed
    fill = _COMMUNITY_CACHE
    hit = _VIEW_CACHE.get(key)
    if (
        hit is not None and fill is not None
        and hit[0] is catalog and hit[1] is fill and hit[3] > _now()
    ):
        return hit[2].model_copy(deep=True)
    out = await _catalog_view(surface, None, None, None, None, None, sort, limit, 0, db)
    # Only store what was computed from inputs that are still current (a write or a
    # refill during the await makes this result one fill old).
    if fill is not None and _COMMUNITY_CACHE is fill and _CATALOG_CACHE is catalog:
        now = _now()
        for k in [k for k, v in _VIEW_CACHE.items() if v[3] <= now or v[1] is not fill]:
            del _VIEW_CACHE[k]
        # Valid while its fill is: a refill (or a stale fill aged out) makes a new one.
        _VIEW_CACHE[key] = (catalog, fill, out.model_copy(deep=True),
                            now + COMMUNITY_ROWS_TTL_SECONDS + COMMUNITY_ROWS_MAX_STALE_SECONDS)
    return out


def _corpus_rank(r: CatalogRow) -> tuple[Any, ...]:
    """Which of several launch-corpus rows for one page stays: a scored row over an
    unscored one, then the LOWEST score (a collection page leads with its worst skill,
    and a stale corpus row must never hide a worse answer behind a better one), then
    the most adopted."""
    return (r.trust_score is None, r.trust_score or 0, -(r.adoption_count or 0))


def _dedupe_static(rows: list[CatalogRow]) -> list[CatalogRow]:
    """Collapse launch-corpus rows that open the same page to one (``_corpus_rank``),
    kept at the first row's position. Rows with no page are untouched."""
    best: dict[str, CatalogRow] = {}
    for r in rows:
        k = page_key(r)
        if k is None:
            continue
        cur = best.get(k)
        if cur is None or _corpus_rank(r) < _corpus_rank(cur):
            best[k] = r
    out: list[CatalogRow] = []
    placed: set[str] = set()
    for r in rows:
        k = page_key(r)
        if k is None:
            out.append(r)
        elif k not in placed:
            placed.add(k)
            out.append(best[k])
    return out


def _take_over(live: CatalogRow, corpus: CatalogRow) -> CatalogRow:
    """The live row that replaces a corpus row for the same page. It keeps the corpus
    row's surface tab (a GitHub scan of a repo listed as an MCP server stays in the MCP
    tab) and fills adoption the live row has not computed yet; the answer, score,
    counts and scan date are the live row's own."""
    update: dict[str, Any] = {}
    if corpus.surface != live.surface:
        update["surface"] = corpus.surface
        update["category"] = corpus.category
        if corpus.surface == "mcp":
            update["is_mcp_server"] = True
    if live.adoption_count is None and corpus.adoption_count is not None:
        update["adoption_count"] = corpus.adoption_count
        update["adoption_unit"] = corpus.adoption_unit
        update["adoption_score"] = corpus.adoption_score
    return live.model_copy(update=update) if update else live


def _supersede(
    catalog: dict[str, Any], community: list[CatalogRow],
) -> tuple[list[CatalogRow], list[CatalogRow], list[CatalogRow]]:
    """Merge the live (community) rows into the launch corpus, one row per page URL: a
    live row for a page replaces the corpus row for it (the skyvern case: a launch MCP
    registry row said 0 / Do not connect while the fresh scan its page shows says 87 /
    Safe). Returns (merged rows, the live rows as listed, the corpus rows dropped)."""
    static: list[CatalogRow] = catalog["rows"]
    by_key: dict[str, CatalogRow] = catalog.get("static_by_key") or {}
    replace: dict[int, CatalogRow] = {}
    dropped: list[CatalogRow] = []
    listed: list[CatalogRow] = []
    extra: list[CatalogRow] = []
    for c in community:
        k = page_key(c)
        s = by_key.get(k) if k is not None else None
        if s is not None and id(s) not in replace:
            row = _take_over(c, s)
            replace[id(s)] = row
            dropped.append(s)
        else:
            row = c
            extra.append(row)
        listed.append(row)
    if not replace:
        return static + extra, listed, dropped
    return [replace.get(id(r), r) for r in static] + extra, listed, dropped


def _drop_from_summary(summary: CatalogSummary, dropped: list[CatalogRow]) -> None:
    """Take superseded corpus rows out of the corpus counts (in place)."""
    for r in dropped:
        surf = r.surface
        summary.total_scans -= 1
        summary.by_surface[surf] = summary.by_surface.get(surf, 0) - 1
        b = _severity_bucket(r)
        if b == BUCKET_CRITICAL:
            summary.by_surface_critical[surf] = summary.by_surface_critical.get(surf, 0) - 1
        elif b == BUCKET_HIGH:
            summary.by_surface_high[surf] = summary.by_surface_high.get(surf, 0) - 1
        if b in _VERDICT_BUCKETS:
            summary.by_surface_scanned[surf] = summary.by_surface_scanned.get(surf, 0) - 1
        elif b == BUCKET_SKIPPED:
            summary.by_surface_skipped[surf] = summary.by_surface_skipped.get(surf, 0) - 1
        if surf != "x402":
            summary.repo_scans_total -= 1
            if b == BUCKET_CRITICAL:
                summary.repo_scans_with_critical -= 1
            elif b == BUCKET_HIGH:
                summary.repo_scans_with_high -= 1
            if b in _VERDICT_BUCKETS:
                summary.repo_scans_scanned -= 1
            elif b == BUCKET_SKIPPED:
                summary.repo_scans_skipped -= 1


def _rescan_target(r: CatalogRow) -> tuple[str, str, str] | None:
    """The (surface, owner, repo) coordinate whose live scan lands on this corpus row's
    page, in the catalog re-scan loop's terms; None when the row has no scannable page."""
    path = r.page_path or ""
    if path.startswith("/check/pkg/"):
        return (r.surface, r.surface, r.name)
    if path.startswith("/check/skill/"):
        owner, _, repo = (r.full_name or "").partition("/")
        return ("openclaw", owner, repo) if owner and repo else None
    if path.startswith("/check/mcp?"):
        ep = next((v for v in (r.endpoint_url, r.name, r.full_name)
                   if v and _HTTP_RE.match(v)), None)
        return ("mcp", "mcp", ep) if ep else None
    if path.startswith("/check/"):
        owner, _, repo = (r.full_name or "").partition("/")
        # A repo page is the GitHub scan (an MCP registry row's page is its source repo).
        return ("github", owner, repo) if owner and repo and "/" not in repo else None
    return None


def stale_corpus_targets(
    live_keys: set[str], limit: int, skip: set[str] | None = None,
) -> list[tuple[str, str, str, str]]:
    """Launch-corpus rows whose page has no live scan yet, as re-scan targets
    ``(page_key, surface, owner, repo)``, so a live scan replaces each stale row for good
    (not just hides it). Half the batch is Do-not-connect rows (the answers most likely
    to be stale and most costly when wrong), the rest the most adopted other rows; each
    half by adoption. Blocking (walks the whole corpus): run it in a thread."""
    if limit <= 0:
        return []
    skip = skip or set()
    dnc: list[tuple[int, str, tuple[str, str, str]]] = []
    other: list[tuple[int, str, tuple[str, str, str]]] = []
    for r in _get_catalog()["rows"]:
        if r.surface == "x402" or r.scan_source != "launch" or r.skipped:
            continue
        k = page_key(r)
        if k is None or k in live_keys or k in skip:
            continue
        t = _rescan_target(r)
        if t is None:
            continue
        item = (-(r.adoption_count or 0), k, t)
        (dnc if r.decision == "do_not_connect" else other).append(item)
    dnc.sort(key=lambda x: x[:2])
    other.sort(key=lambda x: x[:2])
    half = (limit + 1) // 2
    picked = dnc[:half] + other[:limit - min(half, len(dnc))]
    if len(picked) < limit:
        picked += dnc[half:half + limit - len(picked)]
    return [(k, *t) for _a, k, t in picked]


def _is_repo_page_row(r: CatalogRow) -> bool:
    """A row that opens a GitHub repo's own page (/check/<owner>/<repo>): a github row,
    or an MCP-server row listed by its repo rather than a live endpoint
    (paperclipai/paperclip). Its page leads with the worse of the repo's answer and its
    skills' answer, so its Browse row must too."""
    if r.surface == "github":
        return True
    if r.surface != "mcp" or not r.full_name or r.full_name.count("/") != 1:
        return False
    path = r.page_path or ""
    return path.lower() == f"/check/{r.full_name}".lower()


async def _repo_leads_skill_collections(
    rows: list[CatalogRow], *, drop_skill_rows: bool = True,
) -> list[CatalogRow]:
    """A repo graded as a collection of agent skills is ONE tool in Browse: its plain
    GitHub row. Its lead answer is the WORSE of the repo's own stored answer and the
    collection's (``public_scan_router.skill_leads``, owner decision 2026-12-04, option
    A), as its result page, badge and card lead with; the other answer rides on the row
    as ``other_answer``. When the skill leads, the row's answer, reason (naming the
    skill), score and critical / high counts are the skill's, so the decision and
    severity filters and the answer mix match it; Certified never shows beside it.
    The skill row for that repo is dropped (``drop_skill_rows``; the community tab keeps
    every scan). A repo whose collection is cached but has no skill row listed is found
    through the skill cache (``cached_collection_repos``, one MGET). Cache-only, no
    scans; a repo listed only as a skill keeps its row."""
    github_rows = {(r.full_name or "").lower(): r for r in rows if _is_repo_page_row(r)}
    if not github_rows:
        return rows
    from src.api.public_scan_router import (
        cached_collection_repos,
        skill_collection_line,
        skill_lead_reason,
        skill_leads,
    )

    # Repos listed both as a skill and as a plain repo, plus repos whose skill cache
    # holds a multi-skill result (the same helper the badge reads through).
    skill_rows = {(r.full_name or "").lower(): r for r in rows
                  if r.surface == "openclaw" and (r.full_name or "").lower() in github_rows}
    candidates = set(skill_rows) | await cached_collection_repos(
        [r.full_name or "" for k, r in github_rows.items() if k not in skill_rows])
    lines: dict[str, tuple[dict, str]] = {}  # lower full_name -> (line, skill page)
    for key in sorted(candidates):
        if key.count("/") != 1:
            continue
        src_row = skill_rows.get(key) or github_rows[key]
        owner, repo = (src_row.full_name or "").split("/", 1)
        # The one rule every surface uses (a graded multi-skill collection only).
        line = await skill_collection_line(owner, repo)
        if line is None or line.get("trust_score") is None:
            continue
        srow = skill_rows.get(key)
        lines[key] = (line, (srow.page_path if srow else None)
                      or f"/check/skill/{owner}/{repo}")
    if not lines:
        return rows
    out: list[CatalogRow] = []
    for r in rows:
        key = (r.full_name or "").lower()
        if key not in lines:
            out.append(r)
            continue
        if r.surface == "openclaw":
            if not drop_skill_rows:
                out.append(r)
            continue
        if not _is_repo_page_row(r):
            out.append(r)
            continue
        line, skill_path = lines[key]
        # Copies: cached rows are shared across requests and never mutated.
        if skill_leads(r.decision if r.trust_score is not None else None, line):
            out.append(r.model_copy(update={
                "trust_score": line["trust_score"],
                "decision": line["decision"],
                "decision_reason": skill_lead_reason(line),
                "critical": line.get("critical"),
                "high": line.get("high"),
                "certified_mark": False,
                "other_answer": CatalogOtherAnswer(
                    subject="repository", decision=r.decision, trust_score=r.trust_score,
                    page_path=r.page_path or f"/check/{r.full_name}"),
            }))
        else:
            out.append(r.model_copy(update={"other_answer": CatalogOtherAnswer(
                subject="skill", decision=line["decision"],
                trust_score=line["trust_score"], page_path=skill_path)}))
    return out


def _resolve_sort(sort: Any, direction: Any) -> tuple[str, str] | None:
    """(key, "asc"|"desc") for an explicit sort, or None for the default rank. A legacy
    score-asc / score-desc names its own direction; an explicit ``dir`` wins over it."""
    if not isinstance(sort, str):
        return None
    if sort in _SORT_ALIASES:
        key, natural = _SORT_ALIASES[sort]
    elif sort in SORT_NATURAL_DIR:
        key, natural = sort, SORT_NATURAL_DIR[sort]
    else:
        return None
    if isinstance(direction, str) and direction in ("asc", "desc"):
        return key, direction
    return key, natural


def _row_identity(r: CatalogRow) -> tuple[str, ...]:
    """The stable tiebreaker: one row per page, so the page path (then the names) tell
    rows apart and equal sort values always come back in the same order."""
    return (r.surface or "", r.page_path or "", r.full_name or "", r.name or "",
            r.endpoint_url or "")


def _sort_value(r: CatalogRow, key: str) -> Any:
    """The row's value for one sort key, or None when it has none (sorts last)."""
    if key == "name":
        return (r.name or r.full_name or "").lower() or None
    if key == "adoption":
        return r.adoption_count
    if key == "score":
        return r.trust_score
    if key == "checked":
        when = r.last_scanned_at
        if when is None:
            return None
        return when if when.tzinfo is not None else when.replace(tzinfo=timezone.utc)
    if key == "answer":
        rank = _ANSWER_RANK.get(r.decision or "")
        if rank is None:
            return None
        # Within one answer the stronger score leads Safe-first, the weaker leads
        # Do-not-connect-first (the flip reverses both).
        score = r.trust_score if r.trust_score is not None else -1
        return (rank, -score)
    raise ValueError(f"unknown sort key {key!r}")


def _sort_rows(rows: list[CatalogRow], key: str, direction: str) -> list[CatalogRow]:
    """Sort by one whitelisted key either way. Rows with no value sort last in both
    directions; ties keep the identity order (Python's sort is stable)."""
    known: list[tuple[Any, CatalogRow]] = []
    unknown: list[CatalogRow] = []
    for r in sorted(rows, key=_row_identity):
        v = _sort_value(r, key)
        if v is None:
            unknown.append(r)
        else:
            known.append((v, r))
    known.sort(key=lambda vr: vr[0], reverse=direction == "desc")
    return [r for _, r in known] + unknown


async def _catalog_view(
    surface: str | None, q: str | None, severity: str | None, grade: str | None,
    category: str | None, decision: Any, sort: str, limit: int, offset: int,
    db: AsyncSession, direction: Any = None,
) -> CatalogResponse:
    """Filter, sort and page the catalog for one query (the uncached path)."""
    catalog = _get_catalog()
    rows: list[CatalogRow] = catalog["rows"]
    summary: CatalogSummary = catalog["summary"]

    # Merge in community scans (on-demand scans users ran). Search + the
    # 'community' tab see them; other single-surface tabs stay the launch corpus.
    community = await _community_rows(db)
    # One row per page URL: a live scan replaces the launch-corpus row for its page.
    merged, listed, dropped = _supersede(catalog, community)
    summary = summary.model_copy(deep=True)
    _drop_from_summary(summary, dropped)
    by_surface = dict(summary.by_surface)
    by_surface["community"] = len(community)
    # Community rows carry their real surface — count them into their own tab so
    # surfaces with no static launch corpus (crates, huggingface) show a live count.
    # A live row that replaced a corpus row counts in that row's tab (as listed).
    for _r in listed:
        _s = (_r.surface or "").lower()
        if _s and _s != "community":
            by_surface[_s] = by_surface.get(_s, 0) + 1
    summary.by_surface = by_surface
    summary.total_scans += len(community)
    # Community rows now carry their REAL surface (npm/pypi/mcp/github/openclaw), so
    # a published package appears in its own surface tab too. Add them everywhere
    # except the dedicated 'community' tab (which shows them all, below).
    if community and surface != "community":
        rows = merged
    if surface != "openclaw":
        # The Skills tab lists the skill rows themselves (each skill page leads with the
        # skill's own answer), so a collection is not folded into its repo row there.
        rows = await _repo_leads_skill_collections(rows)

    # Static rows are already categorized at build time (cached). Only categorize the
    # small community set here, and merge its counts onto the cached static counts.
    cat_counts = dict(catalog.get("static_cats") or {})
    for _r in dropped:
        cat_counts[_r.category or "Library"] = cat_counts.get(_r.category or "Library", 0) - 1
    for _r in listed:
        if _r.category is None:
            _r.category = _categorize(_r)
        cat_counts[_r.category or "Library"] = cat_counts.get(_r.category or "Library", 0) + 1
    summary.by_category = dict(
        sorted(((k, v) for k, v in cat_counts.items() if v > 0), key=lambda kv: -kv[1]))

    filtered = rows
    if surface == "community":
        # The 'community' tab = every on-demand scan, any surface; a skill collection's
        # repo row leads with the worse answer there too (its skill scan stays listed).
        filtered = await _repo_leads_skill_collections(community, drop_skill_rows=False)
    elif surface:
        filtered = [r for r in filtered if r.surface == surface]
    else:
        # x402 endpoints are scored from their listing alone: they live only under
        # their own kind (surface=x402), never in an all-surfaces list or its counts,
        # or ~33k listing-only Safe rows would change what Safe means across the
        # catalog (design review 2026-11-11).
        filtered = [r for r in filtered if r.surface != "x402"]
    if not q:
        # A testnet-only x402 listing cannot take real payment: out of the default
        # views, still findable by name (design review 2026-11-11).
        filtered = [r for r in filtered if not (r.surface == "x402" and r.testnet_only)]
    if category:
        filtered = [r for r in filtered if r.category == category]
    if q:
        # Separator-insensitive match across name / full_name / owner so
        # "news digest", "news-digest", "news_digest" and "kenneives/news-digest"
        # all find the same repo (users don't type the exact punctuation).
        def _norm(s: str) -> str:
            return re.sub(r"[-_\s./]+", "", (s or "").lower())
        needle = _norm(q)
        filtered = [
            r for r in filtered
            if needle in _norm(getattr(r, "name", ""))
            or needle in _norm(getattr(r, "full_name", ""))
            or needle in _norm(getattr(r, "owner", ""))
        ]
    # Severity = the exclusive buckets from _severity_bucket, so these totals are the
    # same numbers /flagged-stat reports. "clean" is stricter than the stat's clean
    # bucket: it also requires a Trusted-band score (>= 80), i.e. "safe to connect",
    # not merely "no high or critical finding".
    if severity == "critical":
        filtered = [r for r in filtered if _severity_bucket(r) == BUCKET_CRITICAL]
    elif severity == "high":
        filtered = [r for r in filtered if _severity_bucket(r) == BUCKET_HIGH]
    elif severity == "clean":
        filtered = [
            r for r in filtered
            if _severity_bucket(r) == BUCKET_CLEAN and (r.trust_score or 0) >= 80
        ]
    elif severity == "skipped":
        filtered = [r for r in filtered if _severity_bucket(r) == BUCKET_SKIPPED]

    # Grade filter (curation): "certified" = rows carrying the Certified mark; a tier
    # value (verified … minimal) = that tier's score floor and above
    # (src/trust_tiers.py); A/B/C = the legacy letter band and above, kept for links
    # already in the wild.
    if grade == "certified":
        filtered = [r for r in filtered if r.certified_mark]
    elif grade in TIER_FLOORS:
        _floor = TIER_FLOORS[grade]
        filtered = [r for r in filtered if r.trust_score is not None and r.trust_score >= _floor]
    elif grade:
        _min_ok = {
            "A": {"A+", "A"},
            "B": {"A+", "A", "B"},
            "C": {"A+", "A", "B", "C"},
        }.get(grade)
        if _min_ok:
            filtered = [r for r in filtered if (r.grade or "") in _min_ok]

    # Three-phrase filter: Safe to connect / Review before you connect / Do not connect.
    if isinstance(decision, str) and decision:  # (a direct call passes the Query default)
        filtered = [r for r in filtered if r.decision == decision]

    resolved = _resolve_sort(sort, direction)
    if resolved is not None:
        filtered = _sort_rows(filtered, *resolved)
    else:
        # DEFAULT rank (no explicit sort): "widely relied upon" first — the most-adopted
        # tools lead (stars for repos, downloads for packages/community rows), which
        # surfaces a natural spread of real scores (popular != perfect) instead of leading
        # with a block of 100s. Skipped/errored scrapes (e.g. thousands of unscannable
        # MCP-registry entries) still sink to the bottom; trust_score is only a tiebreaker
        # among rows of equal adoption. (Kenne 2026-08-26: default to widely-relied-upon.)
        def _rank(r: CatalogRow):
            junk = bool(r.skipped or r.scan_error)
            return (
                junk,
                -(r.adoption_count or -1),
                -(r.trust_score if r.trust_score is not None else -1),
            )
        filtered = sorted(filtered, key=_rank)

    total = len(filtered)
    page = await _attach_sandbox(filtered[offset:offset + limit])

    return CatalogResponse(
        summary=summary,
        rows=[as_catalog_row(r) for r in page],
        total=total,
        offset=offset,
        limit=limit,
    )


async def browse_listed_rows(db: AsyncSession) -> list[CatalogRow]:
    """Every row the all-kinds Browse list holds before any filter: the launch corpus
    with the live (community) scans merged in, one row per page (``_supersede``), a
    skill collection's skill row dropped (``_repo_leads_skill_collections``), and
    x402 left out. ``GET /public/scan-catalog?decision=<d>`` counts these rows by
    ``decision``, so the admin dashboard counts the same set and its totals equal the
    site's (Home / Browse answer mix). Mirrors ``_catalog_view`` with no filters."""
    community = await _community_rows(db)
    merged, _listed, _dropped = _supersede(_get_catalog(), community)
    rows = await _repo_leads_skill_collections(merged)
    return [r for r in rows if r.surface != "x402"]


def raw_row_count(catalog: dict[str, Any], community: list[CatalogRow]) -> int:
    """Corpus rows plus every community scan, x402 left out, BEFORE one-row-per-page
    merging: a page with both a corpus row and a live scan counts twice here. The
    dashboard's pre-2026-11-13 catalog total; kept as a labelled figure, not a headline."""
    return sum(1 for r in catalog["rows"] if r.surface != "x402") + sum(
        1 for r in community if r.surface != "x402")


@router.post("/refresh", include_in_schema=False)
async def refresh_catalog(
    current_entity: Entity = Depends(get_current_entity),
) -> dict[str, Any]:
    """Force-rebuild the in-memory catalog from disk. Admin only: the rebuild reads
    every scan file on disk, so an anonymous caller must not be able to trigger it.

    Host scripts do not call this: each worker reloads on its own when a launch-scan
    file changes (``reload_catalog_if_sources_changed``). This rebuilds only the worker
    that answers the request; it stays for an admin who wants it now."""
    require_admin(current_entity)
    global _CATALOG_CACHE
    _CATALOG_CACHE = None
    _drop_derived_caches()
    catalog = _get_catalog()
    return {"status": "rebuilt", "total_scans": catalog["summary"].total_scans}


@router.get("/flagged-stat", dependencies=[Depends(rate_limit_reads)])
async def flagged_stat(
    db: AsyncSession = Depends(get_db),
    response: Response = None,  # type: ignore[assignment]  # injected by FastAPI
) -> dict[str, Any]:
    """Single source of truth for the headline stat: the share of SCANNED tools that carry
    a high or critical finding. The homepage, the Index and the State of Agent Security
    report all read this, computed server-side over the launch corpus + community rows.

    Every count is an exclusive bucket (see `_severity_bucket`), so a tool is counted
    once no matter how many findings it has, and the denominator is only tools that
    actually received a verdict. x402 endpoints are compliance probes, not code scans,
    and are excluded entirely.

    Response:
    - `scanned_total`: tools with a verdict (the denominator). Alias: `scanned`.
    - `critical`: tools with >=1 critical finding.
    - `high_only`: tools with >=1 high finding and no critical.
    - `flagged`: critical + high_only. Every flagged tool counted exactly once.
    - `clean`: scanned tools with no high or critical finding.
    - `skipped`: catalog rows with no verdict (fetch skipped / scan error). NOT in the
      denominator. `total` = scanned_total + skipped.
    - `pct`: flagged / scanned_total, whole percent (None if nothing scanned);
      `flagged_pct` and `critical_pct` carry one decimal.
    - `by_surface`: the same keys per surface (mcp, npm, pypi, openclaw, github, ...).

    `pct`, `flagged` and `scanned` are kept for existing callers. Before 2026-10-01 they
    double-counted tools with both a critical and a high finding and divided by every
    catalog row including never-scanned ones; they are now the honest figures.

    Agreement guarantee: `critical`, `high_only` and `skipped` (overall and per surface)
    equal the `total` of `GET /public/scan-catalog?severity=critical|high|skipped`. The
    list's `severity=clean` additionally requires a score >= 80, so it is a subset of
    `clean` here.
    """
    global _FLAGGED_STAT_CACHE
    if response is not None:
        response.headers["Cache-Control"] = CATALOG_CACHE_CONTROL
    catalog = _get_catalog()
    community = await _community_rows(db)
    # The stat is a pure function of the catalog object and the community rows. For the
    # same catalog it is served from cache; when it is past FLAGGED_STAT_TTL_SECONDS or
    # the community rows changed (a write in another worker), the cached value is served
    # and one background refresh recomputes it (stale-while-revalidate). A write in this
    # worker or an admin refresh clears the cache, so the next request computes once.
    cached = _FLAGGED_STAT_CACHE
    if cached is not None and cached[0] is catalog:
        if not (cached[3] > _now() and _same_rows(cached[1], community)):
            _schedule_flagged_stat_refresh()
        return copy.deepcopy(cached[2])
    out = await _compute_stat(catalog, community)
    _FLAGGED_STAT_CACHE = (catalog, community, out, _now() + FLAGGED_STAT_TTL_SECONDS)
    return copy.deepcopy(out)


def _same_rows(a: list[CatalogRow], b: list[CatalogRow]) -> bool:
    return len(a) == len(b) and all(x is y or x == y for x, y in zip(a, b))


async def _refresh_flagged_stat() -> None:
    """Recompute the /flagged-stat cache off the request path. Never raises: a failure
    is logged and the cached value (if any) keeps being served."""
    global _FLAGGED_STAT_CACHE
    gen = _FLAGGED_STAT_GEN
    try:
        # Pick up a host re-score's rewritten launch-scan files (see
        # reload_catalog_if_sources_changed); the timer runs this in every worker.
        reloaded = False
        try:
            reloaded = await asyncio.to_thread(reload_catalog_if_sources_changed)
        except Exception:
            logger.warning("scan catalog source reload failed", exc_info=True)
        catalog = await asyncio.to_thread(_get_catalog)
        from src.database import async_session

        async with async_session() as db:
            community = await _refill_community_rows(db)
        fill = _COMMUNITY_CACHE
        if fill is None or fill[1] <= _now():
            # The DB read failed (or a write just cleared it). Computing over an empty
            # community set would publish a wrong figure, so keep the current one.
            return
        out = await _compute_stat(catalog, community)
        if gen != _FLAGGED_STAT_GEN or catalog is not _CATALOG_CACHE:
            return  # invalidated meanwhile; the next request computes from fresh inputs
        _FLAGGED_STAT_CACHE = (catalog, community, out, _now() + FLAGGED_STAT_TTL_SECONDS)
        if reloaded:
            # The old catalog's last reference (the previous stat) is gone now.
            del catalog, community, out
            await asyncio.to_thread(_release_free_heap)
    except Exception:
        logger.warning("flagged-stat background refresh failed", exc_info=True)


def _schedule_flagged_stat_refresh() -> asyncio.Task[None]:
    """Start a background refresh unless one is already running on this event loop
    (at most one per worker). Returns the running task."""
    global _FLAGGED_STAT_TASK
    loop = asyncio.get_running_loop()
    cur = _FLAGGED_STAT_TASK
    if cur is not None and cur[0] is loop and not cur[1].done():
        return cur[1]
    task = loop.create_task(_refresh_flagged_stat(), name="flagged-stat-refresh")
    _FLAGGED_STAT_TASK = (loop, task)
    return task


async def _flagged_stat_timer(interval: float) -> None:
    while True:
        # shield: cancelling the timer must not cancel a refresh a request started
        await asyncio.shield(_schedule_flagged_stat_refresh())
        await asyncio.sleep(interval)


def start_flagged_stat_refresher(
    interval: float = FLAGGED_STAT_REFRESH_SECONDS,
) -> asyncio.Task[None]:
    """Start the proactive /flagged-stat refresh timer (first refresh immediately).
    Idempotent per event loop; stop it with `stop_flagged_stat_refresher`."""
    global _FLAGGED_STAT_TIMER
    loop = asyncio.get_running_loop()
    cur = _FLAGGED_STAT_TIMER
    if cur is not None and cur.get_loop() is loop and not cur.done():
        return cur
    _FLAGGED_STAT_TIMER = loop.create_task(
        _flagged_stat_timer(interval), name="flagged-stat-timer",
    )
    return _FLAGGED_STAT_TIMER


async def stop_flagged_stat_refresher() -> None:
    """Cancel the refresh timer and any in-flight refresh started on this loop."""
    global _FLAGGED_STAT_TIMER, _FLAGGED_STAT_TASK
    loop = asyncio.get_running_loop()
    tasks = [_FLAGGED_STAT_TIMER, _FLAGGED_STAT_TASK[1] if _FLAGGED_STAT_TASK else None]
    _FLAGGED_STAT_TIMER = None
    _FLAGGED_STAT_TASK = None
    for task in tasks:
        if task is None or task.done():
            continue
        with contextlib.suppress(RuntimeError):  # a task left on a closed loop
            task.cancel()
        if task.get_loop() is loop:
            with contextlib.suppress(asyncio.CancelledError):
                await task


async def _compute_stat(catalog: dict[str, Any], community: list[CatalogRow]) -> dict[str, Any]:
    """The /flagged-stat response: the flagged counts plus the answer mix, computed off
    the event loop (the skill-collection step reads the scan cache, so it stays async)."""
    out = await asyncio.to_thread(_compute_flagged_stat, catalog, community)
    out["answer_mix"] = await _answer_mix(catalog, community)
    return out


async def _answer_mix(catalog: dict[str, Any], community: list[CatalogRow]) -> dict[str, Any]:
    """The answer mix every surface leads with, in one figure set. Counts the rows the
    all-kinds Browse list holds (``browse_listed_rows``: one row per page, a skill
    collection as one tool, x402 left out), so ``safe`` / ``review`` / ``do_not_connect``
    / ``certified`` equal the ``total`` of ``GET /public/scan-catalog?decision=<d>`` and
    ``?grade=certified``. ``x402_scored`` (paid x402 endpoints) is never in
    ``tools_checked``."""
    merged, _listed, _dropped = await asyncio.to_thread(_supersede, catalog, community)
    rows = await _repo_leads_skill_collections(merged)
    mix = {"safe": 0, "review": 0, "do_not_connect": 0}
    certified = 0
    for r in rows:
        if r.surface == "x402":
            continue
        if r.decision in mix:
            mix[r.decision] += 1
        if r.certified_mark:
            certified += 1
    summary = catalog.get("summary")
    x402 = getattr(summary, "x402_scored", None) or getattr(summary, "x402_endpoints_total", 0)
    return {
        **mix,
        "certified": certified,
        "tools_checked": sum(mix.values()),
        "x402_scored": x402 or 0,
    }


def _compute_flagged_stat(
    catalog: dict[str, Any], community: list[CatalogRow],
) -> dict[str, Any]:
    rows, _listed, _dropped = _supersede(catalog, community)
    totals = _flagged_counts(rows)
    grouped: dict[str, list[CatalogRow]] = {}
    for r in rows:
        if r.surface != "x402":
            grouped.setdefault(r.surface, []).append(r)
    by_surface = {s: _flagged_counts(grouped[s]) for s in sorted(grouped)}
    return {
        # legacy keys (same meaning as the new ones, now computed honestly)
        "pct": totals["pct"],
        "flagged": totals["flagged"],
        "scanned": totals["scanned_total"],
        # explicit, exclusive counts
        "scanned_total": totals["scanned_total"],
        "critical": totals["critical"],
        "high_only": totals["high_only"],
        "clean": totals["clean"],
        "skipped": totals["skipped"],
        "total": totals["total"],
        "flagged_pct": totals["flagged_pct"],
        "critical_pct": totals["critical_pct"],
        "by_surface": by_surface,
    }


@router.get("/percentile", dependencies=[Depends(rate_limit_reads)])
async def score_percentile(score: int = Query(..., ge=0, le=100)) -> dict[str, Any]:
    """"Safer than X% of scanned tools." Returns the percentile of `score` against the
    catalog's scored-tool distribution (share scoring strictly lower), plus the population."""
    import bisect
    scores: list[int] = _get_catalog().get("scores") or []
    n = len(scores)
    if not n:
        return {"score": score, "percentile": None, "population": 0}
    below = bisect.bisect_left(scores, score)
    pct = round((below / n) * 100)
    return {"score": score, "percentile": pct, "population": n}


@router.get("/recent", dependencies=[Depends(rate_limit_reads)])
async def recent_scans(
    limit: int = Query(15, ge=1, le=50),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """The N most-recently-scanned tools — the live 'just scanned…' feed. Real scans only."""
    from src.models import CommunityScan
    try:
        rows = (await db.execute(
            select(CommunityScan)
            .where(CommunityScan.trust_score.isnot(None))
            .order_by(CommunityScan.last_scanned_at.desc())
            .limit(limit)
        )).scalars().all()
    except Exception:
        logger.warning("recent_scans fetch failed", exc_info=True)
        return {"items": []}
    items = []
    for c in rows:
        surf = (getattr(c, "surface", None) or "github").lower()
        _pkg = surf in ("npm", "pypi", "crates", "huggingface", "docker", "mcp")
        name = c.repo if _pkg else c.full_name
        items.append({
            "surface": surf,
            "name": name,
            "full_name": c.full_name,
            "trust_score": c.trust_score,
            "critical": c.critical,
            "high": c.high,
            "at": c.last_scanned_at.isoformat() if c.last_scanned_at else None,
        })
    return {"items": items}
