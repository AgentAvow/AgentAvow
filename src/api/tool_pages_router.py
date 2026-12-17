"""Server-rendered tool pages for crawlers (SEO audit 2026-12-04, fix 1).

A tool page (``/check/<owner>/<repo>``, ``/check/pkg/<registry>/<name>``,
``/check/skill/<owner>/<repo>``, ``/check/mcp?endpoint=...``) is a React page that
fetches its result from ``/api/v1/public/scan/...``. robots.txt blocks ``/api/``, so a
crawler saw an empty shell with the home title, then "Couldn't scan". Nginx now hands
crawlers and other non-browser clients (the same ``$docs_spa`` rule as the docs) to
this router; a person still gets the React page with live data.

Rules:

* **Stored results only.** A page reads the ``community_scans`` row (score, answer,
  reason, scan date and the ``page_snapshot`` of its top findings), falling back to the
  Redis scan cache for the findings and to the launch corpus for a tool with no live
  row. Nothing here starts a scan.
* **Unknown tools are a real 404**, so junk coordinates can't become pages.
* **Quality gate** (``gate``): a page is indexable only when its row is a live scan,
  scanned on or after ``settings.tool_pages_min_scanned_at``, with a final answer and
  its findings on hand. Anything else is served with ``noindex``.
* **One answer per tool.** A GitHub repo that also has a skill answer leads with the
  repo answer and links the skill's answer on a second line; the skill page then
  carries noindex (owner decision 2026-12-04).
* The answer is the one stored at scan time (``src.scanner.verdict.decide`` via
  ``_page_decision``), else ``decide`` over the stored score and counts, as Browse
  does. This module never decides an answer of its own.

``/sitemap-tools.xml`` lists the first N indexable pages (the MCP servers people search
for first, then by tier and adoption), N being the larger of ``settings.tool_pages_sitemap_size``
and the size the weekly Search Console run stepped up to (``src/tool_sitemap_growth.py``).
Past ``settings.tool_pages_sitemap_file_cap`` URLs it becomes a sitemap index over
``/sitemap-tools-<n>.xml``; ``/sitemap.xml`` is served from here too, listing every
file. A Do not connect page is listed, and indexable, only after a person confirmed its
answer (``dnc_reviews``, owner rule 2026-11-11); until then it carries noindex. Browse
links to the first ``settings.tool_pages_browse_links`` of them through
``GET /api/v1/public/scan-catalog/tool-pages``. A URL's ``<lastmod>`` is when its
answer, reason or score last changed (``community_scans.answer_changed_at``: a scan,
a sandbox refresh or a re-decide script that changes it), capped at now; a re-scan with
the same answer doesn't move it. NULL (not re-scanned since t51) reads the scan date.

Which pages the sitemap lists first is ``src/tool_sitemap_selection.py``: MCP servers
and other agent tools, then the other packages, repos and images, then a capped share
of crates (selection version 2).

Every page ends with up to ``SIMILAR_LINKS`` "Similar tools": listed pages only, MCP
servers with MCP servers on any surface, else the same surface group first, nearest in
rank, picked from the cached build (``SimilarIndex``) so the links are stable and cost
no query. Then a line linking the tool directory
(``/api/v1/public/scan-catalog/tool-pages/<surface>``), which links every checked tool
with a Safe or Review answer, so a page outside the sitemap is still reachable.
"""
from __future__ import annotations

import asyncio
import html
import logging
import re
import time
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from typing import Any
from urllib.parse import quote, urlencode, urlsplit

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import undefer

from src.api import page_meta
from src.api.rate_limit import rate_limit_reads
from src.config import settings
from src.database import get_db
from src.package_names import canonical_package_name

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/toolpages", tags=["tool-pages"])
# Under the catalog prefix on purpose: robots.txt allows /api/v1/public/scan-catalog, so
# a rendering crawler can read Browse's links too.
list_router = APIRouter(prefix="/public/scan-catalog", tags=["public-scan"])

SITE = page_meta.SITE
_PKG_SURFACES = ("npm", "pypi", "crates", "huggingface", "docker")
TOP_FINDINGS = 8
# A search result shows about 60-70 characters of a title (SEO review 2026-12-11).
TITLE_MAX = 70
# MCP servers people search for by name (SEO audit 2026-12-04, opportunity 1). Listed
# first in the sitemap when their page passes the gate; the rest go by adoption.
PRIORITY_PAGES: tuple[str, ...] = (
    "/check/microsoft/playwright-mcp",
    "/check/pkg/npm/@playwright/mcp",
    "/check/github/github-mcp-server",
    "/check/upstash/context7",
    "/check/pkg/npm/@upstash/context7-mcp",
    "/check/modelcontextprotocol/servers",
    "/check/pkg/npm/@modelcontextprotocol/server-filesystem",
    "/check/browser-use/browser-use",
    "/check/pkg/pypi/browser-use",
)
_INDEX_TTL_SECONDS = 600
_index_cache: IndexBuild | None = None


# --- what a page is about -------------------------------------------------------

@dataclass
class Coord:
    """One tool page: its catalog coordinate and its URL."""

    surface: str   # github | openclaw | npm | pypi | ... | mcp
    owner: str     # repo owner; the registry for a package; "mcp" for an MCP server
    repo: str      # repo name; the package name; the endpoint URL for an MCP server

    @property
    def path(self) -> str:
        if self.surface in _PKG_SURFACES:
            return f"/check/pkg/{self.surface}/{self.repo}"
        if self.surface == "openclaw":
            return f"/check/skill/{self.owner}/{self.repo}"
        if self.surface == "mcp":
            return "/check/mcp?endpoint=" + quote(self.repo, safe="-_.!~*'()")
        return f"/check/{self.owner}/{self.repo}"

    @property
    def name(self) -> str:
        """How the React page names the tool in its title."""
        if self.surface in _PKG_SURFACES:
            return f"{self.repo} ({self.surface})"
        if self.surface == "openclaw":
            return f"the {self.owner}/{self.repo} skill"
        if self.surface == "mcp":
            return mcp_host_label(self.repo)
        return f"{self.owner}/{self.repo}"

    @property
    def short(self) -> str:
        """The bare name, for link text."""
        if self.surface in _PKG_SURFACES:
            return self.repo
        if self.surface == "mcp":
            return mcp_host_label(self.repo)
        return f"{self.owner}/{self.repo}"

    @property
    def claim_coord(self) -> str:
        """The My Tools claim box coordinate (web/src/rebrand/pages/MyTools.tsx)."""
        if self.surface in _PKG_SURFACES:
            return f"{self.surface}:{self.repo}"
        if self.surface == "openclaw":
            return f"skill:{self.owner}/{self.repo}"
        if self.surface == "mcp":
            return f"mcp:{self.repo}"
        return f"{self.owner}/{self.repo}"

    @property
    def page_key(self) -> str:
        """The catalog's page identity (``scan_catalog_router.page_key``)."""
        from src.api.scan_catalog_router import _path_key
        return _path_key(self.path) or self.path


def mcp_identity(endpoint: str) -> str | None:
    """The endpoint's catalog identity (``src.ssrf.mcp_endpoint_identity``), WITHOUT
    the SSRF check's DNS lookup: this path only reads the database, it never fetches
    the endpoint. None for anything that isn't an https URL with a host."""
    try:
        from src.ssrf import mcp_endpoint_identity
        p = urlsplit((endpoint or "").strip())
        if p.scheme.lower() != "https" or not p.hostname:
            return None
        return mcp_endpoint_identity(p.geturl())
    except Exception:  # noqa: BLE001 — a credential-looking path or a bad URL: no page
        return None


def mcp_host_label(endpoint: str) -> str:
    """Host plus path, as ``mcpHostLabel`` in Check.tsx."""
    try:
        u = urlsplit(endpoint)
        if not u.hostname:
            return "this MCP server"
        return u.hostname + (u.path if u.path and u.path != "/" else "")
    except ValueError:
        return "this MCP server"


@dataclass
class Answer:
    decision: str            # safe | review | do_not_connect
    reason: str
    final: bool
    certified: bool = False

    @property
    def headline(self) -> str:
        from src.trust_tiers import headline
        return headline(self.decision, certified=self.certified)

    @property
    def phrase(self) -> str:
        from src.trust_tiers import verdict_phrase
        return verdict_phrase(self.decision)


@dataclass
class ToolPage:
    coord: Coord
    source: str                          # "live" | "launch"
    score: int | None
    answer: Answer | None
    scanned_at: datetime | None
    critical: int | None = None
    high: int | None = None
    findings_count: int | None = None
    adoption_count: int | None = None
    adoption_unit: str | None = None
    adoption_score: int | None = None    # the stored 0-100 adoption score
    # Too few usage signals behind that score (the API's insufficient_data): the page
    # says "not enough usage data yet" beside it (src/adoption_display.py).
    adoption_insufficient: bool = False
    language: str | None = None         # the row's primary language, when recorded
    snapshot: dict | None = None
    scan_error: str | None = None
    # The other answer for the same repo: the skill on a repo page, the repo on a
    # skill page (owner decision 2026-12-04: the repo page leads).
    sibling: ToolPage | None = None
    # The label of the line showing the sibling's answer ("Its skill", "Its
    # repository", or "The repository itself" when the skill's worse answer leads a repo
    # page); empty = no line. Only for a repo that is a graded collection of agent
    # skills, the one rule the React pages and Browse use too
    # (``public_scan_router.skill_collection_line``). The sibling still drives the gate.
    sibling_line: str = ""
    # The skill page a skill-led repo page links (its lead reason names that skill).
    skill_link: str = ""
    # On a skill-led repo page: the top findings of its skills (critical and high first),
    # so the findings shown include what the leading answer rests on.
    skill_items: list[dict] = field(default_factory=list)
    # A sandbox surface whose cached sandbox state can't be read: the stored answer may
    # not be the one the React page shows (it folds in the sandbox run).
    sandbox_unknown: bool = False
    # A version-pinned package page (``/check/pkg/npm/x?version=1.2.3``): every fact on
    # it is that release's cached scan, or no answer at all (``_pin_page``).
    version: str | None = None
    gate_failures: list[str] = field(default_factory=list)

    @property
    def indexable(self) -> bool:
        return not self.gate_failures


# --- the quality gate -------------------------------------------------------------

def min_scanned_at() -> datetime:
    """``settings.tool_pages_min_scanned_at`` as an aware datetime (UTC midnight)."""
    raw = str(getattr(settings, "tool_pages_min_scanned_at", "") or "2026-10-01")
    try:
        d = date.fromisoformat(raw.strip())
    except ValueError:
        d = date(2026, 10, 1)
    return datetime(d.year, d.month, d.day, tzinfo=timezone.utc)


def _aware(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def gate(page: ToolPage) -> list[str]:
    """Why ``page`` must not be indexed; empty when it may be. Each entry is a short
    machine reason (also sent as the ``X-Tool-Page-Gate`` header for debugging)."""
    out: list[str] = []
    if page.source == "launch":
        out.append("launch-corpus")
    elif page.source != "live":
        out.append("no-stored-row")
    scanned = _aware(page.scanned_at)
    if scanned is None:
        out.append("no-scan-date")
    elif scanned < min_scanned_at():
        out.append("scanned-before-cutoff")
    if page.scan_error:
        out.append("scan-error")
    if page.score is None or page.answer is None:
        out.append("no-answer")
    elif not page.answer.final:
        out.append("answer-not-final")
    if page.sandbox_unknown:
        out.append("sandbox-state-unknown")
    items = (page.snapshot or {}).get("items") or []
    if (page.findings_count or 0) > 0 and not items:
        out.append("findings-not-stored")
    elif not items and page.source == "live" and (page.findings_count or 0) == 0 \
            and page.coord.surface != "mcp" and _read_nothing(page.snapshot):
        # A thin page: the scan recorded that it read no files and found nothing, so all
        # the page could say is the answer itself. Only an explicit 0 counts: a missing
        # snapshot (rows scanned before t35) or a missing count is unknown, not thin, as
        # in ``verdict.py``. (An MCP endpoint check reads tool definitions, not files.)
        out.append("nothing-read-on-record")
    if page.answer is not None and page.answer.decision == "do_not_connect" and not any(
        i.get("file_path") or i.get("capability") for i in items
    ):
        # A Do not connect page has to show the facts behind it (owner, 2026-12-04).
        out.append("do-not-connect-without-located-finding")
    if (page.coord.surface == "openclaw" and page.sibling is not None
            and page.sibling.source == "live"):
        out.append("repo-page-leads")
    return out


def _read_nothing(snapshot: dict | None) -> bool:
    """True only when a stored snapshot records ``files_scanned`` as exactly 0."""
    if not isinstance(snapshot, dict):
        return False
    n = snapshot.get("files_scanned")
    return isinstance(n, int) and not isinstance(n, bool) and n == 0


# --- reading stored results ---------------------------------------------------------

def _answer_for(row: Any) -> Answer | None:
    """The stored answer, else ``decide`` over the stored score and counts (as the
    catalog does for a pre-t24 row)."""
    from src.scanner.verdict import PENDING_SUFFIX, QUEUED_SUFFIX, decide

    score = getattr(row, "trust_score", None)
    if score is None:
        return None
    decision = getattr(row, "decision", None)
    reason = getattr(row, "decision_reason", None)
    if decision:
        final = True
        if isinstance(reason, str) and reason.endswith((PENDING_SUFFIX, QUEUED_SUFFIX)):
            final = False
        return Answer(decision, reason or "", final)
    findings: dict[str, int] = {}
    for k in ("critical", "high"):
        v = getattr(row, k, None)
        if isinstance(v, int):
            findings[k] = v
    d = decide({"trust_score": score, "findings": findings})
    return Answer(d.decision, d.reason, d.final)


def _known_malicious_answer(row: Any) -> tuple[str, str] | None:
    """Do not connect when the row's stored version is on our known-malicious list
    (``known_malicious.listed_answer``); None otherwise. The cached scan, when the page
    reads one, has the list applied already (``public_scan_router._get_cached``)."""
    from src.scanner import known_malicious

    surface = (getattr(row, "surface", None) or "").lower()
    if surface not in known_malicious.PACKAGE_SURFACES:
        return None
    if not known_malicious.is_listed_name(surface, row.repo):
        return None
    # Only a loaded snapshot: a deferred column must never lazy-load in async code.
    snap = (getattr(row, "__dict__", None) or {}).get("page_snapshot")
    version = snap.get("package_version") if isinstance(snap, dict) else None
    return known_malicious.listed_answer(surface, row.repo, version)


async def _community_row(db: AsyncSession, coord: Coord) -> Any:
    from src.models import CommunityScan

    async def _first_row(q: Any, coord: Coord) -> Any:
        q = q.order_by(CommunityScan.last_scanned_at.desc()).limit(1)
        try:
            return (await db.execute(q)).scalars().first()
        except Exception:  # noqa: BLE001 — a DB error reads as "not stored"
            logger.warning("tool page lookup failed for %s", coord.path, exc_info=True)
            return None

    q = (select(CommunityScan).options(undefer(CommunityScan.page_snapshot))
         .where(CommunityScan.surface == coord.surface))
    if coord.surface in ("github", "openclaw"):
        q = q.where(func.lower(CommunityScan.owner) == coord.owner.lower(),
                    func.lower(CommunityScan.repo) == coord.repo.lower())
    elif coord.surface == "pypi":
        # Rows are stored under the PEP 503 name (_capture_community_scan), so this is an
        # equality on the indexed (surface, owner, repo) key. A row stored under another
        # spelling before that (until scripts/merge_pypi_spellings.py has run) is found
        # by the fallback below, as the cache read falls back to an old-spelling key.
        canon = canonical_package_name("pypi", coord.repo)
        q = q.where(CommunityScan.owner == coord.owner, CommunityScan.repo == canon)
        row = await _first_row(q, coord)
        if row is not None:
            return row
        q = (select(CommunityScan).options(undefer(CommunityScan.page_snapshot))
             .where(CommunityScan.surface == "pypi", CommunityScan.owner == coord.owner,
                    func.lower(func.regexp_replace(CommunityScan.repo, "[-_.]+", "-", "g"))
                    == canon))
    else:
        q = q.where(CommunityScan.owner == coord.owner, CommunityScan.repo == coord.repo)
    return await _first_row(q, coord)


def _corpus_row(coord: Coord) -> Any:
    """The launch-corpus row for this page, if any (never re-scanned: always noindex)."""
    try:
        from src.api.scan_catalog_router import _get_catalog
        by_key = _get_catalog().get("static_by_key") or {}
        return by_key.get(coord.page_key)
    except Exception:  # noqa: BLE001
        logger.debug("launch corpus lookup failed", exc_info=True)
        return None


async def cached_scan(coord: Coord) -> dict | None:
    """The cached static scan for ``coord`` (fresh, then the 7-day copy). Cache only."""
    try:
        from src.scanner.behavioral.trigger import cached_scan_data
        data = await cached_scan_data(coord.surface, coord.owner, coord.repo)
        if data is None and coord.surface == "mcp":
            # GET /public/scan/mcp caches under a hash of the endpoint identity.
            import hashlib

            from src.api.public_scan_router import _get_cached, _get_stale_cached
            key = "mcp_" + hashlib.sha256(coord.repo.encode()).hexdigest()[:22]
            data = await _get_cached("mcp", key) or await _get_stale_cached("mcp", key)
        return data if isinstance(data, dict) else None
    except Exception:  # noqa: BLE001
        return None


def _snapshot_for(row: Any, data: dict | None) -> dict | None:
    snap = getattr(row, "page_snapshot", None) if row is not None else None
    if isinstance(snap, dict):
        return snap
    # A row captured before t35: the Redis scan cache may still hold its findings.
    if data:
        from src.api.public_scan_router import page_snapshot
        return page_snapshot(data)
    return None


async def page_view(data: dict, coord: Coord) -> tuple[Answer, int | None]:
    """The answer and score the React page shows for a cached scan: the cached sandbox
    block folded in exactly as the API and ``_badge_view`` do (``_behavioral_peek``,
    side-effect free: it never starts or queues a run)."""
    from src.api.public_scan_router import (
        _apply_behavioral_score,
        _behavioral_peek,
        _certified_mark,
        _decide,
    )
    probe = dict(data)
    if coord.surface == "openclaw":
        probe.update(repo_full_name=f"{coord.owner}/{coord.repo}", surface_kind="skill")
    block = await _behavioral_peek(probe, (coord.owner, coord.repo))
    applied = _apply_behavioral_score(data, block) if block else dict(data)
    marked = {**applied, "behavioral": block}
    dec = _decide(marked)
    ans = Answer(dec.decision, dec.reason, dec.final, bool(_certified_mark(marked, dec)))
    score = applied.get("trust_score")
    return ans, score if isinstance(score, int) else None


def _parse_when(v: Any) -> datetime | None:
    if not isinstance(v, str) or not v:
        return None
    try:
        return _aware(datetime.fromisoformat(v.replace("Z", "+00:00")))
    except ValueError:
        return None


async def _certified(row: Any, answer: Answer | None) -> bool:
    """The Certified mark as Browse lists it (``community_mark_grade``)."""
    if answer is None or answer.decision != "safe" or not answer.final:
        return False
    try:
        from src.api.scan_catalog_router import community_mark_grade
        return (await community_mark_grade(row)) == "A+"
    except Exception:  # noqa: BLE001 — an unknown mark never shows
        return False


# The sandbox runs after the stored answer is written and nothing updates the row when
# it finishes, so on these surfaces the page's answer comes from the cache-only view.
SANDBOX_PAGE_SURFACES = ("npm", "pypi", "docker")
# A cached scan older than its row by more than this is not the scan the row describes.
_CACHE_SKEW = timedelta(hours=1)


async def _page_from_row(row: Any, coord: Coord, *, with_snapshot: bool = True) -> ToolPage:
    # The row's own casing is the page's canonical URL (/check/ACME/TOOL -> acme/tool).
    coord = Coord(coord.surface, row.owner, canonical_package_name(coord.surface, row.repo))
    answer = _answer_for(row)
    listed = _known_malicious_answer(row)
    if listed is not None:
        answer = Answer(listed[0], listed[1], True)
    score = row.trust_score
    data = await cached_scan(coord)
    when = _parse_when((data or {}).get("scanned_at"))
    if data is not None and when is not None and row.last_scanned_at is not None \
            and when < _aware(row.last_scanned_at) - _CACHE_SKEW:
        data = None
    row_at = _aware(row.last_scanned_at)
    # A re-scan whose row write was missed or is still on its way: the page takes
    # everything (findings, counts, date) from that newer scan, never a mix of the two.
    cache_newer = (data is not None and when is not None and row_at is not None
                   and when > row_at + _CACHE_SKEW)
    sandbox_unknown = False
    if data is not None and row.trust_score is not None:
        answer, view_score = await page_view(data, coord)
        score = view_score if view_score is not None else row.trust_score
    elif coord.surface in SANDBOX_PAGE_SURFACES:
        sandbox_unknown = True
        if answer is not None:
            answer.certified = False
    elif answer is not None:
        answer.certified = await _certified(row, answer)
    f = (data or {}).get("findings") if isinstance((data or {}).get("findings"), dict) else {}
    return ToolPage(
        coord=coord,
        source="live",
        score=score,
        answer=answer,
        scanned_at=when if cache_newer else row.last_scanned_at,
        critical=f.get("critical") if cache_newer else row.critical,
        high=f.get("high") if cache_newer else row.high,
        findings_count=f.get("total") if cache_newer else row.findings_count,
        adoption_count=getattr(row, "adoption_count", None),
        adoption_unit=getattr(row, "adoption_unit", None),
        adoption_score=getattr(row, "adoption_score", None),
        language=getattr(row, "primary_language", None),
        snapshot=(_snapshot_for(None, data) if cache_newer else _snapshot_for(row, data))
        if with_snapshot else None,
        sandbox_unknown=sandbox_unknown,
    )


async def _page_from_cache(data: dict, coord: Coord) -> ToolPage:
    """A tool scanned (and cached) with no stored row, e.g. a live MCP check: shown, never
    indexed (``no-stored-row``)."""
    answer, score = (await page_view(data, coord)) if data.get("trust_score") is not None \
        else (None, None)
    f = data.get("findings") if isinstance(data.get("findings"), dict) else {}
    return ToolPage(
        coord=coord, source="cache", score=score, answer=answer,
        scanned_at=_parse_when(data.get("scanned_at")),
        critical=f.get("critical"), high=f.get("high"), findings_count=f.get("total"),
        snapshot=_snapshot_for(None, data),
    )


def _page_from_corpus(row: Any, coord: Coord) -> ToolPage:
    if coord.surface in ("github", "openclaw") and "/" in (row.full_name or ""):
        owner, _, repo = row.full_name.partition("/")
        coord = Coord(coord.surface, owner, repo)
    answer = None
    if row.trust_score is not None and row.decision:
        answer = Answer(row.decision, row.decision_reason or "", True,
                        bool(getattr(row, "certified_mark", False)))
    items = [{"severity": f.severity, "name": f.name} for f in (row.top_findings or [])]
    return ToolPage(
        coord=coord,
        source="launch",
        score=row.trust_score,
        answer=answer,
        scanned_at=row.last_scanned_at,
        critical=row.critical,
        high=row.high,
        findings_count=row.findings_count,
        adoption_count=row.adoption_count,
        adoption_unit=row.adoption_unit,
        adoption_score=getattr(row, "adoption_score", None),
        language=getattr(row, "primary_language", None),
        snapshot={"items": items} if items else None,
        scan_error=row.scan_error or row.skipped,
    )


async def load_page(db: AsyncSession, coord: Coord) -> ToolPage | None:
    """The page for ``coord`` from stored results, with its gate applied; None when
    nothing is stored for it (a 404)."""
    row = await _community_row(db, coord)
    if row is not None:
        page = await _page_from_row(row, coord)
    elif (corpus := _corpus_row(coord)) is not None:
        page = _page_from_corpus(corpus, coord)
    elif (data := await cached_scan(coord)) is not None:
        page = await _page_from_cache(data, coord)
    else:
        return None
    coord = page.coord
    if coord.surface in ("github", "openclaw"):
        other = Coord("openclaw" if coord.surface == "github" else "github",
                      coord.owner, coord.repo)
        sib = await _community_row(db, other)
        if sib is not None:
            page.sibling = await _page_from_row(sib, other, with_snapshot=False)
        await _apply_skill_collection(page, other)
    page.gate_failures = gate(page)
    if not page.gate_failures and page.answer is not None \
            and page.answer.decision == "do_not_connect":
        # A Do not connect page is indexable only once a person confirmed that answer
        # (as the sitemap lists it): a page found through a link, say the directory, whose
        # cached view turned Do not connect since, carries noindex until reviewed.
        key = coord.page_key
        confirmed = await _confirmed_dnc(db, [key])
        if key not in confirmed or (confirmed[key] or "") != (page.answer.reason or ""):
            page.gate_failures.append("do-not-connect-unconfirmed")
    return page


# --- a pinned package version ---------------------------------------------------------

_VERSION_MAX = 100  # the API stores at most this much of a scanned version
_VERSION_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+!~:@-]*")


def valid_version(version: str) -> bool:
    """A version string a page may name: a release (``1.2.3``, ``2.0.0rc1``,
    ``1.0.0-beta.1+build``, ``1!2.0``), a Docker tag or ``sha256:`` digest. Anything
    else is a 404, never the latest version's answer."""
    return (0 < len(version) <= _VERSION_MAX and ".." not in version
            and _VERSION_RE.fullmatch(version) is not None)


async def pinned_cached_scan(coord: Coord, version: str) -> dict | None:
    """The cached scan of exactly ``version`` (fresh, then the 7-day copy), under the key
    ``GET /public/scan/package/...?version=`` writes. Cache only: never scans."""
    try:
        from src.api.public_scan_router import (
            _get_cached,
            _get_stale_cached,
            _package_cache_repo,
        )
        repo = _package_cache_repo(
            coord.surface, canonical_package_name(coord.surface, coord.repo), version)
        data = (await _get_cached(coord.surface, repo)
                or await _get_stale_cached(coord.surface, repo))
        return data if isinstance(data, dict) else None
    except Exception:  # noqa: BLE001 — an unreadable cache reads as "no answer"
        logger.debug("pinned cache lookup failed for %s", coord.path, exc_info=True)
        return None


async def pinned_view(data: dict, coord: Coord, version: str) -> tuple[Answer, int | None]:
    """The answer and score the API signs for a pinned scan
    (``scan_package_endpoint``): only a sandbox block observed on exactly ``version`` is
    folded in (``_pinned_behavioral_block``, cache only, never starts a run)."""
    from src.api.public_scan_router import (
        _apply_behavioral_score,
        _certified_mark,
        _decide,
        _pinned_behavioral_block,
    )
    block = None
    if coord.surface in ("npm", "pypi", "docker"):
        shaped = {"package_coordinate": {"surface": coord.surface, "name": coord.repo},
                  "package_version": data.get("package_version"),
                  "declared_scope": data.get("declared_scope") or {},
                  "artifact_scan": data.get("artifact_scan") or data.get("surface_detail")
                  or {},
                  "env_reads": data.get("env_reads") or []}
        block = await _pinned_behavioral_block(shaped, str(version))
    scored = _apply_behavioral_score(data, block)
    marked = {**scored, "behavioral": block}
    dec = _decide(marked)
    ans = Answer(dec.decision, dec.reason, dec.final, bool(_certified_mark(marked, dec)))
    score = scored.get("trust_score")
    return ans, score if isinstance(score, int) else None


async def _pin_page(page: ToolPage | None, coord: Coord, version: str) -> ToolPage | None:
    """The page for one pinned release. Answer, score, date, counts and findings come from
    that release's cached scan; with none cached the page names the version and claims
    no answer (it never shows the latest version's). Adoption is the package's and stays.
    A tool we know nothing about at all is still a 404."""
    base = page.coord if page is not None else coord
    data = await pinned_cached_scan(base, version)
    if page is None:
        if data is None:
            return None
        page = ToolPage(coord=coord, source="cache", score=None, answer=None, scanned_at=None)
    page.version = version
    page.sibling = None
    page.sibling_line = ""
    page.sandbox_unknown = False
    page.scan_error = None
    if data is None or data.get("trust_score") is None:
        page.answer, page.score = None, None
        page.critical = page.high = page.findings_count = None
        page.snapshot = None
        page.scanned_at = None
    else:
        page.answer, page.score = await pinned_view(data, base, version)
        f = data.get("findings") if isinstance(data.get("findings"), dict) else {}
        page.critical, page.high = f.get("critical"), f.get("high")
        page.findings_count = f.get("total")
        # Never the latest release's date: a pin with no date of its own has none.
        page.scanned_at = _parse_when(data.get("scanned_at"))
        page.snapshot = _snapshot_for(None, data)
    # Always noindex: the canonical is the unversioned page, whose answer may differ.
    page.gate_failures = [*gate(page), "pinned-version"]
    return page


# --- the indexed set (sitemap + Browse links) ----------------------------------------

@dataclass
class IndexedPage:
    path: str
    name: str
    surface: str
    decision: str
    scanned_at: datetime
    # The sitemap's <lastmod>: when the answer, reason or score last changed
    # (``community_scans.answer_changed_at``, a re-decide included), never in the
    # future. None: read ``scanned_at``.
    lastmod: datetime | None = None
    # "mcp" for an MCP server (an endpoint, or a repo or package the scan read as one),
    # else "": the Similar tools section prefers the same kind within a surface group.
    kind: str = ""


def _lastmod(changed: datetime | None, scanned: datetime,
             now: datetime | None = None) -> datetime:
    """``answer_changed_at`` when set (a re-decide moves it without a scan, so it may be
    later than the scan date), capped at now so it is never in the future; the scan
    date when it is NULL."""
    changed = _aware(changed)
    if changed is None:
        return scanned
    return min(changed, now or datetime.now(timezone.utc))


# --- similar tools ---------------------------------------------------------------------

SIMILAR_LINKS = 5


def similar_group(surface: str) -> str:
    """The surface group a page's similar tools come from first: repos and skills
    together, each package registry on its own, MCP servers together."""
    s = (surface or "").lower()
    return "repo" if s in ("github", "openclaw") else s


class SimilarIndex:
    """Built once per index build: the listed pages' positions (their rank in the
    sitemap order) per surface group, per (group, kind) and, for MCP servers, across
    groups, so a page's picks are a few bisects and steps, never a query or a scan of
    the whole list."""

    def __init__(self, pages: list[IndexedPage]) -> None:
        self.pages = pages
        self.rank: dict[str, int] = {}
        self.by_group: dict[str, list[int]] = {}
        self.by_kind: dict[tuple[str, str], list[int]] = {}
        self.mcp: list[int] = []
        for i, p in enumerate(pages):
            self.rank.setdefault(p.path.lower(), i)
            g = similar_group(p.surface)
            self.by_group.setdefault(g, []).append(i)
            self.by_kind.setdefault((g, p.kind), []).append(i)
            if p.kind == "mcp":
                self.mcp.append(i)
        self.everyone = list(range(len(pages)))

    def pick(self, path: str, surface: str, kind: str = "", *,
             exclude: tuple[str, ...] = (), n: int = SIMILAR_LINKS) -> list[IndexedPage]:
        """Up to ``n`` listed pages like this one, nearest in rank. An MCP server gets
        MCP servers on any surface first (a repo, a package or an endpoint); any other
        page the same group and kind first. Then the same group, then any listed page.
        Never ``path`` itself or a path in ``exclude``. A page not in the list gets a
        rank seeded by its path, so its picks are stable too."""
        if not self.pages or n <= 0:
            return []
        import zlib

        key = path.lower()
        skip = {key, *(e.lower() for e in exclude if e)}
        rank = self.rank.get(key)
        if rank is None:
            rank = zlib.crc32(key.encode("utf-8")) % len(self.pages)
        g = similar_group(surface)
        out: list[int] = []
        taken: set[int] = set()
        first = self.mcp if kind == "mcp" else (self.by_kind.get((g, kind)) or [])
        for pool in (first, self.by_group.get(g) or [], self.everyone):
            for i in _nearest(pool, rank):
                if len(out) >= n:
                    break
                if i in taken or self.pages[i].path.lower() in skip:
                    continue
                taken.add(i)
                out.append(i)
            if len(out) >= n:
                break
        return [self.pages[i] for i in out]


def _nearest(pool: list[int], rank: int):
    """``pool`` (ascending ranks) walked outward from ``rank``, nearest first; on a tie
    the better-ranked (more adopted) page first."""
    import bisect

    hi = bisect.bisect_left(pool, rank)
    lo = hi - 1
    while lo >= 0 or hi < len(pool):
        if hi >= len(pool) or (lo >= 0 and rank - pool[lo] <= pool[hi] - rank):
            yield pool[lo]
            lo -= 1
        else:
            yield pool[hi]
            hi += 1


async def _confirmed_dnc(db: AsyncSession, keys: list[str]) -> dict[str, str | None]:
    """{page_key: reason a person confirmed} for Do not connect reviews still standing."""
    from src.tool_sitemap_selection import _confirmed_dnc as confirmed
    return await confirmed(db, keys)


def _coord_of(row: Any) -> Coord:
    surface = (row.surface or "github").lower()
    # A PyPI page lives at its PEP 503 URL, also for a row stored under another spelling.
    return Coord(surface, row.owner, canonical_package_name(surface, row.repo))


@dataclass
class IndexBuild:
    """One build of the indexed set: its pages, the size it was built at, when, and how
    long it took (logged, and shown on the admin Search Console tile)."""

    pages: list[IndexedPage]
    size: int
    built_at: datetime
    seconds: float
    expires: float  # time.monotonic() deadline; past it the list is served stale
    similar: SimilarIndex = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        self.similar = SimilarIndex(self.pages)


_index_lock: tuple[Any, asyncio.Lock] | None = None
# The background rebuild in flight in this process, if any (one at a time).
_rebuild_task: asyncio.Task | None = None


def _lock() -> asyncio.Lock:
    """One lock per event loop (tests run each case in a fresh loop)."""
    global _index_lock
    loop = asyncio.get_running_loop()
    if _index_lock is None or _index_lock[0] is not loop:
        _index_lock = (loop, asyncio.Lock())
    return _index_lock[1]


async def indexed_pages(db: AsyncSession, limit: int | None = None) -> list[IndexedPage]:
    """The indexed set at the size in use, from the per-process cache. ``limit`` builds
    afresh at that size, uncached."""
    if limit is not None:
        return await _indexed_pages(db, limit)
    return (await index_build(db)).pages


async def index_build(db: AsyncSession, *, fresh: bool = False,
                      lock_timeout: float | None = None) -> IndexBuild:
    """The cached build. Fresh: served. Expired: served as it is while one background
    rebuild runs (stale-while-revalidate), so no request waits on a rebuild once a list
    exists. None yet (or ``fresh``): built now, concurrent callers waiting for that one
    build instead of each reading the table (stampede guard).

    ``lock_timeout``: wait at most this many seconds for another build holding the lock
    (a rebuild stuck on a read would otherwise hold it for good), then build without it.
    The Search Console report passes one; it must never wait forever."""
    cached = _index_cache
    if cached is not None and not fresh:
        if cached.expires <= time.monotonic():
            _spawn_rebuild()
        return cached
    lock = _lock()
    if lock_timeout is not None:
        try:
            await asyncio.wait_for(lock.acquire(), lock_timeout)
        except TimeoutError:
            logger.warning("Tool page index lock busy for %.0fs; building without it",
                           lock_timeout)
            return await _build(db)
        try:
            return await _build(db) if fresh or _index_cache is None else _index_cache
        finally:
            lock.release()
    async with lock:
        if _index_cache is not None and not fresh:
            return _index_cache
        return await _build(db)


async def _build(db: AsyncSession) -> IndexBuild:
    global _index_cache
    from src import tool_sitemap_growth

    t0 = time.monotonic()
    size = await tool_sitemap_growth.current_size(db)
    try:
        pages = await _indexed_pages(db, size, raise_on_read_error=True)
    except IndexReadError:
        # Never replace a good list with an empty one: keep the old build, expired, so
        # it keeps serving and the next read retries. With none yet, an uncached [].
        if _index_cache is not None:
            _index_cache.expires = 0.0
            return _index_cache
        return IndexBuild([], size, datetime.now(timezone.utc), time.monotonic() - t0, 0.0)
    took = time.monotonic() - t0
    build = IndexBuild(pages, size, datetime.now(timezone.utc), took,
                       time.monotonic() + _INDEX_TTL_SECONDS)
    _index_cache = build
    logger.info("Tool page index built: %d pages listed (size %d) in %.2fs",
                len(pages), size, took)
    return build


def _spawn_rebuild() -> None:
    """Start the background rebuild unless one is already running in this process."""
    global _rebuild_task
    if _rebuild_task is not None and not _rebuild_task.done():
        return
    _rebuild_task = asyncio.get_running_loop().create_task(
        _rebuild_in_background(), name="tool-page-index-rebuild")


async def _rebuild_in_background() -> None:
    from src.database import async_session

    try:
        async with _lock(), async_session() as db:
            if _index_cache is None or _index_cache.expires <= time.monotonic():
                await _build(db)
    except Exception as exc:  # noqa: BLE001 - the stale list keeps serving
        logger.warning("Tool page index rebuild failed: %s", type(exc).__name__)


def index_stats() -> dict:
    """The last build in this process, for the admin tile (empty before the first)."""
    b = _index_cache
    if b is None:
        return {"index_built_at": None, "index_build_seconds": None}
    return {"index_built_at": b.built_at, "index_build_seconds": round(b.seconds, 2)}


class IndexReadError(Exception):
    """The ranking query failed (a DB blip): no list could be built."""


async def _indexed_pages(db: AsyncSession, limit: int | None = None, *,
                         raise_on_read_error: bool = False) -> list[IndexedPage]:
    """The pages the sitemap lists: indexable (``gate``), priority pages first, then
    MCP servers and other agent tools, then the other packages, repos and images, then
    a capped share of crates (``src/tool_sitemap_selection.py``, selection version 2);
    one per tool (a repo's skill row yields to its repo row); a Do not connect page only
    once a person confirmed its finding. ``index_build`` caches it per process for 10
    minutes.

    Cost stays bounded as the size grows (at most ``settings.tool_pages_sitemap_max``):
    each surface's ranking query reads light columns only, for at most ``size * 4``
    rows, and a tier is read only when the tiers above didn't fill the list; full rows
    (with ``page_snapshot``) are read in chunks only until ``size`` pages pass the gate.
    Each candidate still costs a few Redis reads (its cached scan), which is why the
    size has a ceiling until build times are measured."""
    from src import tool_sitemap_selection as selection

    try:
        picked = await selection.select_pages(db, limit)
    except selection.SelectionReadError:
        if raise_on_read_error:
            raise IndexReadError from None
        return []
    return [IndexedPage(p.path, p.name, p.surface, p.decision, p.scanned_at,
                        lastmod=p.lastmod, kind="mcp" if p.kind == "mcp" else "")
            for p in picked]


def reset_index_cache() -> None:
    """Drop this process's cached build (tests; the next read builds in the
    foreground)."""
    global _index_cache
    _index_cache = None


def expire_index_cache() -> None:
    """Mark the cached build stale: the next read serves it and rebuilds behind it."""
    if _index_cache is not None:
        _index_cache.expires = 0.0


def _coord_for_path(path: str) -> Coord | None:
    if path.startswith("/check/pkg/"):
        surface, _, name = path[len("/check/pkg/"):].partition("/")
        return Coord(surface, surface, name) if surface in _PKG_SURFACES and name else None
    if path.startswith("/check/skill/"):
        owner, _, repo = path[len("/check/skill/"):].partition("/")
        return Coord("openclaw", owner, repo) if owner and repo and "/" not in repo else None
    if path.startswith("/check/"):
        owner, _, repo = path[len("/check/"):].partition("/")
        return Coord("github", owner, repo) if owner and repo and "/" not in repo else None
    return None


# --- rendering -------------------------------------------------------------------------

_EXTRA_STYLE = """
  .answer { font-size:19px; font-weight:700; margin:18px 0 4px; }
  .answer.safe { color:#22c55e; }
  .answer.review { color:#f59e0b; }
  .answer.do_not_connect { color:#ef4444; }
  .facts { display:flex; flex-wrap:wrap; gap:8px 18px; color:var(--muted); font-size:14px;
           margin:8px 0 0; padding:0; list-style:none; }
  .facts li { margin:0; }
  .finding .sev { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:11.5px;
                  text-transform:uppercase; margin-right:6px; }
  .maint { margin-top:28px; padding:14px 16px; border:1px solid var(--line); border-radius:12px;
           background:var(--surface); font-size:14px; color:var(--muted); }
  .maint a { font-weight:600; }
  .similar .safe { color:#22c55e; }
  .similar .review { color:#f59e0b; }
  .similar .do_not_connect { color:#ef4444; }
"""


_HEADER = (f'  <header class="top"><a href="{SITE}/">AgentAvow</a><span>·</span>'
           f'<a href="/browse">Browse</a><a class="check" href="{SITE}/check">Check a tool</a>'
           "</header>")


def _esc(s: object) -> str:
    return html.escape(str(s), quote=True)


def _fmt_date(dt: datetime | None) -> str:
    if dt is None:
        return "an unknown date"
    return f"{dt.strftime('%B')} {dt.day}, {dt.year}"


def _name(page: ToolPage) -> str:
    """The tool's name as the title says it, with the pinned version when there is one."""
    c = page.coord
    if page.version:
        return f"{c.repo}@{page.version} ({c.surface})"
    return c.name


def _short(page: ToolPage) -> str:
    return f"{page.coord.repo}@{page.version}" if page.version else page.coord.short


def _title(page: ToolPage) -> str:
    """"Is <tool> safe? <answer phrase>, NN/100 · AgentAvow": short enough that a search
    result keeps the answer and the score (SEO review 2026-12-11, item 4). Certified
    stays in the page and the description."""
    if page.answer is None or page.score is None:
        return f"Is {_name(page)} safe? · AgentAvow"
    tail = f" safe? {page.answer.phrase}, {page.score}/100 · AgentAvow"
    name = _name(page)
    if len(name) + len(tail) + 3 > TITLE_MAX:
        name = _short(page)  # drop the "(npm)" kind first; the page names it
    return f"Is {name}{tail}"


def _sentence(reason: str) -> str:
    """The reason as a sentence: one closing period, none after a cut-off "…"."""
    reason = reason.rstrip(". ")
    return reason if reason.endswith("…") else f"{reason}."


def _description(page: ToolPage) -> str:
    """The answer and its reason, then both scores and the date. A long reason is cut so
    the scores always fit."""
    from src.api.docs_content_router import _META_DESCRIPTION_MAX, _meta_description
    if page.answer is None or page.score is None:
        return _meta_description(f"AgentAvow has no answer for {_short(page)} yet.")
    tail = (f" Trust score {page.score}/100, adoption {_adoption_short(page)}. "
            f"Checked {_fmt_date(page.scanned_at)}.")
    head = f"{page.answer.headline}: {_sentence(page.answer.reason)}"
    if len(head) + len(tail) > _META_DESCRIPTION_MAX:
        head = _meta_description(head, _META_DESCRIPTION_MAX - len(tail))
    return head + tail


# --- adoption (the second score) ---------------------------------------------------------

_UNIT_WORDS = {
    "stars": "GitHub stars",
    "stars (linked repo)": "GitHub stars on its repository",
    "downloads/wk": "downloads a week",
    "downloads/mo": "downloads a month",
    "downloads/yr": "downloads a year",
    "downloads/90d": "downloads in 90 days",
    "pulls": "Docker pulls",
    "likes": "Hugging Face likes",
}


def _unit_words(page: ToolPage) -> str:
    unit = (page.adoption_unit or "").strip()
    if unit.lower() == "stars" and page.coord.surface == "docker":
        return "Docker Hub stars"
    return _UNIT_WORDS.get(unit.lower(), unit)


def _adoption(page: ToolPage) -> tuple[int, int] | None:
    """(adoption score 0-100, headline count) or None when adoption isn't measured.
    A row with a count but no stored score reads the badges' log scale of the count
    (``badge_avow.adoption_pct_from_count``), as the watch email does."""
    from src.api.badge_avow import adoption_pct_from_count
    try:
        count = max(0, int(page.adoption_count or 0))
    except (TypeError, ValueError):
        count = 0
    score = page.adoption_score
    if not isinstance(score, int) or isinstance(score, bool):
        score = adoption_pct_from_count(count) if count else None
    if score is None or (score <= 0 and count <= 0):
        return None
    return max(0, min(100, score)), count


def _adoption_thin(page: ToolPage) -> str:
    """", not enough usage data yet" when too few usage signals back the adoption score
    (the same note on every surface, ``src/adoption_display.py``), else ""."""
    from src.adoption_display import THIN_DATA_NOTE
    return f", {THIN_DATA_NOTE}" if page.adoption_insufficient else ""


def _adoption_short(page: ToolPage) -> str:
    a = _adoption(page)
    if a is None:
        return "not measured yet"
    return f"{a[0]}/100 ({_adoption_thin(page)[2:]})" if page.adoption_insufficient \
        else f"{a[0]}/100"


def _adoption_fact(page: ToolPage) -> str:
    """"Adoption 72/100 (40.9k GitHub stars)", next to the trust score; "Adoption
    41/100 (29 GitHub stars), not enough usage data yet" on too few usage signals."""
    from src.api.badge_avow import _compact
    a = _adoption(page)
    if a is None:
        return "Adoption not measured yet"
    score, count = a
    unit = _unit_words(page)
    fact = f"Adoption {score}/100 ({_compact(count)} {unit})".replace(" )", ")") \
        if count else f"Adoption {score}/100"
    return fact + _adoption_thin(page)


def _og_image(page: ToolPage) -> str:
    c = page.coord
    if c.surface == "github":
        return f"{SITE}/api/v1/public/scan/{quote(c.owner)}/{quote(c.repo)}/og-image"
    params: dict[str, Any] = {
        "title": (_short(page) if c.surface != "openclaw" else f"{c.owner}/{c.repo}")[:180],
        "score": "" if page.score is None else int(page.score),
        "subtitle": (page.answer.headline if page.answer else "")[:180],
    }
    if page.answer:
        params["decision"] = page.answer.decision
        if page.answer.certified:
            params["certified"] = "1"
    return f"{SITE}/api/v1/public/scan/og.png?{urlencode(params)}"


def _attestation_url(c: Coord, version: str | None = None) -> str:
    """The signed result (JWS) for this tool. Repo and package pages have the small,
    cache-only verdict.json; skill and MCP pages, and a pinned package version, link
    their full public result."""
    if version and c.surface in _PKG_SURFACES:
        return (f"/api/v1/public/scan/package/{c.surface}/{quote(c.repo, safe='@/')}?"
                + urlencode({"version": version}))
    if c.surface == "github":
        return f"/api/v1/public/scan/{quote(c.owner)}/{quote(c.repo)}/verdict.json"
    if c.surface in _PKG_SURFACES:
        return f"/api/v1/public/scan/package/{c.surface}/{quote(c.repo, safe='@/')}/verdict.json"
    if c.surface == "openclaw":
        return f"/api/v1/public/scan/skill/{quote(c.owner)}/{quote(c.repo)}"
    return "/api/v1/public/scan/mcp?endpoint=" + quote(c.repo, safe="")


def _source_url(c: Coord) -> str | None:
    if c.surface in ("github", "openclaw"):
        return f"https://github.com/{c.owner}/{c.repo}"
    if c.surface == "npm":
        return f"https://www.npmjs.com/package/{c.repo}"
    if c.surface == "pypi":
        return f"https://pypi.org/project/{c.repo}/"
    if c.surface == "crates":
        return f"https://crates.io/crates/{c.repo}"
    if c.surface == "huggingface":
        return f"https://huggingface.co/{c.repo}"
    if c.surface == "docker":
        return f"https://hub.docker.com/r/{c.repo}"
    if c.surface == "mcp":
        return c.repo
    return None


def _finding_html(i: dict) -> str:
    sev = _esc((i.get("severity") or "info").lower())
    name = _esc(i.get("name") or i.get("category") or "Finding")
    where = ""
    if i.get("file_path"):
        loc = str(i["file_path"])
        if isinstance(i.get("line_number"), int) and i["line_number"] > 0:
            loc += f":{i['line_number']}"
        where = f" in <code>{_esc(loc)}</code>"
    elif i.get("capability"):
        where = f" (capability: <code>{_esc(i['capability'])}</code>)"
    note = ""
    if i.get("shipped") is False:
        note = " <span class=\"sub\">(test or example code, scored at a fraction)</span>"
    elif _is_dependency(i):
        note = " <span class=\"sub\">(in a dependency)</span>"
    return f'<li class="finding"><span class="sev">{sev}</span>{name}{where}{note}</li>'


async def _apply_skill_collection(page: ToolPage, other: Coord) -> None:
    """The repo/skill pair line, only when the repo is a graded skill collection
    (cache-only). On the repo page the WORSE of the repo's answer and the collection's
    leads (``public_scan_router.skill_leads``, owner decision 2026-12-04, option A), with
    the reason naming the skill and no Certified mark; the other answer is the line."""
    from src.api.public_scan_router import skill_collection_line, skill_lead_reason, skill_leads

    coord = page.coord
    line = await skill_collection_line(coord.owner, coord.repo)
    if line is None:
        return
    if coord.surface != "github":
        page.sibling_line = "Its repository"
        return
    if line.get("trust_score") is None:
        return
    final = bool(line.get("decision_final", True))
    skill = ToolPage(coord=other, source="cache", score=line["trust_score"],
                     answer=Answer(line["decision"], line.get("decision_reason") or "", final),
                     scanned_at=None)
    if skill_leads(page.answer.decision if page.answer else None, line):
        own = ToolPage(coord=coord, source=page.source, score=page.score,
                       answer=page.answer, scanned_at=page.scanned_at)
        page.answer = Answer(line["decision"], skill_lead_reason(line), final)
        page.score = line["trust_score"]
        page.sibling, page.sibling_line = own, "The repository itself"
        page.skill_link = skill.coord.path
        page.skill_items = await _skill_top_items(coord.owner, coord.repo)
        return
    page.sibling, page.sibling_line = skill, "Its skill"


_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
SKILL_FINDINGS = 5


async def _skill_top_items(owner: str, repo: str) -> list[dict]:
    """The skill collection's top findings (cache-only), critical and high first, each
    with its skill file and line, never a snippet (``page_snapshot``'s fields)."""
    from src.api.public_scan_router import _skill_collection_data, page_snapshot

    try:
        coll = await _skill_collection_data(owner, repo)
        if not isinstance(coll, dict):
            return []
        f = coll.get("findings") if isinstance(coll.get("findings"), dict) else {}
        items = sorted((i for i in (f.get("items") or []) if isinstance(i, dict)),
                       key=lambda i: _SEV_RANK.get(str(i.get("severity") or "").lower(), 9))
        snap = page_snapshot({"findings": {"items": items}}) or {}
        return list(snap.get("items") or [])[:SKILL_FINDINGS]
    except Exception:  # noqa: BLE001 — the page stands without them
        logger.debug("skill findings lookup failed for %s/%s", owner, repo, exc_info=True)
        return []


def _counts_html(page: ToolPage, items: list[dict]) -> str:
    """The count line above the findings. The headline critical / high counts are the
    tool's OWN shipped code; dependency advisories are counted apart, so a list of high
    dependency findings never sits under "0 high" unexplained (docker nginx, 12-05)."""
    total = page.findings_count
    if not total:
        return ""
    own = []
    if page.critical is not None:
        own.append(f"{page.critical} critical")
    if page.high is not None:
        own.append(f"{page.high} high")
    parts = []
    if own:
        parts.append(f"In its own code: {', '.join(own)} (what ships, not tests or "
                     "examples).")
    dep = [i for i in items if _is_dependency(i)]
    dep_ch = sum(1 for i in dep
                 if str(i.get("severity") or "").lower() in ("critical", "high"))
    if dep_ch:
        parts.append(f"{dep_ch} of the critical or high findings below "
                     f"{'is' if dep_ch == 1 else 'are'} in dependencies it uses, "
                     "not in its own code.")
    parts.append(f"{total:,} finding{'' if total == 1 else 's'} in all.")
    return f"<p>{_esc(' '.join(parts))}</p>"


def _is_dependency(i: dict) -> bool:
    return str(i.get("category") or "").lower() == "dependency"


# --- the prose sections (SEO review 2026-12-11, item 3) ------------------------------------
# Every sentence is built from stored data; a missing field drops its sentence, never
# guesses. No claim here about the tool beyond what the scan stored.

# The fallbacks ``public_scan_router._tool_description`` writes when a tool has no
# description of its own: not the tool's words, so never quoted as them.
_DERIVED_DESC = re.compile(
    r"^(?:An? .*(?:npm package|PyPI package|Rust crate|project)"
    r"|A model published on Hugging Face|A container image|A live MCP server"
    r"|An OpenClaw agent skill|An MCP server(?: \(.*\))?|Source for the .*"
    r"|A source repository)$")

_KIND = {
    "github": "a GitHub repository",
    "openclaw": "an agent skill published in a GitHub repository",
    "npm": "an npm package",
    "pypi": "a PyPI package",
    "crates": "a Rust crate on crates.io",
    "huggingface": "published on Hugging Face",
    "docker": "a container image",
    "mcp": "a hosted MCP server",
}

_READ = {
    "github": "the code in its GitHub repository",
    "openclaw": "the skill's files",
    "npm": "the published npm package",
    "pypi": "the published PyPI package",
    "crates": "the published crate",
    "huggingface": "the files published on Hugging Face",
    "docker": "the published container image",
    "mcp": "the tool definitions the server lists",
}

_LOOKS_FOR = ("exposed secrets, unsafe code execution, prompt injection, hidden code, "
              "data exfiltration and risky dependencies")


def _own_description(page: ToolPage) -> str:
    desc = " ".join(str((page.snapshot or {}).get("tool_description") or "").split())
    if not desc or _DERIVED_DESC.match(desc):
        return ""
    return desc


def _checked_version(page: ToolPage) -> str:
    if page.version:
        return page.version
    if page.coord.surface not in _PKG_SURFACES:
        return ""
    return str((page.snapshot or {}).get("package_version") or "")


def _files_read(page: ToolPage) -> int:
    n = (page.snapshot or {}).get("files_scanned")
    return n if isinstance(n, int) and not isinstance(n, bool) and n > 0 else 0


def _what_it_is(page: ToolPage) -> list[str]:
    """Sentences of plain fact: what kind of tool, its own description, the version we
    checked, its language and its adoption."""
    c, snap = page.coord, page.snapshot or {}
    out: list[str] = []
    kind = _KIND.get(c.surface)
    if kind:
        out.append(f"{_short(page)} is {kind}.")
    if c.surface == "github" and snap.get("is_mcp_server"):
        out.append("Our scan read it as an MCP server.")
    lang = (page.language or "").strip()
    if c.surface == "github" and lang and "/" not in lang and len(lang) <= 40:
        out.append(f"Its main language is {lang}.")
    desc = _own_description(page)
    if desc:
        end = "" if desc[-1] in ".!?…" else "."
        out.append(f"Its own description reads: “{desc}”{end}")
    version = _checked_version(page)
    if version:
        out.append(f"This page is about version {version}." if page.version
                   else f"The version we checked is {version}.")
    a = _adoption(page)
    if a is None:
        out.append("Its adoption score isn't measured yet.")
    else:
        score, count = a
        usage = f" ({count:,} {_unit_words(page)})".replace(" )", ")") if count else ""
        out.append(f"Its adoption score is {score}/100{usage}{_adoption_thin(page)}. "
                   "Adoption measures how "
                   "widely it is used and is a separate score from safety: popular is "
                   "not the same as safe.")
    return out


def _top_item(page: ToolPage) -> dict | None:
    for i in [*page.skill_items, *((page.snapshot or {}).get("items") or [])]:
        if isinstance(i, dict) and (i.get("name") or i.get("category")):
            return i
    return None


def _item_text(i: dict) -> str:
    """'Shell command built from tool input (critical) in src/server.ts:42', plain."""
    name = str(i.get("name") or i.get("category"))
    sev = str(i.get("severity") or "").lower()
    out = f"{name} ({sev})" if sev else name
    if i.get("file_path"):
        loc = str(i["file_path"])
        if isinstance(i.get("line_number"), int) and i["line_number"] > 0:
            loc += f":{i['line_number']}"
        out += f" in {loc}"
    elif i.get("capability"):
        out += f" (capability: {i['capability']})"
    return out


def _before_you_connect(page: ToolPage) -> list[str]:
    """What the answer means for this tool, its top reason and what to check. Empty
    when there is no answer."""
    ans = page.answer
    if ans is None or page.score is None:
        return []
    short, c = _short(page), page.coord
    reason = _sentence(ans.reason) if ans.reason else ""
    out: list[str] = []
    if ans.decision == "safe":
        out.append(f"{ans.phrase} means our check of {short} found nothing that should "
                   "stop an agent from connecting to it.")
        if reason:
            out.append(f"The reason: {reason}")
    elif ans.decision == "review":
        out.append(f"Review before you connect means a person should look at what we found "
                   f"in {short} before an agent uses it.")
        if reason:
            out.append(f"The main reason: {reason}")
    else:
        out.append(f"Do not connect means we found something in {short} that an agent "
                   "should not be connected to.")
        if reason:
            out.append(f"The reason: {reason}")
    top = _top_item(page)
    if top is not None and ans.decision != "safe":
        out.append(f"The first finding listed is {_item_text(top)}.")
    version = _checked_version(page)
    if ans.decision == "safe":
        n = page.findings_count or 0
        if n:
            out.append(f"It still has {n:,} finding{'' if n == 1 else 's'} that didn't "
                       "change the answer; read them below before you give it access to "
                       "anything sensitive.")
        out.append("Give it only the tokens, folders and permissions it needs.")
        if c.surface in _PKG_SURFACES:
            v = f" ({version})" if version else ""
            out.append(f"Install the version we checked{v}: a later release can get a "
                       "different answer.")
        else:
            out.append("Its answer can change when its code or tool definitions change, "
                       "so check again after it updates.")
    elif ans.decision == "review":
        start = "Start with the first finding" if top is not None else \
            "Read the reason and the findings below"
        out.append(f"{start}, decide whether it matters for how you will use {short}, and "
                   "only then connect it with the least access it needs.")
        if c.surface in _PKG_SURFACES and version:
            out.append(f"If you install it, pin the version we checked ({version}).")
    else:
        done = "installed" if c.surface in _PKG_SURFACES else "connected"
        out.append(f"Don't install it or connect it to an agent. If it is already {done}, "
                   "remove it and replace any tokens or keys it could read.")
        out.append("If you maintain it, claim it below to respond to the finding or "
                   "request a re-check.")
    return out


def _faq(page: ToolPage) -> list[tuple[str, str, str]]:
    """The two questions: (question, answer as plain text, answer as HTML). The plain
    text is what the FAQPage JSON-LD carries; the HTML says the same with links."""
    ans = page.answer
    if ans is None or page.score is None:
        return []
    name, c = _name(page), page.coord
    a = _adoption(page)
    if a is None:
        adoption = "its adoption score isn't measured yet"
    else:
        usage = f" ({a[1]:,} {_unit_words(page)})".replace(" )", ")") if a[1] else ""
        adoption = f"adoption score {a[0]}/100{usage}{_adoption_thin(page)}"
    reason =f": {_sentence(ans.reason)}" if ans.reason else "."
    q1 = (f"AgentAvow's answer is {ans.headline}{reason} Trust score {page.score}/100; "
          f"{adoption}. Checked {_fmt_date(_aware(page.scanned_at))}.")

    what = _READ.get(c.surface, "it")
    version = _checked_version(page)
    if version and c.surface in _PKG_SURFACES:
        what += f", version {version}"
    files = _files_read(page)
    if files:
        what += f" ({files:,} file{'' if files == 1 else 's'})"
    verify = f"{SITE}/docs/verify-attestations"
    q2_lead = (f"AgentAvow read {what} and looked for problems such as {_LOOKS_FOR}. "
               "The trust score comes from what it found, and the answer from the "
               "findings and the score. The result is signed (Ed25519, JWS), so anyone can "
               "check it offline against our public keys")
    q2 = f"{q2_lead}: {verify}"
    signed = _attestation_url(c, page.version)
    q2_html = (f"{_esc(q2_lead)}. <a href=\"{_esc(signed)}\">Get the signed result</a> and "
               f'see <a href="/docs/verify-attestations">how to verify it</a>.')
    return [
        (f"Is {name} safe to connect?", q1, _esc(q1)),
        (f"How does AgentAvow check {name}?", q2, q2_html),
    ]


def _faq_ld(faq: list[tuple[str, str, str]], url: str) -> dict:
    return {
        "@type": "FAQPage",
        "@id": f"{url}#faq",
        "mainEntity": [
            {"@type": "Question", "name": q,
             "acceptedAnswer": {"@type": "Answer", "text": a}}
            for q, a, _ in faq
        ],
    }


def _sibling_html(page: ToolPage) -> str:
    sib = page.sibling
    if not page.sibling_line or sib is None or sib.answer is None or sib.score is None:
        return ""
    label = page.sibling_line
    if page.skill_link:  # the repository itself, on its own page: no self-link
        return (f"<p>{label}: {_esc(sib.answer.headline)} · trust score {sib.score}/100. "
                f'<a href="{_esc(page.skill_link)}">See its skills</a></p>')
    return (f'<p>{label}: <a href="{_esc(sib.coord.path)}">{_esc(sib.answer.headline)} · '
            f"trust score {sib.score}/100</a></p>")


def similar_for(page: ToolPage, index: SimilarIndex) -> list[IndexedPage]:
    """The Similar tools links for ``page``: listed pages only, never the page itself or
    its repo/skill twin."""
    from src.tool_sitemap_selection import tool_kind_of_snapshot

    sib = page.sibling.coord.path if page.sibling is not None else ""
    kind = "mcp" if tool_kind_of_snapshot(page.coord.surface, page.coord.repo,
                                          page.snapshot) == "mcp" else ""
    return index.pick(page.coord.path, page.coord.surface, kind,
                      exclude=(sib, page.skill_link))


def _similar_html(page: ToolPage, similar: list[IndexedPage]) -> str:
    """Plain links to listed pages like this one, each with its answer phrase."""
    from src.trust_tiers import verdict_phrase

    own = page.coord.path.lower()
    links = [r for r in similar if r.path.lower() != own][:SIMILAR_LINKS]
    if not links:
        return ""
    lis = []
    for r in links:
        phrase = (f' · <span class="{_esc(r.decision)}">{_esc(verdict_phrase(r.decision))}'
                  "</span>") if r.decision else ""
        lis.append(f'<li><a href="{_esc(r.path)}">{_esc(r.name)}</a>{phrase}</li>')
    return (f'<h2>Similar tools</h2>\n<ul class="similar">{"".join(lis)}</ul>\n'
            '<p><a href="/browse">Browse every checked tool</a></p>')


def render_page(page: ToolPage, similar: list[IndexedPage] | None = None) -> str:
    from src.api.docs_content_router import _STYLE

    c = page.coord
    url = f"{SITE}{c.path}"
    # A pinned page keeps its canonical on the tool's page; the shared link (og:url)
    # is the pinned one, since its card shows that release's answer.
    share_url = f"{url}?{urlencode({'version': page.version})}" if page.version else url
    title = _title(page)
    desc = _description(page)
    snap = page.snapshot or {}
    parts: list[str] = [f"<h1>Is {_esc(_name(page))} safe?</h1>"]
    if page.answer is not None and page.score is not None:
        parts.append(f'<p class="answer {_esc(page.answer.decision)}">'
                     f"{_esc(page.answer.headline)}</p>")
        parts.append(f"<p><strong>Why:</strong> {_esc(_sentence(page.answer.reason))}</p>")
        facts = [f"Trust score {page.score}/100", _esc(_adoption_fact(page)),
                 f"As of {_esc(_fmt_date(_aware(page.scanned_at)))}"]
        parts.append('<ul class="facts">' + "".join(f"<li>{f}</li>" for f in facts) + "</ul>")
    elif page.version:
        parts.append(f"<p>AgentAvow has no stored answer for version {_esc(page.version)} "
                     "yet. Open this page in a browser to check it now, or see "
                     f'<a href="{_esc(c.path)}">the answer for the latest version</a>.</p>')
    else:
        parts.append("<p>AgentAvow has no answer for this tool yet.</p>")
    parts.append(_sibling_html(page))
    if page.source == "launch":
        parts.append("<p>This result comes from our launch scan and hasn't been re-checked "
                     "since. A new check replaces it.</p>")
    what = _what_it_is(page)
    if what:
        parts.append(f"<h2>What it is</h2>\n<p>{_esc(' '.join(what))}</p>")
    before = _before_you_connect(page)
    if before:
        parts.append(f"<h2>Before you connect</h2>\n<p>{_esc(' '.join(before))}</p>")

    items = (snap.get("items") or [])[:TOP_FINDINGS]
    total = page.findings_count
    if page.skill_items:
        # The skill's answer leads: show what it rests on, then the repo's own list.
        parts.append("<h2>Top findings in its skills</h2>")
        parts.append("<ul>" + "".join(_finding_html(i) for i in page.skill_items)
                     + "</ul>")
        if page.skill_link:
            parts.append(f'<p><a href="{_esc(page.skill_link)}">Every finding in its '
                         "skills</a></p>")
    parts.append("<h2>The repository's own findings</h2>" if page.skill_link
                 else "<h2>Top findings</h2>")
    parts.append(_counts_html(page, items))
    if items:
        parts.append("<ul>" + "".join(_finding_html(i) for i in items) + "</ul>")
    elif total == 0:
        parts.append("<p>No findings in what we read.</p>")
    else:
        parts.append("<p>The finding details for this check aren't stored yet; they show "
                     "after its next check.</p>")
    if isinstance(snap.get("files_scanned"), int):
        parts.append(f"<p>{snap['files_scanned']:,} files read.</p>")

    parts.append("<h2>Signed result</h2>")
    signed = _attestation_url(c, page.version)
    parts.append(
        f'<p>This answer is signed (Ed25519, JWS). <a href="{_esc(signed)}">'
        'Get the signed attestation</a> and check it offline against our public keys: '
        '<a href="/docs/verify-attestations">how to verify an attestation</a>. '
        '<a href="/docs/how-grading-works">How scoring works</a>.</p>')
    faq = _faq(page)
    if faq:
        parts.append("<h2>Questions</h2>")
        parts.extend(f"<h3>{_esc(q)}</h3>\n<p>{a_html}</p>" for q, _, a_html in faq)
    src = _source_url(c)
    if src:
        parts.append(f'<p>Source: <a href="{_esc(src)}" rel="nofollow">{_esc(src)}</a></p>')
    claim = "/tools?coord=" + quote(c.claim_coord, safe="")
    parts.append(
        f'<div class="maint">Maintainer? <a href="{_esc(claim)}" rel="nofollow">Request a '
        're-check</a>: claim this tool to re-check it, get alerts when its answer changes, '
        'and respond to a finding. <a href="/docs/check-guide">Reading your result</a>.</div>')
    parts.append(_similar_html(page, similar or []))
    # The directory reaches every checked tool, listed in the sitemap or not.
    parts.append(_directory_nav())

    robots = "" if page.indexable else '<meta name="robots" content="noindex">'
    nodes = [
        _software_application(page, url, desc),
        page_meta.breadcrumbs([
            ("AgentAvow", f"{SITE}/"), ("Browse", f"{SITE}/browse"), (c.short, url),
        ]),
    ]
    if faq:
        nodes.append(_faq_ld(faq, url))
    ld = page_meta.graph(*nodes)
    head = "\n".join(x for x in [
        robots,
        page_meta.social_meta(title, desc, share_url, og_type="website",
                              image=_og_image(page)),
        page_meta.json_ld_script(ld),
    ] if x)
    body = "\n".join(p for p in parts if p)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_esc(title)}</title>
<meta name="description" content="{_esc(desc)}">
<link rel="canonical" href="{_esc(url)}">
{head}
<style>{_STYLE}{_EXTRA_STYLE}</style>
</head>
<body>
{_HEADER}
  <main class="wrap">
{body}
    <a class="home" href="{SITE}/">← Back to AgentAvow</a>
  </main>
</body>
</html>"""


def _software_application(page: ToolPage, url: str, desc: str) -> dict:
    """schema.org SoftwareApplication, no rating (a machine score of someone else's
    product is not a review; SEO audit 2026-12-04, fix 5)."""
    node: dict[str, Any] = {
        "@type": "SoftwareApplication",
        "name": page.coord.short,
        "applicationCategory": "DeveloperApplication",
        "description": desc,
        "mainEntityOfPage": url,
    }
    src = _source_url(page.coord)
    if src:
        node["url"] = src
    scanned = _aware(page.scanned_at)
    if scanned is not None:
        node["dateModified"] = scanned.date().isoformat()
    return node


def render_not_found(path: str) -> str:
    from src.api.docs_content_router import _STYLE

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>No result for this tool · AgentAvow</title>
<meta name="robots" content="noindex">
<style>{_STYLE}</style>
</head>
<body>
{_HEADER}
  <main class="wrap">
<h1>No result for this tool</h1>
<p>AgentAvow hasn't checked <code>{_esc(path)}</code>. Open it in a browser to check it now,
or <a href="/browse">browse the tools we've checked</a>.</p>
  </main>
</body>
</html>"""


_LIVE_ADOPTION_TIMEOUT = 3.0  # seconds; past it the page keeps the stored adoption


async def live_adoption(coord: Coord) -> tuple | None:
    """The adoption summary the API, the badges and the hosted MCP answer read for this
    tool (``surface_adoption_summary``: score, count, unit, with its ``insufficient``
    flag). Tests replace this function."""
    from src.api.public_scan_router import surface_adoption_summary
    return await asyncio.wait_for(
        surface_adoption_summary(coord.surface, coord.owner, coord.repo),
        timeout=_LIVE_ADOPTION_TIMEOUT)


async def _apply_live_adoption(page: ToolPage) -> None:
    """Give the page the same adoption score, and the same "not enough usage data yet"
    note, as the API and the hosted MCP answer. A stored row can lack the score (the
    catalog loop fills it later) and never records ``insufficient_data``. Fails open:
    the stored values stay on any error or timeout."""
    from src.api.public_scan_router import adoption_insufficient
    try:
        summary = await live_adoption(page.coord)
        score, count, unit = summary
    except Exception:  # noqa: BLE001 — a slow or failed lookup keeps the stored values
        logger.debug("live adoption lookup failed for %s", page.coord.path, exc_info=True)
        return
    if not isinstance(score, int) or isinstance(score, bool):
        return
    page.adoption_score = score
    if isinstance(count, int) and count > 0:
        page.adoption_count, page.adoption_unit = count, unit or page.adoption_unit
    page.adoption_insufficient = adoption_insufficient(summary)


async def _respond(db: AsyncSession, coord: Coord | None, path: str,
                   version: str | None = None) -> HTMLResponse:
    page = await load_page(db, coord) if coord is not None else None
    if coord is not None and version:
        page = await _pin_page(page, coord, version)
    if page is None:
        return HTMLResponse(render_not_found(path), status_code=404,
                            headers={"X-Robots-Tag": "noindex",
                                     "Cache-Control": "public, max-age=300"})
    await _apply_live_adoption(page)
    # Any page links its similar tools, always pages the sitemap lists (cached build).
    similar = similar_for(page, (await index_build(db)).similar)
    headers = {"Cache-Control": "public, max-age=600"}
    if not page.indexable:
        headers["X-Robots-Tag"] = "noindex"
        headers["X-Tool-Page-Gate"] = ",".join(page.gate_failures)
    return HTMLResponse(render_page(page, similar), headers=headers)


# --- routes ----------------------------------------------------------------------------
# GET and HEAD: link checkers and some unfurlers send HEAD first, and a 405 read as a
# broken tool page (site audit 2026-12-05). The server sends HEAD the GET's headers only.

@router.api_route("/repo/{owner}/{repo}", methods=["GET", "HEAD"], include_in_schema=False)
async def repo_page(owner: str, repo: str, db: AsyncSession = Depends(get_db)) -> HTMLResponse:
    """/check/<owner>/<repo> for crawlers, from the stored result."""
    return await _respond(db, Coord("github", owner, repo), f"/check/{owner}/{repo}")


@router.api_route("/pkg/{surface}/{name:path}", methods=["GET", "HEAD"], include_in_schema=False)
async def package_page(surface: str, name: str, request: Request,
                       version: str | None = Query(None),
                       db: AsyncSession = Depends(get_db)) -> Response:
    """/check/pkg/<registry>/<name> for crawlers, from the stored result. With
    ``?version=``, from that release's cached scan only (``_pin_page``)."""
    version = (version or "").strip() or None  # blank = latest, as the React page reads it
    if version is not None and not valid_version(version):
        return HTMLResponse(render_not_found(f"/check/pkg/{surface}/{name}"), status_code=404,
                            headers={"X-Robots-Tag": "noindex",
                                     "Cache-Control": "public, max-age=300"})
    s = (surface or "").lower()
    n = (name or "").strip("/")
    canon = canonical_package_name(s, n)
    if s == "pypi" and n and canon != n:
        # One page per PyPI project (PEP 503): other spellings redirect to it.
        qs = f"?{request.url.query}" if request.url.query else ""  # keeps ?version=
        return RedirectResponse(f"/check/pkg/pypi/{canon}{qs}",
                                status_code=301,
                                headers={"Cache-Control": "public, max-age=86400"})
    coord = Coord(s, s, n) if s in _PKG_SURFACES and n else None
    return await _respond(db, coord, f"/check/pkg/{surface}/{name}", version)


@router.api_route("/skill/{owner}/{repo}", methods=["GET", "HEAD"], include_in_schema=False)
async def skill_page(owner: str, repo: str, db: AsyncSession = Depends(get_db)) -> HTMLResponse:
    """/check/skill/<owner>/<repo> for crawlers, from the stored result."""
    return await _respond(db, Coord("openclaw", owner, repo), f"/check/skill/{owner}/{repo}")


@router.api_route("/mcp", methods=["GET", "HEAD"], include_in_schema=False)
async def mcp_page(endpoint: str = Query("", max_length=2048),
                   db: AsyncSession = Depends(get_db)) -> HTMLResponse:
    """/check/mcp?endpoint=<url> for crawlers, from the stored result."""
    url = mcp_identity(endpoint)
    coord = Coord("mcp", "mcp", url) if url else None
    return await _respond(db, coord, "/check/mcp")


def _file_cap() -> int:
    """URLs per tool sitemap file (the protocol's limit is 50,000)."""
    return min(50_000, max(1, int(settings.tool_pages_sitemap_file_cap)))


def tool_sitemap_split(count: int) -> bool:
    """More pages than one file holds (a file holding exactly the cap is one file)."""
    return count > _file_cap()


def tool_sitemap_files(count: int) -> list[str]:
    """The tool sitemap URLs a sitemap index lists: /sitemap-tools.xml while every page
    fits one file, else /sitemap-tools-1.xml ... -N.xml."""
    if not tool_sitemap_split(count):
        return [f"{SITE}/sitemap-tools.xml"]
    cap = _file_cap()
    return [f"{SITE}/sitemap-tools-{n}.xml" for n in range(1, -(-count // cap) + 1)]


_XML_HEADERS = {"Cache-Control": "public, max-age=3600"}


def _urlset(pages: list[IndexedPage]) -> Response:
    urls = "".join(
        f"  <url><loc>{html.escape(SITE + p.path)}</loc>"
        f"<lastmod>{(p.lastmod or p.scanned_at).date().isoformat()}</lastmod></url>\n"
        for p in pages
    )
    body = ('<?xml version="1.0" encoding="UTF-8"?>\n'
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
            f"{urls}</urlset>\n")
    return Response(body, media_type="application/xml", headers=_XML_HEADERS)


def _sitemapindex(locs: list[str]) -> Response:
    entries = "".join(f"  <sitemap><loc>{html.escape(u)}</loc></sitemap>\n" for u in locs)
    body = ('<?xml version="1.0" encoding="UTF-8"?>\n'
            '<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
            f"{entries}</sitemapindex>\n")
    return Response(body, media_type="application/xml", headers=_XML_HEADERS)


# Sitemaps answer HEAD too (crawlers and site audits send it first; it was a 405).
@router.api_route("/sitemap.xml", methods=["GET", "HEAD"], include_in_schema=False)
async def tools_sitemap(db: AsyncSession = Depends(get_db)) -> Response:
    """/sitemap-tools.xml: the indexable tool pages at the size in use. Past
    ``tool_pages_sitemap_file_cap`` URLs it is a sitemap index over the numbered files
    (robots.txt lists it directly, so it is never nested under another index)."""
    pages = await indexed_pages(db)
    if tool_sitemap_split(len(pages)):
        return _sitemapindex(tool_sitemap_files(len(pages)))
    return _urlset(pages)


@router.api_route("/sitemap-{part:int}.xml", methods=["GET", "HEAD"], include_in_schema=False)
async def tools_sitemap_part(part: int, db: AsyncSession = Depends(get_db)) -> Response:
    """/sitemap-tools-<n>.xml: the n-th ``tool_pages_sitemap_file_cap`` tool pages."""
    pages = await indexed_pages(db)
    cap = _file_cap()
    if part < 1 or (part - 1) * cap >= max(len(pages), 1):
        return Response("Not found", status_code=404, media_type="text/plain",
                        headers={"Cache-Control": "public, max-age=300"})
    return _urlset(pages[(part - 1) * cap:part * cap])


@router.api_route("/sitemap-index.xml", methods=["GET", "HEAD"], include_in_schema=False)
async def site_sitemap_index(db: AsyncSession = Depends(get_db)) -> Response:
    """/sitemap.xml: the site's sitemap index, the pages sitemap (built with the web
    app) and every tool sitemap file. nginx falls back to the static
    web/public/sitemap.xml when the backend can't answer."""
    pages = await indexed_pages(db)
    return _sitemapindex([f"{SITE}/sitemap-pages.xml", *tool_sitemap_files(len(pages))])


class ToolPageLink(BaseModel):
    path: str
    name: str
    surface: str


class ToolPageLinks(BaseModel):
    pages: list[ToolPageLink]


@list_router.get("/tool-pages", response_model=ToolPageLinks,
                 dependencies=[Depends(rate_limit_reads)])
async def tool_page_links(db: AsyncSession = Depends(get_db)) -> ToolPageLinks:
    """The checked tools whose result pages are listed for search engines (the first
    ``tool_pages_browse_links`` of the /sitemap-tools.xml set), for Browse's plain
    links. Each has its page path, its name and its kind. No answers: this list is
    baked into the static /browse page."""
    pages = (await indexed_pages(db))[:max(0, int(settings.tool_pages_browse_links))]
    return ToolPageLinks(pages=[
        ToolPageLink(path=p.path, name=p.name, surface=p.surface)
        for p in pages
    ])


# --- the tool directory: every checked tool, crawlable -----------------------------------
# The sitemap lists only the first N pages (agent tools first since selection version 2),
# and Similar tools only links listed pages, so a page outside the sitemap (a crate that
# dropped out, say) would have no link pointing at it. The directory links every tool
# with a final Safe or Review answer, per surface, in adoption order, 200 to a page with
# plain previous/next links. It is a list of links, not content: noindex, follow. It sits
# under /api/v1/public/scan-catalog because robots.txt allows that path (as Browse's
# tool-pages list), so no nginx route is needed. Every tool page links it.
# No gate here (it would cost a full build per surface): a page that fails the gate
# still says noindex itself. Do not connect pages are left out (the sitemap lists one
# only after a person confirmed it).

DIRECTORY_PAGE_SIZE = 200
DIRECTORY_SURFACES: dict[str, str] = {
    "mcp": "MCP servers (hosted)",
    "github": "GitHub repositories",
    "openclaw": "Agent skills",
    "npm": "npm packages",
    "pypi": "PyPI packages",
    "docker": "Docker images",
    "huggingface": "Hugging Face",
    "crates": "Rust crates",
}
_DIRECTORY_TTL_SECONDS = 600
# Most directory pages kept per process; past it the oldest goes.
_DIRECTORY_CACHE_MAX = 256
_directory_cache: dict[tuple[str, int], tuple[float, list[Coord], bool]] = {}


def directory_path(surface: str, page: int = 1) -> str:
    base = f"/api/v1/public/scan-catalog/tool-pages/{surface}"
    return base if page <= 1 else f"{base}?page={page}"


async def directory_rows(db: AsyncSession, surface: str, page: int) -> tuple[list[Coord], bool]:
    """(the tools on this directory page, whether a next page exists). Light columns
    only; cached per process for 10 minutes."""
    from sqlalchemy import exists
    from sqlalchemy.orm import aliased

    from src.models import CommunityScan
    from src.scanner.verdict import PENDING_SUFFIX, QUEUED_SUFFIX

    cs = CommunityScan
    key = (surface, page)
    hit = _directory_cache.get(key)
    if hit is not None and hit[0] > time.monotonic():
        return hit[1], hit[2]
    q = select(cs.surface, cs.owner, cs.repo).where(
        cs.surface == surface,
        cs.trust_score.is_not(None),
        cs.last_scanned_at >= min_scanned_at(),
        cs.decision.in_(("safe", "review")),
        func.coalesce(cs.decision_reason, "").not_like(f"%{PENDING_SUFFIX}"),
        func.coalesce(cs.decision_reason, "").not_like(f"%{QUEUED_SUFFIX}"),
    )
    if surface == "openclaw":
        gh = aliased(cs)
        q = q.where(~exists().where(gh.surface == "github",
                                    func.lower(gh.owner) == func.lower(cs.owner),
                                    func.lower(gh.repo) == func.lower(cs.repo)))
    rows = (await db.execute(
        q.order_by(cs.adoption_count.desc().nulls_last(), cs.owner, cs.repo)
        .offset((page - 1) * DIRECTORY_PAGE_SIZE).limit(DIRECTORY_PAGE_SIZE + 1))).all()
    more = len(rows) > DIRECTORY_PAGE_SIZE
    coords: list[Coord] = []
    seen: set[str] = set()
    for r in rows[:DIRECTORY_PAGE_SIZE]:
        c = _coord_of(r)
        if c.path.lower() not in seen:
            seen.add(c.path.lower())
            coords.append(c)
    if coords:  # an empty page (past the end, junk ?page=) is never kept
        _directory_cache.pop(key, None)
        while len(_directory_cache) >= _DIRECTORY_CACHE_MAX:
            _directory_cache.pop(next(iter(_directory_cache)))  # the oldest entry
        _directory_cache[key] = (time.monotonic() + _DIRECTORY_TTL_SECONDS, coords, more)
    return coords, more


def _directory_nav(current: str = "") -> str:
    links = " · ".join(
        _esc(label) if s == current else f'<a href="{_esc(directory_path(s))}">{_esc(label)}</a>'
        for s, label in DIRECTORY_SURFACES.items())
    return f'<p class="sub">Every checked tool: {links}</p>'


def render_directory(surface: str, page: int, coords: list[Coord], more: bool) -> str:
    from src.api.docs_content_router import _STYLE

    label = DIRECTORY_SURFACES[surface]
    title = f"Checked {label}, page {page} · AgentAvow"
    items = "".join(f'<li><a href="{_esc(c.path)}">Is {_esc(c.short)} safe?</a></li>'
                    for c in coords)
    pager = []
    if page > 1:
        pager.append(f'<a href="{_esc(directory_path(surface, page - 1))}" rel="prev">'
                     "Previous page</a>")
    if more:
        pager.append(f'<a href="{_esc(directory_path(surface, page + 1))}" rel="next">'
                     "Next page</a>")
    body = (f"<h1>Checked {_esc(label)}</h1>\n"
            f"<p>Every {_esc(label.split(' (')[0])} AgentAvow has a stored Safe to connect "
            "or Review before you connect answer for, most adopted first. Page "
            f"{page}.</p>\n{_directory_nav(surface)}\n"
            + (f"<ul>{items}</ul>" if items else "<p>None yet.</p>")
            + (f"\n<p>{' · '.join(pager)}</p>" if pager else "")
            + '\n<p><a href="/browse">Browse and search every checked tool</a></p>')
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_esc(title)}</title>
<meta name="robots" content="noindex, follow">
<link rel="canonical" href="{_esc(SITE + directory_path(surface, page))}">
<style>{_STYLE}</style>
</head>
<body>
{_HEADER}
  <main class="wrap">
{body}
  </main>
</body>
</html>"""


@list_router.api_route("/tool-pages/{surface}", methods=["GET", "HEAD"],
                       include_in_schema=False, dependencies=[Depends(rate_limit_reads)])
async def tool_directory(surface: str, page: int = Query(1, ge=1, le=10_000),
                         db: AsyncSession = Depends(get_db)) -> HTMLResponse:
    """The tool directory: plain links to every checked tool on ``surface``."""
    s = (surface or "").lower()
    headers = {"Cache-Control": "public, max-age=3600", "X-Robots-Tag": "noindex, follow"}
    if s not in DIRECTORY_SURFACES:
        return HTMLResponse(render_not_found(f"/browse/{surface}"), status_code=404,
                            headers=headers)
    try:
        coords, more = await directory_rows(db, s, page)
    except Exception:  # noqa: BLE001 - a DB blip: try again later, never a broken list
        logger.warning("tool directory read failed for %s", s, exc_info=True)
        return HTMLResponse("Try again shortly.", status_code=503,
                            headers={"Retry-After": "60", "Cache-Control": "no-store"})
    if page > 1 and not coords:
        return HTMLResponse(render_not_found(directory_path(s, page)), status_code=404,
                            headers=headers)
    return HTMLResponse(render_directory(s, page, coords, more), headers=headers)
