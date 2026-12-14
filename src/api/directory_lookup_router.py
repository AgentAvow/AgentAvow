"""Bulk answer lookup for stores, registries and directories.

A directory that lists tools shows AgentAvow's answer next to each listing. It sends
up to ``LOOKUP_MAX_IDS`` tool ids (a GitHub repo, an npm / PyPI / crates / Hugging Face /
Docker package, or a live MCP server URL) and gets back, for each, the three-phrase
answer, the trust score, the adoption score, the report URL and the signed attestation
URL.

Cache-only by design: it reads the same stored rows Browse lists
(``scan_catalog_router.browse_listed_rows``), so a listing shows exactly the answer the
tool's Browse row and page show, and every caller gets the same answer for the same
tool. It never starts a scan; a tool we have not checked comes back ``not_scanned``.

``GET`` (repeated ``id``) is the browser form: a simple CORS request, no preflight,
open to every origin. ``POST`` (JSON ``{"ids": [...]}``) is for a directory's own
server. Both share one per-IP limit (``rate_limit_lookups``).
"""
from __future__ import annotations

import asyncio
import logging
import re
import time
from datetime import datetime
from typing import Annotated, Literal
from urllib.parse import quote, urlsplit

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from src.api.rate_limit import rate_limit_lookups
from src.database import get_db
from src.package_names import canonical_package_name
from src.trust_tiers import DECISION_BY_VALUE

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/public/scan", tags=["public-scan"])

LOOKUP_MAX_IDS = 50
LOOKUP_MAX_ID_LENGTH = 512
# How long one worker reuses its index of the Browse rows. Browse itself refreshes its
# live rows every 60 s, so a lookup is never more than about two minutes behind it.
INDEX_TTL_SECONDS = 60

SITE = "https://agentavow.com"
API = f"{SITE}/api/v1/public/scan"

_PKG_ALIASES = {
    "npm": "npm", "pypi": "pypi", "python": "pypi", "crates": "crates", "crate": "crates",
    "huggingface": "huggingface", "hf": "huggingface", "docker": "docker",
}
_GITHUB_HOSTS = ("github.com", "www.github.com")
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")

Kind = Literal["github", "npm", "pypi", "crates", "huggingface", "docker", "mcp"]
Status = Literal["graded", "not_scanned", "invalid"]


LookupId = Annotated[str, Field(max_length=LOOKUP_MAX_ID_LENGTH)]


class LookupRequest(BaseModel):
    ids: list[LookupId] = Field(
        ..., min_length=1, max_length=LOOKUP_MAX_IDS,
        description=f"Up to {LOOKUP_MAX_IDS} tool ids: 'owner/repo', 'npm/chalk', "
                    "'pypi/requests', or an MCP server's https URL.")


class LookupResult(BaseModel):
    id: str = Field(..., description="The id exactly as sent.")
    status: Status = Field(
        ..., description="graded: we have an answer. not_scanned: we have not checked "
                         "this tool (the lookup never starts a scan). invalid: the id "
                         "could not be read.")
    kind: Kind | None = None
    coordinate: str | None = Field(None, description="The id as AgentAvow keys it.")
    answer: Literal["safe", "review", "do_not_connect"] | None = None
    answer_label: str | None = Field(
        None, description="Safe to connect, Review before you connect, or Do not connect.")
    answer_reason: str | None = None
    certified: bool = False
    trust_score: int | None = Field(None, description="Signed 0-100 trust score.")
    adoption_score: int | None = Field(None, description="0-100 adoption score.")
    report_url: str | None = None
    attestation_url: str | None = Field(
        None, description="CORS-open JSON with the signed JWS (EdDSA) for offline checks.")
    last_scanned_at: datetime | None = None
    error: str | None = None


class LookupResponse(BaseModel):
    results: list[LookupResult]
    schema_version: int = 1


class _Target:
    __slots__ = ("kind", "key", "coordinate", "report_url", "attestation_url")

    def __init__(self, kind: str, key: str, coordinate: str, report_url: str,
                 attestation_url: str) -> None:
        self.kind = kind
        self.key = key
        self.coordinate = coordinate
        self.report_url = report_url
        self.attestation_url = attestation_url


def _mcp_key(url: str) -> str | None:
    """The match key of an MCP endpoint: its identity (no credentials, query or
    fragment; ``src.ssrf.mcp_endpoint_identity``) without a trailing slash. No DNS
    lookup: the lookup reads stored rows and never fetches the URL."""
    from src.ssrf import mcp_endpoint_identity

    try:
        ident = mcp_endpoint_identity(url)
    except ValueError:
        return None
    p = urlsplit(ident)
    if p.scheme != "https" or not p.hostname:
        return None
    return ident.rstrip("/")


def _github_target(owner: str, repo: str) -> _Target | None:
    if repo.endswith(".git"):
        repo = repo[:-4]
    full = f"{owner}/{repo}"
    if not _REPO_RE.match(full) or ".." in full:
        return None
    return _Target("github", f"/check/{full}".lower(), full, f"{SITE}/check/{full}",
                   f"{API}/{full}/verdict.json")


def _package_target(surface: str, name: str) -> _Target | None:
    name = name.strip().strip("/")
    if (not name or len(name) > 214 or ".." in name or any(c.isspace() for c in name)
            or "?" in name or "#" in name):
        return None
    if surface == "huggingface" and name.count("/") != 1:
        return None
    if surface != "huggingface" and name.count("/") > (1 if name.startswith("@") else 0):
        return None
    canon = canonical_package_name(surface, name)
    path = f"/check/pkg/{surface}/{canon}"
    return _Target(surface, path, f"{surface}:{canon}", f"{SITE}{path}",
                   f"{API}/package/{surface}/{canon}/verdict.json")


def _mcp_target(url: str) -> _Target | None:
    key = _mcp_key(url)
    if key is None:
        return None
    enc = quote(key, safe="-_.!~*'()")
    return _Target("mcp", f"mcp:{key}", f"mcp:{key}", f"{SITE}/check/mcp?endpoint={enc}",
                   f"{API}/mcp/verdict.json?endpoint={enc}")


def parse_tool_id(raw: str) -> _Target | None:
    """Read one tool id. None when it can't be read. Accepted forms: ``owner/repo``,
    ``github:owner/repo``, ``https://github.com/owner/repo``; ``npm/chalk``,
    ``npm:chalk``, ``npm/@scope/name``, ``pypi/requests`` (and crates, huggingface, hf,
    docker); an MCP server's ``https://`` URL, optionally as ``mcp:https://...``."""
    s = (raw or "").strip()
    if not s or len(s) > LOOKUP_MAX_ID_LENGTH:
        return None
    low = s.lower()
    if low.startswith("mcp:"):
        return _mcp_target(s[4:].strip())
    if low.startswith(("https://", "http://")):
        p = urlsplit(s)
        if (p.hostname or "").lower() in _GITHUB_HOSTS:
            parts = [x for x in p.path.split("/") if x]
            return _github_target(parts[0], parts[1]) if len(parts) == 2 else None
        return _mcp_target(s)
    if low.startswith("github:"):
        rest = s[7:].strip().strip("/")
        return _github_target(*rest.split("/", 1)) if rest.count("/") == 1 else None
    head, sep, rest = s.partition(":")
    if sep and head.lower() in _PKG_ALIASES:
        return _package_target(_PKG_ALIASES[head.lower()], rest)
    head, sep, rest = s.partition("/")
    if sep and head.lower() in _PKG_ALIASES and rest:
        return _package_target(_PKG_ALIASES[head.lower()], rest)
    if s.count("/") == 1:
        return _github_target(head, rest)
    return None


# --- the index over Browse's rows -----------------------------------------------------

# (index, expires_at), per worker.
_INDEX: tuple[dict, float] | None = None
_INDEX_LOCKS: dict[int, tuple[asyncio.AbstractEventLoop, asyncio.Lock]] = {}


def _index_lock() -> asyncio.Lock:
    loop = asyncio.get_running_loop()
    entry = _INDEX_LOCKS.get(id(loop))
    if entry is None or entry[0] is not loop:
        _INDEX_LOCKS.clear()
        entry = (loop, asyncio.Lock())
        _INDEX_LOCKS[id(loop)] = entry
    return entry[1]


def _row_key(row) -> str | None:
    """The key a Browse row answers to (the same keys ``parse_tool_id`` makes)."""
    from src.api.scan_catalog_router import _HTTP_RE, _PKG_SURFACES

    surface = (row.surface or "").lower()
    if surface == "mcp":
        ep = next((v for v in (row.endpoint_url, row.name, row.full_name)
                   if v and _HTTP_RE.match(v)), None)
        if ep:
            key = _mcp_key(ep)
            return f"mcp:{key}" if key else None
    path = row.page_path or ""
    if surface in _PKG_SURFACES and path.startswith("/check/pkg/"):
        return path
    if path.startswith("/check/") and not path.startswith(("/check/pkg/", "/check/skill/",
                                                           "/check/mcp")):
        return path.lower()
    return None


def invalidate_index() -> None:
    global _INDEX
    _INDEX = None


async def _answer_index(db: AsyncSession) -> dict:
    """key -> Browse row, rebuilt at most once a minute per worker. Reads stored rows
    only (the Browse cache and the launch corpus); never scans."""
    global _INDEX
    cached = _INDEX
    if cached is not None and cached[1] > time.monotonic():
        return cached[0]
    async with _index_lock():
        cached = _INDEX
        if cached is not None and cached[1] > time.monotonic():
            return cached[0]
        from src.api.scan_catalog_router import browse_listed_rows

        index: dict = {}
        for row in await browse_listed_rows(db):
            key = _row_key(row)
            if key and key not in index:
                index[key] = row
        _INDEX = (index, time.monotonic() + INDEX_TTL_SECONDS)
        return index


def _result(raw: str, target: _Target | None, index: dict) -> LookupResult:
    if target is None:
        return LookupResult(id=raw, status="invalid", error="unreadable_id")
    base = dict(id=raw, kind=target.kind, coordinate=target.coordinate,
                report_url=target.report_url)
    row = index.get(target.key)
    if row is None or row.trust_score is None or row.decision not in DECISION_BY_VALUE:
        return LookupResult(**base, status="not_scanned", error="not_scanned")
    return LookupResult(
        **base,
        status="graded",
        answer=row.decision,
        answer_label=DECISION_BY_VALUE[row.decision].phrase,
        answer_reason=row.decision_reason,
        certified=bool(row.certified_mark) and row.decision == "safe",
        trust_score=row.trust_score,
        adoption_score=row.adoption_score,
        attestation_url=target.attestation_url,
        last_scanned_at=row.last_scanned_at,
    )


async def _lookup(ids: list[str], db: AsyncSession) -> JSONResponse:
    if not ids:
        raise HTTPException(400, "Send at least one id")
    if len(ids) > LOOKUP_MAX_IDS:
        raise HTTPException(400, f"At most {LOOKUP_MAX_IDS} ids per call")
    index = await _answer_index(db)
    results = [_result(raw, parse_tool_id(raw), index) for raw in ids]
    body = LookupResponse(results=results).model_dump(mode="json")
    return JSONResponse(content=body, headers={
        "Cache-Control": "public, max-age=300",
        "Access-Control-Allow-Origin": "*",
    })


_LOOKUP_DOC = (
    "The answer, trust score and adoption score for many tools at once, for stores and "
    "directories that show AgentAvow's answer next to their listings. Cache-only: it "
    "never starts a scan, and every caller gets the same answer for the same tool. "
    "Results come back in the order sent. CORS open."
)


@router.get("/lookup", response_model=LookupResponse,
            dependencies=[Depends(rate_limit_lookups)], description=_LOOKUP_DOC)
async def lookup_get(
    id: list[LookupId] = Query(  # noqa: A002 — the public query name
        ..., description=f"A tool id; repeat for up to {LOOKUP_MAX_IDS}."),
    db: AsyncSession = Depends(get_db),
) -> JSONResponse:
    return await _lookup(id, db)


@router.post("/lookup", response_model=LookupResponse,
             dependencies=[Depends(rate_limit_lookups)], description=_LOOKUP_DOC)
async def lookup_post(
    body: LookupRequest, db: AsyncSession = Depends(get_db),
) -> JSONResponse:
    return await _lookup(body.ids, db)
