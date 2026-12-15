"""Preview the tool sitemap's selection version 3 (read-only).

Prints the first N pages (default 50) of the list /sitemap-tools.xml would serve with
the new selection (rank, tier, surface, kind, adoption, path), then a count by tier and
by surface for the first 150 (or the size given). It runs the same function the sitemap
uses, ``src/tool_sitemap_selection.select_pages``, from a copy carried below
(``_SELECTION_SOURCE``, byte-for-byte the module; tests/test_tool_sitemap_selection.py
checks it), so it works against the code deployed BEFORE the change too: on a database
without the t52 ``tool_kind`` column it applies the same rule over each row's stored
snapshot and name, which is exactly what the t52 backfill writes.

It never writes: it reads community_scans and dnc_reviews, and the Redis scan cache as
the tool pages do. A big size reads more rows; 150 takes about as long as one sitemap
build.

Run it in the prod backend container from a repo checkout (stdin, so the container
needs no copy of this file):

    docker exec -i agentgraph-backend-1 python - < scripts/ops/tool_sitemap_preview.py
    docker exec -i agentgraph-backend-1 python - 100 300 < scripts/ops/tool_sitemap_preview.py

(arguments: how many to print, then the list size to count; defaults 50 and 150).
Locally: ``python scripts/ops/tool_sitemap_preview.py [N] [SIZE]`` with DATABASE_URL set.
"""
from __future__ import annotations

import asyncio
import sys
import types
from collections import Counter
from typing import Any

_SELECTION_SOURCE = r'''"""Which tool pages /sitemap-tools.xml lists, and in what order (selection version 3).

Version 1 ranked every surface together by ``adoption_count``. Download counts are far
bigger than star counts, so Rust crates filled the list (79 of the first 150 on
2026-12-14) and only 5 MCP servers made it, while the people we write for search for
MCP servers and agent tools. Version 2 reads candidates per tier and per surface:

* **Tier 1, agent tools:** hosted MCP endpoints, OpenClaw skills, and every row whose
  ``community_scans.tool_kind`` is set: ``mcp`` (a repo or package the scan read as an
  MCP server, or a package named for MCP), ``skill`` (a GitHub repo holding agent skills,
  which is how Claude plugins with skills show up) or ``framework`` (an agent framework,
  by name: ``FRAMEWORK_WORDS``).
* **Tier 2, frameworks and repos with an MCP server inside (version 3):** people search
  "is <server> safe", so the tools that ARE MCP servers or skills lead. Agent framework
  packages (kind ``framework``: 25 LangChain-family packages filled tier-1 slots that
  official MCP servers missed) come after them, and so do GitHub repos that only
  contain an MCP server: a repo's scan reads it as one when an MCP file or manifest sits
  anywhere in its tree, so React, VS Code and Open WebUI count. A repo whose name (owner
  or repo) says MCP or skill stays in tier 1.
* **Tier 3:** the other npm and PyPI packages.
* **Tier 4:** the other GitHub repos, Docker images and Hugging Face.
* **Tier 5:** crates, at most ``CRATES_PERCENT`` percent of the list.

Adoption isn't comparable across surfaces (stars against weekly downloads), so there is
no global sort: inside a tier each surface is read in adoption order and the surfaces
take turns. The priority pages (``tool_pages_router.PRIORITY_PAGES``) still come first.
A tier is only read when the tiers above it didn't fill the list.

Cost stays bounded: each surface query reads light columns only (never the snapshot),
at most ``size * READ_FACTOR`` rows; full rows are read in chunks of ``CHUNK`` only
until ``size`` pages pass, and one build gates at most ``gate_budget(size)``
candidates over all tiers together (so if tiers 1-4 run dry the list can end below
``size``; the growth rule then waits, ``MIN_FILL``). Passing means the quality gate
(``tool_pages_router.gate``), which is unchanged, as are one page per tool and the Do
not connect confirmation rule.

This module depends only on long-standing parts of ``src.api.tool_pages_router`` and
reads ``tool_kind`` only when the model has it (t52), falling back to the same rule over
the stored snapshot and the name. That keeps it runnable against code deployed before
it: ``scripts/ops/tool_sitemap_preview.py`` carries a byte-for-byte copy of this file
(``tests/test_tool_sitemap_selection.py`` checks the copy).
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import and_, false, func, not_, or_, select

logger = logging.getLogger(__name__)

SELECTION_VERSION = 3
# Crates are listed only up to this share (percent) of the list size.
CRATES_PERCENT = 10
# Rows read in one go when walking a tier; only these carry page_snapshot.
CHUNK = 250
# Each surface query reads at most this many rows per listed page (rejects included).
READ_FACTOR = 4


def gate_budget(size: int) -> int:
    """The most candidates one build gates (full row, cached scan, gate), across every
    tier and surface together: the worst case stays that of version 1's single read."""
    return max(size * READ_FACTOR, 100)

# The scanner's own package-name rule (``scan._looks_like_mcp_server``), applied to the
# package surfaces. Names are compared lowercased with "_" read as "-".
MCP_NAME_WORDS: tuple[str, ...] = ("mcp", "model-context-protocol", "modelcontextprotocol")
MCP_NAME_SURFACES: tuple[str, ...] = ("npm", "pypi", "docker")
# Agent frameworks, by name (repo or package), matched as whole name tokens: the name is
# split on - / . _ @ ("@langchain/core" and "langchain-openai" hold the token
# "langchain"; "pydantic-ai" is two tokens in a row). Specific names only: a bare
# "agent" would pull in every user-agent parser.
FRAMEWORK_WORDS: tuple[str, ...] = (
    "langchain", "langgraph", "llama-index", "llamaindex", "crewai", "semantic-kernel",
    "dspy", "pydantic-ai", "openai-agents", "smolagents", "mastra",
)
# Words other packages use too (swagger-autogen, django-haystack): these exact names only.
FRAMEWORK_EXACT: tuple[str, ...] = (
    "autogen", "pyautogen", "autogen-agentchat", "autogen-core", "autogen-ext",
    "haystack", "haystack-ai", "farm-haystack",
)
FRAMEWORK_SURFACES: tuple[str, ...] = ("github", "npm", "pypi")
# Surfaces whose every row is an agent tool.
AGENT_SURFACES: tuple[str, ...] = ("mcp", "openclaw")
# A GitHub repo read as an MCP server whose owner/repo holds none of these words (nor an
# agent framework name) only contains one somewhere in its tree: tier 2.
REPO_IS_TOOL_WORDS: tuple[str, ...] = MCP_NAME_WORDS + ("skill",)

CRATES_TIER = 5
TIER_NAMES = {0: "priority", 1: "MCP servers and skills",
              2: "frameworks and repos with an MCP server inside",
              3: "npm and PyPI", 4: "repos and images", CRATES_TIER: "crates"}


# --- what kind of tool a row is ------------------------------------------------------

def _norm(name: str | None) -> str:
    return (name or "").lower().replace("_", "-")


_SEPARATORS = r"[-/._@]+"


def _tokens(name: str | None) -> str:
    """The name's tokens joined by "-" ("@Mastra/core" -> "mastra-core")."""
    return "-".join(t for t in re.split(_SEPARATORS, (name or "").lower()) if t)


def is_framework_name(name: str | None) -> bool:
    t = _tokens(name)
    return t in FRAMEWORK_EXACT or any(f"-{w}-" in f"-{t}-" for w in FRAMEWORK_WORDS)


def tool_kind(surface: str | None, name: str | None, *, is_mcp: bool = False,
              skill_repo: bool = False) -> str | None:
    """``mcp`` | ``skill`` | ``framework`` | None, from what a scan recorded (``is_mcp``:
    the scan read it as an MCP server; ``skill_repo``: a GitHub repo holding skills) and
    the name. The column ``community_scans.tool_kind`` stores this."""
    s, n = (surface or "").lower(), _norm(name)
    if s == "mcp" or is_mcp or (s in MCP_NAME_SURFACES and any(w in n for w in MCP_NAME_WORDS)):
        return "mcp"
    if s == "openclaw" or (s == "github" and skill_repo):
        return "skill"
    if s in FRAMEWORK_SURFACES and is_framework_name(name):
        return "framework"
    return None


def repo_contains_mcp_only(surface: str | None, owner: str | None, name: str | None,
                           kind: str | None) -> bool:
    """A GitHub repo of kind ``mcp`` whose name doesn't say it is a tool: the scan found
    an MCP server somewhere inside it. The SQL twin is ``_contains_only_sql``."""
    if (surface or "").lower() != "github" or kind != "mcp":
        return False
    full = _norm(f"{owner or ''}/{name or ''}")
    return not any(w in full for w in REPO_IS_TOOL_WORDS)


def tier_two(surface: str | None, owner: str | None, name: str | None,
             kind: str | None) -> bool:
    """An agent tool listed after the MCP servers and skills: a framework, or a repo that
    only contains an MCP server. The SQL twin is ``_tier_two_sql``."""
    return kind == "framework" or repo_contains_mcp_only(surface, owner, name, kind)


def _d(v: Any) -> dict:
    return v if isinstance(v, dict) else {}


def tool_kind_of_scan(surface: str | None, name: str | None, data: Any) -> str | None:
    """``tool_kind`` for a full scan result (what a capture stores)."""
    d = _d(data)
    art = _d(d.get("artifact_scan") or d.get("surface_detail"))
    is_mcp = bool(_d(d.get("metadata")).get("is_mcp_server") or art.get("is_mcp_server")
                  or d.get("is_mcp_server"))
    skill = isinstance(_d(d.get("coverage")).get("skill_repo"), dict)
    return tool_kind(surface, name, is_mcp=is_mcp, skill_repo=skill)


def tool_kind_of_snapshot(surface: str | None, name: str | None,
                          snapshot: Any) -> str | None:
    """``tool_kind`` for a stored ``page_snapshot`` (the t52 backfill reads the same)."""
    snap = _d(snapshot)
    return tool_kind(surface, name, is_mcp=snap.get("is_mcp_server") is True,
                     skill_repo=isinstance(snap.get("skill_repo"), dict))


def _name_has(cs: Any, words: tuple[str, ...]) -> Any:
    name = func.replace(func.lower(cs.repo), "_", "-")
    return or_(*[name.like(f"%{w}%") for w in words])


def _framework_sql(cs: Any) -> Any:
    """SQL twin of ``is_framework_name``."""
    t = func.regexp_replace(func.lower(cs.repo), _SEPARATORS, "-", "g")
    wrapped = func.concat("-", t, "-")
    return or_(func.btrim(t, "-").in_(FRAMEWORK_EXACT),
               *[func.strpos(wrapped, f"-{w}-") > 0 for w in FRAMEWORK_WORDS])


def agent_tool_sql(cs: Any) -> Any:
    """SQL: the row is a tier-1 agent tool. Never NULL, so ``NOT`` of it is exact."""
    col = getattr(cs, "tool_kind", None)
    if col is not None:
        return or_(cs.surface.in_(AGENT_SURFACES), col.is_not(None))
    # Code deployed before t52 (the preview script): the same rule over the snapshot.
    snap = cs.page_snapshot
    return func.coalesce(or_(
        cs.surface.in_(AGENT_SURFACES),
        snap["is_mcp_server"].astext == "true",
        and_(cs.surface.in_(MCP_NAME_SURFACES), _name_has(cs, MCP_NAME_WORDS)),
        and_(cs.surface == "github", func.jsonb_typeof(snap["skill_repo"]) == "object"),
        and_(cs.surface.in_(FRAMEWORK_SURFACES), _framework_sql(cs)),
    ), false())


def _contains_only_sql(cs: Any) -> Any:
    """SQL twin of ``repo_contains_mcp_only``. Never NULL, so ``NOT`` of it is exact."""
    col = getattr(cs, "tool_kind", None)
    if col is not None:
        is_mcp = func.coalesce(col == "mcp", false())
    else:  # before t52: kind mcp on a GitHub repo means the scan's flag, not the name
        is_mcp = func.coalesce(and_(
            cs.page_snapshot["is_mcp_server"].astext == "true",
            func.jsonb_typeof(cs.page_snapshot["skill_repo"]).is_distinct_from("object"),
        ), false())
    full = func.replace(func.lower(func.concat(cs.owner, "/", cs.repo)), "_", "-")
    return and_(cs.surface == "github", is_mcp,
                not_(or_(*[full.like(f"%{w}%") for w in REPO_IS_TOOL_WORDS])))


def _framework_kind_sql(cs: Any) -> Any:
    """SQL: the row's kind is ``framework``. Never NULL."""
    col = getattr(cs, "tool_kind", None)
    if col is not None:
        return func.coalesce(col == "framework", false())
    # Before t52: the framework rule, after the mcp and skill rules tool_kind applies first.
    snap = cs.page_snapshot
    return func.coalesce(and_(
        cs.surface.in_(FRAMEWORK_SURFACES), _framework_sql(cs),
        snap["is_mcp_server"].astext.is_distinct_from("true"),
        not_(and_(cs.surface.in_(MCP_NAME_SURFACES), _name_has(cs, MCP_NAME_WORDS))),
        not_(and_(cs.surface == "github", func.coalesce(
            func.jsonb_typeof(snap["skill_repo"]) == "object", false()))),
    ), false())


def _tier_two_sql(cs: Any) -> Any:
    """SQL twin of ``tier_two``. Never NULL, so ``NOT`` of it is exact."""
    return or_(_framework_kind_sql(cs), _contains_only_sql(cs))


def tiers(cs: Any) -> list[tuple[int, list[tuple[str, Any]]]]:
    """(tier, [(surface, condition), ...]) in listing order; the surfaces of a tier take
    turns in this order."""
    agent = agent_tool_sql(cs)
    later = _tier_two_sql(cs)
    return [
        (1, [(s, and_(cs.surface == s, agent, not_(later)))
             for s in ("github", "npm", "pypi", "mcp", "openclaw", "docker")]),
        (2, [(s, and_(cs.surface == s, agent, later)) for s in ("github", "npm", "pypi")]),
        (3, [(s, and_(cs.surface == s, not_(agent))) for s in ("npm", "pypi")]),
        (4, [("github", and_(cs.surface == "github", not_(agent))),
             ("docker", and_(cs.surface == "docker", not_(agent))),
             ("huggingface", cs.surface == "huggingface")]),
        (CRATES_TIER, [("crates", cs.surface == "crates")]),
    ]


def crates_cap(size: int) -> int:
    return max(0, size) * CRATES_PERCENT // 100


def take_turns(lists: list[list[Any]]) -> list[Any]:
    """The first of each list, then the second of each, and so on."""
    out: list[Any] = []
    for i in range(max((len(x) for x in lists), default=0)):
        out.extend(x[i] for x in lists if i < len(x))
    return out


# --- the selection ------------------------------------------------------------------

@dataclass
class Selected:
    path: str
    name: str
    surface: str
    decision: str
    scanned_at: datetime
    lastmod: datetime | None
    kind: str           # tool_kind ("mcp" | "skill" | "framework") or ""
    tier: int           # 0 for a priority page
    adoption: int | None


class SelectionReadError(Exception):
    """A ranking query failed (a DB blip): no list could be built."""


def light_columns(cs: Any) -> tuple:
    """The ranking's columns: enough to order, dedupe and pick rows, never the snapshot."""
    return (cs.id, cs.surface, cs.owner, cs.repo, cs.decision, cs.adoption_count)


async def _full_rows(db: Any, cs: Any, ids: list[Any]) -> dict[Any, Any]:
    from sqlalchemy.orm import undefer
    if not ids:
        return {}
    rows = (await db.execute(select(cs).options(undefer(cs.page_snapshot))
                             .where(cs.id.in_(ids)))).scalars().all()
    return {r.id: r for r in rows}


async def _repo_rows_for(db: Any, cs: Any, coords: list[Any]) -> set[tuple[str, str]]:
    """(owner, repo), lowercased, of the GitHub rows behind these skill coords."""
    if not coords:
        return set()
    rows = (await db.execute(select(cs.owner, cs.repo).where(
        cs.surface == "github",
        func.lower(cs.owner).in_({c.owner.lower() for c in coords}),
        func.lower(cs.repo).in_({c.repo.lower() for c in coords}),
    ))).all()
    return {(o.lower(), r.lower()) for o, r in rows}


async def _confirmed_dnc(db: Any, keys: list[str]) -> dict[str, str | None]:
    """{page_key: reason a person confirmed} for Do not connect reviews still standing."""
    if not keys:
        return {}
    from src.models import DncReview
    try:
        rows = (await db.execute(select(DncReview.page_key, DncReview.reason_at_review).where(
            DncReview.page_key.in_(keys),
            DncReview.verdict == "confirmed",
            DncReview.decision_at_review == "do_not_connect",
        ))).all()
    except Exception:  # noqa: BLE001 - unconfirmed: the page is not listed
        logger.warning("dnc review lookup failed", exc_info=True)
        return {}
    return {k: r for k, r in rows}


def _coord_of(tp: Any, row: Any) -> Any:
    from src.package_names import canonical_package_name
    surface = (row.surface or "github").lower()
    # A PyPI page lives at its PEP 503 URL, also for a row stored under another spelling.
    return tp.Coord(surface, row.owner, canonical_package_name(surface, row.repo))


class _Walk:
    """Gates candidates in order and keeps the pages that pass, one per tool."""

    def __init__(self, db: Any, tp: Any, cs: Any, size: int) -> None:
        self.db, self.tp, self.cs, self.size = db, tp, cs, size
        self.out: list[Selected] = []
        self.seen: set[str] = set()
        self.repo_names: set[tuple[str, str]] = set()
        self.budget = gate_budget(size)
        self.gated = 0

    @property
    def full(self) -> bool:
        """The list is full, or the build has gated as many candidates as it may."""
        return len(self.out) >= self.size or self.gated >= self.budget

    async def run(self, rows: list[Any], tier: int, cap: int) -> None:
        tp, cs = self.tp, self.cs
        # A skill row whose repo also has a row: the repo page leads.
        self.repo_names |= {(r.owner.lower(), r.repo.lower()) for r in rows
                            if r.surface == "github"}
        candidates: list[tuple[Any, Any]] = []
        for r in rows:
            coord = _coord_of(tp, r)
            if coord.surface == "openclaw" and \
                    (coord.owner.lower(), coord.repo.lower()) in self.repo_names:
                continue
            k = coord.page_key
            if k in self.seen:
                continue
            self.seen.add(k)
            candidates.append((r, coord))
        taken = 0
        for i in range(0, len(candidates), CHUNK):
            if self.full or taken >= cap:
                return
            chunk = candidates[i:i + CHUNK]
            full = await _full_rows(self.db, cs, [r.id for r, _ in chunk
                                                  if not isinstance(r, cs)])
            skill_repos = await _repo_rows_for(self.db, cs, [c for _, c in chunk
                                                             if c.surface == "openclaw"])
            confirmed = await _confirmed_dnc(self.db, [
                c.page_key for r, c in chunk if (r.decision or "") == "do_not_connect"])
            for r, coord in chunk:
                if self.full or taken >= cap:
                    return
                row = r if isinstance(r, cs) else full.get(r.id)
                if row is None:
                    continue  # deleted since the ranking read
                if coord.surface == "openclaw" and \
                        (coord.owner.lower(), coord.repo.lower()) in skill_repos:
                    continue  # its repo page leads (and this page carries noindex)
                self.gated += 1
                picked = await self._page(row, coord, tier, confirmed)
                if picked is not None:
                    self.out.append(picked)
                    taken += 1

    async def _page(self, row: Any, coord: Any, tier: int,
                    confirmed: dict[str, str | None]) -> Selected | None:
        tp = self.tp
        page = await tp._page_from_row(row, coord)
        if coord.surface == "github":
            # The sitemap lists the answer the page leads with (option A).
            await tp._apply_skill_collection(
                page, tp.Coord("openclaw", page.coord.owner, page.coord.repo))
        if tp.gate(page):
            return None
        if page.answer and page.answer.decision == "do_not_connect":
            k = coord.page_key
            if k not in confirmed or (confirmed[k] or "") != (page.answer.reason or ""):
                return None
        scanned = tp._aware(page.scanned_at) or tp.min_scanned_at()
        lastmod_of = getattr(tp, "_lastmod", None)
        lastmod = lastmod_of(getattr(row, "answer_changed_at", None), scanned) \
            if lastmod_of is not None else None
        # The stored kind, confirmed on the full row: a newer cached scan that reads it as
        # an MCP server counts too.
        kinds = (getattr(row, "tool_kind", None),
                 tool_kind_of_snapshot(page.coord.surface, page.coord.repo, page.snapshot))
        kind = "mcp" if "mcp" in kinds else next((k for k in kinds if k), "")
        return Selected(page.coord.path, page.coord.short, page.coord.surface,
                        page.answer.decision if page.answer else "", scanned, lastmod,
                        kind, tier, getattr(row, "adoption_count", None))


async def select_pages(db: Any, size: int | None) -> list[Selected]:
    """The pages the sitemap lists, at most ``size``: the priority pages, then tier by
    tier (see the module docstring). Raises ``SelectionReadError`` when a ranking query
    fails."""
    from src.api import tool_pages_router as tp
    from src.models import CommunityScan

    cs = CommunityScan
    size = max(0, int(size or 0))
    if size == 0:
        return []
    walk = _Walk(db, tp, cs, size)

    seeds: list[Any] = []
    for p in tp.PRIORITY_PAGES:
        coord = tp._coord_for_path(p)
        if coord is not None:
            r = await tp._community_row(db, coord)
            if r is not None and r.trust_score is not None:
                seeds.append(r)
    priority = {p.lower(): i for i, p in enumerate(tp.PRIORITY_PAGES)}
    seeds.sort(key=lambda r: priority.get(_coord_of(tp, r).path.lower(), 99))
    await walk.run(seeds, 0, size)

    base = (cs.trust_score.is_not(None), cs.last_scanned_at >= tp.min_scanned_at())
    limit = max(size * READ_FACTOR, 100)
    for tier, buckets in tiers(cs):
        if walk.full:
            break
        crates = tier == CRATES_TIER
        cap = crates_cap(size) if crates else size
        if cap <= 0:
            continue
        lists: list[list[Any]] = []
        for _surface, cond in buckets:
            try:
                rows = (await db.execute(
                    select(*light_columns(cs)).where(*base, cond)
                    .order_by(cs.adoption_count.desc().nulls_last(),
                              cs.last_scanned_at.desc())
                    .limit(min(limit, max(cap * READ_FACTOR, 100)) if crates else limit)
                )).all()
            except Exception:  # noqa: BLE001
                logger.warning("tool page index read failed (tier %d)", tier, exc_info=True)
                raise SelectionReadError from None
            lists.append(list(rows))
        await walk.run(take_turns(lists), tier, cap)
    return walk.out[:size]
'''


def load_selection() -> types.ModuleType:
    """The carried copy of src/tool_sitemap_selection.py, as its own module."""
    mod = types.ModuleType("tool_sitemap_selection_preview")
    mod.__file__ = "<tool_sitemap_preview: src/tool_sitemap_selection.py>"
    sys.modules[mod.__name__] = mod  # dataclasses look the module up by name
    exec(compile(_SELECTION_SOURCE, mod.__file__, "exec"), mod.__dict__)  # noqa: S102
    return mod


async def preview(db: Any, n: int = 50, size: int = 150) -> list[Any]:
    sel = load_selection()
    from src.models import CommunityScan

    column = "the tool_kind column (t52)" if hasattr(CommunityScan, "tool_kind") \
        else "the snapshot and name (no t52 column here; the same rule its backfill writes)"
    picked = await sel.select_pages(db, max(n, size))
    print(f"Tool sitemap preview: selection version {sel.SELECTION_VERSION}, kind read "
          f"from {column}. {len(picked)} pages pass the gate at size {max(n, size)}.")
    print()
    print(f"{'#':>4}  {'tier':<4}  {'surface':<11}  {'kind':<9}  {'adoption':>12}  path")
    for i, p in enumerate(picked[:n], 1):
        adoption = "" if p.adoption is None else f"{p.adoption:,}"
        print(f"{i:>4}  {p.tier:<4}  {p.surface:<11}  {p.kind or '-':<9}  {adoption:>12}  "
              f"{p.path}")
    first = picked[:size]
    print()
    print(f"First {len(first)} by tier:")
    tiers = Counter(p.tier for p in first)
    for t, name in sel.TIER_NAMES.items():
        print(f"  tier {t} ({name}): {tiers.get(t, 0)}")
    print(f"First {len(first)} by surface and kind:")
    for (surface, kind), c in Counter((p.surface, p.kind or "-") for p in first).most_common():
        print(f"  {surface:<11} {kind:<9} {c}")
    return picked


async def _main(n: int, size: int) -> None:
    try:
        from src.observability import setup_logging
        setup_logging()
    except Exception:  # noqa: BLE001 - logging is optional here
        pass
    from src.database import async_session

    async with async_session() as db:
        try:
            await preview(db, n, size)
        finally:
            await db.rollback()


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if a.strip()]
    asyncio.run(_main(int(args[0]) if args else 50, int(args[1]) if len(args) > 1 else 150))
