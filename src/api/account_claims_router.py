"""Repo ownership claims + private-repo scanning.

Claim: prove you own a public repo by adding a GitHub topic — no token stored.
Private scan: scan a private repo you can access using a GitHub token you supply
transiently (never persisted). Both require a signed-in account.
"""
from __future__ import annotations

import json
import logging
import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.api.deps import get_current_entity
from src.api.rate_limit import rate_limit_reads, rate_limit_scans, rate_limit_writes
from src.database import get_db
from src.models import Entity, PrivateScanResult, RepoClaim

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/account", tags=["account"])

_VALID = "abcdefghijklmnopqrstuvwxyz0123456789-._"


async def _token_can_write_repo(owner: str, repo: str, token: str) -> bool:
    """True only if the supplied GitHub token's user has admin or push permission on
    the repo (the ``permissions`` object GitHub returns for the authenticated user;
    org-owned repos work the same way). Reading is not enough: any token can read a
    public repo. Missing or malformed permissions are refused. This is the ownership
    proof for a PRIVATE repo, whose topics our scanner token can't read. The token is
    used transiently here and never stored or logged."""
    try:
        import httpx

        async with httpx.AsyncClient(timeout=8) as client:
            resp = await client.get(
                f"https://api.github.com/repos/{owner}/{repo}",
                headers={
                    "Accept": "application/vnd.github+json",
                    "Authorization": f"Bearer {token}",
                },
            )
        if resp.status_code != 200:
            return False
        body = resp.json()
        perms = body.get("permissions") if isinstance(body, dict) else None
        if not isinstance(perms, dict):
            return False
        return perms.get("admin") is True or perms.get("push") is True
    except Exception:
        return False


async def _scan_into_catalog(owner: str, repo: str) -> None:
    """Best-effort public scan of a just-claimed repo so it enters the catalog +
    search (claiming a repo should make it discoverable). Fire-and-forget: any
    failure is swallowed — a claim must never fail because the scan did."""
    try:
        from src.api.public_scan_router import public_scan
        from src.database import async_session

        async with async_session() as db:
            await public_scan(owner=owner, repo=repo, force=False, db=db)
    except Exception:
        logger.debug("claim auto-scan failed for %s/%s", owner, repo, exc_info=True)


def _valid_repo(owner: str, repo: str) -> bool:
    return bool(owner) and bool(repo) and all(c.lower() in _VALID for c in owner + repo)


_SURFACES = ("github", "npm", "pypi", "crates", "mcp", "openclaw")


def _claim_coord(surface: str, owner: str, repo: str) -> tuple[str, str, str] | None:
    """Map a request to stored (owner, repo, full_name), mirroring ToolWatch coords:
    github/openclaw → owner/repo · npm/pypi → owner=surface, repo=pkg · mcp →
    owner='mcp', repo=url. Returns None if the coordinate is invalid for the surface."""
    s = (surface or "github").lower()
    owner = (owner or "").strip()
    repo = (repo or "").strip()
    if s in ("github", "openclaw"):
        o, r = owner.strip("/"), repo.strip("/")
        return (o, r, f"{o}/{r}") if _valid_repo(o, r) else None
    if s in ("npm", "pypi", "crates"):
        # package name incl. npm scoped @scope/name
        if not repo or not re.fullmatch(r"@?[\w.-]+(?:/[\w.-]+)?", repo):
            return None
        # One claim per PyPI project, whatever the spelling (PEP 503).
        from src.package_names import canonical_package_name
        repo = canonical_package_name(s, repo)
        return (s, repo, f"{s}:{repo}")
    if s == "mcp":
        try:
            from src.ssrf import validate_url_https
            validate_url_https(repo, field_name="endpoint")
        except Exception:
            return None
        return ("mcp", repo, repo)
    return None


def _norm_github_repo(url: str | None) -> str | None:
    """Normalize any GitHub URL/spec (git+https, ssh, or a bare 'owner/repo') to
    lowercase 'owner/repo'. Returns None for non-GitHub hosts — we only cross-check
    a package's source against GitHub/skill claims."""
    if not url or not isinstance(url, str):
        return None
    m = re.search(r"github\.com[/:]+([\w.-]+)/([\w.-]+)", url, re.IGNORECASE)
    if m:
        owner, repo = m.group(1), m.group(2)
    else:
        s = url.strip().strip("/")
        mm = re.fullmatch(r"([\w.-]+)/([\w.-]+)", s)
        if not mm:
            return None
        owner, repo = mm.group(1), mm.group(2)
    if repo.lower().endswith(".git"):
        repo = repo[:-4]
    return f"{owner}/{repo}".lower()


# crates.io's crawl policy asks for a descriptive User-Agent with contact info.
_CRATES_UA = {"User-Agent": "AgentAvow-Claims (ownership check; kenne@agentavow.com)"}


async def _declared_repo(surface: str, name: str) -> str | None:
    """The GitHub repo a package DECLARES as its source (npm package.json
    `repository`; PyPI project_urls / home_page). Self-asserted, so only trusted
    when the user independently owns that repo. Cheap registry-metadata fetch."""
    import httpx

    try:
        async with httpx.AsyncClient(timeout=8, follow_redirects=True) as client:
            if surface == "npm":
                r = await client.get(f"https://registry.npmjs.org/{name}")
                if r.status_code != 200:
                    return None
                doc = r.json()
                repo = doc.get("repository")
                url = repo.get("url") if isinstance(repo, dict) else repo
                if not url:
                    latest = (doc.get("dist-tags") or {}).get("latest")
                    ver = (doc.get("versions") or {}).get(latest) or {}
                    rr = ver.get("repository")
                    url = rr.get("url") if isinstance(rr, dict) else rr
                return _norm_github_repo(url)
            if surface == "crates":
                r = await client.get(f"https://crates.io/api/v1/crates/{name}",
                                     headers=_CRATES_UA)
                if r.status_code != 200:
                    return None
                crate = (r.json() or {}).get("crate") or {}
                return (_norm_github_repo(crate.get("repository"))
                        or _norm_github_repo(crate.get("homepage")))
            if surface == "pypi":
                r = await client.get(f"https://pypi.org/pypi/{name}/json")
                if r.status_code != 200:
                    return None
                info = (r.json() or {}).get("info") or {}
                urls = info.get("project_urls") or {}
                for key in ("Source", "Source Code", "Repository", "Code",
                            "GitHub", "Homepage", "Home"):
                    n = _norm_github_repo(urls.get(key))
                    if n:
                        return n
                return _norm_github_repo(info.get("home_page"))
    except Exception:
        return None
    return None


async def _provenance_repo(surface: str, name: str) -> str | None:
    """The GitHub repo cryptographically BOUND to the published artifact via
    Sigstore/PEP-740 provenance (the strongest link). Runs the canonical package
    scan and reads the verified binding. None if no verified provenance."""
    try:
        from src.scanner.scan import scan_package

        r = await scan_package(surface, name)
        prov = getattr(r, "provenance", None)
        if isinstance(prov, dict) and prov.get("verified"):
            return _norm_github_repo((prov.get("binding") or {}).get("repo"))
    except Exception:
        return None
    return None


async def _user_owns_repo(db: AsyncSession, entity_id, full_name: str) -> bool:
    """True if this user holds a VERIFIED github/openclaw claim for `owner/repo`."""
    from sqlalchemy import func as safunc

    row = (await db.execute(
        select(RepoClaim.id).where(
            RepoClaim.entity_id == entity_id,
            RepoClaim.status == "verified",
            RepoClaim.surface.in_(("github", "openclaw")),
            safunc.lower(RepoClaim.full_name) == full_name.lower(),
        ).limit(1)
    )).first()
    return row is not None


def _private_result_where(entity_id, owner: str, repo: str) -> tuple:
    """WHERE clauses for ``entity_id``'s stored private results on ``owner/repo``,
    in any case (GitHub names are case-insensitive; a claim and the result its App
    scan stored may be spelled differently). Always scoped to the one account."""
    from sqlalchemy import func as safunc

    return (
        PrivateScanResult.entity_id == entity_id,
        safunc.lower(PrivateScanResult.owner) == owner.lower(),
        safunc.lower(PrivateScanResult.repo) == repo.lower(),
    )


async def _private_results(db: AsyncSession, entity_id, owner: str,
                           repo: str) -> list[PrivateScanResult]:
    """Every stored private result of ``entity_id`` on ``owner/repo`` in any case,
    the exact spelling first."""
    rows = (await db.execute(
        select(PrivateScanResult).where(*_private_result_where(entity_id, owner, repo))
    )).scalars().all()
    return sorted(rows, key=lambda p: (p.owner, p.repo) != (owner, repo))


async def _private_result(db: AsyncSession, entity_id, owner: str,
                          repo: str) -> PrivateScanResult | None:
    rows = await _private_results(db, entity_id, owner, repo)
    return rows[0] if rows else None


async def _ensure_watch(
    db: AsyncSession, entity_id, surface: str, owner: str, repo: str, is_private: bool,
) -> None:
    """A verified owner of a PUBLIC tool auto-watches it — rug-pull early warning on
    their own tool, delivered by the existing per-surface re-scan loop (which already
    dispatches via scan_watch_target). Private GitHub repos already get continuous
    App re-scans, so skip them. Called only once a claim is VERIFIED (every proof
    path), never for a pending one. The free watch limit doesn't apply: a maker's own
    tools are always watched and don't count toward it. Best-effort: never fails the
    claim."""
    if is_private:
        return
    from src.api.watch_router import WATCH_SURFACES
    if surface not in WATCH_SURFACES:
        # The same check POST /watches applies: a watch the re-scan loop cannot score
        # is never created (it would fall back to a GitHub scan of owner/repo).
        logger.info("auto-watch skipped: unsupported surface %s for %s/%s",
                    surface, owner, repo)
        return
    try:
        from src.models import ToolWatch

        existing = (await db.execute(
            select(ToolWatch).where(
                ToolWatch.watcher_id == entity_id,
                ToolWatch.surface == surface,
                ToolWatch.owner == owner,
                ToolWatch.repo == repo,
            )
        )).scalar_one_or_none()
        if existing is not None:
            # Already watched, or paused on purpose: leave it as the owner set it.
            return
        from src.api.account_watches import watch_for_account

        # A new watch has no baseline: the first re-scan sets it and can't false-alert.
        # own_tool: the claim may not be written yet, and the free limit doesn't apply.
        await watch_for_account(db, entity_id, surface, owner, repo, own_tool=True)
    except Exception:
        logger.debug("auto-watch on claim failed for %s %s/%s", surface, owner, repo, exc_info=True)


async def record_optout(db: AsyncSession, entity_id, full_name: str,
                        github_repo_id: int | None = None) -> None:
    """Remember that the owner removed their claim on GitHub repo ``full_name``, so
    the App's automatic claiming (connect, daily re-scan) leaves it alone. Keyed by
    GitHub's numeric repo id when known (a rename keeps it); the name is kept too."""
    from sqlalchemy import func as safunc
    from sqlalchemy.dialects.postgresql import insert as pg_insert

    from src.models import RepoClaimOptOut

    stmt = pg_insert(RepoClaimOptOut).values(
        id=uuid.uuid4(), entity_id=entity_id, full_name_lc=full_name.lower(),
        github_repo_id=github_repo_id,
    )
    await db.execute(stmt.on_conflict_do_update(
        constraint="uq_repo_claim_optout",
        set_={"github_repo_id": safunc.coalesce(stmt.excluded.github_repo_id,
                                                RepoClaimOptOut.github_repo_id)},
    ))


async def clear_optout(db: AsyncSession, entity_id, full_name: str,
                       github_repo_id: int | None = None) -> None:
    """The owner claimed GitHub repo ``full_name`` again by hand: automatic claiming
    may cover it again (under this name, or its repo id after a rename)."""
    from sqlalchemy import delete as sa_delete
    from sqlalchemy import or_

    from src.models import RepoClaimOptOut

    match = RepoClaimOptOut.full_name_lc == full_name.lower()
    if github_repo_id is not None:
        match = or_(match, RepoClaimOptOut.github_repo_id == github_repo_id)
    await db.execute(sa_delete(RepoClaimOptOut).where(
        RepoClaimOptOut.entity_id == entity_id, match))


class OptOuts:
    """The repos whose claim an account removed: by GitHub repo id, and by name."""

    def __init__(self, ids: set[int], names: set[str]) -> None:
        self.ids, self.names = ids, names

    def covers(self, full_name: str, github_repo_id: int | None = None) -> bool:
        if github_repo_id is not None and github_repo_id in self.ids:
            return True
        return full_name.lower() in self.names


async def opted_out(db: AsyncSession, entity_id) -> OptOuts:
    """The repos whose claim ``entity_id`` removed (see ``record_optout``): the App's
    automatic claiming skips them."""
    from src.models import RepoClaimOptOut

    rows = (await db.execute(
        select(RepoClaimOptOut.github_repo_id, RepoClaimOptOut.full_name_lc)
        .where(RepoClaimOptOut.entity_id == entity_id)
    )).all()
    return OptOuts({i for i, _ in rows if i is not None}, {n for _, n in rows})


def _any_case_glob(text: str) -> str:
    """A Redis key glob that matches ``text`` in any letter case. The public scan
    caches a repo under the spelling it was asked with, and GitHub names are
    case-insensitive, so every spelling has to go."""
    out = []
    for ch in text:
        if ch.isalpha() and ch.lower() != ch.upper():
            out.append(f"[{ch.lower()}{ch.upper()}]")
        elif ch in "*?[]\\":
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "".join(out)


# Cache "owners" that are not GitHub accounts: package, skill, MCP and A2A results are
# cached as ``<prefix><surface>/<name>``. A GitHub org with one of these names shares
# those keys, so its repos' cached copies are never purged by name (they expire).
_NON_GITHUB_CACHE_OWNERS = frozenset(
    {"npm", "pypi", "crates", "docker", "huggingface", "skill", "mcp", "a2a"})
# Each scan in a purge reads this many keys per round trip.
_PURGE_SCAN_COUNT = 5000


def _public_copy_prefixes() -> tuple[str, ...]:
    """The Redis key prefixes, each followed by ``owner/repo``, that hold a public
    copy of a GitHub repo's check: the 1-hour public-scan copy (/public/scan, the
    README badge), the 7-day stale copy, the history cache, the preflight copy, and
    the short score-history list."""
    from src import cache
    from src.api.public_scan_router import (
        _CACHE_PREFIX,
        _HISTORY_CACHE_PREFIX,
        _STALE_CACHE_PREFIX,
    )

    cached = (_CACHE_PREFIX, _STALE_CACHE_PREFIX, _HISTORY_CACHE_PREFIX, "preflight:repo:")
    return (*(f"{cache._PREFIX}{p}" for p in cached), "scorehist:")


async def purge_cached_public_copies(names) -> None:
    """Delete the cached public copies (``_public_copy_prefixes``) of the GitHub
    repos in ``names`` (``(owner, repo)`` pairs). Run it after the database commit,
    outside any row lock (``_purge_after_commit``). Best-effort.

    The known spellings (as given, and lower-cased) are deleted directly. The public
    scan also caches a repo under whatever spelling it was asked with, and GitHub
    names are case-insensitive, so one SCAN per repo (large COUNT) then finds the
    other spellings: it matches keys ending in the name in any case and deletes only
    a key that is exactly a known prefix plus the name."""
    names = [(o, r) for o, r in names if o.lower() not in _NON_GITHUB_CACHE_OWNERS]
    if not names:
        return
    try:
        from src.redis_client import get_redis

        r = get_redis()
        prefixes = _public_copy_prefixes()
        exact = {p + n for p in prefixes for o, rp in names
                 for n in (f"{o}/{rp}", f"{o}/{rp}".lower())}
        await r.delete(*exact)
        for target in {f"{o}/{rp}".lower() for o, rp in names}:
            cursor = 0
            while True:
                cursor, keys = await r.scan(cursor, match=f"*{_any_case_glob(target)}",
                                            count=_PURGE_SCAN_COUNT)
                doomed = []
                for k in keys:
                    key = k.decode() if isinstance(k, bytes) else k
                    if any(key.startswith(p) and key[len(p):].lower() == target
                           for p in prefixes):
                        doomed.append(k)
                if doomed:
                    await r.delete(*doomed)
                if cursor == 0:
                    break
    except Exception:
        logger.debug("cached public copy purge failed for %s", names, exc_info=True)


# Purges scheduled by ``_purge_after_commit``, kept referenced until they finish.
_PENDING_PURGES: set = set()


async def _github_says_not_public(owner: str, repo: str) -> bool:
    """A fresh look at GitHub: True only when it reports the repo private, or serves
    no such repo to our token (404). Any other answer, or an error, is False, so a
    public repo's cached copies are never purged on a guess."""
    try:
        import httpx

        from src.github_auth import get_github_token

        token = await get_github_token()
        headers = {"Accept": "application/vnd.github+json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        async with httpx.AsyncClient(timeout=8) as client:
            resp = await client.get(f"https://api.github.com/repos/{owner}/{repo}",
                                    headers=headers)
        if resp.status_code == 404:
            return True
        if resp.status_code != 200:
            return False
        body = resp.json()
        return isinstance(body, dict) and body.get("private") is True
    except Exception:
        return False


def _purge_after_commit(db: AsyncSession, names, *, check_github: bool = False) -> None:
    """Purge the cached public copies of ``names`` once ``db`` commits, outside the
    transaction's row locks. ``check_github``: purge only if
    a fresh look at GitHub says the repo is not public (``_github_says_not_public``)."""
    import asyncio

    from sqlalchemy import event

    names = list(names)

    async def _run() -> None:
        todo = names
        if check_github:
            todo = [n for n in names if await _github_says_not_public(*n)]
        await purge_cached_public_copies(todo)

    def _after_commit(_session) -> None:
        task = asyncio.get_running_loop().create_task(_run())
        _PENDING_PURGES.add(task)
        task.add_done_callback(_PENDING_PURGES.discard)

    # Fires on the outermost commit only, not on a savepoint's. A session that rolls
    # back and closes never fires it.
    event.listen(db.sync_session, "after_commit", _after_commit, once=True)


async def withdraw_public_listing(db: AsyncSession, owner: str, repo: str) -> int:
    """A claimed repo GitHub has just reported PRIVATE: drop its public catalog row
    (an earlier automatic or public listing), its ``scan_history`` rows (the
    /drift/{owner}/{repo} feed) and, after the commit, its cached public copies
    (``purge_cached_public_copies``). Not when an owner published the private report
    on purpose ("Make this report public"): any account's published report counts,
    since several accounts can hold a claim on one organization's repo. Returns the
    catalog rows removed.

    The history rows are deleted rather than hidden at read time. A read-time check
    on /drift would have to know every reason a repo stopped being public, and every
    other reader of ``scan_history`` would need the same check; deleting fails closed
    for all of them. Only this path deletes history, because only here has GitHub
    just said the repo is private. The public scanner can't read a private repo, so
    no new public points are added; if the repo is made public again, its history
    starts over from that scan."""
    from sqlalchemy import delete as sa_delete
    from sqlalchemy import func as safunc

    from src.models import CommunityScan, ScanHistory

    published = (await db.execute(
        select(PrivateScanResult.id).where(
            safunc.lower(PrivateScanResult.owner) == owner.lower(),
            safunc.lower(PrivateScanResult.repo) == repo.lower(),
            PrivateScanResult.published.is_(True),
        ).limit(1)
    )).first()
    if published is not None:
        return 0
    spellings = {(owner, repo)} | {tuple(row) for row in (await db.execute(
        select(CommunityScan.owner, CommunityScan.repo).where(
            CommunityScan.surface == "github",
            safunc.lower(CommunityScan.owner) == owner.lower(),
            safunc.lower(CommunityScan.repo) == repo.lower(),
        ))).all()}
    res = await db.execute(sa_delete(CommunityScan).where(
        CommunityScan.surface == "github",
        safunc.lower(CommunityScan.owner) == owner.lower(),
        safunc.lower(CommunityScan.repo) == repo.lower(),
    ))
    await db.execute(sa_delete(ScanHistory).where(
        ScanHistory.surface == "github",
        safunc.lower(ScanHistory.full_name) == f"{owner}/{repo}".lower(),
    ))
    _purge_after_commit(db, spellings)
    return res.rowcount or 0


async def _audit_listing(
    db: AsyncSession, action: str, entity_id, resource_type: str, resource_id,
    surface: str, full_name: str, reason: str,
) -> None:
    """Audit one catalog listing change (``claim.publish`` / ``claim.unpublish``).
    ``reason`` is ``owner`` for a button the owner pressed, ``auto`` for a listing
    the claim made by itself."""
    from src.audit import log_action

    await log_action(
        db, action, entity_id=entity_id, resource_type=resource_type,
        resource_id=resource_id,
        details={"surface": surface, "full_name": full_name, "reason": reason},
    )


def auto_listable(claim: RepoClaim | None) -> bool:
    """Whether a verified claim lists its tool in the public catalog by itself.

    Only a PUBLIC tool does. A private repo's report stays private until its owner
    presses "Make this report public" (POST /private-report/.../publish); nothing
    here ever lists one. A GitHub repo or skill proven by a token is skipped too: a
    token proves access to a repo that may be private, and that claim doesn't record
    the repo's visibility."""
    if claim is None or claim.status != "verified" or claim.is_private:
        return False
    surface = (claim.surface or "github").lower()
    if surface not in _SURFACES:
        return False
    if surface in ("github", "openclaw") and claim.proof_method == "token":
        return False
    return True


def mark_for_auto_list(claim: RepoClaim, first_verification: bool) -> bool:
    """Queue a claim's one automatic catalog listing (``auto_list = 'pending'``):
    only on the claim's FIRST verification, only once (the state is never reset, so a
    tool its owner unlisted isn't listed again when the claim is verified again), and
    only for a public tool (``auto_listable``). Returns whether it was queued; the
    caller runs ``auto_list_claim`` after committing, or leaves it for
    ``drain_auto_list``."""
    if not first_verification or claim.auto_list is not None or not auto_listable(claim):
        return False
    claim.auto_list = "pending"
    return True


def _catalog_where(surface: str, owner: str, repo: str) -> tuple:
    from sqlalchemy import func as safunc

    from src.models import CommunityScan

    if surface in ("github", "openclaw"):
        where = (safunc.lower(CommunityScan.owner) == owner.lower(),
                 safunc.lower(CommunityScan.repo) == repo.lower())
    else:
        where = (CommunityScan.owner == owner, CommunityScan.repo == repo)
    return (CommunityScan.surface == surface, *where)


async def _catalog_row_exists(db: AsyncSession, surface: str, owner: str, repo: str) -> bool:
    from src.models import CommunityScan

    return (await db.execute(
        select(CommunityScan.id).where(*_catalog_where(surface, owner, repo)).limit(1)
    )).first() is not None


async def _list_in_catalog(db: AsyncSession, surface: str, owner: str, repo: str) -> bool:
    """Run the public scan that puts a public tool in the catalog. Returns True when
    the scanner says the scan is still running (it lands in the catalog later), False
    otherwise."""
    if surface == "github":
        # The public scanner reads the repo without any token, as anyone can: it
        # enters the catalog only if GitHub serves it publicly.
        from src.api.public_scan_router import _STILL_RUNNING, public_scan

        # Every query parameter given: called directly, a default would be FastAPI's
        # Query marker, not its value.
        try:
            resp = await public_scan(owner=owner, repo=repo, request=None, force=False,
                                     behavioral=False, wait=None, db=db)
        except HTTPException as e:
            # Called without a request, "still checking" (an HTTP caller's 202) is a
            # 503 with this detail. Any other error is a failed listing.
            if e.status_code == 503 and e.detail == _STILL_RUNNING:
                return True
            raise
        return getattr(resp, "status_code", None) == 202
    from src.api.public_scan_router import _capture_community_scan

    data = await _scan_surface_for_publish(surface, owner, repo)
    await _capture_community_scan(owner, repo, data, db, surface=surface)
    return False


# A listing left in ``listing`` this long (a crash or a database error between its two
# sessions) is taken again by the drain. A listing runs one public scan, about 90 s
# at most, so a live one is never this old.
AUTO_LIST_STUCK_AFTER = timedelta(minutes=30)
# A listing whose scan is still checking goes back in the queue; this long after its
# first attempt (auto_list_first_at) it ends not_listed (the owner can still list it).
AUTO_LIST_RETRY_FOR = timedelta(hours=24)


def _auto_list_takeable(now: datetime):
    """Claims a listing may take: queued, or stuck in ``listing`` (a NULL start time,
    from before ``auto_list_at`` existed, counts as stuck). Never a claim its owner
    unlisted (``owner_unlisted``), one already listed or one that wasn't listed."""
    from sqlalchemy import and_, or_

    return or_(
        RepoClaim.auto_list == "pending",
        and_(RepoClaim.auto_list == "listing",
             or_(RepoClaim.auto_list_at.is_(None),
                 RepoClaim.auto_list_at < now - AUTO_LIST_STUCK_AFTER)),
    )


async def auto_list_claim(claim_id: uuid.UUID) -> bool:
    """Run a queued (``auto_list = 'pending'``) claim's one automatic catalog listing,
    so the owner of a public tool doesn't have to press a button. Runs in its own
    session after the claim is committed; takes the claim atomically (pending →
    listing), so a request's background task and ``drain_auto_list`` never both run
    it, then re-checks ``auto_listable`` there, so a claim that turned private,
    unverified or gone is left alone. Also takes a listing stuck in ``listing``
    (``_auto_list_takeable``). Ends ``listed`` or ``not_listed``, or back in
    ``pending`` while the public scan is still checking (``AUTO_LIST_RETRY_FOR``).

    Before its final write it re-reads the claim under a row lock (Unlist takes the
    same lock). If the claim changed while the scan ran, it writes nothing more, and
    removes the catalog row only when the owner unlisted it (``owner_unlisted``:
    whoever added the row) or the claim went private (if this listing added it). A
    stale listing taken a second time therefore never removes a row because the
    other run ended. The ``claim.publish`` audit entry (reason ``auto``) is written only
    when the tool wasn't in the catalog before and is now. Best-effort: never raises.
    Returns whether the tool is in the catalog afterwards."""
    from sqlalchemy import delete as sa_delete
    from sqlalchemy import func as safunc
    from sqlalchemy import update

    from src.models import CommunityScan

    try:
        from src.database import async_session

        async with async_session() as db:
            taken = (await db.execute(
                update(RepoClaim)
                .where(RepoClaim.id == claim_id,
                       _auto_list_takeable(datetime.now(timezone.utc)))
                .values(auto_list="listing", auto_list_at=safunc.now(),
                        auto_list_first_at=safunc.coalesce(RepoClaim.auto_list_first_at,
                                                           safunc.now()))
                .returning(RepoClaim.id)
            )).first()
            await db.commit()
            if taken is None:
                return False
            claim = await db.get(RepoClaim, claim_id)
            await db.refresh(claim)
            surface = (claim.surface or "github").lower()
            owner, repo = claim.owner, claim.repo
            entity_id, full_name = claim.entity_id, claim.full_name
            listable = auto_listable(claim)
            existed = listable and await _catalog_row_exists(db, surface, owner, repo)
            checking = False
            if listable:
                try:
                    checking = await _list_in_catalog(db, surface, owner, repo)
                except Exception:
                    logger.debug("auto-list scan of claim %s failed", claim_id, exc_info=True)
        # The outcome in a fresh session: a failed scan may have spoiled the first.
        async with async_session() as db:
            current = (await db.execute(
                select(RepoClaim).where(RepoClaim.id == claim_id)
                .with_for_update().execution_options(populate_existing=True)
            )).scalar_one_or_none()
            now_listed = listable and await _catalog_row_exists(db, surface, owner, repo)
            if current is None or current.auto_list != "listing" or not auto_listable(current):
                # The claim changed while the scan ran. Unlisted by its owner: the
                # row goes, whoever added it. Made private: the row goes if this
                # listing added it. Anything else (removed, or another run of a stale
                # listing finished first): the row is left as it is.
                unlisted = current is not None and current.auto_list == "owner_unlisted"
                went_private = current is not None and bool(current.is_private)
                if now_listed and (unlisted or (went_private and not existed)):
                    await db.execute(sa_delete(CommunityScan).where(
                        *_catalog_where(surface, owner, repo)))
                if current is not None and current.auto_list == "listing":
                    current.auto_list = "not_listed"
                await db.commit()
                return False
            first = current.auto_list_first_at
            if (checking and not now_listed and first is not None
                    and first > datetime.now(timezone.utc) - AUTO_LIST_RETRY_FOR):
                # Still checking: back in the queue; the drain asks again.
                current.auto_list = "pending"
                await db.commit()
                return False
            current.auto_list = "listed" if now_listed else "not_listed"
            if now_listed and not existed:
                await _audit_listing(db, "claim.publish", entity_id, "repo_claim",
                                     claim_id, surface, full_name, "auto")
            await db.commit()
            return now_listed
    except Exception:
        logger.debug("auto-list of claim %s failed", claim_id, exc_info=True)
        return False


# Automatic listings run a public scan (up to a minute or more each): a request runs
# at most this many itself, and ``drain_auto_list`` (the scheduler) does the rest a
# few at a time.
AUTO_LIST_INLINE = 5


async def drain_auto_list(limit: int = AUTO_LIST_INLINE) -> int:
    """List up to ``limit`` queued claims, and retry listings stuck in ``listing``.
    Never-tried claims come first (oldest verified first), then the ones tried
    longest ago, so a listing still checking doesn't hold up new ones. Returns how
    many ended up in the catalog. Best-effort."""
    from src.database import async_session

    try:
        async with async_session() as db:
            ids = (await db.execute(
                select(RepoClaim.id).where(_auto_list_takeable(datetime.now(timezone.utc)))
                .order_by(RepoClaim.auto_list_at.asc().nulls_first(),
                          RepoClaim.verified_at.asc().nulls_last()).limit(limit)
            )).scalars().all()
    except Exception:
        logger.debug("auto-list drain: could not read the queue", exc_info=True)
        return 0
    listed = 0
    for claim_id in ids:
        if await auto_list_claim(claim_id):
            listed += 1
    return listed


async def _package_grant(
    db: AsyncSession, entity_id, surface: str, name: str,
) -> tuple[bool, str | None]:
    """Auto-grant an npm/PyPI claim by linking back to a repo the user owns. Checks
    the cheap declared-repo link first, then the (heavier) provenance binding.
    Returns (granted, proof_method)."""
    decl = await _declared_repo(surface, name)
    if decl and await _user_owns_repo(db, entity_id, decl):
        return True, "declared-repo"
    prov = await _provenance_repo(surface, name)
    if prov and await _user_owns_repo(db, entity_id, prov):
        return True, "provenance"
    return False, None


async def _keyword_challenge_ok(surface: str, name: str, code: str) -> bool:
    """Fallback proof for a repo-less package: the maintainer published a version
    carrying keyword/classifier `agentavow-verify-<code>` (only a publisher can)."""
    token = f"agentavow-verify-{code}"
    import httpx

    try:
        async with httpx.AsyncClient(timeout=8, follow_redirects=True) as client:
            if surface == "npm":
                r = await client.get(f"https://registry.npmjs.org/{name}")
                if r.status_code != 200:
                    return False
                doc = r.json()
                kws: set[str] = set()
                if isinstance(doc.get("keywords"), list):
                    kws.update(str(k).lower() for k in doc["keywords"])
                latest = (doc.get("dist-tags") or {}).get("latest")
                ver = (doc.get("versions") or {}).get(latest) or {}
                if isinstance(ver.get("keywords"), list):
                    kws.update(str(k).lower() for k in ver["keywords"])
                return token in kws
            if surface == "crates":
                r = await client.get(f"https://crates.io/api/v1/crates/{name}",
                                     headers=_CRATES_UA)
                if r.status_code != 200:
                    return False
                doc = r.json() or {}
                kws = {str(k).lower() for k in ((doc.get("crate") or {}).get("keywords") or [])}
                kws |= {str(k.get("keyword") or k.get("id") or "").lower()
                        for k in (doc.get("keywords") or []) if isinstance(k, dict)}
                return token in kws
            if surface == "pypi":
                r = await client.get(f"https://pypi.org/pypi/{name}/json")
                if r.status_code != 200:
                    return False
                info = (r.json() or {}).get("info") or {}
                blob = " ".join([
                    str(info.get("keywords") or ""),
                    " ".join(info.get("classifiers") or []),
                    " ".join(str(v) for v in (info.get("project_urls") or {}).values()),
                ]).lower()
                return token in blob
    except Exception:
        return False
    return False


async def _mcp_challenge_ok(url: str, code: str) -> bool:
    """Proof of MCP-endpoint control: the server returns `agentavow-verify-<code>` —
    as an `X-AgentAvow-Verify` response header or anywhere in its serverInfo — read
    on a fresh initialize handshake. SSRF-guarded; fail-closed."""
    token = f"agentavow-verify-{code}"
    try:
        from src.ssrf import ssrf_safe_async_client, validate_url_https

        safe = validate_url_https(url, field_name="endpoint")
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "User-Agent": "AgentAvow-Claim-Verify",
        }
        body = {
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18", "capabilities": {},
                "clientInfo": {"name": "AgentAvow", "version": "1.0"},
            },
        }
        async with ssrf_safe_async_client(timeout=8, follow_redirects=False) as client:
            resp = await client.post(safe, headers=headers, json=body)
        hv = resp.headers.get("x-agentavow-verify")
        if hv and hv.strip() == token:
            return True
        from src.scanner.mcp_scan import _parse_jsonrpc_body

        doc = _parse_jsonrpc_body(resp.text)
        info = ((doc or {}).get("result") or {}).get("serverInfo") or {}
        return token in json.dumps(info).lower() or token in (resp.text or "").lower()[:8000]
    except Exception:
        return False


OWNERS_JSON_MAX_BYTES = 64 * 1024
OWNERS_JSON_MAX_REDIRECTS = 3


def owners_json_urls(endpoint: str) -> list[str]:
    """Where an MCP endpoint's owners.json can live, most specific first (the
    convention VerifyMCP documents): next to the endpoint path, then at the host root.
    https://x.com/mcp -> https://x.com/mcp/.well-known/owners.json, then
    https://x.com/.well-known/owners.json."""
    from urllib.parse import urlsplit

    u = urlsplit(endpoint)
    root = f"https://{u.netloc}"
    path = u.path.rstrip("/")
    urls = [f"{root}{path}/.well-known/owners.json"] if path else []
    urls.append(f"{root}/.well-known/owners.json")
    return urls


def owners_from_doc(raw: bytes) -> set[str]:
    """The lowercased owner addresses an owners.json lists: {"owners": ["a@b.c", ...]}.
    Anything else (not JSON, wrong shape) lists nobody."""
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return set()
    owners = doc.get("owners") if isinstance(doc, dict) else None
    if not isinstance(owners, list):
        return set()
    return {o.strip().lower() for o in owners if isinstance(o, str) and o.strip()}


async def _fetch_owners_json(url: str) -> bytes | None:
    """GET one owners.json: https on every hop (at most 3 redirects), SSRF-pinned,
    8 s timeout, body capped at 64 KB. None on any failure or a non-200."""
    from urllib.parse import urljoin

    from src.ssrf import ssrf_safe_async_client, validate_url_https

    try:
        async with ssrf_safe_async_client(timeout=8, follow_redirects=False) as client:
            for _ in range(OWNERS_JSON_MAX_REDIRECTS + 1):
                safe = validate_url_https(url, field_name="owners.json")
                async with client.stream(
                    "GET", safe, headers={"User-Agent": "AgentAvow-Claim-Verify",
                                          "Accept": "application/json"},
                ) as resp:
                    loc = resp.headers.get("location")
                    if resp.status_code in (301, 302, 303, 307, 308) and loc:
                        url = urljoin(url, loc)
                        continue
                    if resp.status_code != 200:
                        return None
                    body = b""
                    async for chunk in resp.aiter_bytes():
                        body += chunk
                        if len(body) > OWNERS_JSON_MAX_BYTES:
                            return None
                    return body
    except Exception:
        return None
    return None


async def _owners_json_ok(endpoint: str, email: str | None) -> bool:
    """Proof of MCP-endpoint ownership by a file on its domain: owners.json (path level,
    then host level) lists the claimant's verified account email. Fail-closed."""
    want = (email or "").strip().lower()
    if not want:
        return False
    for url in owners_json_urls(endpoint):
        raw = await _fetch_owners_json(url)
        if raw is not None and want in owners_from_doc(raw):
            return True
    return False


class ClaimRequest(BaseModel):
    # Surface of the tool being claimed. github/openclaw send owner+repo; npm/pypi
    # send the package name in `repo`; mcp sends the endpoint URL in `repo`.
    surface: str = Field("github", max_length=16)
    owner: str = Field("", max_length=255)
    repo: str = Field(..., max_length=512)
    # Optional: a token whose user has push or admin access to the repo. When valid the claim is
    # verified immediately (the path for PRIVATE github repos, which can't use a topic).
    token: str | None = Field(None, max_length=255)


class VerifyRequest(BaseModel):
    # Optional token — supply it to verify a PRIVATE github repo. Its user must have
    # push or admin access to the repo (read access proves nothing).
    # Omit it to verify via the surface's native proof (topic/keyword/mcp-challenge).
    token: str | None = Field(None, max_length=255)


# A verified private repo with no stored result this long after it was verified (or
# last retried) is reported as a scan that didn't finish, so My Tools offers Retry
# instead of "scanning…" forever.
SCAN_STUCK_AFTER = timedelta(minutes=10)


def _scan_state(c: RepoClaim, scanned: bool, now: datetime) -> str | None:
    """``scanned`` / ``scanning`` / ``failed`` for a verified private claim (whose
    result only the owner's App scan can produce); None for any other claim."""
    if c.status != "verified" or not c.is_private:
        return None
    if scanned:
        return "scanned"
    verified_at = c.verified_at
    if verified_at is not None and verified_at.tzinfo is None:
        verified_at = verified_at.replace(tzinfo=timezone.utc)
    if verified_at is not None and now - verified_at < SCAN_STUCK_AFTER:
        return "scanning"
    return "failed"


def _serialize(c: RepoClaim, meta: dict | None = None,
               now: datetime | None = None) -> dict:
    # `private` is AUTHORITATIVE on the claim (set at claim time): public
    # topic-proof claims are False; GitHub-App claims of private repos are True.
    # `meta` maps the LOWER-CASED full_name -> {scanned, published, grade, score} so
    # the unified "Your tools" list can show a grade + state without a per-row fetch
    # (GitHub names are case-insensitive; a claim and its result may differ in case).
    m = (meta or {}).get((c.full_name or "").lower()) or {}
    surface = getattr(c, "surface", "github") or "github"
    code = c.verify_code
    verify_token = f"agentavow-verify-{code}"
    # Per-surface proof instruction the UI renders (what the owner must do to verify).
    if surface in ("github", "openclaw"):
        proof = {"kind": "topic", "topic": verify_token}
    elif surface in ("npm", "pypi", "crates"):
        proof = {"kind": "keyword", "keyword": verify_token, "registry": surface}
    elif surface == "mcp":
        proof = {"kind": "mcp-challenge", "header": "X-AgentAvow-Verify", "value": verify_token,
                 "owners_json": owners_json_urls(c.repo)}
    else:
        proof = {"kind": "topic", "topic": verify_token}
    return {
        "id": str(c.id),
        "surface": surface,
        "owner": c.owner,
        "repo": c.repo,
        "full_name": c.full_name,
        "status": c.status,
        "topic": verify_token,  # back-compat (github topic)
        "proof": proof,
        "proof_method": getattr(c, "proof_method", None),
        "verified_at": c.verified_at.isoformat() if c.verified_at else None,
        "private": bool(c.is_private),
        "scanned": bool(m.get("scanned", False)),
        "scan_state": _scan_state(c, bool(m.get("scanned", False)),
                                  now or datetime.now(timezone.utc)),
        "published": bool(m.get("published", False)),
        "grade": m.get("grade"),
        "score": m.get("score"),
    }


@router.get("/claims")
async def list_claims(
    entity: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
    _: None = Depends(rate_limit_reads),
):
    from src.api.public_scan_router import _grade_from_score
    from src.api.tool_summary import (
        coord_key,
        empty_summary,
        summary_from_score,
        tool_summaries,
    )
    from src.models import CommunityScan

    result = await db.execute(
        select(RepoClaim)
        .where(RepoClaim.entity_id == entity.id)
        .order_by(RepoClaim.created_at.desc())
    )
    claims = result.scalars().all()

    # Build a per-repo meta map (keyed by full_name) so each row carries its grade
    # + state. Private repos read from the owner's PrivateScanResult; public repos
    # read the latest catalog grade from CommunityScan.
    meta: dict[str, dict] = {}
    priv_rows = (await db.execute(
        select(
            PrivateScanResult.full_name, PrivateScanResult.published,
            PrivateScanResult.grade, PrivateScanResult.trust_score,
            # The blocking counts only (not the whole stored report), so the row's
            # answer is decided the same way a catalog row's is.
            PrivateScanResult.result_json["findings"]["critical"].as_integer(),
            PrivateScanResult.result_json["findings"]["high"].as_integer(),
        ).where(PrivateScanResult.entity_id == entity.id)
    )).all()
    private_summary: dict[str, dict] = {}
    # A stored private result shows only beside a VERIFIED claim: a claim set back
    # to pending (e.g. an App connection that has to reconnect) hides it until the
    # owner proves access again. Names match without case (GitHub's are
    # case-insensitive, and a claim typed by hand may differ from the stored name).
    verified_names = {c.full_name.lower() for c in claims if c.status == "verified"}
    for fn, pub, grade, score, crit, high in priv_rows:
        key = (fn or "").lower()
        if key not in verified_names or key in meta:
            continue
        meta[key] = {"scanned": True, "published": bool(pub), "grade": grade, "score": score}
        private_summary[key] = summary_from_score(score, crit, high)

    pub_names = [c.full_name for c in claims if not c.is_private]
    if pub_names:
        cs_rows = (await db.execute(
            select(CommunityScan.full_name, CommunityScan.trust_score)
            .where(CommunityScan.full_name.in_(pub_names))
        )).all()
        for fn, score in cs_rows:
            if fn.lower() in meta:
                continue
            meta[fn.lower()] = {
                "scanned": True,
                "published": True,  # public repos are inherently listed
                "grade": _grade_from_score(score) if score is not None else None,
                "score": score,
            }

    # Row artwork (answer, trust or Certified mini, adoption), read from stored scans
    # in one query. A private repo's comes from its own report: no adoption signal.
    keys = {c.id: coord_key(c.surface, c.owner, c.repo) for c in claims}
    summaries = await tool_summaries(db, [keys[c.id] for c in claims if not c.is_private])
    out = []
    now = datetime.now(timezone.utc)
    for c in claims:
        row = _serialize(c, meta, now)
        if c.is_private:
            row.update(private_summary.get(c.full_name.lower()) or empty_summary())
        else:
            row.update(summaries.get(keys[c.id]) or empty_summary())
        out.append(row)
    return {"claims": out}


@router.get("/claim-status")
async def claim_status(
    surface: str = "github",
    owner: str = "",
    repo: str = "",
    db: AsyncSession = Depends(get_db),
    _: None = Depends(rate_limit_reads),
):
    """PUBLIC: has this tool been claimed by a verified owner? Powers the
    'maintainer-claimed' trust badge on the public report. Returns only a boolean —
    never who claimed it. Coordinates match the claim/watch convention per surface."""
    # Only claims on public tools count. A claim marked public needs a public catalog
    # listing (a community_scans row or a launch-catalog row). A private claim counts
    # only when its owner published the report (PrivateScanResult.published) AND a
    # community_scans row lists it. Anything else answers exactly as an unclaimed
    # tool does.
    from sqlalchemy import exists, func, or_

    from src.api.tool_summary import _static_index, coord_key
    from src.models import CommunityScan

    s = (surface or "github").strip().lower()
    coord = _claim_coord(s, owner, repo)
    if coord is None:
        return {"claimed": False, "surface": s}
    o, r, _fn = coord
    listed = exists().where(
        CommunityScan.surface == s,
        func.lower(CommunityScan.owner) == o.lower(),
        func.lower(CommunityScan.repo) == r.lower(),
    )
    owner_published = exists().where(
        PrivateScanResult.entity_id == RepoClaim.entity_id,
        func.lower(PrivateScanResult.owner) == o.lower(),
        func.lower(PrivateScanResult.repo) == r.lower(),
        PrivateScanResult.published.is_(True),
    )
    row = (await db.execute(
        select(RepoClaim.is_private, listed.label("listed")).where(
            RepoClaim.surface == s,
            RepoClaim.owner == o,
            RepoClaim.repo == r,
            RepoClaim.status == "verified",
            or_(RepoClaim.is_private.is_(False), owner_published),
        )
        # A public claim first, when there is more than one.
        .order_by(RepoClaim.is_private.asc())
        .limit(1)
    )).first()
    try:
        in_launch_catalog = coord_key(s, o, r) in _static_index()
    except Exception:  # noqa: BLE001 — the launch catalog is optional here
        in_launch_catalog = False
    claimed = row is not None and (
        bool(row.listed) or (not row.is_private and in_launch_catalog))
    return {"claimed": claimed, "surface": s}


@router.post("/claims", status_code=201)
async def create_claim(
    body: ClaimRequest,
    background: BackgroundTasks,
    entity: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
    _: None = Depends(rate_limit_writes),
):
    """Start a claim across any surface. Ownership proof is per-surface:
      github/openclaw → add the topic (or, for a private repo, supply a token whose
                        user has push or admin access to it)
      npm/pypi        → auto-granted if it links back to a repo you own, else add
                        the keyword and re-verify
      mcp             → have the endpoint return the challenge, then re-verify."""
    surface = (body.surface or "github").strip().lower()
    if surface not in _SURFACES:
        raise HTTPException(status_code=400, detail="unsupported surface")
    coord = _claim_coord(surface, body.owner, body.repo)
    if coord is None:
        raise HTTPException(status_code=400, detail="Invalid coordinate for surface")
    owner, repo, full_name = coord
    token = (body.token or "").strip()

    # --- GitHub / OpenClaw skill: a skill IS a repo, so the repo proof applies. ---
    if surface in ("github", "openclaw"):
        # Public-claim path (no token): if we can't read the repo publicly it's
        # private (or missing) — the topic method can't work, so steer the owner to
        # the GitHub App flow instead of a claim that sits pending forever.
        if not token:
            try:
                import httpx

                from src.github_auth import get_github_token

                gh = await get_github_token()
                headers = {"Accept": "application/vnd.github+json"}
                if gh:
                    headers["Authorization"] = f"Bearer {gh}"
                async with httpx.AsyncClient(timeout=8) as client:
                    resp = await client.get(
                        f"https://api.github.com/repos/{owner}/{repo}", headers=headers,
                    )
                if resp.status_code != 200:
                    return {
                        "needs_private_flow": True,
                        "detail": (
                            "We can't read this repo publicly. If it's private, connect "
                            "the GitHub App below to claim + scan it. If it's public, "
                            "double-check the owner / repo."
                        ),
                    }
            except Exception:
                pass  # transient network issue — fall through and create as usual
        # Make a claimed GitHub repo discoverable (skills aren't in the catalog yet).
        if surface == "github":
            background.add_task(_scan_into_catalog, owner, repo)
            # Claimed by hand: a removal the owner made before no longer holds.
            await clear_optout(db, entity.id, full_name)
        verified = bool(token) and await _token_can_write_repo(owner, repo, token)
        proof_method = "token" if verified else None
    # --- npm / PyPI: try to auto-grant by linking to a repo you own. ---
    elif surface in ("npm", "pypi", "crates"):
        verified, proof_method = await _package_grant(db, entity.id, surface, repo)
    # --- MCP: always starts pending — the endpoint must return the challenge. ---
    else:  # mcp
        verified, proof_method = False, None

    existing = (await db.execute(
        select(RepoClaim).where(
            RepoClaim.entity_id == entity.id,
            RepoClaim.surface == surface,
            RepoClaim.owner == owner,
            RepoClaim.repo == repo,
        )
    )).scalar_one_or_none()
    if existing is not None:
        queued = False
        if verified and existing.status != "verified":
            from sqlalchemy import func as safunc
            first = existing.verified_at is None
            existing.status = "verified"
            existing.verified_at = safunc.now()
            existing.proof_method = proof_method
            await _ensure_watch(db, entity.id, surface, owner, repo, existing.is_private)
            await db.flush()
            await db.refresh(existing)
            # A public tool's claim lists itself on its first verification (never a
            # private one).
            queued = mark_for_auto_list(existing, first)
            if queued:
                await db.flush()
        payload = _serialize(existing)
        await db.commit()
        if queued:
            background.add_task(auto_list_claim, existing.id)
        return payload
    claim = RepoClaim(
        entity_id=entity.id,
        surface=surface,
        owner=owner,
        repo=repo,
        full_name=full_name,
        status="verified" if verified else "pending",
        verify_code=secrets.token_hex(8),
        proof_method=proof_method,
    )
    queued = False
    if verified:
        from sqlalchemy import func as safunc
        claim.verified_at = safunc.now()
        # A public tool's claim lists itself on its first verification (never a
        # private one).
        queued = mark_for_auto_list(claim, True)
        await _ensure_watch(db, entity.id, surface, owner, repo, claim.is_private)
    db.add(claim)
    await db.flush()
    await db.refresh(claim)
    payload = _serialize(claim)
    await db.commit()  # release the lock before the background catalog scan
    if queued:
        background.add_task(auto_list_claim, claim.id)
    return payload


@router.post("/claims/{claim_id}/verify")
async def verify_claim(
    claim_id: uuid.UUID,
    body: VerifyRequest | None = None,
    entity: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
    _: None = Depends(rate_limit_writes),
    # Last, so direct callers' positional arguments keep their places; FastAPI fills
    # it by its type.
    background: BackgroundTasks = None,  # type: ignore[assignment]
):
    """Verify a claim via its surface's proof:
      github/openclaw → GitHub topic (or, for a private repo, a token with push or
                        admin access to it)
      npm/pypi        → repo-link (provenance/declared) or the published keyword
      mcp             → the endpoint returns the challenge (header / serverInfo).
    A claim of a public tool that becomes verified lists itself in the public
    catalog; a private repo's never does."""
    claim = await db.get(RepoClaim, claim_id)
    if claim is None or claim.entity_id != entity.id:
        raise HTTPException(status_code=404, detail="Claim not found")
    surface = getattr(claim, "surface", "github") or "github"

    async def _mark_verified(proof_method: str) -> dict:
        from sqlalchemy import func as safunc
        first = claim.status != "verified" and claim.verified_at is None
        claim.status = "verified"
        claim.verified_at = safunc.now()
        claim.proof_method = proof_method
        # Owning a public tool auto-watches it (rug-pull alerts on your own tool).
        await _ensure_watch(db, entity.id, surface, claim.owner, claim.repo, claim.is_private)
        await db.flush()
        await db.refresh(claim)
        # A public tool's claim lists itself on its first verification (never a
        # private one, never again after that).
        queued = mark_for_auto_list(claim, first)
        if queued:
            await db.flush()
        payload = {"verified": True, **_serialize(claim)}
        if queued:
            # Committed first, so the listing (its own session) sees the claim. A
            # direct caller with no background tasks leaves it to drain_auto_list.
            await db.commit()
            if background is not None:
                background.add_task(auto_list_claim, claim.id)
        return payload

    # --- npm / PyPI: re-check the repo-link auto-grant, then the keyword challenge.
    if surface in ("npm", "pypi", "crates"):
        granted, pm = await _package_grant(db, entity.id, surface, claim.repo)
        if granted:
            return await _mark_verified(pm)
        if await _keyword_challenge_ok(surface, claim.repo, claim.verify_code):
            return await _mark_verified("keyword")
        return {
            "verified": False,
            "keyword": f"agentavow-verify-{claim.verify_code}",
            "detail": (
                "Not verified yet. Either claim the package's source repo first "
                "(we auto-link it), or add the keyword above and publish a new version."
            ),
        }

    # --- MCP: the endpoint must return the challenge.
    if surface == "mcp":
        if await _mcp_challenge_ok(claim.repo, claim.verify_code):
            return await _mark_verified("mcp-challenge")
        # Second method: an owners.json on the endpoint's domain lists this account's
        # email. Only a verified email counts, so nobody can claim with an address
        # they don't control.
        if entity.email_verified and await _owners_json_ok(claim.repo, entity.email):
            return await _mark_verified("owners-json")
        return {
            "verified": False,
            "header": "X-AgentAvow-Verify",
            "value": f"agentavow-verify-{claim.verify_code}",
            "owners_json": owners_json_urls(claim.repo),
            "detail": (
                "Not verified yet. Either have the server return the value above as an "
                "X-AgentAvow-Verify response header (or in its serverInfo), or publish "
                'one of the owners.json files listed with {"owners": ["<your verified '
                'account email>"]}. Then retry.'
            ),
        }

    # --- GitHub / OpenClaw skill: token path (private) then topic path.
    token = (body.token.strip() if body and body.token else "")
    if token:
        if await _token_can_write_repo(claim.owner, claim.repo, token):
            return await _mark_verified("token")
        return {
            "verified": False,
            "detail": ("That token doesn't show write access to this repo. Use a token "
                       "from an account with push or admin access to it."),
        }

    expected = f"agentavow-verify-{claim.verify_code}"
    try:
        import httpx

        from src.github_auth import get_github_token

        headers = {"Accept": "application/vnd.github+json"}
        gh = await get_github_token()
        if gh:
            headers["Authorization"] = f"Bearer {gh}"
        async with httpx.AsyncClient(timeout=8) as client:
            resp = await client.get(
                f"https://api.github.com/repos/{claim.owner}/{claim.repo}/topics", headers=headers
            )
        topics = resp.json().get("names", []) if resp.status_code == 200 else []
    except Exception:
        topics = []
    if expected in topics:
        return await _mark_verified("topic")
    return {
        "verified": False,
        "topic": expected,
        "detail": "Topic not found yet — add it to the repo and retry.",
    }


async def _scan_surface_for_publish(surface: str, owner: str, repo: str):
    """Scan a non-GitHub surface and return its catalog-ready dict (findings, grade,
    trust_score) via the shared _scan_result_to_dict. Raises HTTPException on error."""
    from src.api.public_scan_router import _scan_result_to_dict
    from src.scanner.scan import scan_mcp, scan_package, scan_skill

    if surface in ("npm", "pypi", "crates"):
        result = await scan_package(surface, repo)
    elif surface == "mcp":
        result = await scan_mcp(repo)
    elif surface == "openclaw":
        result = await scan_skill(owner, repo)
    else:
        raise HTTPException(status_code=400, detail="Unsupported surface for publish")
    if getattr(result, "error", None):
        raise HTTPException(status_code=502, detail=f"Scan failed: {result.error}")
    return _scan_result_to_dict(result)


@router.post("/claims/{claim_id}/publish")
async def publish_claim(
    claim_id: uuid.UUID,
    entity: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
    _: None = Depends(rate_limit_scans),
):
    """List a verified NON-GitHub claim (npm/pypi/mcp/skill) in the public browse
    catalog under its real surface. A claim lists itself when it becomes
    verified; this is the owner's way to list it again after Unlist,
    or when the automatic listing's scan failed. GitHub public repos are listed on
    claim; private GitHub repos use /private-report/.../publish."""
    claim = await db.get(RepoClaim, claim_id)
    if claim is None or claim.entity_id != entity.id:
        raise HTTPException(status_code=404, detail="Claim not found")
    if claim.status != "verified":
        raise HTTPException(status_code=400, detail="Verify ownership first")
    surface = getattr(claim, "surface", "github") or "github"
    if surface == "github":
        raise HTTPException(status_code=400, detail="GitHub repos are listed automatically")
    from src.api.public_scan_router import _capture_community_scan

    data = await _scan_surface_for_publish(surface, claim.owner, claim.repo)
    await _capture_community_scan(claim.owner, claim.repo, data, db, surface=surface)
    await _audit_listing(db, "claim.publish", entity.id, "repo_claim", claim.id, surface,
                         claim.full_name, "owner")
    return {
        "published": True, "surface": surface, "full_name": claim.full_name,
        "grade": data.get("grade"), "trust_score": data.get("trust_score"),
    }


@router.post("/claims/{claim_id}/unpublish")
async def unpublish_claim(
    claim_id: uuid.UUID,
    entity: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
    _: None = Depends(rate_limit_writes),
):
    """Withdraw a claimed non-GitHub tool from the public catalog (delete its
    community_scans row). Idempotent. The claim + its watch stay. Unlist always wins
    over the automatic listing: a queued one is cancelled, one already running
    removes its row when it sees this (``auto_list_claim``), and a claim verified
    later is never listed by itself."""
    claim = await db.get(RepoClaim, claim_id)
    if claim is None or claim.entity_id != entity.id:
        raise HTTPException(status_code=404, detail="Claim not found")
    from sqlalchemy import delete as sa_delete
    from sqlalchemy import update

    from src.models import CommunityScan
    # First, so this request holds the claim's row lock before the catalog delete: a
    # running listing's final step waits for it and then sees owner_unlisted.
    await db.execute(update(RepoClaim).where(RepoClaim.id == claim.id)
                     .values(auto_list="owner_unlisted"))
    surface = getattr(claim, "surface", "github") or "github"
    await db.execute(sa_delete(CommunityScan).where(
        CommunityScan.surface == surface,
        CommunityScan.owner == claim.owner,
        CommunityScan.repo == claim.repo,
    ))
    await _audit_listing(db, "claim.unpublish", entity.id, "repo_claim", claim.id, surface,
                         claim.full_name, "owner")
    return {"published": False}


@router.delete("/claims/{claim_id}", status_code=204)
async def delete_claim(
    claim_id: uuid.UUID,
    entity: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
    _: None = Depends(rate_limit_writes),
):
    claim = await db.get(RepoClaim, claim_id)
    if claim is None or claim.entity_id != entity.id:
        raise HTTPException(status_code=404, detail="Claim not found")
    from sqlalchemy import delete as sa_delete

    from src.models import CommunityScan
    # The claim's row lock first, then the catalog rows: the same order as Unlist and
    # a listing's final step (auto_list_claim), so they never wait on each other in
    # a cycle.
    await db.execute(select(RepoClaim.id).where(RepoClaim.id == claim.id).with_for_update())
    # A non-GitHub claim's catalog listing is tied to the claim (unlike a public
    # GitHub repo, which is public regardless of claimant) — withdraw it on remove.
    surface = getattr(claim, "surface", "github") or "github"
    if surface != "github":
        await db.execute(sa_delete(CommunityScan).where(
            CommunityScan.surface == surface,
            CommunityScan.owner == claim.owner,
            CommunityScan.repo == claim.repo,
        ))
    # Removing a PRIVATE claim also withdraws it from public search (delete the
    # CommunityScan row) and drops the owner-scoped stored report — otherwise an
    # unclaimed private repo would linger in Browse/search. Public repos stay in
    # the catalog (they're public regardless of who claims them).
    if claim.is_private:
        # The stored result may be spelled differently from the claim: withdraw the
        # listing under every spelling this account holds, then drop the results.
        names = {(claim.owner, claim.repo)} | {
            (p.owner, p.repo)
            for p in await _private_results(db, entity.id, claim.owner, claim.repo)}
        for o, r in names:
            await db.execute(sa_delete(CommunityScan).where(
                CommunityScan.owner == o, CommunityScan.repo == r,
            ))
        # Once committed: its cached public copies, if GitHub says the repo isn't
        # public (the stored is_private may be stale). Its history stays.
        _purge_after_commit(db, names, check_github=True)
        await db.execute(sa_delete(PrivateScanResult).where(
            *_private_result_where(entity.id, claim.owner, claim.repo)))
    if surface == "github":
        # The removal sticks: the GitHub App's automatic claiming (connect, daily
        # re-scan) won't claim this repo again until the owner claims it by hand.
        await record_optout(db, entity.id, claim.full_name, claim.github_repo_id)
    await db.delete(claim)
    await db.flush()


@router.get("/private-report/{owner}/{repo}")
async def private_report(
    owner: str,
    repo: str,
    entity: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
    _: None = Depends(rate_limit_reads),
):
    """Return the caller's stored private-repo scan report (from the scheduled
    GitHub App scan). Backs the frontend "View report" for a connected private
    repo — re-renders from the stored ``result_json`` without re-scanning.

    Owner-scoped: only the account that owns the scan can read it. 404 if there
    is no stored report for this owner/repo under the caller's account, or when the
    caller's claim on it is not verified."""
    if not await _user_owns_repo(db, entity.id, f"{owner}/{repo}"):
        raise HTTPException(status_code=404, detail="No private report for this repo")
    row = await _private_result(db, entity.id, owner, repo)
    if row is None:
        raise HTTPException(status_code=404, detail="No private report for this repo")
    return {
        "repo": row.full_name,
        "private": True,
        "grade": row.grade,
        "prev_score": row.prev_score,
        "source": row.source,
        "published": bool(row.published),
        "scanned_at": row.scanned_at.isoformat() if row.scanned_at else None,
        **(row.result_json or {}),
    }


@router.post("/private-report/{owner}/{repo}/publish")
async def publish_private_report(
    owner: str,
    repo: str,
    entity: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
    _: None = Depends(rate_limit_writes),
):
    """Owner opt-in ("Make this report public"): publish a connected private repo's
    stored answer and findings to the public catalog + search. Unlike a one-time
    token check (which keeps nothing and re-scans with a token), this publishes the
    ALREADY-STORED App scan result — no token needed. Makes the repo's grade + name
    public; the owner's explicit choice, and the ONLY way a private repo's report is
    ever listed (no claim or scan path publishes one by itself). Needs a verified
    claim on the repo."""
    if not await _user_owns_repo(db, entity.id, f"{owner}/{repo}"):
        raise HTTPException(status_code=404, detail="No private report to publish")
    row = await _private_result(db, entity.id, owner, repo)
    if row is None:
        raise HTTPException(status_code=404, detail="No private report to publish")
    try:
        from src.api.public_scan_router import _capture_community_scan
        # Listed under the stored result's spelling (GitHub's, from the App scan).
        await _capture_community_scan(row.owner, row.repo, row.result_json or {}, db)
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"Publish failed: {e}") from e
    row.published = True
    await db.flush()
    await _audit_listing(db, "claim.publish", entity.id, "private_scan_result", row.id,
                         "github", row.full_name, "owner")
    return {
        "published": True,
        "full_name": row.full_name,
        "trust_score": row.trust_score,
        "grade": row.grade,
    }


@router.post("/private-report/{owner}/{repo}/unpublish")
async def unpublish_private_report(
    owner: str,
    repo: str,
    entity: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
    _: None = Depends(rate_limit_writes),
):
    """Owner opt-out: remove a previously-published private repo from the public
    catalog + search. Deletes the CommunityScan row (so it drops out of Browse /
    search / badge) and clears the stored `published` flag. The repo stays scanned
    and watched privately — only its public listing is withdrawn. Idempotent."""
    from sqlalchemy import delete as sa_delete

    from src.models import CommunityScan

    rows = await _private_results(db, entity.id, owner, repo)
    if not rows:
        raise HTTPException(status_code=404, detail="No private report for this repo")
    row = rows[0]
    # Drop it from the public catalog (Browse/search/badge all read CommunityScan),
    # under the asked spelling and every stored one.
    names = {(owner, repo)} | {(p.owner, p.repo) for p in rows}
    for o, r in names:
        await db.execute(
            sa_delete(CommunityScan).where(CommunityScan.owner == o, CommunityScan.repo == r)
        )
    # And, once committed, its cached public copies, if GitHub says the repo isn't
    # public (a stored report can belong to a public repo). Its history stays.
    _purge_after_commit(db, names, check_github=True)
    for p in rows:
        p.published = False
    await db.flush()
    await _audit_listing(db, "claim.unpublish", entity.id, "private_scan_result", row.id,
                         "github", row.full_name, "owner")
    return {"published": False, "full_name": row.full_name}


class PrivateScanRequest(BaseModel):
    owner: str = Field(..., max_length=255)
    repo: str = Field(..., max_length=255)
    token: str = Field(..., min_length=8, max_length=255)


@router.post("/private-scan")
async def private_scan(
    body: PrivateScanRequest,
    entity: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
    _: None = Depends(rate_limit_scans),
):
    """Scan a private repo using a GitHub token the user supplies. The token is used
    transiently for this scan only — never stored or logged. Results are returned to
    the caller and NOT added to the public catalog."""
    if not _valid_repo(body.owner, body.repo):
        raise HTTPException(status_code=400, detail="Invalid owner/repo")
    full_name = f"{body.owner}/{body.repo}"
    try:
        from src.api.public_scan_router import _scan_result_to_dict
        from src.scanner.scan import scan_repo

        result = await scan_repo(full_name, token=body.token, allow_private=True)
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"Scan failed: {e}") from e
    if result.error:
        raise HTTPException(
            status_code=404 if "not found" in (result.error or "").lower() else 502,
            detail=f"Scan error: {result.error}",
        )
    data = _scan_result_to_dict(result)
    # Count one-time (ephemeral, token-based) private scans for the metrics
    # dashboard — these aren't persisted, so the GitHub-App count can't see them.
    try:
        from src.api.metrics_dashboard_router import bump_metric
        await bump_metric("private_scan_onetime")
    except Exception:
        pass
    return {"repo": full_name, "private": True, **data}
