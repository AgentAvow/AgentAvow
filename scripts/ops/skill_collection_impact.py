"""Count the tools whose lead answer changes with "the worse answer leads" (PR #560).

Before #560 a GitHub repo that is a graded collection of agent skills led everywhere
(badge, card, OG, Browse, the repo page's redirect) with the collection's answer (its
worst skill). Now the WORSE of the repo's own answer and the collection's leads
(``src.scanner.verdict.worse_decision``). So a lead answer changes only where the repo's
own answer is strictly worse than its skills'. A repo with no answer keeps the
collection's (a NULL is never counted as a change).

Which repos are collections lives only in the Redis scan cache (``surface_detail.
collection`` on the cached skill result), so this reads Redis as well as Postgres; a
plain SQL count cannot tell a collection from a single-skill repo. Read-only: Redis
SCAN / GET (keys ``ag:cache:public_scan[_stale]:skill/<owner>/<repo>``), and a Postgres transaction set READ ONLY.

Run it as a one-off container of the backend image (never ``docker exec`` into the
running backend), e.g.:

    docker-compose run --rm --no-deps --entrypoint "nice -n 19 python3" backend \\
        scripts/ops/skill_collection_impact.py
"""
from __future__ import annotations

import asyncio
import json
import sys
from collections.abc import Iterable
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))


def _prefixes() -> tuple[str, ...]:
    """The Redis key prefixes of the cached skill results, as ``src.cache`` writes them
    (``ag:cache:`` + ``public_scan:`` / ``public_scan_stale:`` + ``skill/``)."""
    from src.api.public_scan_router import _CACHE_PREFIX, _STALE_CACHE_PREFIX
    from src.cache import _PREFIX

    return tuple(f"{_PREFIX}{p}skill/" for p in (_CACHE_PREFIX, _STALE_CACHE_PREFIX))


def collection_coords(keys: Iterable[str]) -> list[tuple[str, str]]:
    """``(owner, repo)`` for every cached skill key naming a whole repo (not one skill
    inside it), de-duplicated case-insensitively (the first casing seen wins)."""
    seen: dict[str, tuple[str, str]] = {}
    prefixes = _prefixes()
    for k in keys:
        for p in prefixes:
            if k.startswith(p):
                parts = k[len(p):].split("/")
                if len(parts) == 2 and all(parts):
                    seen.setdefault(f"{parts[0]}/{parts[1]}".lower(), (parts[0], parts[1]))
    return list(seen.values())


def tally(pairs: Iterable[tuple[str | None, str | None, bool]]) -> dict[str, int]:
    """Count ``(repo_decision, collection_decision, has_github_row)`` pairs, one per
    collection: how many there are, and whose lead answer changes or now comes from
    the repo."""
    from src.scanner.verdict import worse_decision

    out = {"collections": 0, "with_github_row": 0, "without_github_row": 0,
           "lead_answer_changes": 0, "repo_answer_leads": 0, "skill_answer_leads": 0,
           "no_repo_answer": 0}
    for repo_d, coll_d, has_row in pairs:
        if not coll_d:
            continue
        out["collections"] += 1
        out["with_github_row" if has_row else "without_github_row"] += 1
        if not repo_d:
            out["no_repo_answer"] += 1
            out["skill_answer_leads"] += 1
            continue
        lead = worse_decision(repo_d, coll_d)
        if lead != coll_d:
            out["lead_answer_changes"] += 1  # the repo's answer is strictly worse
        if lead == repo_d:
            out["repo_answer_leads"] += 1
        else:
            out["skill_answer_leads"] += 1
    return out


async def _main() -> int:
    from sqlalchemy import func, select, text

    from src.api.public_scan_router import _get_cached, skill_collection_line
    from src.database import async_session
    from src.models import CommunityScan
    from src.observability import setup_logging
    from src.redis_client import get_redis

    setup_logging()
    r = get_redis()
    keys: list[str] = []
    for p in _prefixes():
        async for k in r.scan_iter(match=f"{p}*", count=500):
            keys.append(k.decode() if isinstance(k, bytes) else k)
    pairs = []
    async with async_session() as db:
        await db.execute(text("SET TRANSACTION READ ONLY"))
        for owner, repo in collection_coords(keys):
            line = await skill_collection_line(owner, repo)
            if line is None:  # a single-skill repo
                continue
            row = (await db.execute(
                select(CommunityScan.decision).where(
                    CommunityScan.surface == "github",
                    func.lower(CommunityScan.owner) == owner.lower(),
                    func.lower(CommunityScan.repo) == repo.lower(),
                ).order_by(CommunityScan.last_scanned_at.desc().nulls_last()).limit(1)
            )).first()
            repo_d = row[0] if row else None
            if repo_d is None:
                cached = await _get_cached(owner, repo)
                repo_d = (cached or {}).get("decision")
            pairs.append((repo_d, line.get("decision"), row is not None))
    print(json.dumps(tally(pairs), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(_main()))
