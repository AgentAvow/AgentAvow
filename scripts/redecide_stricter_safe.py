"""Re-decide stored catalog answers under the stricter Safe rules (2026-12-04).

``decide()`` now reads Review on two things that used to read Safe:

* too little code to check: fewer than 8 files read ("too little code to check: 3 files
  read"), whatever was found below high. A live MCP server, an A2A card and an x402
  listing are not code scans and keep their answer;
* a critical known vulnerability in a runtime dependency the tool ships ("a dependency
  it ships has a critical known vulnerability: lodash 4.17.20 (GHSA-…)").

A new scan stores the new answer by itself (the catalog re-scan loop, the launch-corpus
re-score cron). This one-off moves the stored answers now, without a re-scan, where the
stored row holds enough to decide:

* ``community_scans`` rows read Safe: the thin rule from ``page_snapshot.files_scanned``;
  the dependency rule from the dependency advisories in ``page_snapshot.items``. Rows
  whose surface is ``mcp`` (live MCP endpoints) are left alone;
* launch-corpus rows (``data/launch-scans/*-results.json``): the thin rule from the
  row's ``files_scanned``. They keep no findings, so a launch row that read Safe beside
  a critical dependency advisory is only listed (``needs_rescan``): re-score it with
  ``scripts/launch_scans/rescore_corpus.py``.

It only ever moves Safe to Review, never the other way, and never touches any other
answer. Dry run by default: it prints what would move and writes nothing. ``--apply``
writes the community rows (one UPDATE per row, guarded on the row still reading Safe
with the same reason) and rewrites each changed launch file atomically (tmp + rename;
Browse picks a rewrite up from the file signature). Run on the host, one-off container,
nice 19:

    python3 scripts/redecide_stricter_safe.py --dry-run [--json-out /tmp/redecide.json]
    python3 scripts/redecide_stricter_safe.py --apply

Watches and private scans keep their ``last_decision`` until their next re-scan, which
alerts on the change (Safe to Review) like any other answer that got worse.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.scanner.verdict import (  # noqa: E402
    A2A_CLEAN_REASON,
    A2A_FOUND_REASON,
    DECISION_REVIEW,
    DECISION_SAFE,
    THIN_REASON_REMOTE_MCP,
    X402_CLEAN_REASON,
    X402_FOUND_REASON,
    decide,
)

# Safe reasons that say the scan read something other than code: never thin.
_NOT_CODE_REASONS = (THIN_REASON_REMOTE_MCP, A2A_CLEAN_REASON, A2A_FOUND_REASON,
                     X402_CLEAN_REASON, X402_FOUND_REASON)
_LAUNCH_SOURCES = (
    ("mcp", "mcp-registry-results.json", "results"),
    ("npm", "npm-agents-results.json", "results"),
    ("pypi", "pypi-agents-results.json", "results"),
    ("openclaw", "openclaw-results.json", "repos"),
)
_DEP_SAFE_PREFIX = "no critical or high findings in its code (dependencies:"


def _int(v: object) -> int | None:
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def redecide(decision: object, reason: object, files: object,
             items: list | None = None, score: object = None,
             surface: str | None = None) -> tuple[str, str] | None:
    """The new (decision, reason) for a stored Safe answer, or None when it stays.

    ``items`` are the stored findings (a page snapshot); only dependency advisories
    are read from them (the snapshot keeps no ``installed`` tag, so any other item
    could look blocking when it was not). ``files`` is the stored file count."""
    if decision != DECISION_SAFE or not isinstance(reason, str):
        return None
    if reason.startswith(_NOT_CODE_REASONS):
        return None
    deps = [i for i in (items or []) if isinstance(i, dict)
            and i.get("category") == "dependency"]
    n = _int(files)
    data: dict = {"trust_score": _int(score) if _int(score) is not None else 100,
                  "findings": {"items": deps}}
    if n is not None:
        data["metadata"] = {"files_scanned": n}
    if surface:
        # A skill (openclaw) is read in full and never thin; an image read only to its
        # config says so (decide() reads both from the surface).
        data["coverage"] = {"surface": str(surface).lower()}
    d = decide(data, review_high_deps=False)
    if d.decision != DECISION_REVIEW:
        return None
    return d.decision, d.reason


def needs_rescan(decision: object, reason: object, files: object) -> bool:
    """A stored Safe answer the new rules may move but this pass cannot decide: a
    critical dependency advisory with no listed findings, or the old thin reason with
    no stored file count."""
    if decision != DECISION_SAFE or not isinstance(reason, str):
        return False
    if reason.startswith(_DEP_SAFE_PREFIX) and "critical" in reason.split(")")[0]:
        return True
    return (_int(files) is None
            and reason.startswith(("nothing found; little code", "nothing found; no code")))


def uncertified_grade(grade: object, score: object, critical: object) -> object:
    """The stored letter grade once the answer is no longer Safe: the Certified mark
    only sits beside Safe, and Browse reads ``certified_mark`` from ``grade == "A+"``
    (scan_catalog_router.CatalogRow). The same ``_display_grade`` the capture path
    uses, with the mark off. Any other grade is kept."""
    if grade != "A+" or _int(score) is None:
        return grade
    from src.api.public_scan_router import _display_grade
    return _display_grade(int(score), False, _int(critical) or 0)


# ── community_scans ──────────────────────────────────────────────────────────────

BATCH = 200


async def community_moves(apply: bool, batch: int = BATCH,
                          session_factory=None) -> tuple[list[dict], list[dict]]:
    """Stream Safe ``community_scans`` rows (``yield_per``) on one session and write the
    moves on another, committing every ``batch`` updates, so a long pass never holds
    one transaction or every row in memory. ``session_factory`` defaults to the app's
    ``async_session`` (a test passes its own, bound to its event loop)."""
    from sqlalchemy import select, update
    from sqlalchemy.orm import undefer

    from src.models import CommunityScan

    if session_factory is None:
        from src.database import async_session as session_factory

    moves: list[dict] = []
    rescan: list[dict] = []
    pending = 0
    q = (select(CommunityScan).options(undefer(CommunityScan.page_snapshot))
         .where(CommunityScan.decision == DECISION_SAFE)
         .execution_options(yield_per=batch))
    async with session_factory() as reader, session_factory() as writer:
        result = await reader.stream_scalars(q)
        async for r in result:
            if (r.surface or "").lower() == "mcp":
                continue  # a live MCP endpoint: its tool definitions are what we read
            snap = r.page_snapshot if isinstance(r.page_snapshot, dict) else {}
            files = snap.get("files_scanned")
            new = redecide(r.decision, r.decision_reason, files, snap.get("items"),
                           r.trust_score, surface=r.surface)
            row = {"source": "community", "surface": r.surface, "name": r.full_name,
                   "files_scanned": files, "old_reason": r.decision_reason}
            if new is None:
                if needs_rescan(r.decision, r.decision_reason, files):
                    rescan.append(row)
                continue
            grade = uncertified_grade(r.grade, r.trust_score, r.critical)
            moves.append({**row, "new_decision": new[0], "new_reason": new[1],
                          "old_grade": r.grade, "new_grade": grade})
            if apply:
                await writer.execute(
                    update(CommunityScan)
                    .where(CommunityScan.id == r.id,
                           CommunityScan.decision == DECISION_SAFE,
                           CommunityScan.decision_reason == r.decision_reason)
                    .values(decision=new[0], decision_reason=new[1], grade=grade))
                pending += 1
                if pending >= batch:
                    await writer.commit()
                    pending = 0
        if apply and pending:
            await writer.commit()
    return moves, rescan


# ── launch-corpus files ──────────────────────────────────────────────────────────

def stored_answer(surface: str, raw: dict) -> tuple[str, str] | None:
    """(decision, reason) Browse shows for a launch row: the stored answer, else (a row
    written before answers were stored) ``decide()`` over the score and blocking counts,
    as ``CatalogRow`` does. None for a row with no score or a fetch error."""
    err = raw.get("error") if surface == "openclaw" else raw.get("scan_error")
    score = _int(raw.get("trust_score"))
    if err or score is None:
        return None
    d, reason = raw.get("decision"), raw.get("decision_reason")
    if d in (DECISION_SAFE, DECISION_REVIEW, "do_not_connect"):
        return d, reason if isinstance(reason, str) else ""
    findings = {}
    for k, src in (("critical", "critical_count" if surface == "openclaw" else "critical"),
                   ("high", "high_count" if surface == "openclaw" else "high")):
        if _int(raw.get(src)) is not None:
            findings[k] = raw[src]
    dec = decide({"trust_score": score, "findings": findings})
    return dec.decision, dec.reason


def launch_moves(data_dir: Path, apply: bool) -> tuple[list[dict], list[dict]]:
    moves: list[dict] = []
    rescan: list[dict] = []
    for surface, fname, key in _LAUNCH_SOURCES:
        path = data_dir / fname
        if not path.is_file():
            continue
        doc = json.loads(path.read_text())
        rows = doc.get(key) if isinstance(doc, dict) else None
        if not isinstance(rows, list):
            continue
        changed = False
        for raw in rows:
            if not isinstance(raw, dict):
                continue
            name = raw.get("repo") if surface == "openclaw" else (
                raw.get("full_name") or raw.get("name"))
            files = raw.get("files_scanned")
            old = stored_answer(surface, raw)
            if old is None:
                continue
            row = {"source": fname, "surface": surface, "name": name,
                   "files_scanned": files, "old_reason": old[1]}
            new = redecide(old[0], old[1], files, None, raw.get("trust_score"),
                           surface=surface if surface == "openclaw" else None)
            if new is None:
                if needs_rescan(old[0], old[1], files):
                    rescan.append(row)
                continue
            crit = raw.get("critical_count") if surface == "openclaw" else raw.get("critical")
            grade = uncertified_grade(raw.get("grade"), raw.get("trust_score"), crit)
            moves.append({**row, "new_decision": new[0], "new_reason": new[1]})
            if apply:
                raw["decision"], raw["decision_reason"] = new
                if grade != raw.get("grade"):
                    raw["grade"] = grade
                changed = True
        if apply and changed:
            tmp = path.with_suffix(path.suffix + ".tmp")
            tmp.write_text(json.dumps(doc, indent=1))
            os.replace(tmp, path)
    return moves, rescan


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="print only (the default)")
    mode.add_argument("--apply", action="store_true", help="write the moves")
    ap.add_argument("--source", choices=("all", "community", "launch"), default="all")
    ap.add_argument("--data-dir", type=Path, default=ROOT / "data" / "launch-scans")
    ap.add_argument("--json-out", type=Path, help="write every move and rescan row here")
    args = ap.parse_args()
    apply = bool(args.apply)

    moves: list[dict] = []
    rescan: list[dict] = []
    if args.source in ("all", "launch"):
        m, r = launch_moves(args.data_dir, apply)
        moves += m
        rescan += r
    if args.source in ("all", "community"):
        m, r = asyncio.run(community_moves(apply))
        moves += m
        rescan += r

    thin = sum(1 for m in moves if m["new_reason"].startswith("too little code"))
    print(f"{'applied' if apply else 'dry run'}: {len(moves)} Safe -> Review "
          f"({thin} too little code to check, {len(moves) - thin} shipped dependency "
          f"with a critical known vulnerability); {len(rescan)} need a re-scan to decide")
    for m in moves[:50]:
        print(f"  {m['source']} {m['name']}: {m['old_reason']!r} -> {m['new_reason']!r}")
    if args.json_out:
        args.json_out.write_text(json.dumps({"moves": moves, "needs_rescan": rescan},
                                            indent=1))
        print(f"wrote {args.json_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
