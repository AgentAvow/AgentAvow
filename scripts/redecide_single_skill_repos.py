"""Move stored GitHub single-skill repos back from "too little code to check" to Safe.

``decide()`` exempts a GitHub repo that is ONE Agent Skill, read in full, with nothing
found at medium or above, from the too-little-code rule, as it already exempted a skill
checked on its own (Kenne, 2026-12-05; ``verdict.single_skill_repo_read_in_full``).
``scripts/redecide_stricter_safe.py`` moved such repos Safe to Review on stored data.
This one-off moves them back where the stored row proves the exemption, and lists the
rest as needing a re-scan. A new scan stores the new answer by itself.

Only stored data is read:

* ``community_scans`` rows with surface ``github`` that read Review as too little code
  to check. ``page_snapshot.skill_repo.read_in_full`` (written at capture from the
  full scan by the same verdict function) decides:

  - ``true``, with the plain thin reason ("too little code to check: 2 files read",
    nothing appended): the row moves to Safe. The new reason is ``decide()`` over the
    stored layout and file count ("nothing found in 2 files");
  - ``false``: the row stays (a collection, code outside the skill, a skill file the
    scan did not read, a coverage gap, or a medium finding);
  - absent (rows captured before the layout was recorded): the row stays and is
    listed as needing a re-scan when the stored data shows a SKILL.md (a key of the
    latest ``scan_history.tool_digests``, or a finding in the page snapshot), and is
    counted as "no sign of a skill" otherwise;

* launch-corpus rows (``data/launch-scans/*-results.json``): the same rule from a
  row's ``skill_repo`` and ``tool_digests`` fields. Launch rows keep neither today, so
  none moves; a row with a SKILL.md in ``tool_digests`` is listed as needing a re-scan.

A row whose stored reason carries more than the thin reason (a known-vulnerability
note, "sandbox still running") cannot be rebuilt from stored data, so it is listed as
needing a re-scan too. It only ever moves Review to Safe, only for these rows. The
stored grade is kept (the Certified mark needs 8 files, so it never comes back here).

Dry run by default: it prints what would move and writes nothing. ``--apply`` writes
the community rows (one UPDATE per row, guarded on the row still reading Review with the
same reason, not re-scanned since it was read, and its snapshot still proving the
exemption) and rewrites each changed launch file atomically. Run on the host, one-off
container, nice 19:

    python3 scripts/redecide_single_skill_repos.py --dry-run [--json-out /tmp/x.json]
    python3 scripts/redecide_single_skill_repos.py --apply [--batch 200]
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from redecide_stricter_safe import _LAUNCH_SOURCES, BATCH, stored_answer  # noqa: E402

from src.scanner.verdict import (  # noqa: E402
    DECISION_REVIEW,
    DECISION_SAFE,
    SKILL_REPO_ZERO_KEYS,
    THIN_REASON_IMAGE_CONFIG,
    THIN_REASON_PREFIX,
    decide,
    thin_reason,
)

MOVE, STAY, RESCAN, NO_SKILL = "move", "stay", "needs_rescan", "no_skill"
_THIN_COUNT_RE = re.compile(re.escape(THIN_REASON_PREFIX) + r": (\d[\d,]*) files? read")


def _int(v: object) -> int | None:
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def _names_skill_md(paths: object) -> bool:
    return any(isinstance(p, str) and p.lower().endswith("skill.md") for p in (paths or ()))


def rebuilt_scan(layout: dict, files: int, score: int) -> dict:
    """The scan ``decide()`` reads, rebuilt from a stored layout whose ``read_in_full``
    the capture already proved (gaps empty, nothing medium or above, the SKILL.md read,
    every selected file read)."""
    lay = {k: layout.get(k) for k in ("skill_mds", "skill_md", *SKILL_REPO_ZERO_KEYS)}
    return {"trust_score": score,
            "findings": {"items": [], "critical": 0, "high": 0, "medium": 0},
            "metadata": {"files_scanned": files, "total_scannable_files": files,
                         "sampled": False},
            "coverage": {"surface": "github", "skill_repo": lay},
            "tool_digests": {str(lay.get("skill_md") or ""): ""},
            "coverage_gaps": {}}


def count_from_thin_reason(reason: str) -> int | None:
    """The file count a thin reason names ("too little code to check: 2 files read")."""
    m = _THIN_COUNT_RE.match(reason)
    return int(m.group(1).replace(",", "")) if m else None


def classify(decision: object, reason: object, files: object, score: object,
             layout: object, skill_paths: object = ()) -> tuple[str, tuple[str, str] | None]:
    """(kind, new answer) for one stored row: MOVE (with the new (decision, reason)),
    STAY, RESCAN or NO_SKILL; ``""`` for a row this pass does not look at (not a
    too-little-code Review). ``layout`` is the stored ``skill_repo`` (or None);
    ``skill_paths`` are stored paths that may name a SKILL.md (tool-digest keys,
    finding files)."""
    if (decision != DECISION_REVIEW or not isinstance(reason, str)
            or not reason.startswith(THIN_REASON_PREFIX)
            or reason == THIN_REASON_IMAGE_CONFIG):
        return "", None
    n = _int(files)
    if n is None:
        n = count_from_thin_reason(reason)
    has_layout = isinstance(layout, dict) and "read_in_full" in layout
    if has_layout and layout.get("read_in_full") is not True:
        return STAY, None
    skillish = isinstance(layout, dict) or _names_skill_md(skill_paths)
    # Only the plain thin reason for a known count can be rebuilt from stored data (not
    # one with a known-vulnerability note or "sandbox still running" appended).
    plain = n is not None and n > 0 and reason == thin_reason(n)
    if not (has_layout and plain and _int(score) is not None):
        return (RESCAN if skillish else NO_SKILL), None
    d = decide(rebuilt_scan(layout, n, int(score)), review_high_deps=False)
    if d.decision != DECISION_SAFE:
        return STAY, None
    return MOVE, (d.decision, d.reason)


# ── community_scans ──────────────────────────────────────────────────────────────

async def _latest_digest_keys(names: list[str], session_factory) -> dict[str, list[str]]:
    """{full_name: keys of its latest ``scan_history.tool_digests``}."""
    from sqlalchemy import desc, select

    from src.models import ScanHistory

    out: dict[str, list[str]] = {}
    async with session_factory() as s:
        for i in range(0, len(names), 500):
            chunk = names[i:i + 500]
            rows = await s.execute(
                select(ScanHistory.full_name, ScanHistory.tool_digests)
                .where(ScanHistory.full_name.in_(chunk))
                .order_by(ScanHistory.full_name, desc(ScanHistory.scanned_at)))
            for name, digests in rows:
                if name not in out:
                    out[name] = list(digests.keys()) if isinstance(digests, dict) else []
    return out


async def community_moves(apply: bool, batch: int = BATCH,
                          session_factory=None) -> dict[str, list[dict]]:
    """Classify the thin-coverage Review rows of GitHub repos and, with ``apply``, write
    the moves (committing every ``batch`` updates)."""
    from sqlalchemy import func, select, update
    from sqlalchemy.orm import undefer

    from src.models import CommunityScan

    if session_factory is None:
        from src.database import async_session as session_factory

    rows: list[dict] = []
    async with session_factory() as reader:
        q = (select(CommunityScan).options(undefer(CommunityScan.page_snapshot))
             .where(CommunityScan.surface == "github",
                    CommunityScan.decision == DECISION_REVIEW,
                    CommunityScan.decision_reason.startswith(THIN_REASON_PREFIX))
             .execution_options(yield_per=batch))
        result = await reader.stream_scalars(q)
        async for r in result:
            snap = r.page_snapshot if isinstance(r.page_snapshot, dict) else {}
            rows.append({"id": r.id, "name": r.full_name, "reason": r.decision_reason,
                         "scanned_at": r.last_scanned_at,
                         "score": r.trust_score, "files": snap.get("files_scanned"),
                         "layout": snap.get("skill_repo"),
                         "item_paths": [i.get("file_path") for i in snap.get("items") or []
                                        if isinstance(i, dict)]})
    history = await _latest_digest_keys(
        [r["name"] for r in rows if not isinstance(r["layout"], dict)], session_factory)

    out: dict[str, list[dict]] = {MOVE: [], STAY: [], RESCAN: [], NO_SKILL: []}
    pending = 0
    async with session_factory() as writer:
        for r in rows:
            paths = list(r["item_paths"]) + history.get(r["name"], [])
            kind, new = classify(DECISION_REVIEW, r["reason"], r["files"], r["score"],
                                 r["layout"], paths)
            if not kind:
                continue
            row = {"source": "community", "surface": "github", "name": r["name"],
                   "files_scanned": r["files"], "old_reason": r["reason"]}
            if kind != MOVE:
                out[kind].append(row)
                continue
            out[MOVE].append({**row, "new_decision": new[0], "new_reason": new[1]})
            if apply:
                await writer.execute(
                    update(CommunityScan)
                    .where(CommunityScan.id == r["id"],
                           CommunityScan.decision == DECISION_REVIEW,
                           CommunityScan.decision_reason == r["reason"],
                           # not re-scanned since it was read, and still proven
                           CommunityScan.last_scanned_at == r["scanned_at"],
                           CommunityScan.page_snapshot[
                               ("skill_repo", "read_in_full")].astext == "true")
                    .values(decision=new[0], decision_reason=new[1],
                            answer_changed_at=func.now()))
                pending += 1
                if pending >= batch:
                    await writer.commit()
                    pending = 0
        if apply and pending:
            await writer.commit()
    return out


# ── launch-corpus files ──────────────────────────────────────────────────────────

def launch_moves(data_dir: Path, apply: bool) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {MOVE: [], STAY: [], RESCAN: [], NO_SKILL: []}
    for surface, fname, key in _LAUNCH_SOURCES:
        if surface == "openclaw":
            continue  # a skill checked on its own is never thin coverage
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
            old = stored_answer(surface, raw)
            if old is None:
                continue
            digests = raw.get("tool_digests")
            kind, new = classify(old[0], old[1], raw.get("files_scanned"),
                                 raw.get("trust_score"), raw.get("skill_repo"),
                                 list(digests) if isinstance(digests, dict) else ())
            if not kind:
                continue
            row = {"source": fname, "surface": surface,
                   "name": raw.get("full_name") or raw.get("name"),
                   "files_scanned": raw.get("files_scanned"), "old_reason": old[1]}
            if kind != MOVE:
                out[kind].append(row)
                continue
            out[MOVE].append({**row, "new_decision": new[0], "new_reason": new[1]})
            if apply:
                raw["decision"], raw["decision_reason"] = new
                changed = True
        if apply and changed:
            tmp = path.with_suffix(path.suffix + ".tmp")
            tmp.write_text(json.dumps(doc, indent=1))
            os.replace(tmp, path)
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--batch", type=int, default=BATCH,
                    help=f"community rows read and committed per batch (default {BATCH})")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="print only (the default)")
    mode.add_argument("--apply", action="store_true", help="write the moves")
    ap.add_argument("--source", choices=("all", "community", "launch"), default="all")
    ap.add_argument("--data-dir", type=Path, default=ROOT / "data" / "launch-scans")
    ap.add_argument("--json-out", type=Path, help="write every classified row here")
    args = ap.parse_args()
    apply = bool(args.apply)

    total: dict[str, list[dict]] = {MOVE: [], STAY: [], RESCAN: [], NO_SKILL: []}
    if args.source in ("all", "launch"):
        for k, v in launch_moves(args.data_dir, apply).items():
            total[k] += v
    if args.source in ("all", "community"):
        for k, v in asyncio.run(community_moves(apply, batch=max(1, args.batch))).items():
            total[k] += v

    print(f"{'applied' if apply else 'dry run'}: {len(total[MOVE])} Review -> Safe "
          f"(one skill read in full); {len(total[STAY])} stay Review (not one skill read "
          f"in full); {len(total[RESCAN])} need a re-scan to decide; "
          f"{len(total[NO_SKILL])} thin-coverage rows show no sign of a skill")
    for m in total[MOVE][:30]:
        print(f"  move {m['source']} {m['name']}: {m['old_reason']!r} -> {m['new_reason']!r}")
    for m in total[RESCAN][:30]:
        print(f"  re-scan {m['source']} {m['name']}: {m['old_reason']!r}")
    if args.json_out:
        args.json_out.write_text(json.dumps(
            {"moves": total[MOVE], "stay": total[STAY], "needs_rescan": total[RESCAN],
             "no_skill": total[NO_SKILL]}, indent=1, default=str))
        print(f"wrote {args.json_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
