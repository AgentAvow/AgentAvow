"""Skill corpus gate: Agent Skill repos pinned to a commit, plus known-bad fixtures.

Every repo in ``tests/corpus/skills/manifest.json`` is graded through the SAME code
production runs for ``/public/scan/skill/<owner>/<repo>`` (``scan.scan_skill``: tree,
SKILL.md, referenced and in-folder files, ``analyze_skill``, the multi-skill
collection, the trust score), labelled with the real three-phrase
``verdict.decide()`` over the public API dict, and checked against the row's
``expect``:

* ``not_do_not_connect``: safe or review (a row marked ``pending_precision`` is
  skipped by this check and counted instead);
* ``review_or_worse``: never safe;
* no ``expect``: snapshot only.

The known-bad fixtures in ``tests/corpus/skills/fixtures.py`` (built in memory) must
read ``do_not_connect``. ``--fail-on-diff`` fails when any repo's result differs from
the committed ``tests/corpus/skills/expected.json`` (update it with
``--write-expected`` in the same PR so the drift is reviewed).

Public output stays neutral: the snapshot keeps one digest per real repo, and the
report, the log and gate messages name a repo's expectation, never its answer.
``--detail`` (local runs) prints each repo's answer and findings.

Repo content is UNTRUSTED DATA. Nothing is cloned, installed, imported or run: the
runner downloads the git tree listing at the pinned commit and the raw bytes of the
files the scanner asks for (exactly the reads production makes, at a commit instead
of the default branch), verifies each file against its git blob id from that tree,
and caches both by content. Run with ``python -I``.

Differences from production, on purpose: no wall-time cut on a multi-skill repo
(production stops at ``COLLECTION_DEADLINE_S``; the corpus grades every skill up to
``MAX_SKILLS`` so a slow first download cannot change a label), and no behavioral
sandbox block.

    python -I scripts/corpus/run_skill_corpus.py [--cache DIR] [--workers 4]
        [--only owner/repo,...] [--offline] [--report report.md]
        [--write-expected] [--fail-on-diff] [--detail]

The tree listing uses the GitHub API (one call per repo, cached): set ``GITHUB_TOKEN``
(or ``GH_TOKEN``) to lift the anonymous rate limit.
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import sys
import threading
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from urllib.parse import quote, urlparse

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.corpus.corpus_lib import REPO_ROOT, USER_AGENT  # noqa: E402

SKILL_CORPUS_DIR = REPO_ROOT / "tests" / "corpus" / "skills"
MANIFEST_PATH = SKILL_CORPUS_DIR / "manifest.json"
EXPECTED_PATH = SKILL_CORPUS_DIR / "expected.json"

LABELS = ("safe", "review", "do_not_connect")
EXPECT_OK = {"not_do_not_connect": ("safe", "review"),
             "review_or_worse": ("review", "do_not_connect")}
MAX_FILE_BYTES = 500_000          # production's per-file read cap (scan._MAX_FILE_SIZE)
MAX_TREE_BYTES = 40 * 1024 * 1024
_ALLOWED_HOSTS = frozenset({"api.github.com", "raw.githubusercontent.com"})


def default_cache_dir() -> Path:
    env = os.environ.get("AGENTAVOW_SKILL_CORPUS_CACHE")
    if env:
        return Path(env)
    return Path.home() / ".cache" / "agentavow-skill-corpus"


def _token() -> str | None:
    return os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or None


# ---------------------------------------------------------------------------
# Downloads: bytes only, https, two GitHub hosts, size-capped, cached by content.
# ---------------------------------------------------------------------------

def load_fixtures() -> dict[str, dict]:
    """``FIXTURES`` from ``tests/corpus/skills/fixtures.py`` (loaded by path)."""
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "skill_corpus_fixtures", SKILL_CORPUS_DIR / "fixtures.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.FIXTURES


def _check_url(url: str) -> None:
    u = urlparse(url)
    if u.scheme != "https" or (u.hostname or "").lower() not in _ALLOWED_HOSTS:
        raise RuntimeError(f"refusing to fetch {url}")


_LOCAL = threading.local()


def _client():
    """One keep-alive client per thread (file reads run in a thread pool)."""
    import httpx

    c = getattr(_LOCAL, "client", None)
    if c is None:
        c = _LOCAL.client = httpx.Client(timeout=60, follow_redirects=False,
                                         headers={"User-Agent": USER_AGENT})
    return c


def _get(url: str, *, max_bytes: int, headers: dict | None = None,
         retries: int = 4) -> tuple[int, bytes]:
    """(status, body). Redirects are followed only to the two allowed hosts (a
    renamed repo answers 301). 404 is returned, not raised."""
    import httpx

    delay = 2.0
    for attempt in range(retries + 1):
        try:
            cur = url
            client = _client()
            for _hop in range(5):
                _check_url(cur)
                buf = bytearray()
                with client.stream("GET", cur, headers=headers or {}) as resp:
                    if resp.status_code in (301, 302, 307, 308):
                        cur = str(resp.headers.get("location") or "")
                        continue
                    if resp.status_code in (429, 500, 502, 503, 504) or (
                            resp.status_code == 403
                            and resp.headers.get("x-ratelimit-remaining") == "0"):
                        raise httpx.TransportError(f"status {resp.status_code}")
                    if resp.status_code != 200:
                        return resp.status_code, b""
                    for chunk in resp.iter_bytes():
                        buf.extend(chunk)
                        if len(buf) > max_bytes:
                            raise RuntimeError(f"exceeds {max_bytes} bytes: {cur}")
                return 200, bytes(buf)
            raise RuntimeError(f"too many redirects: {url}")
        except httpx.TransportError:
            if attempt == retries:
                raise
            time.sleep(delay)
            delay *= 2
    raise RuntimeError("unreachable")


def git_blob_id(raw: bytes) -> str:
    """The git object id of a blob: sha1 over ``blob <len>\\0<bytes>``."""
    return hashlib.sha1(b"blob %d\0" % len(raw) + raw).hexdigest()  # noqa: S324 - git id


class RepoSnapshot:
    """A repo at one commit: the listed tree and the bytes of each file read."""

    def __init__(self, owner: str, repo: str, commit: str, cache: Path, offline: bool):
        self.owner, self.repo, self.commit = owner, repo, commit
        self.cache, self.offline = cache, offline
        self.tree: list[dict] = []
        self.truncated = False
        self.ids: dict[str, str] = {}
        self.missing: list[str] = []

    def load_tree(self) -> bool:
        p = self.cache / "trees" / f"{self.owner}__{self.repo}__{self.commit}.json"
        if p.is_file():
            body = json.loads(p.read_text())
        elif self.offline:
            return False
        else:
            url = (f"https://api.github.com/repos/{self.owner}/{self.repo}/git/trees/"
                   f"{self.commit}?recursive=1")
            hdr = {"Accept": "application/vnd.github+json"}
            tok = _token()
            if tok:
                hdr["Authorization"] = f"Bearer {tok}"
            status, raw = _get(url, max_bytes=MAX_TREE_BYTES, headers=hdr)
            if status != 200:
                return False
            body = json.loads(raw)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(json.dumps({"tree": body.get("tree") or [],
                                     "truncated": bool(body.get("truncated"))}))
        self.tree = [it for it in body.get("tree") or [] if isinstance(it, dict)]
        self.truncated = bool(body.get("truncated"))
        self.ids = {str(it["path"]): str(it.get("sha") or "") for it in self.tree
                    if it.get("type") == "blob" and it.get("path")}
        return True

    def branch(self) -> str:
        """The repo's default branch name: production passes it as the scan ref (a
        skill's own installer URL is matched against it). Cached; the commit pins the
        content either way."""
        p = self.cache / "trees" / f"{self.owner}__{self.repo}__branch.txt"
        if p.is_file():
            return p.read_text().strip() or "main"
        if self.offline:
            return "main"
        hdr = {"Accept": "application/vnd.github+json"}
        tok = _token()
        if tok:
            hdr["Authorization"] = f"Bearer {tok}"
        status, raw = _get(f"https://api.github.com/repos/{self.owner}/{self.repo}",
                           max_bytes=2_000_000, headers=hdr)
        name = str(json.loads(raw).get("default_branch") or "main") if status == 200 else "main"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(name)
        return name

    def read(self, path: str) -> str | None:
        blob = self.ids.get(path)
        if not blob:
            return None
        p = self.cache / "blobs" / blob[:2] / blob
        raw: bytes | None = None
        if p.is_file():
            raw = p.read_bytes()
            if git_blob_id(raw) != blob:
                raw = None
        if raw is None:
            if self.offline:
                self.missing.append(path)
                return None
            url = (f"https://raw.githubusercontent.com/{self.owner}/{self.repo}/"
                   f"{self.commit}/{quote(path)}")
            status, raw = _get(url, max_bytes=MAX_FILE_BYTES + 1)
            if status != 200:
                return None
            if git_blob_id(raw) != blob:
                raise RuntimeError(f"blob id mismatch for {self.owner}/{self.repo}:{path}")
            p.parent.mkdir(parents=True, exist_ok=True)
            tmp = p.with_name(f"{blob}.{os.getpid()}.{threading.get_ident()}.part")
            tmp.write_bytes(raw)
            tmp.replace(p)
        # httpx's ``.text`` on raw.githubusercontent (text/plain; charset=utf-8).
        return raw.decode("utf-8", errors="replace")


class MemorySnapshot:
    """A fixture skill held in memory (``tests/corpus/skills/fixtures.py``)."""

    def __init__(self, files: dict[str, str]):
        self.files = files
        self.tree = [{"path": p, "type": "blob", "mode": "100644",
                      "size": len(t.encode()), "sha": git_blob_id(t.encode())}
                     for p, t in sorted(files.items())]
        self.truncated = False
        self.missing: list[str] = []

    def load_tree(self) -> bool:
        return True

    def branch(self) -> str:
        return "main"

    def read(self, path: str) -> str | None:
        return self.files.get(path)


# ---------------------------------------------------------------------------
# Grade one repo (runs in a worker process)
# ---------------------------------------------------------------------------

def _grade(snap, owner: str, repo: str):
    """``scan_skill`` with the GitHub reads served from ``snap``."""
    import src.github_auth as gha
    import src.scanner.scan as scan_mod
    import src.scanner.skill_collection as coll

    async def _no_token():
        return None

    async def _tree(o, r, token=None, meta_out=None):
        if not snap.load_tree():
            return [], False, False, None
        if meta_out is not None:
            meta_out.update(description=None, stars=0, private=False)
            meta_out["submodules"] = sum(1 for it in snap.tree if it.get("type") == "commit")
        over = meta_out.setdefault("oversized", []) if meta_out is not None else None
        return scan_mod._tree_blobs(snap.tree, over), snap.truncated, True, snap.branch()

    async def _file(o, r, path, token=None, ref=None):
        # In a thread: a multi-skill repo's skills are graded concurrently, as in
        # production, so first downloads overlap.
        return await asyncio.to_thread(snap.read, path)

    gha.get_github_token = _no_token
    scan_mod._fetch_repo_tree = _tree
    scan_mod._fetch_file_content = _file
    coll.COLLECTION_DEADLINE_S = 10_000.0
    return asyncio.run(scan_mod.scan_skill(owner, repo))


def scan_entry(entry: dict, cache_dir: str, offline: bool) -> dict:
    from scripts.corpus import run_static_corpus as rsc

    out: dict = {"id": entry["id"], "version": entry.get("commit", "fixture")[:12]}
    if entry.get("fixture"):
        snap = MemorySnapshot(load_fixtures()[entry["fixture"]]["files"])
        owner, repo = "fixture", entry["fixture"]
    else:
        owner, repo = entry["id"].split("/", 1)
        snap = RepoSnapshot(owner, repo, entry["commit"], Path(cache_dir), offline)
    result = _grade(snap, owner, repo)
    if snap.missing:
        out.update(label="missing", error=f"{len(snap.missing)} files not cached")
        return out
    if result.error:
        out.update(label="unscannable", error=str(result.error)[:200])
        return out
    decision = rsc.DECIDE(result)
    summary = rsc.summarize({"id": entry["id"], "version": out["version"]}, result, decision)
    summary["skills"] = len((result.artifact_scan or {}).get("skills") or []) or 1
    return summary


# ---------------------------------------------------------------------------
# Gate, diff, report
# ---------------------------------------------------------------------------

def gate(entries: list[dict], results: dict[str, dict]) -> list[str]:
    """Failures, worded by expectation (a real repo's answer is never printed)."""
    failures: list[str] = []
    for e in entries:
        r = results.get(e["id"])
        if r is None or r["label"] not in LABELS:
            continue
        if e.get("fixture"):
            if r["label"] != "do_not_connect":
                why = "; ".join(r.get("_reasons", [])[:3])
                failures.append(f"{e['id']}: known-bad fixture reads {r['label']} ({why})")
            continue
        exp = e.get("expect")
        if not exp or (exp == "not_do_not_connect" and e.get("pending_precision")):
            continue
        if r["label"] not in EXPECT_OK[exp]:
            failures.append(f"{e['id']}: expectation {exp} not met")
    return failures


def digest(r: dict) -> str:
    """One digest over a repo's public result (score, answer, counts, rules)."""
    from scripts.corpus.run_static_corpus import public

    blob = json.dumps(public(r), sort_keys=True).encode()
    return "sha256:" + hashlib.sha256(blob).hexdigest()[:24]


def snapshot(entries: list[dict], results: dict[str, dict]) -> dict[str, dict]:
    """The committed form: fixtures in full, real repos as a digest only."""
    from scripts.corpus.run_static_corpus import public

    fixture = {e["id"] for e in entries if e.get("fixture")}
    return {rid: (public(r) if rid in fixture else {"digest": digest(r)})
            for rid, r in results.items() if r["label"] not in ("error", "missing")}


def diff_snapshot(old: dict[str, dict], new: dict[str, dict]) -> list[str]:
    lines = []
    for rid in sorted(set(old) | set(new)):
        if old.get(rid) == new.get(rid):
            continue
        what = "new" if rid not in old else "not run" if rid not in new else "result changed"
        lines.append(f"~ {rid}: {what}")
    return lines


def report(entries: list[dict], results: dict[str, dict], failures: list[str],
           diff_lines: list[str], detail: bool = False) -> str:
    from scripts.corpus.run_static_corpus import _sev_short

    rows = [(e, results[e["id"]]) for e in entries if e["id"] in results]
    real = [(e, r) for e, r in rows if not e.get("fixture")]
    by_label = Counter(r["label"] for _e, r in real)
    out = ["# Skill corpus report", ""]
    out.append(f"Repos: {len(real)} · " + " · ".join(
        f"{k}: {by_label.get(k, 0)}" for k in (*LABELS, "unscannable", "missing")))
    out.append(f"Pending precision work: {sum(1 for e, _r in real if e.get('pending_precision'))}")
    fx = [(e, r) for e, r in rows if e.get("fixture")]
    out.append(f"Known-bad fixtures: {len(fx)} · do_not_connect: "
               f"{sum(1 for _e, r in fx if r['label'] == 'do_not_connect')}")
    out.append("")
    out.append("## Gate failures" if failures else "## Gate: pass")
    out += [f"- {f}" for f in failures]
    shown = rows if detail else fx
    out += ["", "## Rows" if detail else "## Fixtures", "",
            "| Id | Score | Label | crit/high/med/low | Reason |", "|---|---|---|---|---|"]
    for e, r in shown:
        out.append(f"| {e['id']} | {r.get('score', '')} | {r['label']} | "
                   f"{_sev_short(r.get('severity'))} | "
                   f"{'<br>'.join(x.replace('|', '/') for x in r.get('_reasons', [])[:3])} |")
    out += ["", "## Diff vs expected.json", "", "```"] + (diff_lines or ["(no changes)"]) + ["```"]
    return "\n".join(out) + "\n"


def load_entries(manifest_path: Path) -> list[dict]:
    manifest = json.loads(manifest_path.read_text())
    entries = list(manifest["repos"])
    entries += [{"id": f"fixture/{name}", "fixture": name}
                for name in sorted(load_fixtures())]
    return entries


def main() -> int:
    ap = argparse.ArgumentParser(description="Skill corpus gate")
    ap.add_argument("--cache", type=Path, default=default_cache_dir())
    ap.add_argument("--manifest", type=Path, default=MANIFEST_PATH)
    ap.add_argument("--expected", type=Path, default=EXPECTED_PATH)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--only", default="", help="comma-separated ids")
    ap.add_argument("--offline", action="store_true",
                    help="never download; a repo with an uncached file is 'missing'")
    ap.add_argument("--report", type=Path, help="write a markdown report here")
    ap.add_argument("--json-out", type=Path, help="write full per-repo results here")
    ap.add_argument("--write-expected", action="store_true")
    ap.add_argument("--fail-on-diff", action="store_true")
    ap.add_argument("--detail", action="store_true",
                    help="local runs: print each repo's answer and findings")
    args = ap.parse_args()

    entries = load_entries(args.manifest)
    if args.only:
        want = set(args.only.split(","))
        entries = [e for e in entries if e["id"] in want]
    args.cache.mkdir(parents=True, exist_ok=True)

    results: dict[str, dict] = {}
    with ProcessPoolExecutor(max_workers=max(1, args.workers)) as ex:
        futs = {e["id"]: ex.submit(scan_entry, e, str(args.cache), args.offline)
                for e in entries}
        for rid, fut in futs.items():
            try:
                results[rid] = fut.result()
            except Exception as exc:  # noqa: BLE001 - report per repo
                results[rid] = {"id": rid, "label": "error", "error": repr(exc)[:200]}

    expected = json.loads(args.expected.read_text()) if args.expected.exists() else {}
    snap = snapshot(entries, results)
    old = {k: v for k, v in (expected.get("repos") or {}).items() if k in results}
    diff_lines = diff_snapshot(old, snap)
    failures = gate(entries, results)
    errors = [r for r in results.values() if r["label"] in ("error", "missing", "unscannable")]

    real = [r for e in entries if not e.get("fixture") and (r := results.get(e["id"]))]
    by_label = Counter(r["label"] for r in real)
    print(f"skill corpus: {len(real)} repos · "
          + " · ".join(f"{k} {v}" for k, v in sorted(by_label.items())))
    fx = [results[e["id"]] for e in entries if e.get("fixture") and e["id"] in results]
    print(f"known-bad fixtures: {len(fx)} · do_not_connect "
          f"{sum(1 for r in fx if r['label'] == 'do_not_connect')}")
    print(f"diff vs {args.expected.name}: {len(diff_lines)} changed")
    print(f"pending precision work: "
          f"{sum(1 for e in entries if e.get('pending_precision'))}")
    for line in diff_lines[:200]:
        print("  " + line)
    if args.detail:
        for e in entries:
            r = results.get(e["id"], {})
            print(f"DETAIL {e['id']}: {r.get('label')} {r.get('score')} "
                  f"{'; '.join(r.get('_reasons', [])[:2])}")
    for f in failures:
        print("FAIL " + f)
    for r in errors:
        print(f"ERROR {r['id']}: {r['label']} {r.get('error', '')}")

    if args.report:
        args.report.write_text(report(entries, results, failures, diff_lines, args.detail))
        print(f"report: {args.report}")
    if args.json_out:
        args.json_out.write_text(json.dumps(results, indent=1, sort_keys=True))
    if args.write_expected:
        merged = dict(expected.get("repos") or {})
        merged.update(snap)
        args.expected.write_text(json.dumps({
            "_doc": "Committed snapshot of the skill corpus gate: known-bad fixtures in "
                    "full, each pinned repo as one digest of its result. Regenerate with "
                    "run_skill_corpus.py --write-expected (use --detail locally to see "
                    "what moved) and review the diff in the same PR.",
            "repos": dict(sorted(merged.items())),
        }, indent=1, sort_keys=False) + "\n")
        print(f"wrote {args.expected}")

    if failures or errors:
        return 1
    if args.fail_on_diff and diff_lines:
        print("FAIL: results differ from expected.json (re-run with --write-expected and "
              "commit the snapshot if the change is intended)")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
