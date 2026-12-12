"""The scanner and scoring-rule versions a signed scan result names.

Every public scan result is stamped with these two values when the scan runs
(``_scan_result_to_dict``), and the signed ``scan`` block of the attestation carries
them as ``scannerVersion`` and ``scoringRulesVersion`` (ADR 0010). With both inside the
signed bytes, a verifier can tell which scanner build and which scoring rules produced
a result, and find and inspect the exact source commit.

``scannerVersion`` is ``SCANNER_VERSION`` plus build metadata: ``1.0.0+src.<12 hex>``.

- The ``+src.`` suffix changes by itself whenever any ``.py`` or ``.json`` file under
  ``src/scanner/`` changes. It is a SHA-256 over each file's path and git blob id, so it
  is the same on every machine for the same code, and ``python -m src.scanner.version
  --find <version>`` names the commit(s) of a git checkout that produce it.
- Bump ``SCANNER_VERSION`` by hand when a scanner release is worth a name: major when
  the shape of the scanner's output (findings, categories, coverage) changes in a way a
  consumer must handle, minor for a new detection family or category, patch otherwise.
  Most scanner pull requests need no bump: the suffix already tells them apart.

``scoringRulesVersion`` is ``SCORING_RULES_VERSION``: an id for the rules that turn
findings into the 0-100 score, the trust tier and the three-phrase decision
(``src/scanner/verdict.py``, the score functions in ``src/scanner/scan.py`` and the tier
table in ``src/trust_tiers.py``). Bump it in every pull request that changes those rules
(``scoring-v1`` -> ``scoring-v2``) and update ``SCORING_RULES_FINGERPRINT`` in
``tests/test_scan_versions.py``; that test fails until both are done. Comment and
docstring edits do not count as rule changes. The sandbox's score effect is versioned on
its own (``src/scanner/behavioral/score_effect.py`` ``RULES_VERSION``, signed in
``scan.behavioralEvidence``).

When the ``scanner_review_high_dependency_advisories`` setting is on, ``decide()`` also
sends a high dependency advisory to Review, so the signed id gains
``+review-high-deps``: the same rules with that switch set.
"""
from __future__ import annotations

import ast
import functools
import hashlib
import subprocess
import sys
from pathlib import Path

SCANNER_VERSION = "1.1.0"  # 1.1.0: skill-script highs (script_danger), 2026-12-11
SCORING_RULES_VERSION = "scoring-v1"

_SCANNER_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _SCANNER_DIR.parent.parent
_SOURCE_SUFFIXES = (".py", ".json")

# The scoring rules: whole modules (None) or the named top-level functions in a module
# together with every top-level function and constant they reach by name. Classes (the
# ScanResult / Finding data shapes, the tier dataclass) are left out on purpose.
RULE_SOURCES: tuple[tuple[str, tuple[str, ...] | None], ...] = (
    ("src/scanner/verdict.py", None),
    ("src/scanner/scan.py",
     ("_calculate_trust_score", "_calculate_category_scores", "_dependency_penalty",
      "_finding_is_blocking")),
    ("src/trust_tiers.py", ("trust_tier_value", "recommended_limits")),
)


def _blob_id(data: bytes) -> str:
    """The git blob id of a file's bytes (what ``git ls-tree`` lists)."""
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()  # noqa: S324


def _digest(entries: list[tuple[str, str]]) -> str:
    h = hashlib.sha256()
    for rel, blob in sorted(entries):
        h.update(f"{rel}\0{blob}\n".encode())
    return h.hexdigest()[:12]


def _counts(rel: str) -> bool:
    return rel.endswith(_SOURCE_SUFFIXES) and "__pycache__" not in rel.split("/")


@functools.lru_cache(maxsize=1)
def scanner_source_digest() -> str:
    """12 hex digits over the scanner's source files as they are on disk."""
    entries = []
    for p in _SCANNER_DIR.rglob("*"):
        rel = p.relative_to(_SCANNER_DIR).as_posix()
        if p.is_file() and _counts(rel):
            entries.append((rel, _blob_id(p.read_bytes())))
    return _digest(entries)


def scanner_version() -> str:
    """The signed ``scannerVersion``: ``SCANNER_VERSION`` plus the source digest."""
    return f"{SCANNER_VERSION}+src.{scanner_source_digest()}"


def scoring_rules_version() -> str:
    """The signed ``scoringRulesVersion`` for the rules as they run here."""
    from src.scanner.verdict import review_high_dependency_advisories
    return SCORING_RULES_VERSION + (
        "+review-high-deps" if review_high_dependency_advisories() else "")


# ── the rule fingerprint the pin test checks ────────────────────────────────────────


def _strip_docstring(body: list) -> list:
    if (body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant)
            and isinstance(body[0].value.value, str)):
        return body[1:]
    return body


def _norm(node: object) -> str:
    """A stable text form of an AST: node types and non-empty fields, no positions, no
    comments, no docstrings (so it reads the same on Python 3.11 and later)."""
    if isinstance(node, ast.AST):
        parts = [type(node).__name__]
        for field in node._fields:
            value = getattr(node, field, None)
            if field == "body" and isinstance(
                    node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                value = _strip_docstring(value)
            if value is None or value == []:
                continue
            parts.append(f"{field}={_norm(value)}")
        return "(" + " ".join(parts) + ")"
    if isinstance(node, list):
        return "[" + ",".join(_norm(v) for v in node) + "]"
    return repr(node)


def _top_level(tree: ast.Module) -> dict[str, ast.stmt]:
    defs: dict[str, ast.stmt] = {}
    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            defs[stmt.name] = stmt
        elif isinstance(stmt, (ast.Assign, ast.AnnAssign)):
            targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
            for t in targets:
                if isinstance(t, ast.Name):
                    defs[t.id] = stmt
    return defs


def _rule_text(source: str, roots: tuple[str, ...] | None) -> str:
    tree = ast.parse(source)
    if roots is None:
        return _norm(tree)
    defs = _top_level(tree)
    seen: set[str] = set()
    stack = list(roots)
    while stack:
        name = stack.pop()
        if name in seen or name not in defs:
            continue
        seen.add(name)
        stack.extend(n.id for n in ast.walk(defs[name])
                     if isinstance(n, ast.Name) and n.id in defs)
    missing = [r for r in roots if r not in defs]
    if missing:
        raise LookupError(f"scoring rule roots not found: {missing}")
    return "\n".join(f"{name}={_norm(defs[name])}" for name in sorted(seen))


def scoring_rules_fingerprint(root: Path = _REPO_ROOT) -> str:
    """SHA-256 over the scoring rules' code (see ``RULE_SOURCES``)."""
    h = hashlib.sha256()
    for rel, roots in RULE_SOURCES:
        h.update(f"## {rel}\n".encode())
        h.update(_rule_text((root / rel).read_text(encoding="utf-8"), roots).encode())
        h.update(b"\n")
    return h.hexdigest()


# ── finding the commit behind a signed scannerVersion ───────────────────────────────


def _git(*args: str) -> str:
    return subprocess.run(["git", "-C", str(_REPO_ROOT), *args], check=True,
                          capture_output=True, text=True).stdout


def digest_at(commit: str) -> str:
    """The ``+src.`` digest of ``src/scanner`` at a git commit."""
    entries = []
    for line in _git("ls-tree", "-r", commit, "--", "src/scanner").splitlines():
        meta, path = line.split("\t", 1)
        rel = path[len("src/scanner/"):]
        if meta.split()[1] == "blob" and _counts(rel):
            entries.append((rel, meta.split()[2]))
    return _digest(entries)


def find_commits(version: str, rev: str = "HEAD") -> list[str]:
    """Commits reachable from ``rev`` whose scanner source matches ``version``."""
    want = version.rsplit("+src.", 1)[-1]
    commits = _git("log", "--format=%H", rev, "--", "src/scanner").split()
    return [c for c in commits if digest_at(c) == want]


def main(argv: list[str]) -> int:
    if len(argv) >= 2 and argv[0] == "--find":
        hits = find_commits(argv[1])
        if not hits:
            print("no commit on this branch matches", file=sys.stderr)
            return 1
        # Each listed commit set the src/scanner source to exactly that content; it stays
        # the same until the next listed commit.
        print("\n".join(hits))
        return 0
    print(f"scannerVersion      {scanner_version()}")
    print(f"scoringRulesVersion {scoring_rules_version()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
