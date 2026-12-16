"""Brand copy lint: banned words in user-facing copy (docs/brand, v1, 15 Dec 2026).

Scans the site's pages and components (string literals and JSX text in
web/src/rebrand/**/*.tsx), the public docs (docs/*.md, docs/tutorials/,
web/src/rebrand/docs/) and web/public/llms.txt for words the brand rules ban:
"grade" as a public word, "letter grade", "recompute", "rainbow", the short answer
labels ("Don't connect", a bare "Safe" / "Review" / "Caution" / "Blocked" label) and
the hype words from the no-AI-slop checklist.

There is deliberately no "fake question" / rhetorical-opener rule: FAQ questions (the
`q:` strings in FAQ arrays, FAQPage JSON-LD names, FAQ headings) are real questions and
must never be flagged. That slop pattern stays a human and no-ai-slop-skill check.

Code is skipped: identifiers (`grade` fields, gradeSystem), strings with no spaces
(class names, keys, paths), inline code spans, fenced code blocks and URLs.

Modes:
  brand_copy_lint.py                 report every hit as a warning, exit 0
  brand_copy_lint.py --base REF      also compare each file changed since REF with its
                                     copy at REF; a hit that is new in a changed file
                                     fails (exit 1). Existing hits stay warnings.
                                     A hit is matched by its word and the copy around
                                     it, so moving a line is free, but rewording a line
                                     that holds a banned word means fixing the word.
  brand_copy_lint.py --changed       --base origin/main

Real exceptions: add a line to scripts/ci/brand_copy_allowlist.txt
(`path-glob :: rule :: text`, with a reason in a comment), or put
`brand-lint: allow` on the line itself.

Stdlib only, no network. Exits 0 when the base ref is missing (warn only).
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ALLOWLIST = ROOT / "scripts" / "ci" / "brand_copy_allowlist.txt"
INLINE_ALLOW = "brand-lint: allow"

# What gets scanned (globs relative to ROOT).
INCLUDE = (
    "web/src/rebrand/**/*.tsx",
    "web/src/rebrand/docs/**/*.md",
    "docs/*.md",
    "docs/tutorials/**/*.md",
    "web/public/llms.txt",
)
EXCLUDE = (
    "*.test.tsx",
    "*/__tests__/*",
    "web/src/rebrand/pages/Admin*.tsx",  # owner-only pages, not public copy
    "web/src/rebrand/pages/admin*.tsx",
)

_W = r"(?<![\w-])"  # left word edge that also refuses a hyphen or identifier char
_E = r"(?![\w-])"

# rule name -> (pattern, what to write instead). Case-insensitive.
RULES: dict[str, tuple[re.Pattern[str], str]] = {
    "letter-grade": (re.compile(_W + r"letter[- ]grades?" + _E, re.I), "two scores, no letter grade"),
    "grade": (re.compile(_W + r"grad(?:e|es|ed|ing)" + _E, re.I), "check / checked / answer"),
    "recompute": (re.compile(_W + r"re-?comput\w*", re.I), "verify offline / check it yourself"),
    "rainbow": (re.compile(_W + r"rainbow\w*", re.I), "the brand gradient, teal to fuchsia"),
    "short-label": (
        re.compile(_W + r"don['’]?t connect" + _E, re.I),
        "the answer in full: Safe to connect / Review before you connect / Do not connect",
    ),
    "hype": (
        re.compile(
            _W
            + r"(?:seamless(?:ly)?|robust(?:ly|ness)?|leverag(?:e|es|ed|ing)|"
            r"unlock(?:s|ed|ing)?|empower(?:s|ed|ing|ment)?|cutting[- ]edge|"
            r"game[- ]changers?|game[- ]changing|revolutioni[sz](?:e|es|ed|ing)|"
            r"delv(?:e|es|ed|ing)|elevat(?:e|es|ed|ing)|harness(?:es|ed|ing)?)"
            + _E,
            re.I,
        ),
        "say what it does",
    ),
}
# A string or JSX text that is only one of these words is a short answer label. Case
# matters: lowercase 'safe' / 'review' are the API's decision values, not copy.
SHORT_LABELS = {"Safe", "Review", "Caution", "Blocked", "SAFE", "REVIEW", "CAUTION", "BLOCKED"}


@dataclass(frozen=True)
class Hit:
    path: str
    line: int
    rule: str
    text: str  # the matched word(s)
    context: str  # the copy it sits in, trimmed

    def key(self) -> tuple[str, str, str]:
        """Identity that survives line moves: rule, matched word, its copy."""
        return (self.rule, self.text.lower(), self.context)


# ---------------------------------------------------------------- extraction

_URL = re.compile(r"https?://\S+|\b[\w.-]+\.(?:com|co|org|io|dev|ai)/\S*")
_INLINE_CODE = re.compile(r"`[^`\n]*`")
_TSX_STRING = re.compile(r"""(['"])((?:\\.|(?!\1)[^\\\n])*)\1""")
_TSX_TEMPLATE = re.compile(r"`([^`]*)`")
_JSX_TEXT = re.compile(r"(?<![=\-])>(?!=)([^<>{}]+)(?=<|\{|$)")
_CODE_LINE = re.compile(r"""[<>{}=;()\[\]'"`]|=>|&&|\|\||,$|^[\w.]+[,:]?$""")
_ATTR_SKIP = re.compile(
    r"""\b(?:className|class|href|src|to|id|key|type|name|rel|target|role|"""
    r"""data-[\w-]+|style|variant|size|path|route|icon|testId)\s*=\s*$"""
)


def _strip_tsx_comments(line: str) -> str:
    line = re.sub(r"/\*.*?\*/", " ", line)
    line = re.sub(r"\{/\*.*?\*/\}", " ", line)
    m = re.search(r"(?<![:'\"\w])//", line)
    return line[: m.start()] if m else line


def tsx_copy(source: str) -> list[tuple[int, str]]:
    """(line number, copy) pairs: string literals with a space, and JSX text."""
    out: list[tuple[int, str]] = []
    in_block = False
    for n, raw in enumerate(source.splitlines(), 1):
        line = raw
        if in_block:
            if "*/" not in line:
                continue
            line = line.split("*/", 1)[1]
            in_block = False
        if "/*" in line and "*/" not in line.split("/*", 1)[1]:
            line = line.split("/*", 1)[0]
            in_block = True
        stripped = line.strip()
        if stripped.startswith(("import ", "export * from", "//")):
            continue
        line = _strip_tsx_comments(line)
        pieces: list[str] = []
        for m in _TSX_STRING.finditer(line):
            if _ATTR_SKIP.search(line[: m.start()]):
                continue
            pieces.append(m.group(2))
        for m in _TSX_TEMPLATE.finditer(line):
            pieces.append(re.sub(r"\$\{[^}]*\}", "", m.group(1)))
        for m in _JSX_TEXT.finditer(line):
            pieces.append(m.group(1))
        # A line of bare JSX text (no tags or code on it) inside an element.
        if stripped and " " in stripped and not _CODE_LINE.search(stripped):
            if not stripped.startswith(("*", "/")):
                pieces.append(stripped)
        for piece in pieces:
            text = piece.strip()
            if not text:
                continue
            if text.strip(".:!·") in SHORT_LABELS:
                out.append((n, text))
                continue
            if " " not in text:  # identifiers, keys, class names, paths
                continue
            out.append((n, text))
    return out


def markdown_copy(source: str) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    fence = False
    for n, line in enumerate(source.splitlines(), 1):
        if line.lstrip().startswith(("```", "~~~")):
            fence = not fence
            continue
        if fence or line.startswith("    ") and not line.lstrip().startswith(("-", "*", "|")):
            continue
        text = _INLINE_CODE.sub(" ", line)
        text = re.sub(r"\]\([^)]*\)", "]", text)  # link targets
        text = re.sub(r"<[^>]+>", " ", text)  # html tags and their attributes
        if text.strip():
            out.append((n, text.strip()))
    return out


def scan_text(path: str, source: str) -> list[Hit]:
    copy = tsx_copy(source) if path.endswith(".tsx") else markdown_copy(source)
    lines = source.splitlines()
    hits: list[Hit] = []
    for n, text in copy:
        if INLINE_ALLOW in lines[n - 1]:
            continue
        clean = _URL.sub(" ", text)
        context = re.sub(r"\s+", " ", clean)[:160]
        if path.endswith(".tsx") and clean.strip(" .:!·") in SHORT_LABELS:
            hits.append(Hit(path, n, "short-label", clean.strip(), context))
            continue
        taken: list[tuple[int, int]] = []
        for rule, (pattern, _fix) in RULES.items():
            for m in pattern.finditer(clean):
                if any(a <= m.start() < b for a, b in taken):
                    continue  # "letter grade" already reported, don't add "grade"
                taken.append((m.start(), m.end()))
                hits.append(Hit(path, n, rule, m.group(0), context))
    return hits


# ---------------------------------------------------------------- files, allowlist


def _glob_re(glob: str) -> re.Pattern[str]:
    """`**/` spans folders, `*` stays inside one; a glob with no slash matches a file name."""
    if "/" not in glob:
        glob = "**/" + glob
    out = ""
    i = 0
    while i < len(glob):
        if glob.startswith("**/", i):
            out += "(?:.*/)?"
            i += 3
        elif glob[i] == "*":
            out += "[^/]*"
            i += 1
        else:
            out += re.escape(glob[i])
            i += 1
    return re.compile(out + r"\Z")


def glob_match(path: str, glob: str) -> bool:
    return bool(_glob_re(glob).match(path))


def _matches(path: str, globs: tuple[str, ...]) -> bool:
    return any(glob_match(path, g) for g in globs)


def is_scanned(path: str) -> bool:
    return _matches(path, INCLUDE) and not _matches(path, EXCLUDE)


def tracked_files() -> list[str]:
    try:
        out = subprocess.run(
            ["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True
        ).stdout
        files = out.splitlines()
    except (OSError, subprocess.CalledProcessError):
        files = [p.relative_to(ROOT).as_posix() for p in ROOT.rglob("*") if p.is_file()]
    return sorted(f for f in files if is_scanned(f))


def load_allowlist(path: Path = ALLOWLIST) -> list[tuple[str, str, str]]:
    entries: list[tuple[str, str, str]] = []
    if not path.is_file():
        return entries
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = [p.strip() for p in line.split("::")]
        while len(parts) < 3:
            parts.append("")
        entries.append((parts[0], parts[1] or "*", parts[2]))
    return entries


def allowed(hit: Hit, entries: list[tuple[str, str, str]]) -> bool:
    for glob, rule, text in entries:
        if not glob_match(hit.path, glob):
            continue
        if rule not in ("*", hit.rule):
            continue
        if text and text.lower() not in hit.context.lower():
            continue
        return True
    return False


def new_hits(base: list[Hit], head: list[Hit]) -> list[Hit]:
    """Hits in head beyond those already in base (counted per key, so moves are free)."""
    budget = Counter(h.key() for h in base)
    fresh: list[Hit] = []
    for h in head:
        k = h.key()
        if budget[k] > 0:
            budget[k] -= 1
        else:
            fresh.append(h)
    return fresh


def _git(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True)


def changed_files(base: str) -> tuple[list[str], str] | None:
    """Scanned tracked files changed since the merge base with `base`."""
    if _git("rev-parse", "--verify", "--quiet", base + "^{commit}").returncode != 0:
        return None
    merge_base = _git("merge-base", base, "HEAD").stdout.strip() or base
    out = _git("diff", "--name-only", "--diff-filter=AMR", merge_base).stdout
    return [f for f in out.splitlines() if is_scanned(f)], merge_base


def file_at(ref: str, path: str) -> str | None:
    r = _git("show", f"{ref}:{path}")
    return r.stdout if r.returncode == 0 else None


# ---------------------------------------------------------------- main


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--base", help="fail on new hits in files changed since this ref")
    ap.add_argument("--changed", action="store_true", help="same as --base origin/main")
    ap.add_argument("--quiet", action="store_true", help="print only the summary and failures")
    args = ap.parse_args(argv)
    base = args.base or ("origin/main" if args.changed else None)

    entries = load_allowlist()
    hits: list[Hit] = []
    for path in tracked_files():
        p = ROOT / path
        if p.is_file():
            hits += [h for h in scan_text(path, p.read_text(encoding="utf-8")) if not allowed(h, entries)]

    if not args.quiet:
        for h in hits:
            print(f"warning: {h.path}:{h.line}: [{h.rule}] \"{h.text}\" -> {RULES.get(h.rule, ('', 'full phrase'))[1]}")
    files = len({h.path for h in hits})
    print(f"brand-copy-lint: {len(hits)} warning(s) in {files} file(s) (existing copy; warn only)")

    if not base:
        return 0
    result = changed_files(base)
    if result is None:
        print(f"brand-copy-lint: base {base!r} not found; warn only")
        return 0
    changed, merge_base = result
    failures: list[Hit] = []
    for path in changed:
        p = ROOT / path
        if not p.is_file():
            continue
        head = [h for h in scan_text(path, p.read_text(encoding="utf-8")) if not allowed(h, entries)]
        old_src = file_at(merge_base, path)
        old = scan_text(path, old_src) if old_src is not None else []
        failures += new_hits(old, head)
    for h in failures:
        print(
            f"error: {h.path}:{h.line}: [{h.rule}] new \"{h.text}\" -> "
            f"{RULES.get(h.rule, ('', 'write the answer in full'))[1]} (see docs/brand/voice-and-words.md)"
        )
    if failures:
        print(
            f"brand-copy-lint: {len(failures)} new banned word(s) in changed files. Fix the copy, "
            "or add a reasoned entry to scripts/ci/brand_copy_allowlist.txt."
        )
        return 1
    print(f"brand-copy-lint: no new hits in {len(changed)} changed file(s) since {base}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
