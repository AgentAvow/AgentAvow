"""Which package.json ``scripts`` can run on a consumer's machine.

npm runs a fixed set of lifecycle scripts when a package is installed as a dependency
(``preinstall`` / ``install`` / ``postinstall``; for a git dependency also the
``prepare`` / ``prepack`` / ``postpack`` family, since npm installs and packs the clone).
Everything else under ``scripts`` (``test:e2e:docker``, ``update-lock:docker``,
``release``) is the maintainer's: it runs only when someone types ``npm run <name>`` in
a checkout. A ``curl … | sh`` in such a script is a build recipe, not something the
package does to the people who install it.

A maintainer script stops being maintainer-only when a consumer script reaches it.
:func:`reachable_scripts` is a deliberately over-approximate closure:

* every script whose name appears as a word in a reachable script's command
  (``npm run X``, ``npm run-script X``, ``yarn X``, ``pnpm X``, ``bun run X``,
  ``node --run X``, ``npm --prefix . run X``, ``cross-env A=1 npm run X``,
  ``run-s X``, ``npm-run-all X``, ``concurrently "npm:X"`` …), glob words
  (``run-p "build:*"``) matched against every name;
* the npm pre/post hooks of every reachable script (``preX`` / ``postX``);
* the scripts npm runs for ``npm pack`` / ``publish`` / ``version`` / ``restart``
  when a reachable script calls one of those;
* every ``<name>:<suffix>`` script of a reached name (run-script-os conventions);
* EVERYTHING, when a reachable script does anything the closure cannot follow. The
  followable set is an allowlist: script runners (``npm run`` …), an interpreter
  running a local file, and build / lint / filesystem tools that cannot run a
  package script. A dependency's bin, ``make``, ``xargs``, a pipe or stdin
  redirect, a subshell, ``sh -c``, inline code (``node -e``), a shell variable or
  command substitution, ``eval``, bash sequence braces, or a read of package.json /
  ``npm_package_*`` all count as "could run any script".

:func:`restore_externally_invoked` then checks the rest of the tree: a local file a
reachable script runs must be present, and if it is, no file in the tree may spawn a
process (or reach one by a computed name); no code or config file may name the
script, match it with a glob, or spawn a package manager with a built name. The last
check is skipped for a nested package.json the root package's ``files`` list never
ships (an editor extension's folder in a CLI repo): see
:func:`unshipped_subpackage`.

Unparseable input (invalid JSON, a duplicate key, a non-string script) answers
``None``: the caller keeps its finding as it was.
"""

from __future__ import annotations

import bisect
import fnmatch
import json
import posixpath
import re
import shlex
from collections.abc import Callable
from dataclasses import dataclass, field

# The scripts npm (or yarn / pnpm) can run for someone who installs the package: as a
# registry dependency (install trio), or as a git dependency (npm installs the clone's
# dev deps and packs it: prepare, prepack, postpack, the npm 6 ``prepublish``, and the
# npm 8+ ``dependencies`` hook of the clone's own install).
CONSUMER_ROOTS = frozenset({
    "preinstall", "install", "postinstall",
    "preprepare", "prepare", "postprepare",
    "prepack", "postpack", "prepublish", "dependencies",
})

# npm subcommands that run named lifecycle scripts beyond the one they are named after.
_VERB_SCRIPTS = {
    "pack": ("prepack", "prepare", "postpack"),
    "publish": ("prepublishOnly", "prepack", "prepare", "postpack", "prepublish",
                "publish", "postpublish"),
    "version": ("preversion", "version", "postversion"),
    "restart": ("prestop", "stop", "poststop", "prerestart", "restart", "postrestart",
                "prestart", "start", "poststart"),
    "start": ("start",),
    "stop": ("stop",),
    "test": ("test",),
    "t": ("test",),
    "tst": ("test",),
    "install": tuple(CONSUMER_ROOTS),
    "i": tuple(CONSUMER_ROOTS),
    "add": tuple(CONSUMER_ROOTS),
    "ci": tuple(CONSUMER_ROOTS),
    "clean-install": tuple(CONSUMER_ROOTS),
    "rebuild": tuple(CONSUMER_ROOTS),
    "rb": tuple(CONSUMER_ROOTS),
}
for _v in ("it", "cit", "sit", "install-test", "install-ci-test", "clean-install-test"):
    _VERB_SCRIPTS[_v] = (*CONSUMER_ROOTS, "test")
# Lifecycle names a verb reaches even when package.json has no script by that name
# (their pre/post hooks still run around npm's default).
_VERB_TARGET_NAMES = frozenset(n for v in _VERB_SCRIPTS.values() for n in v)

# Words are split on shell syntax, quotes and `=` / `,` (``A=x``, ``--scripts=a,b``).
_WORD_SPLIT_RE = re.compile(r"[\s;&|()<>'\"`=,{}\[\]\\]+")
# Something the closure cannot follow: inline code, eval, a shell variable / command
# substitution (``npm run $X``), or a read of package.json / its env projection.
_OPAQUE_RE = re.compile(
    r"\$(?!npm_execpath\b|npm_node_execpath\b)[\w{(]|`|\beval\b|"
    r"\bnode\b[^&|;]*\s(?:-e|--eval|-p|--print)\b|"
    r"\b(?:python3?|perl|ruby|php)\b[^&|;]*\s-[ce]\b|"
    r"\b(?:deno|bun)\s+(?:eval|-e|--eval)\b|"
    r"package\.json|npm_package_|\bnpm\s+pkg\b",
    re.IGNORECASE,
)
_RUNNER_PREFIX_RE = re.compile(r"^(?:npm|yarn|pnpm|bun):")


@dataclass
class ScriptsInfo:
    scripts: dict[str, str]
    # (0-based line, column start, column end) of each script's VALUE string token,
    # quotes included, in the raw text.
    spans: dict[str, tuple[int, int, int]] = field(default_factory=dict)
    _reachable: set[str] | None = None

    @property
    def reachable(self) -> set[str]:
        if self._reachable is None:
            self._reachable = reachable_scripts(self.scripts)
        return self._reachable


class _MalformedError(Exception):
    pass


def _no_dupes(pairs: list[tuple[str, object]]) -> dict:
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise _MalformedError("duplicate key")
    return dict(pairs)


class _Locator:
    """A JSON reader that records where each top-level ``scripts.<name>`` value
    string sits in the raw text."""

    def __init__(self, text: str) -> None:
        self.s = text
        self.i = 0
        self.spans: dict[str, tuple[int, int]] = {}

    def ws(self) -> None:
        while self.i < len(self.s) and self.s[self.i] in " \t\r\n﻿":
            self.i += 1

    def string(self) -> str:
        if self.s[self.i] != '"':
            raise _MalformedError("string")
        start = self.i
        self.i += 1
        while True:
            if self.i >= len(self.s):
                raise _MalformedError("eof")
            ch = self.s[self.i]
            if ch == "\\":
                self.i += 2
                continue
            if ch == "\n":
                raise _MalformedError("newline in string")
            self.i += 1
            if ch == '"':
                break
        return json.loads(self.s[start:self.i])

    def value(self, path: tuple[str, ...]) -> None:
        self.ws()
        if self.i >= len(self.s):
            raise _MalformedError("eof")
        ch = self.s[self.i]
        if ch == "{":
            self.i += 1
            self.ws()
            if self.s[self.i:self.i + 1] == "}":
                self.i += 1
                return
            while True:
                self.ws()
                key = self.string()
                self.ws()
                if self.s[self.i:self.i + 1] != ":":
                    raise _MalformedError("colon")
                self.i += 1
                self.ws()
                start = self.i
                self.value((*path, key))
                if len(path) == 1 and path[0] == "scripts":
                    self.spans[key] = (start, self.i)
                self.ws()
                c = self.s[self.i:self.i + 1]
                self.i += 1
                if c == "}":
                    return
                if c != ",":
                    raise _MalformedError("comma")
        elif ch == "[":
            self.i += 1
            self.ws()
            if self.s[self.i:self.i + 1] == "]":
                self.i += 1
                return
            while True:
                self.value((*path, "[]"))
                self.ws()
                c = self.s[self.i:self.i + 1]
                self.i += 1
                if c == "]":
                    return
                if c != ",":
                    raise _MalformedError("comma")
        elif ch == '"':
            self.string()
        else:
            m = re.compile(r"-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null").match(
                self.s, self.i)
            if not m:
                raise _MalformedError("literal")
            self.i = m.end()


def parse_scripts(text: str) -> ScriptsInfo | None:
    """The ``scripts`` of a package.json and where each value sits, or ``None`` when
    the file is not plain, unambiguous JSON with a string-valued ``scripts`` object."""
    try:
        data = json.loads(text.lstrip("﻿"), object_pairs_hook=_no_dupes)
        loc = _Locator(text)
        loc.value(())
        loc.ws()
        if loc.i != len(text):
            return None
    except (ValueError, _MalformedError, IndexError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None
    scripts = data.get("scripts", {})
    if not isinstance(scripts, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in scripts.items()):
        return None
    line_starts = [0]
    line_starts.extend(m.end() for m in re.finditer("\n", text))
    spans: dict[str, tuple[int, int, int]] = {}
    for name, (a, b) in loc.spans.items():
        ln = bisect.bisect_right(line_starts, a) - 1
        if bisect.bisect_right(line_starts, b - 1) - 1 != ln:
            return None
        spans[name] = (ln, a - line_starts[ln], b - line_starts[ln])
    if set(spans) != set(scripts):
        return None
    return ScriptsInfo(scripts=scripts, spans=spans)


def _brace_expand(word: str, depth: int = 0) -> list[str]:
    """Shell / minimatch brace expansion (``f:{a,b}`` → ``f:a``, ``f:b``)."""
    m = re.search(r"\{([^{}]*)\}", word)
    if not m or depth > 4:
        return [word]
    out: list[str] = []
    for alt in m.group(1).split(","):
        out.extend(_brace_expand(word[:m.start()] + alt + word[m.end():], depth + 1))
        if len(out) > 256:
            break
    return out


def shell_words(cmd: str) -> list[str] | None:
    """The command's words as the shell joins them (``fe"tch"`` / ``fe''tch`` /
    ``fe\\tch`` are one word ``fetch``), or ``None`` when it cannot be tokenized."""
    try:
        lex = shlex.shlex(cmd, posix=True, punctuation_chars=";&|()<>")
        lex.whitespace = " \t\r\n"  # not NBSP: the shell does not split on it
        lex.whitespace_split = True
        return list(lex)
    except ValueError:
        return None


# Commands a reachable script may run without making the closure give up: script
# runners (analysed word by word below), interpreters running a local file (the
# caller checks the tree for that file and for process spawning), and build / lint /
# filesystem tools that cannot run a package script. Anything else (a dependency's
# bin, make, awk, xargs, task, nx, wireit, turbo …) could run any script.
_RUNNERS = frozenset({"npm", "yarn", "pnpm", "bun", "run-s", "run-p", "npm-run-all",
                      "npm-run-all2", "$npm_execpath"})
_RUNNER_SUBCOMMANDS = frozenset({
    "run", "run-script", "rum", "urn", "start", "stop", "test", "t", "tst", "restart",
    "install", "i", "add", "ci", "clean-install", "rebuild", "rb", "pack", "publish",
    "version", "it", "cit", "sit", "install-test", "install-ci-test",
    "clean-install-test",
})
_INERT_TOOLS = frozenset({
    "tsc", "tsup", "tsc-alias", "vite", "rollup", "webpack", "esbuild", "swc", "babel",
    "prettier", "eslint", "biome", "husky", "rimraf", "del-cli", "mkdirp", "copyfiles",
    "cpy", "echo", "true", "false", "exit", "cp", "mv", "rm", "mkdir", "touch", "chmod",
    "ln", "cd", "typedoc", "api-extractor", "ncc", "terser", "uglifyjs", "jest",
    "vitest", "mocha", "playwright", "svelte-kit", "svelte-package", "changeset",
    "is-ci", "node-gyp-build", "tshy", "unbuild", "pkgroll", "microbundle",
})
_SEGMENT_OPS = frozenset({"&&", "||", ";", "&"})
# Of those, the ones that load the package's own JS (a vite / webpack / jest / eslint /
# prettier / babel config, plugins, a binding.gyp build): they run local code, so the
# caller applies the same tree check as for `node file.js`.
_TRULY_INERT = frozenset({"tsc", "echo", "true", "false", "exit", "cp", "mv", "rm",
                          "mkdir", "touch", "chmod", "ln", "cd", "rimraf", "del-cli",
                          "mkdirp", "copyfiles", "cpy", "is-ci", "husky"})
RUNS_PACKAGE_CODE = "\0runs-package-code"


def _segment_ok(seg: list[str], names: list[str]) -> bool:
    """Can the closure follow this simple command (no pipe / redirect-in / subshell)?"""
    i = 0
    while i < len(seg) and re.match(r"^[A-Za-z_]\w*=", seg[i]):
        i += 1  # leading env assignments
    while i < len(seg) and seg[i] in ("cross-env", "env"):
        i += 1
        while i < len(seg) and (re.match(r"^[A-Za-z_]\w*=", seg[i]) or seg[i] == "--"):
            i += 1
    if i >= len(seg):
        return True
    if "/" in seg[i] and not re.match(r"^(?:\./)?node_modules/\.bin/[^/]+$", seg[i]):
        return False  # `./bin/tsc` runs a package file, not the tool its name suggests
    cmd = seg[i].rsplit("/", 1)[-1] if not seg[i].startswith("$") else seg[i]
    rest = [w for w in seg[i + 1:] if not w.startswith("-")]
    if cmd in _INERT_TOOLS:
        return True
    if cmd in ("node", "tsx", "ts-node", "sh", "bash", "zsh", "dash"):
        # Runs a local file (the caller checks the tree for it); `sh -c "<cmd>"` and
        # `sh -s` (commands on stdin) are not followable.
        return not any(w in ("-c", "-s") or re.fullmatch(r"-[a-z]*c[a-z]*", w)
                       for w in seg[i + 1:])
    if cmd in _RUNNERS:
        if cmd in ("run-s", "run-p", "npm-run-all", "npm-run-all2"):
            return True
        if not rest:
            return cmd in ("yarn", "bun", "pnpm")  # bare `yarn` = install
        if rest[0] in _RUNNER_SUBCOMMANDS:
            return True
        # `yarn x` / `pnpm x` / `bun x`: a script name (or glob of one) only.
        return cmd in ("yarn", "pnpm", "bun") and (
            rest[0] in names or "/" in rest[0] or rest[0].endswith(
                (".js", ".mjs", ".cjs", ".ts", ".mts", ".cts")))
    if cmd == "concurrently":
        return all(w.startswith(("npm:", "yarn:", "pnpm:", "bun:")) for w in rest)
    return False


def _followable(words: list[str], names: list[str]) -> bool:
    if any(w in ("|", "|&", "<", "<<", "<<<", "(", ")", "<(") for w in words):
        return False
    seg: list[str] = []
    ws = [*words, ";"]
    i = 0
    while i < len(ws):
        w = ws[i]
        if re.fullmatch(r">>?|>&", w) or (re.fullmatch(r"\d", w) and i + 1 < len(ws)
                                          and re.fullmatch(r">>?|>&", ws[i + 1])):
            # an output redirect and its target (`> /dev/null`, `2>&1`)
            i += 1 if re.fullmatch(r"\d", w) else 0
            i += 2
            continue
        if w in _SEGMENT_OPS or re.fullmatch(r"[;&|<>()]+", w):
            if w not in _SEGMENT_OPS:
                return False
            if seg and not _segment_ok(seg, names):
                return False
            seg = []
        else:
            seg.append(w)
        i += 1
    return True


def _referenced(cmd: str, names: list[str]) -> set[str] | None:
    """Script names a command can run, or ``None`` for "any of them"."""
    if _OPAQUE_RE.search(cmd) or re.search(r"\{[^{}]*\.\.[^{}]*\}", cmd):
        return None  # (bash sequence braces `{h..h}` too)
    words = shell_words(cmd)
    if words is None or not _followable(words, names):
        return None
    out: set[str] = set()
    for word in words:
        cands = {word}
        cands.update(p for p in re.split(r"[=,]", word) if p)
        for c in list(cands):
            cands.update(_brace_expand(c))
        for w in cands:
            w = _RUNNER_PREFIX_RE.sub("", w)
            if w in _VERB_SCRIPTS:
                out.update(_VERB_SCRIPTS[w])
            if any(ch in w for ch in "*?["):
                out.update(n for n in names if fnmatch.fnmatchcase(n, w))
            elif w in names:
                out.add(w)
    # Backstop: a name anywhere in the command once quotes and escapes are gone
    # (names with spaces, `=`, `,`, or anything the word split above misses).
    flat = re.sub(r"[\"'\\]", "", cmd)
    out.update(n for n in names if script_word_re(n).search(flat))
    return out


def reachable_scripts(scripts: dict[str, str],
                      roots: frozenset[str] = CONSUMER_ROOTS) -> set[str]:
    """Every script name that can run when a consumer installs the package (see the
    module docstring). Over-approximate by design: a reached name also reaches its
    npm pre/post hooks (even when the name itself has no script: `npm start` runs
    `prestart` around its default `node server.js`) and every `<name>:<suffix>`
    script (run-script-os picks `postinstall:linux` by convention)."""
    names = list(scripts)
    todo = [n for n in names if n in roots]
    seen: set[str] = set()
    touched: set[str] = set()
    while todo:
        n = todo.pop()
        if n in touched:
            continue
        touched.add(n)
        refs = {f"pre{n}", f"post{n}"}
        refs.update(s for s in names if s.startswith(n + ":"))
        if n in scripts:
            seen.add(n)
            more = _referenced(scripts[n], names)
            if more is None:
                return set(names)
            refs |= more
        todo.extend(r for r in refs if r not in touched and (
            r in scripts or r in _VERB_TARGET_NAMES))
    return seen


def maintainer_scripts_at(info: ScriptsInfo, line_idx: int,
                          spans: list[tuple[int, int]]) -> set[str] | None:
    """The unreachable scripts holding every ``[start, end)`` match span on raw line
    ``line_idx``, or ``None`` when any span is not wholly inside the value of a
    script no consumer path reaches."""
    if not spans:
        return None
    reach = info.reachable
    hit: set[str] = set()
    for a, b in spans:
        owner = None
        for name, (ln, c0, c1) in info.spans.items():
            if ln == line_idx and c0 < a and b < c1:
                owner = name
                break
        if owner is None or owner in reach:
            return None
        hit.add(owner)
    return hit


def script_word_re(name: str) -> re.Pattern[str]:
    """A script name as a whole word (names carry ``:`` ``-`` ``.``)."""
    return re.compile(r"(?<![\w:.\-/@])" + re.escape(name) + r"(?![\w:.\-/])")


PIPE_TO_SHELL = "curl/wget piped to shell"
MAINTAINER_WHY = (
    "Maintainer-only package.json script: npm never runs it when the package is "
    "installed (it is not an install lifecycle script and none of those reaches it). "
    "It runs only when someone types `npm run` for it in a checkout.")

# Code that builds a script name at runtime, or reads package.json's scripts table.
_DYNAMIC_RUN_RE = re.compile(
    r"\b(?:npm|yarn|pnpm|bun|npm_execpath)\b[^\n]{0,60}?\brun(?:-script)?\b\s*"
    r"(?:['\"`]\s*(?:\+|,\s*[A-Za-z_$])|\$\{|\+)|"
    r"\.scripts\s*(?:\[|\.\s*[A-Za-z_$])|npm_package_scripts_|"
    r"\b(?:run-s|run-p|npm-run-all|concurrently)\b[^\n]{0,80}?(?:\+|\$\{)",
)
_RUNNER_LINE_RE = re.compile(
    r"\b(?:npm|yarn|pnpm|bun|node|npx|run-s|run-p|run-all|npm-run-all2?|concurrently|"
    r"wireit|turbo|lerna|nx|npm_execpath)\b|\bnpm:")
_GLOB_WORD_RE = re.compile(r"""['"`\s]((?:npm:|yarn:|pnpm:)?[\w:.\-]*\*[\w:.\-*]*)['"`\s]""")


def mark_maintainer(finding: object, scripts: set[str]) -> None:
    """Downgrade a pipe-to-shell finding that sits in maintainer-only scripts to low,
    remembering what :func:`restore_externally_invoked` puts back."""
    finding._maintainer_restore = (  # type: ignore[attr-defined]
        finding.severity, finding.payload, frozenset(scripts))  # type: ignore[attr-defined]
    finding.severity = "low"  # type: ignore[attr-defined]
    finding.payload = False  # type: ignore[attr-defined]
    finding.remediation = MAINTAINER_WHY  # type: ignore[attr-defined]


# What a registry install runs (no prepare / pack: those run for a git dependency,
# whose tree is the repo, not the published tarball).
REGISTRY_ROOTS = frozenset({"preinstall", "install", "postinstall"})
_LOCAL_FILE_WORD_RE = re.compile(
    r"^(?:\./|\.\./)?[\w@.\-]+(?:/[\w@.\-]+)*\.(?:[cm]?[jt]sx?|sh|bash|zsh|py|rb|pl|ps1)$")


# Programs that run the file named after them (`node scripts/setup`, `sh install`).
_INTERPRETERS = frozenset({
    "node", "nodejs", "sh", "bash", "zsh", "dash", "ksh", "source", ".", "tsx", "ts-node",
    "ts-node-esm", "esno", "esr", "jiti", "bun", "deno", "python", "python3", "ruby",
    "perl", "php", "pwsh", "powershell", "zx", "babel-node", "coffee",
})
# An interpreter's first word that is a subcommand (`bun run x`), not a file.
_SUBCOMMANDS = frozenset({"run", "x", "exec", "test", "install", "i", "add", "build",
                          "eval", "repl", "upgrade", "create", "init", "pm", "link",
                          "task", "-"})
_RESOLVE_SUFFIXES = ("", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".sh", ".py",
                     "/index.js", "/index.mjs", "/index.cjs", "/index.ts")


def _norm(base: str, w: str) -> str | None:
    parts: list[str] = []
    for seg in (base + w).split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if not parts:
                return None
            parts.pop()
        else:
            parts.append(seg)
    return "/".join(parts)


def _script_file_refs(cmd: str, main: str) -> list[str]:
    """Local files a command runs: a word shaped like a script path, or the argument
    of an interpreter (`node scripts/setup`, `node .` = the package's main)."""
    words = shell_words(cmd) or [w for w in _WORD_SPLIT_RE.split(cmd) if w]
    refs: list[str] = []
    for i, w in enumerate(words):
        if not w or w.startswith("-"):
            continue
        if w.rsplit("/", 1)[-1] in _INERT_TOOLS - _TRULY_INERT:
            refs.append(RUNS_PACKAGE_CODE)
            continue
        prev = next((p for p in reversed(words[:i]) if not p.startswith("-")), "")
        if _LOCAL_FILE_WORD_RE.match(w):
            refs.append(w)
        elif prev.rsplit("/", 1)[-1] in _INTERPRETERS and w not in _SUBCOMMANDS:
            refs.append(main or "index.js" if w in (".", "./") else w)
    return refs


def _named_files(info: ScriptsInfo, pkg_path: str, roots: frozenset[str],
                 texts: dict[str, str]) -> tuple[set[str], bool]:
    """``(files a reachable script runs that the tree holds, whether one is missing)``.
    A missing one (a sampled repo scan, a file the fetch skipped, a dependency path)
    is unseen code that could run any script, so the downgrade cannot stand."""
    base = pkg_path.rsplit("/", 1)[0] + "/" if "/" in pkg_path else ""
    have = {p[2:] if p.startswith("./") else p: p for p in texts}
    try:
        main = str(json.loads(texts.get(pkg_path) or "{}").get("main") or "")
    except (ValueError, AttributeError):
        main = ""
    found: set[str] = set()
    missing = False
    for name in reachable_scripts(info.scripts, roots):
        for w in _script_file_refs(info.scripts[name], main):
            if w == RUNS_PACKAGE_CODE:
                found.add(w)
                continue
            p = _norm(base, w)
            hit = next((have[p + s] for s in _RESOLVE_SUFFIXES
                        if p is not None and p + s in have), None)
            if hit is None:
                missing = True
            else:
                found.add(hit)
    return found, missing


# Never executed at install / run time: docs, lockfiles, CI recipes, type
# declarations, media. Everything else (JSON / YAML configs included: wireit, nx
# project.json and Taskfile.yml all name scripts) can run a script.
_DOC_EXTS = frozenset({
    ".md", ".markdown", ".mdx", ".rst", ".txt", ".map", ".css", ".scss", ".svg", ".png",
    ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".woff", ".woff2", ".ttf", ".csv",
    ".license",
})
_LOCKFILES = frozenset({"package-lock.json", "npm-shrinkwrap.json", "yarn.lock",
                        "pnpm-lock.yaml", "bun.lock", "bun.lockb"})
_CI_PARTS = frozenset({".github", ".gitlab", ".circleci", ".buildkite"})
_CI_NAMES = frozenset({".gitlab-ci.yml", ".travis.yml", "azure-pipelines.yml",
                       "appveyor.yml", "bitbucket-pipelines.yml"})


def _is_code_file(path: str) -> bool:
    parts = path.lower().split("/")
    low = parts[-1]
    dot = low.rfind(".")
    ext = low[dot:] if dot != -1 else ""
    if (low in _LOCKFILES or low in _CI_NAMES or re.search(r"\.d\.[cm]?ts$", low)
            or (ext in (".yml", ".yaml") and any(p in _CI_PARTS for p in parts[:-1]))
            or (ext in ("", *_DOC_EXTS) and re.match(
                r"(?:license|licence|copying|changelog|history|authors|notice)\b", low))):
        return False
    return ext not in _DOC_EXTS


# A process spawn: code that could run `npm run <anything>` however the name is built.
_SPAWN_RE = re.compile(
    r"child_process|\bexec(?:Sync|File|FileSync)?\s*\(|\bspawn(?:Sync)?\s*\(|\bfork\s*\(|"
    r"\bexeca\b|\bshelljs\b|\bzx\b|\$`|Bun\.(?:spawn|\$)|Deno\.(?:run|Command)|"
    r"\bsubprocess\b|\bos\.(?:system|popen|exec\w*|spawn\w*)|\bsystem\s*\(|\bpopen\b|"
    r"\bProcessBuilder\b|\bRuntime\.getRuntime|"
    # ...or code that could reach one by a computed name
    r"process\.(?:binding|_linkedBinding|dlopen)|\brequire\s*\(\s*[^'\"`\s)]|"
    r"\bimport\s*\(\s*[^'\"`\s)]|\bFunction\s*\(|\beval\s*\(|\bvm\.\w+|"
    r"__import__|\bimportlib\b|\bgetattr\s*\(")
# A string naming a package manager.
_PM_STRING_RE = re.compile(r"""['"`](?:npm|yarn|pnpm|bun|npx)(?:\.cmd)?(?:['"`]|\s)|"""
                           r"npm_execpath|npm_node_execpath")


ALLOWLIST_WHY = (
    "A tunnel / webhook host listed in a host or origin allowlist (Vite allowedHosts, "
    "Django ALLOWED_HOSTS, CORS origins): the server ACCEPTS requests for it; nothing "
    "here sends data there.")


# ── Files a consumer can run (shared by the dev-tooling and dataset restores) ──
# A shell running a file: `sh x`, `bash -e x`, `zsh x`, `source x`, `. x`, `exec x`.
_SHELL_RUN_RE = re.compile(
    r"""(?:^|[\s;&|(`'"\[,@])(?:(?:ba|z|da|k)?sh|source|exec|\.)\s+(?:-[\w-]+\s+)*"""
    r"""['"]?([^\s;&|)'"`\],]+)""",
    re.MULTILINE)
# A path to a shell script used as a command word. In a shell script every such word
# counts; in a config only on a line that runs something (`command:`, `run:`, `exec`
# …), so a YAML list of paths (vllm's tools/agent/domains.yaml) is not a run.
_SCRIPT_WORD_RE = re.compile(
    r"""(?:^|[\s;&|(`'"\[,@])((?:\.{0,2}/)?[\w.\-/]+\.(?:sh|bash|zsh|ps1)(?![\w.\-/])"""
    r"""|\.{1,2}/[\w.\-/]+)""",
    re.MULTILINE)
_RUN_KEY_LINE_RE = re.compile(
    r"""(?:command|cmd|entrypoint|run|exec|script|start\w*|args)['"]?\s*[:=]""",
    re.IGNORECASE)
_SHELL_FILE_EXTS = frozenset({"", ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd"})
_NON_RUNTIME_DIRS = frozenset({
    "test", "tests", "__tests__", "spec", "docs", "doc", "example", "examples",
    "fixture", "fixtures",
})
_MCP_CONFIG_NAMES = frozenset({"mcp.json", ".mcp.json", "server.json", "smithery.yaml",
                               "smithery.yml"})
_MAKEFILES = frozenset({"makefile", "gnumakefile"})
_MAKE_TARGET_RE = re.compile(r"^([\w.\-]+(?:\s+[\w.\-]+)*)\s*::?(?!=)(.*)$")
_DOCKER_RUN_RE = re.compile(r"^\s*(?:RUN|CMD|ENTRYPOINT)\b", re.IGNORECASE)
_COMPOSE_NAME_RE = re.compile(r"(?:docker-)?compose[\w.\-]*\.ya?ml$")


def _pkg_run_strings(text: str, path: str, texts: dict[str, str],
                     roots: frozenset[str] | None) -> list[str]:
    """package.json: the scripts that run (``roots`` None: every script) and the
    bin / main / module / exports / browser entry points."""
    try:
        data = json.loads(text.lstrip("﻿"))
    except ValueError:
        return []
    if not isinstance(data, dict):
        return []
    out: list[str] = []
    scripts = data.get("scripts")
    if isinstance(scripts, dict):
        table = {k: v for k, v in scripts.items() if isinstance(v, str)}
        names = set(table) if roots is None else reachable_scripts(table, roots)
        out += [table[n] for n in sorted(names) if n in table]
    info = parse_scripts(text) if roots is not None else None
    if info is not None:
        out += sorted(f for f in _named_files(info, path, roots, texts)[0]
                      if f != RUNS_PACKAGE_CODE)

    def walk(v: object) -> None:
        if isinstance(v, str):
            out.append(v)
        elif isinstance(v, dict):
            for x in v.values():
                walk(x)
        elif isinstance(v, list):
            for x in v:
                walk(x)
    for key in ("bin", "main", "module", "exports", "browser"):
        walk(data.get(key))
    return out


def _make_recipes(text: str, targets: frozenset[str]) -> list[str]:
    """The target lines and recipe lines of the named Makefile targets."""
    out: list[str] = []
    take = False
    for ln in text.split("\n"):
        if ln.startswith("\t"):
            if take:
                out.append(ln)
            continue
        m = _MAKE_TARGET_RE.match(ln)
        if m:
            take = bool(set(m.group(1).split()) & targets)
            if take:
                out.append(ln)
        elif ln.strip() and not ln.lstrip().startswith("#"):
            take = False
    return out


def _docker_run_lines(text: str) -> list[str]:
    """RUN / CMD / ENTRYPOINT instructions, continuation lines joined."""
    out: list[str] = []
    cur: list[str] | None = None
    for ln in text.split("\n"):
        if cur is not None:
            cur.append(ln)
        elif _DOCKER_RUN_RE.match(ln):
            cur = [ln]
        if cur is not None and not ln.rstrip().endswith("\\"):
            out.append(" ".join(cur))
            cur = None
    if cur:
        out.append(" ".join(cur))
    return out


def _run_key_lines(text: str) -> list[str]:
    """Config lines that run something: a run-key line (``_RUN_KEY_LINE_RE``) plus,
    when its value is a block list, the items that follow: YAML ``- item`` lines
    (more indented, or ``-`` at the key's indent) until a dedent, or JSON array
    elements until the closing ``]``."""
    out: list[str] = []
    carry: tuple[int, bool] | None = None   # (key indent, JSON array)
    for ln in text.split("\n"):
        ind = len(ln) - len(ln.lstrip())
        if carry is not None:
            key_ind, js = carry
            if js:
                out.append(ln)
                if "]" in ln:
                    carry = None
                continue
            if not ln.strip():
                continue
            if ind > key_ind or (ind == key_ind and ln.lstrip().startswith("- ")):
                out.append(ln)
                continue
            carry = None
        m = _RUN_KEY_LINE_RE.search(ln)
        if m:
            out.append(ln)
            rest = ln[m.end():].strip()
            if not rest or rest in ("|", ">", "|-", ">-"):
                carry = (ind, False)
            elif rest.startswith("[") and "]" not in rest:
                carry = (ind, True)
    return out


def consumer_run_strings(texts: dict[str, str], *, roots: frozenset[str] | None,
                         skip: Callable[[str], bool] = lambda p: False) -> list[str]:
    """Text naming what a consumer of the tree can run, for "is this file run?":
    package.json scripts (``roots``: those reachable from these roots; None: every
    script) and bin / main / exports; a shell running a file in any script or config
    (``sh x``, ``bash x``, ``source x``, ``. x``, ``exec x``, ``./x.sh``); Dockerfile /
    Containerfile RUN / CMD / ENTRYPOINT and compose files; MCP / smithery configs
    (``command`` + ``args``, ``startCommand``); Procfile; the ``install`` / ``all``
    targets of a Makefile; a VS Code task that runs on folder open. Not docs, CI
    recipes, test / example dirs, or files ``skip`` names (the candidates themselves).
    Callers check ``_SPAWN_RE`` code that names a file separately."""
    out: list[str] = []
    for p, t in texts.items():
        if not t or skip(p):
            continue
        parts = p.lower().split("/")
        low = parts[-1]
        if any(x in _NON_RUNTIME_DIRS or x in _CI_PARTS for x in parts[:-1]) \
                or low in _CI_NAMES:
            continue
        if low == "package.json":
            out += _pkg_run_strings(t, p, texts, roots)
            continue
        if low in _MAKEFILES:
            out += _make_recipes(t, frozenset({"install", "all"}))
            continue
        if low == "tasks.json" and ".vscode" in parts[:-1]:
            if "folderOpen" in t:
                out.append(t)
            continue
        if low.startswith(("dockerfile", "containerfile")) or low.endswith(
                (".dockerfile", ".containerfile")):
            out += _docker_run_lines(t)
            continue
        if (low in _MCP_CONFIG_NAMES or low.startswith("claude_desktop_config")
                or _COMPOSE_NAME_RE.match(low) or low == "procfile"):
            out.append(t)
            continue
        dot = low.rfind(".")
        ext = low[dot:] if dot > 0 else ""
        if ext in _DOC_EXTS:
            continue
        if ext == ".mk":
            # An included make fragment: its targets are maintainer targets unless
            # they are install / all.
            out += _make_recipes(t, frozenset({"install", "all"}))
            continue
        out += [m.group(1) for m in _SHELL_RUN_RE.finditer(t)]
        if ext in _SHELL_FILE_EXTS:
            out += [m.group(1) for m in _SCRIPT_WORD_RE.finditer(t)]
        else:
            out += [m.group(1) for ln in _run_key_lines(t)
                    for m in _SCRIPT_WORD_RE.finditer(ln)]
    return out


def _names_file(path: str, strings: list[str]) -> bool:
    """A string names the file: its tree path, or its file name as a word."""
    rx = re.compile(r"(?<![\w.\-])" + re.escape(path.rsplit("/", 1)[-1]) + r"(?![\w\-])")
    return any(path in t or rx.search(t) for t in strings)


DATASET_WHY = (
    "Text in a dataset file (an attack-prompt or evaluation corpus): data the code "
    "reads, not an instruction file and not run by the code found. An agent that reads "
    "the file still sees it, so it is reported as high.")


def _restore_datasets(findings: list, texts: dict[str, str]) -> None:
    """A dataset finding capped at high (``scan._is_dataset_file``) gets its severity
    back when code that can execute something (``_SPAWN_RE``) names the file by path or
    file name, when anything a consumer can run names it (``consumer_run_strings``,
    every package.json script included), or when the file is not in ``texts``
    (unseen).

    Policy (accepted 2026-10-19): an MCP tool or agent that READS a dataset file and
    returns its text to the model is an injection path this check does not follow.
    Such a file stays capped at high (Review), never Safe; it is not restored to
    critical."""
    from src.scanner.scan import _is_dataset_file

    marked = [f for f in findings if getattr(f, "_dataset_restore", None)
              and f.severity == "high" and f.remediation == DATASET_WHY]
    if not marked:
        return
    spawners = [t for p, t in texts.items()
                if t and _is_code_file(p) and not _is_dataset_file(p) and _SPAWN_RE.search(t)]
    runs = consumer_run_strings(texts, roots=None, skip=_is_dataset_file)
    for f in marked:
        path = f.file_path
        if path not in texts or _names_file(path, spawners) or _names_file(path, runs):
            f.severity, f.remediation = f._dataset_restore, ""
            f._dataset_restore = None


HELPER_SCRIPT_WHY = (
    "A helper script pipes a remote script to bash. Nothing in the package runs it (no "
    "install hook, entry point, package script or runtime code names it); it runs only "
    "when a user starts it by hand, so review it before you do.")


def _restore_helper_scripts(findings: list, texts: dict[str, str]) -> None:
    """A helper-script pipe-to-shell capped at high (``scan._is_helper_script``) gets
    its critical back when code that can execute something (``_SPAWN_RE``) names the
    file, when anything a consumer can run names it (``consumer_run_strings`` with
    every package.json script, install / prepare included), or when the file is not in
    ``texts`` (unseen)."""
    from src.scanner.scan import _is_helper_script

    marked = [f for f in findings if getattr(f, "_helper_restore", None)
              and f.severity == "high" and f.remediation == HELPER_SCRIPT_WHY]
    if not marked:
        return
    spawners = [t for p, t in texts.items()
                if t and _is_code_file(p) and not _is_helper_script(p)
                and _SPAWN_RE.search(t)]
    runs = consumer_run_strings(texts, roots=None, skip=_is_helper_script)
    for f in marked:
        path = f.file_path
        # Another helper script that sources / runs this one: over-approximate, any
        # other helper script naming it restores it.
        others = [t for p, t in texts.items() if t and p != path and _is_helper_script(p)]
        if (path not in texts or _names_file(path, spawners) or _names_file(path, runs)
                or _names_file(path, others)):
            f.severity, f.remediation = f._helper_restore, ""
            f._helper_restore = None


# Code that can reach a file without naming it: a directory listing, a glob, or a read
# / import / path built at runtime.
_FIND_FILE_RE = re.compile(
    r"\breaddir(?:Sync)?\b|\bopendir(?:Sync)?\b|\bglob\w*|\blistdir\b|\bscandir\b|"
    r"\bos\.walk\b|\biterdir\b|\brglob\b|\bwalkSync\b|\bfs\.promises\b|"
    r"\b(?:readFile|readFileSync|createReadStream|loadJson|load_json)\s*\(\s*[^'\"`\s)]|"
    r"\bopen\s*\(\s*[^'\"\s)]|\bread_text\s*\(|\bread_bytes\s*\(|\bjson\.load\s*\(|"
    r"\brequire\s*\(\s*[^'\"`\s)]|\bimport\s*\(\s*[^'\"`\s)]|__import__|\bimportlib\b|"
    r"\bwith_name\b|\bjoinpath\b|\bpath\.(?:join|resolve)\b|\bos\.path\.join\b|"
    r"\bPath\s*\(|\b__dirname\b|\b__file__\b|\bimport\.meta\b")
# A shipped stand-in for the tools a pipe runs (a `curl` or `sh` earlier on PATH).
_TOOL_NAMES = frozenset({"curl", "wget", "sh", "bash", "dash", "zsh", "ksh"})


def _test_path(path: str) -> bool:
    from src.scanner.scan import _is_test_fixture_file
    return _is_test_fixture_file(path)


NOT_REACHED, REACHED, NAMED = 0, 1, 2


def _tree_reaches(path: str, texts: dict[str, str], *, exclude: set[str]) -> int:
    """Whether something in the tree can reach ``path`` and run or rewrite what it
    holds, so a lowered pipe-to-shell there gets its severity back (#387 review, round
    3). ``NAMED``: the file is unseen, or a consumer run string, an agent-instruction
    file, a shell script or spawning code names its path or file name. ``REACHED``:
    any of the looser signs below. Over-approximate, the conservative direction:

    * the file is unseen;
    * code that can execute something (``_SPAWN_RE``) names its path, file name, stem,
      or directory, or finds files without naming them (``_FIND_FILE_RE``: a listing,
      a glob, a computed read or import). Test files count only when something a
      consumer runs names them;
    * anything a consumer can run names it (``consumer_run_strings``, install hooks
      included), or an agent-instruction file or another shell script does;
    * any shipped file routes fetches or wraps curl / wget
      (``pipe_shell.routes_elsewhere``: a proxy / config / resolver setting, a
      .curlrc), or the tree ships its own ``curl`` / ``sh``."""
    from src.scanner.package_context import is_agent_instruction_file
    from src.scanner.pipe_shell import routes_elsewhere

    if path not in texts:
        return NAMED
    p = path.rsplit("/", 1)
    name = p[-1]
    stem = name.rsplit(".", 1)[0] if "." in name else name
    parent = p[0] if len(p) == 2 else ""
    words = [w for w in (name, stem, parent, parent.rsplit("/", 1)[-1],
                         path.rsplit(".", 1)[0].replace("/", ".")) if len(w) > 1]
    rx = re.compile(r"(?<![\w\-])(?:" + "|".join(re.escape(w) for w in words)
                    + r")(?![\w\-])")
    runs = consumer_run_strings(texts, roots=None)
    # A consumer's scripts (install hooks, start, bin …) name it: NAMED. Any other
    # package script (`test`, a maintainer script) only REACHED.
    consumer_blob = "\n".join(consumer_run_strings(texts, roots=CONSUMER_ROOTS))
    if path in consumer_blob or rx.search(consumer_blob):
        return NAMED
    run_blob = "\n".join(runs)
    level = REACHED if (path in run_blob or rx.search(run_blob)) else NOT_REACHED
    for p2, t in texts.items():
        if not t or p2 == path or p2 in exclude:
            continue
        low = p2.lower().rsplit("/", 1)[-1]
        if low in _TOOL_NAMES:
            level = REACHED
        if is_agent_instruction_file(p2) or low.rsplit(".", 1)[-1] in ("sh", "bash", "zsh"):
            if path in t or rx.search(t):
                return NAMED
        if not _is_code_file(p2):
            continue
        if _test_path(p2) and not _names_file(p2, runs):
            continue
        if routes_elsewhere(t):
            level = REACHED
        if _SPAWN_RE.search(t):
            if path in t or _names_file(path, [t]):
                return NAMED
            if rx.search(t) or _FIND_FILE_RE.search(t):
                level = REACHED
    return level


def _restore_attack_samples(findings: list, texts: dict[str, str]) -> None:
    """An attack sample lowered to low (``attack_sample.sample_key``, or a reserved-host
    sample in a test, ``pipe_shell.WHY_RESERVED_TEST``) gets back what it would have
    been when the tree can reach it (``_tree_reaches``): its severity before the
    lowering, or in a dataset dir high with the dataset check still to come
    (``_restore_datasets``). A file that is not installed keeps its cap."""
    from src.scanner.attack_sample import WHY
    from src.scanner.pipe_shell import WHY_RESERVED_TEST
    from src.scanner.scan import _is_dataset_file

    marked = [f for f in findings if getattr(f, "_sample_restore", None)
              and f.severity in ("low", "info") and f.remediation in (WHY, WHY_RESERVED_TEST)
              and getattr(f, "installed", True) is not False]
    exclude = {f.file_path for f in marked}
    for f in marked:
        level = _tree_reaches(f.file_path, texts, exclude=exclude - {f.file_path})
        if level == NOT_REACHED:
            continue
        sev, payload, why = f._sample_restore
        if level == NAMED and f.remediation == WHY_RESERVED_TEST:
            # A test sample something a consumer runs names (copied out by an install
            # hook, run on an agent file's say-so): graded as shipped.
            sev, payload = "critical", True
        f._sample_restore = None
        f.severity, f.remediation = sev, why
        f.payload = f.payload or payload
        if sev == "critical" and _is_dataset_file(f.file_path):
            f.severity, f.remediation = "high", DATASET_WHY
            f._dataset_restore = "critical"


def _restore_no_url(findings: list, texts: dict[str, str]) -> None:
    """A host-elided pipe-to-shell lowered to low (``pipe_shell.NO_URL``) gets its
    critical back when the tree can reach the file (``_tree_reaches``: code, a package
    script, an install hook or an agent file that names it or finds files at runtime,
    a routing setting anywhere, or the file unseen). A pipe in a file a hook runs is
    never only a hint (#387 review)."""
    from src.scanner.pipe_shell import WHY_NO_URL

    marked = [f for f in findings if getattr(f, "_no_url_restore", None)
              and f.severity == "low" and f.remediation == WHY_NO_URL]
    exclude = {f.file_path for f in marked}
    for f in marked:
        if _tree_reaches(f.file_path, texts, exclude=exclude - {f.file_path}) != NOT_REACHED:
            f.severity, f.remediation = f._no_url_restore, ""
            f._no_url_restore = None


def restore_skill_lowered(findings: list, texts: dict[str, str]) -> None:
    """The skill path's tree pass: ``skill_scan._scan_text`` restores each file with
    only that file in view, so an attack sample or a host-elided pipe that SKILL.md (or
    another bundled file) runs is put back here with every skill file in view."""
    _restore_attack_samples(findings, texts)
    _restore_datasets(findings, texts)
    _restore_no_url(findings, texts)


def mark_allowlist(finding: object, severity: str, keys: set[str]) -> None:
    """A webhook/tunnel-host match that is an allowlist element (scan.py
    ``_host_allowlist_entry``), reported low until the rest of the tree is checked."""
    finding._allowlist_restore = (severity, frozenset(keys))  # type: ignore[attr-defined]
    finding.remediation = ALLOWLIST_WHY  # type: ignore[attr-defined]


SIGNATURE_WHY = (
    "A request-bin / tunnel host listed as an element of a regex / pattern array that "
    "the file only matches against (a guard's signature list); nothing in the file "
    "sends to it or builds a request from it.")


def mark_signature(finding: object, severity: str, arrays: set[str]) -> None:
    """A webhook/tunnel-host match that is an element of a pattern array no sink reads
    (``signature_lists.signature_array_entry``), reported low until the rest of the
    tree is checked (``restore_signature_hosts``)."""
    finding._signature_restore = (severity, frozenset(arrays))  # type: ignore[attr-defined]
    finding.remediation = SIGNATURE_WHY  # type: ignore[attr-defined]


def _membership_only(text: str, path: str, arrays: set[str]) -> bool:
    """In JS / TS module ``text``, every array is declared once (``const NAME = new
    Set([``, not exported), every other use is a membership test (``NAME.has(x)`` /
    ``NAME.includes(x)``), and the module has no CommonJS export: nothing that imports
    the module can read the array (@agent-native/core's FORBIDDEN_HOST_SUFFIXES)."""
    if not text or not path.lower().endswith(
            (".js", ".mjs", ".ts", ".mts", ".jsx", ".tsx")):
        return False
    if re.search(r"\bmodule\.exports\b|(?<![\w$.])exports\s*[.\[]|\bexport\s+default\b", text):
        return False
    for name in arrays:
        n = re.escape(name)
        decls = re.findall(r"(?m)^[ \t]*(?:const|let|var)\s+" + n + r"\s*=", text)
        uses = len(re.findall(r"(?<![\w$])" + n + r"(?![\w$])", text))
        tests = len(re.findall(r"(?<![\w$.])" + n + r"\s*\.\s*(?:has|includes)\s*\(", text))
        if len(decls) != 1 or uses != 1 + tests or re.search(
                r"\bexport\b(?:\s*\{[^}]*|[^\n;]*)(?<![\w$])" + n + r"(?![\w$])", text):
            return False
    return True


TUNNEL_DATA_WHY = (
    "A tunnel host listed as data in JS / TS code (a prompt placeholder or example, a "
    "bundled Public Suffix List, a host-allowlist suffix) whose holder never reaches a "
    "network call, is never read whole, returned, exported or passed to this package's "
    "own code, in a file whose text nothing in the package reads.")


def mark_tunnel_data(finding: object, severity: str) -> None:
    """A tunnel-host match that is data in its own file (scan.py
    ``_tunnel_host_example`` / ``_bundled_domain_list_entry`` /
    ``_suffix_allowlist_default``), reported low until the rest of the tree is checked
    (``restore_tunnel_data``)."""
    finding._tunnel_data_restore = severity  # type: ignore[attr-defined]
    finding.remediation = TUNNEL_DATA_WHY  # type: ignore[attr-defined]


# A file read as text. `open(` only outside JS, where `window.open(url)` is navigation.
_TEXT_READ_JS_RE = re.compile(
    r"""\b(?:readFile(?:Sync)?|createReadStream|readTextFile(?:Sync)?|openSync"""
    r"""|Bun\s*\.\s*file|readFileStr)\s*\(\s*(?P<arg>[^\n]*)""")
_TEXT_READ_OTHER_RE = re.compile(
    r"""\b(?:open|read_text|read_bytes|readFile\w*|File\.read|fs::read_to_string"""
    r"""|ReadFile|readAllBytes|readString)\s*\(\s*(?P<arg>[^\n]*)""")
# A read of a script's own source over the network or a raw import.
_SOURCE_FETCH_RE = re.compile(
    r"""\bfetch\s*\(\s*(?:import\.meta\.url|document\.currentScript|new\s+URL\s*\("""
    r"""|['"`]\.{0,2}/[^'"`\n]*\.[cm]?[jt]sx?\b)|document\.currentScript\.src"""
    r"""|\?raw\b|\btype\s*:\s*['"]text['"]""")
_DATA_FILE_EXT = (".json", ".md", ".txt", ".yaml", ".yml", ".toml", ".html", ".css",
                  ".csv", ".svg", ".xml", ".lock", ".env", ".ini", ".cfg", ".pem", ".key")


def _reads_text_of(text: str, path: str, stem: str) -> bool:
    """Code file ``text`` may read the text of the file named ``stem``: a file read
    whose path names it or is built at runtime (a variable, a concatenation, a join
    whose only literal is not a data file), a fetch of a script URL or a raw import,
    or a shell command naming it."""
    stem_re = re.compile(r"(?<![\w$-])" + re.escape(stem) + r"(?![\w$-])")
    js = path.lower().endswith((".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx"))
    for rx in (_TEXT_READ_JS_RE,) if js else (_TEXT_READ_JS_RE, _TEXT_READ_OTHER_RE):
        for m in rx.finditer(text):
            arg = m.group("arg")[:300]
            if stem_re.search(arg):
                return True
            lits = re.findall(r"""(['"])([^'"\n]*)\1""", arg)
            first = re.match(r"""\s*(['"])[^'"\n]*\1\s*[,)]""", arg)
            if first:
                continue                          # one plain literal, not this file
            if ("+" in arg.split(")")[0] or "${" in arg or not lits
                    or not any(v.lower().endswith(_DATA_FILE_EXT) for _, v in lits)):
                return True
    for ln in text.splitlines():
        if _SOURCE_FETCH_RE.search(ln) and (stem_re.search(ln) or "import.meta" in ln
                                            or "currentScript" in ln or "new URL" in ln):
            return True
        if re.search(r"\b(?:exec\w*|spawn\w*|system|popen|run)\s*\(", ln) and stem_re.search(ln):
            return True
    return False


def _script_globals(text: str) -> set[str]:
    """Names file ``text`` makes global: an assignment to an undeclared name
    (`cfg = {…}`), and in a classic script (no import / export / require) every
    top-level `var` / `let` / `const` / `function` / `class` (shared by every script
    on the page)."""
    declared = set(re.findall(
        r"\b(?:var|let|const|function\s*\*?|class)\s+([A-Za-z_$][\w$]*)", text))
    out = {n for n in re.findall(r"(?m)^\s*([A-Za-z_$][\w$]*)\s*=(?![=>])", text)
           if n not in declared}
    if not re.search(r"(?m)^\s*(?:import|export)\b|\brequire\s*\(|\bmodule\.exports\b"
                     r"|\bexports\.", text):
        out |= set(re.findall(
            r"(?m)^(?:var|let|const|async\s+function\s*\*?|function\s*\*?|class)\s+"
            r"([A-Za-z_$][\w$]*)", text))
    return out - {"module", "exports", "window", "globalThis", "self", "this", "undefined"}


def restore_tunnel_data(findings: list, texts: dict[str, str]) -> None:
    """A tunnel host relaxed as data is only data while no code reads its file's text
    (`readFileSync(require.resolve('./opts'))`, a runtime path, a raw import) and no
    other file reads a global it sets (:func:`_script_globals`): any code file of the
    tree (this one included) that may restores the finding's severity. A file not in
    ``texts`` restores too."""
    marked = [f for f in findings if getattr(f, "_tunnel_data_restore", None)
              and f.severity == "low" and f.remediation == TUNNEL_DATA_WHY]
    for f in marked:
        stem = f.file_path.rsplit("/", 1)[-1].rsplit(".", 1)[0]
        own = texts.get(f.file_path) or ""
        globs = _script_globals(own)
        glob_rx = (re.compile(r"(?<![\w$.])(?:" + "|".join(map(re.escape, sorted(globs)))
                              + r")(?![\w$])") if globs else None)
        if f.file_path not in texts or any(
                t and _is_code_file(p) and (_reads_text_of(t, p, stem) or (
                    glob_rx is not None and p != f.file_path and glob_rx.search(t)))
                for p, t in texts.items()):
            f.severity, f.remediation = f._tunnel_data_restore, ""
            f._tunnel_data_restore = None


def restore_signature_hosts(findings: list, texts: dict[str, str]) -> None:
    """Another code file of the tree that names the array, or loads this file into its
    own process (``source`` / ``.`` / import / require / from naming it), may send the
    array's hosts: restore the finding's severity. Running the script as a command
    cannot read its arrays. A file not in ``texts`` restores too."""
    marked = [f for f in findings if getattr(f, "_signature_restore", None)
              and f.severity == "low" and f.remediation == SIGNATURE_WHY]
    for f in marked:
        sev, arrays = f._signature_restore
        stem = re.escape(f.file_path.rsplit("/", 1)[-1].rsplit(".", 1)[0])
        alt = "|".join(re.escape(a) for a in sorted(arrays))
        named = r"(?<![\w$])(?:" + alt + r")(?![\w$])"
        loads = (
            r"|(?:^|[;&|]\s*|\bthen\s+|\bdo\s+)(?:source|\.)\s+[^\n;]*" + stem + r"|"
            r"(?:\bimport\b|\brequire\s*\(|\bfrom\b|\bimportlib\b|\brunpy\b)[^\n]*"
            r"(?<![\w$])" + stem + r"(?![\w$])")
        if _membership_only(texts.get(f.file_path) or "", f.file_path, arrays):
            loads = ""      # importing the module cannot reach a private membership Set
        rx = re.compile(named + loads, re.M)
        if f.file_path not in texts or any(
                p != f.file_path and t and _is_code_file(p) and rx.search(t)
                for p, t in texts.items()):
            f.severity, f.remediation = sev, ""
            f._signature_restore = None


SIGNING_WHY = (
    "A credential-derived key object goes only into a signing call of a known library "
    "(solders / solana / @solana/web3.js / tweetnacl / ed25519 / ethers / eth_account); "
    "what is sent is the signed payload, not the key.")


def mark_signing(finding: object, severity: str, names: set[str]) -> None:
    """A credential-file send that is clean only because the key went bare into a
    library signing call (``credential_flow``), reported low until the rest of the
    tree is checked (``restore_signing_relaxed``)."""
    finding._signing_restore = (severity, frozenset(names))  # type: ignore[attr-defined]
    finding.remediation = SIGNING_WHY  # type: ignore[attr-defined]


def restore_signing_relaxed(findings: list, texts: dict[str, str]) -> None:
    """Another code file of the package that defines or reassigns a signer name the
    excuse relied on (``class Transaction``, ``def sign``, ``Transaction.sign = …``,
    ``setattr(..., "sign", …)``) may have replaced the library: restore the finding.
    A file not in ``texts`` restores too."""
    from src.scanner.credential_flow import _redefine_re
    marked = [f for f in findings if getattr(f, "_signing_restore", None)
              and f.severity == "low" and f.remediation == SIGNING_WHY]
    for f in marked:
        sev, names = f._signing_restore
        if f.file_path not in texts or any(
                p != f.file_path and t and _is_code_file(p)
                and any(_redefine_re(n).search(t) for n in names)
                for p, t in texts.items()):
            f.severity, f.remediation = sev, ""
            f._signing_restore = None


def _restore_allowlist_hosts(findings: list, texts: dict[str, str]) -> None:
    """Another file of the tree that reads the allowlist (``settings.ALLOWED_HOSTS``,
    an import of the config) may send to it: restore the finding's severity."""
    marked = [f for f in findings if getattr(f, "_allowlist_restore", None)
              and f.severity == "low" and f.remediation == ALLOWLIST_WHY]
    for f in marked:
        sev, keys = f._allowlist_restore
        # The file's import name: `vite.config` (vite.config.ts), `settings`.
        stem = re.escape(f.file_path.rsplit("/", 1)[-1].rsplit(".", 1)[0])
        key_alt = "|".join(re.escape(k) for k in keys)
        # Reading THIS allowlist from elsewhere: an import of the file (any line that
        # imports / requires and names it), or the key as a property / index /
        # imported name (`settings.ALLOWED_HOSTS`, `cfg["allowedHosts"]`,
        # `import { allowedHosts }`). Another file's own local `const allowedHosts`
        # is a different variable.
        rx = re.compile(
            r"(?:\bimport\b|\brequire\s*\(|\bfrom\b)[^\n]*(?<![\w$])" + stem + r"(?![\w$])|"
            r"[.\[]\s*['\"]?(?:" + key_alt + r")(?![\w$])|"
            r"(?:\bimport\b|\bfrom\b)[^\n]*(?<![\w$])(?:" + key_alt + r")(?![\w$])|"
            r"\{[^}\n]*(?<![\w$])(?:" + key_alt + r")(?![\w$])[^}\n]*\}\s*=\s*require")
        if f.file_path not in texts or any(
                p != f.file_path and t and _is_code_file(p) and rx.search(t)
                for p, t in texts.items()):
            f.severity, f.remediation = sev, ""
            f._allowlist_restore = None


def _restore_dev_tooling(findings: list, texts: dict[str, str],
                         roots: frozenset[str]) -> None:
    """A dev-tooling script (``scan._is_dev_tooling_script``: ``tools/dev/``,
    ``dev/``, ``hack/`` …) is graded like CI tooling only while nothing a consumer runs
    starts it: anything a consumer can run that names the file
    (``consumer_run_strings``: install-reachable npm scripts, bin / main / exports,
    shell lines, Dockerfile / compose, MCP / smithery configs, Procfile, Makefile
    install / all, VS Code folder-open tasks), or code that spawns processes and names
    it, puts it back on the shipped surface. Its findings are then scanned again without the
    downgrade and graded as shipped code (``Finding.payload``)."""
    from src.scanner.scan import _is_dev_tooling_script, _scan_content

    dev = sorted({f.file_path for f in findings
                  if f.file_path and _is_dev_tooling_script(f.file_path)})
    if not dev:
        return
    runs = consumer_run_strings(texts, roots=roots, skip=_is_dev_tooling_script)
    spawners = [t for p, t in texts.items()
                if t and p.rsplit("/", 1)[-1].lower() != "package.json"
                and not _is_dev_tooling_script(p) and _is_code_file(p)
                and _SPAWN_RE.search(t)]
    for path in dev:
        if path not in texts:
            continue
        if not (_names_file(path, runs) or _names_file(path, spawners)):
            continue
        fresh, _p, _s = _scan_content(texts[path], path, dev_tooling_runs=True)
        for f in fresh:
            if f.kind == "defect":
                f.payload = True
        findings[:] = [f for f in findings if f.file_path != path] + fresh


# Workspace / monorepo manifests: with one of these the root install can install a
# nested package, so no sub-package counts as unshipped.
_WORKSPACE_FILES = frozenset({"pnpm-workspace.yaml", "pnpm-workspace.yml", "lerna.json",
                              "rush.json", "nx.json", "turbo.json"})
_GLOB_CHARS = frozenset("*?[{!")
# A namespace import / re-export (`import * as path from "node:path"`, `export * from`)
# is module syntax, not a script glob, even on a line that names `node`.
_STAR_IMPORT_RE = re.compile(r"\b(?:import|export)\s+(?:type\s+)?\*(?=\s*(?:as\b|from\b))")


def _covers(entry: str, sub: str) -> bool:
    """Whether a root ``files`` entry (or a ``main`` / ``bin`` path) can ship anything
    under folder ``sub``. Over-approximate: a glob counts when its static prefix and
    ``sub`` overlap at all."""
    # A Windows separator or a case-insensitive filesystem can still match the folder
    # (`ext\`, `EXT`): compare normalised, case-folded paths.
    e = entry.strip().replace("\\", "/").strip("/").lower()
    sub = sub.lower()
    if not e:
        return True
    # npm resolves `lib/../ext` to `ext`: compare the normalised path.
    e = posixpath.normpath(e)
    if e in (".", "..") or e.startswith("../"):
        return True
    cut = next((i for i, c in enumerate(e) if c in _GLOB_CHARS), None)
    if cut is not None:
        e = e[:cut].rsplit("/", 1)[0] if "/" in e[:cut] else ""
        if not e:
            return True
    return e == sub or sub.startswith(e + "/") or e.startswith(sub + "/")


def unshipped_subpackage(pkg_path: str, texts: dict[str, str]) -> bool:
    """Whether ``pkg_path`` is a nested package.json that the tree's root package
    never ships or installs: the root package.json has a ``files`` list, no entry of
    it (nor ``main`` / ``bin``, which npm always packs) reaches the folder, and the
    tree declares no workspaces. npm packs only ``files`` for a registry install and
    for a git dependency alike, so neither copy holds the folder, and nothing outside
    it can run its scripts there. Any doubt (no root manifest, no ``files``,
    unparseable JSON, a glob touching the folder) answers ``False``."""
    norm = {p[2:] if p.startswith("./") else p: t for p, t in texts.items()}
    path = pkg_path[2:] if pkg_path.startswith("./") else pkg_path
    if "/" not in path or "package.json" not in norm:
        return False
    sub = path.rsplit("/", 1)[0]
    # Only a folder above the sub-package can make it a workspace (a fixture repo
    # elsewhere in the tree cannot).
    parts = sub.split("/")
    above = {"/".join(parts[:i]) for i in range(len(parts))}

    def _dir(p: str) -> str:
        return p.rsplit("/", 1)[0] if "/" in p else ""

    for p, t in norm.items():
        leaf = p.rsplit("/", 1)[-1].lower()
        if _dir(p) not in above:
            continue
        if leaf in _WORKSPACE_FILES:
            return False
        if leaf == "package.json" and t:
            # Parse, don't grep: a JSON escape (`"\u0077orkspaces"`) hides the key from
            # a text test. Unparseable counts as a workspace (doubt keeps the finding).
            try:
                data = json.loads(t.lstrip("\ufeff"))
            except ValueError:
                return False
            if not isinstance(data, dict) or "workspaces" in data:
                return False
    try:
        root = json.loads((norm["package.json"] or "").lstrip("﻿"))
    except ValueError:
        return False
    files = root.get("files") if isinstance(root, dict) else None
    if not isinstance(files, list) or not all(isinstance(x, str) for x in files):
        return False
    shipped = [x for x in files if not x.strip().startswith("!")]
    main, bin_ = root.get("main"), root.get("bin")
    shipped += [main] if isinstance(main, str) else []
    if isinstance(bin_, str):
        shipped.append(bin_)
    elif isinstance(bin_, dict):
        shipped += [v for v in bin_.values() if isinstance(v, str)]
    elif bin_ is not None:
        return False
    # npm also packs every file under `directories.bin`.
    dirs = root.get("directories")
    if isinstance(dirs, dict):
        dbin = dirs.get("bin")
        if isinstance(dbin, str):
            shipped.append(dbin)
        elif dbin is not None:
            return False
    elif dirs is not None:
        return False
    # npm packs the `browser` field's files too (a string, or a map of replacements).
    browser = root.get("browser")
    if isinstance(browser, str):
        shipped.append(browser)
    elif isinstance(browser, dict):
        shipped += [x for kv in browser.items() for x in kv if isinstance(x, str)]
    elif browser is not None:
        return False
    # A local dependency on the folder (`file:ext`, `link:ext`) installs it, and a
    # bundled dependency naming it packs it.
    try:
        sub_name = json.loads((norm.get(path) or "{}").lstrip("﻿")).get("name")
    except (ValueError, AttributeError):
        sub_name = None
    for key in ("dependencies", "devDependencies", "optionalDependencies",
                "peerDependencies", "overrides", "resolutions"):
        deps = root.get(key)
        if deps is None:
            continue
        if not isinstance(deps, dict):
            return False
        for spec in deps.values():
            if not isinstance(spec, str):
                continue
            m = re.match(r"\s*(?:file|link|portal|workspace):(.*)", spec)
            if m and _covers(m.group(1), sub):
                return False
    for key in ("bundleDependencies", "bundledDependencies"):
        bundle = root.get(key)
        if bundle is None or bundle is False:
            continue
        if not isinstance(bundle, list):
            return False
        if any(isinstance(b, str) and (b == sub_name or _covers(b, sub)) for b in bundle):
            return False
    return not any(_covers(x, sub) for x in shipped)


# A package-manager word in a command or a string (`npm`, `pnpm.cmd`, `"yarn"`).
_PM_WORD_RE = re.compile(r"(?<![\w.\-/@])(?:npm|pnpm|yarn|bun|npx|corepack)(?:\.cmd)?(?![\w\-])")
# A package-manager option that picks the folder it runs in.
_PM_DIR_OPT_RE = re.compile(
    r"(?<![\w\-])(?:--prefix|--workspace|-w|--dir|-C|--cwd|--filter|-F)(?:=|\s+)"
    r"""['"]?([^\s'"`;&|)]+)""")
# A shell change of folder (`cd ext &&`, `pushd ./ext`).
_CD_RE = re.compile(r"""(?<![\w\-])(?:cd|pushd)\s+['"]?([^\s'"`;&|)]+)""")
# A spawn option naming the working folder (`{ cwd: path.join(__dirname, 'ext') }`).
_CWD_OPT_RE = re.compile(r"""\bcwd['"]?\s*[:=]\s*([^,}\n]{1,300})""")
# A shell script a command or a string runs (`sh scripts/prep.sh`, `./prep.sh`).
_SH_REF_RE = re.compile(
    r"""(?<![\w.\-/])((?:\.{1,2}/)?[\w@.\-]+(?:/[\w@.\-]+)*\.(?:sh|bash|zsh))(?![\w\-])""")


# A make call in a command, a shell script or a recipe (`make ext`, `make -C ext test`,
# `$(MAKE) -C ext`), with its arguments up to the end of that command.
_MAKE_CALL_RE = re.compile(
    r"""(?<![\w.\-/$])(?:g?make|\$\(MAKE\)|\$\{MAKE\})(?![\w\-])((?:[ \t]+[^\s;&|)`'"]+)*)""")
_MAKEFILE_NAMES = ("GNUmakefile", "makefile", "Makefile")
# A recipe line's prefixes: `-` (ignore errors), `@` (silent), `+` (always run), in any
# combination. make strips them before the shell sees the line.
_RECIPE_PREFIX_RE = re.compile(r"^[-@+\s]+")
# A simple variable assignment (`D = ext`, `D := ext`, `D ::= ext`, `D ?= ext`).
_MAKE_ASSIGN_RE = re.compile(
    r"^(?:override\s+|export\s+)?([A-Za-z_][\w.]*)\s*(?::{1,2}|\?)?=\s*(.*?)\s*$")
_MAKE_VAR_REF_RE = re.compile(r"\$(?:\(([A-Za-z_][\w.]*)\)|\{([A-Za-z_][\w.]*)\})")


def _make_vars(body: str) -> dict[str, str]:
    """The makefile's simple variable assignments (the last one wins; `?=` only when
    unset). Over-approximate: conditionals and target-specific values are not read."""
    out: dict[str, str] = {}
    for ln in body.split("\n"):
        if ln.startswith("\t") or ln.lstrip().startswith("#"):
            continue
        m = _MAKE_ASSIGN_RE.match(ln)
        if m:  # `+=` and `!=` never match
            op_unset = ln[:m.start(2)].rstrip().endswith("?=")
            if op_unset and m.group(1) in out:
                continue
            out[m.group(1)] = m.group(2).split("#", 1)[0].strip()
    return out


def _expand_make_vars(text: str, mvars: dict[str, str]) -> str:
    """``$(NAME)`` / ``${NAME}`` replaced by the makefile's value (a few rounds, for a
    variable defined through another); unknown names stay as they are."""
    for _ in range(4):
        new = _MAKE_VAR_REF_RE.sub(
            lambda m: mvars.get(m.group(1) or m.group(2), m.group(0)), text)
        if new == text:
            break
        text = new
    return text


def _make_calls(text: str) -> list[tuple[str, str | None, list[str]]]:
    """``(folder, makefile, targets)`` for each make call in ``text``: ``-C`` /
    ``--directory`` picks the folder, ``-f`` / ``--file`` the makefile; other options
    and ``VAR=value`` words are skipped."""
    out: list[tuple[str, str | None, list[str]]] = []
    for m in _MAKE_CALL_RE.finditer(text):
        words = m.group(1).split()
        folder, mk, targets, i = "", None, [], 0
        while i < len(words):
            w = words[i]
            if w in ("-C", "--directory", "-f", "--file", "--makefile") and i + 1 < len(words):
                if w in ("-C", "--directory"):
                    folder = _norm(folder + "/" if folder else "", words[i + 1]) or folder
                else:
                    mk = words[i + 1]
                i += 2
                continue
            if w.startswith("--directory=") or (w.startswith("-C") and len(w) > 2):
                v = w.split("=", 1)[1] if w.startswith("--") else w[2:]
                folder = _norm(folder + "/" if folder else "", v) or folder
            elif w.startswith(("--file=", "--makefile=")):
                mk = w.split("=", 1)[1]
            elif not w.startswith("-") and "=" not in w:
                targets.append(w)
            i += 1
        out.append((folder.strip("/"), mk, targets))
    return out


def _make_closure(text: str, cwd: str, have: dict[str, str], texts: dict[str, str],
                  seen: set[tuple[str, str]]) -> list[tuple[str, str]]:
    """``(makefile path, "cd <folder>" + recipe lines)`` for every Makefile target a
    make call in ``text`` (run in folder ``cwd``) reaches, recursive make (``$(MAKE)
    -C sub …``) included. With no target named, make runs the makefile's first one.
    A makefile the tree does not hold adds nothing (make itself fails there)."""
    out: list[tuple[str, str]] = []
    todo = [(cwd, call) for call in _make_calls(text)]
    while todo and len(seen) < _MAX_HOOK_FILES:
        base, (folder, mk, targets) = todo.pop()
        d = _norm(base + "/" if base else "", folder) if folder else base
        if d is None:
            continue
        d = d.strip("/")
        pre = d + "/" if d else ""
        cands = [mk] if mk else list(_MAKEFILE_NAMES)
        path = next((have[p] for c in cands if (p := _norm(pre, c)) in have), None)
        if path is None:
            continue
        body = texts.get(path) or ""
        if not targets:
            first = next((m.group(1).split()[0] for ln in body.split("\n")
                          if not ln.startswith("\t") and (m := _MAKE_TARGET_RE.match(ln))
                          and not m.group(1).startswith(".")), None)
            targets = [first] if first else []
        new = frozenset(t for t in targets if (path, t) not in seen)
        if not new:
            continue
        seen.update((path, t) for t in new)
        lines = _make_recipes(body, new)
        recipe = _expand_make_vars("\n".join(
            _RECIPE_PREFIX_RE.sub("", ln) for ln in lines if ln.startswith("\t")),
            _make_vars(body))
        out.append((path, (f"cd {d}\n" if d else "") + recipe))
        todo += [(d, call) for call in _make_calls(recipe)]
        # Prerequisites run first, from the same makefile.
        deps = [w for ln in lines if not ln.startswith("\t")
                and (m := _MAKE_TARGET_RE.match(ln))
                for w in m.group(2).split(";")[0].split() if w != "|" and "$" not in w]
        if deps:
            todo.append((d, ("", path.rsplit("/", 1)[-1], deps)))
    return out


def _names_folder(value: str, subs: set[str], names: set[str]) -> bool:
    """Whether a folder word (an option value, a ``cd`` target, a ``cwd`` piece) can
    be one of ``subs`` (or a package named in ``names``). Over-approximate: the last
    folder of the word matching the last folder of a sub-package counts."""
    v = value.strip().strip("'\"`").replace("\\", "/").rstrip("/")
    if not v:
        return False
    if v in names:
        return True
    leaf = v.rsplit("/", 1)[-1].lower()
    return any(leaf == s.rsplit("/", 1)[-1].lower() or v.lower() == s.lower()
               or v.lower().startswith(s.lower() + "/") for s in subs)


def _pm_targets_subpackage(text: str, subs: set[str], names: set[str]) -> bool:
    """Whether a hook command or a hook file runs a package manager in one of the
    sub-package folders ``subs``: a ``--prefix`` / ``--workspace`` / ``-w`` / ``--dir``
    / ``-C`` / ``--cwd`` / ``--filter`` option on a package-manager line naming it, a
    ``cd <sub>`` before a package-manager word, or a spawn whose ``cwd`` names it.
    A fixed command (``npm --prefix ext test``) runs that folder's scripts, its
    ``pre`` / ``post`` hooks included. Over-approximate on purpose."""
    if not subs or not _PM_WORD_RE.search(text):
        return False
    for line in text.split("\n"):
        if _PM_WORD_RE.search(line) and any(
                _names_folder(m.group(1), subs, names) for m in _PM_DIR_OPT_RE.finditer(line)):
            return True
    for m in _CD_RE.finditer(text):
        if _names_folder(m.group(1), subs, names) and _PM_WORD_RE.search(text, m.end()):
            return True
    if _SPAWN_RE.search(text):
        for m in _CWD_OPT_RE.finditer(text):
            expr = m.group(1)
            pieces = _STR_PIECE_RE.findall(expr) or re.findall(r"[\w@.\-/]+", expr)
            if any(_names_folder(p, subs, names) for p in pieces):
                return True
    return False


def _root_hooks_run_package_manager(texts: dict[str, str],
                                    subs: frozenset[str] = frozenset()) -> bool:
    """Whether the root package.json's consumer install hooks (``CONSUMER_ROOTS``:
    the install trio plus ``prepare`` / pack, which npm runs in a git dependency's
    full clone before packing, and which a user running ``npm install`` in a clone
    runs too) can run a package manager: a hook command, or a local file it runs
    (transitive local requires included, and shell scripts a command or a spawn
    string runs: ``sh scripts/prep.sh``, ``execSync('./prep.sh')``), that builds a
    script name at runtime, spawns a package manager, or runs a FIXED package-manager
    command inside one of the sub-package folders ``subs``
    (:func:`_pm_targets_subpackage`). Such a hook runs with the whole tree on disk,
    so it can reach an unshipped sub-package's scripts. Any doubt (no or unparseable
    root, a hook file the tree does not hold, a hook running package code, the
    walk's budget exhausted) answers ``True``."""
    norm = {p[2:] if p.startswith("./") else p: p for p in texts}
    if "package.json" not in norm:
        return True
    info = parse_scripts(texts[norm["package.json"]] or "")
    if info is None:
        return True
    names: set[str] = set()
    for s in subs:
        try:
            n = json.loads((texts.get(norm.get(s + "/package.json", "")) or "{}")
                           .lstrip("﻿")).get("name")
        except (ValueError, AttributeError):
            n = None
        if isinstance(n, str) and n:
            names.add(n)

    def risky(t: str) -> bool:
        return bool(_DYNAMIC_RUN_RE.search(t)
                    or (_SPAWN_RE.search(t) and _PM_STRING_RE.search(t))
                    or _pm_targets_subpackage(t, set(subs), names))

    hook_cmds = [info.scripts[n] for n in reachable_scripts(info.scripts, CONSUMER_ROOTS)]
    if any(risky(c) for c in hook_cmds):
        return True
    found, missing = _named_files(info, norm["package.json"], CONSUMER_ROOTS, texts)
    if missing or RUNS_PACKAGE_CODE in found:
        return True
    # Makefile targets a hook runs (`make ext`): their recipe lines are read like a
    # shell script, in the folder make runs them in.
    made: list[tuple[str, str]] = []   # (makefile path, recipe text), not yet read
    make_seen: set[tuple[str, str]] = set()

    def follow_make(text: str) -> None:
        made.extend(_make_closure(text, "", norm, texts, make_seen))

    for c in hook_cmds:
        follow_make(c)
    todo, seen = list(found), set(found)
    while todo or made:
        if made:
            path, text = made.pop()
        else:
            path = todo.pop()
            text = texts.get(path) or ""
        if risky(text):
            return True
        follow_make(text)
        base = path.rsplit("/", 1)[0] + "/" if "/" in path else ""
        refs = [(base, rel) for rel in _local_refs(text)]
        # Shell scripts it runs: a spawn string or a shell line resolves against the
        # working folder (the package root under npm) or the file's own folder.
        for rel in _SH_REF_RE.findall(text):
            refs += [("", rel), (base, rel)]
        if path.endswith(_SH_FILE_EXTS):
            for ln in text.split("\n"):
                for w in _script_file_refs(ln, ""):
                    if w != RUNS_PACKAGE_CODE:
                        refs += [("", w), (base, w)]
        for b, rel in refs:
            hit = _resolve(norm, b, rel)
            if hit is not None and hit not in seen:
                if len(seen) >= _MAX_HOOK_FILES:
                    return True
                seen.add(hit)
                todo.append(hit)
    return False


def restore_externally_invoked(findings: list, texts: dict[str, str], *,
                               registry_artifact: bool = False) -> None:
    """Undo the maintainer-script downgrade of a pipe-to-shell finding when the
    package.json closure alone cannot rule a consumer path out: another file of the
    tree can run the script (a postinstall's ``node setup.js`` calling ``npm run
    fetch``), or a reachable install script runs a local file the tree does not hold.
    Over-approximate: any code file naming the script as a word, matching it with a
    glob word, or building a script name at runtime restores the finding.

    ``registry_artifact``: ``texts`` is a published tarball, where npm runs only the
    install trio; elsewhere (a repo / local tree) the git-dependency roots count too.

    In a repo / local tree, a sub-package the root never ships
    (:func:`unshipped_subpackage`) skips the tree-wide "some file builds a script name
    at runtime" signal, unless the ROOT package's own install-hook closure
    (:func:`_root_hooks_run_package_manager`) can run a package manager. A registry
    install never has the folder. A git dependency does: npm runs ``prepare`` in the
    full clone before it packs, and a user who clones and runs ``npm install`` has the
    whole tree too, so a root hook that runs ``npm`` with a computed script name and
    working directory can reach the folder's scripts. Without such a root hook, other
    code that spawns ``npm`` runs only when someone runs it from a checkout. The
    sub-package's own install hooks, a hook file of its own beside any spawner, and
    any code naming the script still restore the finding.
    Every caller of ``_scan_content`` that can see a package.json must call this."""
    _restore_allowlist_hosts(findings, texts)
    restore_signature_hosts(findings, texts)
    restore_tunnel_data(findings, texts)
    restore_signing_relaxed(findings, texts)
    _restore_attack_samples(findings, texts)
    _restore_datasets(findings, texts)
    _restore_helper_scripts(findings, texts)
    _restore_no_url(findings, texts)
    _restore_dev_tooling(findings, texts,
                         REGISTRY_ROOTS if registry_artifact else CONSUMER_ROOTS)
    # (A finding a later pass already capped further, e.g. to info in an uninstalled
    # or test-dir file, keeps that cap.)
    marked = [f for f in findings if getattr(f, "_maintainer_restore", None)
              and f.severity == "low" and f.remediation == MAINTAINER_WHY]
    if not marked:
        return
    roots = REGISTRY_ROOTS if registry_artifact else CONSUMER_ROOTS
    missing: dict[str, bool] = {}
    named: set[str] = set()
    own_named: dict[str, set[str]] = {}
    unshipped: dict[str, bool] = {}
    marked_paths = {f.file_path for f in marked}
    for path in marked_paths:
        unshipped[path] = not registry_artifact and unshipped_subpackage(path, texts)
    subs = frozenset(p[2:].rsplit("/", 1)[0] if p.startswith("./") else p.rsplit("/", 1)[0]
                     for p in marked_paths if unshipped[p])
    # The root's install hooks run with the folder on disk: no exemption.
    root_runs_pm = bool(subs) and _root_hooks_run_package_manager(texts, subs)
    for path in marked_paths:
        if unshipped[path]:
            unshipped[path] = not root_runs_pm
        info = parse_scripts(texts[path]) if texts.get(path) else None
        if info is None:
            missing[path] = True
            continue
        found, missing[path] = _named_files(info, path, roots, texts)
        own_named[path] = found
        named |= found
    code: list[str] = []
    for p, t in texts.items():
        if not t or not (p in named or _is_code_file(p)):
            continue
        if p in missing and p.rsplit("/", 1)[-1].lower() == "package.json":
            # The file's own scripts table was the closure's input; the rest of it
            # (a wireit block, a config) can still name a script.
            try:
                data = json.loads(t.lstrip("﻿"))
                data.pop("scripts", None)
                t = json.dumps(data)
            except (ValueError, AttributeError):
                pass
        code.append(t)
    spawners = [t for t in code if _SPAWN_RE.search(t)]
    # Code that spawns a package manager can build any script name at runtime
    # (`'fe' + 'tch'`, `['run'].concat(...)`), and a reachable script that runs a
    # local file hands the install to code that, if anything in the tree spawns, may
    # do the same (transitive requires included).
    dynamic = (any(_DYNAMIC_RUN_RE.search(t) for t in code)
               or any(_PM_STRING_RE.search(t) for t in spawners))
    if spawners and named:
        for path in missing:
            # An unshipped sub-package answers only for the files its OWN install
            # hooks run (another package's hook files never reach its scripts).
            if not unshipped[path] or own_named.get(path):
                missing[path] = True
    # Glob words (`run-p "build:*"`) count anywhere; a bare `*` / `**` (match every
    # script) only on a line that names a script runner, since elsewhere it is a
    # doc-comment margin or a multiplication.
    globs = {_RUNNER_PREFIX_RE.sub("", g) for t in code for g in _GLOB_WORD_RE.findall(t)
             if g.strip("*")}
    globs |= {_RUNNER_PREFIX_RE.sub("", g) for t in code for ln in t.split("\n")
              if _RUNNER_LINE_RE.search(ln)
              and not ln.lstrip().startswith(("*", "/*", "//", "#"))
              for g in _GLOB_WORD_RE.findall(f" {_STAR_IMPORT_RE.sub(' ', ln)} ")}
    for f in marked:
        sev, payload, owners = f._maintainer_restore
        path = f.file_path
        if (missing[path] or (dynamic and not unshipped[path]) or any(
                any(script_word_re(n).search(t) for t in code)
                or any(fnmatch.fnmatchcase(n, g) for g in globs) for n in owners)):
            f.severity, f.payload, f.remediation = sev, payload, ""
            f._maintainer_restore = None


# ---------------------------------------------------------------------------
# Install hooks whose code is suspicious, not just present (benchmark triage cause 2)
# ---------------------------------------------------------------------------

_JS_FILE_EXTS = (".js", ".mjs", ".cjs", ".ts", ".mts", ".cts")
_SH_FILE_EXTS = (".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd")
_STR = r"""['"`][^'"`\n]{0,300}['"`]"""
_LOCAL_IMPORT_RE = re.compile(
    # path.join|resolve(__dirname, 'lib', 'x.js'), also on require('path') inline (first,
    # so the inner `require('path')` is not taken as a plain require)
    r"""(?:\bpath|require\s*\(\s*['"](?:node:)?path['"]\s*\))\s*\.\s*(?:join|resolve)\s*\("""
    rf"""\s*__dirname((?:\s*,\s*{_STR}){{1,8}})\s*\)"""
    # require('./x') / import … from './x' / require('./' + 'x') (literal pieces only)
    rf"""|(?:require\s*\(\s*|from\s+|import\s*\(\s*|import\s+)({_STR}(?:\s*\+\s*{_STR}){{0,8}})"""
    # require(__dirname + '/x.js') / `${{__dirname}}/x`
    r"""|__dirname\s*\+\s*['"`]/([^'"`\s]{1,300})['"`]"""
    r"""|\$\{\s*__dirname\s*\}/([^'"`\s$]{1,300})`""")
_DIRNAME_TMPL_RE = re.compile(r"^\$\{\s*__dirname\s*\}/")
_STR_PIECE_RE = re.compile(r"""['"`]([^'"`\n]{0,300})['"`]""")
# How far the hook's own requires are followed (transitively, local files only), and
# how much of the package the walk and the signal read may cover. Past the signal
# budget, the files that look most suspicious are read first (a hook cannot hide its
# payload behind dozens of dummy requires).
_MAX_HOOK_DEPTH = 4
_MAX_HOOK_FILES = 400
_MAX_WALK_BYTES = 32 * 1024 * 1024
_MAX_SIGNAL_BYTES = 16 * 1024 * 1024
_SUSPECT_WORDS = ("hostname", "userInfo", "networkInterfaces", "eval", "Function(", "_0x",
                  "fromCharCode", "atob", "_authToken", "systemd", "crontab", "oast",
                  "pipedream", "webhook", "whoami", "process.env", "base64")


def _local_refs(text: str) -> list[str]:
    """Relative paths a JS file loads from its own package, as plain ``./x`` strings."""
    out: list[str] = []
    for m in _LOCAL_IMPORT_RE.finditer(text):
        joined, lit, plus, tmpl = m.groups()
        if lit is not None:
            rel = _DIRNAME_TMPL_RE.sub("./", "".join(_STR_PIECE_RE.findall(lit)))
            if not rel.startswith(("./", "../")):
                continue
        elif plus is not None or tmpl is not None:
            rel = "./" + (plus if plus is not None else tmpl)
        else:
            parts = [p.strip("/") for p in _STR_PIECE_RE.findall(joined) if p.strip("/.")]
            if not parts:
                continue
            rel = "./" + "/".join(parts)
        out.append(rel)
    return out
_HOOK_NAME_RE = re.compile(r"^npm '([\w-]+)' lifecycle script \(auto-runs on install\)$")


def _resolve(have: dict[str, str], base: str, word: str) -> str | None:
    p = _norm(base, word[2:] if word.startswith("./") else word)
    if p is None:
        return None
    return next((have[p + s] for s in _RESOLVE_SUFFIXES if p + s in have), None)


def _hook_code(scripts: dict[str, str], hook: str, main: str,
               texts: dict[str, str]) -> tuple[list[str], list[str]]:
    """(shell command strings, local file paths) an install hook runs: the hook, the
    scripts it names (``npm run x``), the local files those run, and the local files
    those files ``require`` / ``import`` (transitively, up to ``_MAX_HOOK_DEPTH`` levels
    and ``_MAX_HOOK_FILES`` files). Under-approximate on purpose: this only ever RAISES
    a finding, so an unfollowable command adds nothing."""
    have = {p[2:] if p.startswith("./") else p: p for p in texts}
    names = list(scripts)
    todo, seen = [hook], set()
    cmds: list[str] = []
    files: list[str] = []
    while todo:
        n = todo.pop()
        if n in seen or n not in scripts:
            continue
        seen.add(n)
        cmds.append(scripts[n])
        todo.extend(_referenced(scripts[n], names) or ())
        for w in _script_file_refs(scripts[n], main):
            hit = _resolve(have, "", w) if w != RUNS_PACKAGE_CODE else None
            if hit is not None and hit not in files:
                files.append(hit)
    from src.scanner.install_signals import MAX_SIGNAL_TEXT

    frontier = list(files)
    seen_files = set(files)
    walked = 0
    core: list[str] = list(files)  # run directly, plus their first level of requires
    for depth in range(_MAX_HOOK_DEPTH):
        nxt: list[str] = []
        for path in frontier:
            if not path.endswith(_JS_FILE_EXTS) or walked > _MAX_WALK_BYTES:
                continue
            text = (texts.get(path) or "")[:MAX_SIGNAL_TEXT]
            walked += len(text)
            base = path.rsplit("/", 1)[0] + "/" if "/" in path else ""
            for rel in _local_refs(text):
                hit = _resolve(have, base, rel)
                if hit is not None and hit not in seen_files \
                        and len(files) < _MAX_HOOK_FILES:
                    seen_files.add(hit)
                    files.append(hit)
                    nxt.append(hit)
        if depth == 0:
            core.extend(nxt)
        if not nxt:
            break
        frontier = nxt
    return cmds, files, core


def _signal_order(files: list[str], core: list[str], texts: dict[str, str]) -> list[str]:
    """The files to read for signals. ``core`` (what the hook runs directly and its
    first level of requires) is always read; the rest within ``_MAX_SIGNAL_BYTES``,
    the ones carrying the most suspect words first. Each file is charged only for what
    the signal read takes of it (``MAX_SIGNAL_TEXT``), so huge padding files cannot
    use the budget up."""
    from src.scanner.install_signals import MAX_SIGNAL_TEXT, clip

    def cost(p: str) -> int:
        return min(len(texts.get(p) or ""), MAX_SIGNAL_TEXT)

    rest = [p for p in files if p not in set(core)]
    used = sum(cost(p) for p in core)
    if used + sum(cost(p) for p in rest) <= _MAX_SIGNAL_BYTES:
        return [*core, *rest]

    def score(p: str) -> int:
        t = clip(texts.get(p) or "")
        return -sum(w in t for w in _SUSPECT_WORDS)

    out = list(core)
    for p in sorted(rest, key=score):
        if used + cost(p) > _MAX_SIGNAL_BYTES:
            continue
        out.append(p)
        used += cost(p)
    return out


def escalate_suspicious_install_hooks(findings: list, texts: dict[str, str]) -> None:
    """Raise a root package.json's medium ``install_hook`` finding to high when the
    code the hook runs is suspicious, not merely present (``src.scanner.install_signals``:
    host / user recon plus a network call, an out-of-band callback host, an obfuscated
    payload). An ordinary build, banner or binary download keeps its medium."""
    from src.scanner.install_signals import (
        js_signals,
        py_signals,
        shell_signals,
        suspicious_reason,
    )

    hooks = [f for f in findings if getattr(f, "category", "") == "install_hook"
             and getattr(f, "file_path", "") == "package.json"
             and getattr(f, "severity", "") == "medium"
             and _HOOK_NAME_RE.match(getattr(f, "name", "") or "")]
    if not hooks or not texts.get("package.json"):
        return
    try:
        data = json.loads(texts["package.json"].lstrip("﻿"))
    except ValueError:
        return
    scripts = data.get("scripts") if isinstance(data, dict) else None
    if not isinstance(scripts, dict):
        return
    scripts = {k: v for k, v in scripts.items() if isinstance(k, str) and isinstance(v, str)}
    main = data.get("main") if isinstance(data.get("main"), str) else ""
    cache: dict[str, set[str]] = {}  # a file run by several hooks is read once

    def file_signals(p: str) -> set[str]:
        if p not in cache:
            text = texts.get(p) or ""
            low = p.lower()
            if low.endswith(_SH_FILE_EXTS):
                cache[p] = shell_signals(text)
            elif low.endswith(".py"):
                cache[p] = py_signals(text)
            else:
                cache[p] = js_signals(text)
        return cache[p]

    for f in hooks:
        hook = _HOOK_NAME_RE.match(f.name).group(1)
        cmds, files, core = _hook_code(scripts, hook, main, texts)
        signals: set[str] = set()
        for c in cmds:
            signals |= shell_signals(c)
        for p in _signal_order(files, core, texts):
            signals |= file_signals(p)
        reason = suspicious_reason(signals)
        if reason:
            f.severity = "high"
            f.name = f"npm '{hook}' lifecycle script ({reason})"
