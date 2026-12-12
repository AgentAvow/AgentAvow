"""Phase 2 — scan the PUBLISHED artifact + detect repo↔artifact drift.

Runs the SAME 14-category static engine (:func:`src.scanner.scan._scan_content`)
over the unpacked artifact tree, adds the artifact-only attack surface that
repo-only scanning is structurally blind to:

  * **Install/build-time exec** — npm ``scripts.preinstall/install/postinstall``
    in the PACKAGED ``package.json`` (reuses ``_scan_install_hooks``); PyPI
    ``setup.py`` code that runs at ``pip install`` time from an sdist, detected by
    **AST** (``os.system`` / ``subprocess`` / ``eval`` / ``exec`` / network / a
    custom ``cmdclass``) — never executed.
  * **Repo↔artifact drift** — files present in the artifact but absent from the
    repo (``added_files``), or present with different content (``modified_files``),
    plus ``has_install_hook``. Suspicious added *source* files raise findings — the
    exact "clean repo, poisoned tarball" tell (event-stream, ctx, xz-utils).

Everything here is **static** (no execution), **feature-flagged**
(``settings.scanner_scan_artifact``, default False), and **fail-open**: any
fetch/unpack error returns ``ok=False`` and the caller keeps the repo-only grade.
"""
from __future__ import annotations

import ast
import asyncio
import json
import logging
import re
from dataclasses import dataclass, field
from pathlib import Path

import httpx

from src.scanner.artifact_fetch import (
    ArtifactFetchError,
    ArtifactFetchResult,
    fetch_npm_artifact,
    fetch_pypi_artifact,
)

logger = logging.getLogger(__name__)

# Registry snapshot date pinned into coverage.db_snapshots (recompute discipline).
from datetime import datetime, timezone  # noqa: E402


def _registry_snapshot() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


@dataclass
class ArtifactScanResult:
    """Outcome of an artifact fetch+scan+drift pass (fail-open)."""

    ok: bool = False
    ecosystem: str = ""
    name: str = ""
    version: str = ""
    kind: str = ""
    digest: str | None = None            # "sha256:..." of the artifact bytes
    download_url: str | None = None
    findings: list = field(default_factory=list)   # list[scan.Finding]
    files_scanned: int = 0
    unpacked_size: int = 0
    file_count: int = 0
    # Members the bounded unpack left out ({count, bytes, scannable, reasons, examples});
    # empty when the artifact was read whole.
    skipped: dict = field(default_factory=dict)
    drift: dict = field(default_factory=dict)
    registry_snapshot: str | None = None
    error: str | None = None


# Files whose presence-only in the artifact (not the repo) is a strong injection
# tell: real executable/source code, not generated metadata/build noise.
_DRIFT_SOURCE_EXTS = frozenset({
    ".py", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx",
    ".sh", ".bash", ".rb", ".go", ".rs", ".php", ".pl", ".ps1",
})
# Never treat these as suspicious "added" files — they are normally generated at
# pack time and legitimately absent from the repo.
_DRIFT_IGNORE_NAMES = frozenset({
    "package.json", "package-lock.json", "npm-shrinkwrap.json",
    "pkg-info", "metadata", "record", "wheel", "top_level.txt",
    "setup.cfg", "requires.txt", "sources.txt", "entry_points.txt",
})
_DRIFT_IGNORE_DIR_MARKERS = ("dist-info", "egg-info")

# Directories/files a BUILD STEP normally emits — compiled/bundled output that is
# expected to be present in the published package but absent from (or different in)
# the git source. A TS package ships dist/*.js built from src/*.ts; that path-level
# difference is NOT a poisoned-tarball signal. The CONTENT of these files is still
# scanned for malware by scan_artifact_files — this only suppresses the path-drift
# FINDING, so a compiled package doesn't get a spurious HIGH "ships N files" drift.
_BUILD_OUTPUT_DIR_SEGMENTS = frozenset({
    "dist", "build", "_build", "es", "esm", "cjs", "umd", "out",
    "target", "bundle", "bundles", ".next", "__generated__", "generated",
})
# Build-output folder names that count only at the top of the package (sindresorhus/*
# and others compile TypeScript into ./distribution/).
_BUILD_OUTPUT_TOP_DIRS = frozenset({"distribution"})
_BUILD_OUTPUT_SUFFIXES = (
    ".min.js", ".min.css", ".map", ".js.map", ".css.map",
    ".d.ts", ".d.mts", ".d.cts",
)


def _is_fixed_build_output(path: str) -> bool:
    """True for a file a build step normally produces (compiled/bundled/generated),
    so its path-level difference from the git source is expected, not injection."""
    low = path.lower()
    if low.endswith(_BUILD_OUTPUT_SUFFIXES):
        return True
    parts = Path(low).parts
    if len(parts) > 1 and parts[0] in _BUILD_OUTPUT_TOP_DIRS:
        return True
    return any(seg in _BUILD_OUTPUT_DIR_SEGMENTS for seg in parts)


def content_scan_mode(path: str, *, is_npm: bool, is_wheel: bool,
                      run_min: frozenset[str] | set[str] = frozenset(),
                      py_pkg_dirs: frozenset[str] | set[str] = frozenset()) -> str:
    """How :func:`scan_artifact_files` reads one file of a published package: ``"full"``,
    ``"payload"`` (read for payload-shaped findings only; anything else there is
    informational, like test files) or ``"skip"``. The single rule both the content scan
    and the drift check use, so a file drift treats as build output is always read.

    * A published package IS the installed tree, so ``dist/`` and ``build/`` are read in
      every ecosystem. npm reads them in full (they are the code that runs); elsewhere
      (a Python package's bundled frontend, a leftover build tree) for payloads.
    * A ``.min.`` file the package visibly runs (``run_min``) is read in full; any other
      minified file for payloads (a loader can build its path at runtime).
    * A ``.py`` file in a Python package folder (one with ``__init__.py``,
      ``py_pkg_dirs``) is read in full even under ``build/`` or ``dist/``: that is
      importable code (pip's ``_internal/operations/build``), not build output.
    * Other folders in ``SKIP_DIRS`` and binary extensions are skipped, as before.
    """
    from src.scanner.scan import (
        SKIP_DIRS,
        SKIP_EXTENSIONS,
        _is_git_config_file,
        _is_git_hook_file,
    )

    if _is_git_config_file(path) or _is_git_hook_file(path):
        return "full"
    p = Path(path)
    name = p.name.lower()
    dirs = list(p.parts[:-1])
    if is_wheel and dirs and dirs[0] in SKIP_DIRS and not dirs[0].startswith("."):
        dirs = dirs[1:]  # a wheel's top folder is the importable package itself
    in_build = any(d in ("dist", "build") for d in dirs)
    dirs = [d for d in dirs if d not in ("dist", "build")]
    if name in SKIP_DIRS or any(d in SKIP_DIRS for d in dirs):
        return "skip"
    if p.suffix.lower() in SKIP_EXTENSIONS:
        return "skip"
    if ".min." in name and path not in run_min:
        return "payload"
    if in_build and not is_npm:
        if p.suffix.lower() == ".py" and str(p.parent) in py_pkg_dirs:
            return "full"
        return "payload"
    return "full"


# The repo's own committed tsconfig names where its TypeScript compiles to
# (``compilerOptions.outDir``). Read from GIT, never from the published package: a
# poisoned tarball controls its own package.json and could label an injected folder
# as build output, but it cannot change what the repo committed.
TSCONFIG_NAMES = ("tsconfig.json", "tsconfig.build.json")
_OUTDIR_REFUSED = frozenset({"", ".", "src", "source", "lib", "node_modules", "test", "tests"})


def _skip_ws_and_comments(text: str, i: int) -> int:
    """Index of the next character after whitespace and // or /* */ comments."""
    n = len(text)
    while i < n:
        if text[i] in " \t\r\n":
            i += 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
        else:
            break
    return i


def _strip_jsonc(text: str) -> str:
    """tsconfig is JSON with comments and trailing commas. Drop // and /* */ comments
    and trailing commas before } or ], never inside strings."""
    out: list[str] = []
    i, n, in_str = 0, len(text), False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
        elif c == '"':
            in_str = True
            out.append(c)
            i += 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
        elif c == ",":
            j = _skip_ws_and_comments(text, i + 1)
            if j < n and text[j] in "}]":  # trailing comma: drop it
                i += 1
                continue
            out.append(c)
            i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def tsconfig_out_dir(text: str | None) -> str | None:
    """``compilerOptions.outDir`` from a tsconfig, normalised to a lowercase
    repo-relative folder ("./distribution/" -> "distribution"). None when absent,
    unparsable, absolute, escaping the repo, or a folder that is never build output."""
    if not text:
        return None
    try:
        doc = json.loads(_strip_jsonc(text.lstrip("\ufeff")))
    except (ValueError, RecursionError):
        return None
    opts = doc.get("compilerOptions") if isinstance(doc, dict) else None
    raw = opts.get("outDir") if isinstance(opts, dict) else None
    if not isinstance(raw, str):
        return None
    d = raw.strip().replace("\\", "/")
    if d.startswith("/") or ":" in d:  # absolute or a drive letter: not a repo folder
        return None
    segs = [x for x in d.lower().split("/") if x not in ("", ".")]
    if not segs or ".." in segs:
        return None
    d = "/".join(segs)
    if d in _OUTDIR_REFUSED:
        return None
    from src.scanner.scan import SKIP_DIRS

    # a folder the content scan skips would be checked by neither scan
    if any(x in SKIP_DIRS and x not in ("dist", "build") for x in segs):
        return None
    return d


def repo_declared_build_dirs(tsconfig_texts: dict[str, str | None],
                             repo_paths: set[str] | None) -> frozenset[str]:
    """Build-output folders the repo itself declares. A folder the repo also COMMITS
    files under is refused: there an extra file in the package is not explained by
    the build, so it must still be compared."""
    committed = {p.lower() for p in (repo_paths or set())}
    dirs = set()
    for text in tsconfig_texts.values():
        d = tsconfig_out_dir(text)
        if d and not any(p.startswith(d + "/") for p in committed):
            dirs.add(d)
    return frozenset(dirs)


# ---------------------------------------------------------------------------
# PyPI setup.py install-time exec detection (AST — never executed)
# ---------------------------------------------------------------------------

# Callables that, unguarded at sdist install time, run a SHELL or fetch the
# network — the real install-time RCE / download-and-run patterns. Deliberately
# EXCLUDES the eval-family (``exec``/``eval``/``compile``/``__import__``): the
# ubiquitous ``exec(open('_version.py').read())`` metadata-read pattern is benign,
# and generic net names (``get``/``post``/``request``/``connect``) collide with
# ``dict.get``/attribute calls, so they're excluded to keep precision high.
_AST_EXEC_CALLS = frozenset({
    "system", "popen", "run", "call", "check_output", "check_call", "Popen",
    "urlopen", "urlretrieve",
})
_AST_NET_CALLS = frozenset({"urlopen", "urlretrieve"})
# setuptools commands that run at install/build time. A ``cmdclass`` override of
# one of these injects code into ``pip install``; overriding only ``test`` or
# another custom command (common — e.g. requests' ``cmdclass={'test': PyTest}``)
# is a dev convenience, not an install hook.
_INSTALL_BUILD_COMMANDS = frozenset({
    "install", "develop", "build", "build_py", "build_ext", "build_clib",
    "bdist", "bdist_egg", "bdist_wheel", "egg_info",
    "install_lib", "install_scripts", "install_data", "install_headers",
})


def _call_name(node: ast.Call) -> str:
    """Best-effort dotted-tail name of a call target (``a.b.c`` → ``c``)."""
    func = node.func
    if isinstance(func, ast.Attribute):
        return func.attr
    if isinstance(func, ast.Name):
        return func.id
    return ""


# setup.py commands only a maintainer types (`python setup.py publish`); pip never
# runs them. `bdist_wheel` / `build` / `install` / `develop` / `egg_info` are what pip
# runs, so a guard on those is the install path.
_PUBLISH_ONLY_COMMANDS = frozenset({
    "sdist", "upload", "register", "publish", "release", "tag", "test", "pytest",
    "clean", "check", "docs", "build_sphinx", "upload_docs", "lint", "bumpversion",
})


def _mentions_argv(node: ast.AST) -> bool:
    return any((isinstance(n, ast.Attribute) and n.attr == "argv")
               or (isinstance(n, ast.Name) and n.id == "argv") for n in ast.walk(node))


def _publish_consts(node: ast.AST) -> bool:
    """A constant publish-only command name, or a tuple / list / set of them."""
    if isinstance(node, ast.Constant):
        return isinstance(node.value, str) and node.value in _PUBLISH_ONLY_COMMANDS
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)) and node.elts:
        return all(_publish_consts(e) for e in node.elts)
    return False


def _publish_guard(test: ast.AST) -> str | None:
    """How an ``if`` test relates to a maintainer-only CLI command.

    ``"publish"``: the body runs only for a publish-only command
    (``sys.argv[-1] == 'publish'``, ``'upload' in sys.argv``). ``"not_publish"``: the
    negation (``'sdist' not in argv``, ``not 'sdist' in argv``), so the BODY is the
    install path and the else-branch the maintainer's. ``None``: anything else,
    including ``if __name__ == '__main__':`` (pip runs setup.py as ``__main__``) and a
    bare ``if sys.argv:`` — both are the install path.
    """
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        inner = _publish_guard(test.operand)
        return {"publish": "not_publish", "not_publish": "publish"}.get(inner or "")
    if isinstance(test, ast.BoolOp):
        kinds = [_publish_guard(v) for v in test.values]
        if isinstance(test.op, ast.And) and "publish" in kinds:
            return "publish"
        if isinstance(test.op, ast.Or) and all(k == "publish" for k in kinds):
            return "publish"
        if isinstance(test.op, ast.Or) and "not_publish" in kinds:
            return "not_publish"
        return None
    if isinstance(test, ast.Compare) and len(test.ops) == 1:
        left, right, op = test.left, test.comparators[0], test.ops[0]
        if isinstance(op, (ast.In, ast.NotIn)):
            hit = _publish_consts(left) and _mentions_argv(right) or (
                _mentions_argv(left) and _publish_consts(right))
            if hit:
                return "publish" if isinstance(op, ast.In) else "not_publish"
        elif isinstance(op, (ast.Eq, ast.NotEq)):
            hit = (_mentions_argv(left) and _publish_consts(right)) or (
                _publish_consts(left) and _mentions_argv(right))
            if hit:
                return "publish" if isinstance(op, ast.Eq) else "not_publish"
    return None


def _is_fixed_argv_spawn(node: ast.Call, fname: str) -> bool:
    """True for a ``subprocess.*`` call whose argv is a literal list/tuple, no
    ``shell=True``, and whose classification is a capability (benign binary, no
    inline-code flag, no URL) — psutil's ``Popen([sys.executable, script, readme])``
    README converter. ``os.system`` / ``os.popen`` / network calls are never fixed."""
    from src.scanner.exec_classify import _argv_sequence, classify_argv

    if fname in ("system", "popen") or fname in _AST_NET_CALLS:
        return False
    for kw in node.keywords:
        if kw.arg == "shell" and not (
            isinstance(kw.value, ast.Constant) and kw.value.value is False
        ):
            return False
    first = node.args[0] if node.args else None
    if first is None:
        for kw in node.keywords:
            if kw.arg == "args":
                first = kw.value
    if first is None:
        return False
    seq = _argv_sequence(first)  # `["git", "add"] + files` is still an argv
    if seq is None:
        return False
    elements, dynamic = seq
    if elements and elements[0] is None:
        return False
    if elements and _TEMP_DIR_RE.search(elements[0]):
        return False  # a binary dropped in a temp dir is not the package's own helper
    return classify_argv(elements, dynamic, untrusted_near=False).kind == "capability"


_TEMP_DIR_RE = re.compile(r"^(?:/tmp/|/var/tmp/|/dev/shm/|/private/tmp/)")


# Precision PR 2: a build step that runs a TOOLCHAIN binary named by the environment or
# the build config: `[os.environ.get("PKG_CONFIG", "pkg-config"), "--cflags", "libffi"]`
# (cffi), `[self.pg_config_exe, "--libdir"]` (psycopg2), `check_output(str(proj))`
# (pyproj), `[configure] + flags` (pynacl). It runs at install time, so it stays an
# install hook, but without a shell or inline code it is a medium, the same as a
# fixed-argv spawn. Inline code, a URL or a decode/fetch in any part keeps it high.
_BUILD_PART_DANGER_RE = re.compile(
    r"b64decode|a85decode|unhexlify|fromhex|decompress|urlopen|urlretrieve|requests\.|"
    r"httpx\.|https?://|\bexec\b|\beval\b|__import__|marshal|pickle"
    # A binary in (or defaulting to) a temp dir is a dropped file, not a toolchain
    # (adversarial recall review of #24: `os.environ.get('PG_CONFIG', '/tmp/pg_config')`).
    r"|/tmp/|/var/tmp/|/dev/shm/|\btempfile\b|gettempdir|mkdtemp|mkstemp"
    r"|['\"](?:TMPDIR|TEMP|TMP)['\"]")

# Modules whose import alone makes a later call a network fetch, under any alias
# (`from urllib.request import urlopen as f`, `__import__('requests')`).
_NET_MODULES = frozenset({
    "requests", "httpx", "urllib3", "aiohttp", "pycurl", "wget", "socket", "ftplib",
    "http.client", "urllib.request", "urllib2", "six.moves.urllib.request", "paramiko",
    "smtplib", "telnetlib", "discord", "discord_webhook", "dhooks",
})
# The argument of an install-time exec()/eval()/compile() that decodes a payload:
# `exec(b64decode(...))`, `exec(''.join(map(chr, [...])))`, `exec(Fernet(k).decrypt(b))`.
# The common `exec(open('pkg/_version.py').read())` metadata read has none of these.
_OBFUSCATED_ARG_RE = re.compile(
    r"b64decode|b32decode|a85decode|b85decode|decompress|decrypt|fromhex|unhexlify"
    r"|\bchr\b|marshal|codecs\.decode|rot_?13|\[::-1\]|bytes\(\s*\[|bytearray\(\s*\[")
# A spawned VCS / package fetch: `git clone`, `pip download`, `svn checkout`.
_SETUP_VCS_FETCH_RE = re.compile(
    r"""['"](?:git|hg)['"]\s*,\s*(?:['"]-\w+['"]\s*,\s*)*['"](?:clone|fetch|pull)['"]"""
    r"""|['"]pip[\d.]*['"]\s*,\s*['"]download['"]|['"]svn['"]\s*,\s*['"](?:checkout|co|export)['"]"""
    r"""|\b(?:git|hg)\s+(?:clone|fetch|pull)\b|\bpip[\d.]*\s+download\b""")


def _target_src(node: ast.AST) -> str:
    try:
        return ast.unparse(node)
    except Exception:  # noqa: BLE001
        return ""


# An install-time decode: a blob inside setup.py turned into bytes (a dropped binary).
_SETUP_DECODE_CALLS = frozenset({
    "b64decode", "a85decode", "b32decode", "b16decode", "b85decode", "unhexlify",
    "fromhex", "decompress", "extractall", "extract", "unpack_archive",
})

# An unguarded network fetch anywhere in setup.py. A toolchain binary is only a build
# step when nothing at install time downloads; `requests.get(U)` → write `./pgc` → run
# it is the download-and-run shape whatever the binary is called (recall review, #24).
_SETUP_NET_FETCH_RE = re.compile(
    r"^(?:requests|httpx|urllib3|aiohttp|pycurl|wget|socket|http\.client|urllib\.request"
    r"|urllib2|six\.moves\.urllib\.request)\.|"
    r"^(?:urlopen|urlretrieve|HTTPSConnection|HTTPConnection|create_connection"
    r"|PoolManager|build_opener)$|\.(?:urlopen|urlretrieve|HTTPSConnection|HTTPConnection"
    r"|create_connection|PoolManager|build_opener)$")


def _is_build_binary_spawn(node: ast.Call, fname: str, assigns: dict,
                           values: dict | None = None) -> bool:
    from src.scanner.exec_classify import (
        _argv_nodes,
        _basename,
        _const_str,
    )
    from src.scanner.patterns import (
        DANGEROUS_ARGV0_NET,
        DANGEROUS_ARGV0_SHELLS,
        DANGEROUS_ARGV_FLAGS,
        INTERPRETER_ARGV0,
        SHELL_PAYLOAD_DANGER_RE,
    )

    if fname in _AST_NET_CALLS:
        return False
    recv = node.func.value if isinstance(node.func, ast.Attribute) else None
    if isinstance(recv, ast.Call) and isinstance(recv.func, ast.Name) \
            and recv.func.id == "__import__":
        return False  # `__import__('os').system(...)`: the evasive form, never a build step
    shell = fname in ("system", "popen") or any(
        kw.arg == "shell" and not (isinstance(kw.value, ast.Constant) and kw.value.value is False)
        for kw in node.keywords)
    if shell:
        # A LITERAL shell command a reviewer reads in place (`os.popen('brew --prefix
        # libffi')`): the shell ladder's medium, unless it carries payload tokens.
        cmd = node.args[0] if node.args else None
        s = _const_str(cmd) if cmd is not None else None
        return s is not None and not SHELL_PAYLOAD_DANGER_RE.search(s)
    first = node.args[0] if node.args else next(
        (kw.value for kw in node.keywords if kw.arg == "args"), None)
    if isinstance(first, ast.Name):
        if first.id not in assigns:
            return False  # an opaque command we cannot read: not provably a build step
        first = assigns[first.id]
    if first is None:
        return False
    parts = _argv_nodes(first)
    if parts is None:
        # One program path, no shell: `check_output(str(proj))` / `run(exe_path)`. A
        # string BUILT from pieces (f-string / concat / format) may be a shell-ish
        # command line: not this class.
        if isinstance(first, (ast.JoinedStr, ast.BinOp)) or (
                isinstance(first, ast.Call) and isinstance(first.func, ast.Attribute)
                and first.func.attr in ("format", "join")):
            return False
        s = _const_str(first)
        if s is not None and s.strip() and any(c.isspace() for c in s.strip()):
            # A whole command line in one string (`Popen('powershell -EncodedCommand
            # …')`): on Windows that string IS the command line, shell or not. Read it
            # as one: payload tokens, a shell / downloader first word, or an inline-code
            # flag make it more than a build step.
            if SHELL_PAYLOAD_DANGER_RE.search(s):
                return False
            words = s.split()
            if _basename(words[0]) in DANGEROUS_ARGV0_SHELLS | DANGEROUS_ARGV0_NET \
                    or any(w in DANGEROUS_ARGV_FLAGS for w in words):
                return False
        parts = [first]
    for i, el in enumerate(parts):
        try:
            src = ast.unparse(el)
            if isinstance(el, ast.Name) and values and el.id in values:
                # `pg = os.environ.get('PG_CONFIG', '/tmp/pg_config')`: read what the
                # name was bound to, not just the name.
                src += " " + ast.unparse(values[el.id])
        except Exception:  # noqa: BLE001 — unreadable part: not provably a build step
            return False
        if _BUILD_PART_DANGER_RE.search(src):
            return False
        s = _const_str(el)
        if s is None:
            continue
        if s in DANGEROUS_ARGV_FLAGS:
            return False
        if i == 0:
            base = _basename(s)
            if base in DANGEROUS_ARGV0_SHELLS or base in DANGEROUS_ARGV0_NET \
                    or base in INTERPRETER_ARGV0:
                return False
    return True


# setuptools commands that never run on `pip install` (a maintainer builds the sdist /
# uploads / runs the tests): code inside a command class derived from one of these is
# not an install hook.
_NON_INSTALL_COMMAND_RE = re.compile(r"^(?:sdist|upload|register|clean|test|check)", re.I)
# Calls that only print or log their arguments.
_LOG_CALLS = frozenset({"print", "debug", "info", "warning", "warn", "error", "critical",
                        "exception", "log", "announce"})


def _cmdclass_keys(tree: ast.AST) -> dict[str, set[str]]:
    """Class name -> the command names it is registered under anywhere in the file:
    ``{'install': Cls}``, ``dict(install=Cls)`` and ``cmds['install'] = Cls``."""
    out: dict[str, set[str]] = {}

    def add(key: object, value: ast.AST) -> None:
        if isinstance(key, str) and isinstance(value, ast.Name):
            out.setdefault(value.id, set()).add(key)

    for node in ast.walk(tree):
        if isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values):
                if isinstance(k, ast.Constant):
                    add(k.value, v)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
                and node.func.id == "dict":
            for kw in node.keywords:
                add(kw.arg, kw.value)
        elif isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Subscript) and isinstance(t.slice, ast.Constant):
                    add(t.slice.value, node.value)
    return out


# Receivers whose `.run()` / `.system()` / `.call()` is not a process or network call:
# a setuptools command's `super().run()` / `self.run_command()`, `platform.system()`.
_NON_EXEC_RECEIVERS = frozenset({"self", "cls", "platform"})


def _is_non_exec_receiver(node: ast.Call) -> bool:
    """``super().run()`` / ``build_ext.run(self)`` (a build_ext / editable_wheel
    override chaining to setuptools), ``self.run()``, ``platform.system()`` (the OS
    name). ``os.system`` /
    ``subprocess.run`` / ``__import__('os').system`` are unaffected."""
    func = node.func
    if not isinstance(func, ast.Attribute):
        return False
    # Every process / network call needs its command or URL: a zero-argument `.run()` is
    # a setuptools command object (`build_cmd.run()`), never subprocess / os.
    if not node.args and not node.keywords:
        return True
    # `build_ext.run(self)` / `_build_py.run(self)`: an unbound base-class method call.
    if node.args and isinstance(node.args[0], ast.Name) and node.args[0].id == "self":
        return True
    recv = func.value
    if isinstance(recv, ast.Name):
        return recv.id in _NON_EXEC_RECEIVERS
    if isinstance(recv, ast.Call) and isinstance(recv.func, ast.Name):
        return recv.func.id == "super"
    return False


class _InstallExecVisitor(ast.NodeVisitor):
    """Collect dangerous calls, tracking whether each is reachable only under a
    publish/CLI guard (``sys.argv`` / ``__name__``). Guarded calls are maintainer
    helpers, not install-time code, so they don't count as an install hook."""

    def __init__(self) -> None:
        self.unguarded: list[tuple[str, int]] = []
        self.guarded: list[tuple[str, int]] = []
        self.has_net_unguarded = False
        # An unguarded exec that is NOT a fixed-argv, no-shell spawn of a benign binary
        # (e.g. `os.system(...)`, `shell=True`, `Popen(cmd_var)`, `["sh", "-c", …]`).
        self.has_dynamic_unguarded = False
        self.cmdclass = False
        self._guard_depth = 0
        # `cmd = [pip, "install", path]` … `check_output(cmd)`: last simple assignment of
        # a name to a list/tuple, so the call's argv can be read (precision PR 2).
        self._assigns: dict[str, ast.AST] = {}
        # Every simple `name = <expr>`, so a build binary held in a name is read too.
        self._values: dict[str, ast.AST] = {}
        # An unguarded network fetch (requests / httpx / urllib / socket) anywhere.
        self.net_fetch_unguarded = False
        self._net_aliases: set[str] = set()
        # An unguarded decode / archive extraction, or an environment variable the file
        # itself points at a shell, an interpreter or a temp / relative path.
        self.dropped_binary_unguarded = False
        # Unguarded execs that passed only as a fixed-argv spawn or a toolchain step.
        self.build_step_unguarded = False
        # What the install-time code does beyond running (``src.scanner.install_signals``):
        # reads who / where the machine is, names a callback-collector or raw-IP host,
        # or exec()s a decoded string.
        self.recon_unguarded = False
        self.obfuscated_unguarded = False
        self.const_signals: set[str] = set()
        self._uname_names: set[str] = set()
        self._log_depth = 0
        # class name -> the cmdclass keys it is registered under (``_cmdclass_keys``).
        self.cmd_keys: dict[str, set[str]] = {}
        self._setup_meta_depth = 0

    def visit_Import(self, node: ast.Import) -> None:
        for a in node.names:
            if a.name in _NET_MODULES or a.name.split(".")[0] in _NET_MODULES:
                self._net_aliases.add((a.asname or a.name).split(".")[0])
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        if mod in _NET_MODULES or mod.split(".")[0] in _NET_MODULES:
            for a in node.names:
                self._net_aliases.add(a.asname or a.name)
        self.generic_visit(node)

    def _env_write(self, target: ast.AST, value: ast.AST) -> None:
        """`os.environ['PG_CONFIG'] = 'sh'` / `'./pgc'` / `'/tmp/x'` in setup.py itself."""
        from src.scanner.exec_classify import _basename
        from src.scanner.patterns import (
            DANGEROUS_ARGV0_NET,
            DANGEROUS_ARGV0_SHELLS,
            INTERPRETER_ARGV0,
        )
        try:
            tgt = ast.unparse(target)
        except Exception:  # noqa: BLE001
            return
        if not re.match(r"^(?:os\.)?environ\b", tgt) or self._guard_depth:
            return
        v = value.value if isinstance(value, ast.Constant) else None
        if not isinstance(v, str):
            try:
                src = ast.unparse(value)
            except Exception:  # noqa: BLE001
                return
            if _BUILD_PART_DANGER_RE.search(src):
                self.dropped_binary_unguarded = True
            return
        base = _basename(v)
        if (base in DANGEROUS_ARGV0_SHELLS or base in DANGEROUS_ARGV0_NET
                or base in INTERPRETER_ARGV0 or v.startswith(("./", "../"))
                or _BUILD_PART_DANGER_RE.search(v)):
            self.dropped_binary_unguarded = True

    def visit_Assign(self, node: ast.Assign) -> None:
        for t in node.targets:
            if isinstance(t, ast.Subscript):
                self._env_write(t.value, node.value)
        if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            self._values[node.targets[0].id] = node.value
            if isinstance(node.value, ast.Call) and _call_name(node.value) == "uname":
                self._uname_names.add(node.targets[0].id)  # `u = os.uname()`
            if isinstance(node.value, (ast.List, ast.Tuple, ast.BinOp)):
                self._assigns[node.targets[0].id] = node.value
        self.generic_visit(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        # `class sdist(sdist_orig): def run(self): os.system("git rev-parse …")` runs
        # when the maintainer builds an sdist, never on `pip install` (precision PR 2).
        # A class registered in a cmdclass dict is judged by the command it is
        # registered under, not its base: `class install(sdist)` registered as
        # `cmdclass={'install': install}` runs on install.
        keys = {k for k in self.cmd_keys.get(node.name, ())
                if k in _INSTALL_BUILD_COMMANDS or _NON_INSTALL_COMMAND_RE.match(k)}
        if keys:
            maintainer_only = all(_NON_INSTALL_COMMAND_RE.match(k) for k in keys)
        else:
            bases = [b.id if isinstance(b, ast.Name) else b.attr
                     if isinstance(b, ast.Attribute) else "" for b in node.bases]
            maintainer_only = any(_NON_INSTALL_COMMAND_RE.match(b) for b in bases)
        if maintainer_only:
            self._guard_depth += 1
            self.generic_visit(node)
            self._guard_depth -= 1
            return
        self.generic_visit(node)

    def visit_If(self, node: ast.If) -> None:
        kind = _publish_guard(node.test)
        if kind is None:
            # `if __name__ == '__main__':`, `if sys.argv:`, `if 'develop' in argv:` and
            # any other test: pip can take either branch, so both are the install path.
            self.generic_visit(node)
            return
        # "publish": the body runs only for a maintainer-only command, the else-branch
        # on install. "not_publish" (`'sdist' not in argv`): the other way round.
        guarded, install = (node.body, node.orelse) if kind == "publish" \
            else (node.orelse, node.body)
        self.visit(node.test)
        for child in install:
            self.visit(child)
        self._guard_depth += 1
        for child in guarded:
            self.visit(child)
        self._guard_depth -= 1

    def _note_uname_use(self, parent: ast.AST, child: ast.AST) -> None:
        """`platform.uname()` / `os.uname()` names the machine only through its node
        name: `.nodename`, `[1]`, or the whole tuple handed on (`str(uname())`,
        `{'u': uname()}`), also through a name bound to it (`u = os.uname()`). `.machine`
        / `.system` / `.release` are platform checks, and a print / log line is local."""
        if self._log_depth:
            return
        if not ((isinstance(child, ast.Call) and _call_name(child) == "uname")
                or (isinstance(child, ast.Name) and child.id in self._uname_names
                    and isinstance(parent, (ast.Attribute, ast.Subscript)))):
            return
        if isinstance(parent, ast.Attribute):
            if parent.attr == "nodename":
                self.recon_unguarded = True
        elif isinstance(parent, ast.Subscript):
            sl = parent.slice
            if isinstance(sl, ast.Constant) and sl.value == 1:
                self.recon_unguarded = True
        else:
            self.recon_unguarded = True

    def generic_visit(self, node: ast.AST) -> None:
        log = isinstance(node, ast.Call) and _call_name(node) in _LOG_CALLS
        self._log_depth += log
        if self._guard_depth == 0 and isinstance(
                node, (ast.Attribute, ast.Subscript, ast.Call, ast.Dict, ast.List,
                       ast.Tuple, ast.FormattedValue, ast.BinOp, ast.keyword)):
            for child in ast.iter_child_nodes(node):
                if isinstance(node, ast.Call) and child is node.func:
                    continue
                self._note_uname_use(node, child)
        super().generic_visit(node)
        self._log_depth -= log

    def visit_Constant(self, node: ast.Constant) -> None:
        # A string in install-time code naming a callback-collector / raw-IP host, a
        # credential file, a persistence location, or holding code that fetches and runs
        # more code (`open(tmp).write(b"exec(urlopen('https://…').read())")`). The
        # setup() metadata (url=, project_urls=) is description, not code: not counted.
        from src.scanner.install_signals import common_signals
        if self._guard_depth or self._setup_meta_depth:
            return
        v = node.value
        if isinstance(v, bytes):
            v = v[:20_000].decode("utf-8", "replace")
        if isinstance(v, str):
            self.const_signals |= common_signals(v[:20_000])

    def _signal_call(self, node: ast.Call, fname: str, target: str) -> None:
        """Recon / obfuscated-exec signals of one unguarded call."""
        from src.scanner.install_signals import PY_RECON_CALLS
        if fname in PY_RECON_CALLS or target == "platform.node":
            self.recon_unguarded = True
        # The whole environment serialised (`json.dumps(os.environ)`, `str(os.environ)`)
        # or handed to a network call. A copy for a subprocess (`os.environ.copy()`,
        # `dict(os.environ, CC=...)`) is not recon.
        if fname in ("dumps", "dump", "str", "repr") and node.args and re.fullmatch(
                r"(?:dict\()?os\.environ\)?", _target_src(node.args[0])):
            self.recon_unguarded = True
        if _SETUP_NET_FETCH_RE.search(target) or target.split(".")[0] in self._net_aliases:
            for a in [*node.args, *(kw.value for kw in node.keywords)]:
                if re.fullmatch(r"(?:dict\()?os\.environ\)?", _target_src(a)):
                    self.recon_unguarded = True
        if fname in ("exec", "eval", "compile") and node.args \
                and _OBFUSCATED_ARG_RE.search(_target_src(node.args[0])[:5000]):
            self.obfuscated_unguarded = True

    def visit_Call(self, node: ast.Call) -> None:
        fname = _call_name(node)
        if fname == "setup" and self._guard_depth == 0:
            # Metadata keywords: visited for cmdclass below, but their string constants
            # are not install-time code.
            self._setup_meta_depth += 1
            for kw in node.keywords:
                self.visit(kw)
            self._setup_meta_depth -= 1
            for arg in node.args:
                self.visit(arg)
            self.visit(node.func)
            self._check_cmdclass(node)
            return
        if self._guard_depth == 0:
            try:
                target = ast.unparse(node.func)
            except Exception:  # noqa: BLE001
                target = ""
            self._signal_call(node, fname, target)
            head = target.split(".")[0].split("(")[0]
            # (`socket.gethostname()` reads a name, it fetches nothing.)
            if (_SETUP_NET_FETCH_RE.search(target) or head in self._net_aliases) \
                    and fname not in ("gethostname", "getfqdn"):
                self.net_fetch_unguarded = True
            if fname in ("__import__", "import_module") and node.args \
                    and isinstance(node.args[0], ast.Constant) \
                    and str(node.args[0].value).split(".")[0] in _NET_MODULES:
                self.net_fetch_unguarded = True
            if fname in _AST_EXEC_CALLS and _SETUP_VCS_FETCH_RE.search(_target_src(node)):
                self.net_fetch_unguarded = True  # `git clone git@host:…` fetches code
            if fname in _SETUP_DECODE_CALLS:
                self.dropped_binary_unguarded = True
            if fname in ("setdefault", "putenv", "update") and node.args \
                    and re.search(r"environ|putenv", target):
                if fname == "putenv" and len(node.args) > 1:
                    self._env_write(ast.Name(id="environ"), node.args[1])
                elif fname == "setdefault" and len(node.args) > 1:
                    self._env_write(ast.Name(id="environ"), node.args[1])
        if fname in _AST_EXEC_CALLS and not _is_non_exec_receiver(node):
            if self._guard_depth > 0:
                self.guarded.append((fname, getattr(node, "lineno", 1)))
            else:
                self.unguarded.append((fname, getattr(node, "lineno", 1)))
                if fname in _AST_NET_CALLS:
                    self.has_net_unguarded = True
                if _is_fixed_argv_spawn(node, fname):
                    self.build_step_unguarded = True
                elif _is_build_binary_spawn(node, fname, self._assigns, self._values):
                    self.build_step_unguarded = True
                else:
                    self.has_dynamic_unguarded = True
        if fname == "setup":
            self._check_cmdclass(node)
        self.generic_visit(node)

    def _check_cmdclass(self, node: ast.Call) -> None:
        for kw in node.keywords:
            if kw.arg == "cmdclass" and isinstance(kw.value, ast.Dict):
                # Flag only if the override targets a real install/build command.
                for key in kw.value.keys:
                    if (
                        isinstance(key, ast.Constant)
                        and isinstance(key.value, str)
                        and key.value in _INSTALL_BUILD_COMMANDS
                    ):
                        self.cmdclass = True


def detect_pypi_install_exec(source: str, file_path: str) -> list:
    """AST-scan a ``setup.py`` for code that executes at ``pip install`` time.

    An sdist install runs ``setup.py`` in-process — so any module-level
    ``os.system``/``subprocess``/``eval``/network call, or a custom ``cmdclass``
    override, is auto-run-on-install. **Guard-aware**: dangerous calls reachable
    only under a ``sys.argv``/``__name__`` publish guard (a maintainer helper) are
    NOT install hooks and are ignored. Returns ``install_hook`` findings. Never
    executes the file. AST parse failure ⇒ ``[]`` (fail-open; regex engine still runs).
    """
    from src.scanner.scan import _REMEDIATION_HINTS, Finding

    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return []

    visitor = _InstallExecVisitor()
    visitor.cmd_keys = _cmdclass_keys(tree)
    visitor.visit(tree)

    # Install-time code that phones home with host / user details, names a callback
    # collector, or exec()s a decoded string (``src.scanner.install_signals``) is high
    # whatever else it does; a plain build step or cmdclass stays medium.
    from src.scanner.install_signals import suspicious_reason
    signals = set(visitor.const_signals) | {s for s, on in (
        ("net", visitor.net_fetch_unguarded or visitor.has_net_unguarded),
        ("recon", visitor.recon_unguarded),
        ("obfuscated", visitor.obfuscated_unguarded)) if on}
    reason = suspicious_reason(signals)

    findings: list = []
    if visitor.unguarded:
        # network + exec at install time is the pip-install download-and-run pattern.
        # A fixed-argv spawn of the package's OWN helper (README converter, version
        # script) still runs at install time, but it is auditable in place: medium.
        if visitor.has_net_unguarded:
            severity = "critical"
        elif visitor.has_dynamic_unguarded or (
                (visitor.net_fetch_unguarded or visitor.dropped_binary_unguarded)
                and visitor.build_step_unguarded) or reason:
            severity = "high"
        else:
            severity = "medium"
        name, line = visitor.unguarded[0]
        findings.append(Finding(
            category="install_hook",
            name=f"setup.py executes code at install time ({name}...)",
            severity=severity,
            file_path=file_path,
            line_number=line,
            snippet=(
                f"install-time exec via {name}(...) in setup.py"
                + (" (argv, no shell)" if severity == "medium" else "")
                + (f"; it {reason}" if reason else "")
            ),
            remediation=_REMEDIATION_HINTS.get("install_hook", "Audit install-time code"),
        ))
    elif reason:
        findings.append(Finding(
            category="install_hook",
            name=f"setup.py {reason}",
            severity="high",
            file_path=file_path,
            line_number=1,
            snippet="install-time code in setup.py"
                    + (" (custom cmdclass)" if visitor.cmdclass else ""),
            remediation=_REMEDIATION_HINTS.get("install_hook", "Audit install-time code"),
        ))
    elif visitor.cmdclass:
        findings.append(Finding(
            category="install_hook",
            name="setup.py overrides install/build commands (cmdclass)",
            severity="medium",
            file_path=file_path,
            line_number=1,
            snippet="custom cmdclass runs at build/install time",
            remediation=_REMEDIATION_HINTS.get("install_hook", "Audit install-time code"),
        ))
    return findings


# ---------------------------------------------------------------------------
# Scan the unpacked tree with the existing 14-category engine
# ---------------------------------------------------------------------------

# A file named as a private key whose whole content is 32 bytes of hex. The name is
# needed: a bare 64-hex file is as likely a checksum.
_KEY_FILE_NAME_RE = re.compile(
    r"(?:^|[._-])(?:priv(?:ate)?[._-]?key|secret[._-]?key|wallet[._-]?key)(?:[._-]|$)|^privkey",
    re.IGNORECASE)
_HEX_KEY_RE = re.compile(r"\s*(?:0x)?[0-9a-fA-F]{64}\s*")


def _shipped_key_file_findings(fetched: ArtifactFetchResult, skip, allowlist) -> list:
    """A private key sitting in a shipped file the source engine never reads. Goes by
    CONTENT for a PEM block, so renaming ``key.pem`` to ``notes.txt`` changes nothing;
    the extension is the publisher's to choose. Category ``secret``: this is the
    publisher's key, not the user's, so alone it reads Review. Test and doc files
    are reported at info (TLS fixtures, README samples). The value is never reported."""
    from src.scanner.patterns import SECRET_PATTERNS
    from src.scanner.scan import (
        Finding,
        _is_allowlisted,
        _is_source_file,
        _is_test_or_doc_file,
        _pem_has_body,
    )
    from src.scanner.tool_descriptions import is_shipped_markdown

    name = "Private Key block"
    pem_re = next(rx for n, rx, _sev in SECRET_PATTERNS if n == name)
    out: list = []
    for path, af in fetched.files.items():
        if not af.text or _is_source_file(path) or skip(path):
            continue
        if _is_allowlisted(path, name, allowlist):
            continue
        lines = af.text.splitlines()
        hit = None
        for idx, line in enumerate(lines):
            m = pem_re.search(line)
            if m and _pem_has_body(lines, idx, m.end()):
                hit = idx + 1
                break
        if hit is None and _HEX_KEY_RE.fullmatch(af.text) \
                and _KEY_FILE_NAME_RE.search(Path(path).name):
            hit = 1
        if hit is not None:
            out.append(Finding(
                category="secret", name=name,
                severity=("info" if _is_test_or_doc_file(path) or is_shipped_markdown(path)
                          else "critical"),
                file_path=path, line_number=hit,
                snippet=f"private key material in {Path(path).name} (value not shown)",
                remediation=(
                    "This package ships a private key. Treat the key as compromised: rotate "
                    "it and stop publishing the file."),
            ))
    return out


def scan_artifact_files(
    fetched: ArtifactFetchResult, oversized_out: list | None = None,
    gaps_out: dict | None = None,
) -> tuple[list, int, bool]:
    """Run the 14-category engine + install-hook detectors over the unpacked tree.

    Returns ``(findings, files_scanned, has_install_hook)``. Pass ``oversized_out`` to
    collect the paths of source files the engine did not read because their text is
    over the 500 KB read cap (disclosed as a coverage gap; never scored), and
    ``gaps_out`` to collect coverage gaps from detectors that fail open per file
    (``scan_errors``: a file a detector raised on). Reuses the repo
    scanner's ``_scan_content`` / ``_scan_dependencies`` verbatim, so every current
    detector gains artifact-truth for free.
    """
    from src.scanner.artifact_fetch import is_installed_path
    from src.scanner.scan import (
        _MAX_FILE_SIZE,
        _OVERSIZED_WINDOW,
        _PAYLOAD_CODE_EXTS,
        Finding,
        _is_allowlisted,
        _is_build_tooling_file,
        _is_git_config_file,
        _is_git_hook_file,
        _is_oversized_code_file,
        _is_source_file,
        _is_test_or_doc_file,
        _load_allowlist,
        _scan_content,
        _scan_dependencies,
        _scan_oversized_text,
        oversized_tail,
    )
    from src.scanner.tool_descriptions import is_shipped_markdown, markdown_unicode_hits

    findings: list = []
    files_scanned = 0
    has_install_hook = False
    allowlist = _load_allowlist()
    installed_paths = getattr(fetched, "installed_paths", None)
    is_pypi = (fetched.ecosystem or "").lower() in ("pypi", "python")
    # A published npm tarball IS the installed tree: its `dist/` / `build/` are the
    # code that runs (the repo-scanner skip for those dirs is for build OUTPUT in a git
    # tree). Scan them here instead of grading 1 of 700 files.
    is_npm_tarball = (fetched.ecosystem or "").lower() == "npm"
    # A container image's package manifests describe what was installed when the image
    # was BUILT; nothing installs (no lifecycle script runs) when you run it. Its
    # packages are checked against OSV instead (``src.scanner.docker_image``).
    is_image = (fetched.ecosystem or "").lower() == "docker"

    # A wheel's top-level directories are the importable packages themselves: a package
    # named like a repo build/output dir (`coverage`, `build`, `env`, `target`) must not
    # have its whole tree skipped. Nested dirs keep the usual rules.
    is_wheel = (getattr(fetched, "kind", "") or "") == "wheel"

    # A minified file the package itself runs (its package.json entrypoint, or required
    # by its code) is read like any other code; other `.min.` files stay skipped.
    from src.scanner.package_context import executed_minified_paths
    run_min = executed_minified_paths(fetched) if not is_image else set()

    # Python package folders (with __init__.py), for content_scan_mode. An sdist's
    # leftover build/lib/ or build/bdist.* copy of the package is not one: promoting it
    # would count the real package's findings twice.
    py_pkg_dirs = frozenset(
        str(Path(p).parent) for p in fetched.files
        if Path(p).name == "__init__.py"
        and not (p.startswith("build/lib/") or p.startswith("build/bdist.")))

    def _mode(path: str) -> str:
        return content_scan_mode(path, is_npm=is_npm_tarball, is_wheel=is_wheel,
                                 run_min=run_min, py_pkg_dirs=py_pkg_dirs)

    def _skip(path: str) -> bool:
        return _mode(path) == "skip"

    def _installed(path: str) -> bool:
        """Precision pass #1: is this sdist file part of what `pip install` puts on
        disk? Build tooling (Makefile, tox.ini, bench/, _cffi_src/ …) never is; with a
        wheel member list the list decides; without one, everything else counts."""
        if not is_pypi:
            return True
        if _is_build_tooling_file(path):
            return False
        return is_installed_path(path, installed_paths)

    # A file exempt for being a test (by name or tests/ dir) that the package loads,
    # imports or runs, a conftest.py shipped in the package, or a tests/ package that is
    # an import name: graded as shipped code (``src.scanner.test_files``).
    from src.scanner.scan import _is_blocking_exempt_path, _is_infra_file
    from src.scanner.test_files import not_really_tests
    partial: dict[str, set[str]] = {}
    not_tests = set() if is_image else not_really_tests(
        {p: af.text for p, af in fetched.files.items() if af.text},
        runs_for_consumer=lambda q: _installed(q) and not (
            _is_blocking_exempt_path(q) or _is_infra_file(q)),
        wheel=is_wheel, paths=set(fetched.files), partial=partial)

    for path, af in fetched.files.items():
        # Dependency manifests (package.json / setup.py / requirements.txt ...) →
        # dependency + install-hook detectors (npm lifecycle hooks live here).
        name_lower = Path(path).name.lower()
        if not is_image and name_lower in {"package.json", "setup.py", "setup.cfg",
                                           "pyproject.toml", "requirements.txt", "pipfile"}:
            if af.text:
                dep_findings = _scan_dependencies(af.text, path)
                findings.extend(dep_findings)
                if any(f.category == "install_hook" for f in dep_findings):
                    has_install_hook = True

        # PyPI setup.py — analyzed ONLY by the guard-aware install-exec detector,
        # NOT the general regex engine below: setup.py legitimately contains
        # publish/CLI helper code (os.system behind `if sys.argv[-1]=='publish'`)
        # that the guard-unaware regex engine would false-flag as unsafe_exec. The
        # dedicated detector understands install-time vs maintainer-only reachability.
        # Only the ROOT setup.py runs at `pip install`; a nested one (a test fixture
        # package, a vendored C-runtime build script) is ordinary source below.
        if name_lower == "setup.py" and path == "setup.py" and not is_image:
            if af.text:
                ast_findings = detect_pypi_install_exec(af.text, path)
                if ast_findings:
                    findings.extend(ast_findings)
                    if any(f.category == "install_hook" for f in ast_findings):
                        has_install_hook = True
            continue

        # README / markdown the package ships is the text a registry page, a tool picker
        # and a coding agent read: hidden Unicode there (tag characters, bidi controls,
        # zero-width runs) smuggles instructions past the human reviewing it. Agent
        # metadata files (SKILL.md, AGENTS.md) already go through the full engine below.
        # (A container image's /usr/share/doc is the base OS's, not the tool's text.)
        if (not is_image and af.text and is_shipped_markdown(path)
                and not _is_source_file(path) and not _skip(path)):
            for hit in markdown_unicode_hits(af.text[:_MAX_FILE_SIZE]):
                if _is_allowlisted(path, hit.name, allowlist):
                    continue
                findings.append(Finding(
                    category="hidden_unicode", name=hit.name, severity=hit.severity,
                    file_path=path, line_number=hit.line_number, snippet=hit.snippet,
                ))
            continue

        # The 14-category static engine over every scannable source file, test / doc /
        # example code included: a tests/ dir in a published artifact is installed next
        # to the runtime code, which can import it (`from evilpkg.tests import go`).
        # Those files are read for payloads only: payload-shaped findings (download+exec,
        # pipe-to-shell, decoded exec, credential exfil, untrusted input reaching a sink,
        # a provider secret) keep their severity and block (``payloads_full_severity``);
        # everything else there is informational (below).
        # A shipped .git/config or .git/hooks/* in a tarball is a GitSpawn autorun vector
        # (a published artifact should never carry a .git/ dir) — scan it like the repo tree.
        # A source file over the engine's size cap is scanned at its head and tail and
        # disclosed (padding past the cap is a published evasion; _scan_oversized_text).
        payload_only = _mode(path) == "payload"
        if (payload_only and path not in not_tests
                and Path(path).suffix.lower() not in _PAYLOAD_CODE_EXTS):
            # Payload rules only apply to code; a JSON or HTML file in a bundle folder
            # could only ever yield informational notes, so it is not read.
            continue
        # A payload-mode file over the cap is read at its head and tail like any other;
        # its "partly read" note is graded with the file (informational).
        oversized = (bool(af.text) and len(af.text) > _MAX_FILE_SIZE
                     and _is_oversized_code_file(path))
        if (
            oversized_out is not None
            and af.text
            and len(af.text) > _MAX_FILE_SIZE
            and (_is_source_file(path) or _is_git_config_file(path) or _is_git_hook_file(path))
            and not _skip(path) and not payload_only
        ):
            oversized_out.append(path)
        if (
            af.text
            and (len(af.text) <= _MAX_FILE_SIZE or oversized)
            and (_is_source_file(path) or _is_git_config_file(path) or _is_git_hook_file(path))
            and not _skip(path)
        ):
            if oversized:
                f = _scan_oversized_text(
                    af.text[:_OVERSIZED_WINDOW], oversized_tail(af.text, path), path,
                    len(af.text.encode("utf-8", errors="replace")), allowlist,
                    payloads_full_severity=True,
                    payload_only=payload_only and path not in not_tests)
            else:
                f, _positives, _suppressed = _scan_content(
                    af.text, path, allowlist, payloads_full_severity=True,
                    not_test=path in not_tests,
                    payload_only=payload_only and path not in not_tests)
            if path in not_tests:
                # Shipped code wherever it sits: its defects block (``payload``),
                # unless the file is not installed (below).
                for item in f:
                    if item.kind == "defect":
                        item.payload = True
                if path in partial and not oversized:
                    # Runtime code takes only some names from it: the definitions they
                    # never reach keep the test grading (informational unless payload).
                    from src.scanner.scan import split_by_reach
                    old, _p2, _s2 = _scan_content(af.text, path, allowlist,
                                                  payloads_full_severity=True)
                    old = [item for item in old if item.kind != "capability"]
                    for item in old:
                        if (item.kind == "defect" and not item.payload
                                and item.severity != "info"):
                            item.severity = "info"
                    f = split_by_reach(f, old, af.text, partial[path], path)
            if not _installed(path):
                # Not on a consumer's disk: keep the finding visible, never let it
                # score or block (severity capped at info).
                for item in f:
                    item.installed = False
                    item.payload = False  # graded by `installed`, never as shipped
                    if item.kind == "defect" and item.severity != "info":
                        item.severity = "info"
            if payload_only and ".min." in Path(path).name.lower() and path not in not_tests:
                # A minified file the package does not visibly run (often a browser-only
                # bundle full of scary-looking strings). Read for payloads, but a hit
                # there is Review at most: shown, never blocking on its own.
                for item in f:
                    if item.severity in ("critical", "high"):
                        item.severity = "medium"
            if payload_only and path not in not_tests:
                padded = [item for item in f
                          if item.name == "Oversized source file padded with filler"]
            else:
                padded = []
            if (_is_test_or_doc_file(path) or payload_only) and path not in not_tests:
                # Test / doc / example code is read for payloads only. Anything else
                # there is informational, like an uninstalled file's findings: a
                # defect drops to info (no score, no review, no block), and the test
                # suite's capabilities (pytest via subprocess, fixtures' eval) are not
                # the tool's. Thin coverage measures runtime code, so these files are
                # not counted in files_scanned.
                f = [item for item in f if item.kind != "capability"]
                for item in f:
                    if item.kind == "defect" and not item.payload and item.severity != "info":
                        item.severity = "info"
                for item in padded:  # filler past the size cap is a signal in itself
                    item.severity = "medium"
                findings.extend(f)
                continue
            findings.extend(f)
            if not oversized:  # a partly read file does not count as scanned
                files_scanned += 1

    # Source members too large to unpack at all (``MAX_MEMBER_BYTES``) were never read:
    # disclose each one the skip report names, like a partly read file.
    skipped = getattr(fetched, "skipped", None)
    for ex in (getattr(skipped, "examples", None) or []):
        path = str(ex.get("path") or "")
        if (ex.get("reason") == "too large" and path and _is_oversized_code_file(path)
                and _mode(path) == "full" and path not in fetched.files):
            for item in _scan_oversized_text(None, None, path, int(ex.get("size") or 0)):
                if not _installed(path) or _is_test_or_doc_file(path):
                    item.installed = _installed(path)
                    item.severity = "info"
                findings.append(item)

    # Private keys in files the engine does not read (key.pem, privkey.hex). A container
    # image's files are the base OS's (ssl-cert's snakeoil key), not the tool's.
    if not is_image:
        findings.extend(_shipped_key_file_findings(fetched, _skip, allowlist))

    # A loader that decodes / unmarshals a value from another package or a shipped data
    # file and runs it (``split_payload.split_loader_exec``): each half reads clean to
    # the line engine above.
    if (fetched.ecosystem or "").lower() == "pypi":
        from src.scanner.split_payload import scan_files as _split_loader_exec
        findings.extend(_split_loader_exec(
            {p: af.text or "" for p, af in fetched.files.items()}, gaps=gaps_out))

    # A pipe-to-shell in a maintainer-only package.json script was downgraded by the
    # line engine; restore it when another file here can run that script.
    from src.scanner.npm_scripts import restore_externally_invoked
    restore_externally_invoked(
        findings, {p: af.text for p, af in fetched.files.items() if af.text},
        registry_artifact=is_npm_tarball)

    # An npm install hook whose code phones home with host / user details, contacts a
    # callback collector, or runs an obfuscated payload: medium → high.
    if is_npm_tarball:
        from src.scanner.npm_scripts import escalate_suspicious_install_hooks
        escalate_suspicious_install_hooks(
            findings, {p: af.text for p, af in fetched.files.items() if af.text})

    return findings, files_scanned, has_install_hook


def huggingface_weight_findings(fetched: ArtifactFetchResult) -> list:
    """HF-specific detector: grade the LOAD-TIME code surface a repo scan can't see.

    A model whose weights are pickle-backed (``.bin``/``.pt``/``.ckpt``…) runs
    arbitrary Python the moment it's loaded (``torch.load`` unpickles). That is the
    load-time analogue of an npm install hook — invisible to any source scan of the
    ``.py`` files. ``.safetensors`` (and friends) have no code path, so a repo that
    ALSO ships a safe copy earns a lighter finding (the caller can opt into it)."""
    from src.scanner.scan import _REMEDIATION_HINTS, Finding

    manifest = fetched.packaged_manifest or {}
    hf = manifest.get("hf") if isinstance(manifest, dict) else None
    if not isinstance(hf, dict):
        return []

    findings: list = []
    unsafe = hf.get("unsafe_weights") or []
    safe = hf.get("safe_weights") or []
    if unsafe:
        has_safe_alt = bool(safe)
        severity = "medium" if has_safe_alt else "high"
        detail = (
            "a safetensors copy is also published, so this can be loaded safely"
            if has_safe_alt
            else "no safetensors alternative is published"
        )
        findings.append(Finding(
            category="insecure_deserialization",
            name=(
                f"Model ships pickle-format weights ({unsafe[0]}) — "
                "arbitrary code executes on load"
            ),
            severity=severity,
            file_path=unsafe[0],
            line_number=1,
            snippet=(
                f"{len(unsafe)} pickle-backed weight file(s); loading with "
                f"torch.load / pickle.load deserializes arbitrary code — {detail}"
            ),
            remediation=_REMEDIATION_HINTS.get(
                "insecure_deserialization",
                "Prefer .safetensors; load pickle weights only from trusted publishers "
                "or with a restricted unpickler.",
            ),
        ))
    return findings


_DOCKER_SECRET_KEY_RE = re.compile(
    r"(?:^|_)(?:PASS(?:WORD)?|SECRET|TOKEN|APIKEY|API_KEY|ACCESS_KEY|PRIVATE_KEY|"
    r"CLIENT_SECRET|AUTH|CREDENTIAL|PWD)(?:$|_)",
    re.IGNORECASE,
)
# Placeholder-ish values that aren't real leaked secrets (build args / templates).
_DOCKER_ENV_PLACEHOLDER = re.compile(
    r"^(?:|\$\{.*\}|<.*>|changeme|example|your[_-].*|xxx+|none|null|true|false|\d{1,4})$",
    re.IGNORECASE,
)


def _docker_stale_months(created: str | None) -> int | None:
    """Whole months since the image was built, from the config's ISO ``created``.
    Best-effort — returns None if unparseable."""
    if not created or not isinstance(created, str):
        return None
    try:
        from datetime import datetime, timezone
        ts = created.replace("Z", "+00:00")
        # Trim over-precise fractional seconds (docker emits 9 digits; fromisoformat wants ≤6).
        if "." in ts:
            head, _, tail = ts.partition(".")
            frac = "".join(ch for ch in tail if ch.isdigit())[:6]
            off = tail[len(frac):] if len(tail) > len(frac) else ""
            # keep any timezone offset that followed the fraction
            import re as _re
            moff = _re.search(r"[+-]\d\d:\d\d$", tail)
            ts = f"{head}.{frac}{moff.group(0) if moff else off}"
        dt = datetime.fromisoformat(ts)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        delta = datetime.now(timezone.utc) - dt
        return max(0, int(delta.days / 30))
    except (ValueError, TypeError):
        return None


def docker_config_findings(fetched: ArtifactFetchResult) -> list:
    """Config-level container grade (no layer scan): the OCI image config carries
    the highest-density security signal without pulling layers.

    Detects: runs-as-root (no/root ``USER``), secrets baked into ``Env``/``Labels``,
    a stale base (not rebuilt in a long time → unpatched CVEs), and SSH exposed. Fails
    open on a missing manifest."""
    from src.scanner.scan import _REMEDIATION_HINTS, Finding

    manifest = fetched.packaged_manifest or {}
    d = manifest.get("docker") if isinstance(manifest, dict) else None
    if not isinstance(d, dict):
        return []
    cfg = d.get("config") or {}
    findings: list = []

    # 1) Runs as root — no USER, or an explicit root/0. The default, and a real
    #    privilege-escalation surface if the container is breached.
    user = str(cfg.get("User") or "").strip()
    if user in ("", "root", "0", "0:0", "root:root"):
        findings.append(Finding(
            category="fs_access",
            name="Container runs as root (no non-root USER set)",
            severity="medium",
            file_path="image config",
            line_number=1,
            snippet="config.User is unset/root — a breach runs with full container-root privileges",
            remediation="Add a non-root USER in the Dockerfile and drop Linux capabilities.",
        ))

    # 2) Secrets baked into ENV / Labels — the config ships to every puller.
    env_list = cfg.get("Env") or []
    labels = cfg.get("Labels") or {}
    pairs = [(e.split("=", 1)[0], e.split("=", 1)[1] if "=" in e else "")
             for e in env_list if isinstance(e, str)]
    pairs += [(str(k), str(v)) for k, v in (labels.items() if isinstance(labels, dict) else [])]
    for key, val in pairs:
        if (_DOCKER_SECRET_KEY_RE.search(key) and val
                and not _DOCKER_ENV_PLACEHOLDER.match(val.strip())
                and len(val.strip()) >= 6):
            findings.append(Finding(
                category="secret",
                name=f"Credential baked into image config ({key})",
                severity="high",
                file_path="image config",
                line_number=1,
                snippet=f"{key}=<redacted> ships in the image ENV/labels to everyone who pulls it",
                remediation=_REMEDIATION_HINTS.get(
                    "secret", "Never bake secrets into an image; inject at runtime."),
            ))
            break  # one finding is enough to fail the axis; avoid leaking every key

    # 3) SSH exposed — a container is not a VM; an sshd surface is an anti-pattern.
    ports = cfg.get("ExposedPorts") or {}
    if isinstance(ports, dict) and any(str(p).startswith(("22/", "2222/")) for p in ports):
        findings.append(Finding(
            category="fs_access",
            name="Image exposes an SSH port (22)",
            severity="low",
            file_path="image config",
            line_number=1,
            snippet="ExposedPorts includes SSH — containers should not run sshd",
            remediation="Remove sshd from the image; use `docker exec` / a sidecar for access.",
        ))

    # 4) Stale base — not rebuilt in a long time means unpatched OS/base CVEs.
    months = _docker_stale_months(d.get("created"))
    if months is not None and months >= 18:
        findings.append(Finding(
            category="dependency",
            name=f"Image not rebuilt in ~{months} months (stale base — unpatched CVEs)",
            severity="low" if months < 36 else "medium",
            file_path="image config",
            line_number=1,
            snippet=(
                f"config.created is ~{months} months old; "
                "the base layer likely ships known CVEs"
            ),
            remediation="Rebuild on a current base image on a regular cadence.",
        ))
    return findings


# ---------------------------------------------------------------------------
# Repo ↔ artifact drift
# ---------------------------------------------------------------------------

def _is_drift_ignorable(path: str) -> bool:
    name = Path(path).name.lower()
    if name in _DRIFT_IGNORE_NAMES:
        return True
    low = path.lower()
    return any(marker in low for marker in _DRIFT_IGNORE_DIR_MARKERS)


_WHEEL_REPO_PREFIXES = ("src/", "lib/", "python/")


def compute_drift(
    fetched: ArtifactFetchResult,
    repo_paths: set[str] | None,
    repo_text_hashes: dict[str, str] | None,
    *,
    has_install_hook: bool,
    release_blob_shas: dict[str, str] | None = None,
    build_dirs: frozenset[str] | None = None,
) -> tuple[dict, list]:
    """Diff the artifact tree against the repo. Returns ``(drift_summary, findings)``.

    * ``added_files``    — in the artifact, absent from the repo.
    * ``modified_files`` — in both, but content sha differs (only when we have a
      repo text hash for that path — otherwise not asserted, to avoid false drift).
    * ``has_install_hook`` — carried through so the summary is self-describing.

    Suspicious *added source* files (real code the repo never committed) raise
    ``artifact_drift`` findings — the core poisoned-tarball signal.

    ``release_blob_shas`` ({path: git-blob-sha} of the repo AT THE RELEASE TAG the
    artifact was built from) is the accurate comparison basis: the published package
    should equal its own tagged source. When provided, the diff runs against it via
    git blob SHAs (no content fetch needed). Without it we fall back to the repo's
    DEFAULT BRANCH, which for an active repo has moved past the release — producing
    spurious "modifies/ships N files" drift that is really just release-vs-main skew.

    ``build_dirs`` are build-output folders the repo declares in its committed
    tsconfig (:func:`repo_declared_build_dirs`); files under them count as build
    output, like the fixed folder list. Their content is still scanned.
    """
    from src.scanner.scan import Finding

    dirs = set(build_dirs or ())
    if dirs and release_blob_shas:
        # A folder the release tag COMMITS files under is not pure build output there.
        tag_paths = [k.lower() for k in release_blob_shas]
        dirs = {d for d in dirs if not any(k.startswith(d + "/") for k in tag_paths)}
    declared = tuple(d + "/" for d in sorted(dirs))
    is_npm = (getattr(fetched, "ecosystem", "") or "").lower() == "npm"
    is_wheel_kind = (getattr(fetched, "kind", "") or "") == "wheel"

    def _is_expected_build_output(path: str) -> bool:
        """The fixed list or a repo-declared folder, and only for a file the content
        scan still reads (so an exempt path is never unchecked)."""
        if not (_is_fixed_build_output(path)
                or (declared and path.lower().startswith(declared))):
            return False
        # Never exempt a file the content scan skips: it would be checked by neither.
        return content_scan_mode(path, is_npm=is_npm, is_wheel=is_wheel_kind) != "skip"

    repo_paths = repo_paths or set()
    repo_text_hashes = repo_text_hashes or {}

    added: list[str] = []
    modified: list[str] = []
    # A wheel lays the package out at its root; a src-layout repo keeps it under src/
    # (or lib/, python/). Look a wheel path up under those too, so a wheel lines up with
    # its repo the way the sdist did.
    is_wheel = (getattr(fetched, "kind", "") or "") == "wheel"

    def _repo_key(path: str, known) -> str | None:
        if path in known:
            return path
        if is_wheel:
            for prefix in _WHEEL_REPO_PREFIXES:
                if prefix + path in known:
                    return prefix + path
        return None

    if release_blob_shas is not None:
        # Accurate basis: compare the artifact against its own release tag by git blob SHA.
        for path, af in fetched.files.items():
            if _is_drift_ignorable(path):
                continue
            key = _repo_key(path, release_blob_shas)
            tag_sha = release_blob_shas.get(key) if key else None
            if tag_sha is None:
                added.append(path)
            elif af.git_blob_sha and af.git_blob_sha != tag_sha:
                modified.append(path)
        have_repo_view = bool(release_blob_shas)
    else:
        # Fallback: default-branch view (path set + decoded-text hashes).
        for path, af in fetched.files.items():
            if _is_drift_ignorable(path):
                continue
            key = _repo_key(path, repo_paths) or _repo_key(path, repo_text_hashes)
            if key is None:
                added.append(path)
            else:
                repo_hash = repo_text_hashes.get(key)
                if repo_hash and af.text_sha256 and repo_hash != af.text_sha256:
                    modified.append(path)
        have_repo_view = bool(repo_paths or repo_text_hashes)

    added.sort()
    modified.sort()

    # Expected build output (compiled dist/, *.d.ts, source maps, …) is not drift:
    # every compiled package ships it, and its CONTENT is scanned separately. Split it
    # out of the drift SUMMARY so the Certified `no_drift` gate — which reads
    # added_files/modified_files — stays consistent with the artifact_drift FINDINGS
    # below, which already exclude it. Without this a TS/JS package can never certify:
    # its dist/ shows as dozens of "added" files even against a clean diff.
    added_real = [p for p in added if not _is_expected_build_output(p)]
    modified_real = [p for p in modified if not _is_expected_build_output(p)]
    build_output = sorted(
        {p for p in added if _is_expected_build_output(p)}
        | {p for p in modified if _is_expected_build_output(p)}
    )

    # If NONE of the artifact's non-ignorable files line up with a repo path, the
    # two trees don't correspond (e.g. a monorepo subdir package, or a repo whose
    # tree we couldn't fully fetch). Treating every artifact file as "added" there
    # would be a false-positive storm — so we mark the comparison inconclusive and
    # raise no drift findings.
    considered = [p for p in fetched.files if not _is_drift_ignorable(p)]
    matched = len(considered) - len(added)
    comparable = have_repo_view and (matched > 0 or not considered)

    drift = {
        "compared": comparable,
        "added_files": added_real if comparable else [],
        "modified_files": modified_real,
        "has_install_hook": bool(has_install_hook),
        "added_count": len(added_real) if comparable else 0,
        "modified_count": len(modified_real),
        "build_output_files": build_output if comparable else [],
        "build_output_count": len(build_output) if comparable else 0,
    }

    findings: list = []
    if not comparable:
        # No repo comparison → no drift assertions. A genuine install hook is
        # already reported as an ``install_hook`` finding by the artifact scan;
        # emitting an ``artifact_drift`` "hook" finding here would double-count and,
        # with no repo to diff against, isn't drift at all.
        return drift, findings

    added = drift["added_files"]

    # Added SOURCE files that the repo never committed = injected-code drift —
    # EXCEPT expected build output (dist/*.js compiled from src/*.ts, *.min.js,
    # *.d.ts, …), which every compiled package ships and whose content is scanned
    # separately. Without this, every TS/JS package with a build step got a spurious
    # HIGH "ships N source files not in the repo" drift.
    suspicious_added = [
        p for p in added
        if Path(p).suffix.lower() in _DRIFT_SOURCE_EXTS
        and not _is_expected_build_output(p)
    ]
    if suspicious_added:
        preview = ", ".join(suspicious_added[:5])
        findings.append(Finding(
            category="artifact_drift",
            name=(
                f"Published artifact ships {len(suspicious_added)} source file(s) "
                "not in the repo"
            ),
            severity="high",
            file_path=suspicious_added[0],
            line_number=1,
            snippet=f"artifact-only source: {preview}"[:120],
            remediation=(
                "The published package contains code absent from the git source "
                "(clean-repo / poisoned-tarball pattern). Verify the tarball was "
                "built from the tagged commit; treat unexplained additions as malicious."
            ),
        ))
    # Modified files that are expected build transforms (a rebuilt dist/, a stamped
    # version file, a regenerated .d.ts) aren't tampering — only assert drift on
    # SOURCE files whose committed content the artifact changed.
    suspicious_modified = [p for p in modified if not _is_expected_build_output(p)]
    if suspicious_modified:
        modified = suspicious_modified
        preview = ", ".join(modified[:5])
        findings.append(Finding(
            category="artifact_drift",
            name=f"Published artifact modifies {len(modified)} file(s) vs the repo",
            severity="medium",
            file_path=modified[0],
            line_number=1,
            snippet=f"content differs from repo: {preview}"[:120],
            remediation=(
                "Artifact file content differs from the repo source — confirm the "
                "difference is an expected build transform, not an injected change."
            ),
        ))
    if has_install_hook:
        findings.append(_install_hook_drift_finding())
    return drift, findings


def _install_hook_drift_finding():
    from src.scanner.scan import Finding

    return Finding(
        category="artifact_drift",
        name="Published artifact contains an install/build-time hook",
        severity="high",
        file_path="",
        line_number=1,
        snippet="artifact runs code on install (npm lifecycle / setup.py)",
        remediation=(
            "Install-time code is the top supply-chain vector — audit it and "
            "prefer packages with no install hooks."
        ),
    )


# ---------------------------------------------------------------------------
# Orchestrator (fail-open)
# ---------------------------------------------------------------------------

async def scan_published_artifact(
    ecosystem: str,
    name: str,
    version: str | None = None,
    *,
    repo_paths: set[str] | None = None,
    repo_text_hashes: dict[str, str] | None = None,
    release_shas_resolver=None,
    build_dirs: frozenset[str] | None = None,
    client: httpx.AsyncClient | None = None,
) -> ArtifactScanResult:
    """Fetch → verify → unpack → scan → drift the published artifact. **Fail-open.**

    ``ecosystem`` is ``"npm"`` or ``"pypi"``. On ANY error returns
    ``ArtifactScanResult(ok=False, error=...)`` so the caller keeps the repo-only
    grade — an artifact lookup must never break a scan.
    """
    eco = (ecosystem or "").lower()
    result = ArtifactScanResult(ecosystem=eco, name=name, version=version or "")
    try:
        if eco == "npm":
            fetched = await fetch_npm_artifact(name, version, client=client)
        elif eco in ("pypi", "python"):
            fetched = await fetch_pypi_artifact(name, version, client=client)
        else:
            result.error = f"unsupported artifact ecosystem: {ecosystem!r}"
            return result

        if not fetched.ok:
            result.error = fetched.error or "artifact fetch failed"
            return result

        # CPU-bound: off the event loop (see scan_package).
        findings, files_scanned, has_hook = await asyncio.to_thread(scan_artifact_files, fetched)
        # Prefer comparing the artifact against the RELEASE TAG it was built from
        # (accurate); the resolver returns {path: git-blob-sha} for that tag, or None
        # when no matching tag exists — then compute_drift falls back to the branch view.
        release_blob_shas = None
        if release_shas_resolver is not None and fetched.version:
            try:
                release_blob_shas = await release_shas_resolver(fetched.version)
            except Exception:  # noqa: BLE001 — never let tag resolution break a scan
                release_blob_shas = None
        drift, drift_findings = compute_drift(
            fetched, repo_paths, repo_text_hashes, has_install_hook=has_hook,
            release_blob_shas=release_blob_shas, build_dirs=build_dirs,
        )
        findings.extend(drift_findings)

        result.ok = True
        result.ecosystem = fetched.ecosystem
        result.version = fetched.version
        result.kind = fetched.kind
        result.digest = fetched.digest
        result.download_url = fetched.download_url
        result.findings = findings
        result.files_scanned = files_scanned
        result.unpacked_size = fetched.unpacked_size
        result.file_count = fetched.file_count
        result.skipped = fetched.skipped.summary() if fetched.skipped else {}
        result.drift = drift
        result.registry_snapshot = _registry_snapshot()
        return result
    except ArtifactFetchError as exc:
        result.error = str(exc)
        logger.warning("Artifact scan guard/fetch failed for %s:%s — repo-only fallback: %s",
                       eco, name, exc)
        return result
    except Exception as exc:  # noqa: BLE001 — fail-open is mandatory
        result.error = str(exc)
        logger.warning("Artifact scan errored for %s:%s — repo-only fallback",
                       eco, name, exc_info=True)
        return result
