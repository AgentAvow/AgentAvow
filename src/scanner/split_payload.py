"""Split payloads in a published Python artifact: ``split_loader_exec``.

A loader that looks ordinary line by line: it takes a value from ANOTHER package
(``from y import BLOB``, ``y.__path__``, ``import_module("y")``) or from a data file the
artifact ships (``importlib.resources``, ``pkgutil.get_data``, ``open(<dir>/x.dat)``),
decodes or unmarshals it, and hands it to an exec-class sink (``exec`` / ``eval``,
``types.FunctionType``, ``runpy.run_path``, ``spec_from_file_location`` +
``exec_module``, ``ctypes.CDLL``, a process). The per-line engine sees each half on
its own and lets both through; this module follows the value.

Signal, within one function (or the module body):

    origin (another package, or a shipped non-.py file)
    AND (a decoder, OR a shipped non-.py file, OR marshal / pickle)
    AND an exec-class sink.

"Another package" means data that package DEFINES (``from y import BLOB``, ``y.BLOB``,
``getattr(y, "BLOB")``) or its files and resources (``y.__file__`` / ``y.__path__``
joins, ``importlib.resources``, ``pkgutil.get_data``). A value returned by a method on
that package's objects (``sock.recv()``, ``client.get()``, ``resp.content``) or by its
functions is computed at run time and is not an origin; other rules still see it.

Any one alone is ordinary Python. Import aliases are resolved first (``from base64
import b64decode as d``, ``import codecs as c``), and a call to a module-level function
of the same file carries what that function returns (one level: a helper's summary never
consults another helper's). Severity:

* **high**: the chain above.
* **critical**: the chain runs at import time (module body, a ``.pth`` file, the root
  ``setup.py``), or the same file carries an install signal
  (``install_signals.py_signals``: net + recon, callback host, credentials, persistence).
* A bare ``import_module(var)`` + ``getattr`` call with no decoder and no data file is
  dynamic dispatch: the line engine keeps it a low capability and this module adds
  nothing.

False-positive control is by call SHAPE, never by package name: an entry point's
``ep.load()``, pluggy / stevedore managers and ``importlib.metadata`` never produce a
tainted value (they return objects, not bytes); a relative ``import_module(".x",
__name__)`` is the package's own code; an exec of the package's own ``.py`` file
(``_version.py``) into a namespace has no other-package or data-file origin; source text
built in-process (templates, generated classes) has no origin either.

Findings are plain dicts mapped to ``Finding`` by :func:`to_findings`, as in
``supply_chain``.
"""
from __future__ import annotations

import ast
import logging
import re
import sys
import warnings
from collections.abc import Iterable
from pathlib import PurePosixPath

from src.scanner import install_signals

RULE = "split_loader_exec"
logger = logging.getLogger(__name__)
# Coverage-gap key for a file this module could not finish (shared with the repo scan's
# per-file engine errors; verdict notes it as "could not be scanned").
GAP_KEY = "scan_errors"
# Expression nesting ``taint`` follows before it stops and marks the scope truncated.
# Real loaders nest a handful of levels; deeply nested calls or containers would
# otherwise exhaust the interpreter stack (#544 review). Left-deep chains (``a + a +
# ...``, ``a.b.c``) are walked iteratively and never count against this.
_MAX_DEPTH = 100
NAME = "Code from another package or a shipped data file decoded and run"

# Taint labels.
_XPKG = "xpkg"        # a value from another top-level package
_BLOB = "blob"        # contents of a shipped non-.py file
_BLOBNAME = "blobnm"  # a path / name that ends in a non-.py file extension
_DECODED = "decoded"  # passed through a decoder
_LOADS = "loads"      # marshal / pickle loaded
_ROUNDTRIP = "rtrip"  # bytes this code just pickled itself (pickle.loads(pickle.dumps(x)))
_ORIGINS = {_XPKG, _BLOB}
_QUALIFIERS = {_DECODED, _BLOB, _LOADS}

_STDLIB = set(getattr(sys, "stdlib_module_names", ())) | {"__future__"}

_DECODERS = {
    "b64decode", "b32decode", "b16decode", "b85decode", "a85decode", "urlsafe_b64decode",
    "standard_b64decode", "decodebytes", "decodestring", "unhexlify", "a2b_base64",
    "a2b_hex", "a2b_uu", "fromhex", "decompress",
}
_CODEC_DECODER_RE = re.compile(r"rot.?13|base64|hex|zlib|bz2|uu|quopri", re.I)
_LOADERS = {"marshal.loads", "pickle.loads", "dill.loads", "cloudpickle.loads",
            "marshal.load", "pickle.load", "dill.load", "_pickle.loads"}
_READERS = {"read", "read_bytes", "read_text", "get_data", "read_binary", "open_binary",
            "open_text", "readlines"}
_RESOURCE_CALLS = {"files", "read_binary", "read_text", "get_data", "open_binary",
                   "open_text", "resource_string", "resource_stream", "resource_filename",
                   "as_file", "path"}
_RESOURCE_MODS = {"importlib.resources", "resources", "importlib_resources", "pkgutil",
                  "pkg_resources"}
# Python-code path sinks only. A native library (ctypes.CDLL) loaded from another
# package's directory is how GPU / runtime wheels are wired together, and a process
# started on a file is graded by the line engine's exec rules: neither is in scope here.
_PATH_SINKS = {"runpy.run_path", "run_path"}
_CODE_SINKS = {"exec", "eval", "types.FunctionType", "FunctionType", "builtins.exec",
               "builtins.eval"}
# Methods that keep a value's other-package origin: they transform data or paths the
# package defines or ships (str / bytes methods, pathlib and importlib.resources
# traversal, file readers). Any other method called on something from another package
# returns a value computed at run time (``sock.recv()``, ``client.get()``): no origin.
_DATA_METHODS = {
    "decode", "encode", "strip", "lstrip", "rstrip", "replace", "join", "split",
    "splitlines", "format", "lower", "upper", "translate", "removeprefix",
    "removesuffix", "hex", "joinpath", "with_name", "with_suffix", "resolve",
    "absolute", "open", "read", "read_bytes", "read_text", "readlines",
} | _READERS | _DECODERS
_FILE_EXT_RE = re.compile(r"\.([A-Za-z0-9_]{1,8})$")
# Data-file extensions a payload hides in. A closed list: a dotted module name
# ("html.parser"), a native library ("libc.so.6", "x.dll") or a script for another
# runtime ("check.js") is not a hidden Python payload.
_BLOB_EXT = {"dat", "bin", "txt", "b64", "enc", "pkl", "pickle", "marshal", "raw", "data",
             "blob", "png", "jpg", "jpeg", "gif", "ico", "bmp", "wav", "mp3", "db", "pyc",
             "pyz", "zip", "gz", "xz", "bz2", "tmp", "cache", "res", "lock", "cfg", "ini",
             "json"}


def _dotted(node: ast.AST) -> str:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return ""


def _blobname(s: str) -> bool:
    s = s.strip()
    if not s or " " in s or len(s) > 260:
        return False
    m = _FILE_EXT_RE.search(s)
    return bool(m) and m.group(1).lower() in _BLOB_EXT


class _Analyzer:
    """Flow-insensitive taint over one scope (the module body, or one function)."""

    def __init__(self, own: set[str], xpkg_names: dict[str, str],
                 aliases: dict[str, str] | None = None,
                 returns: dict[str, set[str]] | None = None) -> None:
        self.own = own
        self.xpkg_names = xpkg_names     # local name -> other package it came from
        self.aliases = aliases or {}     # local name -> dotted name it was imported as
        self.returns = returns or {}     # same-file function -> taint of its return value
        self.env: dict[str, set[str]] = {}
        self.hits: list[tuple[ast.AST, str, set[str]]] = []
        self.truncated = False           # an expression deeper than _MAX_DEPTH
        self._depth = 0

    # -- helpers ------------------------------------------------------------------
    def _name(self, func: ast.AST) -> str:
        """Dotted name of a call target with import aliases resolved (``d`` from
        ``from base64 import b64decode as d`` reads ``base64.b64decode``)."""
        fname = _dotted(func)
        if not fname:
            return ""
        head, _, rest = fname.partition(".")
        full = self.aliases.get(head)
        return (full + ("." + rest if rest else "")) if full else fname

    def _is_other(self, modname: str) -> bool:
        top = modname.split(".")[0]
        return bool(top) and top not in self.own and top not in _STDLIB

    def taint(self, node: ast.AST | None) -> set[str]:
        """Taint labels of ``node``. Bounded: past ``_MAX_DEPTH`` nested expressions the
        rest reads untainted and the scope is marked ``truncated`` (a coverage gap)."""
        if self._depth >= _MAX_DEPTH:
            self.truncated = True
            return set()
        self._depth += 1
        try:
            return self._taint(node)
        finally:
            self._depth -= 1

    def _taint(self, node: ast.AST | None) -> set[str]:  # noqa: C901 - one dispatch
        if node is None:
            return set()
        if isinstance(node, ast.Constant):
            if isinstance(node.value, str) and _blobname(node.value):
                return {_BLOBNAME}
            return set()
        if isinstance(node, ast.Name):
            out = set(self.env.get(node.id, ()))
            if node.id in self.xpkg_names:
                out.add(_XPKG)
            return out
        # Left-deep chains (``a.b.c``, ``x[0][1]``, ``a + b + c``; generated code has
        # thousands of terms) are walked in a loop, so they never spend depth.
        if isinstance(node, (ast.Attribute, ast.Subscript)):
            while isinstance(node, (ast.Attribute, ast.Subscript)):
                node = node.value
            return self.taint(node)
        if isinstance(node, ast.BinOp):
            out: set[str] = set()
            while isinstance(node, ast.BinOp):
                out |= self.taint(node.right)
                node = node.left
            return out | self.taint(node)
        if isinstance(node, ast.JoinedStr):
            out = set()
            for v in node.values:
                out |= self.taint(v.value if isinstance(v, ast.FormattedValue) else v)
            return out
        if isinstance(node, (ast.Await, ast.Starred)):
            return self.taint(node.value)
        if isinstance(node, ast.IfExp):
            return self.taint(node.body) | self.taint(node.orelse)
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            out = set()
            for e in node.elts:
                out |= self.taint(e)
            return out
        if isinstance(node, ast.Call):
            return self._call_taint(node)
        return set()

    def _args_taint(self, node: ast.Call) -> set[str]:
        out: set[str] = set()
        for a in node.args:
            out |= self.taint(a)
        for k in node.keywords:
            out |= self.taint(k.value)
        return out

    def _call_taint(self, node: ast.Call) -> set[str]:
        """Taint of a call's value. A call made ON something from another package (its
        function, class or object: ``sock.recv()``, ``client.get()``, ``y.load()``)
        returns a value that package computed at run time, not one it defines, so the
        other-package origin does not pass through it. Only the package's defined data
        (``from y import BLOB``, ``y.BLOB``, ``getattr(y, "BLOB")``) and its files and
        resources count; data and path methods on those (``.decode()``,
        ``.joinpath()``, ``.read()``) keep it (#544 review, 12-06)."""
        out = self._call_taint_inner(node)
        if _XPKG not in out or (isinstance(node.func, ast.Name)
                                and node.func.id in self.returns):
            return out
        if isinstance(node.func, ast.Attribute):
            if node.func.attr in _DATA_METHODS:
                return out
            callee = self.taint(node.func.value)
        else:
            callee = self.taint(node.func)
        if _XPKG in callee and _XPKG not in self._args_taint(node):
            out = out - {_XPKG}
        return out

    def _call_taint_inner(self, node: ast.Call) -> set[str]:  # noqa: C901
        fname = self._name(node.func)
        last = fname.rsplit(".", 1)[-1] if fname else (
            node.func.attr if isinstance(node.func, ast.Attribute) else "")
        recv = self.taint(node.func.value) if isinstance(node.func, ast.Attribute) else set()
        args = self._args_taint(node)
        if isinstance(node.func, ast.Name) and node.func.id in self.returns:
            # A same-file helper (``load()`` included): its return value, not a plugin.
            return args | self.returns[node.func.id]
        # Plugin metadata loaders return objects, never bytes: not a source.
        if last in {"entry_points", "iter_entry_points", "load_setuptools_entrypoints"}:
            return set()
        if last == "load" and fname not in _LOADERS:
            return set()     # ep.load(), json.load(): an object, not code
        if last in {"import_module", "__import__"} and node.args:
            a0 = node.args[0]
            if isinstance(a0, ast.Constant) and isinstance(a0.value, str):
                return {_XPKG} if (not a0.value.startswith(".")
                                   and self._is_other(a0.value)) else set()
            if isinstance(a0, ast.JoinedStr) and a0.values and isinstance(
                    a0.values[0], ast.Constant) and str(a0.values[0].value).startswith("."):
                return set()     # relative: the package's own submodule
            return args - {_BLOBNAME}
        if fname == "getattr" and len(node.args) >= 2:
            # getattr(y, "BLOB") is y.BLOB; getattr(y, name) is dynamic dispatch.
            a1 = node.args[1]
            base = self.taint(node.args[0])
            if not (isinstance(a1, ast.Constant) and isinstance(a1.value, str)):
                base.discard(_XPKG)
            return base | self.taint(a1)
        if last in {"dumps", "dump"}:
            return {_ROUNDTRIP}
        if fname in _LOADERS:
            if _ROUNDTRIP in args:
                return set()     # a pickle round-trip of the code's own object
            return args | {_LOADS}
        if last in _DECODERS or (last == "decode" and fname.startswith("codecs") and any(
                isinstance(a, ast.Constant) and isinstance(a.value, str)
                and _CODEC_DECODER_RE.search(a.value) for a in node.args[1:])):
            return args | recv | {_DECODED}
        mod = fname.rsplit(".", 1)[0] if "." in fname else ""
        if last in _RESOURCE_CALLS and (mod in _RESOURCE_MODS or fname == last):
            out = args | recv
            # resources.files("<other>") / get_data("<other>", ...)
            if node.args and isinstance(node.args[0], ast.Constant) and isinstance(
                    node.args[0].value, str) and self._is_other(node.args[0].value):
                out.add(_XPKG)
            if _BLOBNAME in out and last in {"get_data", "read_binary", "read_text",
                                             "open_binary", "open_text",
                                             "resource_string"}:
                out.add(_BLOB)
            return out
        out = args | recv
        if last in _READERS and _BLOBNAME in out:
            out.add(_BLOB)
        if fname == "open" and _BLOBNAME in args:
            out.add(_BLOB)
        return out

    # -- statements ---------------------------------------------------------------
    def _bind(self, target: ast.AST, t: set[str]) -> None:
        if isinstance(target, ast.Name):
            self.env.setdefault(target.id, set()).update(t)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for e in target.elts:
                self._bind(e, t)
        elif isinstance(target, (ast.Attribute, ast.Subscript, ast.Starred)):
            self._bind(target.value, t)

    def _propagate(self, body: list[ast.stmt]) -> None:
        for node in _walk_scope(body):
            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                t = self.taint(node.value)
                for tg in targets:
                    self._bind(tg, t)
            elif isinstance(node, ast.NamedExpr):
                self._bind(node.target, self.taint(node.value))
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    if item.optional_vars is not None:
                        self._bind(item.optional_vars, self.taint(item.context_expr))
            elif isinstance(node, (ast.For, ast.AsyncFor)):
                self._bind(node.target, self.taint(node.iter))
            elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
                # `buf.write(tainted)` / `parts.append(tainted)` taints the receiver.
                c = node.value
                if isinstance(c.func, ast.Attribute) and c.func.attr in {
                        "write", "append", "extend", "update", "join"}:
                    self._bind(c.func.value, self._args_taint(c))

    def return_taint(self, body: list[ast.stmt]) -> set[str]:
        """Taint of the values ``body`` returns (after :meth:`_propagate`)."""
        out: set[str] = set()
        for node in _walk_scope(body):
            if isinstance(node, ast.Return):
                out |= self.taint(node.value)
        return out

    def run(self, body: list[ast.stmt]) -> None:
        # Two passes reach a fixed point for straight-line loaders (a = ..; b = f(a)).
        self._propagate(body)
        self._propagate(body)
        for node in _walk_scope(body):
            if isinstance(node, ast.Call):
                self._check_sink(node)

    def _check_sink(self, node: ast.Call) -> None:
        fname = self._name(node.func)
        last = fname.rsplit(".", 1)[-1] if fname else (
            node.func.attr if isinstance(node.func, ast.Attribute) else "")
        t: set[str] = set()
        kind = ""
        if fname in _CODE_SINKS:
            t = self.taint(node.args[0]) if node.args else set()
            kind = fname.rsplit(".", 1)[-1]
            t.discard(_BLOBNAME)
        elif fname in _PATH_SINKS or fname in {"runpy.run_module"}:
            t = self.taint(node.args[0]) if node.args else set()
            if _BLOBNAME in t:
                t.add(_BLOB)
            kind = fname
        elif last == "exec_module" and isinstance(node.func, ast.Attribute):
            t = self.taint(node.func.value) | self._args_taint(node)
            if _BLOBNAME in t:
                t.add(_BLOB)
            kind = "exec_module"
        elif fname == "" and isinstance(node.func, ast.Call):
            # FunctionType(code, g)() / pickle.loads(x)() : calling a loaded value.
            inner = self.taint(node.func)
            if _LOADS in inner or _DECODED in inner:
                t, kind = inner, "call of a loaded value"
        elif isinstance(node.func, ast.Name) and _LOADS in self.env.get(node.func.id, ()):
            t, kind = set(self.env[node.func.id]), "call of a loaded value"
        if kind and (t & _ORIGINS) and (t & _QUALIFIERS):
            self.hits.append((node, kind, t))


def _walk_scope(body: list[ast.stmt]) -> Iterable[ast.AST]:
    """Every node in ``body`` without descending into nested function definitions
    (each function is its own scope)."""
    stack: list[ast.AST] = [n for n in reversed(body) if not isinstance(
        n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    while stack:
        node = stack.pop()
        yield node
        for child in reversed(list(ast.iter_child_nodes(node))):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                continue
            stack.append(child)


def _imports(tree: ast.Module, own: set[str]) -> dict[str, str]:
    """Local names bound to another top-level package anywhere in the file."""
    out: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                top = a.name.split(".")[0]
                if top not in own and top not in _STDLIB:
                    out[(a.asname or a.name).split(".")[0]] = top
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            top = node.module.split(".")[0]
            if top not in own and top not in _STDLIB:
                for a in node.names:
                    out[a.asname or a.name] = top
    return out


def _aliases(tree: ast.Module) -> dict[str, str]:
    """Local names an import renames, mapped to what they stand for
    (``import codecs as c`` -> ``c: codecs``; ``from zlib import decompress as z`` ->
    ``z: zlib.decompress``). A bare ``from codecs import decode`` is included so the
    codec check sees the module. Relative imports are the package's own code: skipped."""
    out: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.asname and a.asname != a.name:
                    out[a.asname] = a.name
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            for a in node.names:
                if a.name == "*":
                    continue
                if (a.asname and a.asname != a.name) or node.module == "codecs":
                    out[a.asname or a.name] = f"{node.module}.{a.name}"
    return out


def _helpers(tree: ast.Module) -> dict[str, list[ast.stmt]]:
    """Module-level functions by name (the last definition wins, as at run time)."""
    return {n.name: n.body for n in tree.body
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}


_LAYOUT_DIRS = {"src", "lib", "python"}


def _own_top(path: str) -> str:
    """The top-level import name a shipped file belongs to (``src/`` layouts unwrapped)."""
    parts = PurePosixPath(path).parts
    if len(parts) > 2 and parts[0] in _LAYOUT_DIRS:
        parts = parts[1:]
    if not parts:
        return ""
    return parts[0] if len(parts) > 1 else PurePosixPath(parts[0]).stem


def shipped_packages(paths: Iterable[str]) -> set[str]:
    """Top-level import names the artifact ships as packages (a dir with __init__.py)."""
    out: set[str] = set()
    for p in paths:
        if PurePosixPath(p).name == "__init__.py":
            top = _own_top(p)
            if top:
                out.add(top)
    return out


def _own_set(path: str, shipped: set[str]) -> set[str]:
    """What counts as the file's OWN code: its package, or, for a file outside every
    shipped package (tests/, docs/, examples/, scripts/), every package the artifact
    ships (a test importing the package under test is not cross-package)."""
    top = _own_top(path)
    if top in shipped:
        return {top}
    return set(shipped) | ({top} if top else set())


def _scopes(tree: ast.Module) -> Iterable[tuple[list[ast.stmt], bool]]:
    """(body, runs_at_import) for the module body and every function."""
    yield tree.body, True
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield node.body, False


def _line(source: str, n: int) -> str:
    lines = source.splitlines()
    return lines[n - 1].strip()[:200] if 0 < n <= len(lines) else ""


# A decoder or loader and an exec-class sink on one line, fed by another package's path
# or a resource read: the fallback for files that do not parse.
_FALLBACK_RE = re.compile(
    r"""(?:\bexec|\beval|run_path|FunctionType|exec_module)\s*\(.*"""
    r"""(?:b64decode|b85decode|unhexlify|fromhex|decompress|marshal\.loads|pickle\.loads)"""
    r""".*(?:importlib\.resources|\bresources\.|get_data\s*\(|__path__|\.__file__)""")


def detect_split_loader_exec(source: str, file_path: str,
                             shipped: set[str] | None = None,
                             gaps: dict | None = None) -> list[dict]:
    """``split_loader_exec`` findings for one shipped Python (or ``.pth``) file.
    ``shipped`` is :func:`shipped_packages` of the artifact. When an expression is too
    deep to follow in full, ``gaps[GAP_KEY]`` is bumped (the findings found so far are
    still returned)."""
    name = PurePosixPath(file_path).name.lower()
    is_pth = name.endswith(".pth")
    if is_pth:
        # site.py runs only the lines that start with `import`.
        source = "\n".join(ln if ln.startswith(("import ", "import\t")) else ""
                           for ln in source.splitlines())
    import_time_file = is_pth or file_path == "setup.py"
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")   # invalid escapes in shipped code
            tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        out = []
        for i, ln in enumerate(source.splitlines()[:20000], 1):
            if _FALLBACK_RE.search(ln):
                out.append(_hit(file_path, i, ln.strip()[:200], "high", "unparsed line"))
        return out
    # A .pth file belongs to no package: every import in it is someone else's code.
    own: set[str] = set() if is_pth else _own_set(file_path, set(shipped or ()))
    xpkg = _imports(tree, own)
    aliases = _aliases(tree)
    signals = install_signals.py_signals(source)
    reason = install_signals.suspicious_reason(signals)
    findings: list[dict] = []
    seen: set[int] = set()
    truncated = False
    # One level of intra-file summary: what each module-level function returns, computed
    # once per file without consulting other summaries (no recursion between helpers),
    # so `def load(): return b64decode(BLOB)` makes `exec(load())` a decoded value.
    pre = _Analyzer(own, xpkg, aliases)
    pre._propagate(tree.body)
    pre._propagate(tree.body)
    truncated = pre.truncated
    returns: dict[str, set[str]] = {}
    for fn, fbody in _helpers(tree).items():
        h = _Analyzer(own, xpkg, aliases)
        h.env = {k: set(v) for k, v in pre.env.items()}
        h._propagate(fbody)
        h._propagate(fbody)
        t = h.return_taint(fbody)
        truncated = truncated or h.truncated
        if t - {_BLOBNAME}:
            returns[fn] = t
    module_env: dict[str, set[str]] = {}
    for body, at_import in _scopes(tree):
        a = _Analyzer(own, xpkg, aliases, returns)
        if not at_import:
            a.env = {k: set(v) for k, v in module_env.items()}
        a.run(body)
        truncated = truncated or a.truncated
        if at_import:
            module_env = a.env
        for node, kind, _t in a.hits:
            ln = getattr(node, "lineno", 0)
            if ln in seen:
                continue
            seen.add(ln)
            critical = at_import or import_time_file or bool(reason)
            why = ("runs at import time" if (at_import or import_time_file)
                   else (reason or "") if reason else "")
            findings.append(_hit(file_path, ln, _line(source, ln),
                                 "critical" if critical else "high", kind, why))
    if truncated and gaps is not None:
        gaps[GAP_KEY] = int(gaps.get(GAP_KEY) or 0) + 1
    return findings


def _hit(path: str, line: int, snippet: str, severity: str, sink: str,
         why: str = "") -> dict:
    return {
        "rule": RULE, "severity": severity, "file_path": path, "line_number": line,
        "snippet": snippet, "sink": sink, "why": why,
    }


def to_findings(hits: list[dict]) -> list:
    from src.scanner.scan import Finding
    return [Finding(
        category="unsafe_exec",
        name=NAME,
        severity=h["severity"],
        file_path=h["file_path"],
        line_number=h["line_number"],
        snippet=h["snippet"],
        remediation=(
            "A value read from another package or a shipped data file is decoded or "
            "unmarshalled and run (" + h["sink"] + (f"; {h['why']}" if h["why"] else "")
            + "). Ship plain source, or load plugins through declared entry points."),
    ) for h in hits]


def scan_files(files: dict[str, str], gaps: dict | None = None) -> list:
    """Findings for every shipped ``.py`` / ``.pth`` file in ``files`` (path -> text).

    Fail-open per file: a file the analysis raises on (``RecursionError`` included) or
    cannot follow in full is counted in ``gaps[GAP_KEY]`` and the scan moves on, so one
    unusual file never stops the artifact scan or hides a sibling's finding."""
    out: list = []
    shipped = shipped_packages(files)
    for path, text in files.items():
        if not text or not path.endswith((".py", ".pth")):
            continue
        try:
            hits = detect_split_loader_exec(text, path, shipped, gaps=gaps)
        except Exception:  # noqa: BLE001 - RecursionError is an Exception; never BaseException
            logger.warning("split_loader_exec: could not scan %s", path, exc_info=True)
            if gaps is not None:
                gaps[GAP_KEY] = int(gaps.get(GAP_KEY) or 0) + 1
            continue
        out.extend(to_findings(hits))
    return out
