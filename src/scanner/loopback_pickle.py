"""Pickle over local IPC: ``pickle.loads(response.content)`` where the response can only
come from a loopback address (2026-12-11, serena's project-server client).

The critical "Remote pickle/marshal load from response" rule matches the text
``pickle.loads(response…)``. A client that only ever talks to ``127.0.0.1`` is local
IPC between two processes of the same tool: another local user who takes the port
first could still answer with a pickle, which is worth a medium, not a critical.

:func:`client_class` lowers a match only when ALL of this holds in its own file:

* the call is ``pickle.loads(R.content)`` / ``pickle.loads(R)`` inside a method of a
  class ``C``, and ``R`` is bound once in that method, to
  ``requests.<verb>(URL, …)`` / ``httpx.<verb>(URL, …)`` (module imported under its
  own name or an alias) with no proxy / transport argument;
* ``URL`` is ``f"{self.A}/path"``, where ``self.A`` is assigned once in the whole
  file, in ``C.__init__``, as ``f"http://{H}:{P}"``; ``H`` is a parameter whose
  default is the literal ``"127.0.0.1"`` / ``"localhost"`` and that is never
  reassigned; ``P`` is a parameter defaulting to ``None`` or an int, reassigned only
  to an int literal or to an int class constant of this file;
* every reference to ``C`` in the file is a call that leaves ``H`` and ``P`` at their
  defaults (no ``*args`` / ``**kwargs``), or a type annotation; ``C`` is not
  subclassed, aliased or patched, and nothing sets an attribute named ``A`` elsewhere
  or names it in a string (``setattr``);
* nothing builds or re-initialises an instance indirectly (``getattr`` / ``vars`` /
  ``__dict__`` / ``globals()``, ``type(x)(…)``, ``x.__class__(…)``, ``x.__init__(…)``,
  ``__defaults__`` writes, dynamic imports) in this file or any file that names the
  class or its module;
* no file in view sets a ``*_proxy`` environment variable or replaces a function or
  method of the HTTP stack (``HTTPAdapter.send``, ``socket.getaddrinfo``, a
  ``mock.patch("requests…")`` target …).

:func:`restore` re-checks the last point across every Python file in view (a package
or repository scan) and gives the critical back when another file builds the client
with another host or port, subclasses or aliases it, writes ``A``, or replaces the
HTTP module's functions. Any other host, a URL built differently, or a file that does
not parse keeps the critical.
"""
from __future__ import annotations

import ast
import re

RULE = "Remote pickle/marshal load from response"
WHY = ("Unpickles a response from a client that only talks to this machine "
       "(127.0.0.1): local IPC between two processes of the same tool, not a remote "
       "load. Another local user who takes the port first could answer with a pickle, "
       "so review it.")

_LOOPBACK = frozenset({"127.0.0.1", "localhost"})
_HTTP_MODULES = frozenset({"requests", "httpx"})
_VERBS = frozenset({"get", "post", "put", "patch", "delete", "head", "options"})
_BAD_KWARGS = frozenset({"proxies", "proxy", "transport", "mounts", "base_url"})
_PICKLE_MODS = frozenset({"pickle", "cPickle", "_pickle", "marshal"})
# Replacing the HTTP module's functions anywhere in view.
_HTTP_PATCH_RE = re.compile(
    r"\b(?:requests|httpx)(?:\.\w+)*\.(?:get|post|put|patch|delete|head|options|request|"
    r"Session|Client|api)\s*=(?!=)|\bsetattr\s*\(\s*(?:requests|httpx)\b")


def _parse(text: str) -> ast.Module | None:
    try:
        return ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return None


def _parents(tree: ast.AST) -> dict[ast.AST, ast.AST]:
    out: dict[ast.AST, ast.AST] = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            out[child] = node
    return out


def _annotation_ids(tree: ast.AST) -> set[int]:
    """ids of every node inside a type annotation."""
    roots: list[ast.AST] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.arg) and node.annotation is not None:
            roots.append(node.annotation)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.returns:
            roots.append(node.returns)
        elif isinstance(node, ast.AnnAssign):
            roots.append(node.annotation)
    return {id(n) for r in roots for n in ast.walk(r)}


def _http_aliases(tree: ast.Module) -> set[str]:
    out: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.name in _HTTP_MODULES:
                    out.add(a.asname or a.name)
    return out


# The HTTP stack below requests / httpx: replacing any of its functions or methods can
# send the request somewhere else.
_TRANSPORT_MODULES = ("requests", "urllib3", "httpx", "httpcore", "http", "socket", "ssl",
                      "urllib", "aiohttp")
_TRANSPORT_ATTRS = frozenset({
    "send", "request", "urlopen", "getaddrinfo", "create_connection", "get_connection",
    "get_connection_with_tls_context", "merge_environment_settings", "get_environ_proxies",
    "resolve_proxies", "select_proxy", "should_bypass_proxies", "proxy_bypass",
    "getproxies", "_new_conn", "_make_request", "connect", "handle_request",
    "build_connection_pool_key_attributes", "rebuild_proxies", "mount", "trust_env",
})
_TRANSPORT_TARGET_RE = re.compile(
    r"^(?:requests|urllib3|httpx|httpcore|http\.client|socket|ssl|urllib)(?:\.|$)")


def _patches_http(tree: ast.Module) -> bool:
    """The module replaces part of the HTTP stack: an attribute of a name imported from
    it (``import requests as r; r.post = …``, ``HTTPAdapter.send = …``), any attribute
    named like a transport hook, ``setattr`` on such a name, or a patch target string
    (``mock.patch("requests.adapters.HTTPAdapter.send")``)."""
    roots: set[str] = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                if a.name.split(".")[0] in _TRANSPORT_MODULES:
                    roots.add(a.asname or a.name.split(".")[0])
        elif isinstance(n, ast.ImportFrom) and n.module and not n.level \
                and n.module.split(".")[0] in _TRANSPORT_MODULES:
            roots.update(a.asname or a.name for a in n.names)
    for n in ast.walk(tree):
        if isinstance(n, ast.Attribute) and not isinstance(n.ctx, ast.Load):
            # (`self.send = …` sets the object's own attribute; `self.session.send =
            # …` and `x.send = …` may replace a transport method.)
            own_attr = isinstance(n.value, ast.Name) and n.value.id in ("self", "cls")
            if n.attr in _TRANSPORT_ATTRS and not own_attr:
                return True
            root = n.value
            while isinstance(root, ast.Attribute):
                root = root.value
            if isinstance(root, ast.Name) and root.id in roots:
                return True
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and \
                n.func.id == "setattr" and n.args:
            root = n.args[0]
            while isinstance(root, ast.Attribute):
                root = root.value
            if isinstance(root, ast.Name) and root.id in roots:
                return True
            if len(n.args) > 1 and isinstance(n.args[1], ast.Constant) \
                    and n.args[1].value in _TRANSPORT_ATTRS:
                return True
        if isinstance(n, ast.Constant) and isinstance(n.value, str) \
                and _TRANSPORT_TARGET_RE.match(n.value) and "." in n.value:
            return True
    return False


# A ``*_proxy`` environment variable set anywhere in view: Python string keys
# (``os.environ["HTTPS_PROXY"] = …``, ``setdefault("http_proxy", …)``), keyword
# updates, and assignments in shell / .env / Dockerfile / YAML files.
_PROXY_PY_RE = re.compile(
    r"""(?i)['"](?:\w+_)?proxy['"]|\b(?:environ|putenv|setdefault|update)\b[^\n]*"""
    r"""\b\w*_proxy\s*=""")
_PROXY_OTHER_RE = re.compile(
    r"""(?im)^\s*(?:export\s+|ENV\s+|setenv\s+|-\s+)?["']?(?:\w+_)?proxy["']?\s*[:=]""")


def _sets_proxy(path: str, text: str) -> bool:
    if path.lower().endswith((".py", ".pyi")):
        return bool(_PROXY_PY_RE.search(text))
    return bool(_PROXY_OTHER_RE.search(text))


# Building or re-initialising an instance without naming the class at a call site.
_INDIRECT_RE = re.compile(
    r"\btype\s*\([^()\n]*\)\s*\(|__class__|\.\s*__init__\s*\(|__defaults__|"
    r"__kwdefaults__|__dict__|\bvars\s*\(|\bgetattr\s*\(|\bglobals\s*\(|\blocals\s*\(|"
    r"\b__import__\b|\bimportlib\b|\bcopy\s*\.\s*(?:copy|deepcopy|replace)\b|"
    r"\bdataclasses\s*\.\s*replace\b")
_SUPER_INIT_RE = re.compile(r"\bsuper\s*\([^()]*\)\s*\.\s*__init__\s*\(")


def _builds_indirectly(text: str, cls: str) -> bool:
    t = _SUPER_INIT_RE.sub("", text)
    if _INDIRECT_RE.search(t):
        return True
    c = re.escape(cls)
    return bool(re.search(r"\b" + c + r"\s*\.\s*__new__|__new__\s*\(\s*" + c + r"\b", t))


def _name_stores(scope: ast.AST, name: str) -> int:
    n = sum(1 for x in ast.walk(scope) if isinstance(x, ast.Name) and x.id == name
            and not isinstance(x.ctx, ast.Load))
    if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        a = scope.args
        n += sum(1 for x in [*a.posonlyargs, *a.args, *a.kwonlyargs, a.vararg, a.kwarg]
                 if x is not None and x.arg == name)
    return n


def _params(fn: ast.FunctionDef) -> tuple[list[ast.arg], dict[str, ast.AST | None]]:
    """Positional parameters (self dropped) and every parameter's default."""
    a = fn.args
    pos = [*a.posonlyargs, *a.args]
    defaults: dict[str, ast.AST | None] = {p.arg: None for p in [*pos, *a.kwonlyargs]}
    for p, d in zip(pos[len(pos) - len(a.defaults):], a.defaults, strict=True):
        defaults[p.arg] = d
    for p, d in zip(a.kwonlyargs, a.kw_defaults, strict=True):
        defaults[p.arg] = d
    return pos[1:], defaults


def _int_class_const(tree: ast.Module, value: ast.AST, depth: int = 0) -> dict | None:
    """``Cls.ATTR`` where ``Cls`` is a class of this module whose body binds ``ATTR``
    once, to an int literal or to another such constant (``PORT =
    SerenaPorts.PROJECT_SERVER_PORT``), and nothing in the module assigns ``.ATTR``.
    A ``Cls`` imported by name (``from pkg.constants import Cls``) is left to the tree
    pass to resolve (``ext``). Returns ``{"attrs": [...], "ext": [...]}`` or None."""
    if depth > 3 or not (isinstance(value, ast.Attribute)
                         and isinstance(value.value, ast.Name)):
        return None
    if any(isinstance(n, ast.Attribute) and n.attr == value.attr
           and not isinstance(n.ctx, ast.Load) for n in ast.walk(tree)):
        return None
    cls = next((n for n in tree.body if isinstance(n, ast.ClassDef)
                and n.name == value.value.id), None)
    if cls is None:
        imp = [n for n in tree.body if isinstance(n, ast.ImportFrom) and n.module
               and not n.level and any(a.name == value.value.id and not a.asname
                                       for a in n.names)]
        bound = sum(1 for n in ast.walk(tree) if isinstance(n, ast.Name)
                    and n.id == value.value.id and not isinstance(n.ctx, ast.Load))
        if len(imp) != 1 or bound:
            return None
        return {"attrs": [value.attr],
                "ext": [(imp[0].module, value.value.id, value.attr)]}
    v = _class_binding(cls, value.attr)
    if v is None:
        return None
    if isinstance(v, ast.Constant) and type(v.value) is int:
        return {"attrs": [value.attr], "ext": []}
    inner = _int_class_const(tree, v, depth + 1)
    if inner is None:
        return None
    return {"attrs": [value.attr, *inner["attrs"]], "ext": inner["ext"]}


def _class_binding(cls: ast.ClassDef, attr: str) -> ast.AST | None:
    """The value of the one binding of ``attr`` in ``cls``'s body, else None."""
    binds = [s for s in cls.body if isinstance(s, (ast.Assign, ast.AnnAssign))
             and any(isinstance(t, ast.Name) and t.id == attr
                     for t in (s.targets if isinstance(s, ast.Assign) else [s.target]))]
    if len(binds) != 1 or (isinstance(binds[0], ast.Assign) and len(binds[0].targets) != 1):
        return None
    return binds[0].value


def _ext_const_ok(texts: dict[str, str], ext: tuple[str, str, str]) -> bool:
    """The imported ``module.Cls.ATTR`` is an int literal: exactly one file in view
    is that module, and its ``Cls`` binds ``ATTR`` once to an int."""
    mod, cls_name, attr = ext
    rel = mod.replace(".", "/")
    hits = [p for p in texts if p.endswith((rel + ".py", rel + "/__init__.py"))
            and (p == rel + ".py" or p == rel + "/__init__.py"
                 or p.endswith(("/" + rel + ".py", "/" + rel + "/__init__.py")))]
    if len(hits) != 1:
        return False
    tree = _parse(texts[hits[0]])
    if tree is None:
        return False
    classes = [n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == cls_name]
    if len(classes) != 1 or any(isinstance(n, ast.Name) and n.id == cls_name
                                and not isinstance(n.ctx, ast.Load) for n in ast.walk(tree)):
        return False
    v = _class_binding(classes[0], attr)
    return isinstance(v, ast.Constant) and type(v.value) is int


def _base_url_ok(tree: ast.Module, cls: ast.ClassDef, attr: str) -> dict | None:
    """``self.<attr>`` is set once in the module, in ``cls.__init__``, to
    ``f"http://{H}:{P}"`` with a loopback-default ``H``. Returns the constructor facts
    the call-site check needs, else None."""
    stores = [n for n in ast.walk(tree) if isinstance(n, ast.Attribute) and n.attr == attr
              and not isinstance(n.ctx, ast.Load)]
    if len(stores) != 1:
        return None
    if any(isinstance(s, (ast.Assign, ast.AnnAssign)) and any(
            isinstance(t, ast.Name) and t.id == attr
            for t in (s.targets if isinstance(s, ast.Assign) else [s.target]))
           for s in cls.body):
        return None
    init = next((s for s in cls.body if isinstance(s, ast.FunctionDef)
                 and s.name == "__init__"), None)
    if init is None:
        return None
    assign = next((s for s in ast.walk(init) if isinstance(s, ast.Assign)
                   and len(s.targets) == 1 and s.targets[0] is stores[0]), None)
    if assign is None:
        return None
    t = assign.targets[0]
    if not (isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name)
            and t.value.id == "self"):
        return None
    v = assign.value
    if not isinstance(v, ast.JoinedStr):
        return None
    parts = v.values
    if not (len(parts) in (4, 5)
            and isinstance(parts[0], ast.Constant) and parts[0].value == "http://"
            and isinstance(parts[1], ast.FormattedValue)
            and isinstance(parts[2], ast.Constant) and parts[2].value == ":"
            and isinstance(parts[3], ast.FormattedValue)
            and (len(parts) == 4 or (isinstance(parts[4], ast.Constant)
                                     and str(parts[4].value).startswith("/")))):
        return None
    hv, pv = parts[1], parts[3]
    if hv.conversion != -1 or hv.format_spec is not None or pv.conversion != -1 \
            or pv.format_spec is not None:
        return None
    if not (isinstance(hv.value, ast.Name) and isinstance(pv.value, ast.Name)):
        return None
    host, port = hv.value.id, pv.value.id
    pos, defaults = _params(init)
    if init.args.vararg or init.args.kwarg:
        return None
    hd = defaults.get(host, "missing")
    if not (isinstance(hd, ast.Constant) and hd.value in _LOOPBACK):
        return None
    if _name_stores(init, host) != 1:  # the parameter itself only
        return None
    if port not in defaults:
        return None
    pd = defaults[port]
    if not (isinstance(pd, ast.Constant) and (pd.value is None or type(pd.value) is int)):
        return None
    consts: list[str] = []
    ext: list[tuple[str, str, str]] = []
    for n in ast.walk(init):
        if isinstance(n, ast.Name) and n.id == port and not isinstance(n.ctx, ast.Load):
            a = next((s for s in ast.walk(init) if isinstance(s, ast.Assign)
                      and len(s.targets) == 1 and s.targets[0] is n), None)
            if a is None:
                return None
            if isinstance(a.value, ast.Constant) and type(a.value.value) is int:
                continue
            got = _int_class_const(tree, a.value)
            if got is None:
                return None
            consts.extend(got["attrs"])
            ext.extend(got["ext"])
    names = [p.arg for p in pos]
    first = min(names.index(x) for x in (host, port) if x in names) \
        if any(x in names for x in (host, port)) else len(names)
    return {"cls": cls.name, "attr": attr, "host": host, "port": port, "max_pos": first,
            "consts": consts, "ext": ext}


def _refs_ok(tree: ast.Module, facts: dict, *, own_file: bool) -> bool:
    """Every reference to the client class in ``tree`` is a call that keeps the host
    and port at their defaults, or an annotation; nothing writes ``facts['attr']``."""
    cls, attr = facts["cls"], facts["attr"]
    written = {attr, *facts.get("consts", [])}
    if not own_file and any(isinstance(n, ast.Attribute) and n.attr in written
                            and not isinstance(n.ctx, ast.Load) for n in ast.walk(tree)):
        return False
    if any(isinstance(n, ast.Constant) and n.value == attr for n in ast.walk(tree)):
        return False  # setattr(client, "_base_url", …) and friends
    parents = _parents(tree)
    ann = _annotation_ids(tree)
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for a in node.names:
                if a.name.split(".")[-1] == cls and a.asname and a.asname != cls:
                    return False
            continue
        if isinstance(node, ast.ClassDef) and node.name == cls and not own_file:
            return False  # another class of the same name: not followed
        ref = (isinstance(node, ast.Name) and node.id == cls) or (
            isinstance(node, ast.Attribute) and node.attr == cls)
        if not ref:
            continue
        if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
            return False
        if isinstance(node, ast.Attribute) and not isinstance(node.ctx, ast.Load):
            return False
        if id(node) in ann:
            continue
        par = parents.get(node)
        if isinstance(par, ast.Call) and par.func is node:
            if any(isinstance(a, ast.Starred) for a in par.args):
                return False
            if len(par.args) > facts["max_pos"]:
                return False
            if any(k.arg is None or k.arg in (facts["host"], facts["port"])
                   for k in par.keywords):
                return False
            continue
        return False
    return True


def client_class(content: str, line_no: int) -> dict | None:
    """The facts (class, attribute, host / port parameters) when the pickle load on
    1-based ``line_no`` reads a response that can only come from a loopback client
    (module docstring), else None."""
    tree = _parse(content)
    if tree is None or _HTTP_PATCH_RE.search(content):
        return None
    http = _http_aliases(tree)
    if not http or _patches_http(tree):
        return None
    parents = _parents(tree)
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
             and getattr(n, "lineno", 0) == line_no
             and isinstance(n.func, ast.Attribute) and n.func.attr in ("loads", "load")
             and isinstance(n.func.value, ast.Name) and n.func.value.id in _PICKLE_MODS]
    if len(calls) != 1 or len(calls[0].args) != 1 or calls[0].keywords:
        return None
    arg = calls[0].args[0]
    if isinstance(arg, ast.Attribute) and arg.attr == "content" \
            and isinstance(arg.value, ast.Name):
        resp = arg.value.id
    elif isinstance(arg, ast.Name):
        resp = arg.id
    else:
        return None
    fn = parents.get(calls[0])
    while fn is not None and not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
        fn = parents.get(fn)
    cls = parents.get(fn) if fn is not None else None
    if not isinstance(cls, ast.ClassDef) or cls not in tree.body:
        return None
    if _name_stores(fn, resp) != 1:
        return None
    assign = next((s for s in ast.walk(fn) if isinstance(s, ast.Assign)
                   and len(s.targets) == 1 and isinstance(s.targets[0], ast.Name)
                   and s.targets[0].id == resp), None)
    if assign is None or not isinstance(assign.value, ast.Call):
        return None
    req = assign.value
    f = req.func
    if not (isinstance(f, ast.Attribute) and f.attr in _VERBS
            and isinstance(f.value, ast.Name) and f.value.id in http):
        return None
    if any(k.arg is None or k.arg in _BAD_KWARGS for k in req.keywords) \
            or any(isinstance(a, ast.Starred) for a in req.args):
        return None
    url = req.args[0] if req.args else next(
        (k.value for k in req.keywords if k.arg == "url"), None)
    if not isinstance(url, ast.JoinedStr) or not url.values:
        return None
    head, rest = url.values[0], url.values[1:]
    if not (isinstance(head, ast.FormattedValue) and head.conversion == -1
            and head.format_spec is None and isinstance(head.value, ast.Attribute)
            and isinstance(head.value.value, ast.Name) and head.value.value.id == "self"):
        return None
    if not rest or not isinstance(rest[0], ast.Constant) \
            or not str(rest[0].value).startswith("/"):
        return None
    if any(isinstance(n, ast.ClassDef) and n is not cls and any(
            (isinstance(b, ast.Name) and b.id == cls.name)
            or (isinstance(b, ast.Attribute) and b.attr == cls.name) for b in n.bases)
           for n in ast.walk(tree)):
        return None
    facts = _base_url_ok(tree, cls, head.value.attr)
    if facts is None or not _refs_ok(tree, facts, own_file=True):
        return None
    if _builds_indirectly(content, cls.name) or _sets_proxy("x.py", content):
        return None
    return facts


def restore(findings: list, texts: dict[str, str]) -> list:
    """Give a lowered loopback pickle load (``loopback_pre``) its grade back when any
    other Python file in view can point the client somewhere else (module
    docstring). Mutates and returns ``findings``."""
    for f in findings:
        pre = getattr(f, "loopback_pre", None)
        if pre is None or f.remediation != WHY:
            continue
        facts = pre[3]
        own = getattr(f, "file_path", "") or ""
        # A port constant imported from another module must be an int there.
        bad = not all(_ext_const_ok(texts, tuple(e)) for e in facts.get("ext", []))
        stem = own.rsplit("/", 1)[-1].rsplit(".", 1)[0]
        for p, t in texts.items():
            if bad:
                break
            if not t:
                continue
            if _sets_proxy(p, t):
                bad = True
                break
            if not p.lower().endswith((".py", ".pyi")):
                continue
            if _HTTP_PATCH_RE.search(t) or re.search(
                    r"\b(?:requests|urllib3|httpx|httpcore|http|socket|ssl|urllib|aiohttp)\b",
                    t):
                tree = _parse(t)
                if tree is None or _patches_http(tree) or _HTTP_PATCH_RE.search(t):
                    bad = True
                    break
            words = [facts["cls"], facts["attr"], *facts.get("consts", [])]
            names_it = any(re.search(r"\b" + re.escape(w) + r"\b", t) for w in words)
            # Files that can reach the class: this one, and any naming the class or
            # its module.
            reaches = p == own or re.search(r"\b" + re.escape(facts["cls"]) + r"\b", t) or (
                stem and re.search(r"\b" + re.escape(stem) + r"\b", t))
            if reaches:
                if _builds_indirectly(t, facts["cls"]):
                    bad = True
                    break
            if p == own or not names_it:
                continue
            tree = _parse(t)
            if tree is None or not _refs_ok(tree, facts, own_file=False):
                bad = True
                break
        if bad:
            f.severity, f.payload, f.remediation = pre[0], pre[1], pre[2]
    return findings
