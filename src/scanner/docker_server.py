"""Which MCP server package a container image runs, so its own advisories count.

An image's installed-package inventory goes to OSV as *dependencies*
(:mod:`src.scanner.docker_image`): bounded, saturating, never the answer. That is right
for the base OS and the server's libraries, but wrong for the server itself. When the
package the image runs has an open high advisory, the image is exactly as exposed as
``scan_package`` on that package and version, so it should read the same (at least
Review). This module works out that "primary" package from what the fetch already
read, offline:

1. **Labels.** ``io.modelcontextprotocol.server.name``, ``org.opencontainers.image.title``
   and the last path segment of ``org.opencontainers.image.source``, when one names an
   npm / PyPI package the image actually contains (the version always comes from the
   image's own files, never from a label).
2. **Entrypoint / Cmd.** ``node .../node_modules/<pkg>/...``, ``npx [-y] <pkg>[@ver]``,
   ``uvx <pkg>`` / ``pipx run <pkg>``, ``python -m <module>``, a console script named
   like a package, or ``node <file>.js`` resolved to the nearest ``package.json`` above
   the file.
3. **Workdir manifest.** ``<WorkingDir>/package.json`` or ``<WorkingDir>/pyproject.toml``.

Pure and fail-open: nothing identified returns ``None`` and the caller keeps today's
behaviour, disclosing that the server package was not identified.
"""
from __future__ import annotations

import json
import posixpath
import re
import shlex

try:  # Python 3.11+
    import tomllib
except ModuleNotFoundError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

VIA_LABEL = "label"
VIA_ENTRYPOINT = "entrypoint"
VIA_WORKDIR = "workdir manifest"

UNIDENTIFIED_NOTE = (
    "the MCP server package this image runs was not identified, so only its "
    "dependency advisories were checked"
)

_LABEL_KEYS = (
    "io.modelcontextprotocol.server.name",
    "org.opencontainers.image.title",
    "org.opencontainers.image.source",
)
_NODE_MODULES_RE = re.compile(r"(?:^|/)node_modules/((?:@[^/]+/)?[^/@][^/]*)")
_PY_LAUNCHERS = frozenset({"python", "python3", "python3.10", "python3.11", "python3.12",
                           "python3.13", "python3.14"})
_RUNNERS = frozenset({"sh", "bash", "dumb-init", "tini", "/sbin/tini", "env",
                      "docker-entrypoint.sh", "exec", "-c", "--"})


def _pep503(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _manifest(text: str | None) -> tuple[str, str, str] | None:
    """``(ecosystem, name, version)`` of a package.json / pyproject.toml body."""
    if not text:
        return None
    try:
        doc = json.loads(text)
    except ValueError:
        doc = None
    if isinstance(doc, dict):
        name, ver = doc.get("name"), doc.get("version")
        if isinstance(name, str) and isinstance(ver, str) and name and ver:
            return ("npm", name, ver)
        return None
    if tomllib is None:
        return None
    try:
        proj = (tomllib.loads(text).get("project") or {})
    except (tomllib.TOMLDecodeError, AttributeError, TypeError):
        return None
    name, ver = proj.get("name"), proj.get("version")
    if isinstance(name, str) and isinstance(ver, str) and name and ver:
        return ("PyPI", name, ver)
    return None


class _Inventory:
    """npm / PyPI packages the image contains: the layer inventory plus manifests among
    the image's own files. Lookups by name return the version the image holds."""

    def __init__(self, packages, files: dict):
        self.by_key: dict[tuple[str, str], tuple[str, str]] = {}  # key -> (name, ver)
        self.manifests: dict[str, tuple[str, str, str]] = {}
        for p in packages or []:
            eco = getattr(p, "ecosystem", None)
            if eco in ("npm", "PyPI") and getattr(p, "version", None):
                self._add(eco, p.name, p.version)
        for path, f in (files or {}).items():
            base = posixpath.basename(path)
            if base not in ("package.json", "pyproject.toml"):
                continue
            m = _manifest(getattr(f, "text", None))
            if m:
                self.manifests[path.lstrip("/")] = m
                self._add(*m)

    @staticmethod
    def _key(eco: str, name: str) -> tuple[str, str]:
        return (eco, _pep503(name) if eco == "PyPI" else name)

    def _add(self, eco: str, name: str, version: str) -> None:
        self.by_key.setdefault(self._key(eco, name), (name, version))

    def find(self, name: str, ecos=("npm", "PyPI")) -> tuple[str, str, str] | None:
        if not name:
            return None
        for eco in ecos:
            got = self.by_key.get(self._key(eco, name))
            if got:
                return (eco, got[0], got[1])
        return None

    def nearest_manifest(self, path: str) -> tuple[str, str, str] | None:
        d = posixpath.dirname(path.lstrip("/"))
        while True:
            for base in ("package.json", "pyproject.toml"):
                m = self.manifests.get(posixpath.join(d, base) if d else base)
                if m:
                    return m
            if not d:
                return None
            d = posixpath.dirname(d)


def _argv(config: dict) -> list[str]:
    out: list[str] = []
    for key in ("Entrypoint", "Cmd"):
        v = config.get(key)
        if isinstance(v, str):
            try:
                out += shlex.split(v)
            except ValueError:
                out += v.split()
        elif isinstance(v, list):
            for a in v:
                if not isinstance(a, str):
                    continue
                # ["sh", "-c", "node /app/x.js"]: the shell string is the command.
                if " " in a.strip():
                    try:
                        out += shlex.split(a)
                    except ValueError:
                        out += a.split()
                else:
                    out.append(a)
    return out


def _strip_spec(spec: str) -> str:
    """``@scope/pkg@1.2.3`` → ``@scope/pkg``; ``pkg==1.0`` → ``pkg``."""
    spec = re.split(r"[=<>~!\[]", spec, maxsplit=1)[0]
    if spec.startswith("@"):
        return "@" + spec[1:].split("@", 1)[0]
    return spec.split("@", 1)[0]


def _from_argv(argv: list[str], inv: _Inventory, workdir: str):
    for a in argv:
        m = _NODE_MODULES_RE.search(a)
        if m:
            hit = inv.find(m.group(1), ("npm",))
            if hit:
                return hit
    for i, a in enumerate(argv):
        base = posixpath.basename(a)
        rest = [x for x in argv[i + 1:] if not x.startswith("-")]
        if base in ("npx", "bunx", "pnpx") and rest:
            hit = inv.find(_strip_spec(rest[0]), ("npm",))
            if hit:
                return hit
        if base in ("uvx",) and rest:
            hit = inv.find(_strip_spec(rest[0]), ("PyPI",))
            if hit:
                return hit
        if base == "pipx" and len(rest) >= 2 and rest[0] == "run":
            hit = inv.find(_strip_spec(rest[1]), ("PyPI",))
            if hit:
                return hit
        if base in _PY_LAUNCHERS and argv[i + 1:i + 2] == ["-m"] and i + 2 < len(argv):
            mod = argv[i + 2].split(".", 1)[0]
            hit = inv.find(mod, ("PyPI",))
            if hit:
                return hit
    for a in argv:
        base = posixpath.basename(a)
        if base in _RUNNERS or base in _PY_LAUNCHERS or base in ("node", "npx", "uvx"):
            continue
        if a.endswith((".js", ".mjs", ".cjs", ".py", ".ts")):
            path = a if a.startswith("/") else posixpath.join(workdir or "/", a)
            hit = inv.nearest_manifest(posixpath.normpath(path))
            if hit:
                return hit
            continue
        if a.startswith("-") or ("/" in a.strip("/")
                                 and not a.startswith("/usr/local/bin/")):
            continue
        # A console script (``mcp-server-x``) installed under the package's own name.
        hit = inv.find(base)
        if hit:
            return hit
    return None


def identify_server_package(config: dict | None, files: dict | None,
                            packages: list | None) -> dict | None:
    """The image's primary MCP server package as ``{"ecosystem", "name", "version",
    "via"}``, or ``None`` when nothing names one with confidence."""
    config = config if isinstance(config, dict) else {}
    inv = _Inventory(packages, files or {})
    if not inv.by_key:
        return None
    labels = config.get("Labels") if isinstance(config.get("Labels"), dict) else {}
    for key in _LABEL_KEYS:
        val = labels.get(key)
        if not isinstance(val, str) or not val.strip():
            continue
        val = val.strip()
        cands = [val]
        if key == "org.opencontainers.image.source":
            cands = [val.rstrip("/").rsplit("/", 1)[-1].removesuffix(".git")]
        elif "/" in val and not val.startswith("@"):
            cands.append(val.rsplit("/", 1)[-1])
        for c in cands:
            hit = inv.find(c)
            if hit:
                return {"ecosystem": hit[0], "name": hit[1], "version": hit[2],
                        "via": VIA_LABEL}
    workdir = config.get("WorkingDir") if isinstance(config.get("WorkingDir"), str) else ""
    hit = _from_argv(_argv(config), inv, workdir)
    if hit:
        return {"ecosystem": hit[0], "name": hit[1], "version": hit[2],
                "via": VIA_ENTRYPOINT}
    if workdir:
        d = workdir.strip("/")
        for base in ("package.json", "pyproject.toml"):
            m = inv.manifests.get(posixpath.join(d, base) if d else base)
            if m:
                return {"ecosystem": m[0], "name": m[1], "version": m[2],
                        "via": VIA_WORKDIR}
    return None
