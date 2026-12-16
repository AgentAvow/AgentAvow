"""A package.json script that starts a dev server open to the network (#687 part B).

Vite CVE-2026-140097 (on CISA's KEV list) is exploited against dev servers reachable
from the network (``vite --host``) to plant an implant that steals AI coding tool logins
and cloud keys. A repo whose own scripts bind its dev server to every interface makes
that the default for anyone who clones it and runs ``npm run dev``.

Shown, never graded (as ADR 0011 does for dev dependencies): severity ``info`` and
``installed=False``, which the scorer and the decision ignore. A dev script is not part
of what a consumer installs, and binding to all interfaces is common and legitimate in
containers; the note is for the person running it. Pairs with the dev-toolchain KEV
warning (#688), which says whether the pinned vite is an exploited version.
"""
from __future__ import annotations

import json
import re
import shlex

_LOOPBACK = frozenset({"localhost", "::1", "[::1]"})
# Dev-server commands: the flags that bind them, and the subcommands that start a DEV
# server (None: any subcommand except the build-only ones). `next start` is production.
_SERVERS: dict[str, tuple[tuple[str, ...], frozenset[str] | None]] = {
    "vite": (("--host",), None),
    "astro": (("--host",), frozenset({"dev", "preview"})),
    "nuxt": (("--host", "--hostname"), frozenset({"dev"})),
    "nuxi": (("--host", "--hostname"), frozenset({"dev"})),
    "next": (("-H", "--hostname"), frozenset({"dev"})),
    "webpack-dev-server": (("--host",), None),
}
_BUILD_ONLY = frozenset({"build", "optimize"})
_WRAPPERS = frozenset({"npx", "bunx", "pnpm", "yarn", "exec", "dlx", "sudo", "env", "nohup",
                       "cross-env", "cross-env-shell", "dotenv", "time", "nice"})
# `&` too: `a & b` runs both, and each is checked.
_SEG_RE = re.compile(r"&&|\|\||;|\||&")
_ENV_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$")
NAME = "Dev server open to the network"


def _loopback(value: str) -> bool:
    v = value.strip("'\"").lower()
    return v in _LOOPBACK or v.startswith("127.")


def _unknown(value: str) -> bool:
    return "$" in value or "%" in value  # set elsewhere ($HOST, %HOST%): can't tell


def _flag_exposed(words: list[str], flags: tuple[str, ...]) -> bool:
    for k, w in enumerate(words):
        for f in flags:
            if w == f:
                nxt = words[k + 1] if k + 1 < len(words) else ""
                if not nxt or nxt.startswith("-"):
                    return f == "--host"  # a bare --host means every interface
                return not _unknown(nxt) and not _loopback(nxt)
            if w.startswith(f + "="):
                v = w.split("=", 1)[1]
                return not _unknown(v) and not _loopback(v)
    return False


def _words(seg: str) -> list[str]:
    try:
        return shlex.split(seg)
    except ValueError:
        return seg.split()


def _servers_in(seg: str, depth: int = 0) -> list[str]:
    """Dev servers this command segment starts open to the network. The server must be
    the command being run (after env assignments and wrappers such as npx, cross-env,
    sudo); a quoted word holding a whole command (`concurrently "vite --host"`) is read
    as its own command."""
    words = _words(seg)
    found: list[str] = []
    env_host: str | None = None
    k = 0
    while k < len(words):
        w = words[k]
        m = _ENV_RE.match(w)
        if m:
            if m.group(1) in ("HOST", "HOSTNAME"):
                env_host = m.group(2)
            k += 1
        elif w.rsplit("/", 1)[-1] in _WRAPPERS or (k and w.startswith("-")
                                                    and words[k - 1] in _WRAPPERS):
            k += 1
        else:
            break
    if k < len(words):
        head = words[k].rsplit("/", 1)[-1].split("@", 1)[0]
        argv = words[k + 1:]
        if head == "webpack" and argv[:1] == ["serve"]:
            head, argv = "webpack-dev-server", argv[1:]
        spec = _SERVERS.get(head)
        if spec and not (head == "webpack" and not argv):
            flags, subs = spec
            sub = argv[0] if argv and not argv[0].startswith("-") else None
            starts = (sub in subs) if subs is not None else (sub not in _BUILD_ONLY)
            if starts and (_flag_exposed(argv, flags) or (
                    env_host is not None and not _unknown(env_host)
                    and not _loopback(env_host))):
                found.append(head)
    if depth < 2:  # a whole command passed as one quoted word
        for w in words:
            if " " in w.strip():
                for part in _SEG_RE.split(w):
                    found += _servers_in(part, depth + 1)
    return found


_KEY_RE = re.compile(r'^\s*"((?:[^"\\]|\\.)*)"\s*:')
_MAX_PER_FILE = 5  # bounds the work and the report on a pathological package.json
_NAME_MAX = 60


def _script_lines(lines: list[str]) -> dict[str, int]:
    """Line number (1-based) of each key from the ``"scripts"`` key onward, built in one
    pass, so a ``"keywords": ["dev"]`` above ``scripts`` is never reported as the
    location. Keys are decoded like JSON so escaped names still match."""
    start = next((i for i, ln in enumerate(lines) if _KEY_RE.match(ln)
                  and _KEY_RE.match(ln).group(1) == "scripts"), None)
    if start is None:
        return {}
    index: dict[str, int] = {"\0scripts": start + 1}
    for i in range(start + 1, len(lines)):
        m = _KEY_RE.match(lines[i])
        if not m:
            continue
        try:
            key = json.loads(f'"{m.group(1)}"')
        except ValueError:
            key = m.group(1)
        index.setdefault(key, i + 1)
    return index


def exposed_dev_server_findings(content: str, file_path: str) -> list[dict]:
    """Finding dicts (scanner ``Finding`` fields) for package.json scripts that start a
    known dev server bound beyond loopback. At most ``_MAX_PER_FILE`` findings. Never
    raises."""
    try:
        data = json.loads(content)
    except (ValueError, TypeError, RecursionError):
        return []
    scripts = data.get("scripts") if isinstance(data, dict) else None
    if not isinstance(scripts, dict):
        return []
    index: dict[str, int] | None = None
    out: list[dict] = []
    for name, cmd in scripts.items():
        if len(out) >= _MAX_PER_FILE:
            break
        if not isinstance(cmd, str):
            continue
        servers: list[str] = []
        for seg in _SEG_RE.split(cmd):
            servers += [x for x in _servers_in(seg) if x not in servers]
        for server in servers:
            if len(out) >= _MAX_PER_FILE:
                break
            if index is None:
                index = _script_lines(content.splitlines())
            line = index.get(name, index.get("\0scripts", 1))
            short = name if len(name) <= _NAME_MAX else name[:_NAME_MAX - 3] + "..."
            out.append({
                "category": "maintenance",
                "name": f"{NAME}: the '{short}' script runs {server} on every interface",
                "severity": "info",
                "file_path": file_path,
                "line_number": line,
                "snippet": f'"{name}": "{cmd}"'[:160],
                "remediation": (
                    "Anyone running this script exposes the dev server to their network. "
                    "Vite dev servers reachable this way are being attacked (CVE-2026-140097). "
                    "Bind to localhost by default and opt in to --host only where needed "
                    "(e.g. a container), and keep the dev server up to date."),
                "installed": False,
            })
    return out
