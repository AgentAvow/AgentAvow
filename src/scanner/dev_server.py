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

_LOOPBACK = frozenset({"localhost", "127.0.0.1", "::1", "[::1]"})
# Dev-server commands whose ``--host`` (or ``-H``/``--hostname`` for next) binds it.
_SERVERS = {
    "vite": ("--host",),
    "astro": ("--host",),
    "nuxt": ("--host", "--hostname"),
    "nuxi": ("--host", "--hostname"),
    "next": ("-H", "--hostname"),
    "webpack-dev-server": ("--host",),
}
_SEG_RE = re.compile(r"&&|\|\||;|\|")
NAME = "Dev server open to the network"


def _exposed(words: list[str], flags: tuple[str, ...]) -> bool:
    for k, w in enumerate(words):
        for f in flags:
            if w == f:
                nxt = words[k + 1] if k + 1 < len(words) else ""
                # A bare `--host` (vite/astro/nuxt) means every interface.
                if not nxt or nxt.startswith("-"):
                    return f == "--host"
                return nxt.strip("'\"").lower() not in _LOOPBACK
            if w.startswith(f + "="):
                return w.split("=", 1)[1].strip("'\"").lower() not in _LOOPBACK
    return False


def _server_in(words: list[str]) -> str | None:
    for w in words:
        base = w.rsplit("/", 1)[-1]
        if base in _SERVERS:
            return base
    if "webpack" in words and "serve" in words:
        return "webpack-dev-server"
    return None


def exposed_dev_server_findings(content: str, file_path: str) -> list[dict]:
    """Finding dicts (scanner ``Finding`` fields) for package.json scripts that start a
    known dev server bound beyond loopback. Never raises."""
    try:
        data = json.loads(content)
    except (ValueError, TypeError):
        return []
    scripts = data.get("scripts") if isinstance(data, dict) else None
    if not isinstance(scripts, dict):
        return []
    lines = content.splitlines()
    out: list[dict] = []
    for name, cmd in scripts.items():
        if not isinstance(cmd, str):
            continue
        for seg in _SEG_RE.split(cmd):
            words = seg.split()
            server = _server_in(words)
            if not server or not _exposed(words, _SERVERS[server]):
                continue
            line = next((i for i, ln in enumerate(lines, 1) if f'"{name}"' in ln), 1)
            out.append({
                "category": "maintenance",
                "name": f"{NAME}: the '{name}' script runs {server} on every interface",
                "severity": "info",
                "file_path": file_path,
                "line_number": line,
                "snippet": f'"{name}": "{cmd}"'[:160],
                "remediation": (
                    "Anyone running this script exposes the dev server to their network. "
                    "Vite dev servers reachable this way are being attacked (CVE-2026-140097) "
                    "to steal AI coding tool logins and cloud keys. Bind to localhost by "
                    "default and opt in to --host only where needed (e.g. a container), "
                    "and keep the dev server up to date."),
                "installed": False,
            })
            break
    return out
