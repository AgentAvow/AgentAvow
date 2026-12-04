#!/usr/bin/env python3
"""AgentAvow check for the Docker MCP Gateway: a `before` tool-call interceptor.

The Docker MCP Gateway (`docker mcp gateway run`) can run an interceptor before
every `tools/call`. This script is one. The gateway hands it the tool-call request
as JSON on stdin. The script ties the tool to the one server that exposes it, looks
up that server's AgentAvow answer, and either lets the call through (prints nothing)
or blocks it (prints an MCP tool result with `isError: true`, which the gateway
returns to the agent instead of running the tool).

    docker mcp feature enable tool-name-prefix
    docker mcp gateway run \\
      --interceptor 'before:exec:python3 /path/to/agentavow_docker_gate.py'

Unknown means blocked. A call runs only when the script can tie the tool to exactly
one server it knows, and that server's answer allows it:
  • `tool-name-prefix` must be on, so tools are named `<prefix>__<tool>`;
  • the prefix must belong to exactly one known server, and the tool must be in that
    server's tool list when the catalog gives one;
  • the image or URL that server runs must be one AgentAvow can check.
Anything else is blocked, with a message saying why.

Known servers: the servers of the profile the gateway runs (~/.docker/mcp/
mcp-toolkit.db, read-only; never the secrets column), plus every profile in a
`profiles.json` in the gateway's working directory, which the gateway loads for
Claude Code. The profile is the gateway's `--profile` (from its command line;
without one, `default`). When the gateway runs in its legacy catalog mode, the
catalog files in ~/.docker/mcp/catalogs instead, read strictly.

The gateway's own tools that run or add servers past interceptors (`mcp-exec`,
`code-mode` and `code-mode-*`, `mcp-add`, `mcp-remove`, `mcp-config-set`,
`mcp-activate-profile`, `mcp-create-profile`, `mcp-registry-import`) are blocked.
`mcp-find` and `find-tools` only search, and run.

When AgentAvow has no answer yet, or can't be reached, the call runs, unless
AGENTAVOW_FAIL_CLOSED=1. The script never crashes (the gateway would fail the call).

Settings (environment of the gateway process, all optional):
  AGENTAVOW_GATE=off                     turn the check off.
  AGENTAVOW_FAIL_ON=review               also block "Review before you connect".
  AGENTAVOW_DENY_BELOW=<0-100>           also block a score below this number.
  AGENTAVOW_DOCKER_ALLOW=a,b             server names you have reviewed and allow.
  AGENTAVOW_FAIL_CLOSED=1                block when no answer can be had.
  AGENTAVOW_DOCKER_PROFILE=<id>          the profile, when the gateway's command
                                         line can't be read.
  AGENTAVOW_DOCKER_GATEWAY_TOOLS=allow   let the gateway tools above run, unchecked.
  AGENTAVOW_CACHE_DIR=<dir>              answer cache (default ~/.cache/agentavow).

What leaves your machine: one request to https://agentavow.com/api/v1/public/scan
per image or URL per hour. A URL is sent without its user name, password, query or
fragment, and never when its path looks like a key. Tool names, arguments and
results are never sent.

Standard library only; Python 3.9 or later.
"""
from __future__ import annotations

import csv
import ipaddress
import json
import os
import queue
import re
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

__version__ = "0.4.0"

API = "https://agentavow.com/api/v1"
WEB = "https://agentavow.com"
CACHE_TTL = 3600.0
NO_ANSWER_TTL = 30.0    # an explicit "still checking" answer: ask again after 30 s
TIMEOUT = 8.0
TOTAL_BUDGET = 12.0     # seconds for all lookups of one call
API_WAIT = 3            # seconds the API may wait on a first scan before answering 202
MAX_STDIN = 32 * 1024 * 1024
PHRASES = {
    "safe": "Safe to connect",
    "review": "Review before you connect",
    "do_not_connect": "Do not connect",
}
_RANK = {"safe": 0, "review": 1, "do_not_connect": 2}
_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")

# The gateway's own tools (docker/mcp-gateway v0.44.3 pkg/gateway/tool_names.go and
# dynamic_mcps.go). These run other servers' tools from inside the gateway, past every
# interceptor, or change which servers run. BlockedError while the gate is on.
BLOCKED_GATEWAY_TOOLS = frozenset({
    "code-mode", "mcp-activate-profile", "mcp-add", "mcp-config-set",
    "mcp-create-profile", "mcp-exec", "mcp-registry-import", "mcp-remove",
})
SEARCH_GATEWAY_TOOLS = frozenset({"mcp-find", "find-tools"})

# `docker mcp gateway run` uses its legacy catalog mode when any of these is set
# (v0.44.3 cmd/docker-mcp/commands/gateway.go:73-79, flag types from :190-205):
# a StringSlice flag with a non-empty value, a StringArray flag given at all, the
# bool flag true, or --secrets not `docker-desktop` / `docker-desktop:…`.
_LEGACY_SLICE_FLAGS = (
    "--servers", "--catalog", "--additional-catalog", "--registry", "--additional-registry",
    "--config", "--additional-config", "--tools-config", "--additional-tools-config",
    "--mcp-registry",
)
_LEGACY_ARRAY_FLAGS = ("--oci-ref",)
_LEGACY_BOOL_FLAGS = ("--enable-all-servers",)
_VALUE_FLAGS = _LEGACY_SLICE_FLAGS + _LEGACY_ARRAY_FLAGS + (
    "--secrets", "--profile", "--transport", "--interceptor", "--tools", "--port", "--host")


def _log(msg: str) -> None:
    """A line in the gateway's log (stderr). The agent does not see it."""
    try:
        sys.stderr.write(f"agentavow: {msg}\n")
        sys.stderr.flush()
    except Exception:  # noqa: BLE001
        pass


def _cache_dir() -> Path:
    return Path(os.environ.get("AGENTAVOW_CACHE_DIR") or Path.home() / ".cache" / "agentavow")


def _note_once_a_day(name: str, msg: str) -> None:
    marker = _cache_dir() / f".docker-gate-note-{name}"
    try:
        if marker.exists() and time.time() - marker.stat().st_mtime < 86400:
            return
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text(str(int(time.time())), encoding="utf-8")
    except Exception:  # noqa: BLE001
        pass
    _log(msg)


class BlockedError(Exception):
    """Something the check needs could not be known: the call is blocked."""


# ── JSON, read the way Go reads it ────────────────────────────────────────────
# Go's encoding/json matches object keys to struct fields case-insensitively, and the
# last matching key wins. The gateway never writes an object with two keys that differ
# only by case, so such an object is treated as unreadable.

class _Obj(dict):
    dup = False


def _pairs(pairs: list) -> _Obj:
    out = _Obj()
    seen: set = set()
    for k, v in pairs:
        f = k.casefold()
        if f in seen:
            out.dup = True
        seen.add(f)
        out[k] = v
    return out


def strict_loads(text: str) -> Any:
    return json.loads(text, object_pairs_hook=_pairs, parse_int=str,
                      parse_float=str, parse_constant=str)


def fget(obj: Any, key: str) -> Any:
    """`obj[key]` the way Go reads it: the key compared case-insensitively."""
    if not isinstance(obj, dict):
        return None
    f = key.casefold()
    hits = [v for k, v in obj.items() if k.casefold() == f]
    return hits[-1] if hits else None


def _dup(*objs: Any) -> bool:
    return any(isinstance(o, _Obj) and o.dup for o in objs)


# ── the gateway's command line ────────────────────────────────────────────────

def _gateway_cmdline() -> tuple[list[str], list[str]] | None:
    """(arguments before `mcp`, arguments after `gateway run`) of the gateway process
    this script runs under, found by walking up the parent processes with `ps`."""
    pid = os.getppid()
    for _ in range(8):
        if pid <= 1:
            return None
        try:
            out = subprocess.run(["ps", "-o", "ppid=", "-o", "command=", "-p", str(pid)],
                                 capture_output=True, text=True, timeout=2).stdout.strip()
        except Exception:  # noqa: BLE001
            return None
        if not out:
            return None
        ppid, _, command = out.partition(" ")
        tokens = command.split()
        for i, tok in enumerate(tokens[:-1]):
            if tok == "gateway" and tokens[i + 1] == "run":
                before = tokens[1:tokens.index("mcp")] if "mcp" in tokens[:i] else tokens[1:i]
                return before, tokens[i + 2:]
        try:
            pid = int(ppid)
        except ValueError:
            return None
    return None


def _gateway_argv() -> list[str] | None:
    got = _gateway_cmdline()
    return got[1] if got else None


def _docker_cli_config_dir() -> Path:
    """The Docker CLI config folder the gateway read its features from: a global
    `docker --config DIR`, else $DOCKER_CONFIG, else ~/.docker."""
    got = _gateway_cmdline()
    if got:
        before = got[0]
        for i, tok in enumerate(before):
            if tok == "--config" and i + 1 < len(before):
                return Path(before[i + 1]).expanduser()
            if tok.startswith("--config="):
                return Path(tok[len("--config="):]).expanduser()
    return Path(os.environ.get("DOCKER_CONFIG") or Path.home() / ".docker")


def _csv_values(value: str) -> list[str]:
    """pflag's StringSlice parsing of one flag value."""
    if value == "":
        return []
    try:
        return next(csv.reader([value]))
    except Exception:  # noqa: BLE001
        return [value]


def parse_gateway_flags(argv: list[str]) -> dict[str, Any]:
    """The flags of `gateway run` that matter here, read as cobra/pflag would."""
    flags: dict[str, Any] = {"legacy": False, "profile": None, "transport": None,
                             "secrets": None, "sources": []}
    i = 0
    while i < len(argv):
        tok = argv[i]
        i += 1
        if tok == "--":
            break
        if not tok.startswith("--"):
            continue
        name, eq, value = tok.partition("=")
        if name in _LEGACY_BOOL_FLAGS:
            on = (value.strip().lower() in ("1", "t", "true", "y", "yes", "on")) if eq else True
            flags["legacy_bool"] = on
            continue
        if name not in _VALUE_FLAGS:
            continue
        if not eq:
            if i >= len(argv):
                continue
            value = argv[i]
            i += 1
        if name in _LEGACY_SLICE_FLAGS and _csv_values(value):
            flags["legacy"] = True
            if name in ("--catalog", "--additional-catalog", "--mcp-registry"):
                flags["sources"] += [(name, v) for v in _csv_values(value)]
        elif name in _LEGACY_ARRAY_FLAGS:
            flags["legacy"] = True
            flags["sources"].append((name, value))
        elif name == "--secrets":
            flags["secrets"] = value
        elif name == "--profile":
            flags["profile"] = value
        elif name == "--transport":
            flags["transport"] = value
    if flags.pop("legacy_bool", False):
        flags["legacy"] = True
    s = flags["secrets"]
    if s is not None and s != "docker-desktop" and not s.startswith("docker-desktop:"):
        flags["legacy"] = True
    return flags


def gateway_context() -> dict[str, Any]:
    """{"mode": "profile" | "catalog", "profile": id, "sources": [...]}; raises
    BlockedError when the gateway's command line can't be read and no profile is set."""
    env_profile = (os.environ.get("AGENTAVOW_DOCKER_PROFILE") or "").strip()
    argv = _gateway_argv()
    if argv is None:
        if env_profile:
            return {"mode": "profile", "profile": env_profile, "sources": []}
        raise BlockedError("it could not read the gateway's command line to find its profile "
                      "(the person running the gateway can set AGENTAVOW_DOCKER_PROFILE)")
    flags = parse_gateway_flags(argv)
    t = (flags["transport"] or "").strip().lower()
    if t in ("streaming", "streamable", "http"):
        _note_once_a_day("transport", "gateway v0.44.3 fails every call that has an exec "
                         "interceptor under --transport streaming; use stdio or sse.")
    if flags["legacy"]:
        return {"mode": "catalog", "profile": "", "sources": flags["sources"]}
    profile = flags["profile"] or "default"
    if env_profile and env_profile != profile:
        _log(f"AGENTAVOW_DOCKER_PROFILE={env_profile} differs from the gateway's profile "
             f"{profile}; reading {profile}.")
    return {"mode": "profile", "profile": profile, "sources": []}


def prefix_feature_on() -> bool:
    """Whether `tool-name-prefix` is enabled in the Docker CLI config the gateway read."""
    try:
        data = json.loads((_docker_cli_config_dir() / "config.json").read_text(encoding="utf-8"))
        return fget(fget(data, "features"), "tool-name-prefix") == "enabled"
    except Exception:  # noqa: BLE001
        return False


# ── what a server runs: coordinates AgentAvow can grade ───────────────────────
# A coordinate is (kind, target, version). Anything that can't be turned into one
# raises BlockedError.

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
_REPO_PART = r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"
_REPO_RE = re.compile(rf"^{_REPO_PART}(?:/{_REPO_PART})*$")
_TAG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$")
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_HUB = ("docker.io", "index.docker.io", "registry-1.docker.io")


def image_coord(value: str) -> tuple[str, str, str | None]:
    """A Docker image reference as AgentAvow grades it: Docker Hub (with `docker.io/`
    and `library/` removed, as Docker does) or ghcr.io, with the tag, and the pinned
    digest as the version when there is one."""
    v = value.strip()
    if v.startswith("docker://"):
        v = v[len("docker://"):]
    v, at, digest = v.partition("@")
    if at and not _DIGEST_RE.match(digest):
        raise BlockedError("its image has a digest the check can't read")
    first, slash, rest = v.partition("/")
    registry = ""
    if slash and ("." in first or ":" in first or first == "localhost"):
        registry, v = first.lower(), rest
    if registry in _HUB:
        registry = ""
    if registry not in ("", "ghcr.io"):
        raise BlockedError("its image is on a registry AgentAvow does not check")
    path, colon, tag = v.partition(":")
    if colon and not _TAG_RE.match(tag):
        raise BlockedError("its image tag can't be read")
    if not _REPO_RE.match(path):
        raise BlockedError("its image name can't be read")
    if not registry and path.startswith("library/") and path.count("/") == 1:
        path = path[len("library/"):]
    name = (f"ghcr.io/{path}" if registry else path) + (f":{tag}" if colon else "")
    return ("docker", name, digest or None)


def _is_local_host(host: str) -> bool:
    host = host.lower().rstrip(".")
    if not host:
        return True
    try:
        return not ipaddress.ip_address(host).is_global
    except ValueError:
        return "." not in host or host.endswith(
            (".localhost", ".local", ".internal", ".lan", ".home.arpa"))


def _has_secret_path(path: str) -> bool:
    """A path segment that looks like a credential (same rule as the Claude Code
    plugin's precheck): a UUID, a 32+ character run, or a 16+ character run mixing
    letters with several digits."""
    for segment in urllib.parse.unquote(path).split("/"):
        if _UUID.search(segment):
            return True
        for run in re.split(r"[-_.~]", segment):
            if len(run) >= 32 and run.isalnum():
                return True
            if (len(run) >= 16 and re.search(r"[A-Za-z]", run)
                    and len(re.findall(r"\d", run)) >= 3):
                return True
    return False


def url_coord(value: str) -> tuple[str, str, None]:
    """A remote server URL as AgentAvow grades it: https only, a public host, without
    user name, password, query or fragment. A path that looks like a key is never
    sent."""
    try:
        p = urllib.parse.urlsplit(value.strip())
        host = p.hostname or ""
        port = p.port
    except Exception:  # noqa: BLE001
        raise BlockedError("its URL can't be read") from None
    if p.scheme.lower() != "https" or re.search(r"\s", value.strip()):
        raise BlockedError("its URL is not https")
    if _is_local_host(host):
        raise BlockedError("it runs on a local or private address AgentAvow can't reach")
    if _has_secret_path(p.path):
        raise BlockedError("its URL carries what looks like a key, which is never sent")
    netloc = host.lower() + (f":{port}" if port else "")
    return ("mcp", urllib.parse.urlunsplit(("https", netloc, p.path, "", "")), None)


def _coords(images: list, urls: list) -> list[tuple[str, str, str | None]]:
    out: list = []
    for value in urls:
        if isinstance(value, str) and value.strip():
            c = url_coord(value)
            if c not in out:
                out.append(c)
    for value in images:
        if isinstance(value, str) and value.strip():
            c = image_coord(value)
            if c not in out:
                out.append(c)
    if not out:
        raise BlockedError("it has no image or URL to check")
    return out


# ── the servers the gateway runs ──────────────────────────────────────────────
# A server here: {"name", "prefix" (the effective prefix of its tools, "" if unknown),
# "tools" ({tool name: [images] | None} or None when no list), "images", "urls",
# "poci", "problem" (why it can't be read, or None)}.

def server_from_profile(item: Any, prefixes_on: bool) -> dict[str, Any]:
    """One entry of a profile's server list (db.Server / workingset.Server). The
    gateway runs `snapshot.server` (configuration_workingset.go)."""
    snapshot = fget(item, "snapshot")
    spec = fget(snapshot, "server")
    remote = fget(spec, "remote")
    name, prefix = fget(spec, "name"), fget(spec, "prefix")
    raw_tools = fget(spec, "tools")
    problem = None
    if not isinstance(item, dict) or _dup(item, snapshot, spec, remote) \
            or any(x is not None and not isinstance(x, dict) for x in (snapshot, spec, remote)) \
            or any(x is not None and not isinstance(x, str) for x in (name, prefix)) \
            or (raw_tools is not None and not isinstance(raw_tools, list)):
        problem = "an entry can't be read exactly"
    elif not isinstance(name, str) or not name.strip():
        problem = "an entry has no catalog snapshot with a name"
    tools = None
    if problem is None and raw_tools:
        tools = {}
        for t in raw_tools:
            container = fget(t, "container")
            tname = fget(t, "name")
            if not isinstance(t, dict) or _dup(t, container) or not isinstance(tname, str) \
                    or (container is not None and not isinstance(container, dict)):
                problem = "an entry's tool list can't be read exactly"
                break
            tools[tname] = [fget(container, "image")]
    images = [fget(spec, "image")]
    urls = [fget(remote, "url"), fget(spec, "sseEndpoint")]
    poci = not any(isinstance(x, str) and x.strip() for x in images + urls)
    n = name.strip() if isinstance(name, str) else ""
    # POCI tools are prefixed with the server name only (capabilitites.go); other
    # servers with their own prefix, else the name (getToolNamePrefix).
    eff = n if poci else ((prefix.strip() if isinstance(prefix, str) else "") or n)
    return {"name": n or None, "prefix": eff if prefixes_on else "", "tools": tools,
            "images": images + [fget(item, "image")],
            "urls": urls + [fget(item, "endpoint")], "poci": poci, "problem": problem}


def _db_path() -> Path:
    return Path(os.environ.get("AGENTAVOW_DOCKER_DB")
                or Path.home() / ".docker" / "mcp" / "mcp-toolkit.db")


def profile_items(profile: str) -> list:
    """The server list of one profile in the gateway's database. Only the `servers`
    column is read; the `secrets` column is never selected."""
    path = _db_path()
    if not path.is_file():
        return []
    try:
        con = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=3)
        try:
            row = con.execute("SELECT servers FROM working_set WHERE id = ?",
                              (profile,)).fetchone()
        finally:
            con.close()
    except sqlite3.Error as exc:
        raise BlockedError(f"the gateway's profile database can't be read ({type(exc).__name__})") \
            from None
    if row is None:
        return []   # the gateway runs no servers for a missing default profile
    try:
        items = strict_loads(row[0]) if isinstance(row[0], str) else None
    except (ValueError, RecursionError):
        items = None
    if not isinstance(items, list):
        raise BlockedError(f"profile '{_shown(profile)}' can't be read exactly")
    return items


_PJ_UNREADABLE = "the profiles.json in the gateway's folder can't be read exactly"


def project_profile_items() -> list:
    """Servers from `profiles.json` in the gateway's working directory (which this
    script shares). The gateway activates every profile in it when Claude Code
    connects (project.LoadProfilesForClient). The client isn't visible here, so all
    of them count."""
    path = Path(os.getcwd()) / "profiles.json"
    if not path.exists():
        return []
    try:
        data = strict_loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        raise BlockedError(_PJ_UNREADABLE) from None
    if not isinstance(data, dict) or _dup(data):
        raise BlockedError(_PJ_UNREADABLE)
    items: list = []
    for ws in data.values():
        servers = fget(ws, "servers")
        if not isinstance(ws, dict) or _dup(ws) or (servers is not None
                                                    and not isinstance(servers, list)):
            raise BlockedError(_PJ_UNREADABLE)
        items += servers or []
    return items


# Catalog mode: a strict line reader for the catalog YAML layout the gateway writes.
# Anything unexpected makes the whole file unreadable.

_PLAIN = r"[A-Za-z0-9][A-Za-z0-9_./:@+-]*"
_VALUE_RE = re.compile(rf"^(?:({_PLAIN})|'({_PLAIN})'|\"({_PLAIN})\")$")
_KEY_RE = re.compile(r"^[A-Za-z0-9_$-][A-Za-z0-9_.$-]*$")


class _UnreadableError(Exception):
    pass


def _strict_value(raw: str) -> str:
    m = _VALUE_RE.match(raw.strip())
    if not m:
        raise _UnreadableError(raw)
    return next(g for g in m.groups() if g)


def _check_free_value(value: str) -> None:
    """A value the reader doesn't use must still not hide structure."""
    if not value:
        return
    if value[0] in ("'", '"'):
        if len(value) < 2 or value[-1] != value[0]:
            raise _UnreadableError(value)   # a quoted scalar that continues on the next line
    elif value[0] in ("&", "*", "!", "%", "@", "`"):
        raise _UnreadableError(value)
    elif value[0] in ("{", "[") and value not in ("{}", "[]"):
        raise _UnreadableError(value)


def catalog_entries(text: str) -> dict[str, dict[str, Any]] | None:
    """Every entry of a catalog file: name → {image, type, prefix, url, sseEndpoint,
    tools: {name: [image]} | absent}. None when anything is not in the plain layout."""
    try:
        return _catalog_entries(text)
    except _UnreadableError:
        return None


def _catalog_entries(text: str) -> dict[str, dict[str, Any]]:
    entries: dict[str, dict[str, Any]] = {}
    in_registry = False
    entry: dict[str, Any] | None = None
    section = None          # the indent-4 key whose block we're in
    section_open = False    # that key has no value of its own, so lines below belong to it
    tool: dict | None = None
    in_container = False
    skip_deeper: int | None = None
    for raw in text.splitlines():
        if not raw.strip():
            continue
        lead = raw[:len(raw) - len(raw.lstrip())]
        if "\t" in lead or lead.strip(" "):
            raise _UnreadableError(raw)
        indent = len(lead)
        if skip_deeper is not None:
            if indent > skip_deeper:
                continue
            skip_deeper = None
        line = raw.strip()
        if line.startswith("#"):
            continue
        if indent == 0:
            if "#" in line:
                raise _UnreadableError(raw)
            in_registry = line == "registry:"
            entry = None
            continue
        if not in_registry:
            continue
        if indent % 2:
            raise _UnreadableError(raw)
        item = line.startswith("- ") or line == "-"
        body = line[2:].strip() if item else line
        key, colon, value = body.partition(":")
        value = value.strip()
        if body and (not colon or not _KEY_RE.match(key)):
            if not (item and body and not colon):
                raise _UnreadableError(raw)
            key, value = "", body      # a plain list item: `- value`
        if value[:1] in ("|", ">"):
            skip_deeper = indent + (2 if item else 0)
            continue
        if indent == 2:
            if item or value:
                raise _UnreadableError(raw)
            entry = entries.setdefault(key, {})
            section, tool, in_container = None, None, False
            continue
        if entry is None:
            raise _UnreadableError(raw)
        if indent == 4:
            if item:
                raise _UnreadableError(raw)
            section, tool, in_container = key, None, False
            section_open = not value
            if key in ("image", "type", "prefix", "sseEndpoint"):
                entry[key] = _strict_value(value)
            elif key in ("remote", "tools"):
                if value and value not in ("{}", "[]"):
                    raise _UnreadableError(raw)
                if key == "tools":
                    entry["tools"] = {}
            else:
                _check_free_value(value)
            continue
        if section is None or not section_open:
            raise _UnreadableError(raw)
        if section == "remote" and indent == 6 and not item:
            if key == "url":
                entry["url"] = _strict_value(value)
            else:
                _check_free_value(value)
            continue
        if section == "tools":
            if indent == 6:
                if not item:
                    raise _UnreadableError(raw)
                tool = {"name": None, "image": None}
                entry["tools"][id(tool)] = tool
                in_container = False
            elif indent == 8 and not item and tool is not None:
                in_container = False
            elif indent == 10 and in_container and not item and key == "image":
                tool["image"] = _strict_value(value)
                continue
            elif indent > 8:
                _check_free_value(value)
                continue
            else:
                raise _UnreadableError(raw)
            if key == "name":
                tool["name"] = _strict_value(value)
            elif key == "container":
                if value:
                    raise _UnreadableError(raw)
                in_container = True
            else:
                _check_free_value(value)
            continue
        _check_free_value(value)
    for e in entries.values():
        if "tools" in e:
            tools = {}
            for t in e["tools"].values():
                if not t["name"]:
                    raise _UnreadableError("tool without a name")
                tools[t["name"]] = [t["image"]]
            e["tools"] = tools
    return entries


def catalog_servers(prefixes_on: bool, sources: list) -> list[dict[str, Any]]:
    if sources:
        raise BlockedError("the gateway loads servers from catalogs or registries the check "
                      "can't read (" + ", ".join(sorted({n for n, _ in sources})) + ")")
    folder = Path.home() / ".docker" / "mcp" / "catalogs"
    try:
        paths = sorted(folder.rglob("*.yaml")) + sorted(folder.rglob("*.yml"))
    except Exception:  # noqa: BLE001
        paths = []
    servers = []
    for path in paths:
        entries = catalog_entries(path.read_text(encoding="utf-8", errors="replace"))
        if entries is None:
            raise BlockedError("a catalog file can't be read exactly")
        for name, e in entries.items():
            poci = e.get("type") == "poci" or not (e.get("image") or e.get("url")
                                                   or e.get("sseEndpoint"))
            eff = name if poci else (e.get("prefix") or name)
            servers.append({"name": name, "prefix": eff if prefixes_on else "",
                            "tools": e.get("tools"), "images": [e.get("image")],
                            "urls": [e.get("url"), e.get("sseEndpoint")], "poci": poci,
                            "problem": None})
    return servers


def known_servers(ctx: dict[str, Any], prefixes_on: bool) -> list[dict[str, Any]]:
    if ctx["mode"] == "catalog":
        servers = catalog_servers(prefixes_on, ctx["sources"])
    else:
        servers = [server_from_profile(i, prefixes_on) for i in profile_items(ctx["profile"])]
    servers += [server_from_profile(i, prefixes_on) for i in project_profile_items()]
    return servers


def owner_of(tool: str, servers: list[dict[str, Any]]) -> tuple[dict[str, Any], str]:
    """The one server that exposes `tool`, and the tool's name on that server."""
    bad = [s for s in servers if s["problem"]]
    if bad:
        raise BlockedError("a server in the gateway's profile can't be checked: "
                           + bad[0]["problem"])
    matches = [s for s in servers if s["prefix"] and tool.startswith(s["prefix"] + "__")
               and len(tool) > len(s["prefix"]) + 2]
    if not matches:
        raise BlockedError(f"'{_shown(tool)}' does not belong to any server the check knows "
                      "(servers added after the gateway started are not known)")
    if len(matches) > 1:
        raise BlockedError(f"more than one server could expose '{_shown(tool)}'")
    s = matches[0]
    rest = tool[len(s["prefix"]) + 2:]
    if s["tools"] is not None and rest not in s["tools"]:
        raise BlockedError(f"'{_shown(rest)}' is not a tool that '{_shown(s['name'])}' lists")
    return s, rest


def coords_for(s: dict[str, Any], rest: str) -> list[tuple[str, str, str | None]]:
    images = list(s["images"])
    if s["poci"]:
        if not s["tools"] or rest not in s["tools"]:
            raise BlockedError(f"'{_shown(s['name'])}' runs each tool in its own container and "
                          "this tool's container is not listed")
        images += s["tools"][rest]
    return _coords(images, s["urls"])


# ── the answer, cached ─────────────────────────────────────────────────────────

def grade_url(kind: str, target: str, version: str | None = None) -> str:
    if kind == "mcp":
        return (f"{API}/public/scan/mcp?endpoint={urllib.parse.quote(target, safe='')}"
                f"&wait={API_WAIT}")
    q = f"?wait={API_WAIT}" + (f"&version={urllib.parse.quote(version)}" if version else "")
    return f"{API}/public/scan/package/{kind}/{urllib.parse.quote(target, safe='/@:')}{q}"


def report_url(kind: str, target: str, version: str | None = None) -> str:
    if kind == "mcp":
        return f"{WEB}/check/mcp?endpoint={urllib.parse.quote(target, safe='')}"
    v = f"?version={urllib.parse.quote(version)}" if version else ""
    return f"{WEB}/check/pkg/{kind}/{target}{v}"


def _key(kind: str, target: str, version: str | None) -> str:
    return f"{kind}:{target}" + (f"@{version}" if version else "")


def _cache_file() -> Path:
    return _cache_dir() / "docker-gate-answers.json"


def _read_cache() -> dict[str, Any]:
    try:
        data = json.loads(_cache_file().read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:  # noqa: BLE001
        return {}


def _write_cache(updates: dict[str, Any]) -> None:
    try:
        now = time.time()
        cache = {k: v for k, v in _read_cache().items()
                 if isinstance(v, dict) and isinstance(v.get("at"), (int, float))
                 and 0 <= now - v["at"] < CACHE_TTL}
        cache.update(updates)
        folder = _cache_dir()
        folder.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=str(folder), prefix=".docker-gate-")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(cache, fh)
        os.replace(tmp, _cache_file())
    except Exception:  # noqa: BLE001
        pass


def fetch_answer(kind: str, target: str, version: str | None = None) -> dict[str, Any] | None:
    """{"decision", "reason", "score"} from the public scan API, or None for an
    explicit "no answer yet" (202). Network errors and timeouts raise."""
    req = urllib.request.Request(grade_url(kind, target, version), headers={
        "User-Agent": f"agentavow-docker-gate/{__version__}", "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:  # noqa: S310 — fixed https host
        if resp.status != 200:
            return None
        data = json.loads(resp.read(2 * 1024 * 1024).decode("utf-8"))
    if not isinstance(data, dict) or data.get("decision") not in PHRASES:
        return None
    score = data.get("trust_score")
    return {"decision": data["decision"],
            "reason": str(data.get("decision_reason") or "")[:300],
            "score": score if isinstance(score, int) and not isinstance(score, bool) else None}


def _valid_answer(a: Any) -> bool:
    return (isinstance(a, dict) and a.get("decision") in PHRASES
            and (a.get("score") is None
                 or (isinstance(a.get("score"), int) and not isinstance(a.get("score"), bool))))


_MISS = object()


def cached_answer(coord: tuple) -> Any:
    """The cached answer, None for a recent "no answer yet", _MISS for nothing usable."""
    hit = _read_cache().get(_key(*coord))
    now = time.time()
    if isinstance(hit, dict) and isinstance(hit.get("at"), (int, float)) and hit["at"] <= now:
        ans = hit.get("answer")
        if ans is None and now - hit["at"] < NO_ANSWER_TTL:
            return None
        if _valid_answer(ans) and now - hit["at"] < CACHE_TTL:
            return ans
    return _MISS


def answers_for(coords: list[tuple], deadline: float) -> dict[tuple, Any]:
    """Every coordinate's answer (None when there is none): cached ones first, the
    rest fetched in parallel within the deadline. Only an explicit "no answer yet" is
    remembered (for NO_ANSWER_TTL); errors and timeouts are not."""
    out: dict[tuple, Any] = {}
    todo = []
    for c in coords:
        got = cached_answer(c)
        if got is _MISS:
            todo.append(c)
        else:
            out[c] = got
    if any(_valid_answer(a) and should_block(a) for a in out.values()):
        return out      # a cached block decides the call; no need to wait on the network
    if todo:
        # Daemon threads: a lookup still running at the deadline must not keep the
        # process (and the gateway's tool call) waiting.
        results: queue.Queue = queue.Queue()

        def work(c: tuple) -> None:
            try:
                results.put((c, fetch_answer(*c), None))
            except Exception as exc:  # noqa: BLE001 — network, timeout, bad JSON
                results.put((c, None, exc))

        for c in todo:
            threading.Thread(target=work, args=(c,), daemon=True).start()
        updates: dict[str, Any] = {}
        for _ in todo:
            try:
                c, a, exc = results.get(timeout=max(0.0, deadline - time.time()))
            except queue.Empty:
                _log("AgentAvow lookups ran past the time limit")
                break
            if exc is not None:
                _log(f"no answer for {_key(*c)} ({type(exc).__name__})")
                out[c] = None
                continue
            a = a if _valid_answer(a) else None
            out[c] = a
            updates[_key(*c)] = {"at": time.time(), "answer": a}
            if a is not None and should_block(a):
                break
        if updates:
            _write_cache(updates)
    for c in coords:
        out.setdefault(c, None)
    return out


# ── the decision ───────────────────────────────────────────────────────────────

def _allowed() -> set:
    raw = os.environ.get("AGENTAVOW_DOCKER_ALLOW", "")
    return {s.strip() for s in raw.split(",") if s.strip()}


def _fail_on() -> str:
    v = (os.environ.get("AGENTAVOW_FAIL_ON") or "do_not_connect").strip().lower()
    return v if v in ("review", "do_not_connect") else "do_not_connect"


def _deny_below() -> int | None:
    v = (os.environ.get("AGENTAVOW_DENY_BELOW") or "").strip()
    return int(v) if v.isdigit() and 0 <= int(v) <= 100 else None


def _fail_closed() -> bool:
    return (os.environ.get("AGENTAVOW_FAIL_CLOSED") or "").strip().lower() in (
        "1", "true", "yes", "on")


def should_block(answer: dict[str, Any]) -> bool:
    if not _valid_answer(answer):
        return False
    if _RANK.get(answer.get("decision"), -1) >= _RANK[_fail_on()]:
        return True
    floor = _deny_below()
    score = answer.get("score")
    return floor is not None and isinstance(score, int) and score < floor


def block_result(text: str) -> str:
    return json.dumps({"content": [{"type": "text", "text": text}], "isError": True})


def _shown(name: Any) -> str:
    """A name safe to show the agent."""
    return name if isinstance(name, str) and _NAME_RE.match(name) else "a server"


def _blocked(why: str) -> str:
    _log(f"blocked: {why}")
    return block_result(f"AgentAvow blocked this call: {why}. Not run. The person running "
                        "this Docker MCP Gateway can see the reason in the gateway log.")


def check_server(tool: str, s: dict[str, Any], rest: str) -> str | None:
    name = s["name"]
    if name in _allowed():
        return None
    try:
        coords = coords_for(s, rest)
    except BlockedError as why:
        return _blocked(f"AgentAvow can't check what '{_shown(name)}' runs: {why}")
    answers = answers_for(coords, time.time() + TOTAL_BUDGET)
    for c in coords:
        a = answers.get(c)
        if a is not None and should_block(a):
            kind, target, version = c
            phrase = PHRASES[a["decision"]]
            score = f" · {a['score']}/100" if a.get("score") is not None else ""
            _log(f"blocked {tool} on {name} ({_key(*c)}): {phrase}. Reason: "
                 f"{a.get('reason', '')}. A server that is Do not connect still starts and its "
                 "tool descriptions still reach the agent: remove it from the profile. After "
                 f"reviewing the report, AGENTAVOW_DOCKER_ALLOW={name} allows it.")
            # Publisher-influenced text (the reason) stays out of the agent's view.
            return block_result(
                f"AgentAvow blocked this call to '{_shown(name)}': {phrase}{score}. Not run. "
                "The person running this Docker MCP Gateway can review the report and allow "
                f"this server. Report: {report_url(kind, target, version)}")
    if any(answers.get(c) is None for c in coords) and _fail_closed():
        return block_result(f"AgentAvow has no answer yet for '{_shown(name)}', and this "
                            "gateway blocks tools it cannot check. Not run.")
    return None


def decide_tool(tool: str) -> str | None:
    t = tool.strip().casefold()
    if t in BLOCKED_GATEWAY_TOOLS or t.startswith("code-mode-"):
        if (os.environ.get("AGENTAVOW_DOCKER_GATEWAY_TOOLS") or "").strip().lower() == "allow":
            return None
        return block_result(
            f"AgentAvow blocked the gateway tool '{_shown(tool.strip())}': it runs or adds "
            "servers without the AgentAvow check. Call the server's own tool directly "
            "instead. Not run.")
    if t in SEARCH_GATEWAY_TOOLS:
        return None
    try:
        ctx = gateway_context()
        prefixes_on = prefix_feature_on()
        if not prefixes_on:
            raise BlockedError("tool names carry no server prefix, so the check can't tell which "
                          "server a tool belongs to. Turn on prefixes with `docker mcp feature "
                          "enable tool-name-prefix` and restart the gateway")
        s, rest = owner_of(tool, known_servers(ctx, prefixes_on))
    except BlockedError as why:
        return _blocked(str(why))
    return check_server(tool, s, rest)


def decide(request: Any) -> str | None:
    """The JSON to print (a blocking tool result), or None to let the call run."""
    if (os.environ.get("AGENTAVOW_GATE") or "").strip().lower() in ("off", "0", "false", "no"):
        return None
    params = fget(request, "params")
    if not isinstance(request, dict) or _dup(request, params):
        return _blocked("its request could not be read exactly")
    name = fget(params, "name")
    if not isinstance(name, str) or not name.strip():
        return _blocked("it could not read the tool name")
    return decide_tool(name)


def main() -> int:
    try:
        raw = sys.stdin.buffer.read(MAX_STDIN + 1)
        request: Any = None
        if len(raw) <= MAX_STDIN:
            try:
                request = strict_loads(raw.decode("utf-8"))
            except (ValueError, RecursionError, UnicodeDecodeError):
                request = None
        out = decide(request)
        if out:
            sys.stdout.write(out)
            sys.stdout.flush()
    except Exception as exc:  # noqa: BLE001 — never crash: the gateway would fail the call
        _log(f"check skipped ({type(exc).__name__})")
        if _fail_closed():
            sys.stdout.write(block_result(
                "AgentAvow could not check this call, and this gateway blocks tools it "
                "cannot check. Not run."))
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
