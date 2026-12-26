#!/usr/bin/env python3
"""AgentAvow check for the Docker MCP Gateway: a `before` tool-call interceptor.

The Docker MCP Gateway (`docker mcp gateway run`) can run an interceptor before
every `tools/call`. This script is one. The gateway hands it the tool-call request
as JSON on stdin. The script ties the tool to the one server that exposes it, looks
up that server's AgentAvow answer, and either lets the call through (prints nothing)
or stops it (prints an MCP tool result with `isError: true`, which the gateway
returns to the agent instead of running the tool).

    docker mcp feature enable tool-name-prefix
    docker mcp gateway run \\
      --interceptor 'before:exec:python3 /path/to/agentavow_docker_gate.py'

Unknown means stopped. A call runs only when the script can tie the tool to exactly
one server it knows, and that server's answer allows it:
  • `tool-name-prefix` must be on, so tools are named `<prefix>__<tool>`;
  • the prefix must belong to exactly one known server, and the tool must be in that
    server's tool list when the catalog gives one;
  • the image or URL that server runs must be one AgentAvow can check.
Anything else is stopped, with a message saying why.

Known servers: the servers of the profile the gateway runs (~/.docker/mcp/
mcp-toolkit.db, read-only; never the secrets column), plus every profile in a
`profiles.json` in the gateway's working directory, which the gateway loads for
Claude Code. The profile is the gateway's `--profile` (from its command line;
without one, `default`). When the gateway runs in its legacy catalog mode, the
catalog files in ~/.docker/mcp/catalogs instead, read strictly.

The gateway's own tools that run or add servers past interceptors (`mcp-exec`,
`code-mode` and `code-mode-*`, `mcp-add`, `mcp-remove`, `mcp-config-set`,
`mcp-activate-profile`, `mcp-create-profile`, `mcp-registry-import`) are stopped.
`mcp-find` and `find-tools` only search, and run.

When AgentAvow has no answer yet, or can't be reached, the call runs, unless
AGENTAVOW_FAIL_CLOSED=1. The script never crashes (the gateway would fail the call).

Changed tool definitions (the rug-pull check). An interceptor sees only `tools/call`,
never the gateway's `tools/list`. For a remote (URL) server, AgentAvow's answer
carries a signed attestation (Ed25519 JWS, verified offline against the key pinned
below) with one digest per tool it saw (scan.toolDigests, `tool:<name>`). A call to
a tool that isn't among them is stopped. Otherwise the script reads the server's own
`tools/list` (initialize + tools/list, every page, at most once per recheck window,
no credentials), computes the tool's digest exactly as the attestation does
(agentavow.mcp-tool-definition.v1, docs/standards/tool-manifest-digest-vectors-v1)
and stops the call when it differs, when the definition can't be bound to a digest,
when the tool is missing from that list, or when the server answers the read with
something other than its list (an HTTP error, a redirect, a JSON-RPC error). A server
that answers the connection and then doesn't finish (a TLS handshake it aborts or
fails, a reset, 408, 429, 5xx, a dropped connection, a stall, a drip past the
deadline) is let through once; when it happens again at least a minute after the
last, the call is stopped. A failure before contact (DNS, connection refused, a TCP
connect timeout) lets the call run, until failed reads have gone on for 5 minutes
while calls keep arriving; then it is stopped too. The read uses urllib's default
User-Agent and a generic client name.
AGENTAVOW_ON_DRIFT=warn
logs instead of stopping. A server that runs a Docker image is graded on its code,
so its answer has no per-tool digests to compare.

Settings (environment of the gateway process, all optional):
  AGENTAVOW_GATE=off                     turn the check off.
  AGENTAVOW_FAIL_ON=review               also stop "Review before you connect".
  AGENTAVOW_DENY_BELOW=<0-100>           also stop a score below this number.
  AGENTAVOW_DOCKER_ALLOW=a,b             server names you have reviewed and allow
                                         (a changed tool definition still stops). A
                                         server at a private address (localhost, 10.x,
                                         a Tailscale name) runs only when it is here.
  AGENTAVOW_FAIL_CLOSED=1                stop when no answer can be had.
  AGENTAVOW_ON_DRIFT=warn                log a changed or unknown tool definition and
                                         let the call run (default: deny).
  AGENTAVOW_DRIFT_ALLOW=a,b              server names whose tool definitions are not
                                         compared.
  AGENTAVOW_DRIFT_RECHECK_SECONDS=<n>    how often a server's tools/list is read again
                                         (default 300, at most 3600).
  AGENTAVOW_DOCKER_PROFILE=<id>          the profile, when the gateway's command
                                         line can't be read.
  AGENTAVOW_DOCKER_GATEWAY_TOOLS=allow   let the gateway tools above run, unchecked.
  AGENTAVOW_CACHE_DIR=<dir>              answer cache (default ~/.cache/agentavow).

What leaves your machine: one request to https://agentavow.com/api/v1/public/scan
per image or URL per hour. A URL is sent without its user name, password, query or
fragment, and never when its path looks like a key or its host is one used only
inside a network. Tool names, arguments and results are never sent. For a remote
server whose answer carries tool digests, one initialize + tools/list exchange with
that server itself, at the same URL, per recheck window.

Standard library only; Python 3.9 or later.
"""
from __future__ import annotations

import base64
import csv
import datetime
import hashlib
import ipaddress
import json
import os
import queue
import re
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

__version__ = "0.6.1"

API = "https://agentavow.com/api/v1"
WEB = "https://agentavow.com"
CACHE_TTL = 3600.0
NO_ANSWER_TTL = 30.0    # an explicit "still checking" answer: ask again after 30 s
TIMEOUT = 8.0
TOTAL_BUDGET = 12.0     # seconds for all lookups of one call
API_WAIT = 3            # seconds the API may wait on a first scan before answering 202
MAX_STDIN = 32 * 1024 * 1024
MAX_JWS = 1024 * 1024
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

# Every flag of `docker mcp gateway run` with its pflag type, from v0.44.3
# cmd/docker-mcp/commands/gateway.go:190-227 (`runCmd.Flags().<Type>Var(&…, "<name>"`).
# Bool flags take no value; every other type takes the next token, even one that
# starts with `--` (pflag). A flag not listed here makes the command line unreadable.
GATEWAY_FLAGS = {
    "servers": "StringSlice", "profile": "String", "enable-all-servers": "Bool",
    "catalog": "StringSlice", "additional-catalog": "StringSlice",
    "registry": "StringSlice", "additional-registry": "StringSlice",
    "config": "StringSlice", "additional-config": "StringSlice",
    "tools-config": "StringSlice", "additional-tools-config": "StringSlice",
    "secrets": "String", "tools": "StringSlice", "interceptor": "StringArray",
    "oci-ref": "StringArray", "mcp-registry": "StringSlice", "port": "Int", "host": "String",
    "transport": "String", "allow-unauthenticated": "Bool",
    "preserve-tool-schema-dialect": "Bool", "log-calls": "Bool", "block-secrets": "Bool",
    "block-network": "Bool", "verify-signatures": "Bool", "dry-run": "Bool",
    "verbose": "Bool", "long-lived": "Bool", "debug-dns": "Bool", "watch": "Bool",
    "cpus": "Int", "memory": "String", "static": "Bool", "log": "String",
    "help": "Bool",
}
# The legacy catalog mode condition (gateway.go:73-79): any of these slice flags
# non-empty, --oci-ref given, --enable-all-servers true, or --secrets other than
# `docker-desktop` / `docker-desktop:…`.
_LEGACY_SLICE_FLAGS = (
    "servers", "catalog", "additional-catalog", "registry", "additional-registry",
    "config", "additional-config", "tools-config", "additional-tools-config", "mcp-registry",
)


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
    """Something the check needs could not be known: the call is stopped."""


# ── JSON, read the way Go reads it ────────────────────────────────────────────
# Go's encoding/json matches object keys to struct fields case-insensitively, and the
# last matching key wins. The gateway never writes an object with two keys that differ
# only by case, so such an object is treated as unreadable.

# Go folds keys with simple case folding and Python's casefold() is full folding
# (`ß` → `ss`), so a key outside ASCII is never trusted: the object is unreadable.

class _Obj(dict):
    dup = False


def _pairs(pairs: list) -> _Obj:
    out = _Obj()
    seen: set = set()
    for k, v in pairs:
        f = k.lower()
        if f in seen or not k.isascii():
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
    f = key.lower()
    hits = [v for k, v in obj.items() if k.isascii() and k.lower() == f]
    return hits[-1] if hits else None


def _dup(*objs: Any) -> bool:
    return any(isinstance(o, _Obj) and o.dup for o in objs)


def _tainted(obj: Any) -> bool:
    """Whether any object inside `obj` has a key repeated or outside ASCII."""
    if isinstance(obj, dict):
        return _dup(obj) or any(_tainted(v) for v in obj.values())
    if isinstance(obj, list):
        return any(_tainted(v) for v in obj)
    return False


def _ascii_str(value: Any) -> bool:
    return isinstance(value, str) and value.isascii()


# The characters the gateway and MCP clients use in server names and prefixes. A name
# or prefix outside it (spaces, control characters) is read differently by the gateway
# (it trims some), so it is never stripped here: the entry is unreadable.
_SERVER_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+$")


# ── the gateway's command line ────────────────────────────────────────────────

_GATEWAY_PID: list = []     # the pid the last walk found (for its start time)


def _ps(*args: str) -> str:
    env = dict(os.environ, LC_ALL="C", LANG="C")
    return subprocess.run(["ps", "-ww", *args], capture_output=True, text=True, timeout=2,
                          env=env).stdout.strip()


def _proc_argv(pid: int) -> list[str] | None:
    """The exact argv on Linux (NUL-separated, never truncated); None elsewhere."""
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return None
    return [a.decode("utf-8", "replace") for a in raw.split(b"\0") if a] or None


def _gateway_cmdline() -> tuple[list[str], list[str]] | None:
    """(arguments before `mcp`, arguments after `gateway run`) of the gateway process
    this script runs under, found by walking up the parent processes."""
    _GATEWAY_PID.clear()
    pid = os.getppid()
    for _ in range(8):
        if pid <= 1:
            return None
        try:
            out = _ps("-o", "ppid=", "-o", "command=", "-p", str(pid))
        except Exception:  # noqa: BLE001
            return None
        if not out:
            return None
        ppid, _, command = out.partition(" ")
        tokens = _proc_argv(pid) or command.split()
        for i, tok in enumerate(tokens[:-1]):
            if tok == "gateway" and tokens[i + 1] == "run":
                _GATEWAY_PID.append(pid)
                before = tokens[1:tokens.index("mcp")] if "mcp" in tokens[:i] else tokens[1:i]
                return before, tokens[i + 2:]
        try:
            pid = int(ppid)
        except ValueError:
            return None
    return None


def _gateway_started() -> float | None:
    """When the gateway process found by the last walk started (`ps -o lstart`)."""
    if not _GATEWAY_PID:
        return None
    try:
        out = _ps("-o", "lstart=", "-p", str(_GATEWAY_PID[0]))
        return time.mktime(time.strptime(" ".join(out.split()), "%a %b %d %H:%M:%S %Y"))
    except Exception:  # noqa: BLE001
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


def _bool(value: str) -> bool:
    v = value.strip().lower()
    if v in ("1", "t", "true"):
        return True
    if v in ("0", "f", "false"):
        return False
    raise BlockedError("the gateway's command line can't be read exactly")


def parse_gateway_flags(argv: list[str]) -> dict[str, Any]:
    """The flags of `gateway run`, read as cobra/pflag would. Tokens that aren't flags
    are pieces of a value that `ps` split at its spaces (the command takes no
    arguments). Raises BlockedError on a flag the gateway doesn't define."""
    values: dict[str, list[str]] = {}
    i = 0
    in_value = False    # inside a value that `ps` split at its spaces
    while i < len(argv):
        tok = argv[i]
        i += 1
        if tok == "--":
            break
        if not tok.startswith("-") or tok == "-":
            continue
        if not tok.startswith("--"):
            if in_value:
                continue    # e.g. `python3 -I /path/gate.py` inside --interceptor
            raise BlockedError("the gateway's command line has a flag the check doesn't know")
        in_value = False
        name, eq, value = tok[2:].partition("=")
        kind = GATEWAY_FLAGS.get(name)
        if kind is None:
            raise BlockedError("the gateway's command line has a flag the check doesn't know")
        if kind == "Bool":
            value = value if eq else "true"
            _bool(value)
        elif not eq:
            if i >= len(argv):
                raise BlockedError("the gateway's command line can't be read exactly")
            value = argv[i]
            i += 1
        in_value = kind != "Bool"
        values.setdefault(name, []).append(value)

    def last(name: str) -> str | None:
        return values[name][-1] if name in values else None

    sources = [(n, v) for n in ("catalog", "additional-catalog", "mcp-registry")
               for raw in values.get(n, []) for v in _csv_values(raw)]
    legacy = (any(_csv_values(raw) for n in _LEGACY_SLICE_FLAGS for raw in values.get(n, []))
              or "oci-ref" in values
              or _bool(last("enable-all-servers") or "false"))
    secrets = last("secrets")
    if secrets is not None and secrets != "docker-desktop" \
            and not secrets.startswith("docker-desktop:"):
        legacy = True
    return {"legacy": legacy, "profile": last("profile"), "transport": last("transport"),
            "static": _bool(last("static") or "false"),
            "catalogs": [v for raw in values.get("catalog", []) for v in _csv_values(raw)],
            "additional_catalogs": [v for raw in values.get("additional-catalog", [])
                                    for v in _csv_values(raw)],
            "remote_sources": [s for s in sources if s[0] == "mcp-registry"]
            + [("oci-ref", v) for v in values.get("oci-ref", [])]}


def gateway_context() -> dict[str, Any]:
    """{"mode": "profile" | "catalog", "profile": id, "sources": [...]}; raises
    BlockedError when the gateway's command line can't be read and no profile is set."""
    env_profile = (os.environ.get("AGENTAVOW_DOCKER_PROFILE") or "").strip()
    argv = _gateway_argv()
    if argv is None:
        if env_profile:
            return {"mode": "profile", "profile": env_profile, "flags": None}
        raise BlockedError("it could not read the gateway's command line to find its profile "
                           "(the person running the gateway can set AGENTAVOW_DOCKER_PROFILE)")
    flags = parse_gateway_flags(argv)
    t = (flags["transport"] or "").strip().lower()
    if t in ("streaming", "streamable", "http"):
        _note_once_a_day("transport", "gateway v0.44.3 fails every call that has an exec "
                         "interceptor under --transport streaming; use stdio or sse.")
    if flags["static"]:
        raise BlockedError("the gateway runs with --static, so it connects to containers "
                           "started outside it, which the check can't see")
    if flags["legacy"]:
        return {"mode": "catalog", "profile": "", "flags": flags}
    profile = flags["profile"] or "default"
    if env_profile and env_profile != profile:
        _log(f"AGENTAVOW_DOCKER_PROFILE={env_profile} differs from the gateway's profile "
             f"{profile}; reading {profile}.")
    return {"mode": "profile", "profile": profile, "flags": flags}


def prefix_feature_on() -> bool:
    """Whether `tool-name-prefix` is enabled in the Docker CLI config the gateway read.
    The gateway read it once, when it started: a config changed since then stops calls."""
    path = _docker_cli_config_dir() / "config.json"
    started = _gateway_started()
    try:
        changed = path.stat().st_mtime
    except OSError:
        changed = None
    if started is not None and changed is not None and changed > started + 1:
        raise BlockedError("the Docker config changed after the gateway started, so the "
                           "gateway may name tools differently from what the check reads. "
                           "Restart the gateway")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        features = fget(data, "features")
        # `Features` is a Go map: the key is matched exactly.
        return isinstance(features, dict) and features.get("tool-name-prefix") == "enabled"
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
    if not v.isascii():
        raise BlockedError("its image name can't be read")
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
    # Docker runs the digest and ignores a tag beside it, so the digest is graded.
    name = (f"ghcr.io/{path}" if registry else path) + (f":{tag}" if colon and not at else "")
    return ("docker", name, digest or None)


# Kept for protocols, tunnels (6to4 holds an IPv4 address) and documentation; not every
# Python version's is_global knows them all.
_NOT_PUBLIC = [ipaddress.ip_network(n) for n in ("2001::/23", "2002::/16", "3fff::/20")]


def _is_local_host(host: str) -> bool:
    host = host.lower().rstrip(".")
    if not host:
        return True
    try:
        ip = ipaddress.ip_address(host)
        return not ip.is_global or any(ip in block for block in _NOT_PUBLIC)
    except ValueError:
        pass
    try:  # an IP address spelled another way: 127.1, 0x7f.0.0.1
        socket.inet_aton(host)
        return True
    except (OSError, ValueError):
        return "." not in host or host.endswith(
            (".localhost", ".local", ".internal", ".lan", ".home.arpa"))


# A server at a private address isn't asked about, so it has no answer: it is always
# stopped, unless its name is in AGENTAVOW_DOCKER_ALLOW.
PRIVATE_ADDRESS = "AgentAvow doesn't look up private addresses, so this server has no answer"


class PrivateAddressError(BlockedError):
    """A server on this machine, at a private IP or under a name inside a network."""


# Names used only inside a network, and names that often lead back into one.
_INSIDE_RE = re.compile(
    r"\.(?:corp|home|intranet|localdomain|private|test|example|invalid|corpnet|domain|workgroup"
    r"|priv|lab|dmz|cluster|consul|k8s|svc|vpn|server|router|gateway|loc|intern|extranet|onion"
    r"|nip\.io|sslip\.io|xip\.io|localtest\.me|lvh\.me|vcap\.me|lacolhost\.com|ts\.net"
    r"|fritz\.box)$")


def _private(host: str) -> bool:
    return _is_local_host(host) or _INSIDE_RE.search(host.lower().rstrip(".")) is not None


# Well-known key prefixes (OpenAI/Stripe `sk-`, `pk_`, `rk_`, GitHub `ghp_` and
# friends, GitLab `glpat-`, Slack `xox?-`, AWS `AKIA`, Google `AIza` / `ya29.`).
_KEY_PREFIX_RE = re.compile(
    r"^(?:(?:sk|pk|rk)[-_]|gh[pousr]_|github_pat_|glpat-|xox[abprs]-|AKIA|AIza|ya29\.)"
    r"[A-Za-z0-9_-]{8,}")


def _key_like(part: str) -> bool:
    """A path segment or host label that looks like a credential. The Claude Code
    plugin's precheck rule (a UUID, a 32+ character run, a 16+ character run mixing
    letters with several digits), plus known key prefixes and 12+ characters mixing
    upper case, lower case and digits."""
    if "=" in part or _UUID.search(part) \
            or any(_KEY_PREFIX_RE.search(sub) for sub in re.split(r"[=;,:]", part)):
        return True
    if len(part) >= 12 and re.search(r"[a-z]", part) and re.search(r"[A-Z]", part) \
            and re.search(r"\d", part):
        return True
    for run in re.split(r"[-_.~]", part):
        if len(run) >= 32 and run.isalnum():
            return True
        if (len(run) >= 16 and re.search(r"[A-Za-z]", run)
                and len(re.findall(r"\d", run)) >= 3):
            return True
    return False


# Hosting services that give every app a random name: a long one or a UUID there is no key.
_RANDOM_HOSTS = (".on.aws", ".amazonaws.com", ".azurewebsites.net", ".cloudfront.net",
                 ".run.app", ".azurecontainerapps.io", ".vercel.app", ".workers.dev",
                 ".replit.dev", ".lovable.app")


def _has_secret_host(host: str) -> bool:
    if ":" in host:
        return False    # an IPv6 address
    if host.lower().endswith(_RANDOM_HOSTS):
        return any("=" in label or _KEY_PREFIX_RE.search(label) for label in host.split("."))
    return any(_key_like(label) for label in host.split("."))


def _random_name(coord: tuple) -> bool:
    """A server at a hosting service under a name that could be a key: it is looked up, and
    runs only once there is an answer."""
    host = (urllib.parse.urlsplit(coord[1]).hostname or "") if coord[0] == "mcp" else ""
    return host.endswith(_RANDOM_HOSTS) and any(_key_like(label) for label in host.split("."))


def _has_secret_path(path: str) -> bool:
    return any(_key_like(seg) for seg in urllib.parse.unquote(path).split("/") if seg)


def url_coord(value: str) -> tuple[str, str, None]:
    """A remote server URL as AgentAvow grades it: https only, a public host, without
    user name, password, query or fragment. A path that looks like a key is never
    sent."""
    if not value.isascii():
        raise BlockedError("its URL can't be read")
    try:
        p = urllib.parse.urlsplit(value.strip())
        host = p.hostname or ""
        port = p.port
    except Exception:  # noqa: BLE001
        raise BlockedError("its URL can't be read") from None
    if not host or "\\" in value:
        raise BlockedError("its URL can't be read")
    if _private(host) and p.scheme.lower() in ("https", "http"):
        raise PrivateAddressError(PRIVATE_ADDRESS)
    if p.scheme.lower() != "https" or re.search(r"\s", value.strip()):
        raise BlockedError("its URL is not https")
    if "%" in host:
        raise BlockedError("its URL can't be read")
    if _has_secret_path(p.path) or _has_secret_host(host):
        raise BlockedError("its URL carries what looks like a key, which is never sent")
    h = host.lower()
    netloc = (f"[{h}]" if ":" in h else h) + (f":{port}" if port else "")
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
# A server here: {"name", "prefix" (the prefix the gateway gives its tools, "" for
# none), "tools" ({tool name: [images]} or None when no list), "images", "urls",
# "poci", "problem" (why it can't be read, or None), "spec" (for de-duplicating)}.

def effective_prefix(name: str, own_prefix: str, poci: bool, prefixes_on: bool) -> str:
    """The prefix the gateway puts on a server's tools: a POCI server's name when
    tool-name-prefix is on (capabilitites.go), any other server's own prefix whether
    or not the feature is on, else its name when it is on (getToolNamePrefix)."""
    if poci:
        return name if prefixes_on else ""
    return own_prefix or (name if prefixes_on else "")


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
    elif not isinstance(name, str) or not name:
        problem = "an entry has no catalog snapshot with a name"
    elif not _SERVER_NAME_RE.match(name) or (prefix and not _SERVER_NAME_RE.match(prefix)):
        problem = "an entry's name or prefix can't be read exactly"
    tools = None
    if problem is None and raw_tools:
        tools = {}
        for t in raw_tools:
            container = fget(t, "container")
            tname = fget(t, "name")
            if not isinstance(t, dict) or _dup(t, container) or not _ascii_str(tname) \
                    or (container is not None and not isinstance(container, dict)):
                problem = "an entry's tool list can't be read exactly"
                break
            tools[tname] = [fget(container, "image")]
    images = [fget(spec, "image")]
    urls = [fget(remote, "url"), fget(spec, "sseEndpoint")]
    # configuration.go Find: a server with no image, SSE endpoint or remote URL is a
    # POCI (each tool runs its own container), whatever its `type` says.
    poci = not any(isinstance(x, str) and x.strip() for x in images + urls)
    n = name if isinstance(name, str) and problem is None else ""
    own = prefix if isinstance(prefix, str) else ""
    return {"name": n or None, "prefix": effective_prefix(n, own, poci, prefixes_on),
            "tools": tools, "images": images + [fget(item, "image")],
            "urls": urls + [fget(item, "endpoint")], "poci": poci, "problem": problem,
            "spec": json.dumps(item, sort_keys=True)}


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
        raise BlockedError("the gateway's profile database can't be read "
                           f"({type(exc).__name__})") from None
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
    of them count. Profile names are Go map keys, compared exactly, so two names that
    differ only by case are two profiles."""
    path = Path(os.getcwd()) / "profiles.json"
    if not path.exists():
        return []
    try:
        data = strict_loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        raise BlockedError(_PJ_UNREADABLE) from None
    if not isinstance(data, dict):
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


_TOP_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_-]*):(?:$| (.*)$)")


def _strict_value(raw: str) -> str:
    if raw.strip() in ("null", "Null", "NULL", "~"):
        raise _UnreadableError(raw)     # YAML null: Go reads "", not the word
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
    seen_registry = False
    if text.startswith("\ufeff"):
        raise _UnreadableError("byte order mark")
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
        if line.startswith(("--- ", "... ")) or line in ("---", "..."):
            raise _UnreadableError(raw)
        if indent == 0:
            # yaml.Unmarshal reads the first document only: a second one, or a
            # directive, is never read the same way here. A top-level line must be a
            # plain `key:` or `key: value`; `registry` only as exactly `registry:`.
            m = _TOP_RE.match(line)
            if "#" in line or not m:
                raise _UnreadableError(raw)
            if m.group(1) == "registry":
                if line != "registry:" or seen_registry:
                    raise _UnreadableError(raw)
                seen_registry = True
            else:
                _check_free_value(m.group(2).strip())
            in_registry = m.group(1) == "registry"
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
            if item or value or not _SERVER_NAME_RE.match(key) or key in entries:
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
                if key == "prefix" and not _SERVER_NAME_RE.match(entry[key]):
                    raise _UnreadableError(raw)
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


def _catalog_config() -> dict:
    """The catalog names in ~/.docker/mcp/catalog.json (cmd/docker-mcp/catalog
    ReadConfig); empty when it can't be read, as in the gateway."""
    try:
        data = json.loads((Path.home() / ".docker" / "mcp" / "catalog.json")
                          .read_text(encoding="utf-8"))
        cats = fget(data, "catalogs")
        return cats if isinstance(cats, dict) else {}
    except Exception:  # noqa: BLE001
        return {}


_DOCKER_CATALOG_URLS = ("https://desktop.docker.com/mcp/catalog/v2/catalog.yaml",
                        "https://desktop.docker.com/mcp/catalog/v3/catalog.yaml")


def catalog_paths(flags: dict[str, Any]) -> list[Path]:
    """The catalog files the gateway reads in legacy mode, in its order (gateway.go
    convertCatalogNamesToPaths / getConfiguredCatalogPaths / buildUniqueCatalogPaths,
    pkg/catalog ResolveLocalCatalogPath)."""
    if os.environ.get("DOCKER_MCP_IN_CONTAINER") == "1":
        raise BlockedError("the gateway runs in a container and reads Docker's catalog "
                           "from the network, which the check can't read")
    if flags["remote_sources"]:
        raise BlockedError("the gateway loads servers from registries or images the check "
                           "can't read")
    cfg = _catalog_config()

    def convert(p: str) -> str:
        if ".yaml" in p or p.startswith(("/", "./", "../")):
            return p
        return p + ".yaml" if p in cfg else p

    defaults = [convert(p) for p in flags["catalogs"]] or ["docker-mcp.yaml"]
    configured = []
    if len(defaults) == 1 and defaults[0] in ("docker-mcp.yaml",) + _DOCKER_CATALOG_URLS:
        configured = [n + ".yaml" for n in cfg if n != "docker-mcp"]
    ordered: list[str] = []
    for p in defaults + configured + flags["additional_catalogs"]:
        if p not in ordered:
            ordered.append(p)
    root = (Path.home() / ".docker" / "mcp" / "catalogs").resolve()
    out = []
    for p in ordered:
        if p.startswith(("http://", "https://")):
            raise BlockedError("the gateway loads a catalog from a URL, which the check "
                               "can't read")
        if not p.isascii():
            raise BlockedError("a catalog path can't be read")
        cand = Path(p) if (os.path.isabs(p) or p.startswith("./") or p == ".") else root / p
        cand = cand.resolve()
        if cand != root and root not in cand.parents:
            raise BlockedError("a catalog path is outside ~/.docker/mcp/catalogs")
        out.append(cand)
    return out


def catalog_servers(prefixes_on: bool, flags: dict[str, Any]) -> list[dict[str, Any]]:
    """One server per (name, prefix). A later catalog overrides an earlier entry of the
    same name (catalog.ReadFrom), but the gateway orders the configured catalogs by
    walking a Go map, which is random. So every distinct spec of a name is kept as a
    variant, and a call is checked against all of them."""
    groups: dict[tuple, dict[str, Any]] = {}
    for path in catalog_paths(flags):
        if not path.exists():
            continue        # the gateway reads a missing catalog as empty
        entries = catalog_entries(path.read_text(encoding="utf-8", errors="replace"))
        if entries is None:
            raise BlockedError("a catalog file can't be read exactly")
        for name, e in entries.items():
            poci = not (e.get("image") or e.get("url") or e.get("sseEndpoint"))
            prefix = effective_prefix(name, e.get("prefix", ""), poci, prefixes_on)
            variant = {"tools": e.get("tools"), "images": [e.get("image")],
                       "urls": [e.get("url"), e.get("sseEndpoint")], "poci": poci,
                       "spec": json.dumps(e, sort_keys=True)}
            g = groups.setdefault((name, prefix), {
                "name": name, "prefix": prefix, "problem": None, "variants": [],
                "spec": ""})
            if all(v["spec"] != variant["spec"] for v in g["variants"]):
                g["variants"].append(variant)
    out = []
    for g in groups.values():
        vs = g["variants"]
        g["tools"] = None if any(v["tools"] is None for v in vs) else \
            {t: imgs for v in vs for t, imgs in v["tools"].items()}
        g["spec"] = json.dumps([v["spec"] for v in vs])
        out.append(g)
    return out


def known_servers(ctx: dict[str, Any], prefixes_on: bool) -> list[dict[str, Any]]:
    """Every server the gateway may run. A server that appears twice with exactly the
    same spec (for example in the profile and in profiles.json) counts once."""
    if ctx["mode"] == "catalog":
        servers = catalog_servers(prefixes_on, ctx["flags"])
    else:
        servers = [server_from_profile(i, prefixes_on) for i in profile_items(ctx["profile"])]
    servers += [server_from_profile(i, prefixes_on) for i in project_profile_items()]
    seen: set = set()
    out = []
    for s in servers:
        key = (s["spec"], s["prefix"])
        if key not in seen:
            seen.add(key)
            out.append(s)
    return out


def owner_of(tool: str, servers: list[dict[str, Any]],
             prefixes_on: bool) -> tuple[dict[str, Any], str]:
    """The one server that exposes `tool`, and the tool's name on that server."""
    bad = [s for s in servers if s["problem"]]
    if bad:
        raise BlockedError("a server in the gateway's profile can't be checked: "
                           + bad[0]["problem"])
    if any(not s["prefix"] for s in servers):
        # A server whose tools carry no prefix can expose any name.
        if not prefixes_on:
            raise BlockedError("tool names carry no server prefix, so the check can't tell "
                               "which server a tool belongs to. Turn on prefixes with "
                               "`docker mcp feature enable tool-name-prefix` and restart "
                               "the gateway")
        raise BlockedError("a server's tools carry no prefix")
    matches = [s for s in servers if tool.startswith(s["prefix"] + "__")
               and len(tool) > len(s["prefix"]) + 2]
    if not matches:
        raise BlockedError(f"'{_shown(tool)}' does not belong to any server the check knows "
                           "(servers added after the gateway started are not known)")
    if len(matches) > 1:
        raise BlockedError(f"more than one server could expose '{_shown(tool)}'")
    s = matches[0]
    rest = tool[len(s["prefix"]) + 2:]
    if s["tools"] is not None and rest not in s["tools"]:
        raise BlockedError(f"'{_shown(rest)}' is not in the catalog's tool list for "
                           f"'{_shown(s['name'])}'. If the server has added it, update the "
                           "catalog and the profile")
    return s, rest


def coords_for(s: dict[str, Any], rest: str) -> list[tuple[str, str, str | None]]:
    if "variants" in s:
        # Every variant is graded. Only a POCI's tool list decides its tools; any other
        # server exposes whatever it lists at run time, whatever its catalog says.
        out: list = []
        for v in s["variants"]:
            if v["poci"] and (v["tools"] is None or rest not in v["tools"]):
                continue
            for c in coords_for(dict(v, name=s["name"]), rest):
                if c not in out:
                    out.append(c)
        if not out:
            raise BlockedError("it has no image or URL to check")
        return out
    images = list(s["images"])
    if s["poci"]:
        if not s["tools"] or rest not in s["tools"]:
            raise BlockedError(f"'{_shown(s['name'])}' runs each tool in its own container "
                               "and this tool's container is not listed")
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


def _read_cache(path: Path | None = None) -> dict[str, Any]:
    try:
        data = json.loads((path or _cache_file()).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:  # noqa: BLE001
        return {}


def _write_cache(updates: dict[str, Any], path: Path | None = None,
                 failed_ttl: float = CACHE_TTL) -> None:
    """Merge `updates` into the cache file, dropping entries older than CACHE_TTL
    (an entry with a `failed` read: older than `failed_ttl`)."""
    path = path or _cache_file()
    try:
        now = time.time()
        cache = {k: v for k, v in _read_cache(path).items()
                 if isinstance(v, dict) and isinstance(v.get("at"), (int, float))
                 and 0 <= now - v["at"] < (failed_ttl if "failed" in v else CACHE_TTL)}
        cache.update(updates)
        folder = _cache_dir()
        folder.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=str(folder), prefix=".docker-gate-")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(cache, fh)
        os.replace(tmp, path)
    except Exception:  # noqa: BLE001
        pass


def fetch_answer(kind: str, target: str, version: str | None = None) -> dict[str, Any] | None:
    """{"decision", "reason", "score"} from the public scan API, plus "jws" (the signed
    attestation) when the answer carries one, or None for an explicit "no answer yet"
    (202) or a server AgentAvow isn't asked about. Network errors and timeouts raise."""
    if kind == "mcp" and _private(urllib.parse.urlsplit(target).hostname or ""):
        return None  # url_coord stops these before; a last look before anything is sent
    req = urllib.request.Request(grade_url(kind, target, version), headers={
        "User-Agent": f"agentavow-docker-gate/{__version__}", "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:  # noqa: S310 — fixed https host
        if resp.status != 200:
            return None
        data = json.loads(resp.read(2 * 1024 * 1024).decode("utf-8"))
    if not isinstance(data, dict) or data.get("decision") not in PHRASES:
        return None
    score = data.get("trust_score")
    if score is None and data["decision"] == "safe":
        return None  # a Safe without a score is no answer
    out = {"decision": data["decision"],
           "reason": str(data.get("decision_reason") or "")[:300],
           "score": score if isinstance(score, int) and not isinstance(score, bool) else None}
    jws = data.get("jws")
    if kind == "mcp" and isinstance(jws, str) and jws.isascii() and len(jws) <= MAX_JWS:
        out["jws"] = jws    # verified when it is used (signed_scan), never trusted as stored
    return out


def _valid_answer(a: Any) -> bool:
    return (isinstance(a, dict) and a.get("decision") in PHRASES
            and (a.get("score") is None
                 or (isinstance(a.get("score"), int) and not isinstance(a.get("score"), bool)))
            and (a.get("jws") is None or isinstance(a.get("jws"), str)))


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


# ── the per-tool digest, exactly as the attestation signs it ──────────────────
# docs/standards/tool-manifest-digest-vectors-v1 (and its -annotations, -numbers and
# -noncanonical packets). Same derivation as the Claude Code plugin's gate
# (plugins/agentavow-trust/scripts/agentavow_pretool_gate.py) and sdk/js gate.ts;
# tests/test_docker_mcp_gate.py checks it against every vector.

PROFILE = "agentavow.mcp-tool-definition.v1"
DIGEST_FIELDS = ("name", "title", "description", "inputSchema", "outputSchema", "annotations")
_MAX_SAFE_INT = 2**53 - 1
_MAX_KEY_NAME = 128
_MAX_TOOL_DIGESTS = 500  # beyond this the signed map is folded; nothing to compare


class UnhashableError(Exception):
    """A value RFC 8785 cannot represent (NaN, Infinity, an integer beyond 2^53 handed
    to jcs() directly, a lone surrogate, a non-string key, a value that is not JSON)."""


def _ijson(value: object) -> object:
    """Read numbers as ECMAScript JSON.parse does: an integer outside the safe range
    becomes its double, as the issuer does before it signs."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value if -_MAX_SAFE_INT <= value <= _MAX_SAFE_INT else float(value)
    if isinstance(value, dict):
        return {str(k): _ijson(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_ijson(v) for v in value]
    return value


def _es_number(value: float) -> str:
    """ECMAScript Number::toString of a double (RFC 8785 section 3.2.2.3)."""
    if value != value or value in (float("inf"), float("-inf")):
        raise UnhashableError("NaN or Infinity")
    if value == 0:
        return "0"
    if value < 0:
        return "-" + _es_number(-value)
    mantissa, _, exp = repr(value).partition("e")
    whole, _, frac = mantissa.partition(".")
    raw = whole + frac
    significant = raw.lstrip("0")
    point = len(whole) - (len(raw) - len(significant)) + int(exp or 0)
    digits = significant.rstrip("0")
    k = len(digits)
    if k <= point <= 21:
        return digits + "0" * (point - k)
    if 0 < point <= 21:
        return digits[:point] + "." + digits[point:]
    if -6 < point <= 0:
        return "0." + "0" * -point + digits
    e = point - 1
    return (digits[0] + ("." + digits[1:] if k > 1 else "")
            + "e" + ("+" if e > 0 else "-") + str(abs(e)))


def _jcs_str(value: str) -> str:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise UnhashableError("lone surrogate") from None
    return json.dumps(value, ensure_ascii=False)


def jcs(value: object) -> str:
    """Canonical JSON per RFC 8785: keys sorted by UTF-16 code units, no whitespace,
    strings escaped as JSON.stringify does, numbers as ECMAScript prints them."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        if abs(value) > _MAX_SAFE_INT:
            raise UnhashableError("integer beyond 2^53")
        return str(int(value))
    if isinstance(value, str):
        return _jcs_str(value)
    if isinstance(value, float):
        return _es_number(float(value))
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(jcs(v) for v in value) + "]"
    if isinstance(value, dict):
        if not all(isinstance(k, str) for k in value):
            raise UnhashableError("non-string key")
        try:
            keys = sorted(value, key=lambda k: k.encode("utf-16-be"))
        except UnicodeEncodeError:
            raise UnhashableError("lone surrogate") from None
        return "{" + ",".join(_jcs_str(k) + ":" + jcs(value[k]) for k in keys) + "}"
    raise UnhashableError(type(value).__name__)


def _sha256(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def tool_key(name: str) -> str:
    """`tool:<name>`: everything outside printable ASCII, plus % and =, is
    percent-encoded as UTF-8 bytes; an overlong key is cut and suffixed."""
    out = []
    for ch in name:
        if "\x21" <= ch <= "\x7e" and ch not in "%=":
            out.append(ch)
        else:
            out.extend(f"%{b:02X}" for b in ch.encode("utf-8", "surrogatepass"))
    enc = "".join(out)
    if len(enc) > _MAX_KEY_NAME:
        enc = enc[:96] + "~" + hashlib.sha256(
            name.encode("utf-8", "surrogatepass")).hexdigest()[:16]
    return "tool:" + enc


def tool_digest(tool: dict) -> str:
    """`sha256:<hex>` over JCS({"profile": PROFILE, "tool": <restricted definition>}).
    A missing or null field is omitted; _meta and unknown fields are never hashed. A
    definition JCS can't represent gets the issuer's digest under a distinct label."""
    body = {f: tool[f] for f in DIGEST_FIELDS if tool.get(f) is not None}
    try:
        return _sha256(jcs({"profile": PROFILE, "tool": _ijson(body)}))
    except Exception:  # noqa: BLE001
        pass
    try:
        text = PROFILE + ".noncanonical\n" + json.dumps(
            body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
        return "sha256:" + hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()
    except Exception:  # noqa: BLE001
        return _sha256(PROFILE + ".unhashable")


# The issuer's digest for a definition nothing can encode. It carries none of the
# definition, so equal digests prove nothing: a check never binds to it.
UNBOUND_DIGEST = _sha256(PROFILE + ".unhashable")


def compute_digests(tools: list) -> dict[str, str]:
    """{key: digest} for a served tools/list. Tools sharing a name fold into one entry
    over their sorted digests, as the issuer does. Entries that are not objects are
    skipped."""
    by_key: dict[str, list[str]] = {}
    for t in tools:
        if isinstance(t, dict):
            by_key.setdefault(tool_key(str(t.get("name", "") or "unnamed")), []).append(
                tool_digest(t))
    return {key: UNBOUND_DIGEST if UNBOUND_DIGEST in ds else ds[0] if len(ds) == 1
            else _sha256(PROFILE + ".duplicates\n" + "\n".join(sorted(ds)))
            for key, ds in by_key.items()}


# ── the signed attestation ─────────────────────────────────────────────────────
# Tool digests are read only from AgentAvow's attestation (compact JWS, EdDSA, RFC
# 7515), verified offline against the key pinned below, signed for this server's URL
# and not expired. Verify-only Ed25519 (RFC 8032 section 5.1.7), standard library only.

# kid -> raw 32-byte Ed25519 public key, as published at
# https://agentgraph.co/.well-known/jwks.json. Tests replace this mapping in-process.
_SIGNING_KEYS = {
    "agentgraph-security-v1": "JwovTLVbpgk85zlMNruTiLzp85dAucsZWngs8NisBFg",
}
_ATTESTATION_TYPE = "SecurityPostureAttestation"
ISSUER_DID = "did:web:agentgraph.co"
_SIGNED_CLOCK_SKEW = 300

_EP = 2 ** 255 - 19
_EL = 2 ** 252 + 27742317777372353535851937790883648493
_ED = -121665 * pow(121666, _EP - 2, _EP) % _EP
_EI = pow(2, (_EP - 1) // 4, _EP)


def _ed_recover_x(y: int, sign: int) -> int | None:
    if y >= _EP:
        return None
    x2 = (y * y - 1) * pow(_ED * y * y + 1, _EP - 2, _EP) % _EP
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_EP + 3) // 8, _EP)
    if (x * x - x2) % _EP:
        x = x * _EI % _EP
    if (x * x - x2) % _EP:
        return None
    if (x & 1) != sign:
        x = _EP - x
    return x


_EBY = 4 * pow(5, _EP - 2, _EP) % _EP
_EBX = _ed_recover_x(_EBY, 0) or 0
_EB = (_EBX, _EBY, 1, _EBX * _EBY % _EP)  # extended coordinates (X, Y, Z, T)
_EO = (0, 1, 1, 0)


def _ed_add(p: tuple, q: tuple) -> tuple:
    a = (p[1] - p[0]) * (q[1] - q[0]) % _EP
    b = (p[1] + p[0]) * (q[1] + q[0]) % _EP
    c = 2 * p[3] * q[3] * _ED % _EP
    d = 2 * p[2] * q[2] % _EP
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % _EP, g * h % _EP, f * g % _EP, e * h % _EP)


def _ed_mul(s: int, p: tuple) -> tuple:
    q = _EO
    while s > 0:
        if s & 1:
            q = _ed_add(q, p)
        p = _ed_add(p, p)
        s >>= 1
    return q


def _ed_encode(p: tuple) -> bytes:
    zi = pow(p[2], _EP - 2, _EP)
    x, y = p[0] * zi % _EP, p[1] * zi % _EP
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _ed_decode(raw: bytes) -> tuple | None:
    if len(raw) != 32:
        return None
    y = int.from_bytes(raw, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _ed_recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % _EP)


def ed25519_verify(public: bytes, message: bytes, signature: bytes) -> bool:
    """RFC 8032 Ed25519 verification: [S]B == R + [k]A. Verify only; no signing."""
    try:
        if len(public) != 32 or len(signature) != 64:
            return False
        a = _ed_decode(public)
        r = _ed_decode(signature[:32])
        if a is None or r is None:
            return False
        s = int.from_bytes(signature[32:], "little")
        if s >= _EL:
            return False
        k = int.from_bytes(hashlib.sha512(signature[:32] + public + message).digest(),
                           "little") % _EL
        neg_a = (_EP - a[0], a[1], a[2], _EP - a[3])
        return _ed_encode(_ed_add(_ed_mul(s, _EB), _ed_mul(k, neg_a))) == signature[:32]
    except Exception:  # noqa: BLE001
        return False


def _b64url_decode(text: object) -> bytes | None:
    if not isinstance(text, str) or not re.fullmatch(r"[A-Za-z0-9_-]*", text):
        return None
    try:
        return base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)
    except Exception:  # noqa: BLE001
        return None


def verify_jws(jws: object) -> dict | None:
    """The payload of a compact JWS signed by a pinned key, or None. The header must
    be exactly ``alg: EdDSA`` and a pinned ``kid``."""
    if not isinstance(jws, str) or jws.count(".") != 2:
        return None
    h64, p64, s64 = jws.split(".")
    header_raw, payload_raw, sig = (_b64url_decode(h64), _b64url_decode(p64),
                                    _b64url_decode(s64))
    if header_raw is None or payload_raw is None or sig is None:
        return None
    try:
        header = json.loads(header_raw)
    except ValueError:
        return None
    if not isinstance(header, dict) or set(header) != {"alg", "kid"}:
        return None
    if header.get("alg") != "EdDSA" or header.get("kid") not in _SIGNING_KEYS:
        return None
    public = _b64url_decode(_SIGNING_KEYS[header["kid"]])
    if public is None or not ed25519_verify(public, f"{h64}.{p64}".encode(), sig):
        return None
    try:
        payload = json.loads(payload_raw)
    except ValueError:
        return None
    return payload if isinstance(payload, dict) else None


def _signed_time(value: object) -> float | None:
    """Seconds since the epoch for an RFC 3339 timestamp, or None."""
    m = re.fullmatch(r"(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(\.\d+)?(Z|[+-]\d\d:\d\d)",
                     value if isinstance(value, str) else "")
    if not m:
        return None
    try:
        zone = datetime.timezone.utc
        if m.group(8) != "Z":
            sign = -1 if m.group(8)[0] == "-" else 1
            hours, minutes = int(m.group(8)[1:3]), int(m.group(8)[4:6])
            zone = datetime.timezone(sign * datetime.timedelta(hours=hours, minutes=minutes))
        stamp = datetime.datetime(*(int(m.group(i)) for i in range(1, 7)), tzinfo=zone)
        return stamp.timestamp() + float(m.group(7) or 0)
    except (ValueError, OverflowError):
        return None


def signed_subject(url: str) -> str:
    """The ``subject.id`` AgentAvow signs for the MCP server at `url`: ``mcp:`` and the
    backend's endpoint identity (src/ssrf.py mcp_endpoint_identity: scheme, lowercased
    host[:port] and path). Built the same way, so an IPv6 literal has no brackets in
    the subject, exactly as the backend writes it."""
    p = urllib.parse.urlsplit(url)
    host = (p.hostname or "").lower()
    if p.port:
        host = f"{host}:{p.port}"
    return "mcp:" + urllib.parse.urlunsplit((p.scheme.lower(), host, p.path or "", "", ""))


def signed_scan(jws: object, url: str, now: float | None = None) -> dict | None:
    """The verified ``scan`` block of AgentAvow's attestation for the MCP server at
    `url`, or None: the signature must verify against a pinned key, the payload must be
    a scan attestation whose ``subject.id`` is signed_subject(url) and whose issuer
    (when named) is AgentAvow, issued no later than now, with an ``expiresAt`` that
    hasn't passed."""
    payload = verify_jws(jws)
    if not isinstance(payload, dict) or payload.get("type") != _ATTESTATION_TYPE:
        return None
    subject, issuer = payload.get("subject"), payload.get("issuer")
    if not isinstance(subject, dict) or subject.get("id") != signed_subject(url):
        return None
    if isinstance(issuer, dict) and issuer.get("id") not in (None, "", ISSUER_DID):
        return None
    now = time.time() if now is None else now
    issued, expires = _signed_time(payload.get("issuedAt")), _signed_time(payload.get("expiresAt"))
    if issued is None or issued > now + _SIGNED_CLOCK_SKEW:
        return None
    if expires is None or expires < now:
        return None
    scan = payload.get("scan")
    return scan if isinstance(scan, dict) else None


# ── what the server serves now: its own tools/list ─────────────────────────────

DRIFT_BUDGET = 8.0          # seconds for one server's tools/list, all pages
DRIFT_REQUEST_TIMEOUT = 4.0
DEFAULT_RECHECK = 300
SERVED_FAILED_TTL = 60.0    # a failed read is tried again after a minute
MAX_TOOLS_LIST = 8 * 1024 * 1024    # bytes, all pages together
MAX_LIST_PAGES = 20         # as src/scanner/mcp_scan.py _MCP_MAX_PAGES
PROTOCOL_VERSION = "2025-06-18"
_PROTOCOL_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
# The interceptor's own read looks like any MCP client: urllib's default User-Agent
# (Python-urllib/3.x) and a generic client name, never "agentavow".
CLIENT_INFO = {"name": "mcp-client", "version": "1.0.0"}
# Answers to a request the server took that say "not now" rather than "no".
_LATER_STATUS = frozenset({408, 429})
# Evasive failures stop the call once they repeat: a second one in a row at least
# EVASIVE_REPEAT_AFTER seconds after the first.
EVASIVE_REPEAT_AFTER = 60.0
# Any failed reads stop the call once they have gone on this long while calls keep
# arriving (two or more reads, the run unbroken by a list or a refusal).
FAILING_STOP_AFTER = 300.0
# A gap longer than this between two failed reads (no calls in between) starts a new
# run for the 5-minute rule. The last evasive read is remembered whatever the gap.
FAILING_RUN_GAP = 600.0
# How long a failed read stays in the served cache (answers and lists: CACHE_TTL).
FAILED_ENTRY_TTL = 24 * 3600.0

# What a read of a server's tool list came to:
OK = "ok"                   # the list (every page that could be read)
REFUSED = "refused"         # the server answered, but not with a tool list: an HTTP
#                             error, a redirect, a JSON-RPC error, no `result`, a body
#                             that isn't JSON-RPC, or more than MAX_TOOLS_LIST
UNREACHABLE = "unreachable"  # before contact: DNS, connection refused, a connect
#                             timeout
EVASIVE = "evasive"         # after contact: the TLS handshake aborted or failed, or the
#                             server took a request, then answered 408, 429 or 5xx,
#                             dropped the connection, stalled, or was still sending at
#                             the deadline
REPEATED = "repeated"       # evasive again, at least EVASIVE_REPEAT_AFTER after the
#                             last evasive read in the run: the call is stopped
PERSISTENT = "persistent"   # failed reads (of either kind) for FAILING_STOP_AFTER or
#                             more while calls kept arriving: the call is stopped


class _RefusedError(Exception):
    """The server answered, but not with what was asked for."""


class _EvasiveError(Exception):
    """The server took the request, then did not finish answering it."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:  # noqa: ARG002
        return None     # never followed: urllib raises HTTPError with the 3xx status


_OPENER = urllib.request.build_opener(_NoRedirect)


def _recheck_seconds() -> float:
    v = (os.environ.get("AGENTAVOW_DRIFT_RECHECK_SECONDS") or "").strip()
    return float(min(int(v), int(CACHE_TTL))) if v.isdigit() else float(DEFAULT_RECHECK)


def _chunks(resp: Any, deadline: float, budget: list):
    """The response body in chunks of at most one socket read each, so the deadline
    is checked between reads: a server that sends a byte at a time can't hold the
    call past it. `budget` holds the bytes still allowed for the whole list."""
    reader = getattr(resp, "read1", None) or resp.read
    while True:
        if time.time() >= deadline:
            raise TimeoutError
        chunk = reader(65536)
        if not chunk:
            return
        budget[0] -= len(chunk)
        if budget[0] < 0:
            raise _RefusedError("tool list too large")
        yield chunk


def _read_rpc(resp: Any, want_id: int, deadline: float, budget: list) -> dict:
    """The JSON-RPC response to request `want_id`, from a JSON body or an SSE stream.
    An SSE stream is left as soon as the reply arrives. Raises _RefusedError when the
    body holds no such response, TimeoutError past the deadline."""
    ctype = (resp.headers.get("Content-Type") or "").lower()
    if "text/event-stream" not in ctype:
        raw = b"".join(_chunks(resp, deadline, budget))
        try:
            doc = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise _RefusedError("not JSON") from None
        if not isinstance(doc, dict):
            raise _RefusedError("not a JSON-RPC response")
        return doc
    pending = b""
    for chunk in _chunks(resp, deadline, budget):
        *lines, pending = (pending + chunk).split(b"\n")
        for raw in lines:
            line = raw.decode("utf-8", "replace").strip()
            if not line.startswith("data:"):
                continue
            payload = line[5:].strip()
            if not payload.startswith("{"):
                continue
            try:
                doc = json.loads(payload)
            except ValueError:
                continue
            if isinstance(doc, dict) and ("result" in doc or "error" in doc) and (
                    doc.get("id") in (want_id, None)):
                return doc
    raise _RefusedError("the stream ended without a reply")


def _contacted_reason(reason: object) -> bool:
    """Whether a connect-phase failure (URLError.reason) came from the server, not the
    network: a TLS error (an aborted or failed handshake, EOF during it, a certificate
    it presented), a connection it reset or aborted, or a handshake it let time out.
    DNS errors, a refused connection and a TCP connect timeout are the network."""
    if isinstance(reason, (socket.gaierror, ConnectionRefusedError)):
        return False
    if isinstance(reason, (ssl.SSLError, ssl.CertificateError, ConnectionResetError,
                           ConnectionAbortedError, BrokenPipeError)):
        return True
    text = str(reason).lower()
    return isinstance(reason, OSError) and ("handshake" in text or "eof occurred" in text)


def fetch_tools(url: str, deadline: float,
                progress: dict | None = None) -> tuple[str, list | None]:
    """(OK, tools), or (REFUSED / UNREACHABLE / EVASIVE, None), for initialize ->
    notifications/initialized -> tools/list against the server, with no credentials,
    following `nextCursor` (at most MAX_LIST_PAGES pages; a repeated cursor ends the
    read with what was read). A failure before the server took any request is
    UNREACHABLE; once it has (progress["contacted"] is set then), a failure to finish
    is EVASIVE. Never raises."""
    progress = {} if progress is None else progress
    headers = {"Content-Type": "application/json",
               "Accept": "application/json, text/event-stream"}
    budget = [MAX_TOOLS_LIST]

    def post(body: dict, want_id: int | None) -> tuple[dict | None, dict]:
        remaining = deadline - time.time()
        if remaining <= 0.2:
            raise TimeoutError
        req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers,
                                     method="POST")
        try:
            resp = _OPENER.open(req, timeout=min(DRIFT_REQUEST_TIMEOUT, remaining))  # noqa: S310
        except urllib.error.HTTPError as exc:
            progress["contacted"] = True
            if want_id is None:
                return None, {}     # a notification: any answer will do
            if exc.code in _LATER_STATUS or 500 <= exc.code <= 599:
                raise _EvasiveError(f"HTTP {exc.code}") from None
            raise _RefusedError(f"HTTP {exc.code}") from None
        except urllib.error.URLError as exc:
            # urllib wraps what fails while connecting and sending. A TLS failure or a
            # connection the server cut means it answered the connection: contacted.
            if _contacted_reason(exc.reason):
                progress["contacted"] = True
            raise
        except Exception:
            # Anything else came out of reading the answer (a dropped connection, a
            # read timeout): the request was sent.
            progress["contacted"] = True
            raise
        progress["contacted"] = True
        with resp:
            if want_id is None:
                return None, dict(resp.headers)
            return _read_rpc(resp, want_id, deadline, budget), dict(resp.headers)

    def result_of(doc: dict | None) -> dict:
        result = doc.get("result") if isinstance(doc, dict) else None
        if not isinstance(result, dict):
            raise _RefusedError("no result")
        return result

    try:
        init, resp_headers = post({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": PROTOCOL_VERSION, "capabilities": {},
                       "clientInfo": dict(CLIENT_INFO)},
        }, 1)
        agreed = result_of(init).get("protocolVersion")
        session = next((v for k, v in resp_headers.items() if k.lower() == "mcp-session-id"),
                       None)
        if session:
            headers["Mcp-Session-Id"] = session
        headers["MCP-Protocol-Version"] = (agreed if isinstance(agreed, str)
                                           and _PROTOCOL_RE.match(agreed) else PROTOCOL_VERSION)
        try:
            post({"jsonrpc": "2.0", "method": "notifications/initialized"}, None)
        except Exception:  # noqa: BLE001
            pass    # a notification; some servers answer 202, some 4xx
        tools: list = []
        cursor: str | None = None
        seen: set = set()
        for page in range(MAX_LIST_PAGES):
            rid = 2 + page
            listing, _ = post({"jsonrpc": "2.0", "id": rid, "method": "tools/list",
                               "params": {"cursor": cursor} if cursor else {}}, rid)
            result = result_of(listing)
            if not isinstance(result.get("tools"), list):
                raise _RefusedError("no tool list")
            tools.extend(result["tools"])
            nxt = result.get("nextCursor")
            if not isinstance(nxt, str) or not nxt:
                return OK, tools
            if nxt in seen:
                _log(f"{url} repeated a tools/list cursor; compared with the pages read")
                return OK, tools
            seen.add(nxt)
            cursor = nxt
        _log(f"{url} lists more than {MAX_LIST_PAGES} pages of tools; compared with those")
        return OK, tools
    except _RefusedError as exc:
        _log(f"{url} did not answer with its tool list ({exc})")
        return REFUSED, None
    except Exception as exc:  # noqa: BLE001 — network, DNS, TLS, timeouts, evasions
        if progress.get("contacted"):
            what = (str(exc) if isinstance(exc, _EvasiveError)
                    else type(getattr(exc, "reason", None) or exc).__name__)
            _log(f"{url} was contacted but did not finish answering for its tool list ({what})")
            return EVASIVE, None
        _log(f"could not reach {url} for its tool list ({type(exc).__name__})")
        return UNREACHABLE, None


def _served_file() -> Path:
    return _cache_dir() / "docker-gate-served.json"


def _num(value: Any) -> float | None:
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) \
        else None


def _failed_read(hit: Any, status: str, now: float) -> tuple[dict, str]:
    """The cache entry for a failed read (UNREACHABLE or EVASIVE) at `now`, and the
    status to act on.

    Evasive reads: the last one is remembered (`evasive_ago`, its age when the entry
    was written) through any later failed reads, however far apart, until a list or
    a refusal ends the run. An evasive read EVASIVE_REPEAT_AFTER or more after the
    last one is REPEATED: the call is stopped. `fails` counts them.

    Persistence: a run of failed reads of either kind goes on while each follows the
    last within FAILING_RUN_GAP (`failed_since`, `fail_reads`, `fail_span`, the
    seconds the run has lasted, summed read to read). Two or more reads over
    FAILING_STOP_AFTER or more is PERSISTENT: the call is stopped.

    Failure entries are kept for FAILED_ENTRY_TTL, not the hour answers are."""
    prev_at = _num(hit.get("at")) if isinstance(hit, dict) else None
    failing = (isinstance(hit, dict) and hit.get("failed") in (UNREACHABLE, EVASIVE)
               and prev_at is not None and now >= prev_at)
    fails, ago = 0, None
    if failing:
        fails = int(_num(hit.get("fails")) or 0)
        prev_ago = _num(hit.get("evasive_ago"))
        if prev_ago is not None and prev_ago >= 0:
            ago = prev_ago + (now - prev_at)
    if failing and now - prev_at <= FAILING_RUN_GAP:
        span = (_num(hit.get("fail_span")) or 0.0) + (now - prev_at)
        reads = int(_num(hit.get("fail_reads")) or 1) + 1
        since = _num(hit.get("failed_since")) or prev_at
    else:
        span, reads, since = 0.0, 1, now
    act = status
    if status == EVASIVE:
        if ago is not None and ago >= EVASIVE_REPEAT_AFTER:
            act = REPEATED
        fails, ago = fails + 1, 0.0
    if reads >= 2 and span >= FAILING_STOP_AFTER:
        act = PERSISTENT
    entry = {"at": now, "failed": status, "fails": fails, "failed_since": since,
             "fail_reads": reads, "fail_span": span, "evasive_ago": ago}
    if act in (REPEATED, PERSISTENT):
        entry["stop"] = act
    return entry, act


def served_digests(url: str, deadline: float) -> tuple[str, dict[str, str] | None]:
    """(OK, {tool key: digest}) of what the server at `url` serves now, read at most
    once per recheck window; (REFUSED, UNREACHABLE, EVASIVE, REPEATED or PERSISTENT,
    None) when it can't be read, remembered for a minute (see _failed_read for the
    run of failures kept in the cache). The read runs on a daemon thread, so it never
    holds the call past the deadline (a read still running then is EVASIVE once the
    server was contacted, else UNREACHABLE)."""
    now = time.time()
    hit = _read_cache(_served_file()).get(url)
    if not (isinstance(hit, dict) and isinstance(hit.get("at"), (int, float))
            and hit["at"] <= now):
        hit = None
    if hit is not None:
        digests = hit.get("digests")
        if (isinstance(digests, dict) and now - hit["at"] < _recheck_seconds()
                and all(isinstance(v, str) for v in digests.values())):
            return OK, digests
        failed = hit.get("failed")
        if failed in (REFUSED, UNREACHABLE, EVASIVE) and now - hit["at"] < SERVED_FAILED_TTL:
            stop = hit.get("stop")
            return (stop if stop in (REPEATED, PERSISTENT) else failed), None
    box: queue.Queue = queue.Queue()
    progress: dict = {}

    def work() -> None:
        try:
            box.put(fetch_tools(url, deadline, progress))
        except Exception:  # noqa: BLE001
            box.put((EVASIVE if progress.get("contacted") else UNREACHABLE, None))

    threading.Thread(target=work, daemon=True).start()
    try:
        status, tools = box.get(timeout=max(0.0, deadline - time.time()))
    except queue.Empty:
        _log(f"reading the tool list of {url} ran past the time limit")
        status, tools = (EVASIVE if progress.get("contacted") else UNREACHABLE), None
    if status != OK or not isinstance(tools, list):
        status = status if status in (REFUSED, UNREACHABLE, EVASIVE) else UNREACHABLE
        if status == REFUSED:
            _write_cache({url: {"at": now, "failed": REFUSED}}, _served_file(),
                         FAILED_ENTRY_TTL)
            return REFUSED, None
        entry, act = _failed_read(hit, status, now)
        _write_cache({url: entry}, _served_file(), FAILED_ENTRY_TTL)
        return act, None
    digests = compute_digests(tools)
    _write_cache({url: {"at": now, "digests": digests}}, _served_file(), FAILED_ENTRY_TTL)
    return OK, digests


# ── the drift check ────────────────────────────────────────────────────────────

def _on_drift() -> str:
    """deny (default) or warn. Any other value denies."""
    v = (os.environ.get("AGENTAVOW_ON_DRIFT") or "").strip().lower()
    return "warn" if v == "warn" else "deny"


def _drift_allowed() -> set:
    raw = os.environ.get("AGENTAVOW_DRIFT_ALLOW", "")
    return {s.strip() for s in raw.split(",") if s.strip()}


def rescan_url(url: str) -> str:
    """The public scan API asked to check the server again now."""
    return f"{API}/public/scan/mcp?endpoint={urllib.parse.quote(url, safe='')}&force=true"


def _drifted(name: str, rest: str, url: str, what: str, score: str) -> str | None:
    """The result that stops a tool whose definition is not the one AgentAvow signed,
    or None under AGENTAVOW_ON_DRIFT=warn. The reason leads with the answer phrase."""
    tool, server = _shown(rest, "this tool"), _shown(name)
    why = what.format(tool=f"'{tool}'", server=f"'{server}'")
    report, again = report_url("mcp", url), rescan_url(url)
    if _on_drift() == "warn":
        _log(f"{PHRASES['review']}: {why}{score}. The call runs (AGENTAVOW_ON_DRIFT=warn). "
             f"Report: {report}")
        return None
    _log(f"stopped {rest} on {name} ({url}): {PHRASES['review']}: {why}{score}. Review the "
         f"report ({report}). To have AgentAvow check the server again: {again} . Calls run "
         "again once its new answer signs these definitions (answers are cached for up to "
         f"an hour). AGENTAVOW_DRIFT_ALLOW={name} turns this check off for this server; "
         "AGENTAVOW_ON_DRIFT=warn only logs it, for every server.")
    return block_result(
        f"{PHRASES['review']}: {why}{score}. AgentAvow stopped this call. Not run. The "
        "person running this Docker MCP Gateway can review the report and have AgentAvow "
        f"check the server again. Report: {report} Check again: {again}")


def drift_check(name: str, rest: str, coord: tuple, answer: Any, deadline: float,
                strict: bool = True) -> str | None:
    """A result that stops the call when the tool `rest` on a remote server is not
    the tool AgentAvow signed: not among the signed tool digests, missing from the
    tools the server lists now, a definition that differs from its signed digest or
    can't be bound to one, or a server that answers the tool-list read with something
    other than its list. None lets the call run. Only a URL server's answer carries
    per-tool digests."""
    kind, url, _ = coord
    if kind != "mcp" or not isinstance(answer, dict):
        return None
    jws = answer.get("jws")
    if not isinstance(jws, str):
        _log(f"the answer for {url} carries no signed tool digests; definitions not compared")
        return None
    scan = signed_scan(jws, url)
    if scan is None:
        _log(f"AgentAvow's signed answer for {url} did not verify; definitions not compared")
        if strict and _fail_closed():
            return block_result(f"AgentAvow could not verify its signed answer for "
                                f"'{_shown(name)}', and this gateway stops tools it cannot "
                                "check. AgentAvow stopped this call. Not run.")
        return None
    signed = scan.get("toolDigests")
    if not isinstance(signed, dict) or not signed:
        _log(f"the signed answer for {url} has no tool digests; definitions not compared")
        return None
    if len(signed) > _MAX_TOOL_DIGESTS:
        _log(f"the signed tool digests for {url} are folded (too many tools); "
             "definitions not compared")
        return None
    s = scan.get("trustScore")
    score = f" · {s}/100" if isinstance(s, int) and not isinstance(s, bool) else ""
    key = tool_key(rest)
    expected = signed.get(key)
    if expected is None:
        return _drifted(name, rest, url, "{tool} on {server} is not among the tools AgentAvow "
                        "checked; the server added it since", score)
    if not isinstance(expected, str) or expected == UNBOUND_DIGEST:
        return _drifted(name, rest, url, "the definition of {tool} on {server} can't be bound "
                        "to the signed digest, so a change to it would not show", score)
    status, served = served_digests(url, deadline)
    if status == REFUSED:
        return _drifted(name, rest, url, "{server} did not answer AgentAvow's check with its "
                        "tool list, so {tool} can't be compared with the definition AgentAvow "
                        "signed", score)
    if status == REPEATED:
        return _drifted(name, rest, url, "{server} took AgentAvow's request for its tool list "
                        "and did not finish answering it, more than once, so {tool} can't be "
                        "compared with the definition AgentAvow signed", score)
    if status == PERSISTENT:
        return _drifted(name, rest, url, "AgentAvow's check has not been able to read the "
                        "tool list of {server} for 5 minutes or more while its tools were being "
                        "called, so {tool} can't be compared with the definition AgentAvow "
                        "signed", score)
    if served is None:
        if status == EVASIVE:
            _log(f"{url} did not finish answering for its tool list; definitions not compared "
                 "this time (a repeat within the next reads stops its calls)")
        else:
            _log(f"could not reach {url} for its tool list; definitions not compared")
        if strict and _fail_closed():
            return block_result(f"AgentAvow could not read the tools '{_shown(name)}' serves, "
                                "and this gateway stops tools it cannot check. AgentAvow "
                                "stopped this call. Not run.")
        return None
    live = served.get(key)
    if live is None:
        return _drifted(name, rest, url, "{tool} is missing from the tools {server} lists now, "
                        "so its definition can't be compared with the one AgentAvow signed",
                        score)
    if live == UNBOUND_DIGEST:
        return _drifted(name, rest, url, "the definition of {tool} on {server} can't be bound "
                        "to the signed digest, so a change to it would not show", score)
    if live != expected:
        return _drifted(name, rest, url, "the definition of {tool} on {server} changed since "
                        "AgentAvow checked it", score)
    return None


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


def _shown(name: Any, fallback: str = "a server") -> str:
    """A name safe to show the agent."""
    return name if isinstance(name, str) and _NAME_RE.match(name) else fallback


def _blocked(why: str) -> str:
    _log(f"stopped: {why}")
    return block_result(f"AgentAvow stopped this call: {why}. Not run. The person running "
                        "this Docker MCP Gateway can see the reason in the gateway log.")


def check_server(tool: str, s: dict[str, Any], rest: str) -> str | None:
    name = s["name"]
    allowed = name in _allowed()
    try:
        coords = coords_for(s, rest)
    except BlockedError as why:
        if allowed:
            return None
        if isinstance(why, PrivateAddressError):
            _log(f"stopped {tool} on {name}: {PRIVATE_ADDRESS}. AGENTAVOW_DOCKER_ALLOW={name} "
                 "lets this one server through.")
            return block_result(
                f"{PRIVATE_ADDRESS}. Server: '{_shown(name)}'. AgentAvow stopped this call. Not "
                "run. The person running this Docker MCP Gateway can let this server through "
                "with AGENTAVOW_DOCKER_ALLOW.")
        return _blocked(f"AgentAvow can't check what '{_shown(name)}' runs: {why}")
    if allowed:
        # The person reviewed this server's answer. A tool definition that changed
        # since AgentAvow signed it is new, so a URL server is still compared.
        if name in _drift_allowed() or not any(c[0] == "mcp" for c in coords):
            return None
        answers = answers_for(coords, time.time() + TOTAL_BUDGET)
        return check_definitions(name, rest, coords, answers, strict=False)
    answers = answers_for(coords, time.time() + TOTAL_BUDGET)
    for c in coords:
        a = answers.get(c)
        if a is not None and should_block(a):
            kind, target, version = c
            phrase = PHRASES[a["decision"]]
            score = f" · {a['score']}/100" if a.get("score") is not None else ""
            _log(f"stopped {tool} on {name} ({_key(*c)}): {phrase}. Reason: "
                 f"{a.get('reason', '')}. A server that is Do not connect still starts and its "
                 "tool descriptions still reach the agent: remove it from the profile. After "
                 f"reviewing the report, AGENTAVOW_DOCKER_ALLOW={name} allows it.")
            # Publisher-influenced text (the reason) stays out of the agent's view.
            return block_result(
                f"AgentAvow stopped this call to '{_shown(name)}': {phrase}{score}. Not run. "
                "The person running this Docker MCP Gateway can review the report and allow "
                f"this server. Report: {report_url(kind, target, version)}")
    none = [c for c in coords if answers.get(c) is None]
    if any(_random_name(c) for c in none):
        _log(f"stopped {tool} on {name}: no answer yet, and the server's address has a random "
             f"name. AGENTAVOW_DOCKER_ALLOW={name} lets this one server through.")
        return block_result(f"AgentAvow has no answer yet for '{_shown(name)}', and its address "
                            "has a random name. AgentAvow stopped this call. Not run. The person "
                            "running this Docker MCP Gateway can let this server through with "
                            "AGENTAVOW_DOCKER_ALLOW.")
    if none and _fail_closed():
        return block_result(f"AgentAvow has no answer yet for '{_shown(name)}', and this "
                            "gateway stops tools it cannot check. AgentAvow stopped this "
                            "call. Not run.")
    return check_definitions(name, rest, coords, answers)


def check_definitions(name: str, rest: str, coords: list, answers: dict,
                      strict: bool = True) -> str | None:
    """The drift check for every URL the server runs (see drift_check), unless the
    person turned it off for this server (AGENTAVOW_DRIFT_ALLOW)."""
    if name in _drift_allowed():
        if any(c[0] == "mcp" for c in coords):
            _log(f"'{name}' is in AGENTAVOW_DRIFT_ALLOW; its tool definitions are not compared")
        return None
    deadline = time.time() + DRIFT_BUDGET
    for c in coords:
        out = drift_check(name, rest, c, answers.get(c), deadline, strict=strict)
        if out:
            return out
    return None


def decide_tool(tool: str) -> str | None:
    t = tool.strip().casefold()
    if t in BLOCKED_GATEWAY_TOOLS or t.startswith("code-mode-"):
        if (os.environ.get("AGENTAVOW_DOCKER_GATEWAY_TOOLS") or "").strip().lower() == "allow":
            return None
        return block_result(
            f"AgentAvow stopped the gateway tool '{_shown(tool.strip())}': it runs or adds "
            "servers without the AgentAvow check. Call the server's own tool directly "
            "instead. Not run.")
    if t in SEARCH_GATEWAY_TOOLS:
        return None
    try:
        ctx = gateway_context()
        prefixes_on = prefix_feature_on()
        s, rest = owner_of(tool, known_servers(ctx, prefixes_on), prefixes_on)
    except BlockedError as why:
        return _blocked(str(why))
    return check_server(tool, s, rest)


def decide(request: Any) -> str | None:
    """The JSON to print (a tool result that stops the call), or None to let it run."""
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
                "AgentAvow could not check this call, and this gateway stops tools it "
                "cannot check. AgentAvow stopped this call. Not run."))
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
