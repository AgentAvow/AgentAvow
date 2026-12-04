#!/usr/bin/env python3
"""AgentAvow check for the Docker MCP Gateway: a `before` tool-call interceptor.

The Docker MCP Gateway (`docker mcp gateway run`) can run an interceptor before
every `tools/call`. This script is one. The gateway hands it the tool-call request
as JSON on stdin. The script works out which servers could own the tool, looks up
their AgentAvow answers, and either lets the call through (prints nothing) or blocks
it (prints an MCP tool result with `isError: true`, which the gateway returns to the
agent instead of running the tool).

    docker mcp gateway run \\
      --interceptor 'before:exec:python3 /path/to/agentavow_docker_gate.py'

Where the servers come from:
  • Profile mode (the gateway's default since profiles): the servers of the profile
    the gateway runs, read from ~/.docker/mcp/mcp-toolkit.db, read-only. Only the
    profile's server list is read, never its secrets. The profile is the gateway's
    `--profile`, found on the gateway's command line; without one it is `default`, as
    in the gateway.
  • Catalog mode (the gateway was started with --servers, --catalog or another
    legacy flag): the catalog YAML files in ~/.docker/mcp/catalogs, read strictly.

Which servers a call is checked against: with `tool-name-prefix` on, or for a server
with its own `prefix`, tools are named `<prefix>__<tool>`, and the call is checked
against the servers whose prefix starts the name. A server without a prefix can
expose any name, so it is checked on every call. Turn on `tool-name-prefix`
(`docker mcp feature enable tool-name-prefix`) to check each call against its own
server only.

The gateway's own tools that run or add servers past this check (`mcp-exec`,
`code-mode` and the `code-mode-*` tools it makes, `mcp-add`, `mcp-remove`,
`mcp-config-set`, `mcp-activate-profile`, `mcp-create-profile`,
`mcp-registry-import`) are blocked, and the agent is told to call the server's own
tool. `mcp-find` and `find-tools` only search, and run.

What it decides:
  • block — a server's answer is "Do not connect" (by default), or the settings
            below ask for more; a gateway tool listed above; a request or profile
            entry it cannot read exactly.
  • allow — everything else: Safe to connect, Review before you connect (unless
            AGENTAVOW_FAIL_ON=review), and no answer yet or an error (unless
            AGENTAVOW_FAIL_CLOSED=1).

The gateway fails a tool call when an interceptor crashes, so this script catches
every error and, by default, prints nothing (the call runs).

Settings (environment of the gateway process, all optional):
  AGENTAVOW_GATE=off                     turn the check off.
  AGENTAVOW_FAIL_ON=review               also block "Review before you connect".
  AGENTAVOW_DENY_BELOW=<0-100>           also block a score below this number.
  AGENTAVOW_DOCKER_ALLOW=a,b             server names you have reviewed and allow.
  AGENTAVOW_FAIL_CLOSED=1                block when no answer can be had.
  AGENTAVOW_DOCKER_PROFILE=<id>          the profile to read when the gateway's
                                         command line can't be read.
  AGENTAVOW_DOCKER_GATEWAY_TOOLS=allow   let the gateway tools above run, unchecked.
  AGENTAVOW_CACHE_DIR=<dir>              where answers are cached (default
                                         ~/.cache/agentavow); kept an hour.

What leaves your machine: one request to https://agentavow.com/api/v1/public/scan
per server image or URL per hour. Tool names, arguments and results are never sent.

Standard library only; Python 3.9 or later.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

__version__ = "0.3.0"

API = "https://agentavow.com/api/v1"
WEB = "https://agentavow.com"
CACHE_TTL = 3600.0
NO_ANSWER_TTL = 30.0    # an explicit "still checking" answer: ask again after 30 s
TIMEOUT = 8.0
TOTAL_BUDGET = 12.0     # seconds for all lookups of one call
MAX_STDIN = 4 * 1024 * 1024
PHRASES = {
    "safe": "Safe to connect",
    "review": "Review before you connect",
    "do_not_connect": "Do not connect",
}
_RANK = {"safe": 0, "review": 1, "do_not_connect": 2}
_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
_IMAGE_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]*(:[A-Za-z0-9._-]+)?$")

# The gateway's own tools (docker/mcp-gateway pkg/gateway/tool_names.go and
# dynamic_mcps.go). These run other servers' tools from inside the gateway, past every
# interceptor, or change which servers run. Blocked while the gate is on.
BLOCKED_GATEWAY_TOOLS = frozenset({
    "code-mode", "mcp-activate-profile", "mcp-add", "mcp-config-set",
    "mcp-create-profile", "mcp-exec", "mcp-registry-import", "mcp-remove",
})
SEARCH_GATEWAY_TOOLS = frozenset({"mcp-find", "find-tools"})
# Flags that put `docker mcp gateway run` in its legacy catalog mode (gateway.go).
_LEGACY_FLAGS = (
    "--servers", "--enable-all-servers", "--catalog", "--additional-catalog",
    "--registry", "--additional-registry", "--config", "--additional-config",
    "--tools-config", "--additional-tools-config", "--oci-ref", "--mcp-registry",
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


# ── the gateway's settings ─────────────────────────────────────────────────────

def _gateway_argv() -> list[str] | None:
    """The arguments after `gateway run` of the gateway process this script runs
    under, found by walking up the parent processes. None when they can't be read."""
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
                return tokens[i + 2:]
        try:
            pid = int(ppid)
        except ValueError:
            return None
    return None


def _flag(argv: list[str], name: str) -> str | None:
    for i, tok in enumerate(argv):
        if tok == name and i + 1 < len(argv):
            return argv[i + 1]
        if tok.startswith(name + "="):
            return tok[len(name) + 1:]
    return None


def gateway_mode() -> tuple[str, str]:
    """("profile", <profile id>) or ("catalog", "")."""
    env_profile = (os.environ.get("AGENTAVOW_DOCKER_PROFILE") or "").strip()
    argv = _gateway_argv()
    if argv is None:
        _note_once_a_day("argv", "could not read the gateway's command line; reading profile "
                         f"'{env_profile or 'default'}' (AGENTAVOW_DOCKER_PROFILE sets it).")
        return "profile", env_profile or "default"
    # `ps` shows the interceptor's command split at spaces; only its first token starts
    # with --interceptor, and the rest are not gateway flags.
    if any(t == f or t.startswith(f + "=") for t in argv for f in _LEGACY_FLAGS):
        return "catalog", ""
    profile = _flag(argv, "--profile")
    if profile and env_profile and profile != env_profile:
        _log(f"AGENTAVOW_DOCKER_PROFILE={env_profile} differs from the gateway's --profile "
             f"{profile}; reading {profile}.")
    return "profile", profile or env_profile or "default"


def prefix_feature_on() -> bool:
    """Whether `tool-name-prefix` is enabled in the Docker CLI config. When the config
    can't be read: off, which checks more servers per call, never fewer."""
    folder = os.environ.get("DOCKER_CONFIG") or str(Path.home() / ".docker")
    try:
        data = json.loads((Path(folder) / "config.json").read_text(encoding="utf-8"))
        return fget(fget(data, "features"), "tool-name-prefix") == "enabled"
    except Exception:  # noqa: BLE001
        return False


# ── the servers ────────────────────────────────────────────────────────────────
# A server here: {"name": str | None, "prefix": str, "coords": [(kind, target)] | None,
# "unreadable": bool}. coords None: nothing it runs can be checked.

def _image(value: Any) -> Any:
    """A Docker image to grade; None for none; False for one that can't be graded."""
    if not isinstance(value, str) or not value.strip():
        return None
    v = value.strip()
    if v.startswith("docker://"):
        v = v[len("docker://"):]
    v = v.split("@", 1)[0]
    if _IMAGE_RE.match(v) and all(p not in ("", ".", "..") for p in v.split(":", 1)[0].split("/")):
        return v
    return False


def _url(value: Any) -> Any:
    if not isinstance(value, str) or not value.strip():
        return None
    v = value.strip()
    return v if v.startswith("https://") and not re.search(r"\s", v) else False


def coords_of(images: list, urls: list) -> list[tuple[str, str]] | None:
    """What the gateway runs, as (kind, target) pairs: remote URLs and Docker images.
    None when there is nothing, or something that can't be graded."""
    coords: list[tuple[str, str]] = []
    for kind, values, check in (("mcp", urls, _url), ("docker", images, _image)):
        for value in values:
            got = check(value)
            if got is False:
                return None
            if got and (kind, got) not in coords:
                coords.append((kind, got))
    return coords or None


def server_from_profile(item: Any) -> dict[str, Any]:
    """One entry of a profile's server list (db.Server in the gateway: its type, image,
    endpoint, and the catalog snapshot `snapshot.server`, which is what the gateway runs:
    its name, prefix, image and remote URL)."""
    snapshot = fget(item, "snapshot")
    spec = fget(snapshot, "server")
    remote = fget(spec, "remote")
    name = fget(spec, "name")
    prefix = fget(spec, "prefix")
    unreadable = (not isinstance(item, dict) or _dup(item, snapshot, spec, remote)
                  or any(x is not None and not isinstance(x, dict)
                         for x in (snapshot, spec, remote))
                  or any(x is not None and not isinstance(x, str) for x in (name, prefix)))
    return {
        "name": name.strip() if isinstance(name, str) and name.strip() else None,
        "prefix": prefix.strip() if isinstance(prefix, str) else "",
        "coords": None if unreadable else coords_of(
            [fget(item, "image"), fget(spec, "image")],
            [fget(item, "endpoint"), fget(remote, "url"), fget(spec, "sseEndpoint")]),
        "unreadable": unreadable,
    }


def _db_path() -> Path:
    return Path(os.environ.get("AGENTAVOW_DOCKER_DB")
                or Path.home() / ".docker" / "mcp" / "mcp-toolkit.db")


def profile_servers(profile: str) -> tuple[list[dict[str, Any]] | None, str, bool]:
    """(servers, why, hard). servers None when they can't be read; hard when that
    should block whatever the settings. Only the `servers` column is read; the
    profile's `secrets` column is never selected."""
    path = _db_path()
    if not path.is_file():
        return None, "no Docker MCP database", False
    try:
        con = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=3)
        try:
            row = con.execute("SELECT servers FROM working_set WHERE id = ?",
                              (profile,)).fetchone()
        finally:
            con.close()
    except sqlite3.Error as exc:
        return None, f"the Docker MCP database could not be read ({type(exc).__name__})", False
    if row is None:
        return [], "", False   # the gateway runs no servers for a missing default profile
    try:
        items = strict_loads(row[0]) if isinstance(row[0], str) else None
    except (ValueError, RecursionError):
        items = None
    if not isinstance(items, list):
        return None, "profile could not be read", True
    return [server_from_profile(i) for i in items], "", False


# Catalog mode: a strict line reader for the catalog YAML layout. A file with a line it
# can't read exactly is unreadable as a whole.

_PLAIN = r"[A-Za-z0-9][A-Za-z0-9_./:@+-]*"
_VALUE_RE = re.compile(rf"^(?:({_PLAIN})|'({_PLAIN})'|\"({_PLAIN})\")$")
_KEY_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def _value(raw: str) -> str | None:
    m = _VALUE_RE.match(raw.strip())
    return next((g for g in m.groups() if g), None) if m else None


def catalog_entries(text: str) -> dict[str, dict[str, str]] | None:
    """Every entry of a catalog file (name → image, type, prefix, url), or None when
    any line under `registry:` is not in the plain layout the gateway writes."""
    entries: dict[str, dict[str, str]] = {}
    in_registry = False
    current: dict[str, str] | None = None
    in_remote = False
    skip_deeper: int | None = None
    for raw in text.splitlines():
        if not raw.strip():
            continue
        lead = raw[:len(raw) - len(raw.lstrip())]
        if "\t" in lead:
            return None
        indent = len(lead)
        if skip_deeper is not None:
            if indent > skip_deeper:
                continue
            skip_deeper = None
        line = raw.strip()
        if line.startswith("#"):
            continue
        if indent == 0:
            in_registry = line == "registry:"
            current = None
            continue
        if not in_registry or line.startswith("- ") or line == "-":
            continue
        key, colon, value = line.partition(":")
        if not colon or not _KEY_RE.match(key):
            return None
        value = value.strip()
        if value[:1] in ("|", ">"):
            skip_deeper = indent
            continue
        if value[:1] in ("&", "*", "!", "{", "["):
            return None
        if indent == 2:
            if value:
                return None
            current = entries.setdefault(key, {})
            in_remote = False
            continue
        if current is None:
            continue
        if indent == 4:
            in_remote = key == "remote"
        if (indent == 4 and key in ("image", "type", "prefix")) or \
                (indent == 6 and in_remote and key == "url"):
            got = _value(value)
            if got is None:
                return None
            current[key] = got
    return entries


def catalog_servers() -> tuple[list[dict[str, Any]] | None, str, bool]:
    folder = Path.home() / ".docker" / "mcp" / "catalogs"
    try:
        paths = sorted(folder.glob("*.yaml")) + sorted(folder.glob("*.yml"))
    except Exception:  # noqa: BLE001
        paths = []
    if not paths:
        return None, "no Docker MCP catalog files", False
    servers = []
    for path in paths:
        entries = catalog_entries(path.read_text(encoding="utf-8", errors="replace"))
        if entries is None:
            return None, "catalog file could not be read exactly", True
        for name, e in entries.items():
            servers.append({"name": name, "prefix": e.get("prefix", ""),
                            "coords": coords_of([e.get("image")], [e.get("url")]),
                            "unreadable": False})
    return servers, "", False


def candidates(tool: str, servers: list[dict[str, Any]], prefixes_on: bool) -> list[dict]:
    """The servers that could expose `tool`. The gateway names a server's tools
    `<prefix>__<tool>`: the prefix is the server's own `prefix`, else its name when
    tool-name-prefix is on, else none. A server without a prefix can expose any name.
    When no server matches, all of them count."""
    t = tool.strip().casefold()
    out = []
    for s in servers:
        eff = s["prefix"] or (s["name"] if prefixes_on and s["name"] else "")
        if s["unreadable"] or not eff or (t.startswith(eff.casefold() + "__")
                                          and len(t) > len(eff) + 2):
            out.append(s)
    return out or list(servers)


# ── the answer, cached ─────────────────────────────────────────────────────────

def grade_url(kind: str, target: str) -> str:
    if kind == "mcp":
        return f"{API}/public/scan/mcp?endpoint={urllib.parse.quote(target, safe='')}"
    return f"{API}/public/scan/package/{kind}/{urllib.parse.quote(target, safe='/@')}"


def report_url(kind: str, target: str) -> str:
    if kind == "mcp":
        return f"{WEB}/check/mcp?endpoint={urllib.parse.quote(target, safe='')}"
    return f"{WEB}/check/pkg/{kind}/{target}"


def _cache_file() -> Path:
    return _cache_dir() / "docker-gate-answers.json"


def _read_cache() -> dict[str, Any]:
    try:
        data = json.loads(_cache_file().read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:  # noqa: BLE001
        return {}


def _write_cache(cache: dict[str, Any]) -> None:
    try:
        folder = _cache_dir()
        folder.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=str(folder), prefix=".docker-gate-")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(cache, fh)
        os.replace(tmp, _cache_file())
    except Exception:  # noqa: BLE001
        pass


def fetch_answer(kind: str, target: str) -> dict[str, Any] | None:
    """{"decision", "reason", "score"} from the public scan API, or None for an
    explicit "no answer yet". Network errors and timeouts raise."""
    req = urllib.request.Request(grade_url(kind, target), headers={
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


def answer_for(kind: str, target: str, deadline: float | None = None) -> dict[str, Any] | None:
    """The cached or fetched answer; None when there is none. Only an explicit "no
    answer yet" is remembered (for NO_ANSWER_TTL); an error or timeout is not, so the
    next call asks again."""
    key = f"{kind}:{target}"
    hit = _read_cache().get(key)
    now = time.time()
    if isinstance(hit, dict) and isinstance(hit.get("at"), (int, float)) and hit["at"] <= now:
        ans = hit.get("answer")
        if ans is None and now - hit["at"] < NO_ANSWER_TTL:
            return None
        if _valid_answer(ans) and now - hit["at"] < CACHE_TTL:
            return ans
    if deadline is not None and time.time() >= deadline:
        return None
    answer = fetch_answer(kind, target)   # errors raise here, and nothing is cached
    if not _valid_answer(answer):
        answer = None
    cache = {k: v for k, v in _read_cache().items()
             if isinstance(v, dict) and isinstance(v.get("at"), (int, float))
             and 0 <= now - v["at"] < CACHE_TTL}
    cache[key] = {"at": now, "answer": answer}
    _write_cache(cache)
    return answer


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


def _cannot_check(what: str) -> str | None:
    if _fail_closed():
        return block_result(f"AgentAvow could not check {what}, and this gateway blocks "
                            "tools it cannot check. Not run.")
    return None


def check_servers(label: str, servers: list[dict[str, Any]], deadline: float) -> str | None:
    """Block (the result JSON) when any of `servers` would be blocked; None to run."""
    allowed = _allowed()
    for s in servers:
        if s["unreadable"]:
            return block_result(
                "AgentAvow could not read a server entry in this gateway's profile exactly, "
                "so it blocks the calls that entry could answer. Not run.")
    for s in servers:
        if s["name"] and s["name"] in allowed:
            continue
        if not s["coords"]:
            out = _cannot_check(f"'{_shown(s['name'])}' (nothing it runs can be checked)")
            if out:
                return out
            continue
        for kind, target in s["coords"]:
            try:
                answer = answer_for(kind, target, deadline)
            except Exception as exc:  # noqa: BLE001 — network, timeout, bad JSON
                _log(f"no answer for {s['name']} {kind}:{target} ({type(exc).__name__})")
                answer = None
            if answer is None:
                out = _cannot_check(f"'{_shown(s['name'])}' (no answer yet)")
                if out:
                    return out
                continue
            if not should_block(answer):
                continue
            phrase = PHRASES[answer["decision"]]
            score = f" · {answer['score']}/100" if answer.get("score") is not None else ""
            _log(f"blocked {label} on {s['name']} ({kind}:{target}): {phrase}. "
                 f"Reason: {answer.get('reason', '')}. After reviewing the report, the person "
                 f"running this gateway can allow it with AGENTAVOW_DOCKER_ALLOW={s['name']}")
            # Publisher-influenced text (the reason, the target) stays out of the
            # agent's view; it gets the answer, the score and the report link.
            return block_result(
                f"AgentAvow blocked this call to '{_shown(s['name'])}': {phrase}{score}. "
                "Not run. The person running this Docker MCP Gateway can review the report "
                f"and allow this server. Report: {report_url(kind, target)}")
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
    mode, profile = gateway_mode()
    if mode == "profile":
        servers, why, hard = profile_servers(profile)
        prefixes_on = prefix_feature_on()
    else:
        if not prefix_feature_on():
            _note_once_a_day("prefix", "in catalog mode, calls are checked only with "
                             "tool-name-prefix on: `docker mcp feature enable tool-name-prefix`.")
            return _cannot_check(f"the server of '{_shown(tool)}' (tool-name-prefix is off)")
        servers, why, hard = catalog_servers()
        prefixes_on = True
    if servers is None:
        if hard:
            return block_result(f"AgentAvow blocked this call: the gateway's {why}. Not run.")
        return _cannot_check(f"the server of '{_shown(tool)}' ({why})")
    if not servers:
        return _cannot_check(f"the server of '{_shown(tool)}' (no servers in profile "
                             f"'{_shown(profile)}')")
    return check_servers(tool, candidates(tool, servers, prefixes_on),
                         time.time() + TOTAL_BUDGET)


def decide(request: Any) -> str | None:
    """The JSON to print (a blocking tool result), or None to let the call run."""
    if (os.environ.get("AGENTAVOW_GATE") or "").strip().lower() in ("off", "0", "false", "no"):
        return None
    params = fget(request, "params")
    if _dup(request, params):
        return block_result("AgentAvow blocked this call: its request repeats a field. Not run.")
    name = fget(params, "name")
    if not isinstance(name, str) or not name.strip():
        return block_result("AgentAvow blocked this call: it could not read the tool name. "
                            "Not run.")
    return decide_tool(name)


# The tool name as the gateway writes the request: `"Params":{`, an optional flat
# `_meta` object, then `"name":"…"`. Only the gateway writes what comes before
# `"Params"`. Used only when the request will not parse (huge or deeply nested
# arguments); the arguments themselves are never needed.
_NAME_FALLBACK_RE = re.compile(
    r'"[Pp]arams"\s*:\s*\{\s*(?:"_meta"\s*:\s*\{[^{}]{0,4096}\}\s*,\s*)?'
    r'"name"\s*:\s*"([^"\\]{1,256})"')


def main() -> int:
    try:
        raw = sys.stdin.buffer.read(MAX_STDIN + 1)
        request: Any = None
        if len(raw) <= MAX_STDIN:
            try:
                request = strict_loads(raw.decode("utf-8"))
            except (ValueError, RecursionError, UnicodeDecodeError):
                request = None
        if not isinstance(request, dict):
            m = _NAME_FALLBACK_RE.search(raw[:65536].decode("utf-8", "replace"))
            request = {"params": {"name": m.group(1)}} if m else {}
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
