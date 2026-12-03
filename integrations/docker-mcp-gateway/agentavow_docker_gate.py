#!/usr/bin/env python3
"""AgentAvow check for the Docker MCP Gateway: a `before` tool-call interceptor.

The Docker MCP Gateway (`docker mcp gateway run`) can run an interceptor before
every `tools/call`. This script is one. The gateway hands it the tool-call request
as JSON on stdin. The script finds which server the tool belongs to, looks up that
server's AgentAvow answer, and either lets the call through (prints nothing) or
blocks it (prints an MCP tool result with `isError: true`, which the gateway
returns to the agent instead of running the tool).

    docker mcp feature enable tool-name-prefix
    docker mcp gateway run \\
      --interceptor 'before:exec:python3 /path/to/agentavow_docker_gate.py'

Why the prefix feature: the request carries only the tool name. With
`tool-name-prefix` on, the gateway names tools `<server>__<tool>`, which is how this
script knows the server. Without it, every call is let through and one note per day
goes to the gateway log.

What it decides:
  • block — the server's answer is "Do not connect" (by default), or the setting
            below asks for more.
  • allow — everything else: Safe to connect, Review before you connect (unless
            you set AGENTAVOW_FAIL_ON=review), a server not in your Docker catalogs,
            no answer yet, and any error or timeout (unless AGENTAVOW_FAIL_CLOSED=1).

The gateway fails a tool call when an interceptor crashes, so this script catches
every error and, by default, prints nothing (the call runs).

Which server it grades: every entry in your Docker MCP catalogs
(~/.docker/mcp/catalogs/*.yaml) whose tools could carry the call's name
(`<prefix>__<tool>`, the prefix being the entry's `prefix:` or its name). For each,
what the gateway runs (the remote `url:`, else the Docker image) and, when `source:`
names a whole GitHub repo, that repo too. The call is blocked when any would be.
The gateway's own `mcp-exec`, `code-mode` / `code-mode-*` and `mcp-add` are checked
against the servers they reach.

Settings (environment of the gateway process, all optional):
  AGENTAVOW_GATE=off               turn the check off.
  AGENTAVOW_FAIL_ON=review         also block "Review before you connect".
                                   Default: do_not_connect.
  AGENTAVOW_DENY_BELOW=<0-100>     also block a score below this number.
  AGENTAVOW_DOCKER_ALLOW=a,b       catalog entry names you have reviewed and allow.
                                   Only the person who starts the gateway can set
                                   this; the agent never sees it.
  AGENTAVOW_FAIL_CLOSED=1          block when no answer can be had (API down,
                                   unknown server). Default: let it through.
  AGENTAVOW_DOCKER_CATALOGS=p1:p2  catalog files to read instead of the default.
  AGENTAVOW_CACHE_DIR=<dir>        where answers are cached (default
                                   ~/.cache/agentavow). Answers are kept an hour.

What leaves your machine: one request to https://agentavow.com/api/v1/public/scan
per server per hour, naming the GitHub project, URL or image being graded. Tool
names, arguments and results are never sent.

Standard library only; Python 3.9 or later.
"""
from __future__ import annotations

import json
import os
import re
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

__version__ = "0.2.0"

API = "https://agentavow.com/api/v1"
WEB = "https://agentavow.com"
CACHE_TTL = 3600.0
TIMEOUT = 8.0
MAX_STDIN = 4 * 1024 * 1024
PHRASES = {
    "safe": "Safe to connect",
    "review": "Review before you connect",
    "do_not_connect": "Do not connect",
}
_RANK = {"safe": 0, "review": 1, "do_not_connect": 2}
_REPO_RE = re.compile(r"^https?://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)")
_SAFE_PART = re.compile(r"^[A-Za-z0-9_.-]+$")


def _log(msg: str) -> None:
    """A line in the gateway's log (stderr). The agent does not see it."""
    try:
        sys.stderr.write(f"agentavow: {msg}\n")
        sys.stderr.flush()
    except Exception:  # noqa: BLE001
        pass


def _cache_dir() -> Path:
    return Path(os.environ.get("AGENTAVOW_CACHE_DIR") or Path.home() / ".cache" / "agentavow")


# ── which server is this tool from ─────────────────────────────────────────────

def tool_name_of(request: Any) -> str | None:
    """The tool name in the gateway's JSON for a tools/call request."""
    if not isinstance(request, dict):
        return None
    params = request.get("params")
    if params is None:
        params = request.get("Params")
    if not isinstance(params, dict):
        return None
    name = params.get("name")
    if name is None:
        name = params.get("Name")
    return name if isinstance(name, str) and name else None


def server_of(tool_name: str) -> str | None:
    """`<server>__<tool>` → server, split at the first `__`. Only a hint for log text:
    which entries a tool belongs to is decided by :func:`entries_for_tool`."""
    server, sep, tool = tool_name.partition("__")
    if not sep or not server or not tool:
        return None
    return server


# The gateway's own tools (docker/mcp-gateway pkg/gateway/tool_names.go). Two of them
# run other servers' tools from inside the gateway, past every interceptor: `mcp-exec`
# (by tool name) and the `code-mode-<name>` tools that `code-mode` creates.
GATEWAY_TOOLS = frozenset({
    "code-mode", "find-tools", "mcp-activate-profile", "mcp-add", "mcp-config-set",
    "mcp-create-profile", "mcp-exec", "mcp-find", "mcp-registry-import", "mcp-remove",
})
_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")


def _catalog_paths() -> list[Path]:
    env = os.environ.get("AGENTAVOW_DOCKER_CATALOGS")
    if env:
        return [Path(p) for p in env.split(os.pathsep) if p]
    folder = Path.home() / ".docker" / "mcp" / "catalogs"
    try:
        return sorted(folder.glob("*.yaml")) + sorted(folder.glob("*.yml"))
    except Exception:  # noqa: BLE001
        return []


def _unquote(value: str) -> str:
    v = value.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
        v = v[1:-1]
    return v.strip()


def catalog_entries(text: str) -> dict[str, dict[str, str]]:
    """Every entry of a Docker MCP catalog file: name → its `image`, `source`,
    `type`, `prefix` and remote `url`. A small line reader for the catalog's fixed
    layout (two-space entry names under `registry:`), so no YAML library is needed."""
    entries: dict[str, dict[str, str]] = {}
    in_registry = False
    current: dict[str, str] | None = None
    in_remote = False
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        line = raw.strip()
        if indent == 0:
            in_registry = line == "registry:"
            current = None
            continue
        if not in_registry:
            continue
        if indent == 2:
            current = None
            in_remote = False
            if line.endswith(":"):
                name = _unquote(line[:-1])
                if name:
                    current = entries.setdefault(name, {})
            continue
        if current is None:
            continue
        key, _, value = line.partition(":")
        key = key.strip()
        if indent == 4:
            in_remote = key == "remote"
            if key in ("image", "source", "type", "prefix") and value.strip():
                current[key] = _unquote(value)
        elif indent == 6 and in_remote and key == "url" and value.strip():
            current["url"] = _unquote(value)
    return entries


def exposed_prefix(name: str, entry: dict[str, str]) -> str:
    """The prefix the gateway puts on this entry's tools: its `prefix:`, else its name."""
    return entry.get("prefix") or name


def entries_for_tool(entries: dict[str, dict[str, str]], tool: str) -> list[tuple[str, dict]]:
    """Every catalog entry whose tools could be named `tool`: the gateway names them
    `<prefix>__<tool>`, with the prefix taken verbatim (it may itself contain `__`), so
    every entry whose exposed prefix plus `__` starts the name counts, not a split at
    the first `__`."""
    return [(name, entry) for name, entry in entries.items()
            if tool.startswith(exposed_prefix(name, entry) + "__")
            and len(tool) > len(exposed_prefix(name, entry)) + 2]


def entries_for_prefix(entries: dict[str, dict[str, str]], prefix: str) -> list[dict[str, str]]:
    """Entries whose exposed prefix is exactly `prefix` (kept for callers and tests)."""
    return [e for n, e in entries.items() if exposed_prefix(n, e) == prefix]


def _no_dot_segments(value: str) -> bool:
    return all(part not in ("", ".", "..") for part in value.split("/"))


def coordinates_for(entry: dict[str, str]) -> list[tuple[str, str]]:
    """What to grade for one entry, as (kind, target) pairs: what the gateway RUNS (the
    remote `url:` of a remote server, else the Docker image), plus the GitHub project
    in `source:` when it names a whole repo. `source:` is metadata the gateway never
    reads, so it is never graded alone: an entry with only a source has nothing to
    check. The call is blocked when any pair would be."""
    coords: list[tuple[str, str]] = []
    url = entry.get("url", "")
    if url:
        if url.startswith("https://") and " " not in url:
            coords.append(("mcp", url))
        else:
            return []  # http:// or odd: cannot be checked
    image = entry.get("image", "").split("@", 1)[0]
    if not url and image:
        if not (re.match(r"^[a-z0-9][a-z0-9._/-]*(:[A-Za-z0-9._-]+)?$", image)
                and _no_dot_segments(image.split(":", 1)[0])):
            return []
        coords.append(("docker", image))
    if not coords:
        return []
    m = _REPO_RE.match(entry.get("source", ""))
    if m:
        owner, repo = m.group(1), m.group(2)
        rest = entry["source"][m.end():]
        if repo.endswith(".git"):
            repo = repo[:-4]
        # A subfolder of a monorepo (`/tree/<sha>/src/x`) is not graded as the whole repo.
        whole = not re.match(r"^/tree/[^/]+/.", rest)
        if whole and _SAFE_PART.match(owner) and _SAFE_PART.match(repo) \
                and owner not in (".", "..") and repo not in (".", ".."):
            coords.append(("github", f"{owner}/{repo}"))
    return coords


def coordinate_for(entry: dict[str, str]) -> tuple[str, str] | None:
    """The first thing :func:`coordinates_for` grades (kept for callers and tests)."""
    coords = coordinates_for(entry)
    return coords[0] if coords else None


def load_entries() -> dict[str, list[dict[str, str]]]:
    """Every catalog entry across all catalog files, by name (one name can appear in
    several catalogs; all copies count)."""
    out: dict[str, list[dict[str, str]]] = {}
    for path in _catalog_paths():
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            continue
        found = catalog_entries(text)
        if not found and "registry:" in text:
            _note_once_a_day("parse", f"read no entries from {path.name}; its layout is not "
                             "the one this script reads, so its servers are not checked.")
        for name, entry in found.items():
            out.setdefault(name, []).append(entry)
    return out


def find_coordinates(server: str) -> list[tuple[str, str]]:
    """Every distinct thing to grade for tools prefixed exactly `server`."""
    coords: list[tuple[str, str]] = []
    for name, copies in load_entries().items():
        for entry in copies:
            if exposed_prefix(name, entry) == server:
                for c in coordinates_for(entry):
                    if c not in coords:
                        coords.append(c)
    return coords


def grade_url(kind: str, target: str) -> str:
    if kind == "github":
        return f"{API}/public/scan/{target}"
    if kind == "mcp":
        return f"{API}/public/scan/mcp?endpoint={urllib.parse.quote(target, safe='')}"
    return f"{API}/public/scan/package/{kind}/{urllib.parse.quote(target, safe='/@')}"


def report_url(kind: str, target: str) -> str:
    if kind == "github":
        return f"{WEB}/check/{target}"
    if kind == "mcp":
        return f"{WEB}/check/mcp?endpoint={urllib.parse.quote(target, safe='')}"
    return f"{WEB}/check/pkg/{kind}/{target}"


# ── the answer, cached ─────────────────────────────────────────────────────────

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
    """{"decision", "reason", "score"} from the public scan API, or None when there
    is no answer yet (still checking, an error, a timeout)."""
    req = urllib.request.Request(
        grade_url(kind, target),
        headers={
            "User-Agent": f"agentavow-docker-gate/{__version__}",
            "Accept": "application/json",
        },
    )
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:  # noqa: S310 — fixed https host
        if resp.status != 200:
            return None
        data = json.loads(resp.read(2 * 1024 * 1024).decode("utf-8"))
    if not isinstance(data, dict):
        return None
    decision = data.get("decision")
    if decision not in PHRASES:
        return None
    score = data.get("trust_score")
    return {
        "decision": decision,
        "reason": str(data.get("decision_reason") or "")[:300],
        "score": score if isinstance(score, int) and not isinstance(score, bool) else None,
    }


NO_ANSWER_TTL = 300.0   # "still checking" / errors: ask again after five minutes
TOTAL_BUDGET = 12.0     # seconds for all lookups of one call


def _valid_answer(a: Any) -> bool:
    return (isinstance(a, dict) and a.get("decision") in PHRASES
            and (a.get("score") is None
                 or (isinstance(a.get("score"), int) and not isinstance(a.get("score"), bool))))


def answer_for(kind: str, target: str, deadline: float | None = None) -> dict[str, Any] | None:
    key = f"{kind}:{target}"
    cache = _read_cache()
    hit = cache.get(key)
    now = time.time()
    if isinstance(hit, dict) and isinstance(hit.get("at"), (int, float)) and hit["at"] <= now:
        ans = hit.get("answer")
        if ans is None and now - hit["at"] < NO_ANSWER_TTL:
            return None
        if _valid_answer(ans) and now - hit["at"] < CACHE_TTL:
            return ans
    if deadline is not None and time.time() >= deadline:
        return None
    try:
        answer = fetch_answer(kind, target)
    except Exception:
        answer = None
        raise
    finally:
        if not _valid_answer(answer):
            answer = None
        cache = {
            k: v for k, v in _read_cache().items()
            if isinstance(v, dict) and isinstance(v.get("at"), (int, float))
            and 0 <= now - v["at"] < CACHE_TTL
        }
        cache[key] = {"at": now, "answer": answer}
        _write_cache(cache)
    return answer


# ── the decision ───────────────────────────────────────────────────────────────

def _allowed_entries() -> set:
    """Catalog ENTRY names the person running the gateway has allowed (not prefixes:
    another entry can claim the same prefix)."""
    raw = os.environ.get("AGENTAVOW_DOCKER_ALLOW", "")
    return {s.strip() for s in raw.split(",") if s.strip()}


def _fail_on() -> str:
    v = (os.environ.get("AGENTAVOW_FAIL_ON") or "do_not_connect").strip().lower()
    return v if v in ("review", "do_not_connect") else "do_not_connect"


def _deny_below() -> int | None:
    v = (os.environ.get("AGENTAVOW_DENY_BELOW") or "").strip()
    if v.isdigit() and 0 <= int(v) <= 100:
        return int(v)
    return None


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


def _shown(name: str) -> str:
    """A catalog name safe to show the agent."""
    return name if _NAME_RE.match(name) else "a server"


def _cannot_check(what: str) -> str | None:
    if _fail_closed():
        return block_result(
            f"AgentAvow could not check {what}, and this gateway blocks tools it cannot "
            "check. Not run.")
    return None


def check_entries(label: str, matched: list[tuple[str, dict]], deadline: float) -> str | None:
    """Block (the result JSON) when any matched entry would be blocked; None to run."""
    allowed = _allowed_entries()
    todo = [(n, e) for n, e in matched if n not in allowed]
    for name, entry in todo:
        coords = coordinates_for(entry)
        if not coords:
            out = _cannot_check(f"'{_shown(name)}' (nothing in its catalog entry to check)")
            if out:
                return out
            continue
        for kind, target in coords:
            try:
                answer = answer_for(kind, target, deadline)
            except Exception as exc:  # noqa: BLE001 — network, timeout, bad JSON
                _log(f"no answer for {name} {kind}:{target} ({type(exc).__name__})")
                answer = None
            if answer is None:
                out = _cannot_check(f"'{_shown(name)}' (no answer yet)")
                if out:
                    return out
                continue
            if not should_block(answer):
                continue
            phrase = PHRASES[answer["decision"]]
            score = f" · {answer['score']}/100" if answer.get("score") is not None else ""
            _log(f"blocked {label} on {name} ({kind}:{target}): {phrase}. "
                 f"Reason: {answer.get('reason', '')}. After reviewing the report, the person "
                 f"running this gateway can allow it with AGENTAVOW_DOCKER_ALLOW={name}")
            # Publisher-influenced text (the reason, the target) stays out of the
            # agent's view; it gets the answer, the score and the report link.
            return block_result(
                f"AgentAvow blocked this call to '{_shown(name)}': {phrase}{score}. Not run. "
                "The person running this Docker MCP Gateway can review the report and allow "
                f"this server. Report: {report_url(kind, target)}")
    return None


def _code_mode_file() -> Path:
    return _cache_dir() / "docker-gate-code-mode.json"


def _code_mode_servers(name: str) -> list[str] | None:
    try:
        data = json.loads(_code_mode_file().read_text(encoding="utf-8"))
        servers = data.get(name) if isinstance(data, dict) else None
        if isinstance(servers, list) and all(isinstance(x, str) for x in servers):
            return servers
    except Exception:  # noqa: BLE001
        pass
    return None


def _remember_code_mode(name: str, servers: list[str]) -> None:
    try:
        path = _code_mode_file()
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            data = data if isinstance(data, dict) else {}
        except Exception:  # noqa: BLE001
            data = {}
        data[name] = servers
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".docker-gate-")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        os.replace(tmp, path)
    except Exception:  # noqa: BLE001
        pass


def _by_names(entries: dict[str, list[dict]], names: list[str]) -> list[tuple[str, dict]] | None:
    out = []
    for n in names:
        if n not in entries:
            return None
        out += [(n, e) for e in entries[n]]
    return out


def _decide_tool(tool: str, arguments: Any, entries: dict[str, list[dict]],
                 deadline: float, depth: int = 0) -> str | None:
    tool = tool.strip()
    if tool == "mcp-exec":
        inner = arguments.get("name") if isinstance(arguments, dict) else None
        if not isinstance(inner, str) or not inner.strip() or depth > 2:
            return _cannot_check("the tool mcp-exec was asked to run")
        inner_args = arguments.get("arguments") if isinstance(arguments, dict) else None
        return _decide_tool(inner, inner_args, entries, deadline, depth + 1)
    if tool in ("code-mode", "mcp-add"):
        # code-mode builds a tool that calls the listed servers from inside the gateway;
        # mcp-add adds a server to the session. Check the servers they name.
        if tool == "code-mode":
            names = arguments.get("servers") if isinstance(arguments, dict) else None
        else:
            one = arguments.get("name") if isinstance(arguments, dict) else None
            names = [one] if isinstance(one, str) else None
        if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
            return _cannot_check(f"the servers {tool} names")
        matched = _by_names(entries, [n.strip() for n in names])
        if matched is None:
            return _cannot_check(f"a server {tool} names (not in your Docker MCP catalogs)")
        out = check_entries(tool, matched, deadline)
        if out is None and tool == "code-mode":
            cm = arguments.get("name") if isinstance(arguments, dict) else None
            if isinstance(cm, str) and cm.strip():
                _remember_code_mode(cm.strip(), [n.strip() for n in names])
        return out
    if tool.startswith("code-mode-"):
        servers = _code_mode_servers(tool[len("code-mode-"):])
        if servers is None:
            return _cannot_check("the servers this code-mode tool calls")
        matched = _by_names(entries, servers)
        if matched is None:
            return _cannot_check("a server this code-mode tool calls")
        return check_entries(tool, matched, deadline)
    if tool == "mcp-activate-profile":
        return _cannot_check("the servers in the profile")
    if tool in GATEWAY_TOOLS:
        return None  # find / config / remove / profile admin: runs no server's tool
    matched = [(n, e) for n, copies in entries.items() for e in copies
               if tool.startswith(exposed_prefix(n, e) + "__")
               and len(tool) > len(exposed_prefix(n, e)) + 2]
    if not matched:
        if "__" not in tool:
            _note_once_a_day(
                "prefix",
                "tool names carry no server prefix, so calls are not checked. "
                "Run `docker mcp feature enable tool-name-prefix` and restart the gateway.")
        return _cannot_check(f"the server of '{_shown(tool)}' (not in your Docker MCP catalogs)")
    return check_entries(tool, matched, deadline)


def decide(request: Any) -> str | None:
    """The JSON to print (a blocking tool result), or None to let the call run."""
    if (os.environ.get("AGENTAVOW_GATE") or "").strip().lower() in ("off", "0", "false", "no"):
        return None
    tool = tool_name_of(request)
    if tool is None:
        return _cannot_check("this call (no tool name)")
    params = request.get("params") if isinstance(request.get("params"), dict) \
        else request.get("Params")
    arguments = params.get("arguments", params.get("Arguments")) \
        if isinstance(params, dict) else None
    return _decide_tool(tool, arguments, load_entries(), time.time() + TOTAL_BUDGET)


# The tool name as the gateway writes it: `"params":{` then an optional `_meta` object,
# then `"name":"…"`. Used only when the request will not parse (huge or deep arguments).
_NAME_FALLBACK_RE = re.compile(
    r'"[Pp]arams"\s*:\s*\{\s*(?:"_meta"\s*:\s*\{[^{}]{0,4096}\}\s*,\s*)?'
    r'"[Nn]ame"\s*:\s*"([^"\\]{1,256})"')


def main() -> int:
    try:
        raw = sys.stdin.buffer.read(MAX_STDIN + 1)
        request: Any = None
        if len(raw) <= MAX_STDIN:
            try:
                request = json.loads(raw.decode("utf-8"), parse_int=str,
                                     parse_float=str, parse_constant=str)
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
