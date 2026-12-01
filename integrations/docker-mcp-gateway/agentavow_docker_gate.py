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

Which server it grades: the entries in your Docker MCP catalogs
(~/.docker/mcp/catalogs/*.yaml) whose tools carry that prefix (the entry's name, or
its `prefix:` when it sets one). Each is graded by, in order, the GitHub project in
`source:`, the remote server's `url:`, else the Docker image. If several entries
match, the call is blocked when any of them would be.

Settings (environment of the gateway process, all optional):
  AGENTAVOW_GATE=off               turn the check off.
  AGENTAVOW_FAIL_ON=review         also block "Review before you connect".
                                   Default: do_not_connect.
  AGENTAVOW_DENY_BELOW=<0-100>     also block a score below this number.
  AGENTAVOW_DOCKER_ALLOW=a,b       server names you have reviewed and allow anyway.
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

__version__ = "0.1.0"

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
    """`<server>__<tool>` → server. None when the name carries no prefix."""
    server, sep, tool = tool_name.partition("__")
    if not sep or not server or not tool:
        return None
    return server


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


def entries_for_prefix(entries: dict[str, dict[str, str]], prefix: str) -> list[dict[str, str]]:
    """Catalog entries whose tools carry `prefix`: an entry that sets `prefix:` to it,
    or one named `prefix` that sets no other prefix. All of them count: a custom
    prefix in one entry must not hide a server of the same name, or the reverse."""
    out = []
    for name, entry in entries.items():
        own = entry.get("prefix")
        if own == prefix or (not own and name == prefix):
            out.append(entry)
    return out


def coordinate_for(entry: dict[str, str]) -> tuple[str, str] | None:
    """(kind, target) to grade: ("github", "owner/repo"), ("mcp", url) or
    ("docker", image without digest)."""
    m = _REPO_RE.match(entry.get("source", ""))
    if m:
        owner, repo = m.group(1), m.group(2)
        if repo.endswith(".git"):
            repo = repo[:-4]
        if _SAFE_PART.match(owner) and _SAFE_PART.match(repo):
            return "github", f"{owner}/{repo}"
    url = entry.get("url", "")
    if url.startswith("https://"):
        return "mcp", url
    image = entry.get("image", "").split("@", 1)[0]
    if image and re.match(r"^[a-z0-9][a-z0-9._/-]*(:[A-Za-z0-9._-]+)?$", image):
        return "docker", image
    return None


def find_coordinates(server: str) -> list[tuple[str, str]]:
    """Every distinct thing to grade for tools prefixed `server`, across all catalogs."""
    coords: list[tuple[str, str]] = []
    for path in _catalog_paths():
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            continue
        for entry in entries_for_prefix(catalog_entries(text), server):
            coord = coordinate_for(entry)
            if coord and coord not in coords:
                coords.append(coord)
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


def answer_for(kind: str, target: str) -> dict[str, Any] | None:
    key = f"{kind}:{target}"
    cache = _read_cache()
    hit = cache.get(key)
    now = time.time()
    fresh = isinstance(hit, dict) and isinstance(hit.get("at"), (int, float))
    if fresh and now - hit["at"] < CACHE_TTL:
        return hit.get("answer")
    answer = fetch_answer(kind, target)
    if answer is not None:
        cache = {
            k: v for k, v in cache.items()
            if isinstance(v, dict) and now - v.get("at", 0) < CACHE_TTL
        }
        cache[key] = {"at": now, "answer": answer}
        _write_cache(cache)
    return answer


# ── the decision ───────────────────────────────────────────────────────────────

def _allowed_servers() -> set:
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


def should_block(answer: dict[str, Any]) -> bool:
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


def decide(request: Any) -> str | None:
    """The JSON to print (a blocking tool result), or None to let the call run."""
    if (os.environ.get("AGENTAVOW_GATE") or "").strip().lower() in ("off", "0", "false", "no"):
        return None
    fail_closed = (os.environ.get("AGENTAVOW_FAIL_CLOSED") or "").strip().lower() in (
        "1", "true", "yes", "on",
    )
    tool = tool_name_of(request)
    if tool is None:
        return None
    server = server_of(tool)
    if server is None:
        _note_once_a_day(
            "prefix",
            "tool names carry no server prefix, so calls are not checked. "
            "Run `docker mcp feature enable tool-name-prefix` and restart the gateway.",
        )
        return None
    if server in _allowed_servers():
        return None
    coords = find_coordinates(server)
    if not coords:
        if fail_closed:
            return block_result(
                f"AgentAvow could not check '{server}' (not found in your Docker MCP catalogs), "
                "and this gateway blocks tools it cannot check. Not run."
            )
        return None
    for kind, target in coords:
        try:
            answer = answer_for(kind, target)
        except Exception as exc:  # noqa: BLE001 — network, timeout, bad JSON
            outcome = "blocked" if fail_closed else "let through"
            _log(f"no answer for {server} ({type(exc).__name__}); {outcome}")
            answer = None
        if answer is None:
            if fail_closed:
                return block_result(
                    f"AgentAvow has no answer yet for '{server}' ({target}), and this gateway "
                    f"blocks tools it cannot check. Not run. Report: {report_url(kind, target)}"
                )
            continue
        if not should_block(answer):
            continue
        phrase = PHRASES[answer["decision"]]
        reason = f" ({answer['reason']})" if answer.get("reason") else ""
        score = f" · {answer['score']}/100" if answer.get("score") is not None else ""
        _log(
            f"blocked {tool} on {server} ({target}): {phrase}. After reviewing the report, the "
            f"person running this gateway can allow it with AGENTAVOW_DOCKER_ALLOW={server}"
        )
        return block_result(
            f"AgentAvow blocked '{tool}' on {server} ({target}): {phrase}{reason}{score}. Not run. "
            f"The person running this Docker MCP Gateway can review the report and allow this "
            f"server. Report: {report_url(kind, target)}"
        )
    return None


def main() -> int:
    try:
        raw = sys.stdin.buffer.read(MAX_STDIN + 1)
        if len(raw) > MAX_STDIN:
            return 0
        out = decide(json.loads(raw.decode("utf-8")))
        if out:
            sys.stdout.write(out)
            sys.stdout.flush()
    except Exception as exc:  # noqa: BLE001 — never crash: the gateway would fail the call
        _log(f"check skipped ({type(exc).__name__})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
