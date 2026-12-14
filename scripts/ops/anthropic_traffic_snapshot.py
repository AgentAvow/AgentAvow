#!/usr/bin/env python3
"""Daily snapshot of Claude-origin traffic → a CSV that outlives the nginx log window.

The prod nginx container keeps ~4 days of JSON access logs (json-file, 5 × 10 MB) and the
Redis MCP counters expire after 45 days, so the per-day series — Claude Code machines
connecting, claude.ai connector requests, plugin-hook machines, tool calls and distinct
callers by surface — only survives if something writes it down. This does, once a day for
the previous UTC day (cron on the prod host, see docs/internal/metrics-log.md), and is
idempotent: re-running for a day replaces that day's row.

Runs on the PROD HOST with its system python (3.9): stdlib only. Reads the nginx log with
``docker logs`` and the Redis counters through the backend container's own client.

    python3 scripts/ops/anthropic_traffic_snapshot.py                 # yesterday (UTC)
    python3 scripts/ops/anthropic_traffic_snapshot.py --day 2026-10-05 --since-hours 120

Privacy: no IP is stored. "New machines" uses a rolling 30-day set of salted SHA-256
hashes (salt generated once on the host, never committed); entries older than 30 days
are purged on every run. Owner/self traffic can be excluded by listing IPs in
``data/owner-ips.txt`` (one per line, not committed) — reported as separate columns.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import os
import secrets
import subprocess
import sys
import tempfile
from collections import defaultdict
from datetime import datetime, timedelta, timezone

HOME = os.path.expanduser("~")
REPO = os.path.join(HOME, "agentgraph")
DATA = os.path.join(REPO, "data")
CSV_PATH = os.path.join(DATA, "anthropic-traffic.csv")
SEEN_PATH = os.path.join(DATA, "anthropic-traffic-seen.json")
CHECKED_PATH = os.path.join(DATA, "anthropic-traffic-checked.json")
# {hash: first day the hook checked something on it}, kept 45 days (from 2026-11-12).
FIRST_CHECKED_PATH = os.path.join(DATA, "anthropic-traffic-first-checked.json")
# {hash: first day ANY plugin signal came from it}, kept 45 days (from 2026-12-10): a hook
# check (as first_checked), the plugin's own connector (POST /mcp?via=plugin) or the
# once-a-day active request (agentavow-active/). Seeded from first_checked on first run.
FIRST_PLUGIN_PATH = os.path.join(DATA, "anthropic-traffic-first-plugin.json")
# {hash: last day it connected from Anthropic's cloud (a remote* entrypoint)}, 30 days.
CLOUD_PATH = os.path.join(DATA, "anthropic-traffic-cloud.json")
# {hash: last day the plugin checked something on it from Codex}, 7 days (from 2026-11-18).
CODEX_CHECKED_PATH = os.path.join(DATA, "anthropic-traffic-codex-checked.json")
FIRST_CHECKED_WINDOW_DAYS = 45
SALT_PATH = os.path.join(DATA, ".anthropic-traffic-salt")
OWNER_PATH = os.path.join(DATA, "owner-ips.txt")
NGINX_CONTAINER = "agentgraph-nginx-1"
BACKEND_CONTAINER = "agentgraph-backend-1"
SELF_IPS = {"98.94.217.37"}  # the prod host probing itself (catalog self-scan, evals)
SEEN_WINDOW_DAYS = 30
SURFACES = ("claude", "claude-code", "chatgpt", "other", "total")
# Surfaces added 2026-11-11: Cursor and VS Code had live counters the snapshot never
# copied, and Codex got its own surface the same day.
EXTRA_SURFACES = ("cursor", "vscode", "codex")

COLUMNS = [
    "day", "cc_machines", "cc_new_machines_30d", "cc_reqs", "cc_sessions",
    "claudeai_reqs", "claudeai_ips", "hook_machines_nginx", "hook_reqs", "hook_top_version",
    "gate_machines", "preinstall_machines", "scans_200", "badges_200",
    "calls_claude", "callers_claude", "calls_claude_code", "callers_claude_code",
    "calls_chatgpt", "callers_chatgpt", "calls_other", "callers_other", "calls_total",
    "hook_machines_hll",
    "owner_cc_reqs", "owner_cc_sessions", "owner_hook_reqs", "owner_scans_200",
    "cc_machines_excl_owner", "hook_machines_excl_owner", "log_complete",
    # Headline usage number: distinct machines where the plugin checked something on its
    # own (session-start hook OR install-time hook), owner excluded. Added 2026-10-14;
    # install-time checks carry their own User-Agent from plugin 0.1.28.
    "checked_machines", "checked_machines_excl_owner", "preinstall_reqs",
    # Where cc_sessions came from: "nginx_400" (the protocol-version rejection each new
    # session hit under mcp 1.x; a session-start proxy only through 2026-10-19) or
    # "session_start" (the server's own counter, PR #221). Series break at 2026-10-20.
    "cc_sessions_source", "cc_session_starters",
    # Rolling 7-day counts, owner excluded. The session-start hook caches a grade for up to
    # 7 days, so a machine can be protected without sending a check on a given day. The
    # 7-day window matches that cache. checked_machines_7d is complete from 2026-11-14.
    "cc_machines_7d", "checked_machines_7d",
    # Retention: machines first seen 1 or 7 days ago, and how many came back on this day.
    "d1_cohort", "d1_returned", "d7_cohort", "d7_returned",
    # Added 2026-11-11. calls_* for the three surfaces the snapshot did not copy, and
    # checks_* = hand-run checks: tool calls minus about_agentavow and owner machines
    # (settings.metrics_owner_ips), per surface. Empty on earlier days.
    "calls_cursor", "callers_cursor", "calls_vscode", "callers_vscode",
    "calls_codex", "callers_codex",
    "checks_claude", "checks_claude_code", "checks_chatgpt", "checks_cursor",
    "checks_vscode", "checks_codex", "checks_other", "checks_total",
    # Added with PR 2 (2026-11). Claude Code machines and checked machines that day by
    # the entrypoint in the claude-code/<v> (<entrypoint>, ...) User-Agent: desktop,
    # cli (terminal and IDE extensions), sdk, cloud (Anthropic-hosted remote sessions)
    # and other. A machine using two entrypoints that day counts in both.
    "cc_machines_desktop", "cc_machines_cli", "cc_machines_sdk", "cc_machines_cloud",
    "cc_machines_other",
    "checked_machines_desktop", "checked_machines_cli", "checked_machines_sdk",
    "checked_machines_cloud", "checked_machines_other",
    # The 7-day counts with machines seen on a cloud entrypoint in the last 30 days
    # taken out: the honest "protected machines" (cloud egress IPs are shared).
    "cc_machines_7d_excl_cloud", "checked_machines_7d_excl_cloud",
    # New machines that see a verdict: first seen today and checked today; and of the
    # D7 cohort (first seen 7 days ago), how many were checked within 6 days of it.
    "new_checked_same_day", "d7_cohort_checked",
    # Added 2026-11-12. The npm SDK's tool gate (agentavow-trust gates for the Vercel AI
    # SDK / Flue) sends User-Agent agentavow-tool-gate/<v>; gate_machines above counts
    # only the plugin gate (agentavow-gate/). Kept apart, never merged into it.
    "tool_gate_machines", "tool_gate_reqs",
    # Fetches of our own A2A Agent Card (nginx serves /.well-known/agent-card.json from
    # web/public as a static file, so only the access log sees them), and the distinct
    # IPs fetching it. Answered requests only (200 / 304).
    "a2a_card_fetches", "a2a_card_fetchers",
    # Added with plugin 0.1.37 (2026-11). The plugin's bundled connector calls
    # /mcp?via=plugin, so Claude Code machines connected through the plugin are told
    # apart from ones that added the connector by hand (no tag). Machines on older
    # plugin versions send no tag either until they update. checked_machines_plugin =
    # those plugin machines that also sent a check that day.
    "cc_machines_plugin", "checked_machines_plugin",
    # Added 2026-11-17. d7_returned counts only machines back on exactly day 7, which
    # misses developers who skip days. d7w_cohort is the same cohort as d7_cohort
    # (first seen 7 days ago); d7w_returned = how many of them connected again on any
    # later day through this one. returning_machines = this day's machines (owner
    # excluded) first seen before this day; _excl_cloud also drops machines seen on a
    # cloud entrypoint in the last 30 days. Empty on earlier days.
    "d7w_cohort", "d7w_returned", "returning_machines", "returning_machines_excl_cloud",
    # Added 2026-11-18. Plugin 0.1.44 runs in the Codex CLI too, and its session-start and
    # install-time hooks then send "agentavow-precheck/<v> (plugin; codex)" and
    # "agentavow-preinstall/<v> (plugin; codex)". Those requests are counted here, owner
    # excluded: codex_plugin_machines = distinct machines that day, codex_plugin_reqs =
    # requests, codex_checked_machines_7d = distinct machines over the last 7 days. From
    # the same day they are left OUT of the Claude Code hook/checked columns above
    # (hook_*, preinstall_*, checked_machines*), which before 0.1.44 had no Codex traffic.
    "codex_plugin_machines", "codex_plugin_reqs", "codex_checked_machines_7d",
    # Added 2026-12-10. The d1 and d7w cohorts split by whether any plugin signal came
    # from that address (anthropic-traffic-first-plugin.json: a hook check, the plugin's
    # connector POST /mcp?via=plugin, or the daily active request) on or before the day
    # it was first seen: _plugin = one did, _connector = none did (no plugin signal seen
    # from that address by its first day). Each pair sums to d1_cohort/d1_returned and
    # d7w_cohort/d7w_returned. Empty on earlier days.
    "d1_cohort_plugin", "d1_returned_plugin", "d1_cohort_connector", "d1_returned_connector",
    "d7w_cohort_plugin", "d7w_returned_plugin", "d7w_cohort_connector",
    "d7w_returned_connector",
    # Added 2026-12-11. Grok Build and Gemini CLI (their own surfaces since #651), so
    # calls_* per surface add up to calls_total again. Empty on earlier days.
    "calls_grok", "callers_grok", "calls_gemini", "callers_gemini",
    "checks_grok", "checks_gemini",
]

# The hooks that tag a Codex request with "; codex" in their User-Agent comment.
PLUGIN_CHECK_UA_PREFIXES = (
    "agentavow-precheck/", "agentavow-pre_install/", "agentavow-preinstall/")

# Our A2A Agent Card: the A2A 1.0 path, and the pre-0.3 path some clients still try first.
A2A_CARD_PATHS = ("/.well-known/agent-card.json", "/.well-known/agent.json")

ENTRYPOINT_GROUPS = ("desktop", "cli", "sdk", "cloud", "other")


def is_codex_plugin_request(ua: str) -> bool:
    """True for the plugin's session-start or install-time hook running in Codex:
    ``agentavow-precheck/0.1.44 (plugin; codex)`` (or ``(manual; codex)``)."""
    if not ua.startswith(PLUGIN_CHECK_UA_PREFIXES):
        return False
    open_at, close_at = ua.find("("), ua.find(")")
    if open_at < 0 or close_at < open_at:
        return False
    return "codex" in (t.strip() for t in ua[open_at + 1:close_at].split(";"))


def is_plugin_connector_request(request: str) -> bool:
    """True for a POST to /mcp carrying the plugin's ``via=plugin`` tag (``request`` is
    nginx's "METHOD path PROTO" line)."""
    parts = request.split()
    if len(parts) < 2 or parts[0] != "POST":
        return False
    path, _, query = parts[1].partition("?")
    if path.rstrip("/") != "/mcp":
        return False
    return "via=plugin" in query.split("&")


def is_card_request(request: str) -> bool:
    """True for a GET/HEAD of our A2A Agent Card (``request`` is nginx's "METHOD path
    PROTO" line). A query string does not change what was fetched."""
    parts = request.split()
    if len(parts) < 2 or parts[0] not in ("GET", "HEAD"):
        return False
    return parts[1].split("?", 1)[0] in A2A_CARD_PATHS


def entrypoint_group(ua: str) -> str:
    """Group a claude-code/<v> (<entrypoint>, ...) User-Agent by its entrypoint."""
    inner = ua.split("(", 1)[1] if "(" in ua else ""
    ep = inner.split(",", 1)[0].split(")", 1)[0].strip().lower()
    if ep.startswith("remote"):
        return "cloud"
    if ep in ("claude-desktop", "local-agent") or ep.startswith("desktop"):
        return "desktop"
    if ep.startswith("sdk"):
        return "sdk"
    if ep == "cli" or ep.startswith("claude-vscode") or ep.startswith("claude-jetbrains") \
            or "ide" in ep:
        return "cli"
    return "other"


# The session-start counter went live mid-day on 2026-10-21 (prod 24acd935); its first
# full UTC day is 2026-10-22. An earlier day's count is partial, so it is not used.
SESSION_COUNTER_FIRST_DAY = "2026-10-22"


def _cc_sessions_fields(rc: dict, day: str = SESSION_COUNTER_FIRST_DAY) -> dict:
    """cc_sessions from the server's session-start counter when it exists for the day
    (from its first full day), else the nginx 400 proxy, tagged so the dashboard can tell
    them apart. The counter cannot be split by owner IP, so owner_cc_sessions is left
    empty in that case."""
    starts = rc.get("session_start_cc")
    if (isinstance(starts, int) and not isinstance(starts, bool)
            and day >= SESSION_COUNTER_FIRST_DAY):
        starters = rc.get("session_starters_cc")
        return {"cc_sessions": starts, "cc_sessions_source": "session_start",
                "cc_session_starters": starters if isinstance(starters, int) else "",
                "owner_cc_sessions": ""}
    return {"cc_sessions_source": "nginx_400"}

REDIS_PROGRAM = r"""
import asyncio, json, sys
from src.redis_client import get_redis
day = sys.argv[1]
async def main():
    r = get_redis()
    out = {}
    for s in ("claude", "claude-code", "chatgpt", "cursor", "vscode", "codex", "grok",
              "gemini", "other", "total"):
        # The aggregate keys carry no surface segment (mcp_streamable._bump_s bumps
        # "calls:total" and "calls:total:<surface>"), so "total" reads the bare key.
        sfx = "" if s == "total" else f"{s}:"
        v = await r.get(f"ag:metrics:mcp:calls:total:{sfx}{day}")
        out[f"calls_{s}"] = int(v) if v else 0
        try:
            out[f"callers_{s}"] = await r.pfcount(f"ag:metrics:uniq:mcp:callers:{sfx}{day}")
        except Exception:
            out[f"callers_{s}"] = 0
        # Hand-run checks (from 2026-11-11). A missing key on a day with calls means
        # the counter did not exist yet: empty, not zero, so the dashboard falls back
        # to calls for that day. No calls: zero either way.
        v = await r.get(f"ag:metrics:mcp:checks:{sfx}{day}")
        if v is not None:
            out[f"checks_{s}"] = int(v)
        else:
            out[f"checks_{s}"] = 0 if not out[f"calls_{s}"] else None
    try:
        out["hook_machines_hll"] = await r.pfcount(f"ag:metrics:uniq:hook:machines:{day}")
    except Exception:
        out["hook_machines_hll"] = 0
    # Claude Code session starts from the server's own counter (a successful initialize or
    # server/discover, PR #221); None when the key does not exist (before that deploy).
    v = await r.get(f"ag:metrics:mcp:session_start:claude-code:{day}")
    out["session_start_cc"] = int(v) if v is not None else None
    try:
        out["session_starters_cc"] = await r.pfcount(
            f"ag:metrics:uniq:mcp:initializers:claude-code:{day}")
    except Exception:
        out["session_starters_cc"] = None
    print(json.dumps(out))
asyncio.run(main())
"""


def _nginx_rows(since_hours: int) -> list[dict]:
    proc = subprocess.run(
        ["docker", "logs", NGINX_CONTAINER, "--since", f"{since_hours}h"],
        capture_output=True, timeout=600,
    )
    rows = []
    for raw in (proc.stdout + proc.stderr).splitlines():
        raw = raw.strip()
        if not raw.startswith(b"{"):
            continue
        try:
            rows.append(json.loads(raw))
        except Exception:
            continue
    return rows


def _redis_counts(day: str) -> dict:
    try:
        proc = subprocess.run(
            ["docker", "exec", "-i", "-w", "/app", BACKEND_CONTAINER, "python", "-", day],
            input=REDIS_PROGRAM.encode(), capture_output=True, timeout=120,
        )
        line = proc.stdout.decode().strip().splitlines()[-1]
        return json.loads(line)
    except Exception as exc:  # noqa: BLE001 — the nginx half is still worth writing
        sys.stderr.write(f"redis counts unavailable: {exc}\n")
        return {}


def _write_atomic(path: str, text: str, mode: int = 0o644) -> None:
    """Write ``text`` to ``path`` through a temp file in the same directory and
    os.replace, so a crash or a full disk mid-write leaves the old file, never a
    truncated one (a truncated state file would read as empty and reset the rolling
    sets). The temp file is created with ``mode`` from the start."""
    directory = os.path.dirname(path) or "."
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=os.path.basename(path) + ".",
                               suffix=".tmp")
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", newline="") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _write_json(path: str, data: dict) -> None:
    _write_atomic(path, json.dumps(data))


def _salt() -> str:
    os.makedirs(DATA, exist_ok=True)
    if not os.path.exists(SALT_PATH):
        # Written in full to a 0600 temp file, then hard-linked into place: the link
        # fails if the salt already exists (two runs at once: the loser reads the
        # winner's), and a reader never sees a partial or empty salt.
        fd, tmp = tempfile.mkstemp(dir=DATA, prefix=".anthropic-traffic-salt.",
                                   suffix=".tmp")
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w") as fh:
                fh.write(secrets.token_hex(32))
                fh.flush()
                os.fsync(fh.fileno())
            try:
                os.link(tmp, SALT_PATH)
            except FileExistsError:
                pass
        finally:
            os.unlink(tmp)
    # A salt made before this check could be group- or world-readable: tighten it.
    if os.stat(SALT_PATH).st_mode & 0o077:
        os.chmod(SALT_PATH, 0o600)
    with open(SALT_PATH) as fh:
        salt = fh.read().strip()
    if not salt:
        # An empty salt would make the stored machine hashes plain hashes of IPs.
        raise SystemExit(f"{SALT_PATH} is empty; refusing to hash without a salt")
    return salt


def _owner_ips() -> set[str]:
    try:
        with open(OWNER_PATH) as fh:
            return {ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")}
    except OSError:
        return set()


def _reach_fields(seen: dict[str, list[str]], checked_last: dict[str, str],
                  today: set[str], day: str, owner: set[str]) -> dict:
    """Rolling 7-day machine counts and D1/D7 retention from salted hashes.

    d1/d7: of the machines first seen exactly 1 or 7 days before ``day``, how many are in
    ``today`` (connected on ``day`` itself).

    d7w: the same 7-day cohort, and how many connected again on ANY day from the day after
    their first through ``day``. ``seen`` keeps only [first_seen, last_seen] per hash, not
    every day, so the test is ``first < last <= day`` (seen after its first day, and not
    past this day), or in ``today``. On the nightly run ``last`` is never past ``day``, so
    this is exact. A re-run of an older day, after later days were processed, cannot see
    a return inside the window for a machine whose last_seen has moved past ``day`` and
    which is not in that day's log; such a re-run can undercount, never overcount.

    returning_machines: machines in ``today`` (owner excluded) first seen before ``day``.
    """
    date = datetime.strptime(day, "%Y-%m-%d")

    def ago(n: int) -> str:
        return (date - timedelta(days=n)).strftime("%Y-%m-%d")

    start = ago(6)
    fields = {
        "cc_machines_7d": sum(1 for h, v in seen.items() if v[1] >= start and h not in owner),
        "checked_machines_7d": sum(
            1 for h, v in checked_last.items() if v >= start and h not in owner),
    }
    for n in (1, 7):
        cohort = {h for h, v in seen.items() if v[0] == ago(n) and h not in owner}
        fields[f"d{n}_cohort"] = len(cohort)
        fields[f"d{n}_returned"] = len(cohort & today)
        if n == 7:
            fields["d7w_cohort"] = len(cohort)
            fields["d7w_returned"] = sum(
                1 for h in cohort if h in today or seen[h][0] < seen[h][1] <= day)
    fields["returning_machines"] = sum(
        1 for h in today - owner if h in seen and seen[h][0] < day)
    return fields


def _cohort_split_fields(seen: dict[str, list[str]], first_plugin: dict[str, str],
                         today: set[str], day: str, owner: set[str]) -> dict:
    """The d1 and d7w cohorts of _reach_fields, split by plugin vs connector only.

    A cohort machine counts as a plugin machine when any plugin signal came from that
    address on or before the day it was first seen (``first_plugin[h] <= first``): a hook
    check, the plugin's own connector (?via=plugin) or its daily active request. The last
    two matter for a plugin user whose address changed and whose session-start check was
    answered from the local cache, so no check was sent. Otherwise it is connector only.
    Deciding on the first day, not on any later day, keeps
    the split fair: a machine that comes back gets more chances to run the hook, so
    "hook ever ran" would pull returning machines into the plugin group. Returned is the
    same test as _reach_fields (d1: in ``today``; d7w: back on any later day through
    ``day``), so each pair sums to the unsplit column."""
    date = datetime.strptime(day, "%Y-%m-%d")
    fields: dict = {}
    for n, name in ((1, "d1"), (7, "d7w")):
        first = (date - timedelta(days=n)).strftime("%Y-%m-%d")
        cohort = {h for h, v in seen.items() if v[0] == first and h not in owner}
        plugin = {h for h in cohort if first_plugin.get(h, "9999") <= first}
        if n == 1:
            back = cohort & today
        else:
            back = {h for h in cohort if h in today or seen[h][0] < seen[h][1] <= day}
        for group, members in (("plugin", plugin), ("connector", cohort - plugin)):
            fields[f"{name}_cohort_{group}"] = len(members)
            fields[f"{name}_returned_{group}"] = len(members & back)
    return fields


def _load_json(path: str) -> dict:
    try:
        with open(path) as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _rolling(entries: dict, day: str, window_days: int) -> dict:
    """Keep {hash: YYYY-MM-DD} entries no older than ``window_days`` before ``day``."""
    cutoff = (datetime.strptime(day, "%Y-%m-%d") - timedelta(days=window_days)).strftime(
        "%Y-%m-%d")
    return {h: d for h, d in entries.items() if isinstance(d, str) and d >= cutoff}


def _activation_fields(seen: dict[str, list[str]], checked_last: dict[str, str],
                       first_checked: dict[str, str], cloud: set[str], today: set[str],
                       checked_today: set[str], day: str, owner: set[str]) -> dict:
    """Cloud-excluded 7-day counts, cloud-excluded returning machines (this day's machines
    first seen before it) and the share of new machines that see a verdict."""
    date = datetime.strptime(day, "%Y-%m-%d")

    def ago(n: int) -> str:
        return (date - timedelta(days=n)).strftime("%Y-%m-%d")

    start = ago(6)
    skip = owner | cloud
    cohort = {h for h, v in seen.items() if v[0] == ago(7) and h not in owner}
    return {
        "cc_machines_7d_excl_cloud": sum(
            1 for h, v in seen.items() if v[1] >= start and h not in skip),
        "checked_machines_7d_excl_cloud": sum(
            1 for h, v in checked_last.items() if v >= start and h not in skip),
        "returning_machines_excl_cloud": sum(
            1 for h in today - skip if h in seen and seen[h][0] < day),
        "new_checked_same_day": len(
            {h for h in today if seen.get(h, [None])[0] == day and h not in owner}
            & checked_today),
        "d7_cohort_checked": sum(
            1 for h in cohort if h in first_checked and first_checked[h] <= ago(1)),
    }


def _load_checked() -> dict:
    try:
        with open(CHECKED_PATH) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def _load_seen() -> dict:
    try:
        with open(SEEN_PATH) as fh:
            return json.load(fh)
    except Exception:
        return {}


def snapshot(day: str, since_hours: int) -> dict:
    rows = _nginx_rows(since_hours)
    owner = _owner_ips()
    salt = _salt()
    cc_ips: set[str] = set()
    ep_ips: dict[str, set[str]] = {g: set() for g in ENTRYPOINT_GROUPS}
    hook_ips: set[str] = set()
    cai_ips: set[str] = set()
    gate_ips: set[str] = set()
    tool_gate_ips: set[str] = set()
    card_ips: set[str] = set()
    pre_ips: set[str] = set()
    plugin_ips: set[str] = set()
    codex_ips: set[str] = set()
    active_ips: set[str] = set()
    hook_versions: dict[str, int] = defaultdict(int)
    n = defaultdict(int)
    hours_seen: set[int] = set()
    for r in rows:
        t = r.get("time") or ""
        if t[:10] != day:
            continue
        ip = r.get("remote_addr") or ""
        if ip in SELF_IPS:
            continue
        ua = r.get("http_user_agent") or ""
        req = r.get("request") or ""
        st = r.get("status", 0)
        try:
            hours_seen.add(int(t[11:13]))
        except ValueError:
            pass
        is_owner = ip in owner
        if "POST /mcp" in req and ua.startswith("claude-code/"):
            cc_ips.add(ip)
            ep_ips[entrypoint_group(ua)].add(ip)
            if is_plugin_connector_request(req):
                plugin_ips.add(ip)
            n["cc_reqs"] += 1
            if st == 400:
                n["cc_sessions"] += 1
            if is_owner:
                n["owner_cc_reqs"] += 1
                if st == 400:
                    n["owner_cc_sessions"] += 1
        if "Claude-User" in ua:
            n["claudeai_reqs"] += 1
            cai_ips.add(ip)
        # Codex, not Claude Code: counted on its own, kept out of hook_*/preinstall_*.
        codex = is_codex_plugin_request(ua)
        if codex and not is_owner:
            codex_ips.add(ip)
            n["codex_plugin_reqs"] += 1
        if not codex and ua.startswith("agentavow-precheck/"):
            hook_ips.add(ip)
            n["hook_reqs"] += 1
            hook_versions[ua.split()[0].split("/", 1)[1]] += 1
            if is_owner:
                n["owner_hook_reqs"] += 1
        if ua.startswith("agentavow-active/"):
            active_ips.add(ip)
        if ua.startswith("agentavow-gate/"):
            gate_ips.add(ip)
        if ua.startswith("agentavow-tool-gate/"):
            tool_gate_ips.add(ip)
            n["tool_gate_reqs"] += 1
        if st in (200, 304) and is_card_request(req):
            card_ips.add(ip)
            n["a2a_card_fetches"] += 1
        if not codex and ua.startswith(("agentavow-pre_install/", "agentavow-preinstall/")):
            pre_ips.add(ip)
            n["preinstall_reqs"] += 1
        if "/api/v1/public/scan" in req and st == 200 and " /api/v1/public/scan/" in req:
            if "/badge" in req:
                n["badges_200"] += 1
            else:
                n["scans_200"] += 1
                if is_owner:
                    n["owner_scans_200"] += 1

    # New machines vs the rolling 30-day hashed set (no raw IPs stored). Each entry is
    # [first_seen, last_seen]; a machine is "new" on the day it was first seen, which keeps
    # a re-run of any past day idempotent whatever order days were processed in.
    seen_raw = _load_seen()
    cutoff = (datetime.strptime(day, "%Y-%m-%d") - timedelta(days=SEEN_WINDOW_DAYS)).strftime("%Y-%m-%d")
    seen: dict[str, list[str]] = {}
    for h, v in seen_raw.items():
        first, last = (v if isinstance(v, list) and len(v) == 2 else [str(v), str(v)])
        if last >= cutoff:
            seen[h] = [first, last]
    new = 0
    for ip in cc_ips:
        h = hashlib.sha256(f"{salt}|{ip}".encode()).hexdigest()[:24]
        first, last = seen.get(h, [day, day])
        first = min(first, day)
        last = max(last, day)
        seen[h] = [first, last]
        if first == day:
            new += 1
    def machine(ip: str) -> str:
        return hashlib.sha256(f"{salt}|{ip}".encode()).hexdigest()[:24]

    week_ago = (datetime.strptime(day, "%Y-%m-%d") - timedelta(days=7)).strftime("%Y-%m-%d")
    checked_last = {h: d for h, d in _load_checked().items() if d >= week_ago}
    for ip in hook_ips | pre_ips:
        h = machine(ip)
        checked_last[h] = max(checked_last.get(h, day), day)
    owner_h = {machine(ip) for ip in owner}
    codex_last = {h: d for h, d in _load_json(CODEX_CHECKED_PATH).items()
                  if isinstance(d, str) and d >= week_ago}
    for ip in codex_ips:
        h = machine(ip)
        codex_last[h] = max(codex_last.get(h, day), day)
    codex_start = (datetime.strptime(day, "%Y-%m-%d") - timedelta(days=6)).strftime(
        "%Y-%m-%d")
    today_h = {machine(ip) for ip in cc_ips}
    checked_today_h = {machine(ip) for ip in hook_ips | pre_ips}
    reach = _reach_fields(seen, checked_last, today_h, day, owner_h)
    cloud = _rolling(_load_json(CLOUD_PATH), day, SEEN_WINDOW_DAYS)
    for ip in ep_ips["cloud"]:
        cloud[machine(ip)] = day
    first_checked = _rolling(_load_json(FIRST_CHECKED_PATH), day, FIRST_CHECKED_WINDOW_DAYS)
    for h in checked_today_h:
        first_checked[h] = min(first_checked.get(h, day), day)
    activation = _activation_fields(
        seen, checked_last, first_checked, set(cloud), today_h, checked_today_h, day, owner_h)
    first_plugin = _rolling(_load_json(FIRST_PLUGIN_PATH), day, FIRST_CHECKED_WINDOW_DAYS)
    for h, d in first_checked.items():  # seeds the file on its first run
        first_plugin[h] = min(first_plugin.get(h, d), d)
    for h in {machine(ip) for ip in plugin_ips | active_ips}:
        first_plugin[h] = min(first_plugin.get(h, day), day)
    activation.update(_cohort_split_fields(seen, first_plugin, today_h, day, owner_h))
    for g in ENTRYPOINT_GROUPS:
        activation[f"cc_machines_{g}"] = len(ep_ips[g] - owner)
        activation[f"checked_machines_{g}"] = len((ep_ips[g] & (hook_ips | pre_ips)) - owner)
    activation["cc_machines_plugin"] = len(plugin_ips - owner)
    activation["checked_machines_plugin"] = len((plugin_ips & (hook_ips | pre_ips)) - owner)
    os.makedirs(DATA, exist_ok=True)
    _write_json(SEEN_PATH, seen)
    _write_json(CHECKED_PATH, checked_last)
    _write_json(CLOUD_PATH, cloud)
    _write_json(FIRST_CHECKED_PATH, first_checked)
    _write_json(CODEX_CHECKED_PATH, codex_last)
    _write_json(FIRST_PLUGIN_PATH, first_plugin)

    row = {
        "day": day,
        "cc_machines": len(cc_ips), "cc_new_machines_30d": new,
        "cc_reqs": n["cc_reqs"], "cc_sessions": n["cc_sessions"],
        "claudeai_reqs": n["claudeai_reqs"], "claudeai_ips": len(cai_ips),
        "hook_machines_nginx": len(hook_ips), "hook_reqs": n["hook_reqs"],
        "hook_top_version": max(hook_versions, key=hook_versions.get) if hook_versions else "",
        "gate_machines": len(gate_ips), "preinstall_machines": len(pre_ips),
        "tool_gate_machines": len(tool_gate_ips), "tool_gate_reqs": n["tool_gate_reqs"],
        "a2a_card_fetches": n["a2a_card_fetches"], "a2a_card_fetchers": len(card_ips),
        "scans_200": n["scans_200"], "badges_200": n["badges_200"],
        "owner_cc_reqs": n["owner_cc_reqs"], "owner_cc_sessions": n["owner_cc_sessions"],
        "owner_hook_reqs": n["owner_hook_reqs"], "owner_scans_200": n["owner_scans_200"],
        "cc_machines_excl_owner": len(cc_ips - owner),
        "hook_machines_excl_owner": len(hook_ips - owner),
        "checked_machines": len(hook_ips | pre_ips),
        "checked_machines_excl_owner": len((hook_ips | pre_ips) - owner),
        "preinstall_reqs": n["preinstall_reqs"],
        "codex_plugin_machines": len(codex_ips),
        "codex_plugin_reqs": n["codex_plugin_reqs"],
        "codex_checked_machines_7d": sum(
            1 for h, d in codex_last.items() if d >= codex_start and h not in owner_h),
        "log_complete": int(bool(hours_seen) and min(hours_seen) == 0 and max(hours_seen) == 23),
        **reach,
        **activation,
    }
    # Redis names the surface "claude-code"; the CSV column is calls_claude_code.
    rc = _redis_counts(day)
    row.update({k.replace("-", "_"): ("" if v is None else v) for k, v in rc.items()
                if k.replace("-", "_") in COLUMNS})
    row.update(_cc_sessions_fields(rc, day))
    for c in COLUMNS:
        row.setdefault(c, "")
    return row


REDIS_WRITE_PROGRAM = r"""
import asyncio, json, sys
from src.redis_client import get_redis
day = sys.argv[1]
row = json.loads(sys.stdin.read())
async def main():
    r = get_redis()
    key = f"ag:metrics:traffic:{day}"
    await r.delete(key)
    await r.hset(key, mapping={k: str(v) for k, v in row.items()})
    # no expiry: this is the durable copy the admin dashboard reads
    await r.sadd("ag:metrics:traffic:days", day)
    print("ok")
asyncio.run(main())
"""


def write_redis(row: dict) -> bool:
    """Mirror the row into Redis (hash ``ag:metrics:traffic:<day>``, no TTL) so the admin
    dashboard can show the series without reading host files. Best-effort."""
    try:
        proc = subprocess.run(
            ["docker", "exec", "-i", "-w", "/app", BACKEND_CONTAINER, "python", "-c",
             REDIS_WRITE_PROGRAM, row["day"]],
            input=json.dumps(row).encode(), capture_output=True, timeout=120,
        )
        return proc.stdout.decode().strip().endswith("ok")
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write(f"redis mirror failed: {exc}\n")
        return False


def write_row(row: dict, path: str = CSV_PATH) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    existing: list[dict] = []
    if os.path.exists(path):
        with open(path, newline="") as fh:
            existing = [r for r in csv.DictReader(fh) if r.get("day") != row["day"]]
    existing.append(row)
    existing.sort(key=lambda r: r["day"])
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=COLUMNS, extrasaction="ignore")
    w.writeheader()
    for r in existing:
        w.writerow({c: r.get(c, "") for c in COLUMNS})
    _write_atomic(path, buf.getvalue())


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--day", help="UTC day YYYY-MM-DD (default: yesterday)")
    ap.add_argument("--since-hours", type=int, default=72,
                    help="how far back to read docker logs (default 72; raise to backfill)")
    ap.add_argument("--csv", default=CSV_PATH)
    a = ap.parse_args()
    day = a.day or (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%d")
    row = snapshot(day, a.since_hours)
    write_row(row, a.csv)
    row["redis_mirrored"] = write_redis(row)
    print(json.dumps(row, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
