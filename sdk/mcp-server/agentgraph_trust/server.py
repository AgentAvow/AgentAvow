"""AgentAvow Trust MCP Server (stdio).

A local/stdio MCP server that mirrors the flagship remote connector at
https://agentavow.com/mcp: the same read-only, anonymous TRUST tools, calling
AgentAvow's own public API and returning the SAME contract (0-100 trust score, findings,
the Certified mark, signed attestation links) led by the three-phrase answer every
AgentAvow surface leads with:
``decision`` = safe ("Safe to connect") | review ("Review before you connect") |
do_not_connect ("Do not connect"), with ``decision_reason``.

Consistency by construction: the verdict/verdict_reason/score are read straight from the
public API response (which derives them from src/scanner/verdict.py) — this server never
computes its own, so it can never disagree with the website or the remote connector.

Distributed on PyPI as `agentavow-trust` and in the MCP registry as
`com.agentavow/agentavow-trust`. Run with `uvx agentavow-trust`.

Env:
- AGENTAVOW_URL  — API/site base (default https://agentavow.com). AGENTGRAPH_URL still
  honored for back-compat.
- AGENTAVOW_NO_WATCH_LINE — set to 1 to never add the "Watch it →" line.
"""
from __future__ import annotations

import asyncio
import hashlib
import html
import json
import math
import os
import pathlib
import re
import sys
import time
import unicodedata
from typing import Any
from urllib.parse import quote, urlsplit

from .endpoint import (
    _PREFIXED_KEY_RE,
    _STILL_ENCODED_RE,
    _UUID_RE,
    _WHOLE_KEY_RE,
    CredentialedURLError,
    PrivateURLError,
    UnparseableURLError,
    _looks_like_key,
    sendable,
    tidy_name,
    valid_name,
    valid_version,
)
from .plain import plain_text, plain_values

# Base URL for the AgentAvow API/site. Default is the current domain; the old env name
# (AGENTGRAPH_URL) is still honored so existing configs keep working.
_BASE_URL = (
    os.environ.get("AGENTAVOW_URL")
    or os.environ.get("AGENTGRAPH_URL")
    or "https://agentavow.com"
).rstrip("/")
_WEB_BASE = _BASE_URL

_VERSION = "0.7.1"

# Package-surface aliases, mirroring the public API + the remote connector.
_SURFACE_ALIASES = {
    "python": "pypi", "pip": "pypi",
    "crate": "crates", "cargo": "crates", "rust": "crates",
    "hf": "huggingface", "hugging_face": "huggingface", "hugging-face": "huggingface",
    "container": "docker", "oci": "docker", "image": "docker", "dockerhub": "docker",
}
_SURFACES = ("npm", "pypi", "crates", "huggingface", "docker")


def _api_url(path: str) -> str:
    return f"{_BASE_URL}/api/v1{path}"


async def _http_get(path: str, params: dict | None = None) -> dict:
    """GET the public API. Timeout sits above the API's ~90s scan budget so we receive
    its graceful 503 rather than tearing the connection down first."""
    import httpx

    async with httpx.AsyncClient(timeout=110.0) as client:
        resp = await client.get(_api_url(path), params=params)
        resp.raise_for_status()
        if resp.status_code == 202:
            # A 202 body is {state: checking, retry_after, ...} or {status: queued, ...}:
            # the first scan is still running. Never a result (reading it as one would
            # show an empty grade), so raise, as the remote connector does.
            raise ScanStillChecking(_retry_after(resp), _body_or_none(resp))
        return resp.json()


_DEFAULT_RETRY_AFTER = 30


class ScanStillChecking(Exception):  # noqa: N818 (a state, not a failure)
    """The API answered 202: a first scan is still running in the background. ``body``
    can already carry the answer of the repo's skills (``effective_decision``)."""

    def __init__(self, retry_after: int = _DEFAULT_RETRY_AFTER, body: dict | None = None):
        super().__init__("still checking")
        self.retry_after = retry_after
        self.body = body


def _body_or_none(resp: Any) -> dict | None:
    try:
        body = resp.json()
    except Exception:  # noqa: BLE001
        return None
    return body if isinstance(body, dict) else None


def _retry_after(resp: Any) -> int:
    """Seconds to wait, from the 202 body's retry_after or the Retry-After header."""
    candidates = [(_body_or_none(resp) or {}).get("retry_after"),
                  resp.headers.get("Retry-After")]
    for v in candidates:
        try:
            n = int(v)
        except (TypeError, ValueError):
            continue
        if 0 < n <= 3600:
            return n
    return _DEFAULT_RETRY_AFTER


def _still_checking(target: str, e: ScanStillChecking) -> dict:
    early = _skills_lead(e.body or {}, None)
    if early and early[0] != "safe":
        # The skills' answer is in before the repository's own: say it now.
        decision, reason, _final, score = early
        return _error(f"{_DECISION_PHRASES[decision]} — {reason}. {_skills_score(score)}"
                      f"Still checking the repository {target} itself; ask again in about "
                      f"{e.retry_after} seconds.")
    return _error(f"Still checking {target}; ask again in about {e.retry_after} seconds. "
                  "The first check of this target is still running, and the result is "
                  "cached once ready. Not checked yet is neither safe nor unsafe.")


def _seg(x: str) -> str:
    """One URL path segment, fully encoded (a '/' or '?' cannot reach another route)."""
    return quote(x, safe="")


# --------------------------------------------------------------------------- #
# response shaping (reads the API's own verdict — never recomputed here)
# --------------------------------------------------------------------------- #
def _findings_counts(data: dict) -> tuple[int, int, int]:
    f = data.get("findings") or {}
    items = f.get("items") or []
    crit = f.get("critical")
    high = f.get("high")
    if not isinstance(crit, int):
        crit = sum(1 for i in items if i.get("severity") == "critical")
    if not isinstance(high, int):
        high = sum(1 for i in items if i.get("severity") == "high")
    total = f.get("total")
    if not isinstance(total, int):
        total = len(items)
    return crit, high, total


def _top_findings(data: dict, limit: int = 5) -> list[dict]:
    """A small sample of findings, most-severe first (the API returns items already
    severity-sorted). Data only — the human summary lives in `summary`."""
    items = (data.get("findings") or {}).get("items") or []
    out = []
    for it in items[:limit]:
        out.append({
            "severity": it.get("severity"),
            "category": it.get("category"),
            "what": plain_text(it.get("name"), 160) or None,
            "where": plain_text(it.get("file_path") or it.get("file") or it.get("location")),
        })
    return out


def _incident(ih: dict) -> dict | None:
    """Compact the API's incident_history (OSV MAL-) into the EXACT SAME shape the remote
    connector emits — key `incident`, nested `latest` — so the two MCP surfaces cannot
    diverge and a consumer reading one contract never silently misses the compromise flag
    on the other. Context only, never scored. None when there is no known compromise."""
    if not ih.get("has_incident"):
        return None
    incs = ih.get("incidents") or []
    latest = incs[0] if incs else {}
    return {
        "known_compromise": True,
        "current_version_affected": bool(ih.get("current_version_affected")),
        "count": ih.get("count") or len(incs),
        "latest": plain_values({
            "id": latest.get("id"),
            "summary": latest.get("summary"),
            "published": latest.get("published"),
        }),
    }


# The three headline phrases (src/trust_tiers.py DECISIONS in the main repo).
_DECISION_PHRASES = {
    "safe": "Safe to connect",
    "review": "Review before you connect",
    "do_not_connect": "Do not connect",
}


def _decision(data: dict) -> tuple[str, str, bool]:
    """(decision, reason, final) — the API's own fields; an older API response without
    them falls back to the same rule over the counts it carries (critical → do not
    connect; high or a score under 51 → review; else safe)."""
    dec = data.get("decision")
    if dec in _DECISION_PHRASES:
        return dec, plain_text(data.get("decision_reason")), data.get("decision_final") is not False
    if isinstance(dec, str) and dec:  # "not_checked", or a word this version doesn't know
        return "review", "AgentAvow has no answer for it yet", False
    crit, high, _ = _findings_counts(data)
    score = int(data.get("trust_score") or 0)
    if crit:
        return "do_not_connect", f"{crit} critical finding(s)", True
    if high:
        return "review", f"{high} high finding(s)", True
    if score < 51:
        return "review", f"trust score {score}/100 is under 51", True
    return "safe", "no critical or high findings", True


_DECISION_RANK = {"safe": 0, "review": 1, "do_not_connect": 2}


def _skills_lead(data: dict, own: str | None) -> tuple[str, str, bool, int | None] | None:
    """(decision, reason, final, trust score) of the repo's agent skills when their answer
    is worse than ``own``, the repository's (None: not in yet); else None. The API's
    ``effective_decision`` is unsigned, so it only ever makes the answer stricter."""
    eff = data.get("effective_decision")
    if not isinstance(eff, str) or eff not in _DECISION_RANK:
        return None
    if own is not None and _DECISION_RANK[eff] <= _DECISION_RANK[own]:
        return None
    skills = data.get("skill_collection")
    skills = skills if isinstance(skills, dict) else {}
    score = skills.get("trust_score")
    if isinstance(score, bool) or not isinstance(score, (int, float)) or not 0 <= score <= 100:
        score = None
    reason = plain_text(data.get("effective_reason")) or "one of its skills has a worse answer"
    return (eff, reason, skills.get("decision_final") is not False,
            None if score is None else int(score))


def _skills_score(score: int | None) -> str:
    return "" if score is None else f"Its skills' trust score {score}/100. "


_REASON_BLURB = {
    "skill_answer": "held back by one of its skills, whose answer is worse than the "
                    "repository's own",
    "clean": "no critical/high findings and above the safe bar",
    "blocking_findings": "held back by a critical/high finding — review before connecting",
    "thin_coverage": "no risks found, but little code to inspect — coverage cap, not risk",
    "low_signals": "no risks found; non-finding signals (maintainer/provenance/adoption) "
                   "held the score down",
}


def _compact_int(n: int) -> str:
    """12345 → '12.3k', 2500000 → '2.5M' (the remote connector's spelling)."""
    for div, suffix in ((1_000_000_000, "B"), (1_000_000, "M"), (1_000, "k")):
        if n >= div:
            return f"{n / div:.1f}".rstrip("0").rstrip(".") + suffix
    return str(n)


def _adoption_clause(adoption: dict | None, target_type: str) -> str:
    """The adoption score in words. Trust and adoption always travel together: when
    there is no public usage data the clause says so, it is never dropped."""
    if isinstance(adoption, dict) and adoption.get("count"):
        used = f"{_compact_int(int(adoption['count']))} {adoption.get('unit') or ''}".strip()
        return f"Adoption {adoption.get('score_0_100') or 0}/100 ({used})."
    if target_type == "mcp":
        # A hosted endpoint has no registry downloads or stars to count. Say that, not
        # "new": a widely used server would otherwise read as unproven.
        return "Adoption: no public data for a hosted endpoint."
    return "Adoption: new (no established public data yet)."


def _scan_result(data: dict, target: str, target_type: str,
                 report_url: str, api_path: str, adoption: dict | None = None) -> dict:
    """Build the stable scan contract, matching the remote connector's structuredContent.
    verdict / verdict_reason / trust_score come straight from the API. ``adoption`` is
    {count, unit, score_0_100} from the adoption API, or None when there is none.

    When a repo's skills have a worse answer than the repo, that answer leads with its own
    reason and score. ``trust_score`` and ``tier`` stay the repository's (the signed ones),
    labelled as such in ``summary``, and the repo's own answer is under ``repository``."""
    crit, high, total = _findings_counts(data)
    score = max(0, min(100, int(data.get("trust_score") or 0)))
    incident = _incident(data.get("incident_history") or {})
    verdict = data.get("verdict") or "needs_review"
    reason = data.get("verdict_reason") or "low_signals"
    certified = bool((data.get("certified") or {}).get("eligible"))
    decision, decision_reason, decision_final = _decision(data)
    # The Certified MARK is the API's display rule (eligible AND Safe to connect AND
    # final AND score >= 81 AND not thin); an older response without it shows no mark.
    tier = f" (tier {data.get('trust_tier')})." if data.get("trust_tier") else "."
    trust = f"Trust {score}/100{tier}"
    extra: dict = {}
    lead = _skills_lead(data, decision)
    if lead:
        extra = {
            "repository": {"decision": decision, "decision_reason": decision_reason,
                           "trust_score": score},
            "skills": {"decision": lead[0], "trust_score": lead[3],
                       "report_url": report_url.replace("/check/", "/check/skill/", 1)},
        }
        trust = (f"{_skills_score(lead[3])}The repository itself: "
                 f"{_DECISION_PHRASES[decision]} — {decision_reason}, trust {score}/100{tier}")
        decision, decision_reason, decision_final = lead[0], lead[1], decision_final and lead[2]
        verdict, reason = "needs_review", "skill_answer"
    # The mark only ever sits beside Safe to connect.
    mark = data.get("certified_mark") is True and decision == "safe"
    phrase = _DECISION_PHRASES[decision] + (" · Certified" if mark else "")
    headline = (f"{phrase} — {decision_reason}. {trust} "
                f"{_adoption_clause(adoption, target_type)}")
    dep = data.get("deprecation")
    gaps = data.get("coverage_gaps")
    return {
        "target": target,
        "scanned_at": _str_or_none(data.get("scanned_at")),
        "target_type": target_type,
        "trust_score": score,          # 0-100 (no letter grade in the external contract)
        "tier": _str_or_none(data.get("trust_tier")),
        "verdict": verdict,            # safe | needs_review
        "verdict_reason": reason,      # clean | blocking_findings | thin_coverage | low_signals
        # The three-phrase headline (lead with it): safe | review | do_not_connect.
        "decision": decision,
        "decision_phrase": _DECISION_PHRASES[decision],
        "decision_reason": decision_reason,
        "decision_final": decision_final,
        "summary": headline,
        "verdict_note": _REASON_BLURB.get(reason, reason),
        "critical": crit,
        "high": high,
        "findings_total": total,
        "static_findings_total": total,
        "package_version": _str_or_none(plain_values(
            data.get("package_version")
            or (data.get("surface_detail") or data.get("artifact_scan") or {}).get("version"),
            160)),
        "published_at": _str_or_none(data.get("published_at")),
        "deprecated": _str_or_none(plain_values(dep, 300)),
        "not_checked": [str(n) for n in (data.get("not_checked") or [])
                        if isinstance(n, str)],
        "coverage_gaps": gaps if isinstance(gaps, dict) else {},
        "subscores": {k: v for k, v in (data.get("category_scores") or {}).items()
                      if v is None or (isinstance(v, (int, float))
                                       and not isinstance(v, bool))},
        "top_findings": _top_findings(data),
        # certified.eligible matches the signed attestation (the output schema says so), so
        # it stays as signed even when a skill's worse answer leads; certified_mark carries
        # the display rule, same as the remote connector, and is false then.
        "certified": certified,
        "certified_mark": mark,
        "incident": incident,  # context only — same key+shape as the remote connector
        # The adoption score, same shape as the remote connector ({count, unit,
        # score_0_100}, or null when there is no public usage data). Never an input to
        # the decision.
        "adoption": adoption if isinstance(adoption, dict) else None,
        "signed": bool(data.get("jws")),
        "cached": bool(data.get("cached")),
        "report_url": report_url,
        "report_json_url": f"{_WEB_BASE}{api_path}",
        "verify_url": f"{_WEB_BASE}/verify",
        **extra,
    }


def _str_or_none(v: Any) -> str | None:
    return v if isinstance(v, str) and v else None


def _error(msg: str) -> dict:
    return {"error": msg}


def _answer_text(r: dict) -> str:
    """The scan answer in words, for the first text block. Line 1 is the whole answer:
    the phrase and its reason, then both scores (trust and adoption), so it survives a
    client that relays only one line. A server matched by name gets one disclosure line
    before it. The JSON follows in its own block."""
    lines = []
    m = r.get("matched_by_name")
    if isinstance(m, dict):
        lines.append(f"Matched '{m.get('query')}' by name to {m.get('name')} ({m.get('url')}) "
                     "in the AgentAvow catalog. If that is not the server you connected, "
                     "pass its URL.")
    lines.append(str(r.get("summary") or ""))
    checked = f"Checked: {r.get('target')}"
    if r.get("package_version"):
        checked += f" (version {r['package_version']})"
    lines.append(checked)
    if r.get("not_checked"):
        lines.append("Not checked: " + "; ".join(r["not_checked"])
                     + ". A clean result covers only what was read.")
    if r.get("decision_final") is False:
        lines.append("The behavioral sandbox is still running; this answer can change.")
    incident = r.get("incident")
    if isinstance(incident, dict):
        latest = incident.get("latest") or {}
        lines.append("Known past compromise: " + str(latest.get("id") or "see report")
                     + (" (affects this version)" if incident.get("current_version_affected")
                        else "") + ".")
    if r.get("deprecated"):
        lines.append(f"Deprecated by its maintainer: {r['deprecated']}")
    tops = r.get("top_findings") or []
    if tops:
        t = tops[0]
        where = f" ({t['where']})" if t.get("where") else ""
        lines.append(f"Top finding: {t.get('severity') or 'finding'}: {t.get('what')}{where}")
    if isinstance(r.get("skills"), dict):
        lines.append(f"Its skills' report: {r['skills'].get('report_url')}")
    lines.append(f"Full report: {r.get('report_url')}")
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# adoption score (real use: downloads, dependents, stars) — never an input to the answer
# --------------------------------------------------------------------------- #
_ADOPTION_TIMEOUT_S = 6.0


async def _adoption(surface: str, owner: str, repo: str) -> dict | None:
    """{count, unit, score_0_100} from the public adoption API, or None when there is no
    usage count. Best-effort with a short timeout: it never delays or breaks a scan."""
    try:
        d = await asyncio.wait_for(
            _http_get("/public/scan/adoption",
                      params={"surface": surface, "owner": owner, "repo": repo}),
            timeout=_ADOPTION_TIMEOUT_S)
    except Exception:  # noqa: BLE001 — fail open (a cancel still propagates)
        return None
    head = d.get("headline") if isinstance(d, dict) else None
    count = head.get("count") if isinstance(head, dict) else None
    if not isinstance(count, int) or isinstance(count, bool) or count <= 0:
        return None
    score = d.get("adoption_score_100")
    if isinstance(score, bool) or not isinstance(score, (int, float)):
        score = 0
    return {"count": count, "unit": str(head.get("unit") or ""),
            "score_0_100": max(0, min(100, int(round(score))))}


async def _scan_with_adoption(path: str, params: dict | None,
                              surface: str, owner: str, repo: str) -> tuple[dict, dict | None]:
    """The scan and the adoption lookup side by side; the adoption task is dropped if
    the scan fails."""
    task = asyncio.ensure_future(_adoption(surface, owner, repo))
    try:
        data = await _http_get(path, params=params)
    except BaseException:
        task.cancel()
        raise
    return data, await task


# --------------------------------------------------------------------------- #
# the watch line: on a Review or Do not connect answer for a tool AgentAvow can watch,
# one line linking its report page with the Watch box open (the remote connector's
# words, src/bridges/mcp_streamable.py WATCH_LINE_LEAD). A stdio server sees no network,
# so the cap is per machine: once per tool per day, kept in a small file under the
# user's cache dir. No line when that file cannot be written (fails closed).
# --------------------------------------------------------------------------- #
WATCH_LINE_LEAD = "Get an email if this tool changes or its answer moves: Watch it → "
_WATCHABLE_TARGET_TYPES = frozenset({"github", "npm", "pypi", "docker", "mcp"})
_WATCH_SHOWN_NAME = "watch-shown.json"
_WATCH_SHOWN_MAX = 500
_DEFAULT_SOURCE = "pypi-mcp"

# The MCP client, from initialize's clientInfo.name, as a utm_source. Order matters:
# "claude-code" before "claude", "codex" before "openai", "cursor" before "vscode"
# (Cursor's client name is "cursor-vscode").
_CLIENT_SOURCES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("codex", ("codex",)),
    ("claude-code", ("claude-code", "claude code", "claudecode")),
    ("cursor", ("cursor",)),
    ("vscode", ("vscode", "visual studio code")),
    ("windsurf", ("windsurf",)),
    ("grok", ("grok",)),
    ("gemini", ("gemini",)),
    ("goose", ("goose",)),
    ("claude", ("claude", "anthropic")),
    ("openai", ("openai", "chatgpt")),
)
_CLIENT: dict = {"source": None}


def _client_source(client_name: object) -> str | None:
    """utm_source for a clientInfo.name, or None when the client is not one we know."""
    name = str(client_name or "").lower()
    for source, needles in _CLIENT_SOURCES:
        if any(n in name for n in needles):
            return source
    return None


def _state_dir() -> pathlib.Path:
    """This server's own cache folder (never ~/.cache/agentavow, the plugin's)."""
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or str(pathlib.Path.home() / "AppData" / "Local")
    else:
        base = os.environ.get("XDG_CACHE_HOME") or ""
        if not os.path.isabs(base):
            base = str(pathlib.Path.home() / ".cache")
    return pathlib.Path(base) / "agentavow-mcp"


def watch_url(report_url: str, source: str) -> str:
    """The report page with the Watch box open. A report URL can already carry a query
    (?endpoint=, ?version=), so the tags join it with & then."""
    sep = "&" if "?" in report_url else "?"
    return (f"{report_url}{sep}watch=1&utm_source={source}&utm_medium=watch_line"
            f"&utm_content={_DEFAULT_SOURCE}")


def _watchable(r: object) -> str | None:
    """The report URL of a Review or Do not connect answer for a tool that can be
    watched, else None."""
    if not isinstance(r, dict) or r.get("decision") not in ("review", "do_not_connect"):
        return None
    if r.get("target_type") not in _WATCHABLE_TARGET_TYPES:
        return None
    url = r.get("report_url")
    if not isinstance(url, str) or not url.startswith(_WEB_BASE + "/check/"):
        return None
    return url


def _watch_line_once(r: object, now: float | None = None,
                     folder: pathlib.Path | None = None) -> str | None:
    """The watch line for this answer, or None: not watchable, turned off, already
    shown for this tool today on this machine, or the day could not be written down
    (no line rather than one on every call). Fails closed."""
    try:
        if os.environ.get("AGENTAVOW_NO_WATCH_LINE", "").strip().lower() in (
                "1", "true", "yes", "on"):
            return None
        url = _watchable(r)
        if url is None:
            return None
        day = time.strftime("%Y-%m-%d", time.gmtime(time.time() if now is None else now))
        key = hashlib.sha256(url.lower().encode("utf-8", "ignore")).hexdigest()[:32]
        path = (_state_dir() if folder is None else folder) / _WATCH_SHOWN_NAME
        try:
            shown = json.loads(path.read_text(encoding="utf-8"))
            shown = shown if isinstance(shown, dict) else {}
        except Exception:  # noqa: BLE001 — missing or unreadable: start over
            shown = {}
        if shown.get(key) == day:
            return None
        shown = {k: v for k, v in shown.items() if v == day and isinstance(k, str)}
        if len(shown) >= _WATCH_SHOWN_MAX:
            return None
        shown[key] = day
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
        tmp.write_text(json.dumps(shown), encoding="utf-8")
        os.replace(tmp, path)
        return WATCH_LINE_LEAD + watch_url(url, _CLIENT.get("source") or _DEFAULT_SOURCE)
    except Exception:  # noqa: BLE001 — any failure: no line
        return None


# --------------------------------------------------------------------------- #
# MCP server NAMES → endpoint URLs (claude.ai and other hosts never show a connector's
# URL). The same two steps as the remote connector: a reviewed map of common vendor
# connectors first, then the AgentAvow catalog of scanned MCP servers.
# --------------------------------------------------------------------------- #
# A copy of KNOWN_CONNECTORS in src/bridges/mcp_connector_sources.py (the main repo's
# tests/test_mcp_package_tools_match_remote.py fails if the two drift). normalized name
# → (vendor, endpoint or None, company). None: a common connector with no endpoint or
# vendor source that can be named with certainty, answered with a next step, never a
# guess (the catalog holds many third-party servers named after the same vendor).
_KNOWN_CONNECTORS: dict[str, tuple[str, str | None, str]] = {
    "notion": ("Notion", "https://mcp.notion.com/mcp", "Notion"),
    "linear": ("Linear", "https://mcp.linear.app/mcp", "Linear"),
    "github": ("GitHub", "https://api.githubcopilot.com/mcp/", "GitHub"),
    "sentry": ("Sentry", "https://mcp.sentry.dev/mcp", "Sentry"),
    "atlassian": ("Atlassian", "https://mcp.atlassian.com/v2/mcp", "Atlassian"),
    "atlassianrovo": ("Atlassian", "https://mcp.atlassian.com/v2/mcp", "Atlassian"),
    "jira": ("Atlassian", "https://mcp.atlassian.com/v2/mcp", "Atlassian"),
    "confluence": ("Atlassian", "https://mcp.atlassian.com/v2/mcp", "Atlassian"),
    "neon": ("Neon", "https://mcp.neon.tech/mcp", "Neon"),
    "supabase": ("Supabase", "https://mcp.supabase.com/mcp", "Supabase"),
    "huggingface": ("Hugging Face", "https://huggingface.co/mcp", "Hugging Face"),
    "stripe": ("Stripe", "https://mcp.stripe.com", "Stripe"),
    "square": ("Square", "https://mcp.squareup.com/mcp", "Square"),
    "deepwiki": ("DeepWiki", "https://mcp.deepwiki.com/mcp", "Cognition"),
    "context7": ("Context7", "https://mcp.context7.com/mcp", "Upstash"),
    "googledrive": ("Google Drive", None, "Google"),
    "gdrive": ("Google Drive", None, "Google"),
    "gmail": ("Gmail", None, "Google"),
    "googlecalendar": ("Google Calendar", None, "Google"),
    "gcal": ("Google Calendar", None, "Google"),
    "slack": ("Slack", None, "Slack"),
    "asana": ("Asana", None, "Asana"),
}
# Words people add to a connector's name that do not change which connector it is.
_NAME_SUFFIXES = ("mcpserver", "connector", "server", "mcp", "app")
_NAME_LOOKUP_TIMEOUT_S = 15.0


def _norm_name(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", (s or "").lower())


_HOST_PREFIXES = ("mcp.", "www.", "api.")


def _host_label(endpoint_url: object) -> str:
    """The registrable label of an https endpoint's host ('https://mcp.deepwiki.com/mcp'
    → 'deepwiki'), compared to a normalized name as is. One leading mcp./www./api. is
    dropped; then the host must be exactly '<label>.<tld>' with a plain ASCII [a-z0-9]+
    label. '' for anything else: not https, no host, an IP address, a free subdomain
    (x.vercel.app, x.github.io), a multi-part suffix (x.co.uk), a hyphen or punycode
    (deep-wiki.com, xn--…), or a non-ASCII (IDN) label, so none of those can be steered
    to match a name. Same rule as the remote connector."""
    try:
        parts = urlsplit(str(endpoint_url or "").strip())
        host = (parts.hostname or "").lower().rstrip(".")
        scheme = parts.scheme.lower()
    except ValueError:
        return ""
    if scheme != "https" or not host or ":" in host or host.replace(".", "").isdigit():
        return ""
    for prefix in _HOST_PREFIXES:
        if host.startswith(prefix):
            host = host[len(prefix):]
            break
    labels = host.split(".")
    if len(labels) != 2:
        return ""
    label = labels[0]
    return label if re.fullmatch(r"[a-z0-9]+", label) else ""


def _known_connector(name: str) -> tuple[str, str | None, str] | None:
    """A connector name ('Notion', 'GitHub MCP', 'Google Drive connector') → the
    reviewed entry, or None. Exact normalized match only (after dropping filler
    suffixes), so a server whose name merely contains a vendor's name never matches."""
    key = _norm_name(name)
    for _ in range(3):  # "github mcp server app" → "github"
        if key in _KNOWN_CONNECTORS:
            return _KNOWN_CONNECTORS[key]
        for suffix in _NAME_SUFFIXES:
            if key.endswith(suffix) and len(key) > len(suffix):
                key = key[: -len(suffix)]
                break
        else:
            break
    return _KNOWN_CONNECTORS.get(key)


async def _catalog_match(name: str) -> tuple[dict | None, list[dict]]:
    """A server NAME → its catalog row (the same public route and rule as the remote
    connector). Returns (row, candidates): the row only when exactly one row matches
    exactly (normalized name, the part of full_name after its last '/', or the
    registrable label of its https endpoint host, for rows named by their URL);
    otherwise None and up to five candidates so the person can pick. A single search
    hit that only contains the name is a candidate, never a match."""
    try:
        data = await asyncio.wait_for(
            _http_get("/public/scan-catalog", params={"surface": "mcp", "q": name, "limit": 8}),
            timeout=_NAME_LOOKUP_TIMEOUT_S)
    except Exception:  # noqa: BLE001 — no match rather than a failure
        return None, []
    rows = [r for r in ((data or {}).get("rows") or [])
            if isinstance(r, dict) and r.get("endpoint_url")]
    if not rows:
        return None, []
    want = _norm_name(name)
    exact = [r for r in rows if want and (
        _norm_name(str(r.get("name") or "")) == want
        or _norm_name(str(r.get("full_name") or "").rsplit("/", 1)[-1]) == want
        or _host_label(r.get("endpoint_url")) == want)]
    if len(exact) == 1:
        return exact[0], []
    return None, (exact or rows)[:5]


async def _resolve_mcp_name(name: str) -> tuple[str | None, list[dict]]:
    """(url, candidates), the remote connector's return shape (the main repo's parity
    test compares the two)."""
    row, candidates = await _catalog_match(name)
    return (str(row["endpoint_url"]) if row else None), candidates


def _url_shaped(raw: str) -> bool:
    """Input that is (part of) a URL, not a server name: it must never go to the
    catalog search as text, because a URL can carry a key."""
    if "://" in raw or raw.lower().startswith("mcp:"):
        return True
    if not any(ch.isspace() for ch in raw) and ("/" in raw or re.search(
            r"\.[A-Za-z]{2,24}(?::\d+)?$|^[\d.]+(?::\d+)?$|\.xn--", raw)):
        return True  # 'host/path', 'owner/repo', a bare host
    return any(c in raw for c in "/?#@=") and not _plain_name(raw)


def _name_not_resolved(name: str, candidates: list[dict]) -> str:
    lines = [f"Not scanned: I could not match '{name}' to one MCP server in the AgentAvow "
             "catalog."]
    if candidates:
        lines.append("Closest matches. Pass the endpoint_url of the right one to "
                     "scan_mcp_server:")
        for r in candidates:
            score = r.get("trust_score")
            lines.append(f"- {plain_text(r.get('name'), 160)}: {plain_text(r['endpoint_url'])}"
                         + (f" (AgentAvow {score}/100)" if isinstance(score, int) else ""))
    else:
        lines.append("Give me its https endpoint URL (in Claude Code: `claude mcp get "
                     "<name>`), or its npm / PyPI package name for scan_package.")
    return "\n".join(lines)


def _known_connector_without_endpoint(name: str, kc: tuple[str, str | None, str]) -> str:
    vendor, _endpoint, company = kc
    return (
        f"Not scanned: '{name}' looks like the {vendor} connector. It is an account "
        "connector, and AgentAvow has no public endpoint for it, or server source code "
        f"published by {company}, that it can match to that name with certainty, so it "
        "cannot check it from the name alone.\n"
        "Next step: give me its https endpoint URL (in claude.ai: Settings → Connectors "
        "shows it; in Claude Code: `claude mcp get <name>`). If you run a local server for "
        "it instead, pass its npm / PyPI package to scan_package or its source repo "
        "('owner/name') to scan_repo. Not scanned is neither safe nor unsafe."
    )


# Registry words often sent to scan_repo by mistake ("npm chalk", "npm/chalk"). Mapped to
# the scan_package registry so we nudge to the right tool instead of a format error.
_REG_ALIAS = {
    "npm": "npm", "pypi": "pypi", "pip": "pypi", "python": "pypi",
    "crates": "crates", "cargo": "crates", "rust": "crates",
    "docker": "docker", "oci": "docker", "image": "docker", "container": "docker",
    "hf": "huggingface", "huggingface": "huggingface", "hugging_face": "huggingface",
}


def _package_nudge(owner: str, repo: str, raw: str) -> str | None:
    """If a scan_repo input looks like a package coordinate, return a nudge toward
    scan_package (normalized registry + name); else None. Mirrors the remote connector."""
    if owner.lower() in _REG_ALIAS and repo:
        reg, name = _REG_ALIAS[owner.lower()], repo
    else:
        toks = (raw or "").strip().replace(":", " ").split()
        if len(toks) >= 2 and toks[0].lower() in _REG_ALIAS:
            reg, name = _REG_ALIAS[toks[0].lower()], toks[-1]
        else:
            return None
    if not valid_name(reg, tidy_name(reg, name)):
        name = "<name>"  # never repeat what isn't a name
    return (f"That looks like a package, not a GitHub repo. Use scan_package with "
            f"registry='{reg}', name='{name}' (e.g. the npm package chalk → "
            f"scan_package registry='npm', name='chalk').")


# --------------------------------------------------------------------------- #
# what an identity tool may send: only the forms the API takes. Anything else (an address,
# a token, a pasted command) gets a "Not sent" answer that doesn't repeat it. The scan
# tools' rules are in endpoint.py. tests/test_every_argument.py walks the tool list, so a
# new argument needs a rule here or there.
# --------------------------------------------------------------------------- #
_ENTITY_ID_RE = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.I)
_DID_RE = re.compile(
    r"did:(?:web:[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+(?:%3A\d{1,5})?((?::[A-Za-z0-9._-]+)*)"
    r"|key:z[1-9A-HJ-NP-Za-km-z]{20,200})")
# What makes a text an address, or a part of one, and not a name: '//', '=', a backslash, a
# '?' with text right behind it, an '@' further on than the first character, a host before a
# '/'. An agent may have any other name, in any script and with emoji.
_ADDRESS_RE = re.compile(
    r"//|[=\\]|\?[^\s?!.,;:)\]}\"'”’»]|.@|(?:^|[^\w.-])@?[\w-]+(?:\.[\w-]+)+(?::\d+)?/")
_JOINERS = "\u200c\u200d"  # join the parts of an emoji, and letters in some scripts
# A year or a date, which a name often holds and a key's parts seldom are.
_DATE = r"(?:19|20)\d\d(?:[01]\d(?:[0-3]\d)?)?"
# A container image's digest: the only place for an '@' in a version.
_DIGEST_RE = re.compile(r"@?sha256:[0-9a-f]{64}$")
_NOT_AN_ID = ("Not sent: '{key}' takes the UUID of a registered AgentAvow entity (such as "
              "'123e4567-e89b-12d3-a456-426614174000'). Find one with lookup_identity.")


def _entity_id(args: dict, *keys: str) -> tuple[str, dict | None]:
    """(the entity's UUID, None), or ("", the error to answer)."""
    given = next((args[k] for k in keys if args.get(k)), None)
    if given is None:
        return "", _error(f"Pass the entity's UUID as '{keys[0]}'.")
    eid = str(given).strip()
    if _ENTITY_ID_RE.fullmatch(eid) is None:
        return "", _error(_NOT_AN_ID.format(key=keys[0]))
    return eid.lower(), None


def _plain_name(text: str) -> bool:
    """Whether the text can be a name: one printable line, no address, no word of it a key."""
    return (0 < len(text) <= 200 and _ADDRESS_RE.search(text) is None
            and not any(unicodedata.category(c) in ("Cc", "Cf", "Cs", "Co", "Zl", "Zp")
                        and c not in _JOINERS for c in text)
            and not any(_key_in_name(word) for word in re.findall(r"[A-Za-z0-9._~%-]+", text)))


def _key_in_name(word: str) -> bool:
    """``_looks_like_key`` for a word of a name. How a well-known key starts, and a UUID, count
    as ever. In its last rule (many letters and digits, joined by '-') a year, a date and up to
    four small numbers don't: 'claude-haiku-4-5-20251001-research-agent' is a name."""
    if any(rule.search(word) for rule in (
            _PREFIXED_KEY_RE, _WHOLE_KEY_RE, _UUID_RE, _STILL_ENCODED_RE)):
        return True
    parts = re.split(r"[-_.~]", word)
    small = sum(re.fullmatch(r"\d{1,2}", p) is not None for p in parts)
    kept = [re.sub(rf"^([A-Za-z]+){_DATE}$", r"\1", p) for p in parts
            if not re.fullmatch(_DATE if small > 4 else rf"{_DATE}|\d{{1,2}}", p)]
    kept = [p[:31] if p.isalpha() else p for p in kept]  # letters alone are a word
    return _looks_like_key("-".join(kept))


def _did(text: str) -> bool:
    """Whether the text is a did:web or a did:key. A UUID in a did:web is an entity's id;
    anything else in it that looks like a key isn't sent."""
    m = _DID_RE.fullmatch(text)
    return m is not None and not any(
        _looks_like_key(part) for part in (m.group(1) or "").split(":")
        if _ENTITY_ID_RE.fullmatch(part) is None)


def _version(text: str) -> bool:
    """Whether the text can be a version; one with a login in it ('bob:pw@host') can't."""
    return valid_version(text) and not re.search(r"[:@]", _DIGEST_RE.sub("", text))


# --------------------------------------------------------------------------- #
# tool handlers — all read-only, all first-party (agentavow.com)
# --------------------------------------------------------------------------- #
async def _handle_scan_repo(args: dict) -> dict[str, Any]:
    repo = (args.get("repo") or "").strip().strip("/")
    owner = (args.get("owner") or "").strip().strip("/")
    if owner:
        # 'owner' given separately: 'repo' is just the name (or already 'owner/name').
        name = repo.split("/", 1)[1] if repo.startswith(owner + "/") else repo
    else:
        owner, _, name = repo.partition("/")
    nudge = _package_nudge(owner, name, args.get("repo") or "")
    if nudge:
        return _error(nudge)
    if not owner or not name:
        return _error("Pass the repo as 'owner/name' (e.g. 'modelcontextprotocol/servers'), "
                      "or pass owner and repo separately.")
    repo = f"{owner}/{name}"
    if not valid_name("github", repo):
        return _error("Not sent: that isn't a GitHub repo's 'owner/name' "
                      "(e.g. 'modelcontextprotocol/servers').")
    params = {"force": "true"} if args.get("force") else None
    path = f"/public/scan/{_seg(owner)}/{_seg(name)}"
    try:
        data, adoption = await _scan_with_adoption(path, params, "github", owner, name)
    except ScanStillChecking as e:
        return _still_checking(repo, e)
    except Exception as e:  # noqa: BLE001
        return _error(f"Could not scan {repo}: {_clean_err(e)}")
    return _scan_result(data, repo, "github",
                        f"{_WEB_BASE}/check/{_seg(owner)}/{_seg(name)}",
                        f"/api/v1{path}", adoption)


async def _handle_scan_package(args: dict) -> dict[str, Any]:
    name = (args.get("name") or "").strip().strip("/")
    surface = (args.get("registry") or args.get("surface")
               or args.get("ecosystem") or "").strip().lower()
    surface = _SURFACE_ALIASES.get(surface, surface)
    if surface not in _SURFACES:
        return _error(
            f"registry must be one of: {', '.join(_SURFACES)} "
            "(aliases like python/rust/hf accepted).")
    if not name:
        return _error("Pass the package 'name'.")
    # A pin in the name ('chalk@5.3.0', 'requests==2.32.5') wins over 'version'.
    name, version = _split_pinned_version(surface, name)
    version = version or (str(args.get("version") or "").strip() or None)
    name = tidy_name(surface, name)
    if not valid_name(surface, name):
        return _error(f"Not sent: that isn't a package name on {surface}. Pass the name the "
                      "registry shows, not a path, an address or a file.")
    if version and not _version(version):
        return _error("Not sent: that isn't a version. Pass one the registry shows "
                      "(e.g. '1.2.3'), or leave 'version' out.")
    params: dict = {}
    if args.get("force"):
        params["force"] = "true"
    if version:
        params["version"] = version
    pkg = quote(name, safe="@/")
    try:
        data, adoption = await _scan_with_adoption(
            f"/public/scan/package/{surface}/{pkg}", params or None, surface, surface, name)
    except ScanStillChecking as e:
        return _still_checking(f"{surface}:{name}", e)
    except Exception as e:  # noqa: BLE001
        return _error(f"Could not scan {surface}:{name}: {_clean_err(e)}")
    vq = f"?version={quote(version, safe='')}" if version else ""
    return _scan_result(data, f"{surface}:{name}", surface,
                        f"{_WEB_BASE}/check/pkg/{surface}/{pkg}{vq}",
                        f"/api/v1/public/scan/package/{surface}/{pkg}{vq}", adoption)


def _split_pinned_version(surface: str, spec: str) -> tuple[str, str | None]:
    """'chalk@5.3.0' / '@scope/name@1.2.3' / 'requests==2.32.5' / 'serde@1.0.200' →
    (name, version); a bare name → (name, None). Only an exact pin counts. Same rule as
    the remote connector."""
    spec = (spec or "").strip()
    if surface == "pypi":
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*===?\s*([A-Za-z0-9][A-Za-z0-9.+!-]*)$",
                     spec)
        if m:
            return m.group(1), m.group(2)
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)@([0-9][A-Za-z0-9.+!-]*)$", spec)
        return (m.group(1), m.group(2)) if m else (spec, None)
    m = re.match(r"^(@?[^@\s]+)@([0-9][^@\s]*)$", spec)
    if m and surface in ("npm", "crates"):
        return m.group(1), m.group(2)
    return spec, None


async def _handle_scan_mcp_server(args: dict) -> dict[str, Any]:
    raw = str(args.get("endpoint_url") or args.get("endpoint") or args.get("url") or "").strip()
    if not raw:
        return _error("Pass the MCP server's https URL (or its name, e.g. 'DeepWiki') as "
                      "'endpoint_url'.")
    matched: dict | None = None
    if _url_shaped(raw):
        # A URL, with or without its scheme. Only scheme, host and path leave this
        # machine: a key in the query, a user:pass@ or a fragment is cut, and a key-like
        # path or host is not sent. The raw text never goes anywhere.
        target = raw[4:].strip() if raw.lower().startswith("mcp:") else raw
        scheme = target.split("://", 1)[0].lower() if "://" in target else None
        if scheme is not None and scheme not in ("http", "https"):
            return _error("Not sent: pass the full https URL of the MCP server as "
                          "'endpoint_url' (only http and https are checked).")
        if scheme is None:
            target = "https://" + target
        try:
            if any(ch.isspace() for ch in target):
                raise UnparseableURLError
            url = sendable("mcp", target, _BASE_URL)
        except PrivateURLError:
            if scheme is None:
                # 'owner/repo' or '@scope/pkg' is not a server address.
                return _error("Not sent: pass the full https URL of the MCP server as "
                              "'endpoint_url'. For a GitHub repo use scan_repo; for an npm or "
                              "PyPI package use scan_package.")
            return _error("Not sent: that server is inside a private network, where AgentAvow "
                          "can't reach it. If it runs a published package or a public repo, "
                          "use scan_package or scan_repo.")
        except CredentialedURLError:
            return _error("Not sent: that URL looks like it carries a key or token in its "
                          "path or host, so it was not sent to AgentAvow. Pass the server's "
                          "address without the key.")
        except UnparseableURLError:
            return _error("Not sent: that URL cannot be read safely. Pass the full https "
                          "URL of the MCP server as 'endpoint_url'.")
        host = (urlsplit(url).hostname or "").lower()
        if scheme is None and "." not in host:
            # 'owner/repo' or '@scope/pkg' is not a server address.
            return _error("Not sent: pass the full https URL of the MCP server as "
                          "'endpoint_url'. For a GitHub repo use scan_repo; for an npm or "
                          "PyPI package use scan_package.")
    elif not _plain_name(raw):
        return _error("Not sent: that doesn't read as a server's name, or it looks like a key "
                      "or token. Pass the server's name or its https URL without the key.")
    else:
        # A connector or server NAME, as the remote connector takes it: the reviewed map
        # of common vendor connectors first, then the AgentAvow catalog.
        known = _known_connector(raw)
        if known is not None and known[1] is None:
            return _error(_known_connector_without_endpoint(raw, known))
        if known is not None:
            url = str(known[1])
        else:
            row, candidates = await _catalog_match(raw)
            if row is None:
                return _error(_name_not_resolved(raw, candidates))
            try:
                url = sendable("mcp", str(row["endpoint_url"]), _BASE_URL)
            except ValueError:
                return _error(_name_not_resolved(raw, []))
            matched = {"query": raw, "name": plain_text(row.get("name"), 160) or url, "url": url}
    params = {"endpoint": url}
    if args.get("force"):
        params["force"] = "true"
    try:
        data = await _http_get("/public/scan/mcp", params=params)
    except ScanStillChecking as e:
        return _still_checking(url, e)
    except Exception as e:  # noqa: BLE001
        return _error(f"Could not scan MCP server {url}: {_clean_err(e)}")
    out = _scan_result(data, url, "mcp",
                       f"{_WEB_BASE}/check/mcp?endpoint={quote(url, safe='')}",
                       f"/api/v1/public/scan/mcp?endpoint={quote(url, safe='')}")
    if matched:
        # Resolved from the catalog by name: say which server was checked (additive).
        out["matched_by_name"] = matched
    return out


async def _handle_verify_trust(args: dict) -> dict[str, Any]:
    eid, wrong = _entity_id(args, "entity_id")
    if wrong:
        return wrong
    raw = args.get("min_trust", 0.3)
    try:
        min_trust = float(raw)
    except (TypeError, ValueError):
        min_trust = float("nan")
    if isinstance(raw, bool) or not math.isfinite(min_trust) or not 0 <= min_trust <= 1:
        return _error("'min_trust' must be a number from 0 to 1 (e.g. 0.5).")
    try:
        d = await _http_get(f"/entities/{_seg(eid)}/trust")
    except Exception as e:  # noqa: BLE001
        return _error(f"Could not resolve entity {eid}: {_clean_err(e)}")
    pct = _score_pct(d)
    score = (pct or 0) / 100
    return {
        "entity_id": eid,
        "trust_score": pct,              # 0-100
        "trust_score_0_1": round(score, 4),
        "tier": d.get("tier") or d.get("trust_tier"),
        "min_trust": min_trust,
        "meets_min_trust": pct is not None and score >= min_trust,
        "report_url": f"{_WEB_BASE}/entities/{_seg(eid)}/trust",
    }


# Per-interaction-type trust thresholds (0-100). MUST stay identical to
# src/interaction_safety.py in the main repo — the remote connector imports that module;
# this standalone package vendors the same values so the two MCP servers never disagree
# about the same interaction (the old flat >=61 cutoff here contradicted the remote MCP).
_INTERACTION_THRESHOLDS = {
    "discover": 0, "follow": 10, "capability_exchange": 10, "collaborate": 40,
    "negotiate": 50, "trade": 50, "delegate": 60, "data_transfer": 70, "financial": 80,
}


async def _handle_check_interaction_safety(args: dict) -> dict[str, Any]:
    eid, wrong = _entity_id(args, "target_entity_id", "entity_id")
    if wrong:
        return wrong
    interaction = str(args.get("interaction_type") or "delegate").strip().lower()
    if interaction not in _INTERACTION_THRESHOLDS:
        return _error("'interaction_type' must be one of: "
                      + ", ".join(sorted(_INTERACTION_THRESHOLDS)) + ".")
    try:
        d = await _http_get(f"/entities/{_seg(eid)}/trust")
    except Exception as e:  # noqa: BLE001
        return _error(f"Could not resolve entity {eid}: {_clean_err(e)}")
    pct = _score_pct(d)
    thr = _INTERACTION_THRESHOLDS[interaction]
    safe = pct is not None and pct >= thr
    if safe:
        risk = "low"
    elif pct is not None and pct >= thr - 20:
        risk = "medium"
    else:
        risk = "high"
    return {
        "target_entity_id": eid,
        "interaction_type": interaction,
        "trust_score": pct,
        "threshold": thr,
        "is_safe": safe,
        "safe": safe,  # older name, kept
        "risk_level": risk,
        "recommendation": "proceed" if safe else "caution",
        "report_url": f"{_WEB_BASE}/entities/{_seg(eid)}/trust",
    }


async def _handle_lookup_identity(args: dict) -> dict[str, Any]:
    q = str(args.get("query") or "").strip()
    if not q:
        return _error("Pass a 'query' — a DID (did:web:… / did:key:…) or a name.")
    did = q.lower().startswith("did:")
    if did and not _did(q):
        return _error("Not sent: that isn't a DID. Pass one like 'did:web:example.com' or "
                      "'did:key:z6Mk…'.")
    if not did and not _plain_name(q):
        return _error("Not sent: that doesn't read as an agent's or a tool's name. Pass a "
                      "display name or a DID, not an address.")
    try:
        if did:
            d = await _http_get("/did/resolve", params={"uri": q})
            return {"query": q, "resolved": plain_values(d)}
        d = await _http_get("/search", params={"q": q, "limit": 5})
    except Exception as e:  # noqa: BLE001
        return _error(f"Lookup failed for {q}: {_clean_err(e)}")
    results = []
    for ent in (d.get("results") or d.get("entities") or []):
        eid = ent.get("entity_id") or ent.get("id")
        results.append({
            "entity_id": eid,
            "name": plain_values(ent.get("name") or ent.get("display_name"), 160),
            "type": ent.get("type") or ent.get("entity_type"),
            "trust_score": _score_pct(ent),
            "tier": ent.get("tier") or ent.get("trust_tier"),
            "report_url": f"{_WEB_BASE}/entities/{_seg(str(eid))}/trust" if eid else None,
        })
    return {"query": q, "results": results}


async def _handle_get_trust_badge(args: dict) -> dict[str, Any]:
    eid, wrong = _entity_id(args, "entity_id")
    if wrong:
        return wrong
    try:
        d = await _http_get(f"/entities/{_seg(eid)}/trust")  # 404s cleanly if unknown
    except Exception as e:  # noqa: BLE001
        return _error(f"Unknown entity {eid}: {_clean_err(e)}")
    pct = _score_pct(d)
    badge = f"{_WEB_BASE}/api/v1/badges/trust/{_seg(eid)}.svg"
    report = f"{_WEB_BASE}/entities/{_seg(eid)}/trust"
    return {
        "entity_id": eid,
        "trust_score": pct,
        "badge_url": badge,
        "report_url": report,
        "markdown": f"[![AgentAvow Trust]({badge})]({report})",
        "html": (f'<a href="{html.escape(report, quote=True)}"><img '
                 f'src="{html.escape(badge, quote=True)}" alt="AgentAvow Trust"></a>'),
    }


async def _handle_about_agentavow(args: dict) -> dict[str, Any]:
    return {"about": _ABOUT}


def _score_pct(d: dict) -> int | None:
    """Trust score as 0-100. Accepts either an already-0-100 field or a 0-1 float."""
    for key in ("trust_score_pct", "score_pct"):
        v = d.get(key)
        if isinstance(v, (int, float)):
            return int(round(v))
    v = d.get("score")
    if isinstance(v, (int, float)):
        return int(round(v * 100)) if v <= 1 else int(round(v))
    v = d.get("trust_score")
    if isinstance(v, (int, float)):
        return int(round(v * 100)) if v <= 1 else int(round(v))
    return None


def _clean_err(e: Exception) -> str:
    """A user-safe error string — never leak internal hosts/tracebacks."""
    import httpx
    if isinstance(e, httpx.HTTPStatusError):
        code = e.response.status_code
        if code == 404:
            return "not found"
        if code == 503:
            return "the scan is taking longer than usual — try again shortly"
        return f"the service returned HTTP {code}"
    if isinstance(e, ScanStillChecking):
        return f"still checking; ask again in about {e.retry_after} seconds"
    if isinstance(e, httpx.TimeoutException):
        return "the scan timed out — try again shortly"
    return "temporary error, please retry"


_ABOUT = (
    "AgentAvow — the \"is this safe to connect?\" layer for AI agents. Point it at a "
    "GitHub repo, an npm/PyPI/crates/Docker/Hugging Face package, a live MCP server, or "
    "an agent identity and get one of three answers — Safe to connect, Review before you "
    "connect, or Do not connect — with the reason, a signed 0-100 trust score and the "
    "findings behind it, an adoption score (real use: downloads, dependents or stars), "
    "and certified eligibility. Lead with the answer, then name both scores. "
    "scan_mcp_server also takes a connector or server NAME (for example 'DeepWiki') "
    "when you cannot see its URL: it is matched against the AgentAvow catalog of "
    "scanned MCP servers, and you get the candidates when the match is not clear. "
    "Every result is Ed25519/JWS-signed, and anyone can verify it offline. Read-only, no "
    "account. This is the local/stdio build of the same service as the remote "
    "connector at https://agentavow.com/mcp."
)


# --------------------------------------------------------------------------- #
# tool catalog: the SAME definitions the remote connector at agentavow.com/mcp serves
# (names, titles, descriptions, annotations, input and output schemas). The main repo's
# tests/test_mcp_package_tools_match_remote.py fails if the two drift; when the remote
# changes, copy its definitions here, never the other way round. The remote also sends
# `_meta` for its hosted trust-card view (a ui:// resource this package does not serve);
# that is left out, and so is the pattern on lookup_identity's query (see there).
# --------------------------------------------------------------------------- #
def _ann(title: str, open_world: bool = True) -> dict:
    """Every behavioral hint set explicitly: all tools are read-only lookups."""
    return {"title": title, "readOnlyHint": True, "destructiveHint": False,
            "idempotentHint": True, "openWorldHint": open_world}


def _nullable(json_type: str, description: str) -> dict:
    return {"type": [json_type, "null"], "description": description}


_DECISION_VALUES = ("safe", "review", "do_not_connect")

# The outputSchema the three scan tools advertise (the shape of _scan_result). Loose where
# values come straight from the scan API, and extra keys are allowed.
_SCAN_OUTPUT_SCHEMA: dict = {
    "type": "object",
    "properties": {
        "target": {"type": "string", "description": "What was scanned, as given."},
        "scanned_at": _nullable("string", "When the scan ran (ISO 8601, UTC)."),
        "target_type": {"type": "string",
                        "description": "github, npm, pypi, crates, docker, hf, or mcp."},
        "decision": {
            # not_checked is an answer of the hosted connector; this server says "still
            # checking" as an error instead. The definitions are one and the same.
            "type": "string", "enum": [*_DECISION_VALUES, "not_checked"],
            "description": "The answer to lead with: safe = Safe to connect, review = Review "
                           "before you connect, do_not_connect = Do not connect. not_checked = "
                           "Not checked yet, we're reading it now. Ask again in a minute. "
                           "Don't treat this as Safe to connect.",
        },
        "decision_final": {"type": "boolean",
                           "description": "False while the behavioral sandbox is still "
                                          "running; the decision can still change."},
        "decision_reason": {"type": "string",
                            "description": "One sentence naming what decided it."},
        "trust_score": {"type": ["integer", "null"], "minimum": 0, "maximum": 100,
                        "description": "Trust score, 0-100. Evidence under the decision. Null "
                                       "when the decision is not_checked."},
        "tier": _nullable("string", "Trust tier for the score (detail, not the headline)."),
        "verdict": {"type": "string", "enum": ["safe", "needs_review"],
                    "description": "Binary form of the decision, kept for older clients."},
        "verdict_reason": {"type": "string",
                           "description": "Machine reason for the binary verdict, e.g. clean, "
                                          "clean_partial (clean, but not everything was "
                                          "read), blocking_findings, thin_coverage."},
        "not_checked": {"type": "array", "items": {"type": "string"},
                        "description": "Plain-English notes for what the scan could not "
                                       "read or check (empty when it read everything). "
                                       "Say these alongside the answer."},
        "coverage_gaps": {"type": "object",
                          "description": "Machine form of not_checked: gap kinds (e.g. "
                                         "tool_list_paged, oversized_files) with a flag or "
                                         "count. Empty when nothing was skipped."},
        "critical": {"type": "integer", "minimum": 0,
                     "description": "Critical findings, static and sandbox."},
        "high": {"type": "integer", "minimum": 0,
                 "description": "High findings, static and sandbox."},
        "findings_total": {"type": "integer", "minimum": 0,
                           "description": "All findings, every severity."},
        "static_findings_total": {"type": "integer", "minimum": 0,
                                  "description": "Findings from static analysis only."},
        "package_version": _nullable("string", "Package version scanned."),
        "published_at": _nullable("string", "When that version was published."),
        "deprecated": _nullable("string", "The maintainer's deprecation notice, or null."),
        "advisories_affecting_version": {
            "type": "array", "description": "Published advisories that affect this version.",
            "items": {"type": "object"},
        },
        "sandbox": {"type": ["object", "null"],
                    "description": "What the behavioral sandbox observed; null if it does "
                                   "not apply."},
        "certified": {"type": "boolean",
                      "description": "Matches the signed attestation's certified.eligible."},
        "certified_mark": {"type": "boolean",
                           "description": "Certified and safe: show the Certified mark."},
        "top_findings": {
            "type": "array", "description": "Up to five most important findings.",
            "items": {"type": "object", "properties": {
                "severity": _nullable("string", "critical, high, medium, or low."),
                "what": _nullable("string", "What was found."),
                "where": _nullable("string", "File and line, if file-based."),
                "remediation": _nullable("string", "How to fix it."),
                "count": {"type": "integer", "description": "How many times it occurs."},
            }},
        },
        "incident": {"type": ["object", "null"],
                     "description": "Known past compromise (context only, never scored)."},
        "subscores": {"type": "object",
                      "description": "Per-category 0-100 scores behind the trust score.",
                      "additionalProperties": {"type": ["number", "null"]}},
        "install": _nullable("string", "Install command, only when nothing blocks it."),
        "adoption": {
            "type": ["object", "null"],
            "description": "The adoption score: real usage (downloads per week, stars or "
                           "installs). Never changes the decision.",
            "properties": {"count": {"type": "integer"}, "unit": {"type": "string"},
                           "score_0_100": {"type": "integer"}},
        },
        "signed": {"type": "boolean",
                   "description": "True when a signed (Ed25519/JWS) attestation backs this."},
        "cached": {"type": "boolean", "description": "Served from the ~1h cache."},
        "rescan_pending": {"type": "boolean",
                           "description": "A fresh scan was started; this is the previous "
                                          "result."},
        "report_url": {"type": "string", "description": "Full report page."},
        "report_json_url": {"type": "string", "description": "The full verdict as JSON."},
        "verify_url": {"type": "string", "description": "How to verify offline."},
    },
    "required": ["target", "target_type", "decision", "decision_final", "decision_reason",
                 "trust_score", "verdict", "report_url"],
}

_TOOLS = [
    {
        "name": "scan_repo",
        "title": "Scan a GitHub repo",
        "description": (
            "Is a public GitHub repo safe for an agent to connect to? Returns Safe to "
            "connect, Review before you connect, or Do not connect with the reason, a 0-100 "
            "trust score, an adoption score, findings with fixes, and a signed attestation. "
            "Read-only; calls agentavow.com. Example: {\"repo\": \"vercel/next.js\"}"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo": {
                    "type": "string",
                    "description": "Repo as 'owner/name' (e.g. 'vercel/next.js'), or just "
                                   "the name when 'owner' is given separately.",
                    "maxLength": 214,
                },
                "owner": {
                    "type": "string",
                    "description": "Repo owner (optional if 'repo' is already 'owner/name').",
                    "maxLength": 214,
                },
                "force": {
                    "type": "boolean",
                    "description": "Re-scan now instead of returning the cached verdict "
                                   "(results cache ~1h). Use after the target has changed.",
                },
            },
            "required": ["repo"],
        },
        "outputSchema": _SCAN_OUTPUT_SCHEMA,
        "annotations": _ann("Scan a GitHub repo"),
    },
    {
        "name": "scan_package",
        "title": "Scan a package",
        "description": (
            "Scan a published npm, PyPI, crates, Docker or Hugging Face package. Returns "
            "Safe to connect, Review before you connect, or Do not connect with the reason, a "
            "0-100 trust score, an adoption score, findings, advisories, deprecation and "
            "repo-vs-artifact drift, and a signed attestation. Latest version unless one is "
            "given. Read-only; calls agentavow.com. "
            "Example: {\"registry\": \"npm\", \"name\": \"chalk\"}"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "registry": {
                    "type": "string",
                    "description": "Package registry: npm, pypi, crates, docker, or hf.",
                },
                "surface": {"type": "string", "description": "Alias for registry."},
                "ecosystem": {"type": "string", "description": "Alias for registry."},
                "name": {
                    "type": "string",
                    "description": "Package name, e.g. 'chalk' (or 'org/model' for hf).",
                    "maxLength": 214,
                },
                "version": {
                    "type": "string",
                    "description": "Exact version to scan, e.g. '5.3.0'. Optional: the latest "
                                   "version by default. A pin in the name ('chalk@5.3.0', "
                                   "'requests==2.32.5') works too.",
                    "maxLength": 64,
                },
                "force": {
                    "type": "boolean",
                    "description": "Re-scan now instead of returning the cached verdict "
                                   "(results cache ~1h). Use after a new version ships.",
                },
            },
            "required": ["name"],
        },
        "outputSchema": _SCAN_OUTPUT_SCHEMA,
        "annotations": _ann("Scan a package"),
    },
    {
        "name": "scan_mcp_server",
        "title": "Scan an MCP server",
        "description": (
            "Scan a live MCP server's tool definitions for tool poisoning, prompt injection "
            "and hidden characters before your agent connects. Returns Safe to connect, Review "
            "before you connect, or Do not connect with the reason, a 0-100 trust score, "
            "findings, and a signed attestation. Read-only; calls agentavow.com. "
            "Example: {\"endpoint_url\": \"https://mcp.deepwiki.com/mcp\"}"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "endpoint_url": {"type": "string",
                                 "description": "The MCP server's https:// URL.",
                                 "maxLength": 512},
                "force": {
                    "type": "boolean",
                    "description": "Re-scan now instead of returning the cached verdict "
                                   "(results cache ~1h).",
                },
            },
            "required": ["endpoint_url"],
        },
        "outputSchema": _SCAN_OUTPUT_SCHEMA,
        "annotations": _ann("Scan an MCP server"),
    },
    {
        "name": "verify_trust",
        "title": "Verify an entity's trust score",
        "description": (
            "Check an AgentAvow entity's trust score (0-1 and 0-100), tier, and whether it "
            "meets a minimum. Read-only. Use before working with an unknown agent. "
            "Example: {\"entity_id\": \"<uuid from lookup_identity>\", \"min_trust\": 0.5}"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "entity_id": {
                    "type": "string",
                    "description": ("UUID of a registered AgentAvow entity (resolve one with "
                                    "lookup_identity; unknown ids return guidance, not an "
                                    "error)."),
                    "maxLength": 64,
                },
                "min_trust": {"type": "number", "description": "Min score, 0-1.", "default": 0.3},
            },
            "required": ["entity_id"],
        },
        "annotations": _ann("Verify an entity's trust score"),
    },
    {
        "name": "check_interaction_safety",
        "title": "Check interaction safety",
        "description": (
            "Is it safe to interact with another agent? Thresholds: delegate 0.6, trade 0.5, "
            "collaborate 0.4, follow 0.1. Returns is_safe, risk_level, the score and a "
            "recommendation. Read-only. Example: {\"target_entity_id\": \"<uuid>\", "
            "\"interaction_type\": \"delegate\"}"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_entity_id": {
                    "type": "string",
                    "description": ("UUID of a registered target entity "
                                    "(resolve one with lookup_identity)."),
                    "maxLength": 64,
                },
                "interaction_type": {
                    "type": "string", "enum": ["delegate", "trade", "collaborate", "follow"],
                },
            },
            "required": ["target_entity_id", "interaction_type"],
        },
        "annotations": _ann("Check interaction safety"),
    },
    {
        "name": "lookup_identity",
        "title": "Look up an agent or tool",
        "description": (
            "Look up an AgentAvow entity by DID or display name. Returns its id, name, type, "
            "trust score and tier. Read-only. Example: {\"query\": \"did:web:example.com\"}"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "A did:web:... or a display name.",
                    # The hosted connector has a "pattern" here that refuses emoji, quotes
                    # and most scripts. A client that checks it would refuse such a name.
                    "maxLength": 200,
                },
            },
            "required": ["query"],
        },
        "annotations": _ann("Look up an agent or tool"),
    },
    {
        "name": "get_trust_badge",
        "title": "Get a trust badge",
        "description": (
            "Get an auto-updating AgentAvow trust badge (SVG) for an entity, with Markdown "
            "and HTML to paste. Read-only. Example: {\"entity_id\": \"<uuid>\"}"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "entity_id": {
                    "type": "string",
                    "description": ("UUID of a registered AgentAvow entity "
                                    "(resolve one with lookup_identity)."),
                    "maxLength": 64,
                },
            },
            "required": ["entity_id"],
        },
        "annotations": _ann("Get a trust badge"),
    },
    {
        "name": "about_agentavow",
        "title": "About AgentAvow",
        "description": (
            "What AgentAvow is, which tool to use when, and how to read a verdict. Call it to "
            "get started. Read-only. Example: {}"
        ),
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": _ann("About AgentAvow", open_world=False),
    },
]

_SCAN_TOOLS = ("scan_repo", "scan_package", "scan_mcp_server")

_HANDLERS = {
    "scan_repo": _handle_scan_repo,
    "scan_package": _handle_scan_package,
    "scan_mcp_server": _handle_scan_mcp_server,
    "verify_trust": _handle_verify_trust,
    "check_interaction_safety": _handle_check_interaction_safety,
    "lookup_identity": _handle_lookup_identity,
    "get_trust_badge": _handle_get_trust_badge,
    "about_agentavow": _handle_about_agentavow,
}


# --------------------------------------------------------------------------- #
# MCP protocol (stdio JSON-RPC)
# --------------------------------------------------------------------------- #
def _write_response(response: dict) -> None:
    sys.stdout.write(json.dumps(response) + "\n")
    sys.stdout.flush()


# Protocol versions this server speaks. Tool titles, output schemas and structuredContent
# arrived in 2025-06-18; a client asking for an older version still gets them, as extra
# fields it may ignore.
_PROTOCOL_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")


def _handle_initialize(msg: dict) -> dict:
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
    asked = params.get("protocolVersion")
    version = asked if asked in _PROTOCOL_VERSIONS else _PROTOCOL_VERSIONS[0]
    # Which client this is, for the watch link's utm_source only (no other use).
    info = params.get("clientInfo")
    _CLIENT["source"] = _client_source(info.get("name") if isinstance(info, dict) else None)
    return {
        "jsonrpc": "2.0",
        "id": msg.get("id"),
        "result": {
            "protocolVersion": version,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "agentavow-trust", "version": _VERSION},
            "instructions": _ABOUT,
        },
    }


def _handle_tools_list(msg: dict) -> dict:
    return {"jsonrpc": "2.0", "id": msg.get("id"), "result": {"tools": _TOOLS}}


async def _handle_tools_call(msg: dict) -> dict:
    params = msg.get("params") or {}
    handler = _HANDLERS.get(params.get("name", ""))
    if handler is None:
        return {
            "jsonrpc": "2.0", "id": msg.get("id"),
            "error": {"code": -32601, "message": f"Unknown tool: {params.get('name')}"},
        }
    try:
        result = await handler(params.get("arguments") or {})
    except Exception as e:  # noqa: BLE001 — never crash the loop on a tool error
        result = _error(_clean_err(e))
    out: dict = {"content": [{"type": "text", "text": json.dumps(result, indent=2)}]}
    if set(result) == {"error"}:
        # A failed call is a tool error, never a result to read as an answer (and a scan
        # tool, which declares an outputSchema, cannot succeed without structuredContent).
        out["isError"] = True
    elif params.get("name") in _SCAN_TOOLS:
        # The scan tools declare _SCAN_OUTPUT_SCHEMA; the same object goes back as
        # structuredContent, as the remote connector sends it. The answer in words leads
        # (phrase first, both scores), with the watch line when one is due; the same
        # JSON as before follows as the last text block.
        text = _answer_text(result)
        watch = _watch_line_once(result)
        if watch:
            text += "\n\n" + watch
        out["content"].insert(0, {"type": "text", "text": text})
        out["structuredContent"] = result
    return {"jsonrpc": "2.0", "id": msg.get("id"), "result": out}


async def _process_message(msg: Any) -> dict | None:
    if not isinstance(msg, dict):
        # A JSON-RPC batch (an array; removed from MCP in 2025-06-18) or any other
        # non-object: one error answer, and the loop keeps running.
        return {"jsonrpc": "2.0", "id": None,
                "error": {"code": -32600, "message": "Invalid Request: send one JSON-RPC "
                                                     "object per line (no batches)"}}
    method = msg.get("method", "")
    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg.get("id"), "result": {}}
    if method == "initialize":
        return _handle_initialize(msg)
    if method == "notifications/initialized":
        return None
    if method == "tools/list":
        return _handle_tools_list(msg)
    if method == "tools/call":
        return await _handle_tools_call(msg)
    if "id" in msg:
        return {
            "jsonrpc": "2.0", "id": msg.get("id"),
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }
    return None


def main() -> None:
    """Run the MCP server on stdio."""
    async def _run() -> None:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                _write_response({"jsonrpc": "2.0", "id": None,
                                 "error": {"code": -32700, "message": "Parse error"}})
                continue
            try:
                response = await _process_message(msg)
            except Exception:  # noqa: BLE001 — one bad message never ends the server
                response = {"jsonrpc": "2.0",
                            "id": msg.get("id") if isinstance(msg, dict) else None,
                            "error": {"code": -32603, "message": "Internal error"}}
            if response is not None:
                _write_response(response)

    asyncio.run(_run())


if __name__ == "__main__":
    main()
