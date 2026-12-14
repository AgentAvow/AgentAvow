"""The monthly Trust Index email (the digest): new unsafe tools, the most relied-upon
ones and newly Certified tools.

Once a month (``settings.digest_send_day``, at or after ``digest_send_hour_utc``; the
scheduler's ``_monthly_digest_loop``) every recipient gets one email drawn from the
public catalog, the Trust Index for the month before:

* **Recipients** (``digest_recipients``): accounts with the digest on (a person's
  account, active, not suspended, with a confirmed address, ``digest_opt_out`` false),
  addresses that confirmed the footer sign-up (``digest_subscribers``) and the older
  email watches that asked for the digest. One email per address. An address that
  has an account follows the account only: a sign-up or email watch with the same
  address is skipped when the account is off, deactivated, suspended or an agent's.
  An address paused after bounces or a spam complaint (src/email_events.py) is left out.
* **Content** (``build_digest_content``), laid out like the Trust Index (/index):
  - the stats row: new Do not connect tools, tools that newly earned Certified, and
    tools checked since the month's first day (up to the send);
  - "Do not connect this month": every tool first checked last month whose answer
    reads Do not connect, final (no sandbox run still pending), counts and may be named
    (owner, 2026-12-11: no human confirmation needed). The top ``digest_max_items`` by
    adoption are shown with answer, reason, trust score and adoption score;
  - "Where the risk is": the detection categories (src/scanner/categories.py) with
    the largest share of tools holding a critical or high finding, based on each
    tool's latest check;
  - "Most relied upon": the most adopted tools in the catalog with their answer and
    both scores;
  - "AgentAvow Certified": tools that earned the mark in the month (shown only as the
    rosette image), with the one-line why and the rule.
* **Every tool card and row is one link** to its Full report (a block-level ``<a>``
  around the card), so the whole card is the tap target; "Full report" stays inside
  as the cue.
* **The subject leads with the month and year** ("AgentAvow Trust Index, December
  2026: ..."), so mail apps don't thread the months together.
* **Thin months are skipped.** With fewer than ``digest_min_items`` Do not connect
  tools to name, nothing is sent; the reason is logged and written to the audit log
  (``digest.skipped``). The admin preview still sends, with a banner saying so.
* Every email has the plugin button (Claude Code and Codex), a line for Claude and
  ChatGPT users (the connector), one
  plugin "Did you know" tip, a one-click "Turn off" link that needs no sign-in, and the
  RFC 8058 ``List-Unsubscribe`` / ``List-Unsubscribe-Post`` headers. The first digest an
  address gets says why it gets it.

**Once per address per month.** Each send first claims a ``digest_sends`` row (unique
on month and address hash) and commits; only then is the email sent. A re-run after a
crash skips every address already claimed, so nobody gets two; an address whose send
failed is tried again. Sends are paced by the shared email rate limiter
(``src.email_queue``), so the batch never overflows its in-memory queue.

Nothing is sent while ``settings.digest_enabled`` is false; the admin preview
(``send_preview``) works either way.
"""
from __future__ import annotations

import asyncio
import hashlib
import logging
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import func, select, text, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from src.config import settings
from src.models import (
    CommunityScan,
    DigestSend,
    DigestSubscriber,
    EmailAddressHealth,
    EmailWatch,
    Entity,
    EntityType,
    ScanHistory,
)

logger = logging.getLogger(__name__)

DNC = "do_not_connect"
PLUGIN_PATH = "/claude-code"
# The connector in Claude (claude.ai, desktop) and the app in ChatGPT: /get lists the
# Claude connector, /chatgpt is the ChatGPT app's page.
CLAUDE_APPS_PATH = "/get"
CHATGPT_PATH = "/chatgpt"
BROWSE_DNC_PATH = "/browse?dec=do_not_connect"
INDEX_PATH = "/index"
DONE_KEY = "ag:digest:done:"
# How many rows the other sections show.
RELIED_MAX = 3
CERTIFIED_MAX = 4
RISK_MAX = 5

# The plugin "Did you know" tips: one per email, taking turns by month. Every line is
# something the plugin does today (plugins/agentavow-trust/README.md).
PLUGIN_TIPS = (
    "When Claude runs npm install or pip install, the plugin checks each package first. "
    "If one reads Do not connect, it asks you before it installs.",
    "If a server's tools change after it was checked, the plugin asks before the next "
    "call. That's how a rug-pull works: a server that checked out fine quietly changes.",
    "When a session starts, the plugin checks your MCP servers and your project's "
    "dependencies. Claude's first reply opens with a one-line summary.",
    "You can ask in plain words, like \"is this MCP server safe?\", or type "
    "/agentavow-trust:scan npm chalk.",
    "The same plugin works in OpenAI's Codex. Run codex plugin marketplace add "
    "AgentAvow/AgentAvow, then codex plugin add agentavow-trust@agentavow.",
    "You don't have to look tools up one by one. With our plugins, your agents check "
    "automatically. They stop to ask when one reads Do not connect.",
)
DNC_LINE = ("Do not connect means the check found something that should stop you. In "
            "Claude Code, the AgentAvow plugin asks before you install it, and stops calls "
            "to a server that's already connected. In Codex it stops the install and tells "
            "you why, and in Claude and ChatGPT you can ask the AgentAvow connector \"is "
            "this safe to connect?\"")
# What the email is, for the why lines.
WHAT_IT_IS = ("It's one email a month: the Trust Index, with new unsafe tools, the most "
              "relied-upon ones and newly Certified tools.")
WHY_ACCOUNT = ("You're getting this because you have an AgentAvow account. " + WHAT_IT_IS
               + " Turn it off any time with the link below.")
WHY_SUBSCRIBER = ("You're getting this because you signed up for it on agentavow.com. "
                  + WHAT_IT_IS + " Turn it off any time with the link below.")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def period_for(now: datetime) -> str:
    """The send's month key, "YYYY-MM" (the month the email goes out)."""
    return f"{now.year:04d}-{now.month:02d}"


def report_window(now: datetime) -> tuple[datetime, datetime]:
    """[start, end) of the month the email reports on: the calendar month before
    ``now``'s month, in UTC."""
    end = datetime(now.year, now.month, 1, tzinfo=timezone.utc)
    prev = end - timedelta(days=1)
    return datetime(prev.year, prev.month, 1, tzinfo=timezone.utc), end


def month_label(start: datetime) -> str:
    return start.strftime("%B")


def plugin_tip(start: datetime) -> str:
    return PLUGIN_TIPS[(start.year * 12 + start.month) % len(PLUGIN_TIPS)]


def token_hash(token: str) -> str:
    return hashlib.sha256((token or "").encode("utf-8")).hexdigest()


def turn_off_url(token: str) -> str:
    from urllib.parse import quote

    return (settings.base_url.rstrip("/") + settings.api_v1_prefix
            + "/digest/unsubscribe?token=" + quote(token, safe=""))


def turn_off_headers(token: str) -> dict[str, str]:
    """RFC 2369 / RFC 8058: mail apps show their own Unsubscribe button and POST to the
    link with one click."""
    return {
        "List-Unsubscribe": f"<{turn_off_url(token)}>",
        "List-Unsubscribe-Post": "List-Unsubscribe=One-Click",
    }


# --- content ---------------------------------------------------------------------


def _final(row: Any) -> bool:
    """The row's answer is final: not still waiting on the sandbox (``decide()`` marks a
    provisional answer with one of these suffixes; the catalog stores the reason)."""
    from src.scanner.verdict import PENDING_SUFFIX, QUEUED_SUFFIX

    reason = getattr(row, "decision_reason", None) or ""
    return not (reason.endswith(PENDING_SUFFIX) or reason.endswith(QUEUED_SUFFIX))


def _path(row: Any) -> str:
    return (getattr(row, "page_path", None) or "").lower()


async def _by_key(db: AsyncSession) -> dict[str, Any]:
    """The catalog as Browse lists it, one row per page."""
    from src.api.scan_catalog_router import page_key
    from src.api.trust_index_router import catalog_rows

    out: dict[str, Any] = {}
    for row in await catalog_rows(db):
        k = page_key(row)
        if k and k not in out:
            out[k] = row
    return out


def _paths_of(rows: Any) -> tuple[set[str], dict[str, dict], dict[str, int]]:
    """(page paths, adoption by path, files read by path) of community_scans rows
    ``(surface, owner, repo, full_name, adoption_score, adoption_count, adoption_unit,
    files)``."""
    from src.api.scan_catalog_router import page_path_for

    paths: set[str] = set()
    adoption: dict[str, dict] = {}
    files: dict[str, int] = {}
    for s, o, r, full, a_score, a_count, a_unit, n_files in rows:
        path = page_path_for(s, r, full or f"{o}/{r}", endpoint_url=r if s == "mcp" else None)
        if not path:
            continue
        p = path.lower()
        paths.add(p)
        if a_score or a_count:
            adoption[p] = {"count": a_count, "unit": a_unit, "score_0_100": a_score}
        try:
            if n_files is not None:
                files[p] = int(n_files)
        except (TypeError, ValueError):
            pass
    return paths, adoption, files


def _scan_cols() -> tuple:
    return (CommunityScan.surface, CommunityScan.owner, CommunityScan.repo,
            CommunityScan.full_name, CommunityScan.adoption_score,
            CommunityScan.adoption_count, CommunityScan.adoption_unit,
            CommunityScan.page_snapshot["files_scanned"].astext)


def _item(row: Any, adoption_by_path: dict[str, dict], files: int | None = None) -> dict:
    base = settings.base_url.rstrip("/")
    return {
        "name": _display_name(row),
        "page_url": base + (getattr(row, "page_path", None) or "/browse"),
        "trust_score": getattr(row, "trust_score", None),
        "decision": getattr(row, "decision", None) or "review",
        "decision_reason": getattr(row, "decision_reason", None) or "",
        "adoption": _adoption_of(row, adoption_by_path),
        "certified": bool(getattr(row, "certified_mark", False))
        and getattr(row, "decision", None) == "safe",
        "files": files,
    }


async def _new_dnc(db: AsyncSession, by_key: dict[str, Any], start: datetime,
                   end: datetime) -> tuple[list[Any], dict[str, dict]]:
    """Tools first checked in [start, end) whose answer reads Do not connect now, and
    finally (no sandbox run still pending), most adopted first."""
    new_rows = (await db.execute(
        select(*_scan_cols()).where(
            CommunityScan.decision == DNC,
            CommunityScan.first_scanned_at >= start,
            CommunityScan.first_scanned_at < end,
            CommunityScan.surface != "x402"))).all()
    paths, adoption, _files = _paths_of(new_rows)
    found = [row for row in by_key.values()
             if getattr(row, "decision", None) == DNC and _final(row) and _path(row) in paths]
    found.sort(key=lambda r: (_adoption_rank(r, adoption), _path(r)), reverse=True)
    return found, adoption


async def _newly_certified(db: AsyncSession, by_key: dict[str, Any], start: datetime,
                           end: datetime) -> tuple[list[Any], dict[str, dict], dict[str, int]]:
    """Tools that carry the Certified mark now and first earned it in [start, end): their
    earliest scan_history point with the mark falls in the window. A tool first checked
    in the window counts only through that point, never through its first check alone."""
    first_mark = (
        select(ScanHistory.full_name)
        .where(ScanHistory.certified.is_(True))
        .group_by(ScanHistory.full_name)
        .having(func.min(ScanHistory.scanned_at) >= start,
                func.min(ScanHistory.scanned_at) < end))
    rows = (await db.execute(
        select(*_scan_cols()).where(
            CommunityScan.surface != "x402",
            CommunityScan.full_name.in_(first_mark)))).all()
    paths, adoption, files = _paths_of(rows)
    found = [row for row in by_key.values()
             if getattr(row, "certified_mark", False) and getattr(row, "decision", None) == "safe"
             and _path(row) in paths]
    found.sort(key=lambda r: (_adoption_rank(r, adoption), _path(r)), reverse=True)
    return found, adoption, files


def _most_relied(by_key: dict[str, Any], n: int) -> list[Any]:
    rows = [r for r in by_key.values()
            if getattr(r, "trust_score", None) is not None and getattr(r, "decision", None)
            and (getattr(r, "surface", None) or "") != "x402" and _adoption_rank(r, {})[0]]
    rows.sort(key=lambda r: (_adoption_rank(r, {}), _path(r)), reverse=True)
    return rows[:n]


_RISK_SQL = text("""
SELECT DISTINCT cs.id, item->>'category'
FROM community_scans cs
CROSS JOIN LATERAL jsonb_array_elements(
    CASE WHEN jsonb_typeof(cs.page_snapshot->'items') = 'array'
         THEN cs.page_snapshot->'items' ELSE '[]'::jsonb END) AS item
WHERE cs.last_scanned_at >= :start AND cs.first_scanned_at < :end
  AND cs.surface <> 'x402' AND cs.trust_score IS NOT NULL
  AND lower(coalesce(item->>'severity', '')) IN ('critical', 'high')
  AND coalesce(item->>'kind', '') <> 'capability'
  AND coalesce(item->>'shipped', 'true') <> 'false'
""")


async def _checked_since(db: AsyncSession, start: datetime) -> int:
    """Tools whose latest check is on or after ``start`` (the stats row's "tools checked
    since {Month} 1": it includes checks up to the send, and the label says so).
    Monthly send and preview only."""
    return int(await db.scalar(select(func.count()).select_from(CommunityScan).where(
        CommunityScan.last_scanned_at >= start, CommunityScan.surface != "x402")) or 0)


async def _risk(db: AsyncSession, start: datetime, end: datetime
                ) -> tuple[int, list[dict]]:
    """(tools the shares are of, the top detection categories): for each detection
    category (src/scanner/categories.py), the share of the tools whose latest check is
    in or after the window and whose top findings hold a critical or high finding of
    that kind."""
    from src.scanner.categories import DETECTION_CATEGORIES, detection_category_for

    checked = int(await db.scalar(select(func.count()).select_from(CommunityScan).where(
        CommunityScan.last_scanned_at >= start, CommunityScan.first_scanned_at < end,
        CommunityScan.surface != "x402", CommunityScan.trust_score.isnot(None))) or 0)
    if not checked:
        return 0, []
    tools: dict[str, set] = {}
    for scan_id, raw in (await db.execute(_RISK_SQL, {"start": start, "end": end})).all():
        tools.setdefault(detection_category_for(raw or ""), set()).add(scan_id)
    names = {c.id: c.name for c in DETECTION_CATEGORIES}
    risk = [{"id": cid, "name": names[cid], "tools": len(ids),
             "pct": round(100.0 * len(ids) / checked, 1)}
            for cid, ids in tools.items() if cid in names and ids]
    risk.sort(key=lambda r: (-r["tools"], r["name"]))
    return checked, risk[:RISK_MAX]


async def build_digest_content(db: AsyncSession, now: datetime | None = None,
                               limit: int | None = None, *,
                               window: tuple[datetime, datetime] | None = None,
                               sections: bool = True) -> dict[str, Any]:
    """Everything the email shows (see the module docstring):

    ``month``, ``start``, ``end``; ``count`` (new tools whose final answer reads Do not
    connect), ``items`` (the top ``limit`` of them by adoption, every one named) and
    ``listed_count`` (how many could be named: all of them); ``skip`` / ``skip_reason``
    when fewer than ``digest_min_items`` can be named. With ``sections``: ``checked``
    (tools whose latest check is on or after the window's start), ``risk`` (top detection
    categories) over ``risk_base`` tools (latest check in or after the window), ``relied``
    (most adopted tools with their answer), ``certified`` (newly Certified, most
    adopted first) and ``certified_count``. Items are dicts with ``name``,
    ``page_url``, ``trust_score``, ``decision``, ``decision_reason``, ``adoption``
    ({count, unit, score_0_100} or None), ``certified`` and ``files``. ``window``
    replaces last month's ``report_window`` (``new_dnc_finds_count`` passes the last
    7 days)."""
    now = now or _now()
    limit = limit or settings.digest_max_items
    start, end = window or report_window(now)
    by_key = await _by_key(db)
    dnc, dnc_adoption = await _new_dnc(db, by_key, start, end)
    count = len(dnc)
    out: dict[str, Any] = {
        "month": month_label(start), "start": start, "end": end,
        "count": count, "listed_count": count,
        "items": [_item(r, dnc_adoption) for r in dnc[:limit]],
        "min_items": settings.digest_min_items,
        "skip": count < settings.digest_min_items,
        "skip_reason": (f"only {count} Do not connect "
                        f"{'tool' if count == 1 else 'tools'} to name "
                        f"(minimum {settings.digest_min_items})"
                        if count < settings.digest_min_items else ""),
    }
    if not sections:
        return out
    cert, cert_adoption, cert_files = await _newly_certified(db, by_key, start, end)
    risk_base, risk = await _risk(db, start, end)
    checked = await _checked_since(db, start)
    out.update({
        "checked": checked,
        "risk_base": risk_base,
        "risk": risk,
        "relied": [_item(r, {}) for r in _most_relied(by_key, RELIED_MAX)],
        "certified_count": len(cert),
        "certified": [_item(r, cert_adoption, cert_files.get(_path(r)))
                      for r in cert[:CERTIFIED_MAX]],
    })
    return out


async def new_dnc_finds_count(db: AsyncSession, now: datetime | None = None,
                              days: int = 7) -> int:
    """New tools over the last ``days`` days whose final answer reads Do not connect
    (the digest's rule: every one is named). The hosted connector's weekly line reads
    this."""
    now = now or _now()
    content = await build_digest_content(db, now, limit=1, sections=False,
                                         window=(now - timedelta(days=days), now))
    return int(content["count"])


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _adoption_of(row: Any, by_path: dict[str, dict]) -> dict | None:
    got = by_path.get((getattr(row, "page_path", None) or "").lower())
    if got:
        return got
    score, cnt = getattr(row, "adoption_score", None), getattr(row, "adoption_count", None)
    if score or cnt:
        return {"count": cnt, "unit": getattr(row, "adoption_unit", None),
                "score_0_100": score}
    return None


def _adoption_rank(row: Any, by_path: dict[str, dict]) -> tuple[int, int]:
    a = _adoption_of(row, by_path) or {}
    return (int(a.get("score_0_100") or 0), int(a.get("count") or 0))


def _display_name(row: Any) -> str:
    surface = (getattr(row, "surface", None) or "").lower()
    name = getattr(row, "name", None) or ""
    if surface in ("npm", "pypi", "crates", "huggingface", "docker"):
        return f"{surface} package {name}"
    if surface == "mcp":
        return getattr(row, "endpoint_url", None) or name
    return getattr(row, "full_name", None) or name


# --- rendering ----------------------------------------------------------------------

_MONO = "'SF Mono',Menlo,Consolas,monospace"
_TEAL = "#2dd4bf"
_CARD = "background-color:#0a0e18;border-radius:12px;"


def _kicker(label: str) -> str:
    from src.email import _esc

    return (f'<div style="color:#63728f;font-size:10px;font-weight:700;letter-spacing:1.2px;'
            f'text-transform:uppercase;font-family:{_MONO};margin:0 0 10px;">'
            f'{_esc(label)}</div>')


def _note(text_: str, margin: str = "8px 0 0") -> str:
    from src.email import _esc

    return (f'<p style="color:#63728f;font-size:12px;line-height:1.5;margin:{margin};">'
            f'{_esc(text_)}</p>')


def _section(inner: str, bottom: int = 22) -> str:
    return f'<tr><td class="ag-pad" style="padding:0 32px {bottom}px;">{inner}</td></tr>'


def _label(text_: str) -> str:
    return (f'<td style="vertical-align:middle;color:#63728f;font-size:10px;font-weight:700;'
            f'letter-spacing:1px;text-transform:uppercase;font-family:{_MONO};'
            f'padding-right:6px;">{text_}</td>')


def _trust_mark(score: int | None, certified: bool) -> str:
    """The trust score: the Certified rosette (never a text tag) when the mark is
    earned, else six table-cell segments in the tier colour; then the number and the
    tier word."""
    from src.email import _CERT_ROSETTE_URL, _esc
    from src.trust_tiers import tier_for_score, trust_color

    color = trust_color(score)
    if certified:
        mark = (f'<img src="{_CERT_ROSETTE_URL}" width="26" height="28" '
                'alt="AgentAvow Certified" style="display:block;border:0;width:26px;'
                'height:28px;" />')
    else:
        lv = round((score or 0) / 100 * 6)
        mark = ('<table cellpadding="0" cellspacing="0" role="presentation"><tr>' + "".join(
            f'<td style="width:5px;height:12px;background-color:'
            f'{color if i < lv else "#243458"};border-radius:1px;font-size:0;'
            'line-height:0;">&nbsp;</td><td style="width:2px;font-size:0;">&nbsp;</td>'
            for i in range(6)) + '</tr></table>')
    num = score if score is not None else "&mdash;"
    word = _esc(tier_for_score(score).display) if score is not None else ""
    return (f'{_label("Trust")}<td style="vertical-align:middle;padding-right:6px;">{mark}</td>'
            f'<td style="vertical-align:middle;color:{color};font-size:15px;font-weight:800;'
            f'white-space:nowrap;padding-right:5px;">{num}</td>'
            f'<td style="vertical-align:middle;color:{color};font-size:12px;font-weight:700;'
            f'white-space:nowrap;padding-right:16px;">{word}</td>')


def _adoption_mark(adoption: dict | None) -> str:
    """The adoption score: the needle gauge PNG, the 0-100 score in teal and the
    headline count, or "Not measured yet"."""
    from src.email import _esc, adoption_facts, adoption_gauge_url

    facts = adoption_facts(adoption)
    pct = facts["score"] if facts else None
    gauge = (f'<img src="{adoption_gauge_url(pct)}" width="34" height="18" alt="Adoption gauge" '
             'style="display:block;border:0;width:34px;height:18px;" />')
    if facts is None:
        val = ('<td style="vertical-align:middle;color:#63728f;font-size:12px;'
               'font-weight:600;white-space:nowrap;">Not measured yet</td>')
    else:
        cnt = (f'<td style="vertical-align:middle;color:#63728f;font-size:11.5px;'
               f'white-space:nowrap;padding-left:6px;">{_esc(facts["count_text"])}</td>'
               if facts["count_text"] else "")
        val = (f'<td style="vertical-align:middle;color:{_TEAL};font-size:15px;font-weight:800;'
               f'white-space:nowrap;">{facts["score"]}</td>' + cnt)
    return (f'{_label("Adoption")}<td style="vertical-align:middle;padding-right:6px;">{gauge}'
            f'</td>{val}')


def _scores(item: dict) -> str:
    """Both scores, side by side: trust and adoption. Two inline tables, so on a
    narrow phone the adoption score wraps under the trust score instead of
    overflowing."""
    box = ('<table cellpadding="0" cellspacing="0" role="presentation" '
           'style="display:inline-table;vertical-align:middle;margin-top:6px;"><tr>')
    return ('<div style="margin-top:4px;">'
            + box + _trust_mark(item.get("trust_score"), bool(item.get("certified")))
            + '</tr></table>' + box + _adoption_mark(item.get("adoption"))
            + '</tr></table></div>')


def _report_cue() -> str:
    """The "Full report" cue inside a card. Not a link of its own: the whole card is
    the link (``_card_link``)."""
    return (f'<div style="margin-top:8px;color:{_TEAL};font-size:13px;font-weight:600;">'
            'Full report &rarr;</div>')


def _card_link(url: str, inner: str) -> str:
    """One big tap target: the whole card (or row) is a single link to its report.
    A block-level <a> around the card's table; mail apps keep its text styles."""
    from src.email import _esc

    return (f'<a href="{_esc(url)}" class="ag-card" style="display:block;'
            'text-decoration:none;color:inherit;">' + inner + '</a>')


def _name_html(name: str) -> str:
    from src.email import _esc

    return (f'<div style="color:#eef2fb;font-size:13.5px;font-family:{_MONO};'
            f'margin:3px 0 4px;word-break:break-all;">{_esc(name)}</div>')


def _dnc_card(item: dict) -> str:
    """One Do not connect tool: answer, name, reason, both scores, Full report."""
    from src.email import _esc
    from src.trust_tiers import decision_for

    phrase = decision_for(DNC)
    return _card_link(item.get("page_url") or "", (
        f'<table width="100%" cellpadding="0" cellspacing="0" role="presentation" '
        f'style="{_CARD}"><tr>'
        f'<td style="width:4px;background-color:{phrase.color};border-radius:12px 0 0 12px;'
        'font-size:0;">&nbsp;</td><td style="padding:14px 16px;">'
        f'<div style="color:{phrase.color};font-size:14px;font-weight:800;">'
        f'{_esc(phrase.phrase)}</div>' + _name_html(item.get("name") or "")
        + '<div style="color:#93a1c0;font-size:13px;line-height:1.5;">'
        f'{_esc(item.get("decision_reason") or "")}</div>'
        + _scores(item) + _report_cue() + '</td></tr></table>')
    ) + '<div style="height:10px;line-height:10px;font-size:0;">&nbsp;</div>'


def _board(rows: list[str]) -> str:
    return (f'<table width="100%" cellpadding="0" cellspacing="0" role="presentation" '
            f'style="{_CARD}"><tr><td style="padding:4px 16px;">'
            '<table width="100%" cellpadding="0" cellspacing="0" role="presentation">'
            + "".join(rows) + '</table></td></tr></table>')


def _board_row(rank: int, item: dict, last: bool) -> str:
    """A ranked tool: its answer, its name and both scores; the whole row links to its
    report."""
    from src.email import _esc
    from src.trust_tiers import decision_for

    phrase = decision_for(item.get("decision") or "review")
    border = "" if last else "border-bottom:1px solid #1c2740;"
    return (
        f'<tr><td style="color:#63728f;font-size:12px;font-family:{_MONO};'
        f'padding:12px 10px 12px 0;width:14px;vertical-align:top;">{rank}</td>'
        f'<td style="{border}">'
        + _card_link(item.get("page_url") or "", (
            '<div style="padding:12px 0;">'
            f'<div style="color:{phrase.color};font-size:13px;font-weight:800;">'
            f'{_esc(phrase.phrase)}</div>'
            + _name_html(item.get("name") or "") + _scores(item) + _report_cue()
            + '</div>')) + '</td></tr>')


def certified_why(item: dict) -> str:
    files = item.get("files")
    where = (f" in {files:,} {'file' if files == 1 else 'files'}"
             if isinstance(files, int) and files > 0 else "")
    return f"No critical or high findings{where}. Passed all six Certified checks."


def certified_rule() -> str:
    """The Certified display rule (src.scanner.verdict.certified_mark_status), in words."""
    from src.scanner.verdict import CERTIFIED_MARK_MIN_SCORE

    return ("Certified is gated: all six checks pass and the answer is Safe to connect at "
            f"{CERTIFIED_MARK_MIN_SCORE} or higher, with the sandbox run finished and "
            "enough of the code read.")


def _cert_card(item: dict) -> str:
    """The month's most adopted newly Certified tool: the rosette, the answer, the one
    line why, both scores."""
    from src.email import _CERT_ROSETTE_URL, _esc
    from src.trust_tiers import decision_for

    phrase = decision_for("safe")
    return _card_link(item.get("page_url") or "", (
        f'<table width="100%" cellpadding="0" cellspacing="0" role="presentation" '
        f'style="{_CARD}"><tr>'
        '<td style="padding:16px 4px 16px 16px;width:56px;vertical-align:top;">'
        f'<img src="{_CERT_ROSETTE_URL}" width="44" height="47" alt="AgentAvow Certified" '
        'style="display:block;border:0;width:44px;height:47px;" /></td>'
        '<td style="padding:14px 16px 14px 10px;vertical-align:top;">'
        f'<div style="color:{phrase.color};font-size:14px;font-weight:800;">'
        f'{_esc(phrase.phrase)}</div>' + _name_html(item.get("name") or "")
        + f'<div style="color:#93a1c0;font-size:13px;line-height:1.5;">'
        f'{_esc(certified_why(item))}</div>'
        + _scores(item) + _report_cue() + '</td></tr></table>')
    ) + '<div style="height:10px;line-height:10px;font-size:0;">&nbsp;</div>'


def _stat(number: str, label: str, color: str, mark: str = "") -> str:
    from src.email import _esc

    num = (f'<div class="ag-stat-num" style="color:{color};font-size:26px;font-weight:800;'
           'line-height:1;">'
           f'{number}</div>')
    if mark:
        num = ('<table cellpadding="0" cellspacing="0" role="presentation"><tr>'
               f'<td style="padding-right:6px;vertical-align:middle;">{mark}</td>'
               f'<td style="vertical-align:middle;">{num}</td></tr></table>')
    return (f'<td class="ag-stat" style="{_CARD}padding:14px 12px;width:33%;'
            f'vertical-align:top;">{num}'
            f'<div style="color:#93a1c0;font-size:12px;line-height:1.4;margin-top:6px;">'
            f'{_esc(label)}</div></td>')


def _stats_html(content: dict) -> str:
    from src.email import _CERT_ROSETTE_URL

    n, c, checked = (int(content["count"]), int(content.get("certified_count") or 0),
                     int(content.get("checked") or 0))
    rosette = (f'<img src="{_CERT_ROSETTE_URL}" width="22" height="24" alt="AgentAvow '
               'Certified" style="display:block;border:0;width:22px;height:24px;" />')
    gap = '<td style="width:8px;font-size:0;">&nbsp;</td>'
    return _section(
        '<table width="100%" cellpadding="0" cellspacing="0" role="presentation"><tr>'
        + _stat(f"{n:,}", f"new {'tool reads' if n == 1 else 'tools read'} Do not connect",
                "#ef4444")
        + gap + _stat(f"{c:,}", f"{'tool' if c == 1 else 'tools'} earned AgentAvow Certified",
                      _TEAL, rosette)
        + gap + _stat(f"{checked:,}", f"{'tool' if checked == 1 else 'tools'} checked since "
                      f"{content['start']:%b} {content['start'].day}", "#eef2fb")
        + '</tr></table>')


def _risk_html(content: dict) -> str:
    from src.email import _esc

    risk = content.get("risk") or []
    if not risk:
        return ""
    top = max(r["pct"] for r in risk) or 1
    rows = []
    for r in risk:
        w = max(3, round(r["pct"] / top * 100))
        rows.append(
            f'<tr><td style="color:#c3ccdf;font-size:13px;padding:6px 10px 6px 0;'
            f'width:150px;">{_esc(r["name"])}</td>'
            '<td style="padding:6px 0;"><table cellpadding="0" cellspacing="0" '
            'role="presentation" style="width:100%;"><tr>'
            f'<td style="width:{w}%;height:8px;background-color:#ef4444;border-radius:4px;'
            'font-size:0;line-height:0;">&nbsp;</td><td style="font-size:0;">&nbsp;</td>'
            '</tr></table></td>'
            f'<td style="color:#eef2fb;font-size:13px;font-weight:700;padding:6px 0 6px 10px;'
            f'text-align:right;white-space:nowrap;width:44px;">{r["pct"]:g}%</td></tr>')
    base = int(content.get("risk_base") or 0)
    return _section(
        _kicker("Where the risk is")
        + f'<table width="100%" cellpadding="0" cellspacing="0" role="presentation" '
        f'style="{_CARD}"><tr><td style="padding:10px 16px;">'
        '<table width="100%" cellpadding="0" cellspacing="0" role="presentation">'
        + "".join(rows) + '</table>'
        + _note(f"Share of {base:,} tools with a critical or high finding of each kind, "
                "based on each tool's latest check.", "6px 0 4px")
        + '</td></tr></table>')


def _relied_html(content: dict) -> str:
    relied = content.get("relied") or []
    if not relied:
        return ""
    return _section(
        _kicker("Most relied upon · by adoption")
        + _board([_board_row(i + 1, it, i == len(relied) - 1) for i, it in enumerate(relied)])
        + _note("Widely used isn't the same as safe: check both scores."))


def _certified_html(content: dict) -> str:
    cert = content.get("certified") or []
    if not cert:
        return ""
    total = int(content.get("certified_count") or len(cert))
    rest = cert[1:]
    more = (_note(f"+{total - len(cert):,} more newly Certified on the Trust Index.",
                  "8px 0 0") if total > len(cert) else "")
    return _section(
        _kicker("AgentAvow Certified · the earned mark") + _cert_card(cert[0])
        + (_board([_board_row(i + 2, it, i == len(rest) - 1) for i, it in enumerate(rest)])
           if rest else "")
        + more + _note(certified_rule()))


def _dnc_html(content: dict, browse_url: str) -> str:
    from src.email import _esc

    items = content["items"]
    more = int(content["count"]) - len(items)
    link = (f'<p style="margin:0;font-size:13px;font-weight:600;"><a href="'
            f'{_esc(browse_url)}" style="display:block;padding:13px 0;line-height:18px;'
            f'color:{_TEAL};text-decoration:none;">'
            + (f"+{more:,} more: see every tool that reads Do not connect" if more > 0
               else "See every tool that reads Do not connect") + ' &rarr;</a></p>')
    intro = (f'<p style="color:#c3ccdf;font-size:15px;line-height:1.6;margin:0 0 6px;">'
             f'{_esc(count_line(content))}</p>'
             f'<p style="color:#93a1c0;font-size:13px;line-height:1.55;margin:0 0 14px;">'
             f'{_esc(DNC_LINE)}</p>')
    return _section(_kicker("Do not connect this month") + intro
                    + "".join(_dnc_card(i) for i in items) + link)


def subject_month(content: dict) -> str:
    """The reported month with its year ("December 2026") with its year, so each month's subject is
    different and mail apps don't thread every month together."""
    start = content.get("start")
    if isinstance(start, datetime):
        return start.strftime("%B %Y")
    return str(content["month"])


def digest_subject(content: dict, preview: bool = False) -> str:
    """The subject: the month and year first (unique per month), then the month's
    count and how many of them are inside."""
    n, k = int(content["count"]), len(content["items"])
    finds = "find" if n == 1 else "finds"
    subject = (f"AgentAvow Trust Index, {subject_month(content)}: {n:,} new Do not "
               f"connect {finds}")
    if k and k < n:
        subject += f", the {k} most used inside"
    elif k and n > 1:
        subject += ", all inside"
    return ("[Preview] " + subject) if preview else subject


def count_line(content: dict) -> str:
    month, n, k = content["month"], int(content["count"]), len(content["items"])
    tools = "tool that reads" if n == 1 else "tools that read"
    line = f"In {month} we found {n:,} new {tools} Do not connect."
    if not k:
        return line
    shown = ("Here it is." if k == 1 and n == 1
             else "Here's the most used one." if k == 1
             else "Here they are, most used first." if k == n
             else f"Here are the {k} most used.")
    return f"{line} {shown}"


def preview_banner(content: dict) -> str:
    """The admin preview's banner when this month would be skipped."""
    n = int(content["count"])
    return (f"[Preview] This month would NOT be sent: only {n} named "
            f"{'tool' if n == 1 else 'tools'} (minimum {int(content.get('min_items') or 0)})")


def render_digest_email(content: dict, *, unsubscribe_url: str, first: bool,
                        account: bool, preview: bool = False) -> tuple[str, str]:
    """(subject, html) of one digest email."""
    from src.email import _esc, _load_template, postal_address_line

    base = settings.base_url.rstrip("/")
    subject = digest_subject(content, preview)
    line = count_line(content)
    banner = ""
    if preview and content.get("skip"):
        banner = ('<tr><td style="padding:0 0 14px;"><div style="background-color:#3a1212;'
                  'border:1px solid #ef4444;border-radius:10px;padding:12px 16px;'
                  'color:#fecaca;font-size:14px;font-weight:700;line-height:1.5;">'
                  f'{_esc(preview_banner(content))}</div></td></tr>')
    why = WHY_ACCOUNT if account else WHY_SUBSCRIBER
    why_html = (f'<p style="color:#93a1c0;font-size:13px;line-height:1.55;margin:0 0 4px;">'
                f'{_esc(why)}</p>' if first else "")
    footer_a = 'style="color:#2dd4bf;text-decoration:none;"'
    settings_link = (f' &middot; <a href="{_esc(base + "/account")}" {footer_a}>'
                     "Email settings</a>" if account else "")
    footer = (
        '<p style="color:#63728f;font-size:12px;line-height:1.5;margin:0;">'
        f'<a href="{_esc(unsubscribe_url)}" {footer_a}>Turn off this email</a> (no sign-in)'
        f"{settings_link}</p>" + postal_address_line()
    )
    browse_url = base + BROWSE_DNC_PATH
    html = _load_template(
        "digest.html",
        _raw={
            "banner": banner,
            "stats": _stats_html(content),
            "dnc": _dnc_html(content, browse_url),
            "risk": _risk_html(content),
            "relied": _relied_html(content),
            "certified": _certified_html(content),
            "why": why_html,
            "footer": footer,
        },
        preheader=line,
        month=content["month"],
        index_url=base + INDEX_PATH,
        plugin_url=base + PLUGIN_PATH,
        claude_url=base + CLAUDE_APPS_PATH,
        chatgpt_url=base + CHATGPT_PATH,
        tip=plugin_tip(content["start"]),
        fallback=f"{line} {base + INDEX_PATH}",
    )
    return subject, html


# --- recipients -----------------------------------------------------------------------


@dataclass
class Recipient:
    email: str
    hash: str
    account: bool
    entity_id: uuid.UUID | None = None
    subscriber_id: uuid.UUID | None = None
    email_watch_id: uuid.UUID | None = None


async def digest_recipients(db: AsyncSession, now: datetime | None = None) -> list[Recipient]:
    """Every address that gets this month's digest, one per address (see the module
    docstring)."""
    from src.email_events import recipient_hash

    now = now or _now()
    out: dict[str, Recipient] = {}
    accounts = (await db.execute(
        select(Entity.id, Entity.email).where(
            Entity.type == EntityType.HUMAN,
            Entity.is_active.is_(True),
            Entity.email.isnot(None),
            Entity.email_verified.is_(True),
            Entity.digest_opt_out.is_(False),
            (Entity.suspended_until.is_(None)) | (Entity.suspended_until <= now),
        ).order_by(Entity.created_at, Entity.id)
    )).all()
    # An account that already got this month's digest at another address (it changed
    # its email since) isn't sent it again at the new one.
    sent_at: dict[uuid.UUID, set[str]] = {}
    for eid, h in (await db.execute(
            select(DigestSend.entity_id, DigestSend.recipient_hash).where(
                DigestSend.period == period_for(now), DigestSend.entity_id.isnot(None),
                DigestSend.status == "sent"))).all():
        sent_at.setdefault(eid, set()).add(h)
    for eid, email in accounts:
        addr = (email or "").strip().lower()
        h = recipient_hash(addr) if addr else ""
        if eid in sent_at and h not in sent_at[eid]:
            continue
        if addr and addr not in out:
            out[addr] = Recipient(addr, h, True, entity_id=eid)
    # An address that has an account is the account's to decide: a footer sign-up or
    # email watch with the same address never sends past it (an account that is off,
    # deactivated, suspended or not a person's).
    account_addrs = set((await db.execute(
        select(func.lower(Entity.email)).where(Entity.email.isnot(None)))).scalars().all())
    for sid, email in (await db.execute(
            select(DigestSubscriber.id, DigestSubscriber.email)
            .order_by(DigestSubscriber.confirmed_at, DigestSubscriber.id))).all():
        addr = (email or "").strip().lower()
        if addr and addr not in out and addr not in account_addrs:
            out[addr] = Recipient(addr, recipient_hash(addr), False, subscriber_id=sid)
    for wid, email in (await db.execute(
            select(EmailWatch.id, EmailWatch.email).where(EmailWatch.digest.is_(True))
            .order_by(EmailWatch.confirmed_at, EmailWatch.id))).all():
        addr = (email or "").strip().lower()
        if addr and addr not in out and addr not in account_addrs:
            out[addr] = Recipient(addr, recipient_hash(addr), False, email_watch_id=wid)
    if not out:
        return []
    paused = set((await db.execute(
        select(EmailAddressHealth.recipient_hash).where(
            EmailAddressHealth.recipient_hash.in_([r.hash for r in out.values()]),
            EmailAddressHealth.paused_at.isnot(None))
    )).scalars().all())
    return [r for r in out.values() if r.hash not in paused]


# --- sending --------------------------------------------------------------------------


async def _claim(db: AsyncSession, period: str, r: Recipient, token: str) -> bool:
    """Claim this address for this month: True when this run may send to it (a new
    claim, or a retry after a failed send). Committed before the email goes."""
    h = token_hash(token)
    got = (await db.execute(
        pg_insert(DigestSend)
        .values(id=uuid.uuid4(), period=period, recipient_hash=r.hash,
                entity_id=r.entity_id, subscriber_id=r.subscriber_id,
                email_watch_id=r.email_watch_id, status="claimed",
                unsubscribe_token_hash=h)
        .on_conflict_do_nothing(index_elements=["period", "recipient_hash"])
        .returning(DigestSend.id)
    )).scalar_one_or_none()
    if got is None:
        got = (await db.execute(
            update(DigestSend)
            .where(DigestSend.period == period, DigestSend.recipient_hash == r.hash,
                   DigestSend.status == "failed")
            .values(status="claimed", unsubscribe_token_hash=h,
                    entity_id=r.entity_id, subscriber_id=r.subscriber_id,
                    email_watch_id=r.email_watch_id)
            .returning(DigestSend.id)
        )).scalar_one_or_none()
    await db.commit()
    return got is not None


async def _first_for(db: AsyncSession, r: Recipient, period: str) -> bool:
    n = await db.scalar(select(func.count()).select_from(DigestSend).where(
        DigestSend.recipient_hash == r.hash, DigestSend.status == "sent",
        DigestSend.period != period))
    return not n


async def _set_status(db: AsyncSession, period: str, r: Recipient, status: str) -> None:
    await db.execute(
        update(DigestSend)
        .where(DigestSend.period == period, DigestSend.recipient_hash == r.hash)
        .values(status=status, sent_at=_now() if status == "sent" else None))
    await db.commit()


async def run_monthly_digest(db: AsyncSession, now: datetime | None = None, *,
                             force: bool = False) -> dict[str, Any]:
    """Send this month's digest to every recipient not sent yet. Safe to run again: each
    address is claimed once per month. ``force`` sends even when ``digest_enabled`` is
    off (tests and a manual run only)."""
    if not settings.digest_enabled and not force:
        return {"status": "disabled"}
    now = now or _now()
    period = period_for(now)
    content = await build_digest_content(db, now)
    if content["skip"]:
        # A thin month: nobody gets an email. Said in the log and the audit log.
        logger.info("digest %s: skipped, %s", period, content["skip_reason"])
        try:
            from src.audit import log_action

            await log_action(db, action="digest.skipped", details={
                "period": period, "month": content["month"], "count": content["count"],
                "min_items": content["min_items"], "reason": content["skip_reason"]})
            await db.commit()
        except Exception:
            logger.warning("digest: audit entry for the skip failed", exc_info=False)
        return {"status": "skipped_thin", "period": period, "count": content["count"],
                "reason": content["skip_reason"]}
    recipients = await digest_recipients(db, now)

    from src.email import send_email
    from src.email_queue import wait_for_send_capacity

    summary = {"status": "done", "period": period, "recipients": len(recipients),
               "sent": 0, "failed": 0, "skipped": 0, "items": len(content["items"]),
               "count": content["count"]}
    for r in recipients:
        token = secrets.token_urlsafe(32)
        if not await _claim(db, period, r, token):
            summary["skipped"] += 1
            continue
        first = await _first_for(db, r, period)
        subject, html = render_digest_email(
            content, unsubscribe_url=turn_off_url(token), first=first, account=r.account)
        await wait_for_send_capacity()
        try:
            ok = await send_email(r.email, subject, html, private=True,
                                  headers=turn_off_headers(token), kind="digest")
        except Exception:
            logger.warning("digest: a send raised", exc_info=False)
            ok = False
        await _set_status(db, period, r, "sent" if ok else "failed")
        summary["sent" if ok else "failed"] += 1
    logger.info("digest %s: %s", period, summary)
    return summary


async def send_preview(db: AsyncSession, admin: Entity, *, account: bool = True,
                       now: datetime | None = None) -> dict[str, Any]:
    """Send the digest as it would go out now to the admin's own address, marked
    [Preview], with the first-time "why" line. A month that would be skipped (too few
    tools to name) still sends here, with a banner at the top saying so. Its Turn off
    link works (it turns the admin's own digest off). Works whether or not
    ``digest_enabled`` is on."""
    from src.email import send_email
    from src.email_events import recipient_hash

    email = (admin.email or "").strip().lower()
    if not email:
        return {"sent": False, "reason": "no_email"}
    now = now or _now()
    content = await build_digest_content(db, now)
    token = secrets.token_urlsafe(32)
    db.add(DigestSend(period="p" + now.strftime("%Y%m%d%H%M%S"),
                      recipient_hash=recipient_hash(email), entity_id=admin.id,
                      status="preview", unsubscribe_token_hash=token_hash(token)))
    await db.commit()
    subject, html = render_digest_email(content, unsubscribe_url=turn_off_url(token),
                                        first=True, account=account, preview=True)
    ok = await send_email(email, subject, html, private=True,
                          headers=turn_off_headers(token), kind="digest")
    return {"sent": bool(ok), "count": content["count"], "items": len(content["items"]),
            "month": content["month"], "would_send": not content["skip"],
            "skip_reason": content["skip_reason"]}


# --- turning it off -----------------------------------------------------------------------


async def turn_off_by_token(db: AsyncSession, token: str) -> bool | None:
    """Turn the digest off for the address behind a Turn off code: the account's
    switch, the footer sign-up (deleted), and any email watch's digest. True when it
    was turned off now, False when it was already off, None for an unknown code."""
    if not token or len(token) > 128:
        return None
    send = (await db.execute(select(DigestSend).where(
        DigestSend.unsubscribe_token_hash == token_hash(token)))).scalar_one_or_none()
    if send is None:
        return None
    email = ""
    if send.entity_id is not None:
        ent = await db.get(Entity, send.entity_id)
        email = (ent.email or "") if ent is not None else ""
    if not email and send.subscriber_id is not None:
        sub = await db.get(DigestSubscriber, send.subscriber_id)
        email = sub.email if sub is not None else ""
    if not email and send.email_watch_id is not None:
        ew = await db.get(EmailWatch, send.email_watch_id)
        email = ew.email if ew is not None else ""
    if not email:
        return False
    return await turn_off_for_address(db, email, source="digest_link")


async def turn_off_for_address(db: AsyncSession, email: str, *, source: str) -> bool:
    """Stop the digest to this address everywhere it comes from. True when anything
    changed. Commits."""
    from sqlalchemy import delete

    from src.audit import log_action

    addr = email.strip().lower()
    changed = False
    for ent in (await db.execute(select(Entity).where(
            func.lower(Entity.email) == addr, Entity.type == EntityType.HUMAN))
            ).scalars().all():
        if not ent.digest_opt_out:
            ent.digest_opt_out = True
            changed = True
            await log_action(db, action="account.digest_off", entity_id=ent.id,
                             details={"source": source})
    gone = await db.execute(delete(DigestSubscriber).where(DigestSubscriber.email == addr))
    changed = changed or bool(gone.rowcount)
    watched = await db.execute(update(EmailWatch).where(
        EmailWatch.email == addr, EmailWatch.digest.is_(True)).values(digest=False))
    changed = changed or bool(watched.rowcount)
    await db.commit()
    return changed


# --- the schedule --------------------------------------------------------------------------


def is_due(now: datetime) -> bool:
    """On the send day at or after the send hour, or the two days after it (a missed
    day catches up)."""
    day, hour = settings.digest_send_day, settings.digest_send_hour_utc
    if now.day == day:
        return now.hour >= hour
    return day < now.day <= day + 2


async def scheduled_tick(now: datetime | None = None) -> dict[str, Any] | None:
    """One scheduler tick: run the month's digest when it is due and not done yet."""
    if not settings.digest_enabled:
        return None
    now = now or _now()
    if not is_due(now):
        return None
    period = period_for(now)
    try:
        from src.redis_client import get_redis

        if await get_redis().get(DONE_KEY + period):
            return None
    except Exception:
        logger.debug("digest: done-marker read failed", exc_info=True)
    from src.database import async_session

    async with async_session() as db:
        summary = await run_monthly_digest(db, now)
    if summary.get("status") in ("done", "skipped_thin"):
        # Done for the month; after failed sends, look again in 6 hours (failed
        # addresses are tried again, everyone else is skipped).
        ttl = 6 * 3600 if summary.get("failed") else 5 * 86400
        try:
            from src.redis_client import get_redis

            await get_redis().set(DONE_KEY + period, "1", ex=ttl)
        except Exception:
            logger.debug("digest: done-marker write failed", exc_info=True)
    return summary


DIGEST_TICK_SECONDS = 15 * 60


async def monthly_digest_loop(interval: int = DIGEST_TICK_SECONDS) -> None:
    """The scheduler's digest loop (lock holder only): checks every 15 minutes."""
    logger.info("Monthly digest loop started (interval=%ds)", interval)
    while True:
        try:
            await scheduled_tick()
        except Exception:
            logger.exception("Monthly digest tick failed")
        await asyncio.sleep(interval)
