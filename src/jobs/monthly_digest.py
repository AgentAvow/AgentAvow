"""The monthly email about unsafe tools (the digest).

Once a month (``settings.digest_send_day``, at or after ``digest_send_hour_utc``; the
scheduler's ``_monthly_digest_loop``) every recipient gets one email listing the past
month's new Do not connect finds from the public catalog:

* **Recipients** (``digest_recipients``): accounts with the digest on (a person's
  account, active, not suspended, with a confirmed address, ``digest_opt_out`` false),
  addresses that confirmed the footer sign-up (``digest_subscribers``) and the older
  email watches that asked for the digest. One email per address. An address that
  has an account follows the account only: a sign-up or email watch with the same
  address is skipped when the account is off, deactivated, suspended or an agent's.
  An address paused after bounces or a spam complaint (src/email_events.py) is left out.
* **Content** (``build_digest_content``): how many tools first scanned last month read
  Do not connect now, and the top ``digest_max_items`` of them by adoption. The owner's
  rule for the Trust Index (src/api/trust_index_router.py) holds here too: a tool is
  listed by name only when a person confirmed its finding (and it still reads Do not
  connect for the same reason) or its answer needs no judgment (``auto_kind``: a
  known-malicious package or dependency, or a planted credential the sandbox saw
  leaving). The count line covers every new find. Each listed tool shows its answer,
  reason, trust score (with the trust bar) and adoption score, and links to its report.
* Every email has the plugin line ("Get every install checked automatically") and one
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

from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from src.config import settings
from src.models import (
    CommunityScan,
    DigestSend,
    DigestSubscriber,
    DncReview,
    EmailAddressHealth,
    EmailWatch,
    Entity,
    EntityType,
)

logger = logging.getLogger(__name__)

DNC = "do_not_connect"
PLUGIN_PATH = "/claude-code"
BROWSE_DNC_PATH = "/browse?dec=do_not_connect"
DONE_KEY = "ag:digest:done:"
# How many new Do not connect rows are looked at for the "needs no judgment" check.
AUTO_LOOKUPS_MAX = 300

# The plugin "Did you know" tips: one per email, taking turns by month. Every line is
# something the plugin does today (plugins/agentavow-trust/README.md).
PLUGIN_TIPS = (
    "When Claude runs npm install or pip install with a named package, the plugin checks "
    "each package first and asks you before one that reads Do not connect.",
    "If a server's tool definitions change after it was checked, the plugin asks before "
    "the next call. That's the silent change a rug-pull hides behind.",
    "At the start of each session the plugin checks the MCP servers Claude Code can use "
    "and your project's direct dependencies, and Claude opens with a one-line summary.",
    "You can ask in plain words (\"is this MCP server safe?\") or type "
    "/agentavow-trust:scan npm chalk.",
    "The same plugin runs in OpenAI's Codex: codex plugin marketplace add "
    "AgentAvow/AgentAvow.",
    "Checked a server yourself and want it anyway? The plugin shows you one line to add "
    "to allow that one server, and nothing else.",
)
DNC_LINE = ("Do not connect means the check found something that should stop you. With "
            "the plugin, Claude Code asks before you install it, and stops calls to a "
            "server that's already connected.")
WHY_ACCOUNT = ("You're getting this because you have an AgentAvow account. Accounts get "
               "this one email a month about unsafe tools, and nothing else. Turn it off "
               "any time with the link below.")
WHY_SUBSCRIBER = ("You're getting this because you signed up for it on agentavow.com. "
                  "It's one email a month about unsafe tools, and nothing else. Turn it "
                  "off any time with the link below.")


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


async def build_digest_content(db: AsyncSession, now: datetime | None = None,
                               limit: int | None = None, *,
                               window: tuple[datetime, datetime] | None = None,
                               ) -> dict[str, Any]:
    """``{month, start, end, count, listed_count, items}`` for the email (see the module
    docstring). ``items`` are dicts with ``name``, ``page_url``, ``trust_score``,
    ``decision_reason`` and ``adoption`` ({count, unit, score_0_100} or None).
    ``listed_count`` is how many new finds may be named (a person confirmed them, or
    they need no judgment), before ``limit``. ``window`` replaces last month's
    ``report_window`` (``new_dnc_finds_count`` passes the last 7 days)."""
    from src.api.scan_catalog_router import page_key, page_path_for
    from src.api.trust_index_router import _confirmed_now, auto_kind, catalog_rows

    now = now or _now()
    limit = limit or settings.digest_max_items
    start, end = window or report_window(now)

    new_rows = (await db.execute(
        select(CommunityScan.surface, CommunityScan.owner, CommunityScan.repo,
               CommunityScan.full_name, CommunityScan.adoption_score,
               CommunityScan.adoption_count, CommunityScan.adoption_unit)
        .where(CommunityScan.decision == DNC,
               CommunityScan.first_scanned_at >= start,
               CommunityScan.first_scanned_at < end,
               CommunityScan.surface != "x402")
    )).all()
    adoption_by_path: dict[str, dict] = {}
    new_paths: set[str] = set()
    for s, o, r, full, a_score, a_count, a_unit in new_rows:
        path = page_path_for(s, r, full or f"{o}/{r}",
                             endpoint_url=r if s == "mcp" else None)
        if not path:
            continue
        new_paths.add(path.lower())
        if a_score or a_count:
            adoption_by_path[path.lower()] = {"count": a_count, "unit": a_unit,
                                              "score_0_100": a_score}

    reviews = {rv.page_key: rv for rv in (await db.execute(
        select(DncReview).where(DncReview.page_key.isnot(None)))).scalars().all()}
    confirmed_in_window = {
        k for k, rv in reviews.items()
        if rv.verdict == "confirmed" and rv.reviewed_at is not None
        and start <= _aware(rv.reviewed_at) < end}

    by_key: dict[str, Any] = {}
    for row in await catalog_rows(db):
        k = page_key(row)
        if k and k not in by_key:
            by_key[k] = row

    def _path(row: Any) -> str:
        return (getattr(row, "page_path", None) or "").lower()

    new_keys = [k for k, row in by_key.items()
                if getattr(row, "decision", None) == DNC and _path(row) in new_paths]
    count = len(new_keys)
    candidates = list(dict.fromkeys(new_keys + sorted(
        k for k in confirmed_in_window
        if k in by_key and getattr(by_key[k], "decision", None) == DNC)))

    listed: list[Any] = []
    unchecked: list[Any] = []
    for k in candidates:
        rv, row = reviews.get(k), by_key[k]
        if _confirmed_now(rv, row):
            listed.append(row)
        elif rv is None or rv.verdict != "not_confirmed":
            unchecked.append(row)
    unchecked.sort(key=lambda r: -_adoption_rank(r, adoption_by_path)[0])
    for row in unchecked[:AUTO_LOOKUPS_MAX]:
        try:
            if await auto_kind(row) is not None:
                listed.append(row)
        except Exception:
            logger.debug("digest: auto check failed", exc_info=True)

    listed.sort(key=lambda r: (_adoption_rank(r, adoption_by_path), _path(r)), reverse=True)
    base = settings.base_url.rstrip("/")
    items = []
    for row in listed[:limit]:
        items.append({
            "name": _display_name(row),
            "page_url": base + (getattr(row, "page_path", None) or "/browse"),
            "trust_score": getattr(row, "trust_score", None),
            "decision_reason": getattr(row, "decision_reason", None) or "",
            "adoption": _adoption_of(row, adoption_by_path),
        })
    return {"month": month_label(start), "start": start, "end": end,
            "count": max(count, len(items)), "listed_count": len(listed), "items": items}


async def new_dnc_finds_count(db: AsyncSession, now: datetime | None = None,
                              days: int = 7) -> int:
    """New Do not connect finds in the public catalog over the last ``days`` days that
    may be named: a person confirmed them or they need no judgment (the digest's and
    the Trust Index's rule). The hosted connector's weekly line reads this."""
    now = now or _now()
    content = await build_digest_content(db, now, limit=1,
                                         window=(now - timedelta(days=days), now))
    return int(content["listed_count"])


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


def _item_html(item: dict) -> str:
    from src.email import (
        _adoption_cell,
        _esc,
        _grade_and_color,
        trust_bar_html,
    )
    from src.trust_tiers import decision_for, tier_for_score

    score = item.get("trust_score")
    _grade, color = _grade_and_color(score)
    tier = tier_for_score(score).display if score is not None else ""
    phrase = decision_for(DNC)
    reason = _esc(item.get("decision_reason") or "")
    url = _esc(item.get("page_url") or "")
    return (
        '<tr><td style="padding:0 32px 22px;">'
        '<table width="100%" cellpadding="0" cellspacing="0" role="presentation" '
        'style="border-top:1px solid #1c2740;"><tr><td style="padding:18px 0 0;">'
        '<p style="color:#eef2fb;font-size:14px;font-family:\'SF Mono\',Menlo,Consolas,'
        f'monospace;margin:0 0 8px;word-break:break-all;">{_esc(item.get("name") or "")}</p>'
        f'<p style="color:{phrase.color};font-size:16px;font-weight:800;margin:0 0 4px;">'
        f'{_esc(phrase.phrase)}</p>'
        f'<p style="color:#93a1c0;font-size:13px;line-height:1.5;margin:0 0 14px;">{reason}</p>'
        '<table cellpadding="0" cellspacing="0" role="presentation" '
        'style="background-color:#0a0e18;border-radius:14px;"><tr>'
        f'<td style="padding:16px 0 16px 16px;vertical-align:middle;">'
        f'{trust_bar_html(score, color)}</td>'
        '<td style="padding:16px 14px 16px 12px;vertical-align:top;">'
        '<div style="color:#63728f;font-size:10px;font-weight:700;letter-spacing:1.2px;'
        'text-transform:uppercase;font-family:\'SF Mono\',Menlo,Consolas,monospace;'
        'margin-bottom:8px;">Trust</div>'
        f'<div style="color:{color};font-size:34px;font-weight:800;line-height:1;">'
        f'{score if score is not None else "&mdash;"}'
        '<span style="color:#63728f;font-size:14px;font-weight:600;">/100</span></div>'
        f'<div style="color:{color};font-size:13px;font-weight:700;margin-top:6px;">'
        f'{_esc(tier)}</div></td>'
        '<td style="padding:16px 16px 16px 14px;vertical-align:top;'
        f'border-left:1px solid #1c2740;">{_adoption_cell(item.get("adoption"))}</td>'
        '</tr></table>'
        f'<p style="margin:10px 0 0 2px;font-size:13px;font-weight:600;"><a href="{url}" '
        'style="color:#2dd4bf;text-decoration:none;">Full report &rarr;</a></p>'
        '</td></tr></table></td></tr>'
    )


def render_digest_email(content: dict, *, unsubscribe_url: str, first: bool,
                        account: bool, preview: bool = False) -> tuple[str, str]:
    """(subject, html) of one digest email."""
    from src.email import _esc, _load_template, postal_address_line

    base = settings.base_url.rstrip("/")
    month, count, items = content["month"], int(content["count"]), content["items"]
    tools = "tool that reads" if count == 1 else "tools that read"
    subject = f"AgentAvow monthly: {count} new {tools} Do not connect"
    if preview:
        subject = "[Preview] " + subject
    if items:
        shown = ("Here it is." if len(items) == 1 and count == 1
                 else "Here's the most used one." if len(items) == 1
                 else f"Here are the {len(items)} most used.")
        count_line = f"In {month} we found {count} new {tools} Do not connect. " + shown
    else:
        count_line = f"In {month} we found {count} new {tools} Do not connect."
    why = WHY_ACCOUNT if account else WHY_SUBSCRIBER
    why_html = (f'<p style="color:#93a1c0;font-size:13px;line-height:1.55;margin:0 0 4px;">'
                f'{_esc(why)}</p>' if first else "")
    footer_a = 'style="color:#2dd4bf;text-decoration:none;"'
    settings_link = (f' &middot; <a href="{_esc(base + "/account")}" {footer_a}>'
                     "Email settings</a>" if account else "")
    footer = (
        '<p style="color:#63728f;font-size:12px;line-height:1.5;margin:0;">'
        "The monthly email about unsafe tools from AgentAvow."
        f' <a href="{_esc(unsubscribe_url)}" {footer_a}>Turn off</a> (no sign-in)'
        f"{settings_link}.</p>" + postal_address_line()
    )
    html = _load_template(
        "digest.html",
        _raw={
            "items": "".join(_item_html(i) for i in items),
            "why": why_html,
            "footer": footer,
        },
        preheader=count_line,
        month=month,
        count_line=count_line,
        browse_url=base + BROWSE_DNC_PATH,
        dnc_line=DNC_LINE,
        plugin_url=base + PLUGIN_PATH,
        tip=plugin_tip(content["start"]),
        fallback=f"{count_line} {base + BROWSE_DNC_PATH}",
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
    for eid, email in accounts:
        addr = (email or "").strip().lower()
        if addr and addr not in out:
            out[addr] = Recipient(addr, recipient_hash(addr), True, entity_id=eid)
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
    if not content["count"] and not content["items"]:
        logger.info("digest %s: no new Do not connect finds, nothing sent", period)
        return {"status": "nothing_to_send", "period": period}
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
    [Preview], with the first-time "why" line. Its Turn off link works (it turns the
    admin's own digest off). Works whether or not ``digest_enabled`` is on."""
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
            "month": content["month"]}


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
    if summary.get("status") in ("done", "nothing_to_send"):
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
