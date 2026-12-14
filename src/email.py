from __future__ import annotations

import contextvars
import html as html_mod
import logging
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from pathlib import Path

from src.config import settings
from src.email_queue import recipient_for_log, subject_for_log

logger = logging.getLogger(__name__)

# Load templates once at import time
_TEMPLATE_DIR = Path(__file__).parent / "templates"


def _grade_and_color(score: int | None) -> tuple[str, str]:
    """Letter grade (canonical bands, src/scoring.py — kept for parity tests; the email
    never renders it) + the hex colour of the score's trust TIER (src/trust_tiers.py),
    so the number and power bar in a watch email are the same colour as the badge and
    the score page it links to."""
    from src.scoring import grade_from_score
    from src.trust_tiers import trust_color
    return grade_from_score(score), trust_color(score)


def _esc(text: str) -> str:
    """HTML-escape a value inserted through ``_raw``."""
    import html as _html
    return _html.escape(text or "", quote=True)


# The marks emails draw as PNGs (Gmail strips SVG): static files in web/public/email/,
# rendered by web/scripts/render-email-marks.mjs from the site's SVG artwork. Absolute
# agentavow.com URLs like the logo, so they load in every inbox.
_EMAIL_MARKS = "https://agentavow.com/email"
_CERT_ROSETTE_URL = f"{_EMAIL_MARKS}/certified-rosette.png"
_ADOPTION_TEAL = "#2dd4bf"
_ADOPTION_MAGENTA = "#e879f9"
_KICKER = ("color:#63728f;font-size:10px;font-weight:700;letter-spacing:1.2px;"
           "text-transform:uppercase;font-family:'SF Mono',Menlo,Consolas,monospace;"
           "margin-bottom:8px;")


def adoption_facts(adoption: dict | None) -> dict | None:
    """The adoption a watch email shows, or None when it was not measured.

    ``adoption`` is the scan result's ``{count, unit, score_0_100}``. A missing score
    with a count falls back to the card's log scale of the count, as the badges do. No
    count and no score is "not measured", never a measured 0. The level word comes
    from ``src.api.badge_avow.adoption_level``, the twin of the site's
    ``adoptionTierWord`` (web/src/rebrand/components/TrustMark.tsx)."""
    if not isinstance(adoption, dict):
        return None
    from src.api.badge_avow import _compact, adoption_level, adoption_pct_from_count
    try:
        count = max(0, int(adoption.get("count") or 0))
    except (TypeError, ValueError):
        count = 0
    raw = adoption.get("score_0_100")
    try:
        pct = max(0, min(100, int(raw))) if raw is not None else None
    except (TypeError, ValueError):
        pct = None
    if pct is None:
        pct = adoption_pct_from_count(count)
    if count <= 0 and pct <= 0:
        return None
    unit = str(adoption.get("unit") or "").strip()
    return {
        "score": pct, "word": adoption_level(pct),
        "count_text": f"{_compact(count)} {unit}".strip() if count else "",
    }


def adoption_gauge_url(pct: int | None) -> str:
    """The needle-gauge PNG for an adoption score: the site's AdoptionMini gauge,
    pre-rendered at 5-point steps (web/scripts/render-email-marks.mjs), or the
    no-signal gauge for None. Static files, so no route and nothing typed in the URL."""
    if pct is None:
        return f"{_EMAIL_MARKS}/adoption-gauge-none.png"
    step = max(0, min(100, int(round(pct / 5.0)) * 5))
    return f"{_EMAIL_MARKS}/adoption-gauge-{step:03d}.png"


def _gauge_img(pct: int | None) -> str:
    alt = "Adoption gauge" if pct is not None else "No adoption signal yet"
    return (f'<img src="{adoption_gauge_url(pct)}" width="56" height="30" alt="{alt}"'
            ' style="display:block;border:0;width:56px;height:30px;margin:0 0 8px -2px;" />')


def _adoption_cell(adoption: dict | None) -> str:
    """The ADOPTION column of the watch email's score panel, the site's adoption
    artwork: the needle gauge, the 0-100 adoption score in teal, the level word in
    magenta and the headline count under it; the empty gauge and a quiet "Not measured
    yet" when there is no adoption data."""
    facts = adoption_facts(adoption)
    if facts is None:
        return (
            f'<div style="{_KICKER}">Adoption</div>' + _gauge_img(None)
            + '<div style="color:#63728f;font-size:13px;font-weight:600;line-height:1.4;">'
            "Not measured yet</div>"
        )
    count = (f'<div style="color:#93a1c0;font-size:13px;font-weight:600;margin-top:8px;">'
             f'{_esc(facts["count_text"])}</div>' if facts["count_text"] else "")
    return (
        f'<div style="{_KICKER}">Adoption</div>' + _gauge_img(facts["score"]) +
        f'<div style="color:{_ADOPTION_TEAL};font-size:40px;font-weight:800;line-height:1;">'
        f'{facts["score"]}<span style="color:#63728f;font-size:16px;font-weight:600;">'
        "/100</span></div>"
        f'<div style="color:{_ADOPTION_MAGENTA};font-size:13px;font-weight:700;'
        f'margin-top:6px;">{_esc(facts["word"])}</div>'
        + count
    )


def trust_bar_html(score: int | None, color: str) -> str:
    """Email-native trust mark in the badge design (option C): the vertical 10-segment
    bar drawn beside the score and tier word. SVG is stripped by Gmail, so the bar is
    drawn with table cells (renders everywhere); filled = round(score/10) from the
    bottom, in the tier colour, the rest neutral slate. Shared by the watch alert and
    the monthly digest."""
    lv = round((score or 0) / 10)
    rows = []
    for i in range(9, -1, -1):
        fill = color if i < lv else "#243458"
        rows.append(
            f'<tr><td style="width:16px;height:7px;background-color:{fill};'
            f'border-radius:1px;font-size:0;line-height:0;">&nbsp;</td></tr>'
        )
        if i > 0:
            rows.append('<tr><td style="height:3px;font-size:0;line-height:0;">&nbsp;</td></tr>')
    return ('<table cellpadding="0" cellspacing="0" role="presentation">'
            + "".join(rows) + "</table>")


def certified_rosette_html() -> str:
    """The Certified rosette PNG an email shows IN PLACE of the trust bar when the mark
    is earned (only ever beside a Safe answer)."""
    return (f'<img src="{_CERT_ROSETTE_URL}" width="44" height="47"'
            ' alt="AgentAvow Certified" style="display:block;border:0;width:44px;'
            'height:47px;" />')


def render_watch_notification(
    kind: str, owner: str, repo: str,
    old_score: int | None, new_score: int | None,
    decision: dict | None = None,
    old_decision: dict | None = None,
    *,
    footer_html: str | None = None,
    page_url: str | None = None,
    adoption: dict | None = None,
) -> tuple[str, str]:
    """Build (subject, html) for a watch email. ``kind`` is drop | improve | drift |
    skills (a live MCP server's skills changed) | answer (the answer got worse or the
    Certified mark came off) | answer_improve.

    ``old_decision`` ({decision, certified}) is the answer at the last re-scan, given
    when the answer or mark moved: the message then names the old answer too.

    ``decision`` is the watch's three-phrase decision ({decision, decision_reason,
    certified}); the email leads with it ("Review before you connect · one high
    finding: …"), the trust number and bar sit underneath. Absent → decided from the
    new score alone.

    ``footer_html`` replaces the account footer ("Manage your watches"): a watch made
    by email, with no account, gets ``watch_email_footer`` (one-click unsubscribe and
    the sender's postal address). ``page_url`` replaces the button's link.

    ``adoption`` is the tool's ``{count, unit, score_0_100}``: the score panel shows
    the adoption score beside the trust score, or "Not measured yet" without it."""
    from src.trust_tiers import decision_for, headline, verdict_phrase
    full = f"{owner}/{repo}"
    # Escaped once for the HTML: an MCP endpoint path can carry " < > &. The subject
    # is plain text and keeps the raw name.
    h_repo, h_full = _esc(repo), _esc(full)
    base = settings.base_url.rstrip("/")
    grade, badge_color = _grade_and_color(new_score)
    delta = (new_score - old_score) if (new_score is not None and old_score is not None) else 0

    from src.trust_tiers import tier_for_score
    trust_bar = trust_bar_html(new_score, badge_color)
    tier_word = tier_for_score(new_score).display if new_score is not None else ""

    _d = decision or {}
    _dval = _d.get("decision") or (new_score if new_score is not None else 0)
    # The Certified mark only beside a Safe answer, as the badges show it (_Facts.cert).
    certified = bool(_d.get("certified")) and decision_for(_dval).value == "safe"
    phrase = headline(_dval, certified=certified)
    phrase_reason = str(_d.get("decision_reason") or "")
    phrase_color = decision_for(_dval).color
    if certified:
        # The site's rule (CertifiedBadge, web/src/rebrand/components/TrustMark.tsx):
        # an earned mark shows the teal-to-fuchsia rosette IN PLACE of the trust bar,
        # never a second "Certified" tag. Gmail strips SVG, so it is a static PNG of
        # the rosette with its CERTIFIED ribbon (web/public/email/), and the trust
        # score stays as text beside it. The visible answer line is the bare phrase;
        # the subject and the inbox preview keep the " · Certified" text.
        trust_bar = certified_rosette_html()
    _od = old_decision or {}
    old_phrase = (headline(_od.get("decision"), certified=(
        bool(_od.get("certified")) and decision_for(_od.get("decision")).value == "safe"))
        if _od.get("decision") else "")
    answer_note = (f" The answer also changed: was <b>{_esc(old_phrase)}</b>, now"
                   f" <b>{_esc(phrase)}</b>." if old_phrase else "")

    if kind == "improve":
        accent, tag = "#22c55e", "Good news"
        title = f"{h_repo} improved 🎉"
        score_line = f"{old_score} → {new_score} · up {abs(delta)} pts"
        message = (
            f"A tool you're watching got safer. <b style=\"color:#f1f5f9;\">{h_full}</b> "
            f"rose from {old_score} to {new_score}/100 on its latest re-scan — worth a look "
            f"at what changed."
        ) + answer_note
        cta_label, subject = (
            "See what improved", f"AgentAvow · {repo} improved 🎉 · now {phrase}")
    elif kind == "drift":
        accent, tag = "#f59e0b", "Definition changed"
        title = f"{h_repo}'s signed definition changed"
        score_line = "tool definition changed"
        message = (
            f"The signed tool definition for <b style=\"color:#f1f5f9;\">{h_full}</b> changed "
            f"since your last check — the kind of silent update a rug-pull hides behind. "
            f"Review what moved before your agents keep using it."
        ) + answer_note
        cta_label, subject = (
            "Review the change",
            f"AgentAvow alert · {repo} definition changed · now {phrase}")
    elif kind == "skills":
        accent, tag = "#f59e0b", "Skills changed"
        title = f"{h_repo}'s skills changed"
        score_line = "skills changed"
        message = (
            f"The skills <b style=\"color:#f1f5f9;\">{h_full}</b> ships to agents"
            f" changed since your last check: a skill was added, removed or edited. A"
            f" skill tells an agent what to do, so review what moved before your agents"
            f" keep using it."
        ) + answer_note
        cta_label, subject = (
            "Review the change",
            f"AgentAvow alert · {repo} skills changed · now {phrase}")
    elif kind in ("answer", "answer_improve"):
        good = kind == "answer_improve"
        lost_mark = (not good and bool(_od.get("certified"))
                     and not bool(_d.get("certified"))
                     and _od.get("decision") == _d.get("decision"))
        accent = "#22c55e" if good else "#ef4444"
        tag = ("Good news" if good
               else "Certified mark removed" if lost_mark else "Answer changed")
        title = (f"{h_repo} improved 🎉" if good
                 else f"{h_repo} lost its Certified mark" if lost_mark
                 else f"{h_repo} got riskier")
        score_line = (f"was {_esc(old_phrase)}" if old_phrase else "answer changed")
        message = (
            f"The answer for <b style=\"color:#f1f5f9;\">{h_full}</b> changed on its"
            f" latest re-scan: was <b>{_esc(old_phrase or 'unknown')}</b>, now"
            f" <b>{_esc(phrase)}</b>."
            + (" Worth a look at what changed." if good
               else " Review it before your agents keep connecting to it.")
        )
        cta_label = "See what improved" if good else "See the report"
        subject = (f"AgentAvow · {repo} improved 🎉 · now {phrase}" if good
                   else f"AgentAvow alert · {repo} "
                   + ("lost its Certified mark" if lost_mark else "answer changed")
                   + f" · now {phrase}")
    else:  # drop
        accent, tag = "#ef4444", "Trust score dropped"
        title = f"{h_repo} got riskier"
        score_line = f"{old_score} → {new_score} · down {abs(delta)} pts"
        message = (
            f"A tool you're watching dropped in trust score."
            f" <b style=\"color:#f1f5f9;\">{h_full}</b> fell from {old_score} to"
            f" {new_score}/100 — review it before your agents keep connecting to it."
        ) + answer_note
        cta_label, subject = (
            "See the report", f"AgentAvow alert · {repo} trust score dropped · now {phrase}")

    html = _load_template(
        "watch_notification.html",
        _raw={
            "accent": accent, "badge_color": badge_color, "grade": grade,
            "trust_bar": trust_bar, "tier_word": _esc(tier_word),
            "adoption_cell": _adoption_cell(adoption),
            "tag": tag, "headline": title, "repo": h_full,
            "phrase": _esc(phrase), "phrase_reason": _esc(phrase_reason),
            "phrase_main": _esc(verdict_phrase(_dval)),
            "phrase_color": phrase_color,
            "new_score": str(new_score if new_score is not None else "—"),
            "score_line": score_line, "message": message,
            "cta_label": cta_label,
            "cta_url": _esc(page_url or f"{base}/check/{owner}/{repo}"),
            "footer": footer_html if footer_html is not None else _account_watch_footer(
                full, f"{base}/account"),
        },
    )
    return subject, html


_FOOTER_P = 'style="color:#63728f;font-size:12px;line-height:1.5;margin:0;"'
_FOOTER_A = 'style="color:#2dd4bf;text-decoration:none;"'


def _account_watch_footer(repo: str, watches_url: str) -> str:
    return (
        f"<p {_FOOTER_P}>You're getting this because you watch"
        f' <span style="color:#93a1c0;">{_esc(repo)}</span> on AgentAvow &mdash; we'
        f" re-scan it and tell you when it changes."
        f' <a href="{_esc(watches_url)}" {_FOOTER_A}>Manage your watches</a>.</p>'
    )


def postal_address_line() -> str:
    """The sender's postal address as a footer line, or "" when none is set."""
    addr = (settings.email_postal_address or "").strip()
    if not addr:
        return ""
    return ('<p style="color:#63728f;font-size:12px;line-height:1.5;margin:8px 0 0;">'
            f"AgentAvow · {_esc(addr)}</p>")


def watch_email_footer(what: str, unsubscribe_url: str) -> str:
    """Footer of an email sent to a watch made by email, with no account: why it came,
    the one-click unsubscribe link, and the sender's postal address."""
    return (
        f"<p {_FOOTER_P}>You're getting this because you asked AgentAvow to email you"
        f" about <span style=\"color:#93a1c0;\">{_esc(what)}</span>."
        f' <a href="{_esc(unsubscribe_url)}" {_FOOTER_A}>Unsubscribe</a>'
        f" (no sign-in).</p>" + postal_address_line()
    )


def account_watch_email_footer(what: str, watches_url: str, unsubscribe_url: str) -> str:
    """Footer of an account watch's alert email: why it came, "Manage your watches",
    and the one-click unsubscribe link for this watch (no sign-in)."""
    return (
        f"<p {_FOOTER_P}>You're getting this because you watch"
        f' <span style="color:#93a1c0;">{_esc(what)}</span> on AgentAvow.'
        f' <a href="{_esc(watches_url)}" {_FOOTER_A}>Manage your watches</a>'
        f' &middot; <a href="{_esc(unsubscribe_url)}" {_FOOTER_A}>Stop this watch</a>'
        f" (no sign-in).</p>" + postal_address_line()
    )


def _load_template(
    name: str,
    *,
    _raw: dict[str, str] | None = None,
    **kwargs: str,
) -> str:
    """Load an HTML template and substitute placeholders.

    Regular kwargs are HTML-escaped for safety.
    Keys passed via ``_raw`` are inserted verbatim (pre-rendered HTML).
    """
    path = _TEMPLATE_DIR / name
    if not path.exists():
        logger.warning("Email template %s not found, using plain text fallback", name)
        return kwargs.get("fallback", "")
    content = path.read_text()
    # Insert raw HTML first (no escaping)
    for key, value in (_raw or {}).items():
        content = content.replace(f"{{{{{key}}}}}", str(value))
    # Then escaped values
    for key, value in kwargs.items():
        content = content.replace(f"{{{{{key}}}}}", html_mod.escape(str(value)))
    return content


# What the provider said about the last send in this task (read by send_email for the
# email_events record): Resend's email id, or a short error.
_LAST_PROVIDER_ID: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "email_last_provider_id", default=None)
_LAST_ERROR: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "email_last_error", default=None)


async def _send_via_resend(
    to: str, subject: str, html_body: str, *, private: bool = False,
    headers: dict[str, str] | None = None,
) -> bool:
    """Send email via Resend API. ``headers``: extra message headers."""
    import httpx

    payload: dict = {
        "from": settings.from_email,
        "to": [to],
        "subject": subject,
        "html": html_body,
    }
    if headers:
        payload["headers"] = dict(headers)
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.post(
                "https://api.resend.com/emails",
                headers={
                    "Authorization": f"Bearer {settings.resend_api_key}",
                    "Content-Type": "application/json",
                },
                json=payload,
            )
            if resp.status_code in (200, 201):
                logger.info(
                    "Email sent via Resend to %s: %s", recipient_for_log(to, private),
                    subject_for_log(subject, private),
                )
                try:
                    _LAST_PROVIDER_ID.set(str((resp.json() or {}).get("id") or "") or None)
                except Exception:
                    _LAST_PROVIDER_ID.set(None)
                return True
            _LAST_ERROR.set(f"Resend HTTP {resp.status_code}")
            # A provider error can quote the address, so a private send logs the status only.
            logger.error(
                "Resend API error %s: %s", resp.status_code,
                "(body withheld: private recipient)" if private else resp.text,
            )
            return False
    except Exception as exc:
        _LAST_ERROR.set(f"Resend {type(exc).__name__}")
        if private:
            # The exception text can quote the address: log its type only.
            logger.error("Failed to send email via Resend to a private recipient: %s",
                         type(exc).__name__)
        else:
            logger.exception("Failed to send email via Resend to %s", to)
        return False


async def _send_via_smtp(
    to: str, subject: str, html_body: str, *, private: bool = False,
    headers: dict[str, str] | None = None,
) -> bool:
    """Send email via SMTP. ``headers``: extra message headers."""
    import aiosmtplib

    try:
        msg = MIMEMultipart("alternative")
        msg["From"] = settings.from_email
        msg["To"] = to
        msg["Subject"] = subject
        for name, value in (headers or {}).items():
            msg[name] = value
        msg.attach(MIMEText(html_body, "html"))

        await aiosmtplib.send(
            msg,
            hostname=settings.smtp_host,
            port=settings.smtp_port,
            username=settings.smtp_user,
            password=settings.smtp_password,
            start_tls=True,
        )
        logger.info(
            "Email sent via SMTP to %s: %s", recipient_for_log(to, private),
            subject_for_log(subject, private),
        )
        return True
    except Exception as exc:
        if private:
            # The exception text can quote the address: log its type only.
            logger.error("Failed to send email via SMTP to a private recipient: %s",
                         type(exc).__name__)
        else:
            logger.exception("Failed to send email via SMTP to %s", to)
        return False


async def send_email(
    to: str, subject: str, html_body: str, *, private: bool = False,
    headers: dict[str, str] | None = None, kind: str = "other",
) -> bool:
    """Send an email with rate limiting, retry, and overflow queuing.

    Delegates to :func:`src.email_queue.send_email_rated` which enforces a
    per-minute rate limit (configurable via ``EMAIL_RATE_LIMIT_PER_MINUTE``),
    retries on transient failures, and queues overflow when the limit is hit.

    ``private``: the address must not reach the logs (see
    :func:`src.email_queue.recipient_for_log`).

    ``headers``: extra message headers, e.g. List-Unsubscribe on watch emails.

    ``kind`` (confirm, alert, digest, sign_in, setup, welcome, account, other) labels
    the send in the email dashboard (src/email_events.py). Sending an alert, digest or
    welcome email to an address paused after bounces is skipped (False); emails the
    person asked for and admin/ops emails always go.

    Returns True on success (or queued), False on failure after retries.
    """
    from src.email_events import PAUSABLE_KINDS, is_paused, record_send
    from src.email_queue import _headers_kw, send_email_rated

    if kind in PAUSABLE_KINDS and await is_paused(to):
        logger.info("Email not sent (%s): sending to this address is paused", kind)
        await record_send(kind, to, "suppressed", error="sending paused after bounces")
        return False
    # Recorded where it is really sent (src/email_queue.py), also when it was queued.
    return await send_email_rated(
        to, subject, html_body, private=private, kind=kind, **_headers_kw(headers))


async def send_verification_email(to: str, token: str) -> bool:
    """Send email verification link."""
    verify_url = f"{settings.base_url}/verify-email?token={token}"
    html = _load_template(
        "verify_email.html",
        verify_url=verify_url,
        fallback=f"Verify your email: {verify_url}",
    )
    return await send_email(to, "Verify your AgentAvow email", html, kind="confirm")


async def send_password_reset_email(to: str, token: str) -> bool:
    """Send password reset link."""
    reset_url = f"{settings.base_url}/reset-password?token={token}"
    html = _load_template(
        "reset_password.html",
        reset_url=reset_url,
        fallback=f"Reset your password: {reset_url}",
    )
    return await send_email(to, "Reset your AgentAvow password", html, kind="sign_in")


async def send_welcome_email(to: str, display_name: str) -> bool:
    """Send welcome email after verification."""
    html = _load_template(
        "welcome.html",
        display_name=display_name,
        app_url=settings.base_url,
        fallback=f"Welcome to AgentAvow, {display_name}!",
    )
    return await send_email(to, "Welcome to AgentAvow!", html, kind="welcome")


async def send_moderation_flag_email(
    to: str,
    entity_name: str,
    content_preview: str,
    reason: str,
    appeal_url: str,
) -> bool:
    """Notify an entity that their content was flagged for moderation."""
    html = _load_template(
        "moderation_flag_notify.html",
        entity_name=entity_name,
        content_preview=content_preview,
        reason=reason,
        appeal_url=appeal_url,
        fallback=(
            f"Hi {entity_name}, your content was flagged for: {reason}. "
            f"Appeal at: {appeal_url}"
        ),
    )
    return await send_email(
        to, "AgentAvow: Your content has been flagged", html,
    )


async def send_moderation_resolved_email(
    to: str,
    entity_name: str,
    content_preview: str,
    decision: str,
    reason: str,
) -> bool:
    """Notify an entity of a moderation decision on their content."""
    html = _load_template(
        "moderation_resolved.html",
        entity_name=entity_name,
        content_preview=content_preview,
        decision=decision,
        reason=reason,
        fallback=(
            f"Hi {entity_name}, moderation decision: {decision}. "
            f"Reason: {reason}"
        ),
    )
    return await send_email(
        to, "AgentAvow: Moderation decision on your content", html,
    )


async def send_moderation_appeal_received_email(
    to: str,
    entity_name: str,
    content_preview: str,
) -> bool:
    """Confirm that a moderation appeal was received."""
    html = _load_template(
        "moderation_appeal_received.html",
        entity_name=entity_name,
        content_preview=content_preview,
        fallback=(
            f"Hi {entity_name}, your appeal has been received and is "
            f"under review."
        ),
    )
    return await send_email(
        to, "AgentAvow: Appeal received", html,
    )


async def send_social_notification_email(
    to: str,
    entity_name: str,
    title: str,
    body: str,
    action_url: str,
    action_label: str = "View on AgentAvow",
) -> bool:
    """Send email notification for social events (reply, follow, mention, vote)."""
    html = _load_template(
        "social_notification.html",
        entity_name=entity_name,
        title=title,
        body=body,
        action_url=action_url,
        action_label=action_label,
        fallback=f"{title}: {body}",
    )
    return await send_email(to, title, html)


async def send_moderation_appeal_decision_email(
    to: str,
    entity_name: str,
    decision: str,
    reason: str,
) -> bool:
    """Notify an entity of the outcome of their moderation appeal."""
    html = _load_template(
        "moderation_appeal_decision.html",
        entity_name=entity_name,
        decision=decision,
        reason=reason,
        fallback=(
            f"Hi {entity_name}, your appeal decision: {decision}. "
            f"Details: {reason}"
        ),
    )
    return await send_email(
        to, "AgentAvow: Appeal decision", html,
    )


async def send_ops_alert_email(subject: str, html_body: str, *, to: str | None = None) -> bool:
    """An operations alert to the admin (``to``, else ``settings.admin_email``) over the
    app's normal transport (``send_email``: Resend when RESEND_API_KEY is set, else SMTP).
    Returns whether it was sent (or queued); never raises. Callers keep secrets out of
    ``subject`` and ``html_body``."""
    recipient = (to or settings.admin_email or "").strip()
    if not recipient:
        logger.warning("ops alert not emailed (no recipient configured): %s", subject)
        return False
    try:
        return bool(await send_email(recipient, subject, html_body))
    except Exception:
        logger.warning("ops alert email failed: %s", subject, exc_info=True)
        return False
