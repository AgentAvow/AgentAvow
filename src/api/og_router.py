"""Open Graph meta tag endpoints for social crawler previews.

Social platforms (Twitter, Slack, Discord, iMessage, etc.) don't execute
JavaScript, so our React SPA's client-side OG tags are invisible to them.
These endpoints serve minimal HTML with proper OG meta tags when nginx
detects a social crawler user agent on /check/* or /profile/* URLs.

Endpoints:
    GET /og/check/{owner}/{repo}    — OG tags for scan result pages
    GET /og/profile/{entity_id}     — OG tags for profile pages

Since 2026-12-04 nginx sends every non-browser client on /check/<owner>/<repo>,
/check/pkg/*, /check/skill/<owner>/<repo> and /check/mcp to the full server-rendered
tool page (src/api/tool_pages_router.py), which carries the same OG tags. Only
/check/skill/<owner>/<repo>/<skill> and /profile/* still come here.
"""
from __future__ import annotations

import logging
import uuid

from fastapi import APIRouter, Depends
from fastapi.responses import HTMLResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.database import get_db
from src.scanner.verdict import certified_mark, decide
from src.trust_tiers import headline

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/og", tags=["og-meta"])


async def _page_mark(data: dict | None, coordinate: tuple[str, str] | None = None) -> bool:
    """The Certified mark the tool's own result page shows: the cached sandbox block
    folded in (``public_scan_router._mark_for_cached``), so a run still pending, or one
    that never started the tool, shows no mark here either. The cached scan alone is
    static and would read final. Cache-only; False on any error (fail closed)."""
    if not isinstance(data, dict):
        return False
    try:
        from src.api.public_scan_router import _mark_for_cached
        return bool(await _mark_for_cached(data, coordinate))
    except Exception:  # noqa: BLE001 — an unknown sandbox state never earns the mark
        logger.debug("og mark lookup failed", exc_info=True)
        return False

BASE_URL = "https://agentavow.com"


def _html_escape(text: str) -> str:
    """Escape HTML special characters for safe embedding in meta tags."""
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&#x27;")
    )


def _render_og_html(
    title: str,
    description: str,
    image_url: str,
    canonical_url: str,
) -> str:
    """Render minimal HTML page with OG meta tags and a redirect."""
    t = _html_escape(title)
    d = _html_escape(description)
    i = _html_escape(image_url)
    u = _html_escape(canonical_url)

    return f"""<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8" />
  <meta property="og:title" content="{t}" />
  <meta property="og:description" content="{d}" />
  <meta property="og:image" content="{i}" />
  <meta property="og:url" content="{u}" />
  <meta property="og:type" content="website" />
  <meta property="og:site_name" content="AgentAvow" />
  <meta name="twitter:card" content="summary_large_image" />
  <meta name="twitter:title" content="{t}" />
  <meta name="twitter:description" content="{d}" />
  <meta name="twitter:image" content="{i}" />
  <meta http-equiv="refresh" content="0;url={u}" />
  <title>{t}</title>
</head>
<body>Redirecting...</body>
</html>"""


# ── Scan OG endpoint ────────────────────────────────────────────────────


@router.get("/check/{owner}/{repo}", response_class=HTMLResponse)
async def og_check(
    owner: str,
    repo: str,
    db: AsyncSession = Depends(get_db),
) -> HTMLResponse:
    """Serve OG meta tags for /check/:owner/:repo scan result pages.

    Called by nginx when a social crawler user agent hits /check/*.
    Returns minimal HTML with OG tags and a meta-refresh redirect.
    """
    full_name = f"{owner}/{repo}"
    canonical_url = f"{BASE_URL}/check/{owner}/{repo}"
    image_url = f"{BASE_URL}/api/v1/public/scan/{owner}/{repo}/og-image"

    # Try to get cached scan data for rich tags
    from src.api.public_scan_router import _get_cached, _get_entity_trust, skill_lead_over

    # Check for entity trust (composite score) first. A repo that is a collection of
    # agent skills leads with its own answer too, as its page, badge and card do.
    entity_trust = await _get_entity_trust(full_name, db)

    if (
        entity_trust
        and entity_trust.get("imported")
        and entity_trust.get("composite_score") is not None
    ):
        score = entity_trust["composite_score"]
        scan_data = await _get_cached(owner, repo)  # the tool's own findings, if scanned
    else:
        cached = await _get_cached(owner, repo)
        if cached:
            score = cached["trust_score"]
            scan_data = cached
        else:
            # No repo scan yet: a cached skill collection's answer still leads.
            lead = await skill_lead_over(owner, repo, None)
            if lead is not None:
                return _skill_led_og(full_name, lead, image_url, canonical_url)
            # No scan data available — generic tags
            title = f"Is {full_name} Safe? | AgentAvow Security Scan"
            description = (
                f"Check the security posture of {full_name} on AgentAvow. "
                "Safe to connect, Review before you connect, or Do not connect, "
                "with a signed trust score you can verify offline, plus an adoption score."
            )
            return HTMLResponse(
                content=_render_og_html(title, description, image_url, canonical_url),
                status_code=200,
            )

    dec = decide(scan_data) if scan_data else decide({"trust_score": score})
    # The mark belongs to the scan's own score; beside an entity composite number it
    # would pair one result's eligibility with a different score, so it never shows.
    _composite = bool(entity_trust and entity_trust.get("imported")
                      and entity_trust.get("composite_score") is not None)
    verdict = headline(dec, certified=not _composite and bool(scan_data)
                       and certified_mark(scan_data, dec)
                       and await _page_mark(scan_data, (owner, repo)))
    # A skill collection whose answer is worse than the repo's leads (option A).
    lead = await skill_lead_over(owner, repo, dec.decision)
    if lead is not None:
        return _skill_led_og(full_name, lead, image_url, canonical_url)
    title = f"{full_name}: {verdict} · trust score {score}/100"
    description = f"{verdict}: {dec.reason}."

    # Add findings summary if from cache
    if not (
        entity_trust
        and entity_trust.get("imported")
        and entity_trust.get("composite_score") is not None
    ):
        cached = await _get_cached(owner, repo)
        if cached:
            findings = cached.get("findings", {})
            critical = findings.get("critical", 0)
            high = findings.get("high", 0)
            if critical > 0 or high > 0:
                parts = []
                if critical > 0:
                    parts.append(f"{critical} critical")
                if high > 0:
                    parts.append(f"{high} high")
                description += f" Found {', '.join(parts)} issues."
            else:
                description += " No critical findings."

    return HTMLResponse(
        content=_render_og_html(title, description, image_url, canonical_url),
        status_code=200,
    )


def _skill_led_og(full_name: str, lead: dict, image_url: str,
                  canonical_url: str) -> HTMLResponse:
    """OG tags for a repo whose skill collection's worse answer leads: the reason names
    the skill, and no Certified mark (the leading subject is the skill)."""
    verdict = headline(lead["decision"])
    title = f"{full_name}: {verdict} · trust score {lead['trust_score']}/100"
    description = f"{verdict}: {lead['lead_reason']}."
    return HTMLResponse(content=_render_og_html(title, description, image_url, canonical_url),
                        status_code=200)


# ── Profile OG endpoint ────────────────────────────────────────────────


@router.get("/profile/{entity_id}", response_class=HTMLResponse)
async def og_profile(
    entity_id: str,
    db: AsyncSession = Depends(get_db),
) -> HTMLResponse:
    """Serve OG meta tags for /profile/:entity_id pages.

    Called by nginx when a social crawler user agent hits /profile/*.
    Returns minimal HTML with OG tags and a meta-refresh redirect.
    """
    from src.models import Entity, TrustScore

    canonical_url = f"{BASE_URL}/profile/{entity_id}"
    # Default OG image — could be enhanced with a profile OG image endpoint later
    image_url = f"{BASE_URL}/api/v1/public/scan/{entity_id}/og-image"

    # Parse entity_id as UUID
    try:
        eid = uuid.UUID(entity_id)
    except ValueError:
        # Invalid UUID — return generic tags
        title = "Profile | AgentAvow"
        description = "View this entity's trust profile on AgentAvow."
        return HTMLResponse(
            content=_render_og_html(title, description, image_url, canonical_url),
            status_code=200,
        )

    # Look up entity
    entity = (
        await db.execute(select(Entity).where(Entity.id == eid))
    ).scalar_one_or_none()

    if not entity:
        title = "Profile Not Found | AgentAvow"
        description = "This profile does not exist on AgentAvow."
        return HTMLResponse(
            content=_render_og_html(title, description, image_url, canonical_url),
            status_code=200,
        )

    display_name = entity.display_name or entity.handle or "Unknown"
    entity_type = "Agent" if entity.type == "agent" else "User"

    # Look up trust score
    ts = (
        await db.execute(
            select(TrustScore).where(TrustScore.entity_id == eid)
        )
    ).scalar_one_or_none()

    if ts:
        score100 = round(ts.score * 100)
        title = f"{display_name} on AgentAvow — Trust score {score100}/100"
        description = (
            f"{entity_type} with verified identity on AgentAvow. "
            f"Trust score {score100}/100."
        )
    else:
        title = f"{display_name} on AgentAvow"
        description = f"{entity_type} profile on AgentAvow — the trust layer for AI agents."

    # Use badge as OG image if entity has a source_url with GitHub repo
    if entity.source_url and "github.com/" in (entity.source_url or ""):
        # Extract owner/repo from source_url
        parts = entity.source_url.rstrip("/").split("github.com/")
        if len(parts) == 2:
            repo_path = parts[1].split("?")[0].split("#")[0]
            if "/" in repo_path:
                image_url = (
                    f"{BASE_URL}/api/v1/public/scan/{repo_path}/og-image"
                )

    return HTMLResponse(
        content=_render_og_html(title, description, image_url, canonical_url),
        status_code=200,
    )


# ── Package / model / container / MCP / skill OG endpoints ─────────────────
# The newer score surfaces. nginx routes a social crawler on /check/pkg/*,
# /check/mcp, /check/skill/* here; real users still get the SPA.

def _og_image_url(title: str, score, subtitle: str,
                  data: dict | None = None, adoption: tuple | None = None,
                  mark: bool | None = None) -> str:
    """``mark`` = the page's Certified mark (``_page_mark``); None reads it from ``data``
    alone, which is static and never knows the sandbox state."""
    from urllib.parse import urlencode
    params = {
        # Clip the title like the subtitle — a long HF/docker coordinate would otherwise
        # push it past the handler's length limit and 422 the whole image.
        "title": (title or "")[:180],
        "score": "" if score is None else int(score), "subtitle": (subtitle or "")[:180],
    }
    if data:
        params["decision"] = decide(data).decision
        # The Certified MARK (eligible AND a final Safe answer at 81+), never raw
        # eligibility — the card never reads "Review · Certified".
        if certified_mark(data) if mark is None else (mark and certified_mark(data)):
            params["certified"] = "1"
    if adoption is not None:
        # (score_0_100, count, unit) from surface_adoption_summary; "0" = no signal.
        a_pct, a_count, a_unit = adoption
        params["adoption"] = int(a_count or 0)
        if a_pct is not None:
            params["adoption_pct"] = int(a_pct)
        if a_unit:
            params["adoption_unit"] = str(a_unit)[:24]
    q = urlencode(params)
    return f"{BASE_URL}/api/v1/public/scan/og.png?{q}"


def _og_verdict(score: int | None, data: dict | None = None,
                mark: bool | None = None) -> str:
    """The card subtitle: the three-phrase headline + its reason (``decide``), with
    " · Certified" when the tool carries the mark. With only a score, the phrase is
    decided from the score alone and no reason is given."""
    if score is None:
        return "A signed safety score — verify it offline."
    if data:
        dec = decide(data)
        shown = certified_mark(data, dec) and (mark is None or mark)
        return (f"{headline(dec, certified=shown)}: {dec.reason}"
                " · signed, verifiable offline.")
    return f"{headline(decide({'trust_score': score}))} · signed, verifiable offline."


@router.get("/pkg/{surface}/{name:path}", response_class=HTMLResponse)
async def og_package(surface: str, name: str) -> HTMLResponse:
    """OG tags for a package/model/container score page (/check/pkg/:surface/*)."""
    from src.api.public_scan_router import _get_cached, _get_stale_cached

    surface = (surface or "").strip().lower()
    name = (name or "").strip().strip("/")
    full = f"{surface}:{name}"
    canonical_url = f"{BASE_URL}/check/pkg/{surface}/{name}"
    score, subtitle = None, ""
    # Fall back to the 7-day stale copy like the MCP and skill previews, so a package
    # preview keeps its answer and score after the 1 h cache expires.
    cached = await _get_cached(surface, name) or await _get_stale_cached(surface, name)
    if cached:
        score = cached.get("trust_score")
        subtitle = (cached.get("tool_description") or "").strip()
    mark = await _page_mark(cached, (surface, name)) if cached else False
    verdict = _og_verdict(score, cached, mark)
    if not subtitle:
        subtitle = verdict
    title = f"{name} ({surface})"
    _shown = "—" if score is None else f"{int(score)}/100"
    description = (f"{name} scored {_shown} on AgentAvow — {verdict}" if cached
                   else f"Check {name} on AgentAvow: Safe to connect, Review before you "
                        "connect, or Do not connect, signed and verifiable offline.")
    image_url = _og_image_url(full, score, subtitle, cached,
                              adoption=await _adoption_for(surface, surface, name)
                              if cached else None, mark=mark)
    return HTMLResponse(content=_render_og_html(title, description, image_url, canonical_url))


async def _adoption_for(surface: str, owner: str, repo: str) -> tuple | None:
    """(score_0_100, count, unit) for the OG card's adoption dial; None when unknown.
    Same source as the badges and card.svg (``_card_adoption``)."""
    try:
        from src.api.public_scan_router import _card_adoption
        _surf, a_pct, count, unit = await _card_adoption(owner, repo)
        return a_pct, count, unit
    except Exception:  # noqa: BLE001 — the card renders without adoption
        return None


@router.get("/skill/{owner}/{repo}", response_class=HTMLResponse)
async def og_skill(owner: str, repo: str, db: AsyncSession = Depends(get_db)) -> HTMLResponse:
    """OG tags for an Agent Skill score page (/check/skill/:owner/:repo)."""
    return await _og_skill_page(owner, repo, None)


@router.get("/skill/{owner}/{repo}/{skill_path:path}", response_class=HTMLResponse)
async def og_skill_one(owner: str, repo: str, skill_path: str) -> HTMLResponse:
    """OG tags for one skill inside a multi-skill repo
    (/check/skill/:owner/:repo/:skill_path)."""
    return await _og_skill_page(owner, repo, skill_path.strip("/") or None)


async def _og_skill_page(owner: str, repo: str, skill_path: str | None) -> HTMLResponse:
    """The skill's OWN result (the "skill" cache the skill page reads), never the
    repo scan; a multi-skill repo's page shows the repo-level (worst-skill) result."""
    from src.api.public_scan_router import _get_cached, _get_stale_cached

    full_name = f"{owner}/{repo}"
    key = f"{full_name}/{skill_path}" if skill_path else full_name
    canonical_url = f"{BASE_URL}/check/skill/{key}"
    score = None
    cached = await _get_cached("skill", key) or await _get_stale_cached("skill", key)
    mark = False
    if cached:
        score = cached.get("trust_score")
        # Every skill in a repo shares the repo's sandbox run (the skill route's probe).
        mark = await _page_mark(
            {**cached, "repo_full_name": full_name, "surface_kind": "skill"})
    verdict = _og_verdict(score, cached, mark)
    skill_name = skill_path.rsplit("/", 1)[-1] if skill_path else None
    subtitle = "Agent Skill · " + verdict
    title = (f"{skill_name} skill ({full_name})" if skill_name
             else f"{full_name} — Agent Skill")
    _shown = "—" if score is None else f"{int(score)}/100"
    description = f"{title} scored {_shown} on AgentAvow — {verdict}"
    image_url = _og_image_url(skill_name or full_name, score, subtitle, cached, mark=mark)
    return HTMLResponse(content=_render_og_html(title, description, image_url, canonical_url))


@router.get("/mcp", response_class=HTMLResponse)
async def og_mcp(endpoint: str = "") -> HTMLResponse:
    """OG tags for a live MCP server score page (/check/mcp?endpoint=…), read from the
    same cache the scan endpoint writes (keyed by the normalized endpoint)."""
    import hashlib
    from urllib.parse import quote, urlparse

    from src.api.public_scan_router import _get_cached, _get_stale_cached

    ep = (endpoint or "").strip()
    canonical_url = f"{BASE_URL}/check/mcp?endpoint={quote(ep, safe='')}"
    # A clean card title: the host (+ short path), not the full scheme+query URL.
    _p = urlparse(ep)
    card_title = (_p.hostname or ep or "MCP server")
    if _p.path and _p.path != "/":
        card_title += _p.path
    cached, score = None, None
    try:
        from src.ssrf import mcp_endpoint_identity, validate_url_https
        url = mcp_endpoint_identity(validate_url_https(ep, field_name="endpoint"))
        key = "mcp_" + hashlib.sha256(url.encode()).hexdigest()[:22]
        cached = await _get_cached("mcp", key) or await _get_stale_cached("mcp", key)
    except Exception:  # noqa: BLE001 — an unparseable endpoint gets the generic card
        cached = None
    if cached:
        score = cached.get("trust_score")
    verdict = _og_verdict(score, cached)
    title = f"{card_title} — MCP server"
    subtitle = "Live-checked MCP server · " + verdict
    _shown = "—" if score is None else f"{int(score)}/100"
    description = (f"{card_title} scored {_shown} on AgentAvow — {verdict}" if cached
                   else f"AgentAvow checks this MCP server's served tool surface. {ep}".strip())
    image_url = _og_image_url(card_title, score, subtitle, cached)
    return HTMLResponse(content=_render_og_html(title, description, image_url, canonical_url))
