"""One rule for the adoption score on every surface (``src/adoption_display.py``).

1. When too few usage signals back the score (``insufficient_data``), every surface shows
   the number with the same note, "not enough usage data yet", and never "not measured".
2. No surface shows an adoption level word ("Established", "Rising" ...) when the data
   is insufficient or the answer is Do not connect.

Found on 2026-12-16: one tool's report page said "adoption not measured yet" while the
API answered 41 (insufficient_data) and the hosted MCP card read 41 "Established".
"""
from __future__ import annotations

import asyncio
import importlib.util
import pathlib
import re
from datetime import datetime, timezone

import pytest

from src.adoption_display import (
    THIN_DATA_NOTE,
    THIN_DATA_SENTENCE,
    THIN_DATA_SHORT,
    show_adoption_level,
)

ROOT = pathlib.Path(__file__).resolve().parents[1]
LEVEL_WORDS = ("Load-bearing", "Widely relied", "Widely Relied", "Established", "Rising")


def _no_level_word(text: str) -> bool:
    return not any(w in text for w in LEVEL_WORDS)


# --- the rule itself ----------------------------------------------------------------

def test_level_word_rule():
    assert show_adoption_level() is True
    assert show_adoption_level(decision="safe") is True
    assert show_adoption_level(decision="review") is True
    assert show_adoption_level(insufficient=True) is False
    assert show_adoption_level(decision="do_not_connect") is False
    assert show_adoption_level(insufficient=True, decision="safe") is False


def test_same_note_word_for_word_everywhere():
    """The site (TrustMark.tsx), the plugin's two hook scripts and the MCP card carry
    the note as literals; they must equal the Python constants."""
    tsx = (ROOT / "web/src/rebrand/components/TrustMark.tsx").read_text()
    assert f"ADOPTION_THIN_NOTE = '{THIN_DATA_NOTE}'" in tsx
    assert f"ADOPTION_THIN_SHORT = '{THIN_DATA_SHORT}'" in tsx
    for folder in ("plugins/agentavow-trust/scripts", "integrations/claude-code"):
        pre = (ROOT / folder / "agentavow_precheck.py").read_text()
        assert f'ADOPTION_THIN_NOTE = "{THIN_DATA_NOTE}"' in pre
        gate = (ROOT / folder / "agentavow_pretool_gate.py").read_text()
        assert f'", {THIN_DATA_NOTE}"' in gate
    from src.bridges.mcp_app_view import trust_card_html
    assert f">{THIN_DATA_SHORT}<" in trust_card_html()
    assert THIN_DATA_SENTENCE.lower().startswith(THIN_DATA_NOTE)


# --- public API -----------------------------------------------------------------------

def test_api_note_only_when_insufficient():
    from src.api.public_scan_router import adoption_note
    assert adoption_note(True) == THIN_DATA_SENTENCE
    assert adoption_note(False) is None


def test_surface_summary_carries_the_insufficient_flag(monkeypatch):
    from src.api import public_scan_router as r
    from src.scanner.adoption import build_axis_stars

    async def _one_axis(surface, owner, repo):
        return [build_axis_stars(stars=29)], {"count": 29, "unit": "stars"}

    monkeypatch.setattr(r, "_surface_adoption_axes", _one_axis)
    summary = asyncio.run(r.surface_adoption_summary("github", "o", "r"))
    score, count, unit = summary  # still a plain 3-tuple to every caller
    assert isinstance(score, int) and score > 0
    assert (count, unit) == (29, "stars")
    assert r.adoption_insufficient(summary) is True
    assert r.adoption_insufficient((41, 29, "stars")) is False


def test_surface_adoption_endpoint_has_the_note(monkeypatch):
    from src.api import public_scan_router as r
    from src.scanner.adoption import build_axis_stars

    async def _one_axis(surface, owner, repo):
        return [build_axis_stars(stars=29)], {"count": 29, "unit": "stars"}

    async def _bump(_name):
        return None

    monkeypatch.setattr(r, "_surface_adoption_axes", _one_axis)
    import src.api.metrics_dashboard_router as metrics
    monkeypatch.setattr(metrics, "bump_metric", _bump)
    out = asyncio.run(r.scan_adoption_surface(surface="github", owner="o", repo="r"))
    assert out["insufficient_data"] is True
    assert out["adoption_score_100"] > 0  # the number stays
    assert out["note"] == THIN_DATA_SENTENCE


# --- hosted MCP answer: text, 8-bit card, structuredContent ----------------------------

def _scan(decision: str = "do_not_connect") -> dict:
    crit = decision == "do_not_connect"
    items = [{"severity": "critical", "name": "x", "category": "code_execution"}] if crit else []
    return {"trust_score": 20 if crit else 90, "findings": {"items": items,
            "critical": len(items), "high": 0, "total": len(items)},
            "scanned_at": "2026-12-16T00:00:00Z"}


def test_mcp_text_and_card_say_the_note_on_thin_data():
    from src.bridges.mcp_streamable import _scan_block, _scan_struct
    thin = (29, "stars", 41, True)
    text = _scan_block(_scan(), "connect", "/check/o/r", "o/r", thin)
    assert f"Adoption: 29 stars, {THIN_DATA_NOTE}." in text
    card_line = next(ln for ln in text.splitlines() if "ADOPTION" in ln)
    assert card_line.endswith(f"29 stars · {THIN_DATA_SHORT}")
    assert _no_level_word(text)
    struct = _scan_struct(_scan(), "o/r", "github", "/check/o/r", "/api", thin)
    assert struct["adoption"] == {"count": 29, "unit": "stars", "score_0_100": 41,
                                  "insufficient_data": True}


def test_mcp_text_unchanged_with_enough_data():
    from src.bridges.mcp_streamable import _scan_block, _scan_struct
    for full in ((29, "stars", 41, False), (29, "stars", 41)):
        text = _scan_block(_scan("safe"), "connect", "/check/o/r", "o/r", full)
        assert "Adoption: 29 stars." in text
        assert THIN_DATA_NOTE not in text and THIN_DATA_SHORT not in text
        struct = _scan_struct(_scan("safe"), "o/r", "github", "/check/o/r", "/api", full)
        assert "insufficient_data" not in struct["adoption"]


def test_mcp_card_gates_the_level_word():
    """The Claude/ChatGPT card picks the level word through one expression: the thin
    note first, then nothing on Do not connect, else the level."""
    from src.bridges.mcp_app_view import trust_card_html
    html = trust_card_html()
    assert "function renderAdopt(ad, decision)" in html
    assert re.search(r'ad&&ad\.insufficient_data\)\?.*not enough data yet.*'
                     r'decision==="do_not_connect"\?\'\':', html)
    assert "renderAdopt(sc.adoption, sc.decision)" in html
    # the level word is only ever drawn through that gated expression
    assert html.count("adoptTier(pct)") == 1


# --- badges ---------------------------------------------------------------------------

def _badge(decision: str, insufficient: bool, style: str = "card") -> str:
    from src.api.badge_avow import render_avow_badge
    return render_avow_badge(style=style, decision=decision, score=20 if decision ==
                             "do_not_connect" else 90, adoption=29, adoption_unit="stars",
                             adoption_pct=41, adoption_insufficient=insufficient)


@pytest.mark.parametrize("style", ["card", "card-stacked"])
def test_badge_cards_follow_the_rule(style):
    assert "Established" in _badge("safe", False, style)
    thin = _badge("safe", True, style)
    assert THIN_DATA_SHORT in thin and _no_level_word(thin)
    dnc = _badge("do_not_connect", False, style)
    assert _no_level_word(dnc)
    assert _no_level_word(_badge("do_not_connect", True, style))


# --- report page and its structured data ----------------------------------------------

def _page(**kw):
    from src.api.tool_pages_router import Answer, Coord, ToolPage
    return ToolPage(coord=Coord("github", "o", "r"), source="live", score=20,
                    answer=Answer("do_not_connect", "2 critical findings in its code", True),
                    scanned_at=datetime(2026, 12, 16, tzinfo=timezone.utc), **kw)


def test_tool_page_reads_the_live_score_with_the_note(monkeypatch):
    from src.api import public_scan_router as r
    from src.api import tool_pages_router as tp

    async def _live(_coord):
        return r.AdoptionSummary(41, 29, "stars", insufficient=True)

    monkeypatch.setattr(tp, "live_adoption", _live)
    page = _page()  # the stored row has no adoption yet
    asyncio.run(tp._apply_live_adoption(page))
    assert (page.adoption_score, page.adoption_count, page.adoption_insufficient) == \
        (41, 29, True)
    assert tp._adoption_fact(page) == f"Adoption 41/100 (29 GitHub stars), {THIN_DATA_NOTE}"
    assert tp._adoption_short(page) == f"41/100 ({THIN_DATA_NOTE})"
    q1 = tp._faq(page)[0][1]
    assert f"adoption score 41/100 (29 GitHub stars), {THIN_DATA_NOTE}." in q1
    html = tp.render_page(page)
    assert "isn't measured yet" not in html and "isn&#x27;t measured yet" not in html
    assert "not measured yet" not in html
    assert THIN_DATA_NOTE in html
    assert _no_level_word(html)


def test_tool_page_without_thin_data_is_unchanged(monkeypatch):
    from src.api import public_scan_router as r
    from src.api import tool_pages_router as tp

    async def _live(_coord):
        return r.AdoptionSummary(72, 40900, "stars", insufficient=False)

    monkeypatch.setattr(tp, "live_adoption", _live)
    page = _page()
    asyncio.run(tp._apply_live_adoption(page))
    assert tp._adoption_fact(page) == "Adoption 72/100 (40.9k GitHub stars)"
    assert THIN_DATA_NOTE not in tp.render_page(page)


def test_tool_page_keeps_stored_values_when_the_lookup_fails(monkeypatch):
    from src.api import tool_pages_router as tp

    async def _boom(_coord):
        raise TimeoutError

    monkeypatch.setattr(tp, "live_adoption", _boom)
    page = _page(adoption_score=55, adoption_count=1200, adoption_unit="stars")
    asyncio.run(tp._apply_live_adoption(page))
    assert (page.adoption_score, page.adoption_insufficient) == (55, False)


def test_report_page_needle_and_detail_follow_the_rule():
    """The React report page: the needle takes ``thin`` and ``hideLevel`` (Do not
    connect), and the detail panel keeps the score with the note (no raw state chip)."""
    tsx = (ROOT / "web/src/rebrand/components/TrustMark.tsx").read_text()
    assert "const levelWord = thin" in tsx and "hideLevel ? null" in tsx
    result = (ROOT / "web/src/rebrand/components/ResultPage.tsx").read_text()
    assert "thin={!!adoption?.thin} hideLevel={d.decision === 'do_not_connect'}" in result
    check = (ROOT / "web/src/rebrand/pages/Check.tsx").read_text()
    assert "const badge = thin ? undefined : data.badge" in check
    assert "Adoption detail · score {score}" in check


# --- plugin message -------------------------------------------------------------------

def _load(folder: str, name: str):
    path = ROOT / folder / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"{name}_{path.parent.name}_adopt", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize("folder", ["plugins/agentavow-trust/scripts",
                                    "integrations/claude-code"])
def test_plugin_says_the_note(folder):
    for name in ("agentavow_precheck", "agentavow_pretool_gate"):
        mod = _load(folder, name)
        thin = {"adoption": {"score": 41, "count": 29, "unit": "stars", "thin": True}}
        assert mod.adoption_text(thin) == f"adoption 41/100 (29 stars), {THIN_DATA_NOTE}"
        full = {"adoption": {"score": 41, "count": 29, "unit": "stars"}}
        assert mod.adoption_text(full) == "adoption 41/100 (29 stars)"


def test_plugin_keeps_the_thin_flag_from_the_api(monkeypatch):
    import io
    import json as _json
    mod = _load("plugins/agentavow-trust/scripts", "agentavow_precheck")
    body = _json.dumps({"adoption_score_100": 41, "insufficient_data": True,
                        "headline": {"count": 29, "unit": "stars"}}).encode()

    class _Resp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(mod.urllib.request, "urlopen", lambda *a, **k: _Resp(body))
    monkeypatch.setattr(mod, "_ADOPTION_OFF", [])
    monkeypatch.setattr(mod, "_DEADLINE", [])
    out = mod._adoption({"registry": "npm", "pkg": "x"})
    assert out == {"score": 41, "count": 29, "unit": "stars", "thin": True}
