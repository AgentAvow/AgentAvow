"""Crawler tool page counts and skill findings (site audit 2026-12-05, issue 7).

docker nginx read "0 critical, 0 high, 19 in all" above 8 high dependency findings; a
skill-led repo page (anthropics/skills) listed only the repo's own findings although its
answer rested on a finding in a skill."""
from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import AsyncMock

import pytest

from src.api import tool_pages_router as tp

WHEN = datetime(2026, 12, 4, tzinfo=timezone.utc)
DEP = {"category": "dependency", "severity": "high",
       "name": "Vulnerable dependency: openssl@3.0.1 (CVE-2026-1)"}


def _page(**kw):
    base = dict(coord=tp.Coord("docker", "docker", "nginx"), source="live", score=88,
                answer=tp.Answer("safe", "nothing found in its code", True),
                scanned_at=WHEN, critical=0, high=0, findings_count=19,
                snapshot={"items": [DEP] * 8, "files_scanned": 40})
    base.update(kw)
    return tp.ToolPage(**base)


def test_dependency_findings_are_counted_apart():
    html = tp.render_page(_page())
    assert "In its own code: 0 critical, 0 high" in html
    assert "8 of the critical or high findings below are in dependencies it uses" in html
    assert "19 findings in all." in html
    assert html.count("(in a dependency)") == 8
    assert "<h2>Top findings</h2>" in html


def test_no_dependency_line_without_dependency_findings():
    item = {"category": "code_safety", "severity": "high", "name": "eval",
            "file_path": "a.py", "line_number": 3}
    html = tp.render_page(_page(high=1, findings_count=1, snapshot={"items": [item]}))
    assert "In its own code: 0 critical, 1 high" in html and "dependencies it uses" not in html
    assert "1 finding in all." in html and "(in a dependency)" not in html


@pytest.mark.asyncio
async def test_skill_led_page_lists_the_skill_findings(monkeypatch):
    from src.api import public_scan_router as psr

    coll = {"trust_score": 50,
            "findings": {"critical": 0, "high": 1, "items": [
                {"severity": "medium", "category": "x", "name": "m"},
                {"severity": "high", "category": "skill_capability", "name": "curl | sh",
                 "file_path": "skills/pdf/SKILL.md", "line_number": 9,
                 "snippet": "never shown"}]},
            "surface_detail": {"collection": True, "worst_skill": "skills/pdf",
                               "skills_total": 3, "skills": [{"path": "x"}] * 3}}
    monkeypatch.setattr(psr, "_skill_collection_data", AsyncMock(return_value=coll))
    page = _page(coord=tp.Coord("github", "anthropics", "skills"), score=96,
                 answer=tp.Answer("safe", "nothing found in 300 files", True),
                 findings_count=0, snapshot={"items": []})
    await tp._apply_skill_collection(page, tp.Coord("openclaw", "anthropics", "skills"))
    assert page.answer.decision == "review" and page.skill_items[0]["name"] == "curl | sh"
    html = tp.render_page(page)
    assert "<h2>Top findings in its skills</h2>" in html
    assert "skills/pdf/SKILL.md:9" in html and "never shown" not in html
    assert "<h2>The repository's own findings</h2>" in html
    assert html.index("curl | sh") < html.index("<h2>The repository's own findings</h2>")
