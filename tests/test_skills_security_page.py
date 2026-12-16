"""/skills-security: the page for "agent skills security" (search-demand notes 2026-12-15).
Routed, prerendered, in the sitemap and llms.txt, linked from the footer and the FAQ, with
a check box that checks a repo's skills, FAQPage structured data, and the copy rules.
"""
from __future__ import annotations

import re
from pathlib import Path

from tests._sitemap_pages import pages_sitemap_text

ROOT = Path(__file__).resolve().parents[1]
WEB = ROOT / "web"
PAGE = (WEB / "src/rebrand/pages/SkillsSecurity.tsx").read_text()
URL = "https://agentavow.com/skills-security"


def test_routed_prerendered_and_in_the_nginx_route_map() -> None:
    assert '<Route path="skills-security" element={<RebrandSkillsSecurity />} />' in (
        WEB / "src/App.tsx").read_text()
    assert "'/skills-security': <SkillsSecurity />," in (
        WEB / "src/prerender-entry.tsx").read_text()
    assert "~^/skills-security/?$ 1;" in (ROOT / "nginx/nginx.conf").read_text()
    assert "'/skills-security'" in (WEB / "src/lib/adPixels.ts").read_text()


def test_in_sitemap_llms_txt_footer_and_faq() -> None:
    assert f"<loc>{URL}</loc>" in pages_sitemap_text()
    assert f"]({URL})" in (WEB / "public/llms.txt").read_text()
    assert "['Agent skills security', '/rebrand/skills-security']" in (
        WEB / "src/rebrand/RebrandLayout.tsx").read_text()
    assert "rp('/rebrand/skills-security')" in (WEB / "src/rebrand/pages/FAQ.tsx").read_text()


def test_head_tags_are_unique_and_target_the_search() -> None:
    m = re.search(r'title="([^"]+)"\s+description="([^"]+)"\s+path="([^"]+)"', PAGE)
    assert m
    title, description, path = m.groups()
    assert "Agent skills security" in title
    assert 50 <= len(description) <= 160
    assert path == "/skills-security"
    others = "\n".join(p.read_text() for p in (WEB / "src/rebrand/pages").glob("*.tsx")
                       if p.name != "SkillsSecurity.tsx")
    assert f'title="{title}"' not in others and f'description="{description}"' not in others


def test_faq_structured_data_comes_from_the_shown_answers() -> None:
    assert "'@type': 'FAQPage'" in PAGE
    assert "mainEntity: FAQ.map(" in PAGE
    assert "jsonLd={FAQ_JSONLD}" in PAGE
    assert "{FAQ.map((i, n) =>" in PAGE


def test_check_box_checks_skills() -> None:
    assert 'placement="skills_security_hero"' in PAGE
    assert "skillRepos" in PAGE
    assert "'skills_security_hero'" in (WEB / "src/lib/analytics.ts").read_text()
    inline = (WEB / "src/rebrand/components/InlineCheck.tsx").read_text()
    assert "`skill:${repo[1]}`" in inline


def test_examples_are_real_checks_not_placeholders() -> None:
    lower = PAGE.lower()
    assert "example:" not in lower
    assert "to: '/rebrand/check/skill/obra/superpowers'" in PAGE
    assert "to: '/rebrand/check/skill/paperclipai/paperclip/.agents/skills/check-pr'" in PAGE
    assert "anthropics" not in lower


def test_copy_rules() -> None:
    lower = PAGE.lower()
    for phrase in ("Safe to connect", "Review before you connect", "Do not connect"):
        assert phrase in PAGE
    assert "verify it offline" in lower
    for banned in ("letter grade", "grade", "recompute", "reputation"):
        assert banned not in lower, banned
    for name in ("snyk", "socket", "cisco", "nvidia", "tessl"):
        assert name not in lower, name
