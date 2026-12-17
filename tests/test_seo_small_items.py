"""Small SEO items from the site audit of 2026-12-05 (item 8-10): noindex for pages with
nothing to index, /legal for crawlers, no keywords meta, no footer link to the legacy
/feed, and HEAD on crawler tool pages."""
from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from tests._sitemap_pages import pages_sitemap_text

ROOT = Path(__file__).resolve().parent.parent
NGINX = (ROOT / "nginx" / "nginx.conf").read_text()


def _patterns() -> list[re.Pattern[str]]:
    block = re.search(r"map \$request_uri \$nothing_to_index_robots \{(.*?)\n    \}",
                      NGINX, re.S)
    assert block, "nothing_to_index_robots map missing"
    out = [re.compile(m.group(1)) for line in block.group(1).splitlines()
           if (m := re.match(r'\s*~(\S+)\s+"noindex";', line))]
    assert out
    return out


def _noindex(uri: str) -> bool:
    return any(p.search(uri) for p in _patterns())


def test_pages_with_nothing_to_index_are_noindex():
    for uri in ("/login", "/login/", "/login?next=/tools", "/claim", "/claim/",
                "/check/a2a", "/check/a2a?card=https%3A%2F%2Fx", "/check/erc8004/base/1178486",
                "/check/erc8004"):
        assert _noindex(uri), uri


def test_real_pages_stay_indexable():
    for uri in ("/", "/check", "/check/owner/repo", "/check/pkg/npm/chalk", "/legal/terms",
                "/claude-code", "/check/a2abc/x", "/loginx", "/claims", "/docs/check-guide"):
        assert not _noindex(uri), uri
    locs = re.findall(r"<loc>https://agentavow\.com([^<]*)</loc>", pages_sitemap_text())
    assert locs and not [u for u in locs if _noindex(u or "/")]


def test_header_sent_from_spa_locations():
    for name in ("location @spa_route {", "location / {\n            root"):
        start = NGINX.index(name)
        body = NGINX[start:NGINX.index("\n        }", start)]
        assert "add_header X-Robots-Tag $nothing_to_index_robots always;" in body, name


def test_legal_for_crawlers_and_trailing_slashes():
    start = NGINX.index("location = /legal {")
    body = NGINX[start:NGINX.index("\n        }", start)]
    assert "if ($docs_spa = 0)" in body and "return 301 /legal/terms$is_args$args;" in body
    assert "rewrite ^ /index.html last;" in body
    start = NGINX.index("location = /legal/ {")
    slash = NGINX[start:NGINX.index("\n        }", start)]
    # a crawler reaches /legal/terms in one hop
    assert "if ($docs_spa = 0) {\n                return 301 /legal/terms$is_args$args;" in slash
    assert "return 301 /legal$is_args$args;" in slash
    m = re.search(r"location ~ \^/legal/\(\?<legal_slash_slug>([^)]*)\)/\$ \{\s*"
                  r"return 301 /legal/\$legal_slash_slug\$is_args\$args;", NGINX)
    assert m and re.fullmatch(m.group(1), "terms") and re.fullmatch(m.group(1),
                                                                     "moderation-policy")


def test_no_keywords_meta_and_no_feed_footer_link():
    assert 'name="keywords"' not in (ROOT / "web" / "index.html").read_text()
    layout = (ROOT / "web" / "src" / "rebrand" / "RebrandLayout.tsx").read_text()
    assert "['Community', '/feed']" not in layout


@pytest_asyncio.fixture
async def client(db):
    from src.database import get_db
    from src.main import app

    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac
    app.dependency_overrides.clear()


@pytest.mark.asyncio
async def test_head_on_tool_pages_is_not_405(client, db):
    from src.api import tool_pages_router as tp
    from src.models import CommunityScan

    tp.reset_index_cache()
    db.add(CommunityScan(surface="npm", owner="npm", repo="head-probe",
                         full_name="npm:head-probe", trust_score=90, decision="safe",
                         decision_reason="nothing found in 40 files",
                         last_scanned_at=datetime.now(timezone.utc)))
    await db.flush()
    get = await client.get("/api/v1/toolpages/pkg/npm/head-probe")
    head = await client.head("/api/v1/toolpages/pkg/npm/head-probe")
    assert get.status_code == head.status_code == 200
    assert head.headers["content-type"].startswith("text/html") and head.content == b""
    for path in ("/api/v1/toolpages/repo/nobody/nothing", "/api/v1/toolpages/skill/a/b",
                 "/api/v1/toolpages/mcp?endpoint=https://x.example/mcp"):
        assert (await client.head(path)).status_code == 404, path
    tp.reset_index_cache()


@pytest.mark.asyncio
async def test_head_on_sitemaps_and_docs_is_not_405(client, db):
    """/sitemap.xml, /sitemap-tools*.xml and the /docs pages answered HEAD with 405."""
    from src.api import tool_pages_router as tp

    tp.reset_index_cache()
    for path in ("/api/v1/toolpages/sitemap-index.xml", "/api/v1/toolpages/sitemap.xml",
                 "/api/v1/docpages", "/api/v1/docpages/how-grading-works"):
        get = await client.get(path)
        head = await client.head(path)
        assert get.status_code == head.status_code == 200, path
        assert head.headers["content-type"] == get.headers["content-type"], path
        assert head.content == b"", path
    assert (await client.head("/api/v1/toolpages/sitemap-2.xml")).status_code == 404
    assert (await client.head("/api/v1/docpages/no-such-doc")).status_code == 404
    tp.reset_index_cache()
