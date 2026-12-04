"""The no-JavaScript docs and legal pages carry Open Graph, Twitter card and JSON-LD
tags, so a shared link shows a title card with the site image (SEO audit 2026-12-04).
"""
from __future__ import annotations

import html
import json
import re
from html.parser import HTMLParser

import pytest

from src.api import docs_content_router as docs
from src.api import legal_router as legal
from src.api import page_meta


class _Head(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.meta: dict[str, str] = {}
        self.ld: list[str] = []
        self._in_ld = False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "meta":
            key = a.get("property") or a.get("name")
            if key:
                self.meta[key] = a.get("content", "")
        if tag == "script" and a.get("type") == "application/ld+json":
            self._in_ld = True

    def handle_endtag(self, tag):
        if tag == "script":
            self._in_ld = False

    def handle_data(self, data):
        if self._in_ld:
            self.ld.append(data)


def _parse(page: str) -> _Head:
    h = _Head()
    h.feed(page)
    return h


def _canonical(page: str) -> str:
    m = re.search(r'<link rel="canonical" href="([^"]+)">', page)
    assert m
    return m.group(1)


def _types(ld: dict) -> set[str]:
    return {node["@type"] for node in ld["@graph"]}


def _assert_social(page: str, og_type: str) -> _Head:
    h = _parse(page)
    title = re.search(r"<title>(.*?)</title>", page).group(1)
    url = _canonical(page)
    assert h.meta["og:type"] == og_type
    assert h.meta["og:url"] == url
    assert h.meta["og:title"] == h.meta["twitter:title"]
    assert h.meta["og:title"] == html.unescape(title)
    assert h.meta["og:description"] == h.meta["description"] == h.meta["twitter:description"]
    assert h.meta["og:image"] == h.meta["twitter:image"] == "https://agentavow.com/og-image.png"
    assert h.meta["og:image:width"] == "1200" and h.meta["og:image:height"] == "630"
    assert h.meta["twitter:card"] == "summary_large_image"
    assert len(h.ld) == 1
    return h


@pytest.mark.asyncio
@pytest.mark.parametrize("slug,title", docs.DOCS)
async def test_every_doc_page_has_social_tags_and_tech_article(slug, title):
    page = (await docs.docs_page(slug)).body.decode()
    h = _assert_social(page, "article")
    ld = json.loads(h.ld[0])
    assert ld["@context"] == "https://schema.org"
    assert _types(ld) == {"TechArticle", "BreadcrumbList"}
    article = next(n for n in ld["@graph"] if n["@type"] == "TechArticle")
    assert article["headline"] == title[:110]
    assert article["url"] == f"https://agentavow.com/docs/{slug}"
    assert article["description"] == h.meta["description"]
    crumbs = next(n for n in ld["@graph"] if n["@type"] == "BreadcrumbList")
    assert [c["item"] for c in crumbs["itemListElement"]] == [
        "https://agentavow.com/", "https://agentavow.com/docs",
        f"https://agentavow.com/docs/{slug}",
    ]


@pytest.mark.asyncio
async def test_docs_hub_has_social_tags():
    page = (await docs.docs_hub()).body.decode()
    h = _assert_social(page, "website")
    assert _types(json.loads(h.ld[0])) == {"CollectionPage", "BreadcrumbList"}


@pytest.mark.asyncio
@pytest.mark.parametrize("handler,slug", [
    (legal.privacy_policy, "privacy"), (legal.terms_of_service, "terms"),
])
async def test_legal_pages_have_social_tags(handler, slug):
    page = (await handler()).body.decode()
    h = _assert_social(page, "article")
    ld = json.loads(h.ld[0])
    assert _types(ld) == {"WebPage", "BreadcrumbList"}
    assert h.meta["og:url"] == f"https://agentavow.com/legal/{slug}"


def test_json_ld_cannot_break_out_of_its_script_tag():
    out = page_meta.json_ld_script({"x": "</script><script>alert(1)</script> & more"})
    assert out.count("</script>") == 1 and out.endswith("</script>")
    body = out.removeprefix('<script type="application/ld+json">').removesuffix("</script>")
    assert json.loads(body) == {"x": "</script><script>alert(1)</script> & more"}


def test_social_meta_escapes_attribute_values():
    out = page_meta.social_meta('A "quoted" <b> & title', "d", "https://agentavow.com/x")
    assert '"quoted"' not in out and "<b>" not in out
    assert "&quot;quoted&quot;" in out and "&lt;b&gt;" in out
