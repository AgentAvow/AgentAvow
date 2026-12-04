"""Open Graph, Twitter card and JSON-LD tags for the server-rendered docs and legal pages.

The SPA's pages get these from ``web/src/components/SEOHead.tsx``; the no-JavaScript
pages (``docs_content_router``, ``legal_router``) build their own ``<head>``, so a link
shared on LinkedIn or X showed no title card or image (SEO audit 2026-12-04, fix 4).
"""
from __future__ import annotations

import html
import json

SITE = "https://agentavow.com"
# The site's shared 1200x630 card (web/public/og-image.png), the same one SEOHead uses.
OG_IMAGE = f"{SITE}/og-image.png"
OG_IMAGE_WIDTH = 1200
OG_IMAGE_HEIGHT = 630

_PUBLISHER = {
    "@type": "Organization",
    "name": "AgentAvow",
    "url": SITE,
    "logo": {"@type": "ImageObject", "url": f"{SITE}/apple-touch-icon.png"},
}


def _attr(value: str) -> str:
    return html.escape(value, quote=True)


def json_ld_script(data: dict | list) -> str:
    """A ``<script type="application/ld+json">`` block that can't close itself early."""
    text = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    text = text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    return f'<script type="application/ld+json">{text}</script>'


def breadcrumbs(trail: list[tuple[str, str]]) -> dict:
    """schema.org BreadcrumbList from ``[(name, absolute_url), ...]``."""
    return {
        "@type": "BreadcrumbList",
        "itemListElement": [
            {"@type": "ListItem", "position": i, "name": name, "item": url}
            for i, (name, url) in enumerate(trail, start=1)
        ],
    }


def tech_article(headline: str, description: str, url: str) -> dict:
    return {
        "@type": "TechArticle",
        "headline": headline[:110],
        "description": description,
        "url": url,
        "mainEntityOfPage": {"@type": "WebPage", "@id": url},
        "image": OG_IMAGE,
        "inLanguage": "en",
        "author": _PUBLISHER,
        "publisher": _PUBLISHER,
    }


def web_page(name: str, description: str, url: str, kind: str = "WebPage") -> dict:
    return {
        "@type": kind,
        "name": name,
        "description": description,
        "url": url,
        "inLanguage": "en",
        "publisher": _PUBLISHER,
    }


def social_meta(title: str, description: str, url: str, og_type: str = "article",
                image: str | None = None) -> str:
    """og:* and twitter:* tags for one page, each value escaped for an attribute.
    ``image`` is a 1200x630 card; the site's shared card when not given."""
    t, d, u, i = _attr(title), _attr(description), _attr(url), _attr(image or OG_IMAGE)
    return "\n".join([
        f'<meta property="og:type" content="{_attr(og_type)}">',
        '<meta property="og:site_name" content="AgentAvow">',
        f'<meta property="og:title" content="{t}">',
        f'<meta property="og:description" content="{d}">',
        f'<meta property="og:url" content="{u}">',
        f'<meta property="og:image" content="{i}">',
        f'<meta property="og:image:width" content="{OG_IMAGE_WIDTH}">',
        f'<meta property="og:image:height" content="{OG_IMAGE_HEIGHT}">',
        '<meta property="og:image:alt" content="AgentAvow">',
        '<meta name="twitter:card" content="summary_large_image">',
        f'<meta name="twitter:title" content="{t}">',
        f'<meta name="twitter:description" content="{d}">',
        f'<meta name="twitter:image" content="{i}">',
    ])


def graph(*nodes: dict) -> dict:
    """Several JSON-LD nodes in one ``@graph`` block."""
    return {"@context": "https://schema.org", "@graph": list(nodes)}
