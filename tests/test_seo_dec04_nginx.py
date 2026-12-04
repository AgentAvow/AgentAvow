"""SEO audit 2026-12-04, item 1: one URL per page and one-hop old-domain redirects.

- /docs/ and /docs/<slug>/ 301 to the no-slash URL; /index.html 301s to /.
- www.agentgraph.co and agentgraph.me (and plain http) send pages straight to
  agentavow.com, and the machine paths (API, badges, .well-known) to agentgraph.co.
- robots.txt lets crawlers fetch the link-preview images and nothing else under /api.

Reads nginx/nginx.conf statically, like tests/test_seo_b10_nginx.py.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
NGINX = (ROOT / "nginx" / "nginx.conf").read_text()
ROBOTS = (ROOT / "web" / "public" / "robots.txt").read_text()


def _servers() -> list[str]:
    out = []
    for m in re.finditer(r"\n    server \{", NGINX):
        depth, i = 0, m.start() + 1
        for j in range(i, len(NGINX)):
            if NGINX[j] == "{":
                depth += 1
            elif NGINX[j] == "}":
                depth -= 1
                if depth == 0:
                    out.append(NGINX[i:j + 1])
                    break
    return out


def _server(name: str, listen: str) -> str:
    hits = [s for s in _servers() if f"server_name {name};" in s and listen in s]
    assert len(hits) == 1, (name, listen)
    return hits[0]


AVOW = _server("agentavow.com www.agentavow.com", "listen 443 ssl;")
OLD_TLS = _server("www.agentgraph.co agentgraph.me www.agentgraph.me", "listen 443 ssl;")
OLD_HTTP = _server("agentgraph.co www.agentgraph.co agentgraph.me www.agentgraph.me",
                   "listen 80;")


def _py(nginx_regex: str) -> str:
    """nginx (PCRE) named groups `(?<n>...)` in Python's `(?P<n>...)` spelling."""
    return nginx_regex.replace("(?<", "(?P<")


# ── trailing slashes and /index.html ────────────────────────────────────────

def test_docs_index_trailing_slash_redirects() -> None:
    assert "location = /docs/ { return 301 /docs$is_args$args; }" in AVOW


@pytest.mark.parametrize(("path", "dst"), [
    ("/docs/codex/", "/docs/codex"),
    ("/docs/how-grading-works/", "/docs/how-grading-works"),
])
def test_doc_slug_trailing_slash_redirects(path: str, dst: str) -> None:
    m = re.search(r"location ~ (\^/docs/\S+/\$) \{ return 301 /docs/\$(\w+)\$is_args\$args; \}",
                  AVOW)
    assert m, "missing /docs/<slug>/ redirect"
    hit = re.match(_py(m.group(1)), path)
    assert hit and "/docs/" + hit.group(m.group(2)) == dst


@pytest.mark.parametrize("path", ["/docs/codex", "/docs/a/b/", "/docs//"])
def test_doc_slash_redirect_leaves_other_paths_alone(path: str) -> None:
    m = re.search(r"location ~ (\^/docs/\S+/\$) \{ return 301", AVOW)
    assert m and not re.match(_py(m.group(1)), path)


def test_index_html_redirects_only_the_visitors_url() -> None:
    # Matched on $request_uri, not a `location = /index.html`: nginx's own internal
    # rewrites to /index.html (SPA fallback, error_page) must keep serving the shell.
    m = re.search(r'if \(\$request_uri ~ "(.+?)"\) \{ return 301 /\$is_args\$args; \}', AVOW)
    assert m
    rx = re.compile(m.group(1).replace("\\\\", "\\"))
    assert rx.search("/index.html") and rx.search("/index.html?ref=x")
    assert not rx.search("/index.htmlx") and not rx.search("/docs/index.html")
    assert "location = /index.html" not in AVOW
    assert "rewrite ^ /index.html last;" in AVOW  # the internal rewrite this protects


# ── old domains: one hop ────────────────────────────────────────────────────

MACHINE = ["/api/v1/public/scan/a/b/badge", "/.well-known/jwks.json", "/xrpc/x", "/health",
           "/livez", "/readyz", "/assets/x.js", "/api"]
PAGES = ["/", "/check/a/b", "/docs/codex", "/apis", "/healthz", "/browse"]


def _route(block: str, path: str) -> str:
    """Where a redirect-only server sends `path` (its regex location first, then /)."""
    m = re.search(r"location ~ (\S+) \{\s*return 301 (\S+?)\$request_uri;", block)
    assert m
    if re.search(m.group(1).replace("\\\\", "\\"), path):
        return m.group(2)
    tail = re.search(r"location / \{\s*return 301 (\S+?)\$request_uri;", block)
    assert tail
    return tail.group(1)


@pytest.mark.parametrize("block", [OLD_TLS, OLD_HTTP], ids=["www-and-me-tls", "http"])
@pytest.mark.parametrize("path", PAGES)
def test_old_domain_pages_go_straight_to_agentavow(block: str, path: str) -> None:
    assert _route(block, path) == "https://agentavow.com"


@pytest.mark.parametrize("block", [OLD_TLS, OLD_HTTP], ids=["www-and-me-tls", "http"])
@pytest.mark.parametrize("path", MACHINE)
def test_old_domain_machine_paths_stay_on_agentgraph(block: str, path: str) -> None:
    assert _route(block, path) == "https://agentgraph.co"


def test_no_server_redirects_pages_through_agentgraph_co() -> None:
    for block in (OLD_TLS, OLD_HTTP):
        assert not re.search(r"\n        return 301 https://agentgraph\.co", block)


# ── robots.txt: preview images allowed, the rest of /api blocked ────────────

def _rule_matches(rule: str, path: str) -> bool:
    """Google's robots.txt matching: `*` is any run of characters, `$` ends the URL."""
    rx = re.escape(rule).replace(r"\*", ".*")
    if rx.endswith(r"\$"):
        rx = rx[:-2] + "$"
    return re.match(rx, path) is not None


def _allowed(path: str) -> bool:
    allows = re.findall(r"^Allow:\s*(\S+)", ROBOTS, re.M)
    disallows = re.findall(r"^Disallow:\s*(\S+)", ROBOTS, re.M)
    a = max((len(r) for r in allows if _rule_matches(r, path)), default=-1)
    d = max((len(r) for r in disallows if _rule_matches(r, path)), default=-1)
    return a >= d


@pytest.mark.parametrize("path", [
    "/api/v1/public/scan/browser-use/browser-use/og-image",
    "/api/v1/public/scan/og.png?title=x&score=81",
])
def test_robots_allows_preview_images(path: str) -> None:
    assert _allowed(path)


@pytest.mark.parametrize("path", [
    "/api/v1/public/scan/browser-use/browser-use",
    "/api/v1/public/scan/a/b/badge",
    "/api/v1/public/scan/a/b/og-image-x",
    "/api/v1/public/scan/a/b/og-image?x=1",
    "/api/v1/auth/login",
    "/api/v1/docs",
])
def test_robots_still_blocks_the_rest_of_api(path: str) -> None:
    assert not _allowed(path)
