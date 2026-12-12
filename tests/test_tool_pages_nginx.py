"""nginx routing for the server-rendered tool pages (src/api/tool_pages_router.py).

Crawlers and other non-browser clients ($docs_spa = 0, the docs rule) get /check/...
from the backend's stored result; a real browser keeps the SPA. /sitemap-tools.xml is
served by the backend and listed in robots.txt. Reads nginx/nginx.conf statically, like
tests/test_seo_dec04_nginx.py.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
NGINX = (ROOT / "nginx" / "nginx.conf").read_text()
ROBOTS = (ROOT / "web" / "public" / "robots.txt").read_text()


def _avow() -> str:
    m = re.search(r"\n    server \{\n        listen 443 ssl;\n        http2 on;\n"
                  r"        server_name agentavow\.com www\.agentavow\.com;", NGINX)
    assert m
    depth, i = 0, m.start() + 1
    for j in range(i, len(NGINX)):
        if NGINX[j] == "{":
            depth += 1
        elif NGINX[j] == "}":
            depth -= 1
            if depth == 0:
                return NGINX[i:j + 1]
    raise AssertionError("unterminated server block")


AVOW = _avow()


def _location(head: str) -> str:
    m = re.search(r"\n        location " + re.escape(head) + r" \{(.*?)\n        \}", AVOW, re.S)
    assert m, head
    return m.group(1)


def _docs_spa_rules() -> list[tuple[str, str]]:
    m = re.search(r"map \$http_user_agent \$docs_spa \{(.*?)\n    \}", NGINX, re.S)
    assert m
    return re.findall(r"^\s*~\*(\S+)\s+(\d);", m.group(1), re.M)


def _docs_spa(ua: str) -> str:
    for pattern, value in _docs_spa_rules():
        if re.search(pattern, ua, re.I):
            return value
    return "0"


@pytest.mark.parametrize(("head", "rewrite"), [
    ("~ ^/check/([^/]+)/([^/]+)$",
     "rewrite ^/check/([^/]+)/([^/]+)$ /api/v1/toolpages/repo/$1/$2 last;"),
    ("~ ^/check/pkg/([^/]+)/(.+)$",
     "rewrite ^/check/pkg/([^/]+)/(.+)$ /api/v1/toolpages/pkg/$1/$2 last;"),
    ("~ ^/check/skill/([^/]+)/([^/]+)$",
     "rewrite ^/check/skill/([^/]+)/([^/]+)$ /api/v1/toolpages/skill/$1/$2 last;"),
    ("= /check/mcp", "rewrite ^/check/mcp$ /api/v1/toolpages/mcp last;"),
])
def test_crawlers_get_the_stored_tool_page_and_browsers_the_spa(head: str, rewrite: str) -> None:
    body = _location(head)
    m = re.search(r"if \(\$docs_spa = 0\) \{\s*(.*?)\s*\}", body, re.S)
    assert m and m.group(1) == rewrite
    assert "try_files /index.html =404;" in body
    assert "$is_social_crawler" not in body


def test_repo_check_location_keeps_its_security_headers() -> None:
    body = _location("~ ^/check/([^/]+)/([^/]+)$")
    assert "Content-Security-Policy" in body
    assert "add_header X-Robots-Tag $check_robots always;" in body


@pytest.mark.parametrize("ua", [
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Googlebot/2.1; "
    "+http://www.google.com/bot.html) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; GPTBot/1.1",
    "LinkedInBot/1.0 (compatible; Mozilla/5.0; Apache-HttpClient +http://www.linkedin.com)",
    "facebookexternalhit/1.1",
    "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)",
    "curl/8.4.0",
    # Search Console's URL Inspection / live test: no "bot" in it (12-11).
    "Mozilla/5.0 (compatible; Google-InspectionTool/1.0;)",
    "Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X Build/MMB29P) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36 "
    "(compatible; Google-InspectionTool/1.0;)",
    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GoogleOther) "
    "Chrome/131.0.0.0 Safari/537.36",
])
def test_crawlers_and_unfurlers_count_as_non_browsers(ua: str) -> None:
    assert _docs_spa(ua) == "0"


def test_a_real_browser_keeps_the_spa() -> None:
    chrome = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
    assert _docs_spa(chrome) == "1"


def test_tools_sitemap_is_served_by_the_backend() -> None:
    body = _location("= /sitemap-tools.xml")
    assert "proxy_pass $backend/api/v1/toolpages/sitemap.xml;" in body


def test_robots_lists_the_tools_sitemap_and_allows_it() -> None:
    assert "Sitemap: https://agentavow.com/sitemap-tools.xml" in ROBOTS
    assert "Sitemap: https://agentavow.com/sitemap.xml" in ROBOTS
    disallows = re.findall(r"^Disallow:\s*(\S+)", ROBOTS, re.M)
    assert not [d for d in disallows if "/sitemap-tools.xml".startswith(d)]
    assert not [d for d in disallows if "/check/".startswith(d)]


def test_the_tool_page_routes_exist_on_the_backend() -> None:
    from src.api.tool_pages_router import list_router, router
    paths = {r.path for r in router.routes} | {r.path for r in list_router.routes}
    assert {"/toolpages/repo/{owner}/{repo}", "/toolpages/pkg/{surface}/{name:path}",
            "/toolpages/skill/{owner}/{repo}", "/toolpages/mcp", "/toolpages/sitemap.xml",
            "/public/scan-catalog/tool-pages"} <= paths
