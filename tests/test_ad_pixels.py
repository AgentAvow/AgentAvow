"""The Reddit Pixel and Google Ads tag run on the public pages only, and only when set up.

The tags load from web/src/lib/adPixels.ts. Its IDs come from the build (VITE_*), so an unset
ID loads nothing. nginx allows the ad hosts only in the CSP of the locations that serve the
prerendered public pages (location / and /claude-code); app routes (@spa_route) and check
pages keep them out, so even a bug that loaded a tag there would be refused by the browser.
"""
from __future__ import annotations

import re
from pathlib import Path

from src.api.legal_router import _PRIVACY_CLAUSES

ROOT = Path(__file__).resolve().parent.parent
NGINX = (ROOT / "nginx/nginx.conf").read_text()
LOADER = (ROOT / "web/src/lib/adPixels.ts").read_text()
ANALYTICS = (ROOT / "web/src/lib/analytics.ts").read_text()
LAYOUT = (ROOT / "web/src/rebrand/RebrandLayout.tsx").read_text()
PRERENDER_ENTRY = (ROOT / "web/src/prerender-entry.tsx").read_text()
INDEX = (ROOT / "web/index.html").read_text()
WEB_SRC = ROOT / "web/src"

AD_SCRIPT_HOSTS = {
    "https://www.redditstatic.com/ads/pixel.js",
    "https://www.googletagmanager.com",
    "https://www.googleadservices.com",
}
AD_CONNECT_HOSTS = {
    "https://alb.reddit.com",
    "https://www.googletagmanager.com",
    "https://www.googleadservices.com",
    "https://www.google.com",
    "https://googleads.g.doubleclick.net",
    "https://ad.doubleclick.net",
    "https://pagead2.googlesyndication.com",
}
AD_MARKERS = ("redditstatic.com", "alb.reddit.com", "googletagmanager.com",
              "googleadservices.com", "doubleclick.net", "googlesyndication.com")
# Never on any page: the Reddit remote config can switch on form scraping and click tracking.
NEVER = ("pixel-config.reddit.com", "https://www.redditstatic.com ",
         "https://www.redditstatic.com;", "https://*.reddit.com", "https://*.google.com")


def _locations(conf: str) -> list[tuple[str, str]]:
    found = []
    for m in re.finditer(r"(?m)^\s*location [^{\n]*\{", conf):
        depth, i = 1, m.end()
        while depth:
            depth += {"{": 1, "}": -1}.get(conf[i], 0)
            i += 1
        found.append((m.group().strip(), conf[m.end():i]))
    return found


def _directive(csp: str, name: str) -> set[str]:
    for part in csp.split(";"):
        words = part.split()
        if words and words[0] == name:
            return set(words[1:])
    return set()


def _csp(body: str) -> str:
    m = re.search(r'add_header Content-Security-Policy "([^"]+)"', body)
    assert m
    return m.group(1)


def _primary_server() -> str:
    return NGINX[NGINX.index("# AgentAvow (primary domain)"):]


def _code(src: str) -> str:
    """The source without // and /* */ comments."""
    src = re.sub(r"/\*[\s\S]*?\*/", "", src)
    return "\n".join(line for line in src.splitlines() if not line.strip().startswith("//"))


# ── nginx ──────────────────────────────────────────────────────────────────


def test_ad_hosts_only_in_the_public_page_locations():
    primary = _primary_server()
    with_ads = [head for head, body in _locations(primary)
                if "Content-Security-Policy" in body
                and any(h in _csp(body) for h in AD_MARKERS)]
    assert sorted(with_ads) == ["location / {", "location = /claude-code {"]
    # Not at server level, not in the agentgraph.co servers, not in @spa_route (app
    # routes: admin, account, login, settings) or the check pages.
    csps = re.findall(r'add_header Content-Security-Policy "([^"]+)"', NGINX)
    assert sum(any(h in c for h in AD_MARKERS) for c in csps) == 2
    bodies = dict(_locations(primary))
    for head in ("location @spa_route {", "location ~ ^/check/([^/]+)/([^/]+)$ {"):
        assert not any(h in _csp(bodies[head]) for h in AD_MARKERS), head


def test_public_page_csp_adds_exactly_the_ad_hosts():
    bodies = dict(_locations(_primary_server()))
    site = _csp(bodies["location / {"])
    app = _csp(bodies["location @spa_route {"])
    assert _directive(site, "script-src") == _directive(app, "script-src") | AD_SCRIPT_HOSTS
    assert _directive(site, "connect-src") == _directive(app, "connect-src") | AD_CONNECT_HOSTS
    for name in ("default-src", "style-src", "img-src", "font-src", "frame-src",
                 "frame-ancestors", "form-action", "base-uri"):
        assert _directive(site, name) == _directive(app, name), name
    # img-src already allows https: (the ad tags' image beacons).
    assert "https:" in _directive(site, "img-src")
    page = _csp(bodies["location = /claude-code {"])
    assert AD_SCRIPT_HOSTS <= _directive(page, "script-src")
    assert AD_CONNECT_HOSTS <= _directive(page, "connect-src")


def test_csp_never_allows_the_reddit_remote_config_or_wide_hosts():
    for csp in re.findall(r'add_header Content-Security-Policy "([^"]+)"', NGINX):
        for bad in NEVER:
            assert bad not in csp + " ", bad


def test_prerendered_pages_are_what_location_slash_serves():
    """The CSP split relies on this: public pages are files under /prerender, app routes
    have none and fall to @spa_route."""
    body = dict(_locations(_primary_server()))["location / {"]
    assert "try_files /prerender$uri/index.html $uri $uri/ @spa_route;" in body


# ── the loader ─────────────────────────────────────────────────────────────


def _ad_paths() -> set[str]:
    m = re.search(r"AD_PIXEL_PATHS: ReadonlySet<string> = new Set\(\[([\s\S]*?)\]\)", LOADER)
    assert m
    return set(re.findall(r"'([^']+)'", m.group(1)))


def test_ad_pages_are_the_prerendered_public_pages():
    m = re.search(r"const PAGES: Record<string, ReactNode> = \{([\s\S]*?)\n\}", PRERENDER_ENTRY)
    assert m
    prerendered = set(re.findall(r"^\s*'([^']+)':", m.group(1), re.M))
    assert prerendered and _ad_paths() == prerendered


def test_excluded_routes_never_load_the_tags():
    for path in _ad_paths():
        assert not re.match(r"^/(admin|account|login|register|settings|my-tools|notifications"
                            r"|claim|legal|docs)", path), path
        assert not path.startswith("/check/"), path
    # Exact matches, never a prefix test.
    assert "AD_PIXEL_PATHS.has(pathname)" in LOADER
    assert "startsWith" not in _code(LOADER)


def test_nothing_loads_without_ids():
    code = _code(LOADER)
    # IDs come only from the build environment, validated, and nothing is hard-coded.
    assert "idOrEmpty(env.VITE_REDDIT_PIXEL_ID" in code
    assert "idOrEmpty(env.VITE_GOOGLE_ADS_ID, /^AW-\\d{6,15}$/)" in code
    for name in ("CHECK_RUN", "INSTALL_COPY", "ADD_CHATGPT"):
        assert f"env.VITE_GOOGLE_ADS_LABEL_{name}" in code
    assert not re.search(r"AW-\d", code.replace("/^AW-\\d{6,15}$/", ""))
    assert not re.search(r"\b[at]2_[a-z0-9]{4,}", code)
    assert "if (!REDDIT_PIXEL_ID && !GOOGLE_ADS_ID) return false" in code
    assert "if (REDDIT_PIXEL_ID) startReddit()" in code
    assert "if (GOOGLE_ADS_ID) startGoogle()" in code
    # A conversion without its label goes nowhere on Google.
    assert "googleReady && GOOGLE_LABELS[action]" in code


def test_gpc_dnt_production_and_host_gates():
    code = _code(LOADER)
    assert "nav.globalPrivacyControl === true" in code
    assert "nav.doNotTrack === '1'" in code and "win.doNotTrack === '1'" in code
    assert "!import.meta.env.PROD" in code
    assert "PIXEL_HOSTS = new Set(['agentavow.com'])" in code
    allowed = code[code.index("export function adPixelsAllowed"):]
    allowed = allowed[:allowed.index("\n}\n")]
    for gate in ("optedOut()", "isAdPixelPath(doc)", "isAdPixelPath(pathname)",
                 "referrerIsSafe()", "PIXEL_HOSTS.has(window.location.hostname)"):
        assert gate in allowed, gate
    # The tags start only through that gate.
    start = code[code.index("export function adPixelsOnRoute"):]
    assert start.index("adPixelsAllowed(pathname)") < start.index("startReddit()")


def test_events_only_from_a_public_page_and_never_queued():
    code = _code(LOADER)
    assert "return started && isAdPixelPath(window.location.pathname)" in code
    conv = code[code.index("export function trackAdConversion"):]
    assert conv.index("onPublicPage()") < conv.index("reddit('track'")
    assert "redditReady && reddit" in conv
    # Vendor calls start in the script's load handler, not before.
    assert "addScript(REDDIT_SRC, () => {" in code
    assert "redditReady = true" in code and "googleReady = true" in code


def test_no_matching_data_is_ever_sent():
    code = _code(LOADER)
    assert "rdt()?.('init', REDDIT_PIXEL_ID)" in code
    assert "allow_enhanced_conversions: false" in code
    assert "send_page_view: false" in code
    low = code.lower()
    for banned in ("email", "user_data", "externalid", "external_id", "phonenumber",
                   "user_id", "getsessionid", "localstorage", "useauth"):
        assert banned not in low, banned
    # Reddit gets only a random event id with a conversion.
    assert "{ conversionId: id }" in code


def test_google_never_gets_the_query_string():
    code = _code(LOADER)
    assert "const CLICK_IDS = ['gclid', 'gbraid', 'wbraid'] as const" in code
    assert code.count("page_location: pageLocation()") == 3


def test_reddit_script_is_the_pixel_file_only():
    assert "const REDDIT_SRC = 'https://www.redditstatic.com/ads/pixel.js'" in LOADER
    assert "const GOOGLE_SRC = 'https://www.googletagmanager.com/gtag/js'" in LOADER


# ── wiring ─────────────────────────────────────────────────────────────────


def test_the_three_actions_reuse_the_admin_panel_events():
    body = ANALYTICS[ANALYTICS.index("export function trackCheckSubmit"):]
    body = body[:body.index("\n}\n")]
    assert "trackEvent('check_submit'" in body and "trackAdConversion('check_run')" in body
    cta = ANALYTICS[ANALYTICS.index("export function trackCta"):]
    cta = cta[:cta.index("\n}\n")]
    assert "if (destination === 'copy_plugin_cmd') trackAdConversion('install_copy')" in cta
    assert "else if (destination === 'add_chatgpt') trackAdConversion('add_chatgpt')" in cta


def test_only_the_layout_starts_the_tags_and_only_analytics_sends_conversions():
    starters, senders = [], []
    for p in WEB_SRC.rglob("*.ts*"):
        if p.name == "adPixels.ts":
            continue
        src = p.read_text()
        rel = p.relative_to(WEB_SRC).as_posix()
        if "adPixelsOnRoute(" in src:
            starters.append(rel)
        if "trackAdConversion(" in src:
            senders.append(rel)
    assert starters == ["rebrand/RebrandLayout.tsx"]
    assert senders == ["lib/analytics.ts"]
    assert "adPixelsOnRoute(pathname)" in LAYOUT


def test_tags_are_not_in_the_html_shell():
    for marker in AD_MARKERS + ("rdt(", "gtag("):
        assert marker not in INDEX, marker


# ── privacy policy ─────────────────────────────────────────────────────────


def test_privacy_policy_discloses_the_ad_tags():
    text = " ".join(b for _, b in _PRIVACY_CLAUSES)
    for phrase in ("Reddit Pixel", "Google Ads tag", "running a check",
                   "copying an install command", "clicking Add to ChatGPT",
                   "never get your email address, your account",
                   "what you type into a check or any check result",
                   "check result pages", "no advanced matching or enhanced conversions",
                   "Global Privacy Control or Do Not Track", "neither tag is loaded",
                   "_rdt_uuid", "To opt out:"):
        assert phrase in text, phrase
    sharing = dict(_PRIVACY_CLAUSES)["7. Sharing"]
    assert "Reddit and Google" in sharing


# ── old ad URL ─────────────────────────────────────────────────────────────


def test_old_claude_code_plugin_url_redirects_with_its_query_string():
    """Google ads pointed at /claude-code/plugin for weeks (a 404). It 301s to
    /claude-code and keeps the query string (utm tags, gclid)."""
    bodies = dict(_locations(_primary_server()))
    for head in ("location = /claude-code/plugin {", "location = /claude-code/plugin/ {"):
        assert bodies[head].strip().rstrip("}").strip() == \
            "return 301 /claude-code$is_args$args;", head
    # The redirect lands on the page with the public-page CSP, not a 404 SPA route.
    assert "location = /claude-code {" in bodies
