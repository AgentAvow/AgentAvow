"""The Reddit Pixel and Google Ads tag run on the public pages only, and only when set up.

The tags load from web/src/lib/adPixels.ts. Its IDs come from the build (VITE_*), so an unset
ID loads nothing. nginx allows the ad hosts only in the CSP of the locations that serve the
prerendered public pages (location / and /claude-code); app routes (@spa_route) and check
pages keep them out. That CSP only backstops a direct load of those pages: a page reached by
in-app navigation keeps the CSP of the page it started on, so there the loader's own gates
(public path, safe query, stop on leaving) are what protect, and the tests below pin them.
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


# Prerendered, but their queries carry what someone typed (?target= an MCP endpoint that may
# hold a token, ?q= a search), so the tags never load there.
EXCLUDED_PUBLIC_PAGES = {"/preflight", "/browse"}


def test_ad_pages_are_the_prerendered_public_pages_minus_typed_queries():
    m = re.search(r"const PAGES: Record<string, ReactNode> = \{([\s\S]*?)\n\}", PRERENDER_ENTRY)
    assert m
    prerendered = set(re.findall(r"^\s*'([^']+)':", m.group(1), re.M))
    assert EXCLUDED_PUBLIC_PAGES <= prerendered
    assert _ad_paths() == prerendered - EXCLUDED_PUBLIC_PAGES


def test_excluded_routes_never_load_the_tags():
    assert not EXCLUDED_PUBLIC_PAGES & _ad_paths()
    for path in _ad_paths():
        assert not re.match(r"^/(admin|account|login|register|settings|my-tools|notifications"
                            r"|claim|legal|docs)", path), path
        assert not path.startswith("/check/"), path
    # Exact path matches, never a prefix test (the one startsWith is the utm_ query keys).
    assert "AD_PIXEL_PATHS.has(pathname)" in LOADER
    assert _code(LOADER).count("startsWith") == 1
    assert "key.startsWith('utm_')" in LOADER


def test_nothing_loads_without_ids():
    code = _code(LOADER)
    # IDs come only from the build environment, validated, and nothing is hard-coded.
    assert "idOrEmpty(env.VITE_REDDIT_PIXEL_ID" in code
    assert "idOrEmpty(env.VITE_GOOGLE_ADS_ID, /^AW-\\d{6,15}$/)" in code
    for name in ("CHECK_RUN", "INSTALL_COPY", "ADD_CLAUDE", "ADD_CHATGPT"):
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
                 "queryIsSafe(window.location.search)", "referrerIsSafe()",
                 "PIXEL_HOSTS.has(window.location.hostname)"):
        assert gate in allowed, gate
    # The tags start only through that gate.
    start = code[code.index("export function adPixelsOnRoute"):]
    assert start.index("adPixelsAllowed(pathname)") < start.index("startReddit()")


def test_query_allowlist():
    code = _code(LOADER)
    assert ("SAFE_QUERY_KEYS: ReadonlySet<string> = new Set(['gclid', 'gbraid', 'wbraid', "
            "'gad_source', 'gad_campaignid', 'rdt_cid', 'fbclid'])") in code
    assert "LEAD_VALUES: ReadonlySet<string> = new Set(['safe', 'dnc'])" in code
    body = code[code.index("export function queryIsSafe"):]
    body = body[:body.index("\n}\n")]
    assert "key.startsWith('utm_') || SAFE_QUERY_KEYS.has(key)" in body
    assert "key === 'lead' && LEAD_VALUES.has(value)" in body
    # Anything else (?q=, ?target=, ?endpoint=) fails, and so does a query that won't parse.
    assert body.count("return false") == 2


def _safe_keys() -> set[str]:
    code = _code(LOADER)
    line = code[code.index("SAFE_QUERY_KEYS: ReadonlySet<string> = new Set(["):]
    return set(re.findall(r"'([a-z_]+)'", line[:line.index("])")]))


def _query_is_safe(query: str) -> bool:
    """queryIsSafe's rule over the key list in adPixels.ts (test_query_allowlist pins the
    function body to exactly this rule)."""
    from urllib.parse import parse_qsl
    keys = _safe_keys()
    for key, value in parse_qsl(query, keep_blank_values=True):
        if key.startswith("utm_") or key in keys:
            continue
        if key == "lead" and value in ("safe", "dnc"):
            continue
        return False
    return True


def test_a_real_google_ad_click_loads_the_tags():
    """12-08 to 12-14: Google recorded 0 conversions against 12 installs, because auto-
    tagging adds gad_source and gad_campaignid next to gclid, and those keys failed
    queryIsSafe, so the tags never loaded on a Google ad visit."""
    google = ("utm_source=google&utm_medium=cpc&utm_campaign=2026-12&utm_content=d1-automatic"
              "&gad_source=1&gad_campaignid=23012345678"
              "&gclid=Cj0KCQiA_example-AbC123_BwE")
    assert _query_is_safe(google)
    assert _query_is_safe("gad_source=1&gbraid=0AAAAAo-example&gad_campaignid=1")
    assert _query_is_safe("")                      # a plain visit (Google's tag check)
    assert _query_is_safe("rdt_cid=123&utm_source=reddit")
    assert _query_is_safe("lead=dnc&gclid=x")
    # Still refused: anything a visitor could have typed.
    for typed in ("q=my-repo", "target=https://x.dev/mcp", "endpoint=https://x.dev/mcp",
                  "gclid=x&q=secret", "lead=other", "gad_source=1&token=abc"):
        assert not _query_is_safe(typed), typed


def test_google_gets_only_its_click_ids_never_the_gad_parameters():
    """gad_* only let the tags load; page_location keeps just gclid, gbraid and wbraid."""
    assert "const CLICK_IDS = ['gclid', 'gbraid', 'wbraid'] as const" in _code(LOADER)


def test_referrer_from_our_own_site_must_pass_the_same_checks():
    body = _code(LOADER)[_code(LOADER).index("function referrerIsSafe"):]
    body = body[:body.index("\n}\n")]
    assert "return isAdPixelPath(ref.pathname) && queryIsSafe(ref.search)" in body


def test_leaving_public_pages_stops_the_tags_for_the_page_load():
    code = _code(LOADER)
    route = code[code.index("export function adPixelsOnRoute"):]
    route = route[:route.index("\n}\n")]
    assert route.index("if (stopped) return") < route.index("if (!started)")
    assert "if (!onPublicPage()) {\n      stopAdPixels()" in route
    stop = code[code.index("function stopAdPixels"):]
    stop = stop[:stop.index("\n}\n")]
    for step in ("stopped = true", "loaded.sendEvent = noop", "w.rdt = Object.assign(noop",
                 "w[`ga-disable-${GOOGLE_ADS_ID}`] = true", "w.dataLayer.push = () => 0"):
        assert step in stop, step
    gtag = code[code.index("function gtag("):]
    assert gtag.index("if (stopped) return") < gtag.index("w.dataLayer.push(arguments)")


def test_events_only_from_a_public_page_and_never_queued():
    code = _code(LOADER)
    assert ("return started && !stopped && isAdPixelPath(window.location.pathname) &&\n"
            "    queryIsSafe(window.location.search)") in code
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


def test_google_gets_trimmed_address_referrer_and_a_fixed_title():
    code = _code(LOADER)
    assert "const CLICK_IDS = ['gclid', 'gbraid', 'wbraid'] as const" in code
    assert "const PAGE_TITLE = 'AgentAvow'" in code
    assert ("return { page_location: pageLocation(), page_referrer: pageReferrer(), "
            "page_title: PAGE_TITLE }") in code
    assert "return ref.origin + ref.pathname" in code
    # config, page_view and conversion all carry them.
    assert code.count("...googlePage()") == 3


def test_every_google_call_sets_the_page_fields_globally_first():
    """gtag's config hit takes url/dl from location.href unless page_location is set with
    gtag('set') (checked against gtag.js in Chrome, 12-11). Each Google call runs inside
    withGooglePage, which sets the trimmed fields globally first. Hits still read the public
    page's own title (tiba), which the privacy policy discloses; the title is never swapped."""
    code = _code(LOADER)
    wrap = code[code.index("function withGooglePage("):]
    wrap = wrap[:wrap.index("\n}\n")]
    assert wrap.index("gtag('set', googlePage())") < wrap.index("send()")
    # The only gtag calls outside the wrapper: js, config, page_view, conversion, all
    # inside a withGooglePage callback, and config together with js in the first one.
    start = code[code.index("function startGoogle("):code.index("export function adPixelsOnRoute")]
    assert start.index("withGooglePage(() => {") < start.index("gtag('js', new Date())") \
        < start.index("gtag('config', GOOGLE_ADS_ID")
    assert "withGooglePage(() => gtag('event', 'page_view'" in code
    assert "withGooglePage(() => gtag('event', 'conversion'" in code
    sends = re.findall(r"gtag\('(js|config|event|set)'", code)
    assert sorted(sends) == ["config", "event", "event", "js", "set"], sends
    # No location rewriting: the address bar keeps the visitor's query string.
    assert "history.replaceState" not in code and "history.pushState" not in code
    # The page title is left alone.
    assert "document.title" not in code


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
    assert "else if (destination === 'add_claude') trackAdConversion('add_claude')" in cta
    assert "else if (destination === 'add_chatgpt') trackAdConversion('add_chatgpt')" in cta
    # Both "add the app" actions are the same step for a Reddit campaign.
    events = _code(LOADER)[_code(LOADER).index("const REDDIT_EVENTS"):]
    events = events[:events.index("}")]
    assert "add_claude: 'SignUp'" in events and "add_chatgpt: 'SignUp'" in events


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
                   "copying an install command", "clicking Add to Claude or Add to ChatGPT",
                   "the ad parameters Google adds to its own ad links",
                   "Reddit receives the page address with its campaign tags and ad click ids",
                   "Google receives it without the query string, except its own click ids",
                   "also receives the title of that public page",
                   "your email address, your account, what you type into a check or the answer",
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
