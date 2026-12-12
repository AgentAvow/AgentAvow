// Reddit Pixel and Google Ads tag: ad measurement and retargeting, on the public pages only.
//
// What they send: a page visit on each public page, and a conversion for the three actions
// the admin panel already counts (lib/analytics.ts):
//   - check_run:    a check box submitted (the check_submit event; never what was typed),
//   - install_copy: an install command copied (the copy_plugin_cmd CTA),
//   - add_chatgpt:  an Add to ChatGPT click (the add_chatgpt CTA).
// Each conversion carries a random event id (Reddit conversionId, Google transaction_id), so a
// server-side copy could be deduplicated later. Nothing else: no email, account or user id, no
// scan input or result, and no Advanced Matching or enhanced conversions. Reddit's pixel fetches
// a remote config that can switch on form scraping and click tracking; nginx leaves
// pixel-config.reddit.com out of connect-src, so the browser refuses that fetch.
//
// Where they run: only when all of these hold (adPixelsAllowed):
//   - the build has the IDs (VITE_REDDIT_PIXEL_ID, VITE_GOOGLE_ADS_ID); each loads on its own,
//   - a production build on agentavow.com,
//   - the browser sends neither Global Privacy Control nor Do Not Track,
//   - the page is one of AD_PIXEL_PATHS, both the document nginx served (its CSP is the one
//     that allows these hosts) and the route showing now. Those are the prerendered public
//     pages (prerender-entry.tsx). Admin, account, login, settings, check result pages and
//     everything else never load them, and nothing is sent after in-app navigation away,
//   - the visit didn't come from one of our non-public pages (referrerIsSafe).
//
// Nothing is queued: the vendor calls start once the script has loaded, and every event is
// sent at once from an allowed page, so a check that navigates to its result page can't
// carry that page's address along. Disclosed in the privacy policy, section 5.

export type AdAction = 'check_run' | 'install_copy' | 'add_chatgpt'

const env = import.meta.env as Record<string, string | undefined>

function idOrEmpty(value: string | undefined, shape: RegExp): string {
  const v = (value ?? '').trim()
  return shape.test(v) ? v : ''
}

const REDDIT_PIXEL_ID = idOrEmpty(env.VITE_REDDIT_PIXEL_ID, /^[A-Za-z0-9_]{4,64}$/)
const GOOGLE_ADS_ID = idOrEmpty(env.VITE_GOOGLE_ADS_ID, /^AW-\d{6,15}$/)
const LABEL = /^[A-Za-z0-9_-]{4,64}$/
const GOOGLE_LABELS: Record<AdAction, string> = {
  check_run: idOrEmpty(env.VITE_GOOGLE_ADS_LABEL_CHECK_RUN, LABEL),
  install_copy: idOrEmpty(env.VITE_GOOGLE_ADS_LABEL_INSTALL_COPY, LABEL),
  add_chatgpt: idOrEmpty(env.VITE_GOOGLE_ADS_LABEL_ADD_CHATGPT, LABEL),
}
/** Reddit standard events, so a campaign can optimize for them. */
const REDDIT_EVENTS: Record<AdAction, string> = {
  check_run: 'Search',
  install_copy: 'Lead',
  add_chatgpt: 'SignUp',
}

const REDDIT_SRC = 'https://www.redditstatic.com/ads/pixel.js'
const GOOGLE_SRC = 'https://www.googletagmanager.com/gtag/js'
const PIXEL_HOSTS = new Set(['agentavow.com'])

/** The public marketing and tool pages: the same list as the prerendered pages
 * (prerender-entry.tsx PAGES; tests/test_ad_pixels.py keeps them equal). */
export const AD_PIXEL_PATHS: ReadonlySet<string> = new Set([
  '/', '/faq', '/state-of-agent-security-2026', '/state-of-agent-security-q3-2026',
  '/research', '/how-it-works', '/check', '/browse', '/index', '/for-developers',
  '/certified', '/preflight', '/sandbox', '/claude-code', '/codex', '/chatgpt', '/get',
  '/teams', '/mcp-server-security',
])

type Rdt = ((...args: unknown[]) => void) & { sendEvent?: (...args: unknown[]) => void; callQueue: unknown[] }
type AdWindow = Window & { rdt?: Rdt; dataLayer?: unknown[] }

/** The Reddit pixel's global (the stub, then the loaded pixel). */
function rdt(): Rdt | undefined {
  return (window as AdWindow).rdt
}

let started = false
let redditReady = false
let googleReady = false
const sent = new Set<AdAction>()

export function isAdPixelPath(pathname: string): boolean {
  return AD_PIXEL_PATHS.has(pathname)
}

/** The path of the document the browser loaded, which is what its CSP was sent for. */
function documentPath(): string | null {
  try {
    const nav = performance.getEntriesByType('navigation')[0]
    return nav ? new URL(nav.name).pathname : null
  } catch {
    return null
  }
}

function optedOut(): boolean {
  const nav = navigator as Navigator & { globalPrivacyControl?: boolean }
  const win = window as Window & { doNotTrack?: string }
  return nav.globalPrivacyControl === true || nav.doNotTrack === '1' || win.doNotTrack === '1'
}

/**
 * Both tags read document.referrer, which holds the full address for a visit from our own
 * site. Coming from one of our other pages (a check result, which can name a private
 * repository, or a sign-in page), this page load sends nothing.
 */
function referrerIsSafe(): boolean {
  try {
    if (!document.referrer) return true
    const ref = new URL(document.referrer)
    return ref.origin !== window.location.origin || isAdPixelPath(ref.pathname)
  } catch {
    return false
  }
}

/** True when this page may load the ad tags at all. */
export function adPixelsAllowed(pathname: string): boolean {
  if (typeof window === 'undefined' || !import.meta.env.PROD) return false
  if (!REDDIT_PIXEL_ID && !GOOGLE_ADS_ID) return false
  if (!PIXEL_HOSTS.has(window.location.hostname) || optedOut()) return false
  const doc = documentPath()
  return doc !== null && isAdPixelPath(doc) && isAdPixelPath(pathname) && referrerIsSafe()
}

/** Sending is allowed right now: tags started and the page showing is a public one. */
function onPublicPage(): boolean {
  return started && isAdPixelPath(window.location.pathname)
}

/** Google's ad click ids, which its attribution needs. */
const CLICK_IDS = ['gclid', 'gbraid', 'wbraid'] as const

/** The address Google gets: the public page without its query string, except Google's
 * own click ids. */
function pageLocation(): string {
  const { origin, pathname, search } = window.location
  const params = new URLSearchParams(search)
  const kept = new URLSearchParams()
  for (const key of CLICK_IDS) {
    const value = params.get(key)
    if (value) kept.set(key, value)
  }
  const query = kept.toString()
  return origin + pathname + (query ? `?${query}` : '')
}

// eslint-disable-next-line @typescript-eslint/no-unused-vars
function gtag(..._args: unknown[]): void {
  // gtag.js reads Arguments objects, not arrays, so push `arguments` as Google's snippet does.
  const w = window as AdWindow
  w.dataLayer = w.dataLayer || []
  // eslint-disable-next-line prefer-rest-params
  w.dataLayer.push(arguments)
}

function eventId(): string {
  try {
    if (typeof crypto !== 'undefined' && crypto.randomUUID) return crypto.randomUUID()
  } catch {
    // Fall through
  }
  return Math.random().toString(36).slice(2) + Date.now().toString(36)
}

function addScript(src: string, onLoad: () => void): void {
  const script = document.createElement('script')
  script.async = true
  script.src = src
  script.addEventListener('load', onLoad)
  document.head.appendChild(script)
}

function redditPageVisit(): void {
  if (redditReady && onPublicPage()) rdt()?.('track', 'PageVisit')
}

function googlePageVisit(): void {
  if (googleReady && onPublicPage()) {
    gtag('event', 'page_view', { send_to: GOOGLE_ADS_ID, page_location: pageLocation() })
  }
}

function startReddit(): void {
  const w = window as AdWindow
  if (w.rdt) return
  const stub = function (...args: unknown[]) {
    // eslint-disable-next-line prefer-spread
    if (stub.sendEvent) stub.sendEvent.apply(stub, args)
    else stub.callQueue.push(args)
  } as Rdt
  stub.callQueue = []
  w.rdt = stub
  addScript(REDDIT_SRC, () => {
    redditReady = true
    if (!onPublicPage()) return
    // The pixel ID alone: no email, external id or other matching data.
    rdt()?.('init', REDDIT_PIXEL_ID)
    redditPageVisit()
  })
}

function startGoogle(): void {
  addScript(`${GOOGLE_SRC}?id=${encodeURIComponent(GOOGLE_ADS_ID)}`, () => {
    googleReady = true
    if (!onPublicPage()) return
    gtag('js', new Date())
    // Page views are sent by hand, with the address trimmed (pageLocation).
    gtag('config', GOOGLE_ADS_ID, {
      send_page_view: false,
      allow_enhanced_conversions: false,
      page_location: pageLocation(),
    })
    googlePageVisit()
  })
}

/** Call on every route change with the router's pathname. Loads the tags once on an allowed
 * page and sends a page visit for each public page after that. */
export function adPixelsOnRoute(pathname: string): void {
  try {
    if (!started) {
      if (!adPixelsAllowed(pathname)) return
      started = true
      if (REDDIT_PIXEL_ID) startReddit()
      if (GOOGLE_ADS_ID) startGoogle()
      return // the first page visit goes out when each script has loaded
    }
    redditPageVisit()
    googlePageVisit()
  } catch {
    // An ad tag must never break the page.
  }
}

/** One of the three counted actions. Sent once per action per page load, only from a public
 * page, with no parameters beyond a random event id. */
export function trackAdConversion(action: AdAction): void {
  try {
    if (!onPublicPage() || sent.has(action)) return
    const id = eventId()
    let any = false
    const reddit = rdt()
    if (redditReady && reddit) {
      reddit('track', REDDIT_EVENTS[action], { conversionId: id })
      any = true
    }
    if (googleReady && GOOGLE_LABELS[action]) {
      gtag('event', 'conversion', {
        send_to: `${GOOGLE_ADS_ID}/${GOOGLE_LABELS[action]}`,
        transaction_id: id,
        page_location: pageLocation(),
      })
      any = true
    }
    if (any) sent.add(action)
  } catch {
    // Silently ignore
  }
}
