// Runs before first paint (a plain, blocking script in <head>; our CSP allows 'self'
// scripts but not inline ones). On the homepage, a visitor from the X wallet-key ads
// (utm_content x3... / x5..., see web/src/rebrand/lib/adLanding.ts isWalletKeyAd)
// would otherwise see the prerendered usual hero, then the ad hero once the app loads.
// This marks <html data-ad-hero="wallet"> so CSS hides the usual hero until the app
// replaces it. If the app hasn't loaded after 2.5 s, the mark comes off and the usual
// hero shows. The prerendered HTML itself stays the usual homepage.
//
// The landing pages (/claude-code, /chatgpt, /codex) prerender the Do not connect
// example; an ad link with ?lead=safe opens on the Safe to connect one
// (web/src/rebrand/components/LandingTop.tsx leadFromSearch). Then <html data-lead="safe">
// hides the prerendered lead the same way until the app swaps it in.
(function () {
  try {
    var path = location.pathname.replace(/\/+$/, '')
    if (/^(?:\/rebrand)?\/(?:claude-code|chatgpt|codex)$/.test(path)) {
      if (new URLSearchParams(location.search).get('lead') !== 'safe') return
      var html = document.documentElement
      html.setAttribute('data-lead', 'safe')
      setTimeout(function () { html.removeAttribute('data-lead') }, 2500)
      return
    }
    if (path !== '' && path !== '/rebrand') return
    // The page URL only, never the tags stored for this tab: after one ad visit, the
    // logo and a plain link must lead to the usual homepage.
    var content = new URLSearchParams(location.search).get('utm_content')
    if (!/^x[35](?:-|$)/i.test(content || '')) return
    var root = document.documentElement
    root.setAttribute('data-ad-hero', 'wallet')
    setTimeout(function () { root.removeAttribute('data-ad-hero') }, 2500)
  } catch (e) {
    // Leave the page as it is
  }
})()
