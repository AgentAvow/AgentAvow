import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './fonts.css'
import './index.css'
import App from './App'
import { startCloudflareAnalytics } from './lib/cloudflareBeacon'

// index.html carries a static description/canonical/OG set for clients that don't run
// JS (crawlers, link unfurlers). Pages declare their own through <Helmet>, which under
// React 19 adds tags without removing these, so every page carried the home page's
// canonical first. Once the app runs, drop the static set.
document.querySelectorAll('[data-static-seo]').forEach((el) => el.remove())

// A deploy replaces the hashed page chunks, so a tab opened before it fails to load the
// next page it lazy-loads (the old chunk is gone). Vite reports that as
// 'vite:preloadError': reload to pick up the new build, at most once a minute so a
// chunk that is really missing can never cause a reload loop.
window.addEventListener('vite:preloadError', (event) => {
  try {
    const last = Number(sessionStorage.getItem('ag_chunk_reload_at') || 0)
    if (Date.now() - last < 60_000) return
    sessionStorage.setItem('ag_chunk_reload_at', String(Date.now()))
  } catch {
    return
  }
  event.preventDefault()
  window.location.reload()
})

// Before the router starts: it watches every address change for a check page.
startCloudflareAnalytics()

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
)
