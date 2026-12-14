/**
 * The pending email-change link, kept across a trip through sign-in. The confirm page
 * reads the token from the URL fragment once; when the person has to sign in first, it
 * goes to sessionStorage (this tab only, gone when the tab closes), never into a query
 * string, so no server or analytics ever sees it.
 */
const KEY = 'agentavow-email-change-token'

export function savePendingChange(token: string): void {
  try { sessionStorage.setItem(KEY, token) } catch { /* storage off: they reopen the link */ }
}

export function pendingChange(): string {
  try { return sessionStorage.getItem(KEY) || '' } catch { return '' }
}

export function clearPendingChange(): void {
  try { sessionStorage.removeItem(KEY) } catch { /* nothing to clear */ }
}

/** The token in the URL fragment (#token=…), or ''. */
export function fragmentToken(): string {
  if (typeof window === 'undefined') return ''
  return new URLSearchParams(window.location.hash.replace(/^#/, '')).get('token') || ''
}

/** Take the fragment out of the address bar. */
export function dropFragment(): void {
  const url = new URL(window.location.href)
  if (!url.hash) return
  window.history.replaceState(window.history.state, '', url.pathname + url.search)
}
