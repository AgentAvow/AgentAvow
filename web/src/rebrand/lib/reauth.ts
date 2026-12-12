import { loginHref } from './returnTo'

/**
 * Signing in again to confirm a sensitive change (Settings, Change email: the API
 * answers 403 + X-Reauth-Required when the sign-in is too old). The login page is
 * opened with `reauth=1`, says which account to sign in as (masked), prefills it when
 * the session still knows it, and refuses another address, so nobody ends up in a
 * second, empty account by mistake. The API also never creates an account from a
 * re-auth link (src/api/email_link_router.py).
 */
const KEY = 'agentavow-reauth-as'

/** "k•••@example.com", as the API masks it (mask_email in email_link_router.py). */
export function maskEmail(email: string): string {
  const at = email.indexOf('@')
  const local = at < 0 ? email : email.slice(0, at)
  const domain = at < 0 ? '' : email.slice(at + 1)
  return (local.slice(0, 1) || '•') + '•••@' + domain
}

export function sameAddress(a: string, b: string): boolean {
  return a.trim().toLowerCase() === b.trim().toLowerCase()
}

/** The plain line shown before the trip to sign-in and on the sign-in page. */
export function reauthLine(masked: string): string {
  return masked
    ? `To change your email, sign in again as ${masked} to confirm it's you.`
    : "To change your email, sign in again with your current address to confirm it's you."
}

export function notTheAccountLine(masked: string): string {
  return masked
    ? `That's not the account you were changing. Sign in as ${masked}.`
    : "That's not the account you were changing. Sign in with your current address."
}

/** The login link for a re-auth: back to `returnTo` afterwards, in re-auth mode. */
export function reauthLoginHref(returnTo: string): string {
  const href = loginHref(returnTo)
  return href + (href.includes('?') ? '&' : '?') + 'reauth=1'
}

/** Keep the masked address for the sign-in page (this tab only; never the full one). */
export function saveReauthHint(masked: string): void {
  try { sessionStorage.setItem(KEY, masked) } catch { /* storage off: the page says "your current address" */ }
}

export function reauthHint(): string {
  try { return sessionStorage.getItem(KEY) || '' } catch { return '' }
}

export function clearReauthHint(): void {
  try { sessionStorage.removeItem(KEY) } catch { /* nothing to clear */ }
}

/**
 * The new address asked for when the API wanted a fresh sign-in. Kept in this tab while
 * the person signs in again, so Settings sends the request itself on the way back
 * instead of dropping it (which looked like "nothing happened").
 */
const PENDING = 'agentavow-email-change-retry'

export function savePendingEmailChange(to: string): void {
  try { sessionStorage.setItem(PENDING, to) } catch { /* storage off: they type it again */ }
}

/** The address waiting to be sent, read once (removed as it is read). */
export function takePendingEmailChange(): string {
  try {
    const to = sessionStorage.getItem(PENDING) || ''
    sessionStorage.removeItem(PENDING)
    return to
  } catch { return '' }
}
