/**
 * The last address signed in with on this device, so the sign-in page can offer
 * "Continue as k•••@example.com". Written to localStorage only after a successful
 * sign-in (link or code) or email change, shown masked, never sent anywhere except as
 * the address of a sign-in link the person asks for. It stays across sign-out on
 * purpose; "Forget this address" on the sign-in page removes it, and so do deactivating
 * and deleting the account.
 */
const KEY = 'agentavow-last-sign-in-email'

export function rememberEmail(email: string | null | undefined): void {
  if (!email) return
  try { localStorage.setItem(KEY, email.trim().toLowerCase()) } catch { /* storage off: nothing remembered */ }
}

export function rememberedEmail(): string {
  try { return localStorage.getItem(KEY) || '' } catch { return '' }
}

export function forgetEmail(): void {
  try { localStorage.removeItem(KEY) } catch { /* nothing to forget */ }
}
