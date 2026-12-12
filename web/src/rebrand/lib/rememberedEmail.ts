/**
 * The last address used to sign in with an emailed link on this device, so the sign-in
 * page can offer "Continue as k•••@example.com". Kept in localStorage only after a
 * successful sign-in, shown masked, never sent anywhere except as the address of the
 * next sign-in link the person asks for. Removed when the account is deleted.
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
