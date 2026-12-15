/**
 * The last address signed in with on this device, so the sign-in page can offer
 * "Continue as k•••@example.com". Written to localStorage only after a successful
 * sign-in (link, code, GitHub or Google) or email change, shown masked, never sent
 * anywhere except as the address of a sign-in link the person asks for.
 * It stays across sign-out on purpose; "Forget this address" on the sign-in page removes
 * it, and so do deactivating and deleting the account.
 *
 * The sign-in method used last (GitHub, Google or email) is kept the same way, so the
 * sign-in page can mark that button "Last used". It is never sent anywhere, and
 * forgetEmail() clears it too.
 */
const KEY = 'agentavow-last-sign-in-email'
const METHOD_KEY = 'agentavow-last-sign-in-method'
/** GitHub and Google leave the site: the button clicked is kept in this tab until the
 * callback page sees the sign-in succeed. */
const PENDING_METHOD_KEY = 'agentavow-pending-sign-in-method'

export type SignInMethod = 'github' | 'google' | 'email'

function isMethod(v: string | null): v is SignInMethod {
  return v === 'github' || v === 'google' || v === 'email'
}

export function rememberEmail(email: string | null | undefined): void {
  if (!email) return
  try { localStorage.setItem(KEY, email.trim().toLowerCase()) } catch { /* storage off: nothing remembered */ }
}

export function rememberedEmail(): string {
  try { return localStorage.getItem(KEY) || '' } catch { return '' }
}

/** Call only after a sign-in with `method` succeeded. */
export function rememberSignInMethod(method: SignInMethod): void {
  try { localStorage.setItem(METHOD_KEY, method) } catch { /* storage off: nothing remembered */ }
}

export function rememberedSignInMethod(): SignInMethod | '' {
  try {
    const v = localStorage.getItem(METHOD_KEY)
    return isMethod(v) ? v : ''
  } catch { return '' }
}

/** The sign-in page, as it sends the person to GitHub or Google. */
export function savePendingSignInMethod(method: 'github' | 'google'): void {
  try { sessionStorage.setItem(PENDING_METHOD_KEY, method) } catch { /* storage off: not marked */ }
}

/** The callback page: read once and removed, whether or not the sign-in worked. */
export function takePendingSignInMethod(): SignInMethod | '' {
  try {
    const v = sessionStorage.getItem(PENDING_METHOD_KEY)
    sessionStorage.removeItem(PENDING_METHOD_KEY)
    return isMethod(v) ? v : ''
  } catch { return '' }
}

/** Forgets the address and the method used last. */
export function forgetEmail(): void {
  try {
    localStorage.removeItem(KEY)
    localStorage.removeItem(METHOD_KEY)
  } catch { /* nothing to forget */ }
}
