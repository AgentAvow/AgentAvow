/**
 * The new address asked for when the API wanted a fresh sign-in (Settings, Change
 * email). Kept in this tab while the person signs in again, so Settings sends the
 * request itself on the way back instead of dropping it.
 *
 * Bound to the account that asked (its id) and kept for PENDING_TTL_MS only: someone else signing in on this tab, or coming back
 * much later, never sends it. Read once: reading removes it. No imports, so the rules
 * can be tested on their own (tests/test_pending_email_change.py).
 */
const KEY = 'agentavow-email-change-retry'

/** As long as a sign-in counts as recent for this (sensitive_action_reauth_minutes). */
export const PENDING_TTL_MS = 15 * 60_000

interface Pending { to: string; acct: string; at: number }

export function encodePending(to: string, accountId: string, now: number): string {
  return JSON.stringify({ to, acct: accountId, at: now } satisfies Pending)
}

/** The address to send, or '' when the record is missing, damaged, for another
 * account or too old. */
export function decodePending(raw: string | null, accountId: string, now: number): string {
  if (!raw || !accountId) return ''
  let p: Partial<Pending>
  try { p = JSON.parse(raw) } catch { return '' }
  if (!p || typeof p.to !== 'string' || !p.to || typeof p.acct !== 'string'
      || typeof p.at !== 'number') return ''
  if (p.acct !== accountId) return ''
  if (now - p.at > PENDING_TTL_MS || p.at > now + 60_000) return ''
  return p.to
}

export function savePendingEmailChange(to: string, accountId: string): void {
  try { sessionStorage.setItem(KEY, encodePending(to, accountId, Date.now())) } catch { /* storage off: they type it again */ }
}

/** The address waiting to be sent for this account, read once (removed either way). */
export function takePendingEmailChange(accountId: string): string {
  try {
    const raw = sessionStorage.getItem(KEY)
    sessionStorage.removeItem(KEY)
    return decodePending(raw, accountId, Date.now())
  } catch { return '' }
}
