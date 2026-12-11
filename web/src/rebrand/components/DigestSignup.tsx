import { useId, useState } from 'react'
import api from '../../lib/api'

/**
 * The footer's "Monthly email: the Trust Index" box (POST
 * /api/v1/digest/subscribe, src/api/digest_router.py). Email only, not an account.
 * Double opt-in: we email a confirm link, and nothing is stored until it's clicked.
 * Shown only to signed-out visitors (`showDigestSignup` in lib/digestSignup.ts):
 * accounts already get the monthly email unless they turn it off in Settings.
 *
 * The answer is the same for every address, so the box always says the same thing
 * after a send. `website` is a honeypot: hidden from people, filled by bots.
 */
export function DigestSignup({ className = '' }: { className?: string }) {
  const inputId = useId()
  const [email, setEmail] = useState('')
  const [website, setWebsite] = useState('')
  const [state, setState] = useState<'idle' | 'sending' | 'sent' | 'error'>('idle')
  const [error, setError] = useState('')

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (state === 'sending') return
    setState('sending')
    setError('')
    try {
      await api.post('/digest/subscribe', { email: email.trim(), website })
      setState('sent')
    } catch (err) {
      const status = (err as { response?: { status?: number } })?.response?.status
      setError(status === 422 ? 'That email address doesn\'t look right.'
        : status === 429 ? 'Too many requests for now. Try again later.'
          : 'We couldn\'t send the email just now. Try again in a minute.')
      setState('error')
    }
  }

  if (state === 'sent') {
    return (
      <p role="status" className={`text-[13px] leading-snug text-text-muted ${className}`}>
        <b className="text-success">Check your inbox.</b> Click the link in the email to confirm. Nothing is saved until you do.
      </p>
    )
  }
  return (
    <form onSubmit={submit} className={`grid gap-2 max-w-[340px] ${className}`}>
      <label htmlFor={inputId} className="text-[13px] font-semibold text-text">Monthly email: the Trust Index, with new unsafe tools, the most relied upon and newly Certified</label>
      <div className="flex gap-2">
        <input
          id={inputId}
          type="email"
          inputMode="email"
          autoComplete="email"
          required
          maxLength={254}
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          placeholder="you@example.com"
          className="flex-1 min-w-0 rounded-lg border border-border bg-background px-3 py-2 text-[14px] text-text placeholder:text-text-muted outline-none focus:border-primary-light"
        />
        <button
          type="submit"
          disabled={state === 'sending'}
          className="shrink-0 rounded-lg bg-primary/90 hover:bg-primary px-3.5 py-2 text-[13.5px] font-semibold text-white disabled:opacity-70"
        >
          {state === 'sending' ? 'Sending…' : 'Sign up'}
        </button>
      </div>
      {/* Honeypot: off-screen and out of the tab order; people never see it. */}
      <div aria-hidden="true" className="absolute -left-[10000px] w-px h-px overflow-hidden">
        <label>Website<input type="text" tabIndex={-1} autoComplete="off" value={website} onChange={(e) => setWebsite(e.target.value)} /></label>
      </div>
      {error && <p role="alert" className="text-[12.5px] text-warning">{error}</p>}
      <p className="text-[12px] leading-snug text-text-muted">Email only, no account. Turn it off any time from any email.</p>
    </form>
  )
}
