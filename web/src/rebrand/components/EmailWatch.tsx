import { useId, useState } from 'react'
import { Link, useLocation } from 'react-router-dom'
import api from '../../lib/api'
import { BTN_CLASS } from './PageBits'
import { rp } from '../basePath'
import { loginHref } from '../lib/returnTo'

/**
 * "Get told if this changes or turns bad": watch a tool by email, no password
 * (POST /api/v1/public/watch-email, src/api/watch_email_router.py). Double opt-in: we
 * email a confirm link, and nothing is stored until it's clicked. The click creates the
 * free account for that address (or signs into it) and watches the tool from there.
 * Accounts get the monthly digest unless they turn it off, which the form says plainly.
 * The tool is named as POST /watches names it (surface, owner, repo).
 */
export function EmailWatch({ surface, owner, repo }: { surface: string; owner: string; repo: string }) {
  const inputId = useId()
  const [email, setEmail] = useState('')
  const [state, setState] = useState<'idle' | 'sending' | 'sent' | 'error'>('idle')
  const [error, setError] = useState('')

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (state === 'sending') return
    setState('sending')
    setError('')
    try {
      await api.post('/public/watch-email', { email: email.trim(), surface, owner, repo })
      setState('sent')
    } catch (err) {
      const status = (err as { response?: { status?: number } })?.response?.status
      setError(status === 422 ? 'That email address doesn\'t look right.'
        : status === 429 ? 'Too many requests for now. Try again later.'
          : status === 400 ? 'This tool can\'t be watched by email yet.'
            : 'We couldn\'t send the email just now. Try again in a minute.')
      setState('error')
    }
  }

  if (state === 'sent') {
    return (
      <p role="status" className="rounded-xl border border-success/40 bg-success/[0.08] px-4 py-3 text-[14.5px] leading-relaxed text-text">
        <b className="text-success">Check your inbox.</b> Click the link in the email to start watching. Nothing is saved until you do. The link works for 48 hours.
      </p>
    )
  }
  return (
    <form onSubmit={submit} className="grid gap-3">
      <p className="text-[15px] font-semibold text-text">Get told if this changes or turns bad</p>
      <label htmlFor={inputId} className="sr-only">Your email</label>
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
        className="w-full rounded-xl border border-border bg-background px-4 py-[11px] text-[15.5px] text-text placeholder:text-text-muted outline-none focus:border-primary-light"
      />
      <button type="submit" disabled={state === 'sending'} className={`${BTN_CLASS} w-full disabled:opacity-70`}>
        {state === 'sending' ? 'Sending…' : 'Email me if it changes'}
      </button>
      {error && <p role="alert" className="text-[13px] text-warning">{error}</p>}
      <p className="text-[12.5px] leading-snug text-text-muted">No password. Confirming creates your free account, so you can manage your watches anywhere. You&apos;ll also get a monthly email about unsafe tools; turn it off anytime. Every email has an unsubscribe link.</p>
    </form>
  )
}

/** The line a confirm or unsubscribe link lands on (?watch=confirmed | added | stopped). */
export function EmailWatchNotice() {
  const { search } = useLocation()
  const watch = new URLSearchParams(search).get('watch')
  if (watch === 'confirmed') {
    return (
      <p role="status" className="mb-6 rounded-xl border border-success/40 bg-success/[0.08] px-4 py-3 text-[14.5px] text-text">
        <b className="text-success">You&apos;re watching this tool.</b> We&apos;ll email you if it changes or its answer gets worse.
      </p>
    )
  }
  if (watch === 'added') {
    return (
      <p role="status" className="mb-6 rounded-xl border border-success/40 bg-success/[0.08] px-4 py-3 text-[14.5px] text-text">
        <b className="text-success">Added to your AgentAvow account.</b> We&apos;ll email you if it changes.{' '}
        <Link to={loginHref(rp('/rebrand/account'))} className="text-primary-light hover:text-primary font-semibold">Sign in to manage it →</Link>
      </p>
    )
  }
  if (watch === 'stopped') {
    return (
      <p role="status" className="mb-6 rounded-xl border border-border bg-surface px-4 py-3 text-[14.5px] text-text">
        <b>Unsubscribed.</b> You won&apos;t get more emails about this tool.
      </p>
    )
  }
  return null
}
