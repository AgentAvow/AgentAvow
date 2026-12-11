import { useEffect, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { rp } from '../basePath'
import { useAuth } from '../../hooks/useAuth'
import { trackEvent } from '../../lib/analytics'
import api from '../../lib/api'
import SEOHead from '../../components/SEOHead'
import { safeReturnTo } from '../lib/returnTo'

/**
 * Where an emailed sign-in link lands (/login/link?token=…). Opening the link changes
 * nothing: mail security scanners open links on their own, so signing in takes a press
 * of the button, which POSTs the token. The token is read once and taken out of the
 * address bar right away, so it never sits in history or a Referer.
 */
function readToken(): string {
  if (typeof window === 'undefined') return ''
  return new URL(window.location.href).searchParams.get('token') || ''
}

function dropTokenFromAddressBar() {
  const url = new URL(window.location.href)
  if (!url.searchParams.has('token')) return
  url.searchParams.delete('token')
  window.history.replaceState(window.history.state, '', url.pathname + url.search + url.hash)
}

export default function RebrandLoginLink() {
  const { loginWithToken } = useAuth()
  const navigate = useNavigate()
  const [token] = useState(readToken)
  useEffect(dropTokenFromAddressBar, [])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(token ? '' : 'This link is incomplete.')

  const signIn = async () => {
    setBusy(true)
    setError('')
    try {
      const { data } = await api.post('/auth/email-link/verify', { token })
      await loginWithToken(data.access_token, data.refresh_token)
      trackEvent(data.new_account ? 'register_complete' : 'email_link_signin', '/rebrand/login/link')
      navigate(safeReturnTo(data.next) ?? rp('/rebrand/tools'), { replace: true })
    } catch (err: unknown) {
      const status = (err as { response?: { status?: number } })?.response?.status
      setError(status === 403
        ? 'This account is turned off. Contact us if you think that is a mistake.'
        : 'This link has expired or was already used.')
      setBusy(false)
    }
  }

  return (
    <div className="max-w-[420px] mx-auto px-6 py-20">
      <SEOHead title="Sign in" description="Sign in to AgentAvow." path="/login/link" noindex />
      <div className="glass rounded-2xl p-7 flex flex-col gap-4 text-center">
        <h1 className="text-2xl font-extrabold tracking-tight">
          Sign in to <span className="gradient-text">AgentAvow</span>
        </h1>
        {error ? (
          <>
            <p className="text-[14px] text-danger" role="alert">{error}</p>
            <Link to={rp('/rebrand/login')} className="text-primary-light hover:text-primary text-[14px] font-semibold">
              Send a new link
            </Link>
          </>
        ) : (
          <>
            <p className="text-[14px] text-text-muted">
              Press the button to finish. You'll stay signed in on this browser for 30 days.
            </p>
            <button
              type="button" onClick={signIn} disabled={busy}
              className="font-semibold px-5 py-2.5 rounded-xl text-white bg-gradient-to-r from-primary to-primary-dark shadow-lg shadow-primary/25 hover:shadow-primary/40 transition-shadow disabled:opacity-60"
            >
              {busy ? 'Signing in…' : 'Sign in'}
            </button>
          </>
        )}
      </div>
    </div>
  )
}
