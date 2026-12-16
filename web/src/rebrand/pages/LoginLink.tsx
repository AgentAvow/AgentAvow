import { useEffect, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { rp } from '../basePath'
import { useAuth } from '../../hooks/useAuth'
import { trackEvent } from '../../lib/analytics'
import api from '../../lib/api'
import SEOHead from '../../components/SEOHead'
import { safeReturnTo } from '../lib/returnTo'
import { rememberEmail, rememberSignInMethod } from '../lib/rememberedEmail'
import { clearReauthHint, notTheAccountLine, reauthHint } from '../lib/reauth'

/**
 * Where an emailed sign-in link lands (/login/link#token=…; the fragment never reaches
 * a server). Opening the link changes nothing: mail security scanners open links on
 * their own, so signing in takes a press of the button, which POSTs the token. The page
 * first shows which address the link is for (masked), so nobody is signed in to an
 * account that isn't theirs without noticing. The token is read once and taken out of
 * the address bar right away.
 */
function readToken(): string {
  if (typeof window === 'undefined') return ''
  const url = new URL(window.location.href)
  return new URLSearchParams(url.hash.replace(/^#/, '')).get('token')
    || url.searchParams.get('token') || ''
}

function dropTokenFromAddressBar() {
  const url = new URL(window.location.href)
  if (!url.hash && !url.searchParams.has('token')) return
  url.searchParams.delete('token')
  window.history.replaceState(window.history.state, '', url.pathname + url.search)
}

export default function RebrandLoginLink() {
  const { loginWithToken } = useAuth()
  const navigate = useNavigate()
  const [token] = useState(readToken)
  useEffect(dropTokenFromAddressBar, [])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(token ? '' : 'This link is incomplete.')
  const [maskedEmail, setMaskedEmail] = useState('')
  // A re-auth link for an address with no account (409): offer a normal link instead.
  const [notTheAccount, setNotTheAccount] = useState(false)
  const [plainSent, setPlainSent] = useState(false)
  const [plainBusy, setPlainBusy] = useState(false)

  useEffect(() => {
    if (!token) return
    let live = true
    api.post('/auth/email-link/preview', { token })
      .then(({ data }) => { if (live) setMaskedEmail(data.email) })
      .catch(() => { if (live) setError('This link has expired or was already used.') })
    return () => { live = false }
  }, [token])

  const signIn = async () => {
    setBusy(true)
    setError('')
    try {
      const { data } = await api.post('/auth/email-link/verify', { token })
      const me = await loginWithToken(data.access_token, data.refresh_token)
      rememberEmail(me?.email)
      if (me) rememberSignInMethod('email')
      clearReauthHint()
      trackEvent(data.new_account ? 'register_complete' : 'email_link_signin', '/rebrand/login/link')
      navigate(safeReturnTo(data.next) ?? rp('/rebrand/tools'), { replace: true })
    } catch (err: unknown) {
      const status = (err as { response?: { status?: number } })?.response?.status
      setNotTheAccount(status === 409)
      setError(status === 403
        ? 'This account is turned off. Contact us if you think that is a mistake.'
        : status === 409
          // A re-auth link for an address with no account: none was created.
          ? notTheAccountLine(reauthHint())
          : 'This link has expired or was already used.')
      setBusy(false)
    }
  }

  const sendPlainLink = async () => {
    setPlainBusy(true)
    try {
      await api.post('/auth/email-link/plain', { token })
      setPlainSent(true)
    } catch {
      setError('This link has expired. Ask for a new one.')
      setNotTheAccount(false)
    } finally {
      setPlainBusy(false)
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
            {notTheAccount && (plainSent
              ? <p className="text-[14px] text-text-muted" role="status">Check {maskedEmail || 'your email'} for a normal sign-in link. It creates a new account for that address.</p>
              : <button type="button" onClick={sendPlainLink} disabled={plainBusy} className="text-primary-light hover:text-primary text-[14px] font-semibold disabled:opacity-60">
                  {plainBusy ? 'Sending…' : 'Send me a normal sign-in link instead'}
                </button>)}
            <Link to={rp('/rebrand/login')} className="text-primary-light hover:text-primary text-[14px] font-semibold">
              Send a new link
            </Link>
          </>
        ) : (
          <>
            <p className="text-[14px] text-text-muted">
              {maskedEmail
                ? <>This link signs in as <b className="text-text">{maskedEmail}</b>. If that isn&apos;t your address, close this page.</>
                : 'Checking the link…'}
            </p>
            <button
              type="button" onClick={signIn} disabled={busy || !maskedEmail}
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
