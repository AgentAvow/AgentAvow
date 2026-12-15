import { useEffect, useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { rp } from '../basePath'
import { useAuth } from '../../hooks/useAuth'
import { trackEvent } from '../../lib/analytics'
import SEOHead from '../../components/SEOHead'
import { safeReturnTo, saveOAuthReturn } from '../lib/returnTo'
import {
  forgetEmail, rememberEmail, rememberedEmail, rememberedSignInMethod, rememberSignInMethod,
  savePendingSignInMethod,
} from '../lib/rememberedEmail'
import { clearReauthHint, maskEmail, notTheAccountLine, reauthHint, reauthLine, sameAddress } from '../lib/reauth'
import api from '../../lib/api'

/** The "Last used" tag, part of the button's text: read as "Continue with GitHub, last used". */
function LastUsed() {
  return (
    <span className="ml-2 inline-block align-middle rounded-full border border-current px-2 py-0.5 text-[11px] font-medium leading-none opacity-75">
      <span className="sr-only">, </span>Last used
    </span>
  )
}

/**
 * Sign in: three ways into one account (matched by verified email): GitHub, Google,
 * or "Email me a link" (no password; the first link creates the account). There are
 * no passwords: the emailed link replaces both sign-up and "Forgot password?".
 * The email also carries a 6-digit code: when it opens on another device, typing the
 * code here signs this browser in (it works only with the request id this page got).
 */
export default function RebrandLogin() {
  // Pages that need an account send ?returnTo=<where you were>; go back there after sign-in.
  const [params] = useSearchParams()
  const returnTo = safeReturnTo(params.get('returnTo'))
  const { user, loginWithToken } = useAuth()
  // Signing in again to confirm a change (?reauth=1, from Settings): say which account,
  // prefill it while the session still knows it, and refuse another address.
  const reauth = params.get('reauth') === '1'
  const reauthEmail = reauth ? user?.email ?? '' : ''
  const reauthAs = reauth ? (reauthEmail ? maskEmail(reauthEmail) : reauthHint()) : ''
  // "Email me a link" (null until typed in: a re-auth shows the current address)
  const [typedEmail, setLinkEmail] = useState<string | null>(null)
  const linkEmail = typedEmail ?? reauthEmail
  // The address last signed in with on this device: offered as "Continue as k•••@…".
  const [remembered, setRemembered] = useState(rememberedEmail)
  // The way in used last on this device (GitHub, Google or email): marked "Last used".
  const [lastMethod, setLastMethod] = useState(rememberedSignInMethod)
  const [useOther, setUseOther] = useState(false)
  const offerRemembered = !reauth && !!remembered && !useOther
  const [linkSentTo, setLinkSentTo] = useState('')
  const [linkError, setLinkError] = useState('')
  const [linkBusy, setLinkBusy] = useState(false)
  const [resendIn, setResendIn] = useState(0)
  // The 6-digit code, bound to the request this page made.
  const [requestId, setRequestId] = useState('')
  const [sends, setSends] = useState(0)
  const [code, setCode] = useState('')
  const [codeError, setCodeError] = useState('')
  const [codeBusy, setCodeBusy] = useState(false)
  const navigate = useNavigate()

  useEffect(() => {
    if (resendIn <= 0) return
    const t = setTimeout(() => setResendIn((s) => s - 1), 1000)
    return () => clearTimeout(t)
  }, [resendIn])

  const sendLink = async (e?: React.FormEvent, to?: string) => {
    e?.preventDefault()
    const addr = (to ?? linkEmail).trim()
    if (!addr) return
    if (reauthEmail && !sameAddress(addr, reauthEmail)) {
      setLinkError(notTheAccountLine(reauthAs))
      return
    }
    setLinkError('')
    setLinkBusy(true)
    try {
      const { data } = await api.post('/auth/email-link', { email: addr, next: returnTo ?? undefined, reauth: reauth || undefined })
      trackEvent('email_link_sent', '/rebrand/login')
      setLinkSentTo(addr)
      setRequestId(data?.request_id ?? '')
      setSends((n) => n + 1)
      setCode('')
      setCodeError('')
      setResendIn(60)
    } catch (err: unknown) {
      const status = (err as { response?: { status?: number } })?.response?.status
      setLinkError(status === 429
        ? 'Too many links asked for. Try again later.'
        : status === 422
          ? "That doesn't look like an email address."
          : "We couldn't send the email just now. Try again in a minute.")
    } finally {
      setLinkBusy(false)
    }
  }

  const signInWithCode = async (e: React.FormEvent) => {
    e.preventDefault()
    if (code.length !== 6 || !requestId) return
    setCodeError('')
    setCodeBusy(true)
    try {
      const { data } = await api.post('/auth/email-link/code', { request_id: requestId, code })
      const me = await loginWithToken(data.access_token, data.refresh_token)
      rememberEmail(me?.email)
      if (me) rememberSignInMethod('email')
      clearReauthHint()
      trackEvent(data.new_account ? 'register_complete' : 'email_code_signin', '/rebrand/login')
      navigate(safeReturnTo(data.next) ?? rp('/rebrand/tools'), { replace: true })
    } catch (err: unknown) {
      const status = (err as { response?: { status?: number } })?.response?.status
      setCodeError(status === 429
        ? 'Too many tries. Try again later.'
        : status === 403
          ? 'This account is turned off. Contact us if you think that is a mistake.'
          : status === 409
            ? notTheAccountLine(reauthAs)
            : 'That code is wrong, expired or already used. Check it, or send a new email.')
      setCodeBusy(false)
    }
  }

  return (
    <div className="max-w-[420px] mx-auto px-6 py-20">
      <SEOHead
        title="Sign in"
        description="Sign in to AgentAvow to watch tools and get change alerts. Checking a tool's trust score is always free and anonymous."
        path="/login"
        noindex
      />
      <div className="text-center">
        <h1 className="text-2xl md:text-3xl font-extrabold tracking-tight">
          Sign in to <span className="gradient-text">AgentAvow</span>
        </h1>
        {reauth
          ? <p className="mt-3 text-[14px] rounded-xl bg-primary/10 border border-primary/30 px-3.5 py-2.5" role="status">{reauthLine(reauthAs)}</p>
          : <p className="mt-2 text-text-muted text-[14px]">To watch tools and get change alerts. Checking is always free and anonymous.</p>}
      </div>

      <div className="flex flex-col gap-2.5 mt-7">
        <a href="/api/v1/auth/github" onClick={() => { saveOAuthReturn(returnTo); savePendingSignInMethod('github') }} className="flex items-center justify-center gap-2.5 border border-border rounded-xl py-2.5 text-[14px] font-medium text-text hover:bg-surface transition-colors">
          <svg viewBox="0 0 24 24" width="18" height="18" fill="currentColor" aria-hidden="true">
            <path d="M12 .5A11.5 11.5 0 0 0 .5 12a11.5 11.5 0 0 0 7.86 10.92c.58.1.79-.25.79-.56v-2c-3.2.7-3.88-1.37-3.88-1.37-.53-1.34-1.3-1.7-1.3-1.7-1.06-.72.08-.71.08-.71 1.17.08 1.79 1.2 1.79 1.2 1.04 1.79 2.73 1.27 3.4.97.1-.76.41-1.27.74-1.56-2.55-.29-5.23-1.28-5.23-5.7 0-1.26.45-2.29 1.19-3.1-.12-.29-.52-1.46.11-3.05 0 0 .97-.31 3.18 1.18a11 11 0 0 1 5.8 0c2.2-1.49 3.17-1.18 3.17-1.18.63 1.59.23 2.76.11 3.05.74.81 1.19 1.84 1.19 3.1 0 4.43-2.69 5.41-5.25 5.69.42.37.8 1.1.8 2.22v3.29c0 .31.21.67.8.56A11.5 11.5 0 0 0 23.5 12 11.5 11.5 0 0 0 12 .5z"/>
          </svg>
          Continue with GitHub
          {lastMethod === 'github' && <LastUsed />}
        </a>
        <a href="/api/v1/auth/google" onClick={() => { saveOAuthReturn(returnTo); savePendingSignInMethod('google') }} className="flex items-center justify-center gap-2.5 border border-border rounded-xl py-2.5 text-[14px] font-medium text-text hover:bg-surface transition-colors">
          <svg viewBox="0 0 24 24" width="18" height="18" aria-hidden="true">
            <path fill="#4285F4" d="M23.52 12.27c0-.79-.07-1.54-.2-2.27H12v4.51h6.47a5.53 5.53 0 0 1-2.4 3.63v3h3.88c2.27-2.09 3.57-5.17 3.57-8.87z"/>
            <path fill="#34A853" d="M12 24c3.24 0 5.96-1.07 7.95-2.91l-3.88-3c-1.08.72-2.45 1.16-4.07 1.16-3.13 0-5.78-2.11-6.73-4.96H1.29v3.09A12 12 0 0 0 12 24z"/>
            <path fill="#FBBC05" d="M5.27 14.29a7.2 7.2 0 0 1 0-4.58V6.62H1.29a12 12 0 0 0 0 10.76l3.98-3.09z"/>
            <path fill="#EA4335" d="M12 4.75c1.77 0 3.35.61 4.6 1.8l3.44-3.44C17.95 1.19 15.24 0 12 0A12 12 0 0 0 1.29 6.62l3.98 3.09C6.22 6.86 8.87 4.75 12 4.75z"/>
          </svg>
          Continue with Google
          {lastMethod === 'google' && <LastUsed />}
        </a>
      </div>

      <div className="flex items-center gap-3 my-5">
        <div className="flex-1 h-px bg-border" />
        <span className="text-[12px] text-text-muted">or</span>
        <div className="flex-1 h-px bg-border" />
      </div>

      {linkSentTo ? (
        <div className="glass rounded-2xl p-7 flex flex-col gap-3" role="status">
          <h2 className="text-[17px] font-bold">Check your email</h2>
          <p className="text-[15px] font-semibold break-all">{linkSentTo}</p>
          <p className="text-[14px] text-text-muted">
            Click the link in the email, or type the 6-digit code from it here.
            {sends > 1 && ' Use the code from the newest email.'}
          </p>
          {requestId && (
            <form onSubmit={signInWithCode} className="flex gap-2">
              <label htmlFor="rb-link-code" className="sr-only">6-digit code</label>
              <input
                id="rb-link-code" type="text" inputMode="numeric" autoComplete="one-time-code"
                placeholder="123456" maxLength={7}
                value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                className="flex-1 min-w-0 bg-surface border border-border rounded-xl px-3.5 py-2.5 text-[17px] tracking-[0.3em] font-mono text-text outline-none focus:border-primary-light"
              />
              <button
                type="submit" disabled={codeBusy || code.length !== 6}
                className="font-semibold px-5 py-2.5 rounded-xl text-white bg-gradient-to-r from-primary to-primary-dark shadow-lg shadow-primary/25 hover:shadow-primary/40 transition-shadow disabled:opacity-60"
              >
                {codeBusy ? 'Signing in…' : 'Sign in'}
              </button>
            </form>
          )}
          {codeError && <div className="text-[13px] text-danger" role="alert">{codeError}</div>}
          <p className="text-[13.5px] text-text-muted">
            Wrong address?{' '}
            <button type="button" onClick={() => { setLinkSentTo(''); setLinkError(''); setUseOther(true); setRequestId(''); setCode(''); setCodeError(''); setSends(0) }} className="text-primary-light hover:text-primary">Change it</button>
            {' · '}
            {resendIn > 0 ? (
              <span>Send again in {resendIn}s</span>
            ) : (
              <button type="button" onClick={() => sendLink()} disabled={linkBusy} className="text-primary-light hover:text-primary disabled:opacity-60">Send again</button>
            )}
          </p>
          {linkError && <div className="text-[13px] text-danger">{linkError}</div>}
        </div>
      ) : offerRemembered ? (
        <div className="glass rounded-2xl p-7 flex flex-col gap-3">
          <button
            type="button" disabled={linkBusy}
            onClick={() => { setLinkEmail(remembered); void sendLink(undefined, remembered) }}
            className="font-semibold px-5 py-2.5 rounded-xl text-white bg-gradient-to-r from-primary to-primary-dark shadow-lg shadow-primary/25 hover:shadow-primary/40 transition-shadow disabled:opacity-60 break-all"
          >
            {linkBusy ? 'Sending…' : `Continue as ${maskEmail(remembered)}`}
            {!linkBusy && lastMethod === 'email' && <LastUsed />}
          </button>
          {linkError && <div className="text-[13px] text-danger">{linkError}</div>}
          <p className="text-[13.5px] text-center">
            <button type="button" onClick={() => { setUseOther(true); setLinkError('') }} className="text-primary-light hover:text-primary">Use another email</button>
            {' · '}
            <button type="button" onClick={() => { forgetEmail(); setRemembered(''); setLastMethod(''); setLinkError('') }} className="text-text-muted hover:text-text">Forget this address</button>
          </p>
        </div>
      ) : (
        <form onSubmit={sendLink} className="glass rounded-2xl p-7 flex flex-col gap-4">
          <div>
            <label htmlFor="rb-link-email" className="block text-[13px] text-text-muted mb-1">Email</label>
            <input
              id="rb-link-email" name="email" type="email" required autoComplete="username"
              value={linkEmail} onChange={(e) => setLinkEmail(e.target.value)}
              className="w-full bg-surface border border-border rounded-xl px-3.5 py-2.5 text-[15px] text-text outline-none focus:border-primary-light"
            />
          </div>
          {linkError && <div className="text-[13px] text-danger">{linkError}</div>}
          <button
            type="submit" disabled={linkBusy}
            className="font-semibold px-5 py-2.5 rounded-xl text-white bg-gradient-to-r from-primary to-primary-dark shadow-lg shadow-primary/25 hover:shadow-primary/40 transition-shadow disabled:opacity-60"
          >
            {linkBusy ? 'Sending…' : 'Email me a link'}
            {!linkBusy && lastMethod === 'email' && <LastUsed />}
          </button>
          {!reauth && <p className="text-[12.5px] text-text-muted text-center">No password. New here? The link creates your free account.</p>}
        </form>
      )}

      <p className="mt-5 text-[12.5px] text-text-muted text-center">You&apos;ll get the monthly Trust Index email. Turn it off any time.</p>
    </div>
  )
}
