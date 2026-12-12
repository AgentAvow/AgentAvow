import { useEffect, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { useQueryClient } from '@tanstack/react-query'
import { rp } from '../basePath'
import { useAuth } from '../../hooks/useAuth'
import api from '../../lib/api'
import SEOHead from '../../components/SEOHead'
import { loginHref } from '../lib/returnTo'
import { rememberEmail } from '../lib/rememberedEmail'
import { clearPendingChange, dropFragment, fragmentToken, pendingChange, savePendingChange } from '../lib/emailChange'

/**
 * Where the emailed links of an email change land; the token sits in the URL fragment,
 * which never reaches a server, and is taken out of the address bar right away.
 *
 * - /settings/email (mode "confirm"): the link sent to the new address. The page names
 *   the account that asked (its current address, masked). Confirming needs a session of
 *   that account: if the person isn't signed in to it, the token waits in sessionStorage
 *   while they sign in and come back here.
 * - /settings/email/undo (mode "undo"): the link in the notice to the old address. Moves
 *   the email back and signs this browser in; no session needed.
 *
 * Opening a link changes nothing (mail scanners open links on their own): it takes a
 * press of the button.
 */
type Mode = 'confirm' | 'undo'
const BAD = 'This link has expired or was already used.'

function errStatus(err: unknown): number | undefined {
  return (err as { response?: { status?: number } })?.response?.status
}
function errDetail(err: unknown): string | undefined {
  const d = (err as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
  return typeof d === 'string' ? d : undefined
}

export function EmailChangePage({ mode }: { mode: Mode }) {
  const { user, loginWithToken } = useAuth()
  const navigate = useNavigate()
  const qc = useQueryClient()
  const [token] = useState(() => fragmentToken() || (mode === 'confirm' ? pendingChange() : ''))
  useEffect(dropFragment, [])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(token ? '' : 'This link is incomplete. Open it again from your email.')
  const [needSignIn, setNeedSignIn] = useState(false)
  const [preview, setPreview] = useState<{ current: string; new: string } | null>(null)

  useEffect(() => {
    if (mode !== 'confirm' || !token) return
    let live = true
    api.post('/account/email-change/preview', { token })
      .then(({ data }) => { if (live) setPreview(data) })
      .catch(() => { if (live) { clearPendingChange(); setError(BAD) } })
    return () => { live = false }
  }, [mode, token])

  const signInFirst = () => {
    savePendingChange(token)
    navigate(loginHref(rp('/rebrand/settings/email')))
  }

  const submit = async () => {
    if (mode === 'confirm' && !user) { setNeedSignIn(true); return }
    setBusy(true)
    setError('')
    try {
      const path = mode === 'confirm' ? '/account/email-change/confirm' : '/account/email-change/undo'
      const { data } = await api.post(path, { token })
      clearPendingChange()
      const me = await loginWithToken(data.access_token, data.refresh_token)
      // The account's address now (new after confirm, old again after undo): a
      // remembered old address would offer a sign-in that makes a second account.
      rememberEmail(me?.email)
      qc.invalidateQueries()
      navigate(rp('/rebrand/settings'), { replace: true })
    } catch (err: unknown) {
      const s = errStatus(err)
      if (mode === 'confirm' && (s === 401 || s === 403)) {
        setNeedSignIn(true)
      } else {
        clearPendingChange()
        setError(errDetail(err) || BAD)
      }
      setBusy(false)
    }
  }

  const title = mode === 'confirm' ? 'Confirm your new email' : 'Move your email back'
  return (
    <div className="max-w-[440px] mx-auto px-6 py-20">
      <SEOHead title={title} description="Your AgentAvow account email." path={mode === 'confirm' ? '/settings/email' : '/settings/email/undo'} noindex />
      <div className="glass rounded-2xl p-7 flex flex-col gap-4 text-center">
        <h1 className="text-2xl font-extrabold tracking-tight">{title}</h1>
        {error ? (
          <>
            <p className="text-[14px] text-danger" role="alert">{error}</p>
            <Link to={rp('/rebrand/settings')} className="text-primary-light hover:text-primary text-[14px] font-semibold">Go to Settings</Link>
          </>
        ) : mode === 'undo' ? (
          <>
            <p className="text-[14px] text-text-muted">
              This moves your AgentAvow email back to this address and signs everyone else out.
            </p>
            <button type="button" onClick={submit} disabled={busy}
              className="font-semibold px-5 py-2.5 rounded-xl text-white bg-gradient-to-r from-primary to-primary-dark shadow-lg shadow-primary/25 disabled:opacity-60">
              {busy ? 'Moving it back…' : 'Move my email back'}
            </button>
          </>
        ) : needSignIn ? (
          <>
            <p className="text-[14px] text-text-muted" role="status">Sign in to the account that asked for this, then press Confirm.</p>
            <button type="button" onClick={signInFirst}
              className="font-semibold px-5 py-2.5 rounded-xl text-white bg-gradient-to-r from-primary to-primary-dark shadow-lg shadow-primary/25">
              Sign in
            </button>
          </>
        ) : (
          <>
            <p className="text-[14px] text-text-muted">
              {preview
                ? <>{preview.current ? <>Someone signed in as <b className="text-text">{preview.current}</b></> : 'Someone'} asked to move their account to <b className="text-text">{preview.new}</b>. Only confirm if that&apos;s you. You&apos;ll be signed out everywhere else.</>
                : 'Checking the link…'}
            </p>
            <button type="button" onClick={submit} disabled={busy || !preview}
              className="font-semibold px-5 py-2.5 rounded-xl text-white bg-gradient-to-r from-primary to-primary-dark shadow-lg shadow-primary/25 disabled:opacity-60">
              {busy ? 'Confirming…' : 'Confirm new email'}
            </button>
          </>
        )}
      </div>
    </div>
  )
}

/** /settings/email: the link sent to the new address. */
export default function RebrandEmailChangeConfirm() {
  return <EmailChangePage mode="confirm" />
}
