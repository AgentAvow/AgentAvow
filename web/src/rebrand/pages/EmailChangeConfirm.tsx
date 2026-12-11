import { useEffect, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { useQueryClient } from '@tanstack/react-query'
import { rp } from '../basePath'
import { useAuth } from '../../hooks/useAuth'
import api from '../../lib/api'
import SEOHead from '../../components/SEOHead'

/**
 * Where an emailed "confirm your new email" link lands (/settings/email#token=…; the
 * fragment never reaches a server). Opening the link changes nothing: mail security
 * scanners open links on their own, so the change takes a press of the button, which
 * POSTs the token. The answer signs this browser in (every other session ends). The
 * token is read once and taken out of the address bar right away.
 */
function readToken(): string {
  if (typeof window === 'undefined') return ''
  const url = new URL(window.location.href)
  return new URLSearchParams(url.hash.replace(/^#/, '')).get('token') || ''
}

function dropTokenFromAddressBar() {
  const url = new URL(window.location.href)
  if (!url.hash) return
  window.history.replaceState(window.history.state, '', url.pathname + url.search)
}

export default function RebrandEmailChangeConfirm() {
  const { loginWithToken } = useAuth()
  const navigate = useNavigate()
  const qc = useQueryClient()
  const [token] = useState(readToken)
  useEffect(dropTokenFromAddressBar, [])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(token ? '' : 'This link is incomplete.')

  const confirm = async () => {
    setBusy(true)
    setError('')
    try {
      const { data } = await api.post('/account/email-change/confirm', { token })
      await loginWithToken(data.access_token, data.refresh_token)
      qc.invalidateQueries()
      navigate(rp('/rebrand/settings'), { replace: true })
    } catch {
      setError('This link has expired or was already used. Ask for a new one in Settings.')
      setBusy(false)
    }
  }

  return (
    <div className="max-w-[420px] mx-auto px-6 py-20">
      <SEOHead title="Confirm your new email" description="Confirm your new AgentAvow email." path="/settings/email" noindex />
      <div className="glass rounded-2xl p-7 flex flex-col gap-4 text-center">
        <h1 className="text-2xl font-extrabold tracking-tight">Confirm your new email</h1>
        {error ? (
          <>
            <p className="text-[14px] text-danger" role="alert">{error}</p>
            <Link to={rp('/rebrand/settings')} className="text-primary-light hover:text-primary text-[14px] font-semibold">
              Go to Settings
            </Link>
          </>
        ) : (
          <>
            <p className="text-[14px] text-text-muted">
              Your AgentAvow email changes to this address when you press the button. You&apos;ll be signed out everywhere else.
            </p>
            <button
              type="button" onClick={confirm} disabled={busy}
              className="font-semibold px-5 py-2.5 rounded-xl text-white bg-gradient-to-r from-primary to-primary-dark shadow-lg shadow-primary/25 hover:shadow-primary/40 transition-shadow disabled:opacity-60"
            >
              {busy ? 'Confirming…' : 'Confirm new email'}
            </button>
          </>
        )}
      </div>
    </div>
  )
}
