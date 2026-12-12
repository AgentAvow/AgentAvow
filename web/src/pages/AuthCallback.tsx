import { useEffect, useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { useAuth } from '../hooks/useAuth'
import { safeReturnTo, takeOAuthReturn } from '../rebrand/lib/returnTo'

/** The tokens arrive in the URL fragment (never sent to a server); older links used the
 * query string. Read once, at first render. */
function readParams(search: URLSearchParams): URLSearchParams {
  const hash = typeof window === 'undefined' ? '' : window.location.hash.replace(/^#/, '')
  const fromHash = new URLSearchParams(hash)
  return fromHash.get('access_token') ? fromHash : search
}

export default function AuthCallback() {
  const { loginWithToken } = useAuth()
  const navigate = useNavigate()
  const [searchParams] = useSearchParams()
  const [params] = useState(() => readParams(searchParams))

  useEffect(() => {
    const accessToken = params.get('access_token')
    const refreshToken = params.get('refresh_token')
    // Where to land (a same-site path only), e.g. the watch list after a watch confirm.
    // Google/GitHub sign-in: the page the sign-in started from (Login keeps it). Always
    // taken, so a stale one can't steer a later sign-in that had a `next` of its own.
    const started = takeOAuthReturn()
    const next = safeReturnTo(params.get('next')) ?? started

    // Immediately clear tokens from the URL to prevent leakage via
    // Referer headers or browser history.
    window.history.replaceState({}, '', '/auth/callback')

    if (accessToken && refreshToken) {
      loginWithToken(accessToken, refreshToken).then(() => {
        // Post-cutover: land on the AgentAvow homepage, not the old social feed.
        navigate(next ?? '/', { replace: true })
      })
    } else {
      navigate('/login?error=oauth_failed', { replace: true })
    }
  }, [loginWithToken, navigate, params])

  return (
    <div className="flex items-center justify-center mt-20">
      <p className="text-text-muted">Signing in...</p>
    </div>
  )
}
