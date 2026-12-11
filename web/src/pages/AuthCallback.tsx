import { useEffect } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { useAuth } from '../hooks/useAuth'
import { safeReturnTo } from '../rebrand/lib/returnTo'

export default function AuthCallback() {
  const { loginWithToken } = useAuth()
  const navigate = useNavigate()
  const [searchParams] = useSearchParams()

  useEffect(() => {
    const accessToken = searchParams.get('access_token')
    const refreshToken = searchParams.get('refresh_token')
    // Where to land (a same-site path only), e.g. the watch list after a watch confirm.
    const next = safeReturnTo(searchParams.get('next'))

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
  }, [loginWithToken, navigate, searchParams])

  return (
    <div className="flex items-center justify-center mt-20">
      <p className="text-text-muted">Signing in...</p>
    </div>
  )
}
