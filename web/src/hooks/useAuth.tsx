import { createContext, useContext, useState, useEffect, useCallback, useMemo, useRef, type ReactNode } from 'react'
import api from '../lib/api'
import type { Entity } from '../types'

interface AuthContextType {
  user: Entity | null
  token: string | null
  login: (email: string, password: string) => Promise<void>
  /** Store the session and load the profile before resolving (the signed-in account, or null). */
  loginWithToken: (accessToken: string, refreshToken: string) => Promise<Entity | null>
  register: (email: string, password: string, displayName: string, sessionId?: string) => Promise<void>
  logout: () => void
  isLoading: boolean
}

const AuthContext = createContext<AuthContextType | null>(null)

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<Entity | null>(null)
  const [token, setToken] = useState<string | null>(() => localStorage.getItem('token'))
  const [isLoading, setIsLoading] = useState(true)
  // True while loginWithToken loads the profile itself: the token effect skips its own
  // fetch then, so the two can't race (a late failure clearing a fresh session).
  const signingIn = useRef(false)

  const fetchMe = useCallback(async () => {
    try {
      const { data } = await api.get('/auth/me')
      setUser(data)
    } catch {
      localStorage.removeItem('token')
      localStorage.removeItem('refreshToken')
      setToken(null)
      setUser(null)
    } finally {
      setIsLoading(false)
    }
  }, [])

  useEffect(() => {
    if (signingIn.current) return
    if (token) {
      // eslint-disable-next-line react-hooks/set-state-in-effect -- session bootstrap: fetchMe syncs user/loading state from the API whenever the token changes
      fetchMe()
    } else {
      setIsLoading(false)
    }
  }, [token, fetchMe])

  const login = useCallback(async (email: string, password: string) => {
    const { data } = await api.post('/auth/login', { email, password })
    localStorage.setItem('token', data.access_token)
    localStorage.setItem('refreshToken', data.refresh_token)
    setToken(data.access_token)
  }, [])

  const loginWithToken = useCallback(async (accessToken: string, refreshToken: string): Promise<Entity | null> => {
    localStorage.setItem('token', accessToken)
    localStorage.setItem('refreshToken', refreshToken)
    // Loading until the profile is in: the caller navigates right after this, and an
    // account page that sees "not loading, no user" sends the person back to sign-in.
    signingIn.current = true
    setIsLoading(true)
    setToken(accessToken)
    try {
      const { data: me } = await api.get<Entity>('/auth/me', {
        headers: { Authorization: `Bearer ${accessToken}` },
      })
      setUser(me)
      return me
    } catch {
      // The new session doesn't work: signed out, as fetchMe does.
      localStorage.removeItem('token')
      localStorage.removeItem('refreshToken')
      setToken(null)
      setUser(null)
      return null
    } finally {
      signingIn.current = false
      setIsLoading(false)
    }
  }, [])

  const register = useCallback(async (email: string, password: string, displayName: string, sessionId?: string) => {
    await api.post('/auth/register', {
      email,
      password,
      display_name: displayName,
    }, sessionId ? { params: { session_id: sessionId } } : undefined)
    // Inline login logic to avoid stale closure over login
    const { data } = await api.post('/auth/login', { email, password })
    localStorage.setItem('token', data.access_token)
    localStorage.setItem('refreshToken', data.refresh_token)
    setToken(data.access_token)
    // Fetch user profile immediately so ProtectedRoute sees the user
    // before the caller navigates (avoids redirect-to-login race)
    try {
      const { data: me } = await api.get('/auth/me', {
        headers: { Authorization: `Bearer ${data.access_token}` },
      })
      setUser(me)
    } catch {
      // fetchMe via useEffect will retry
    }
  }, [])

  const logout = useCallback(() => {
    const refreshToken = localStorage.getItem('refreshToken')
    // Best-effort server logout (don't block UI)
    if (token) {
      api.post('/auth/logout', refreshToken ? { refresh_token: refreshToken } : undefined).catch(() => {})
    }
    localStorage.removeItem('token')
    localStorage.removeItem('refreshToken')
    setToken(null)
    setUser(null)
  }, [token])

  const contextValue = useMemo(() => ({
    user, token, login, loginWithToken, register, logout, isLoading,
  }), [user, token, login, loginWithToken, register, logout, isLoading])

  return (
    <AuthContext.Provider value={contextValue}>
      {children}
    </AuthContext.Provider>
  )
}

// eslint-disable-next-line react-refresh/only-export-components -- context hook co-located with its provider; HMR falls back to a full reload here
export function useAuth() {
  const context = useContext(AuthContext)
  if (!context) throw new Error('useAuth must be used within AuthProvider')
  return context
}
