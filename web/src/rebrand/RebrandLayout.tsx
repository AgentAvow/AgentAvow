import { Suspense, useEffect, useId, useLayoutEffect, useRef, useState } from 'react'
import { Link, Outlet, useLocation, useNavigate } from 'react-router-dom'
import { Helmet } from 'react-helmet-async'
import { rp } from './basePath'
import { AnimatePresence, motion, useReducedMotion } from 'framer-motion'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { AtmosphericBackground } from '../components/AtmosphericBackground'
import { useAuth } from '../hooks/useAuth'
import api from '../lib/api'
import { adPixelsOnRoute } from '../lib/adPixels'
import { currentPath, trackEvent, trackLandingView } from '../lib/analytics'
import { BellRow, type Notif } from './components/NotificationBits'
import { RELEVANT_KIND_PARAM } from './lib/notifKinds'
import { ALERT_QUERY_KEYS, useUnreadAlertCount } from './lib/useUnreadAlerts'
import { here, loginHref } from './lib/returnTo'
import { accountTabFor } from './lib/accountRoutes'
import { dropSnapshot, inSnapshot } from './lib/snapshot'
import { AppsLine } from './components/AppsStrip'
import { DigestSignup } from './components/DigestSignup'
import { showDigestSignup } from './lib/digestSignup'

/**
 * Signed-in account controls: a notifications bell (unread count from the real
 * /notifications API) + an avatar dropdown (Watches & alerts, Settings, Admin, Sign out).
 * Signed-out: a plain "Sign in" link. Settings/Admin reuse the existing app.
 */
function AccountMenu() {
  const { user, logout } = useAuth()
  const navigate = useNavigate()
  const location = useLocation()
  const qc = useQueryClient()
  const [open, setOpen] = useState(false)
  const [notifOpen, setNotifOpen] = useState(false)
  const ref = useRef<HTMLDivElement>(null)
  const notifRef = useRef<HTMLDivElement>(null)

  // Count unread of the same tool-safety kinds the dropdown lists (alerts and good
  // news), so the badge never counts old social-era notifications the site hides.
  const count = useUnreadAlertCount(!!user)

  // The dropdown list (tool-safety notifications only, filtered server-side), fetched when opened.
  const { data: notifList, isLoading: notifLoading, isError: notifError, refetch: refetchNotifs } = useQuery({
    queryKey: ['rebrand-notif-list'],
    queryFn: async () => (await api.get<{ notifications: Notif[] }>('/notifications', { params: { kind: RELEVANT_KIND_PARAM, limit: 3 } })).data,
    enabled: !!user && notifOpen,
  })
  const invalidateNotifs = () => ALERT_QUERY_KEYS.forEach((k) => qc.invalidateQueries({ queryKey: [k] }))
  const markRead = useMutation({ mutationFn: (id: string) => api.post(`/notifications/${id}/read`), onSuccess: invalidateNotifs })
  const markAll = useMutation({
    mutationFn: () => api.post('/notifications/read-all', null, { params: { kind: RELEVANT_KIND_PARAM } }),
    onSuccess: invalidateNotifs,
  })
  const recent = [...(notifList?.notifications ?? [])]
    .sort((a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime()).slice(0, 3)
  const openNotif = (n: Notif) => { if (!n.is_read) markRead.mutate(n.id); setNotifOpen(false) }

  useEffect(() => {
    if (!open && !notifOpen) return
    const onDoc = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false)
      if (notifRef.current && !notifRef.current.contains(e.target as Node)) setNotifOpen(false)
    }
    document.addEventListener('mousedown', onDoc)
    return () => document.removeEventListener('mousedown', onDoc)
  }, [open, notifOpen])

  if (!user) {
    return <Link to={loginHref(here(location))} className="text-[14px] text-text-muted hover:text-text transition-colors">Sign in</Link>
  }

  const initial = user.display_name?.charAt(0).toUpperCase() || '?'

  return (
    <div className="flex items-center gap-3">
      <div className="relative" ref={notifRef}>
        <button onClick={() => { setOpen(false); setNotifOpen((o) => !o) }} className="relative p-1 text-text-muted hover:text-text transition-colors" aria-label={`Notifications${count ? `, ${count} unread` : ''}`}>
          <svg viewBox="0 0 24 24" fill="none" className="w-[19px] h-[19px]"><path d="M18 8a6 6 0 1 0-12 0c0 7-3 9-3 9h18s-3-2-3-9" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" /><path d="M13.7 21a2 2 0 0 1-3.4 0" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" /></svg>
          {count > 0 && <span className="absolute -top-0.5 -right-0.5 min-w-[16px] h-[16px] px-1 grid place-items-center rounded-full bg-accent text-white text-[10px] font-bold tabular-nums">{count > 9 ? '9+' : count}</span>}
        </button>
        {notifOpen && (
          // Phone: full width under the header, so it can't run off the left edge (the
          // avatar and menu button sit to the bell's right). md+: under the bell. Solid
          // surface, no blur.
          <div className="fixed left-3 right-3 top-[62px] md:absolute md:left-auto md:right-0 md:top-auto md:mt-2 md:w-[380px] bg-surface rounded-xl border border-border shadow-[0_14px_30px_rgba(0,0,0,.25)] z-30 overflow-hidden">
            <div className="px-3 py-2.5 border-b border-border flex items-center justify-between gap-3">
              <b className="text-[13.5px]">Alerts</b>
              {count > 0 && (
                <button type="button" onClick={() => markAll.mutate()} disabled={markAll.isPending} className="text-[12.5px] font-semibold text-primary-light hover:text-primary disabled:opacity-60">
                  {markAll.isPending ? 'Marking…' : 'Mark all read'}
                </button>
              )}
            </div>
            <div className="max-h-[70vh] overflow-y-auto divide-y divide-border/60">
              {notifLoading
                ? [0, 1].map((i) => <div key={i} className="h-[62px] bg-surface-hover/60 animate-pulse" />)
                : notifError
                  ? <div className="px-3 py-5 text-center text-[13px] text-text-muted">Couldn&apos;t load alerts. <button type="button" onClick={() => void refetchNotifs()} className="font-semibold text-primary-light hover:text-primary">Try again</button></div>
                  : recent.length
                    ? recent.map((n) => <BellRow key={n.id} n={n} onOpen={openNotif} />)
                    : <p className="text-text-muted text-[13px] py-6 text-center">You&apos;re all caught up.</p>}
            </div>
            <div className="px-3 py-2.5 border-t border-border text-[13px] flex justify-between gap-3">
              <span className="text-text-muted">{count > 0 ? `${count} unread` : ''}</span>
              <Link to={rp('/rebrand/notifications')} onClick={() => setNotifOpen(false)} className="font-semibold text-primary-light hover:text-primary">See all →</Link>
            </div>
          </div>
        )}
      </div>
      <div className="relative" ref={ref}>
        <button onClick={() => { setNotifOpen(false); setOpen(!open) }} className="flex items-center gap-2 group" aria-label="Account menu">
          {user.avatar_url
            ? <img src={user.avatar_url} alt="" className="w-8 h-8 rounded-full object-cover ring-1 ring-primary/30" />
            : <span className="w-8 h-8 rounded-full grid place-items-center text-[13px] font-bold text-white bg-gradient-to-br from-primary to-accent">{initial}</span>}
        </button>
        {open && (
          // Solid surface like the alerts panel; no glass, so the page never shows through.
          <div className="absolute right-0 mt-2 w-52 bg-surface rounded-xl border border-border shadow-[0_14px_30px_rgba(0,0,0,.25)] py-1.5 z-30">
            <div className="px-3.5 py-2 border-b border-border/60">
              <div className="text-[13.5px] font-semibold truncate">{user.display_name}</div>
              <div className="text-[11.5px] text-text-muted truncate">{user.email}</div>
            </div>
            <Link to={rp("/rebrand/tools")} onClick={() => setOpen(false)} className="block px-3.5 py-2 text-[13.5px] text-text-muted hover:text-text hover:bg-surface-hover">My Tools</Link>
            <Link to={rp("/rebrand/account")} onClick={() => setOpen(false)} className="block px-3.5 py-2 text-[13.5px] text-text-muted hover:text-text hover:bg-surface-hover">Watches &amp; alerts</Link>
            <Link to={rp("/rebrand/notifications")} onClick={() => setOpen(false)} className="block px-3.5 py-2 text-[13.5px] text-text-muted hover:text-text hover:bg-surface-hover">Notifications</Link>
            <Link to={rp("/rebrand/settings")} onClick={() => setOpen(false)} className="block px-3.5 py-2 text-[13.5px] text-text-muted hover:text-text hover:bg-surface-hover">Settings</Link>
            {(user.is_admin || user.is_admin_viewer) && <Link to={rp("/rebrand/admin-dashboard")} onClick={() => setOpen(false)} className="block px-3.5 py-2 text-[13.5px] text-text-muted hover:text-text hover:bg-surface-hover">Admin</Link>}
            <button onClick={() => { setOpen(false); logout(); navigate(rp('/rebrand')) }} className="block w-full text-left px-3.5 py-2 text-[13.5px] text-text-muted hover:text-danger hover:bg-surface-hover border-t border-border/60 mt-1">Sign out</button>
          </div>
        )}
      </div>
    </div>
  )
}

/**
 * Isolated shell for the AgentAvow rebrand sandbox (/rebrand/*).
 *
 * Deliberately does NOT import the old Layout — this keeps the live site's
 * header/footer/nav untouched. Uses the existing design system (index.css
 * utility classes + Tailwind color tokens), so it looks native without
 * depending on the social-era components.
 */

/**
 * Animated wordmark — on hover the outer ring sweeps and the checkmark redraws.
 * useId keeps the gradient id unique per instance (header, footer).
 */
function Wordmark() {
  // A per-instance gradient id, plus a teal fallback paint, so a failed gradient
  // reference can never leave only the small inner ring on a phone.
  const id = useId().replace(/[^a-zA-Z0-9_-]/g, '')
  const reduce = useReducedMotion()
  // Phones and tablets have no hover, and iOS Safari can draw the animated check
  // half-finished (pathLength dash bug), so touch devices get the static mark.
  // The animated version only mounts after load on a device that can hover.
  const [canHover, setCanHover] = useState(false)
  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- matchMedia is client-only; reading it after mount keeps SSR/prerender markup static
    try { setCanHover(window.matchMedia('(hover: hover) and (pointer: fine)').matches) } catch { /* static */ }
  }, [])
  const animate = canHover && !reduce
  const ring = <circle cx="12" cy="12" r="9.3" stroke={`url(#av-g-${id}) #2DD4BF`} strokeWidth="1.7" />
  const check = <path d="M8.6 12.2l2.3 2.3 4.6-4.9" stroke="var(--color-primary-light)" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
  return (
    <motion.span
      className="group flex items-center gap-2 font-bold text-[19px] md:text-[17px] tracking-tight cursor-pointer"
      initial="rest"
      whileHover={animate ? 'hover' : undefined}
      animate="rest"
    >
      <svg viewBox="0 0 24 24" width="28" height="28" fill="none" className="shrink-0 w-7 h-7 md:w-6 md:h-6" aria-hidden="true">
        {animate ? (
          <motion.circle
            cx="12" cy="12" r="9.3" stroke={`url(#av-g-${id}) #2DD4BF`} strokeWidth="1.7"
            style={{ transformBox: 'fill-box', transformOrigin: 'center' }}
            variants={{ rest: { scale: 1 }, hover: { scale: [1, 1.09, 1] } }}
            transition={{ duration: 0.5, ease: 'easeInOut' }}
          />
        ) : ring}
        <circle cx="12" cy="12" r="5.2" stroke="var(--color-primary-light)" strokeWidth="1.2" opacity="0.5" />
        {animate ? (
          <motion.path
            d="M8.6 12.2l2.3 2.3 4.6-4.9" stroke="var(--color-primary-light)" strokeWidth="2"
            strokeLinecap="round" strokeLinejoin="round" pathLength={1}
            variants={{ rest: { pathLength: 1, opacity: 1 }, hover: { pathLength: [0, 1], opacity: 1 } }}
            transition={{ duration: 0.5, ease: 'easeOut', delay: 0.15 }}
          />
        ) : check}
        <defs>
          <linearGradient id={`av-g-${id}`} x1="0" y1="0" x2="24" y2="24">
            <stop stopColor="#2DD4BF" />
            <stop offset="1" stopColor="#E879F9" />
          </linearGradient>
        </defs>
      </svg>
      AgentAvow<span className="align-super text-[10px] md:text-[9px] text-text-muted font-medium ml-0.5">™</span>
    </motion.span>
  )
}

// Check a tool is the button beside these. /get and /teams are their own pages.
const NAV = [
  ['/rebrand/browse', 'Browse'],
  ['/rebrand/get', 'Get AgentAvow'],
  ['/rebrand/teams', 'For teams'],
  ['/rebrand/for-developers', 'Developers'],
  ['/rebrand/docs', 'Docs'],
]

/** Animated hamburger → morphs to an X; opens a full mobile nav drawer. */
function MobileNav({ pathname }: { pathname: string }) {
  const [open, setOpen] = useState(false)
  const reduce = useReducedMotion()
  const { user } = useAuth()
  // lines sit at y=8 and y=16; to form a clean X they must both meet at y=12
  // (±4) and rotate ±45 about their own centers.
  const top = open ? { rotate: 45, y: 4 } : { rotate: 0, y: 0 }
  const bot = open ? { rotate: -45, y: -4 } : { rotate: 0, y: 0 }
  return (
    <div className="md:hidden">
      <button onClick={() => setOpen(!open)} aria-label={open ? 'Close menu' : 'Open menu'} className="p-2 -mr-2 text-text">
        <svg viewBox="0 0 24 24" className="w-6 h-6">
          <motion.line x1="4" y1="8" x2="20" y2="8" stroke="currentColor" strokeWidth="2" strokeLinecap="round" style={{ transformBox: 'fill-box', transformOrigin: 'center' }} animate={reduce ? {} : top} />
          <motion.line x1="4" y1="16" x2="20" y2="16" stroke="currentColor" strokeWidth="2" strokeLinecap="round" style={{ transformBox: 'fill-box', transformOrigin: 'center' }} animate={reduce ? {} : bot} />
        </svg>
      </button>
      <AnimatePresence>
        {open && (
          <>
            <motion.div className="fixed inset-0 top-[62px] bg-background/80 z-30"
              initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} onClick={() => setOpen(false)} />
            <motion.nav className="fixed left-0 right-0 top-[62px] z-40 glass border-b border-border/60 px-6 py-4 flex flex-col"
              initial={{ opacity: 0, y: -12 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: -12 }} transition={{ duration: 0.22 }}>
              {NAV.map(([to, label], i) => (
                <motion.div key={to} initial={{ opacity: 0, x: -10 }} animate={{ opacity: 1, x: 0 }} transition={{ delay: 0.04 * i }}>
                  <Link to={rp(to)} onClick={() => setOpen(false)} className={`block py-2.5 text-[15px] ${pathname === rp(to) ? 'text-primary-light font-semibold' : 'text-text-muted'}`}>{label}</Link>
                </motion.div>
              ))}
              {user && (
                <Link to={rp("/rebrand/tools")} onClick={() => setOpen(false)} className={`block py-2.5 text-[15px] ${pathname === rp("/rebrand/tools") ? 'text-primary-light font-semibold' : 'text-text-muted'}`}>My Tools</Link>
              )}
              <Link to={rp("/rebrand/check")} onClick={() => setOpen(false)} className="mt-3 text-center font-semibold px-4 py-2.5 rounded-xl text-white bg-gradient-to-r from-primary to-primary-dark">Check a tool</Link>
            </motion.nav>
          </>
        )}
      </AnimatePresence>
    </div>
  )
}

/** Ghosted skeleton shown while a rebrand page chunk loads (replaces the spinner). */
function PageSkeleton() {
  return (
    <div className="max-w-[1080px] mx-auto px-6 py-16 animate-pulse" aria-hidden="true">
      <div className="h-3 w-24 bg-surface-hover rounded mb-4" />
      <div className="h-9 w-2/3 bg-surface-hover rounded mb-3" />
      <div className="h-4 w-5/6 bg-surface-hover rounded mb-2" />
      <div className="h-4 w-1/2 bg-surface-hover rounded" />
      <div className="grid md:grid-cols-3 gap-3.5 mt-10">
        {[0, 1, 2].map((i) => <div key={i} className="glass rounded-2xl h-[120px]" />)}
      </div>
      <div className="glass rounded-2xl h-[180px] mt-4" />
    </div>
  )
}

/** Shares the page's Suspense boundary, so this commits only when the page itself does. */
function SnapshotHandoff() {
  useLayoutEffect(dropSnapshot, [])
  return null
}

// Bluesky and Dev.to stay: they are live channels. Reddit is back (r/AgentAvow reinstated 12-09).
const SOCIAL: [string, string, string][] = [
  ["GitHub", "https://github.com/AgentAvow/AgentAvow", "M12 .297c-6.63 0-12 5.373-12 12 0 5.303 3.438 9.8 8.205 11.385.6.113.82-.258.82-.577 0-.285-.01-1.04-.015-2.04-3.338.724-4.042-1.61-4.042-1.61C4.422 18.07 3.633 17.7 3.633 17.7c-1.087-.744.084-.729.084-.729 1.205.084 1.838 1.236 1.838 1.236 1.07 1.835 2.809 1.305 3.495.998.108-.776.417-1.305.76-1.605-2.665-.3-5.466-1.332-5.466-5.93 0-1.31.465-2.38 1.235-3.22-.135-.303-.54-1.523.105-3.176 0 0 1.005-.322 3.3 1.23.96-.267 1.98-.399 3-.405 1.02.006 2.04.138 3 .405 2.28-1.552 3.285-1.23 3.285-1.23.645 1.653.24 2.873.12 3.176.765.84 1.23 1.91 1.23 3.22 0 4.61-2.805 5.625-5.475 5.92.42.36.81 1.096.81 2.22 0 1.606-.015 2.896-.015 3.286 0 .315.21.69.825.57C20.565 22.092 24 17.592 24 12.297c0-6.627-5.373-12-12-12"],
  ["X", "https://x.com/agentavow", "M18.244 2.25h3.308l-7.227 8.26 8.502 11.24H16.17l-5.214-6.817L4.99 21.75H1.68l7.73-8.835L1.254 2.25H8.08l4.713 6.231zm-1.161 17.52h1.833L7.084 4.126H5.117z"],
  ["LinkedIn", "https://www.linkedin.com/company/agentavow", "M20.45 20.45h-3.56v-5.57c0-1.33-.02-3.04-1.85-3.04-1.85 0-2.13 1.45-2.13 2.94v5.67H9.35V9h3.41v1.56h.05c.48-.9 1.63-1.85 3.36-1.85 3.6 0 4.27 2.37 4.27 5.45v6.29zM5.34 7.43a2.06 2.06 0 1 1 0-4.13 2.06 2.06 0 0 1 0 4.13zm1.78 13.02H3.56V9h3.56v11.45zM22.22 0H1.77C.79 0 0 .77 0 1.72v20.56C0 23.23.79 24 1.77 24h20.45c.98 0 1.78-.77 1.78-1.72V1.72C24 .77 23.2 0 22.22 0z"],
  ["Reddit", "https://www.reddit.com/r/AgentAvow", "M12 0A12 12 0 0 0 0 12a12 12 0 0 0 12 12 12 12 0 0 0 12-12A12 12 0 0 0 12 0zm5.01 4.744c.688 0 1.25.561 1.25 1.249a1.25 1.25 0 0 1-2.498.056l-2.597-.547-.8 3.747c1.824.07 3.48.632 4.674 1.488.308-.309.73-.491 1.207-.491.968 0 1.754.786 1.754 1.754 0 .716-.435 1.333-1.01 1.614a3.111 3.111 0 0 1 .042.52c0 2.694-3.13 4.87-6.994 4.87-3.865 0-6.994-2.176-6.994-4.87 0-.183.015-.366.043-.534A1.748 1.748 0 0 1 4.028 12c0-.968.786-1.754 1.754-1.754.463 0 .898.196 1.207.49 1.207-.883 2.878-1.43 4.744-1.487l.885-4.182a.342.342 0 0 1 .14-.197.35.35 0 0 1 .238-.042l2.906.617a1.214 1.214 0 0 1 1.108-.701zM9.25 12c-.688 0-1.25.561-1.25 1.249 0 .688.562 1.249 1.25 1.249.687 0 1.248-.561 1.248-1.249 0-.688-.561-1.249-1.249-1.249zm5.5 0c-.687 0-1.248.561-1.248 1.249 0 .688.561 1.249 1.249 1.249.688 0 1.249-.561 1.249-1.249 0-.687-.561-1.249-1.25-1.249zm-5.466 3.99a.327.327 0 0 0-.231.094.33.33 0 0 0 0 .463c.842.842 2.484.913 2.961.913.477 0 2.105-.056 2.961-.913a.361.361 0 0 0 .029-.463.33.33 0 0 0-.464 0c-.547.533-1.684.73-2.512.73-.828 0-1.979-.196-2.512-.73a.326.326 0 0 0-.232-.095z"],
  ["Hugging Face", "https://huggingface.co/agentavow", "M10.7 2.08C8.26 2.5 6.2 4.14 5.36 6.42c-.3.8-.4 1.26-.45 2.15-.04.6-.1 1-.18 1.16a3.03 3.03 0 0 0-.2.73c-.02.3.03.6.16.93.08.2.1.3.06.42a2.7 2.7 0 0 0-.04 1.35c.13.5.4.93.83 1.3.15.13.17.18.2.42.12 1.22.7 2.3 1.66 3.1.26.2.82.55.97.6.07.01.05.06-.1.3-.36.52-.56 1.02-.65 1.59l-.04.32-1.17.08c-1.12.06-1.2.07-1.5.18-.67.26-1.06.68-1.3 1.42-.1.28-.1.3-.07.45.02.14.05.17.18.24.24.11.44.1.6-.03.08-.07.13-.18.22-.5.14-.46.28-.68.54-.83.23-.14.34-.16 1.16-.22l.7-.04.03.2c.06.45.27 1 .5 1.3l.12.16-.17.1c-.56.37-.85.58-1.13.84-.65.63-.9 1.24-.77 1.86.04.17.06.2.18.26.1.06.17.07.27.04.17-.04.28-.17.34-.4.1-.33.26-.56.61-.87.3-.26.64-.5 1.17-.8l.27-.15.2.14c.3.2.73.4 1.12.52l.24.06v.37c0 .7.1 1.12.36 1.56.12.2.16.24.28.27.23.05.4-.04.47-.24.04-.15.01-.3-.13-.56-.16-.28-.22-.54-.22-1.01v-.38l.23-.01c.3-.02.82-.14 1.13-.25a3.85 3.85 0 0 0 1.17-.7l.18-.17.12.13c.3.33.5.48.84.66.22.12.27.13.48.13s.27-.01.5-.13c.33-.18.54-.33.83-.66l.12-.13.18.17c.3.28.72.53 1.17.7.3.11.82.23 1.12.25l.24.01v.38c0 .47-.06.73-.22 1.01-.14.26-.17.41-.13.56.07.2.24.29.47.24.12-.03.16-.06.28-.27.27-.44.37-.86.36-1.56v-.37l.24-.07c.4-.11.82-.3 1.12-.51l.2-.14.27.16c.53.3.87.53 1.17.79.35.31.52.54.6.87.07.23.18.36.35.4.1.03.17.02.27-.04.12-.06.14-.09.18-.26.13-.62-.12-1.23-.77-1.86-.28-.27-.57-.47-1.13-.83l-.17-.1.12-.17c.23-.3.44-.85.5-1.3l.03-.2.7.05c.82.06.93.08 1.16.22.26.15.4.37.54.83.1.32.14.43.22.5.16.13.36.14.6.03.13-.07.16-.1.18-.24.03-.15.02-.17-.07-.45-.24-.74-.63-1.16-1.3-1.42-.3-.11-.38-.12-1.5-.18l-1.17-.08-.04-.32a3.12 3.12 0 0 0-.65-1.6c-.15-.23-.17-.28-.1-.29.15-.05.71-.4.97-.6a4.22 4.22 0 0 0 1.66-3.1c.03-.24.05-.3.2-.42.42-.37.7-.8.83-1.3a2.7 2.7 0 0 0-.04-1.35c-.04-.13-.02-.22.06-.42.13-.33.18-.62.16-.93a3.03 3.03 0 0 0-.2-.73c-.08-.16-.14-.55-.18-1.16-.05-.89-.16-1.35-.44-2.15C17.8 4.14 15.74 2.5 13.3 2.08a6.66 6.66 0 0 0-2.6 0zm-.33 6.35c.4.17.6.4.73.82.07.22.07.66 0 .88-.12.4-.36.66-.72.81-.22.09-.27.1-.55.1-.28 0-.33-.01-.54-.1a1.08 1.08 0 0 1-.57-.55c-.1-.23-.12-.31-.12-.62 0-.3.02-.39.11-.6.17-.37.46-.6.86-.72.18-.05.6.01.8.1zm4.33-.1c.4.11.7.35.86.72.1.21.11.3.11.6 0 .31-.02.39-.12.62-.11.25-.3.44-.57.55-.21.09-.26.1-.54.1-.28 0-.33-.01-.55-.1a1.11 1.11 0 0 1-.72-.81c-.07-.22-.07-.66 0-.88.12-.42.34-.65.73-.82.2-.09.62-.06.8.01zm-5.62 4.3c.13.08.16.18.14.41-.08.7.19 1.49.72 2.1.43.5 1.13.93 1.8 1.1.34.1 1.02.1 1.36 0 .67-.17 1.37-.6 1.8-1.1.53-.61.8-1.4.72-2.1-.02-.23 0-.33.14-.41.12-.07.31-.06.41.03.12.12.14.23.1.69-.06.75-.32 1.38-.82 2.01-.7.88-1.74 1.4-2.86 1.4-1.12.01-2.17-.51-2.86-1.4-.5-.63-.76-1.26-.82-2.01-.03-.46 0-.57.1-.69.1-.09.3-.1.41-.03z"],
  ["Bluesky", "https://bsky.app/profile/agentavow.bsky.social", "M12 10.8c-1.087-2.114-4.046-6.053-6.798-7.995C2.566.944 1.561 1.266.902 1.565.139 1.908 0 3.08 0 3.768c0 .69.378 5.65.624 6.479.785 2.627 3.6 3.476 6.18 3.232-4.165.712-8.232 2.625-4.412 8.51C5.777 26.373 11.268 21.248 12 17.04c.732 4.208 6.13 9.282 9.608 4.95 3.82-5.886-.247-7.799-4.412-8.511 2.58.244 5.395-.605 6.18-3.232.246-.828.624-5.79.624-6.479 0-.688-.139-1.86-.902-2.203-.659-.299-1.664-.621-4.3 1.24C16.046 4.748 13.087 8.687 12 10.8z"],
  ["Dev.to", "https://dev.to/agentavow", "M7.42 10.05c-.18-.16-.46-.23-.84-.23H6v4.36h.58c.37 0 .67-.08.84-.23.2-.18.3-.46.3-.94v-2.02c0-.48-.1-.76-.3-.94zM0 4.94v14.12h24V4.94H0zM8.56 15.3c-.44.58-1.06.77-1.94.77H4.84V8.1h1.86c.84 0 1.44.2 1.86.62.46.46.62 1.12.62 2.12v2.36c0 1-.2 1.66-.62 2.1zm5.02-5.36H11.3v1.98h1.5v1.28H11.3v1.98h2.28v1.28H10.5c-.46 0-.84-.34-.84-.78V8.92c0-.44.38-.78.84-.78h3.08v1.28zm4.22 5.9c-.6 1.46-1.38 1.1-1.78 0L14.1 8.12h1.5l1.38 6.64 1.38-6.64h1.5l-2.06 7.68z"],
]

type FooterLink = [label: string, to: string]

const FOOTER: [heading: string, links: FooterLink[]][] = [
  ['Explore', [['Browse', '/rebrand/browse'], ['MCP server security', '/rebrand/mcp-server-security'], ['Agent skills security', '/rebrand/skills-security'],['Trust Index', '/rebrand/index'], ['Certified', '/rebrand/certified'], ['API sandbox', '/rebrand/sandbox']]],
  ['Build', [['For developers', '/rebrand/for-developers'], ['Badges', '/rebrand/for-developers#badge'], ['Check a private repo', '/rebrand/for-developers#private'], ['Preflight', '/rebrand/preflight'], ['API', '/api/v1/redoc'], ['Verify a result', '/rebrand/docs/verify-attestations'], ['Verify keys', '/.well-known/jwks.json']]],
  ['About', [['How it works', '/rebrand/how-it-works'], ['Research', '/rebrand/research'], ['FAQ', '/rebrand/faq'], ['Feedback', 'https://github.com/AgentAvow/AgentAvow/issues/new'], ['Terms', '/rebrand/legal/terms'], ['Privacy', '/rebrand/legal/privacy']]],
]

function FooterAnchor({ label, to }: { label: string; to: string }) {
  const cls = 'block py-1 text-[14px] text-text-muted hover:text-text transition-colors'
  if (to.startsWith('/rebrand')) return <Link to={rp(to)} className={cls}>{label}</Link>
  // API docs and keys open in a new tab; any other non-/rebrand path is a full-page load.
  const external = to.startsWith('http') || to.startsWith('/api') || to.startsWith('/.well-known')
  return (
    <a href={to} className={cls} {...(external ? { target: '_blank', rel: 'noopener noreferrer' } : {})}>
      {label}{to.startsWith('http') || to === '/feed' ? ' ↗' : ''}
    </a>
  )
}

function SiteFooter() {
  // The monthly-email box is for signed-out visitors only: accounts already get it.
  const { user, isLoading } = useAuth()
  return (
    <footer className="relative z-10 bg-background border-t border-border/60 mt-8">
      <div className="max-w-[1080px] mx-auto px-6 py-10 grid gap-8 grid-cols-2 md:grid-cols-[minmax(0,1.6fr)_repeat(3,minmax(0,1fr))]">
        <div className="col-span-2 md:col-span-1 min-w-0">
          <Link to={rp('/rebrand')} aria-label="AgentAvow home" className="inline-block"><Wordmark /></Link>
          <p className="mt-3 font-mono text-[12px] text-text-muted/70">
            A trust score you can verify · © {new Date().getFullYear()} AgentAvow
          </p>
          <div className="mt-4 flex items-center gap-5">
            {SOCIAL.map(([label, href, d]) => (
              <a key={label} href={href} target="_blank" rel="noopener noreferrer" className="text-text-muted hover:text-text transition-colors" aria-label={label}>
                <svg className="w-4 h-4" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d={d} /></svg>
              </a>
            ))}
          </div>
          <AppsLine className="mt-4" />
          {showDigestSignup({ user, isLoading }) && <DigestSignup className="mt-5" />}
        </div>
        {/* Phones: two link columns side by side, then the last group full width in
            two columns, so nothing stacks unevenly. Desktop: three columns. */}
        {FOOTER.map(([heading, links], i) => (
          <div key={heading} className={`min-w-0 ${i === FOOTER.length - 1 ? 'max-md:col-span-2' : ''}`}>
            <h2 className="font-mono text-[11px] tracking-[0.14em] uppercase text-text font-semibold mb-2">{heading}</h2>
            <div className={i === FOOTER.length - 1 ? 'max-md:grid max-md:grid-cols-2 max-md:gap-x-6' : ''}>
              {links.map(([label, to]) => <FooterAnchor key={label} label={label} to={to} />)}
            </div>
          </div>
        ))}
      </div>
      {/* Trademark owners, named once (Anthropic asks for no ™ on its marks). */}
      <p className="max-w-[1080px] mx-auto px-6 pb-8 text-[11.5px] leading-relaxed text-text-muted/70">
        Claude and Claude Code are trademarks of Anthropic. ChatGPT and Codex are trademarks of OpenAI. npm is a registered trademark of npm, Inc.
      </p>
    </footer>
  )
}

/** Paid landing pages that hide the nav and footer for ad arrivals (see isPaidArrival).
 * Empty since 2026-11-11 (Kenne): Reddit developers look around before they act, so a
 * page with no way to Browse, Docs or GitHub reads as a funnel. Ad attribution doesn't
 * need it (first-touch UTMs follow the visitor), and the Meta Pixel stays /claude-code only. */
const BARE_PAGES = new Set<string>([])

/** A paid-ad arrival: the bare (one-goal) layout is only for visitors who came from an ad.
 * Everyone else (site links, search, direct) gets the normal nav and footer. */
const PAID_MEDIUMS = new Set(['paid-social', 'paid', 'cpc', 'ppc', 'display'])
const PAID_SOURCES = new Set(['reddit', 'meta', 'facebook', 'instagram'])
function isPaidArrival(search: string): boolean {
  try {
    const q = new URLSearchParams(search)
    const medium = (q.get('utm_medium') || '').toLowerCase()
    const source = (q.get('utm_source') || '').toLowerCase()
    return PAID_MEDIUMS.has(medium) || PAID_SOURCES.has(source)
  } catch {
    return false
  }
}

export default function RebrandLayout() {
  const { pathname, search } = useLocation()
  const bare = BARE_PAGES.has(pathname) && isPaidArrival(search)

  // Anonymous page-view tracking (fire-and-forget) so the admin traffic funnel
  // has real session data — the live cutover tree never emitted this before, so
  // the funnel was starved. Feeds /analytics/conversion (session-keyed).
  useEffect(() => {
    trackLandingView()
    trackEvent('guest_page_view', currentPath())
    // Reddit and Google ad tags: public pages only, never under GPC or DNT (lib/adPixels.ts).
    adPixelsOnRoute(pathname)
  }, [pathname])

  // Rebrand-only favicon swap — restored on unmount so the live site (which shares
  // index.html) keeps its own identity until the real cutover. The page title is
  // left to each page's <Helmet>/<SEOHead>; the defaultTitle below covers pages
  // that set none (setting document.title here overwrote every page's own title).
  useEffect(() => {
    const iconEl = document.querySelector<HTMLLinkElement>('link[rel="icon"]')
    const prevIcon = iconEl?.getAttribute('href') ?? null
    if (iconEl) iconEl.setAttribute('href', '/favicon-avow.svg')
    return () => {
      if (iconEl && prevIcon) iconEl.setAttribute('href', prevIcon)
    }
  }, [])
  // "Developers" joins the desktop nav from lg up, where it fits without crowding;
  // between md and lg it is in the footer (and below md, in the menu).
  const link = (to: string, label: string) => (
    <Link
      key={to}
      to={rp(to)}
      className={`text-[14.5px] whitespace-nowrap transition-colors ${to === '/rebrand/for-developers' ? 'hidden lg:inline' : ''} ${
        pathname === rp(to) ? 'text-text' : 'text-text-muted hover:text-text'
      }`}
    >
      {label}
    </Link>
  )

  return (
    <div className="min-h-screen bg-background text-text">
      <Helmet defaultTitle="AgentAvow — Trust for the tools your agents connect to" />
      {bare ? (
        <div className="relative z-[3] py-4">
          <div className="max-w-[860px] mx-auto px-6 flex items-center justify-between gap-3">
            {/* Full page load on purpose: the ad pixel must not ride along into the app. */}
            <a href={rp('/rebrand')} aria-label="AgentAvow home" className="shrink-0"><Wordmark /></a>
            <span className="text-[13px] text-text-muted">Free. No account.</span>
          </div>
        </div>
      ) : (
      <header className="sticky top-0 z-20 bg-surface border-b border-border/60">
        <div className="max-w-[1080px] mx-auto px-6 h-[62px] flex items-center gap-7">
          <Link to={rp("/rebrand")} aria-label="AgentAvow home" className="shrink-0">
            <Wordmark />
          </Link>
          <nav className="hidden md:flex items-center gap-4 lg:gap-6 ml-2">
            {NAV.map(([to, label]) => link(to, label))}
          </nav>
          <div className="ml-auto flex items-center gap-4">
            <AccountMenu />
            <Link
              to={rp("/rebrand/check")}
              className="hidden md:inline-block whitespace-nowrap text-[13.5px] font-semibold px-4 py-2 rounded-xl text-white bg-gradient-to-r from-primary to-primary-dark shadow-lg shadow-primary/25 hover:shadow-primary/40 transition-shadow"
            >
              Check a tool
            </Link>
            <MobileNav pathname={pathname} />
          </div>
        </div>
      </header>
      )}

      <main>
        <AtmosphericBackground intensity="medium" confineFaceToHero>
          {/* per-route entrance — a gentle fade+rise on every navigation.
              Keyed on pathname; no exit anim (plays nice with lazy/Suspense). The four
              account tabs share one key, so switching tabs keeps their shared layout
              mounted instead of remounting the page. */}
          <motion.div
            key={accountTabFor(pathname) ? 'account' : pathname}
            initial={inSnapshot() ? false : { opacity: 0, y: 8 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.32, ease: 'easeOut' }}
          >
            <Suspense fallback={<PageSkeleton />}>
              <Outlet />
              <SnapshotHandoff />
            </Suspense>
          </motion.div>
        </AtmosphericBackground>
      </main>

      {!bare && <SiteFooter />}
    </div>
  )
}
