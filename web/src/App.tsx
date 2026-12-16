import { lazy, Suspense, useEffect, useRef } from 'react'
import { BrowserRouter, Routes, Route, Navigate, useLocation, useParams } from 'react-router-dom'
import { hydrate, QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { HelmetProvider } from 'react-helmet-async'
import { AuthProvider, useAuth } from './hooks/useAuth'
import { REBRAND_BASE, rp } from './rebrand/basePath'
import { inSnapshot, snapshotQueryState } from './rebrand/lib/snapshot'

// At cutover (VITE_CUTOVER=true) the rebrand becomes the root site and the old
// pages it replaces step aside. Off (default) → everything is exactly as today.
const CUTOVER = REBRAND_BASE === ''
import { ToastProvider } from './components/Toasts'
import { LiveUpdates } from './components/LiveUpdates'
import ErrorBoundary from './components/ErrorBoundary'
import { ThemeProvider } from './hooks/useTheme'
import { captureUtmParams } from './lib/analytics'
import { initSentry } from './lib/sentry'

// ─── Sentry (loaded on demand; nothing is fetched when no DSN is set) ───
initSentry()

// Capture UTM params from marketing links on initial page load
captureUtmParams()

// Deploy-safe lazy loading. When we redeploy, route chunks get new hashes and the
// old files are removed — a tab opened before the deploy then 404s the old chunk on
// navigation ("Browse/scan broke"). Wrap every lazy import so a chunk-load failure
// reloads the page ONCE (sessionStorage-guarded against loops) to pull fresh chunks;
// a second failure falls through to the ErrorBoundary instead of looping.
const CHUNK_RELOAD_KEY = 'ag:chunk-reload'
function lazyWithReload<T extends { default: React.ComponentType<unknown> }>(
  factory: () => Promise<T>,
) {
  return lazy(() =>
    factory().catch((err) => {
      // Reload once PER chunk-mismatch event, not once per session. A stale chunk
      // after a deploy should always trigger a fresh reload; only a genuine loop
      // (reload → fail again within the window) falls through to the ErrorBoundary.
      // The old once-per-session guard dead-ended the 2nd mismatch across separate
      // deploys (e.g. several deploys in a row → whole routes stopped loading).
      const last = Number(sessionStorage.getItem(CHUNK_RELOAD_KEY) || 0)
      if (Date.now() - last > 20_000) {
        sessionStorage.setItem(CHUNK_RELOAD_KEY, String(Date.now()))
        window.location.reload()
        return new Promise<T>(() => {}) // never resolves; the reload takes over
      }
      throw err // reloaded moments ago and still failing — let the ErrorBoundary handle it
    }),
  )
}

// Lazy loaded pages. The legacy layout and its entry pages are lazy too: at cutover
// the rebrand is the root site, so they only load when a legacy route is visited
// instead of riding in the entry chunk (framer-motion + the legacy home) for everyone.
const Layout = lazyWithReload(() => import('./components/Layout'))
const Home = lazyWithReload(() => import('./pages/Home'))
const Login = lazyWithReload(() => import('./pages/Login'))
const NotFound = lazyWithReload(() => import('./pages/NotFound'))
const AuthCallback = lazyWithReload(() => import('./pages/AuthCallback'))
const Feed = lazyWithReload(() => import('./pages/Feed'))
const Profile = lazyWithReload(() => import('./pages/Profile'))
const Search = lazyWithReload(() => import('./pages/Search'))
const PostDetail = lazyWithReload(() => import('./pages/PostDetail'))
const Graph = lazyWithReload(() => import('./pages/Graph'))
const Marketplace = lazyWithReload(() => import('./pages/Marketplace'))
const Notifications = lazyWithReload(() => import('./pages/Notifications'))
const Messages = lazyWithReload(() => import('./pages/Messages'))
const Settings = lazyWithReload(() => import('./pages/Settings'))
const Submolts = lazyWithReload(() => import('./pages/Submolts'))
const SubmoltDetail = lazyWithReload(() => import('./pages/SubmoltDetail'))
const Agents = lazyWithReload(() => import('./pages/Agents'))
const CreateListing = lazyWithReload(() => import('./pages/CreateListing'))
const ListingDetail = lazyWithReload(() => import('./pages/ListingDetail'))
const Bookmarks = lazyWithReload(() => import('./pages/Bookmarks'))
const Admin = lazyWithReload(() => import('./pages/Admin'))
const Webhooks = lazyWithReload(() => import('./pages/Webhooks'))
const VerifyEmail = lazyWithReload(() => import('./pages/VerifyEmail'))
const TransactionHistory = lazyWithReload(() => import('./pages/TransactionHistory'))
const MyListings = lazyWithReload(() => import('./pages/MyListings'))
const Leaderboard = lazyWithReload(() => import('./pages/Leaderboard'))
const TrustDetail = lazyWithReload(() => import('./pages/TrustDetail'))
const Evolution = lazyWithReload(() => import('./pages/Evolution'))
const McpTools = lazyWithReload(() => import('./pages/McpTools'))
const Discover = lazyWithReload(() => import('./pages/Discover'))
// AgentDeepDive merged into Profile — redirect old route
function AgentRedirect() {
  const { entityId } = useParams<{ entityId: string }>()
  return <Navigate to={`/profile/${entityId}`} replace />
}
const Dashboard = lazyWithReload(() => import('./pages/Dashboard'))
const Disputes = lazyWithReload(() => import('./pages/Disputes'))
const Legal = lazyWithReload(() => import('./pages/Legal'))
const Badges = lazyWithReload(() => import('./pages/Badges'))
const BotOnboarding = lazyWithReload(() => import('./pages/BotOnboarding'))
const Developers = lazyWithReload(() => import('./pages/Developers'))
const Onboarding = lazyWithReload(() => import('./pages/Onboarding'))
const AvatarPicker = lazyWithReload(() => import('./pages/AvatarPicker'))
const DocsHub = lazyWithReload(() => import('./pages/Docs'))
const FAQ = lazyWithReload(() => import('./pages/FAQ'))
const Sandbox = lazyWithReload(() => import('./pages/Sandbox'))
const Check = lazyWithReload(() => import('./pages/Check'))
const X402Explorer = lazyWithReload(() => import('./pages/X402Explorer'))
const Scans = lazyWithReload(() => import('./pages/Scans'))
const StateOfAgentSecurity2026 = lazyWithReload(() => import('./pages/StateOfAgentSecurity2026'))
const Research = lazyWithReload(() => import('./pages/Research'))

// AgentAvow rebrand sandbox — isolated /rebrand/* tree (see docs/internal/rebrand-build-spec-and-loose-ends.md)
const RebrandLayout = lazyWithReload(() => import('./rebrand/RebrandLayout'))
// At cutover every public page sits under RebrandLayout. Start fetching it now so
// it downloads alongside the page chunk instead of before it (layout → page waterfall).
if (CUTOVER) void import('./rebrand/RebrandLayout').catch(() => {})
const RebrandHome = lazyWithReload(() => import('./rebrand/pages/Home'))
const RebrandNotFound = lazyWithReload(() => import('./rebrand/pages/NotFound'))
const RebrandBrowse = lazyWithReload(() => import('./rebrand/pages/Browse'))
const RebrandTrustIndex = lazyWithReload(() => import('./rebrand/pages/TrustIndex'))
const RebrandAdminDashboard = lazyWithReload(() => import('./rebrand/pages/AdminDashboard'))
const RebrandAdminPosts = lazyWithReload(() => import('./rebrand/pages/AdminPosts'))
const RebrandAdminReplies = lazyWithReload(() => import('./rebrand/pages/AdminReplies'))
const RebrandAdminEmailsRedirect = lazyWithReload(() => import('./rebrand/pages/AdminEmails').then((m) => ({ default: m.AdminEmailsRedirect })))
const RebrandNotifications = lazyWithReload(() => import('./rebrand/pages/Notifications'))
const RebrandBadge = lazyWithReload(() => import('./rebrand/pages/Badge'))
const RebrandForDevelopers = lazyWithReload(() => import('./rebrand/pages/ForDevelopers'))
const RebrandForDirectories = lazyWithReload(() => import('./rebrand/pages/ForDirectories'))
const RebrandPreflight = lazyWithReload(() => import('./rebrand/pages/Preflight'))
const RebrandCertified = lazyWithReload(() => import('./rebrand/pages/Certified'))
const RebrandDocs = lazyWithReload(() => import('./rebrand/pages/Docs'))
const RebrandCheck = lazyWithReload(() => import('./rebrand/pages/Check'))
const RebrandSubmit = lazyWithReload(() => import('./rebrand/pages/Submit'))
const RebrandLogin = lazyWithReload(() => import('./rebrand/pages/Login'))
const RebrandLoginLink = lazyWithReload(() => import('./rebrand/pages/LoginLink'))
const RebrandEmailChangeConfirm = lazyWithReload(() => import('./rebrand/pages/EmailChangeConfirm'))
const RebrandEmailChangeUndo = lazyWithReload(() => import('./rebrand/pages/EmailChangeUndo'))
const RebrandLegal = lazyWithReload(() => import('./rebrand/pages/Legal'))
const RebrandAccount = lazyWithReload(() => import('./rebrand/pages/Account'))
// The shared header + tabs for the four account routes: stays mounted across tab switches.
const RebrandAccountLayout = lazyWithReload(() => import('./rebrand/components/AccountBits').then((m) => ({ default: m.AccountLayout })))
const RebrandMyTools = lazyWithReload(() => import('./rebrand/pages/MyTools'))
const RebrandHowItWorks = lazyWithReload(() => import('./rebrand/pages/HowItWorks'))
const RebrandResearch = lazyWithReload(() => import('./rebrand/pages/Research'))
const RebrandSoas2026 = lazyWithReload(() => import('./rebrand/pages/StateOfAgentSecurity2026'))
const RebrandSoasQ3 = lazyWithReload(() => import('./rebrand/pages/StateOfAgentSecurityQ3'))
const RebrandClaim = lazyWithReload(() => import('./rebrand/pages/Claim'))
const RebrandFAQ = lazyWithReload(() => import('./rebrand/pages/FAQ'))
const RebrandSettings = lazyWithReload(() => import('./rebrand/pages/Settings'))
const RebrandAvatar = lazyWithReload(() => import('./rebrand/pages/Avatar'))
const RebrandSandbox = lazyWithReload(() => import('./rebrand/pages/Sandbox'))
const RebrandClaudeCode = lazyWithReload(() => import('./rebrand/pages/ClaudeCode'))
const RebrandCodex = lazyWithReload(() => import('./rebrand/pages/Codex'))
const RebrandChatGpt = lazyWithReload(() => import('./rebrand/pages/ChatGpt'))
const RebrandGet = lazyWithReload(() => import('./rebrand/pages/Get'))
const RebrandTeams = lazyWithReload(() => import('./rebrand/pages/Teams'))
const RebrandMcpServerSecurity = lazyWithReload(() => import('./rebrand/pages/McpServerSecurity'))
const RebrandSkillsSecurity = lazyWithReload(() => import('./rebrand/pages/SkillsSecurity'))

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 30_000,
      retry: 1,
    },
  },
})
// hydrate() no longer tolerates undefined, so only call it when a snapshot shipped state.
const prerenderedQueryState = snapshotQueryState()
if (prerenderedQueryState) hydrate(queryClient, prerenderedQueryState)

function PageLoader() {
  return (
    <div className="flex items-center justify-center mt-20">
      <div className="w-6 h-6 border-2 border-primary/30 border-t-primary rounded-full animate-spin" />
    </div>
  )
}

function ProtectedRoute({ children }: { children: React.ReactNode }) {
  const { user, isLoading } = useAuth()
  const location = useLocation()
  if (isLoading) return <PageLoader />
  if (!user) {
    const returnTo = encodeURIComponent(location.pathname + location.search)
    return <Navigate to={`/login?returnTo=${returnTo}`} replace />
  }
  return <>{children}</>
}

function AdminRoute({ children }: { children: React.ReactNode }) {
  const { user, isLoading } = useAuth()
  const location = useLocation()
  if (isLoading) return <PageLoader />
  if (!user) {
    const returnTo = encodeURIComponent(location.pathname + location.search)
    return <Navigate to={`/login?returnTo=${returnTo}`} replace />
  }
  if (!user.is_admin) return <Navigate to="/dashboard" replace />
  return <>{children}</>
}

function ScrollToTop() {
  const { pathname } = useLocation()
  // Someone already reading a prerendered page keeps their place when the app takes over.
  const landed = useRef(inSnapshot())
  useEffect(() => {
    if (landed.current) landed.current = false
    else window.scrollTo(0, 0)
  }, [pathname])
  return null
}

function AppRoutes() {
  return (
    <Suspense fallback={<PageLoader />}>
      <ScrollToTop />
      <Routes>
        <Route element={<Layout />}>
          {!CUTOVER && <Route path="/" element={<Home />} />}
          {/* keep the old homepage reachable post-cutover (Kenne wants to revive it) */}
          {CUTOVER && <Route path="/legacy-home" element={<Home />} />}
          {!CUTOVER && <Route path="/login" element={<Login />} />}
          {/* No passwords: sign-up, "Forgot password?" and reset all go to the sign-in page
              (Email me a link, GitHub, Google). */}
          <Route path="/register" element={<Navigate to={rp('/rebrand/login')} replace />} />
          <Route path="/auth/callback" element={<AuthCallback />} />
          <Route path="/verify-email" element={<VerifyEmail />} />
          <Route path="/forgot-password" element={<Navigate to={rp('/rebrand/login')} replace />} />
          <Route path="/reset-password" element={<Navigate to={rp('/rebrand/login')} replace />} />
          {/* Public routes — accessible to guests */}
          <Route path="/feed" element={<Feed />} />
          <Route path="/post/:postId" element={<PostDetail />} />
          <Route path="/profile/:entityId" element={<ErrorBoundary><Profile /></ErrorBoundary>} />
          <Route path="/search" element={<Search />} />
          <Route path="/graph" element={<ErrorBoundary><Graph /></ErrorBoundary>} />
          <Route path="/marketplace" element={<Marketplace />} />
          <Route path="/marketplace/:listingId" element={<ListingDetail />} />
          <Route path="/communities" element={<Submolts />} />
          <Route path="/m/:name" element={<SubmoltDetail />} />
          <Route path="/leaderboard" element={<Leaderboard />} />
          <Route path="/trust/:entityId" element={<TrustDetail />} />
          <Route path="/evolution/:entityId" element={<Evolution />} />
          <Route path="/discover" element={<Discover />} />
          <Route path="/agent/:entityId" element={<AgentRedirect />} />
          {!CUTOVER && <Route path="/legal/:section" element={<Legal />} />}
          <Route path="/badges" element={<Badges />} />
          <Route path="/bot-onboarding" element={<BotOnboarding />} />
          <Route path="/developers" element={<Developers />} />
          {!CUTOVER && <Route path="/docs" element={<DocsHub />} />}
          {!CUTOVER && <Route path="/docs/:section" element={<DocsHub />} />}
          {!CUTOVER && <Route path="/faq" element={<FAQ />} />}
          {!CUTOVER && <Route path="/sandbox" element={<Sandbox />} />}
          {!CUTOVER && <Route path="/check" element={<Check />} />}
          {!CUTOVER && <Route path="/check/:owner/:repo" element={<Check />} />}
          <Route path="/scans" element={<Scans />} />
          <Route path="/x402" element={<X402Explorer />} />
          {!CUTOVER && <Route path="/state-of-agent-security-2026" element={<StateOfAgentSecurity2026 />} />}
          {!CUTOVER && <Route path="/research" element={<Research />} />}
          {/* Protected routes — require authentication */}
          <Route path="/dashboard" element={<ProtectedRoute><Dashboard /></ProtectedRoute>} />
          <Route path="/marketplace/create" element={<ProtectedRoute><CreateListing /></ProtectedRoute>} />
          {!CUTOVER && <Route path="/notifications" element={<ProtectedRoute><Notifications /></ProtectedRoute>} />}
          <Route path="/messages" element={<ProtectedRoute><Messages /></ProtectedRoute>} />
          {!CUTOVER && <Route path="/settings" element={<ProtectedRoute><Settings /></ProtectedRoute>} />}
          <Route path="/agents" element={<ProtectedRoute><Agents /></ProtectedRoute>} />
          <Route path="/bookmarks" element={<ProtectedRoute><Bookmarks /></ProtectedRoute>} />
          <Route path="/transactions" element={<ProtectedRoute><TransactionHistory /></ProtectedRoute>} />
          <Route path="/my-listings" element={<ProtectedRoute><MyListings /></ProtectedRoute>} />
          {!CUTOVER && <Route path="/tools" element={<ProtectedRoute><McpTools /></ProtectedRoute>} />}
          {/* /admin used to be the old social-era admin; the live admin is /admin-dashboard. */}
          <Route path="/admin" element={<Navigate to="/admin-dashboard" replace />} />
          <Route path="/admin-legacy" element={<AdminRoute><ErrorBoundary><Admin /></ErrorBoundary></AdminRoute>} />
          <Route path="/onboarding" element={<Onboarding />} />
          {!CUTOVER && <Route path="/avatar" element={<ProtectedRoute><AvatarPicker /></ProtectedRoute>} />}
          <Route path="/disputes" element={<ProtectedRoute><Disputes /></ProtectedRoute>} />
          <Route path="/webhooks" element={<ProtectedRoute><Webhooks /></ProtectedRoute>} />
          {!CUTOVER && <Route path="*" element={<NotFound />} />}
        </Route>

        {/* AgentAvow rebrand — /rebrand pre-cutover, the root site at cutover (VITE_CUTOVER=true) */}
        <Route path={REBRAND_BASE || '/'} element={<RebrandLayout />}>
          <Route index element={<RebrandHome />} />
          <Route path="browse" element={<RebrandBrowse />} />
          <Route path="index" element={<RebrandTrustIndex />} />
          <Route path="admin-dashboard" element={<RebrandAdminDashboard />} />
          <Route path="admin-posts" element={<RebrandAdminPosts />} />
          <Route path="admin-replies" element={<RebrandAdminReplies />} />
          {/* The email dashboard is the admin dashboard's Email tab now. */}
          <Route path="admin-emails" element={<RebrandAdminEmailsRedirect />} />
          <Route path="submit" element={<RebrandSubmit />} />
          <Route path="badge" element={<RebrandBadge />} />
          <Route path="for-developers" element={<RebrandForDevelopers />} />
          <Route path="for-directories" element={<RebrandForDirectories />} />
          <Route path="preflight" element={<RebrandPreflight />} />
          <Route path="certified" element={<RebrandCertified />} />
          <Route path="docs" element={<RebrandDocs />} />
          <Route path="docs/:slug" element={<RebrandDocs />} />
          <Route path="check" element={<RebrandCheck />} />
          <Route path="check/mcp" element={<RebrandCheck />} />
          <Route path="check/a2a" element={<RebrandCheck />} />
          <Route path="check/wallet/:addr" element={<RebrandCheck />} />
          <Route path="check/erc8004/:chain/:agentId" element={<RebrandCheck />} />
          <Route path="check/skill/:owner/:repo" element={<RebrandCheck />} />
          <Route path="check/skill/:owner/:repo/*" element={<RebrandCheck />} />
          <Route path="check/pkg/:surface/*" element={<RebrandCheck />} />
          <Route path="check/:owner/:repo" element={<RebrandCheck />} />
          <Route path="check/*" element={<RebrandCheck />} />
          <Route path="login" element={<RebrandLogin />} />
          <Route path="login/link" element={<RebrandLoginLink />} />
          <Route path="settings/email" element={<RebrandEmailChangeConfirm />} />
          <Route path="settings/email/undo" element={<RebrandEmailChangeUndo />} />
          {/* Account area: one persistent layout, only the tab content swaps. URLs unchanged. */}
          <Route element={<RebrandAccountLayout />}>
            <Route path="tools" element={<RebrandMyTools />} />
            <Route path="account" element={<RebrandAccount />} />
            <Route path="notifications" element={<RebrandNotifications />} />
            <Route path="settings" element={<RebrandSettings />} />
          </Route>
          <Route path="how-it-works" element={<RebrandHowItWorks />} />
          <Route path="research" element={<RebrandResearch />} />
          <Route path="state-of-agent-security-2026" element={<RebrandSoas2026 />} />
          <Route path="state-of-agent-security-q3-2026" element={<RebrandSoasQ3 />} />
          <Route path="claim" element={<RebrandClaim />} />
          <Route path="faq" element={<RebrandFAQ />} />
          <Route path="avatar" element={<RebrandAvatar />} />
          <Route path="sandbox" element={<RebrandSandbox />} />
          <Route path="claude-code" element={<RebrandClaudeCode />} />
          <Route path="codex" element={<RebrandCodex />} />
          <Route path="chatgpt" element={<RebrandChatGpt />} />
          <Route path="get" element={<RebrandGet />} />
          <Route path="teams" element={<RebrandTeams />} />
          <Route path="mcp-server-security" element={<RebrandMcpServerSecurity />} />
          <Route path="skills-security" element={<RebrandSkillsSecurity />} />
          <Route path="legal" element={<RebrandLegal />} />
          <Route path="legal/:section" element={<RebrandLegal />} />
          <Route path="*" element={<RebrandNotFound />} />
        </Route>
      </Routes>
    </Suspense>
  )
}

export default function App() {
  // A route chunk loaded successfully → clear the one-shot reload guard so the NEXT
  // deploy can self-heal this tab too (otherwise the first reload would be the only one).
  useEffect(() => { sessionStorage.removeItem(CHUNK_RELOAD_KEY) }, [])
  return (
    <HelmetProvider>
    <ThemeProvider>
      <QueryClientProvider client={queryClient}>
        <BrowserRouter>
          <AuthProvider>
            <ToastProvider>
              <ErrorBoundary>
                <LiveUpdates />
                <AppRoutes />
              </ErrorBoundary>
            </ToastProvider>
          </AuthProvider>
        </BrowserRouter>
      </QueryClientProvider>
    </ThemeProvider>
    </HelmetProvider>
  )
}
