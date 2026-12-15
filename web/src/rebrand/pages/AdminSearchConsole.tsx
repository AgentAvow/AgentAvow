/** Search Console tile on the admin dashboard's Metrics tab (full admins): how many
 * sitemap pages Google has indexed, why the rest aren't, the top searches and pages
 * over 28 days, and pages that left the index since the run before. Weekly, plus a
 * Refresh button (GET / POST /api/v1/admin/search-console, src/api/admin_gsc_router.py).
 * Connect Google Search Console: the admin allows read-only access with their own Google
 * account; Google sends the browser back to the server's callback, which redirects here
 * with ?gsc=connected or ?gsc=error&reason=…. The server keeps the token encrypted and
 * never sends it back. */
import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useSearchParams } from 'react-router-dom'

import api from '../../lib/api'
import { Stat } from './adminMetricsKit'

interface SearchRow { key: string; clicks: number; impressions: number; ctr: number; position: number }
interface SitemapCounts { listed: number; inspected: number; indexed: number; errors: number; not_indexed: Record<string, number> }
interface GscReport {
  enabled: boolean
  property: string
  budget: number
  running: boolean
  last_run: null | {
    started_at: string
    finished_at: string | null
    sampled: boolean
    sitemaps: Record<'tools' | 'pages', SitemapCounts>
    top_queries: SearchRow[]
    top_pages: SearchRow[]
    dropped: { url: string; sitemap: string; coverage_state: string | null }[]
  }
  /** A newer run cut short (quota, repeated failures): never shown as the current numbers. */
  partial_run: null | {
    started_at: string
    reason: string | null
    sampled: boolean
    sitemaps: Record<'tools' | 'pages', SitemapCounts>
  }
  last_failure: null | { at: string; error: string | null }
  tool_sitemap?: null | {
    size: number
    listed: number
    floor: number
    max: number
    next_size: number | null
    threshold: number
    last_step_at: string | null
    index_built_at: string | null
    index_build_seconds: number | null
  }
  connection?: null | {
    connected: boolean
    account_email: string | null
    connected_at: string | null
    last_error: string | null
    service_account: boolean
    oauth_client_configured: boolean
    can_connect: boolean
  }
}

const CONNECT_ERRORS: Record<string, string> = {
  state: 'The connect link expired or was already used. Select Connect again.',
  not_admin: 'The account that started the connect is no longer an admin.',
  denied: 'Google says access was not allowed.',
  no_code: 'Google sent no code back. Select Connect again.',
  browser: 'Finish the connect in the same browser you started it in. Select Connect again.',
  not_configured: 'The Search Console OAuth client isn’t set on the server.',
  crypto: 'The server has no encryption key, so it stored nothing.',
  token_exchange: 'Google refused the code. Check that the redirect URI is on the Google OAuth client, then connect again.',
  scope: 'Search Console access wasn’t allowed. Connect again and tick the Search Console box.',
  no_refresh_token: 'Google sent no long-lived token. Connect again.',
}

/** A failure that a new Google connection fixes: access refused, or the token revoked. */
const needsConnect = (error?: string | null) => !!error && /\b(401|403)\b|invalid_grant/.test(error)

const fmt = (n?: number) => (n ?? 0).toLocaleString()
const when = (iso?: string | null) => (iso ? new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) : '—')
const path = (url: string) => url.replace(/^https:\/\/agentavow\.com/, '') || '/'
const day = (iso: string) => new Date(iso).toLocaleDateString(undefined, { dateStyle: 'medium' })

/** "Tool pages listed: N (next step: M when ≥70% indexed two weeks running)", the
 * date of the last step (src/tool_sitemap_growth.py), and how long the last index build
 * took, so the ceiling (TOOL_PAGES_SITEMAP_MAX) can be raised from data. */
function ToolSitemapLine({ s }: { s: NonNullable<GscReport['tool_sitemap']> }) {
  const pct = Math.round(s.threshold * 100)
  const next = s.next_size
    ? `next step: ${fmt(s.next_size)} when ≥${pct}% indexed two weeks running`
    : `top: TOOL_PAGES_SITEMAP_MAX is ${fmt(s.max)}`
  const build = s.index_build_seconds != null && s.index_built_at
    ? `index built in ${s.index_build_seconds.toFixed(1)}s at ${when(s.index_built_at)}`
    : null
  return (
    <p className="mt-3 text-[12.5px] text-text-muted">
      <span className="text-text">Tool pages listed: {fmt(s.listed)}</span>
      {s.listed < s.size ? ` of up to ${fmt(s.size)}` : ''} ({next})
      {' · '}{s.last_step_at ? `last step ${day(s.last_step_at)}` : `no step yet (floor ${fmt(s.floor)})`}
      {build ? ` · ${build}` : ''}
    </p>
  )
}

function indexedStat(label: string, c: SitemapCounts, sampled: boolean) {
  const value = sampled ? `${fmt(c.indexed)} of ${fmt(c.inspected)}` : `${fmt(c.indexed)} of ${fmt(c.listed)}`
  const sub = [
    sampled ? `(sample of ${fmt(c.inspected)} from ${fmt(c.listed)} listed)` : null,
    c.errors ? `${fmt(c.errors)} couldn't be inspected` : null,
  ].filter(Boolean).join(' · ')
  return <Stat label={label} value={value} sub={sub || undefined} />
}

function Reasons({ title, rows }: { title: string; rows: Record<string, number> }) {
  const entries = Object.entries(rows)
  return (
    <div className="glass rounded-2xl p-5 min-w-0">
      <div className="text-[11.5px] font-mono uppercase tracking-wide text-text-muted mb-2">{title}</div>
      {entries.length ? entries.map(([k, n]) => (
        <div key={k} className="flex justify-between text-[12.5px] py-0.5"><span className="text-text-muted truncate">{k}</span><span className="tabular-nums ml-3">{fmt(n)}</span></div>
      )) : <p className="text-[12.5px] text-text-muted/70">All inspected pages are indexed.</p>}
    </div>
  )
}

function TopTable({ title, rows, isUrl }: { title: string; rows: SearchRow[]; isUrl?: boolean }) {
  return (
    <div className="glass rounded-2xl p-5 min-w-0">
      <div className="text-[11.5px] font-mono uppercase tracking-wide text-text-muted mb-2">{title}</div>
      {rows.length ? (
        <table className="w-full text-[12.5px]">
          <thead><tr className="text-text-muted text-left"><th className="font-normal">{isUrl ? 'Page' : 'Query'}</th><th className="font-normal text-right">Clicks</th><th className="font-normal text-right">Impr.</th><th className="font-normal text-right">Pos.</th></tr></thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.key} className="border-t border-border/40">
                <td className="py-1 pr-2 truncate max-w-[16rem] font-mono" title={r.key}>{isUrl ? path(r.key) : r.key}</td>
                <td className="text-right tabular-nums">{fmt(r.clicks)}</td>
                <td className="text-right tabular-nums text-text-muted">{fmt(r.impressions)}</td>
                <td className="text-right tabular-nums text-text-muted">{r.position.toFixed(1)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : <p className="text-[12.5px] text-text-muted/70">No search data for these 28 days.</p>}
    </div>
  )
}

export function SearchConsoleTile() {
  const qc = useQueryClient()
  const { data, isError } = useQuery<GscReport>({
    queryKey: ['admin-search-console'],
    queryFn: async () => (await api.get('/admin/search-console')).data,
    refetchInterval: (q) => (q.state.data?.running ? 15_000 : false),
  })
  const refresh = useMutation({
    mutationFn: async () => (await api.post('/admin/search-console/refresh')).data,
    onSettled: () => qc.invalidateQueries({ queryKey: ['admin-search-console'] }),
  })
  const [sp, setSp] = useSearchParams()
  // Back from Google: the outcome is read once from the URL, then dropped from it.
  const [notice] = useState<{ ok: boolean; text: string } | null>(() => {
    const result = sp.get('gsc')
    if (!result) return null
    if (result === 'connected') return { ok: true, text: 'Google Search Console is connected. Select Refresh to run the report.' }
    return { ok: false, text: CONNECT_ERRORS[sp.get('reason') || ''] ?? 'Google Search Console could not be connected. Try again.' }
  })
  useEffect(() => {
    if (!sp.get('gsc')) return
    const next = new URLSearchParams(sp)
    next.delete('gsc')
    next.delete('reason')
    setSp(next, { replace: true })
  }, [sp, setSp])
  const connect = useMutation<{ authorize_url: string }>({
    mutationFn: async () => (await api.post('/admin/search-console/google/connect')).data,
    onSuccess: (d) => {
      // Only ever leave for Google's own consent page.
      const u = new URL(d.authorize_url)
      if (u.protocol === 'https:' && u.hostname === 'accounts.google.com') window.location.assign(u.toString())
    },
  })
  const [confirmDisconnect, setConfirmDisconnect] = useState(false)
  const disconnect = useMutation({
    mutationFn: async () => (await api.delete('/admin/search-console/google')).data,
    onSettled: () => { setConfirmDisconnect(false); qc.invalidateQueries({ queryKey: ['admin-search-console'] }) },
  })
  const last = data?.last_run
  const conn = data?.connection
  const detail = (e: unknown) => (e as { response?: { data?: { detail?: string } } } | null)?.response?.data?.detail
  const refreshError = detail(refresh.error)
  const connectError = connect.isError ? (detail(connect.error) ?? 'Could not start the connection.') : null
  const showConnect = !!conn?.can_connect && (!conn.connected || needsConnect(data?.last_failure?.error) || needsConnect(conn.last_error))
  const btn = 'px-3 py-1.5 rounded-lg bg-primary text-white text-[12.5px] font-semibold hover:bg-primary/90 disabled:opacity-60'
  const link = 'underline decoration-dotted hover:text-text disabled:opacity-60'

  return (
    <section className="mt-10">
      <div className="flex items-baseline justify-between gap-3 flex-wrap">
        <div>
          <h2 className="text-lg font-bold">Google Search Console <span className="text-text-muted text-[13px] font-normal">· weekly</span></h2>
          <p className="mt-0.5 font-mono text-[11.5px] text-primary-light/90">
            {last ? `Last complete run ${when(last.finished_at || last.started_at)} · searches: last 28 days` : 'No run yet'}
            {data?.running ? ' · running now…' : ''}
          </p>
        </div>
        <div className="flex items-center gap-2 flex-wrap">
          {showConnect && (
            <button type="button" className={btn} disabled={connect.isPending} onClick={() => connect.mutate()}>
              {connect.isPending ? 'Opening Google…' : 'Connect Google Search Console'}
            </button>
          )}
          {data?.enabled && (
            <button type="button" className={btn} disabled={data.running || refresh.isPending} onClick={() => refresh.mutate()}>
              {data.running ? 'Running…' : 'Refresh'}
            </button>
          )}
        </div>
      </div>
      {conn?.connected && (
        <p className="mt-2 text-[12.5px] text-text-muted">
          Connected as <span className="text-text">{conn.account_email || 'your Google account'}</span>
          {conn.connected_at ? ` since ${when(conn.connected_at)}` : ''}
          {' · '}
          {confirmDisconnect ? (
            <>
              Disconnect?{' '}
              <button type="button" className={link} disabled={disconnect.isPending} onClick={() => disconnect.mutate()}>Yes</button>
              {' / '}
              <button type="button" className={link} onClick={() => setConfirmDisconnect(false)}>No</button>
            </>
          ) : (
            <button type="button" className={link} onClick={() => setConfirmDisconnect(true)}>Disconnect</button>
          )}
        </p>
      )}
      {notice && <p className={`mt-2 text-[12.5px] ${notice.ok ? 'text-primary-light' : 'text-danger'}`}>{notice.text}</p>}
      {isError && <p className="mt-3 text-[13px] text-danger">Couldn&apos;t load the Search Console report.</p>}
      {refreshError && <p className="mt-2 text-[12.5px] text-danger">{refreshError}</p>}
      {connectError && <p className="mt-2 text-[12.5px] text-danger">{connectError}</p>}
      {disconnect.isError && <p className="mt-2 text-[12.5px] text-danger">Could not disconnect.</p>}
      {conn && !conn.oauth_client_configured && !conn.connected && (
        <p className="mt-2 text-[12.5px] text-text-muted">
          Search Console OAuth client not configured: set <span className="font-mono">GSC_OAUTH_CLIENT_ID</span> and <span className="font-mono">GSC_OAUTH_CLIENT_SECRET</span> on the server to connect a Google account.
        </p>
      )}
      {data && !data.enabled && conn?.oauth_client_configured && (
        <div className="glass rounded-2xl p-5 mt-4 text-[13px] text-text-muted">
          {conn.can_connect
            ? <>Not connected. Select Connect Google Search Console and allow read-only access with a Google account that can see {data.property}.</>
            : <>The server needs <span className="font-mono">WEBHOOK_ENCRYPTION_KEY</span> before it can store a Google connection.</>}
        </div>
      )}
      {data?.tool_sitemap && <ToolSitemapLine s={data.tool_sitemap} />}
      {data?.last_failure && (
        <p className="mt-3 text-[12.5px] text-danger">Run on {when(data.last_failure.at)} failed: {data.last_failure.error}</p>
      )}
      {data?.partial_run && (
        <p className="mt-3 text-[12.5px] text-text-muted">
          <span className="font-semibold text-text">Partial run, not counted</span> ({when(data.partial_run.started_at)}): {data.partial_run.reason}.
          {' '}It inspected {fmt(data.partial_run.sitemaps.tools.inspected)} tool pages ({fmt(data.partial_run.sitemaps.tools.indexed)} indexed) and {fmt(data.partial_run.sitemaps.pages.inspected)} site pages ({fmt(data.partial_run.sitemaps.pages.indexed)} indexed).
          {last ? ' The numbers below are from the last complete run.' : ''}
        </p>
      )}
      {last && (
        <>
          <div className="mt-4 grid grid-cols-2 gap-3">
            {indexedStat('Tool pages indexed', last.sitemaps.tools, last.sampled)}
            {indexedStat('Site pages indexed', last.sitemaps.pages, last.sampled)}
          </div>
          <div className="mt-3 grid md:grid-cols-2 gap-3">
            <Reasons title="Tool pages: why not indexed" rows={last.sitemaps.tools.not_indexed} />
            <Reasons title="Site pages: why not indexed" rows={last.sitemaps.pages.not_indexed} />
          </div>
          {last.dropped.length > 0 && (
            <div className="glass rounded-2xl p-5 mt-3">
              <div className="text-[11.5px] font-mono uppercase tracking-wide text-text-muted mb-2">Indexed last run, not now ({fmt(last.dropped.length)})</div>
              {last.dropped.map((d) => (
                <div key={d.url} className="flex justify-between gap-3 text-[12.5px] py-0.5"><span className="font-mono truncate">{path(d.url)}</span><span className="text-text-muted shrink-0">{d.coverage_state}</span></div>
              ))}
            </div>
          )}
          <div className="mt-3 grid md:grid-cols-2 gap-3">
            <TopTable title="Top 20 queries" rows={last.top_queries} />
            <TopTable title="Top 20 pages" rows={last.top_pages} isUrl />
          </div>
        </>
      )}
    </section>
  )
}
