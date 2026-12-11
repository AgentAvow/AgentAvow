/** Admin email dashboard, the Email tab of /admin-dashboard (?tab=email): the monthly
 * digest preview, then what happened to the emails we sent, by kind and per UTC day
 * (GET /api/v1/admin/email-events, src/api/admin_email_router.py). Full admins only.
 * Rows never hold an address: a hashed one and its domain. /admin-emails redirects here. */
import { useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { Link, Navigate } from 'react-router-dom'

import api from '../../lib/api'
import { rp } from '../basePath'
import { useAdminAccess, ViewOnlyNotice } from './adminAccess'
import { Stat } from './adminMetricsKit'

interface EmailDash {
  days: string[]
  events: string[]
  kinds: string[]
  totals: Record<string, number>
  by_kind: Record<string, Record<string, number>>
  series: Record<string, number[]>
  series_by_kind: Record<string, Record<string, number[]>>
  recent_errors: { at: string; kind: string; event: string; domain: string | null; error: string | null }[]
  paused_addresses: number
  digest_enabled?: boolean
}

const EMAIL_EVENTS: [string, string][] = [
  ['sent', 'Sent'], ['delivered', 'Delivered'], ['bounced', 'Bounced'], ['complained', 'Complained'], ['failed', 'Failed'],
]
const KIND_LABELS: Record<string, string> = {
  confirm: 'Watch confirm', alert: 'Alert', digest: 'Digest', digest_confirm: 'Digest confirm', sign_in: 'Sign-in link', setup: 'Setup',
  welcome: 'Welcome', account: 'Account deleted', other: 'Other (admin, ops)',
}
const fmt = (n?: number) => (n ?? 0).toLocaleString()

function useEmailDash(days: number, enabled = true) {
  return useQuery<EmailDash>({
    queryKey: ['admin-email-events', days],
    queryFn: async () => (await api.get('/admin/email-events', { params: { days } })).data,
    enabled,
  })
}

/** The tile on the admin dashboard's Metrics tab (full admins). */
export function EmailHealthTile() {
  const { data, isError } = useEmailDash(30)
  const t = data?.totals ?? {}
  return (
    <section className="mt-10">
      <div className="flex items-baseline justify-between gap-3 flex-wrap">
        <h2 className="text-lg font-bold">Email health <span className="text-text-muted text-[13px] font-normal">· last 30 days</span></h2>
        <Link to={rp('/rebrand/admin-dashboard?tab=email')} className="text-[12.5px] text-primary-light hover:text-primary font-semibold">Open the email dashboard →</Link>
      </div>
      {isError ? <p className="mt-3 text-[13px] text-danger">Couldn&apos;t load email events.</p> : (
        <div className="mt-4 grid grid-cols-2 sm:grid-cols-5 gap-3">
          {EMAIL_EVENTS.map(([k, label]) => <Stat key={k} label={label} value={data ? fmt(t[k]) : '…'} series={data?.series[k]} />)}
        </div>
      )}
      {!!data?.paused_addresses && <p className="mt-2 text-[12.5px] text-text-muted">{fmt(data.paused_addresses)} address(es) paused after bounces or a complaint.</p>}
    </section>
  )
}

/** "Monthly email": send this month's digest as it would go out now to your own
 * address, marked [Preview] (POST /api/v1/admin/digest/preview). Works while the
 * monthly send is off. */
function DigestPreview({ enabled }: { enabled?: boolean }) {
  const preview = useMutation({
    mutationFn: async (variant: 'account' | 'subscriber') =>
      (await api.post('/admin/digest/preview', null, { params: { variant } })).data as
        { sent: boolean; count: number; items: number; month: string },
  })
  const btn = 'px-4 py-2 rounded-lg bg-primary text-white text-[13.5px] font-semibold hover:bg-primary/90 disabled:opacity-60'
  return (
    <section className="glass rounded-2xl p-5 mt-6">
      <div className="flex items-baseline justify-between gap-3 flex-wrap">
        <h2 className="text-lg font-bold">Monthly email</h2>
        {enabled !== undefined && (
          <span className={`text-[12.5px] font-mono px-2.5 py-1 rounded-lg border ${enabled ? 'border-success/60 text-success' : 'border-border/60 text-text-muted'}`}>
            Sending: {enabled ? 'on' : 'off'}
          </span>
        )}
      </div>
      <p className="mt-1.5 text-text-muted text-[13.5px]">
        {enabled
          ? 'Sending is on (DIGEST_ENABLED=true). Send yourself a preview to see this month’s email.'
          : 'Sending is off until DIGEST_ENABLED=true. Send yourself a preview first.'}
      </p>
      <div className="mt-4 flex gap-2 flex-wrap">
        <button type="button" className={btn} disabled={preview.isPending} onClick={() => preview.mutate('account')}>Send me a preview (account version)</button>
        <button type="button" className={btn} disabled={preview.isPending} onClick={() => preview.mutate('subscriber')}>Send me a preview (footer sign-up version)</button>
      </div>
      <div className="mt-3 text-[13px] min-h-[1.25rem]" aria-live="polite">
        {preview.isPending && <span className="text-text-muted">Sending…</span>}
        {!preview.isPending && preview.data && (
          <span className={preview.data.sent ? 'text-success' : 'text-warning'}>
            {preview.data.sent
              ? `Sent to your address: ${preview.data.month}, ${preview.data.count} new, ${preview.data.items} listed.`
              : 'Not sent (no address on your account, or sending to it is paused).'}
          </span>
        )}
        {!preview.isPending && preview.isError && <span className="text-danger">Couldn&apos;t send the preview.</span>}
      </div>
    </section>
  )
}

/** /admin-emails: the email dashboard is now the dashboard's Email tab. */
export function AdminEmailsRedirect() {
  return <Navigate to={rp('/rebrand/admin-dashboard?tab=email')} replace />
}

/** The Email tab body (no page header). Full admins only; viewers see the notice. */
export default function AdminEmailsTab() {
  const { isLoading, isAdmin, isViewer } = useAdminAccess()
  const [days, setDays] = useState(30)
  const { data, isError } = useEmailDash(days, isAdmin)

  if (isLoading) return <div className="py-16 text-center text-text-muted">Loading…</div>
  if (isViewer) return <ViewOnlyNotice />
  if (!isAdmin) return <div className="py-16 text-center"><h2 className="text-2xl font-extrabold">Admins only</h2></div>

  const t = data?.totals ?? {}
  const kinds = data?.kinds ?? []
  const shownDays = [...(data?.days ?? [])].reverse()

  return (
    <div>
      <DigestPreview enabled={data?.digest_enabled} />

      <h2 className="mt-10 text-lg font-bold">Sent email</h2>
      <p className="mt-2 text-text-muted text-[13.5px] max-w-[75ch]">
        Every email we send, by kind, and what Resend reported for it. Delivered, bounced and complained come from Resend&apos;s webhook, so they stay at zero until RESEND_WEBHOOK_SECRET is set. Sign-in links, watch and digest confirms and the setup email are counted but never tied to an address. Days are UTC.
      </p>
      <div className="mt-4 flex gap-1 font-mono text-[12px]" role="group" aria-label="Time window">
        {[7, 30, 90].map((d) => (
          <button key={d} type="button" onClick={() => setDays(d)} aria-pressed={days === d}
            className={`px-2.5 py-1 rounded-lg border ${days === d ? 'border-primary text-text' : 'border-border/60 text-text-muted hover:text-text'}`}>{d} days</button>
        ))}
      </div>

      {isError && <p className="mt-6 text-danger text-[13.5px]">Couldn&apos;t load email events.</p>}

      <div className="mt-6 grid grid-cols-2 sm:grid-cols-5 gap-3">
        {EMAIL_EVENTS.map(([k, label]) => <Stat key={k} label={label} value={data ? fmt(t[k]) : '…'} series={data?.series[k]} />)}
      </div>
      <p className="mt-2 text-[12.5px] text-text-muted">
        Held back (address paused): {fmt(t.suppressed)} · Delayed: {fmt(t.delayed)} · Addresses paused now: {fmt(data?.paused_addresses)}
      </p>

      <section className="mt-10">
        <h2 className="text-lg font-bold">By kind</h2>
        <div className="glass rounded-2xl p-5 mt-3 overflow-x-auto">
          {kinds.length === 0 ? <p className="text-text-muted text-[13px]">No emails in this window.</p> : (
            <table className="w-full text-[13px]">
              <thead><tr className="text-left font-mono text-[11px] uppercase tracking-wide text-text-muted/70">
                <th className="py-1.5 pr-3">Kind</th>
                {EMAIL_EVENTS.map(([k, label]) => <th key={k} className="py-1.5 px-2 text-right">{label}</th>)}
              </tr></thead>
              <tbody>
                {kinds.map((k) => (
                  <tr key={k} className="border-t border-border/40">
                    <td className="py-1.5 pr-3">{KIND_LABELS[k] ?? k}</td>
                    {EMAIL_EVENTS.map(([e]) => <td key={e} className="py-1.5 px-2 text-right tabular-nums">{fmt(data?.by_kind[k]?.[e])}</td>)}
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </section>

      <section className="mt-10">
        <h2 className="text-lg font-bold">Per day</h2>
        <div className="glass rounded-2xl p-5 mt-3 overflow-x-auto max-h-[420px] overflow-y-auto">
          <table className="w-full text-[13px]">
            <thead><tr className="text-left font-mono text-[11px] uppercase tracking-wide text-text-muted/70">
              <th className="py-1.5 pr-3">Day (UTC)</th>
              {EMAIL_EVENTS.map(([k, label]) => <th key={k} className="py-1.5 px-2 text-right">{label}</th>)}
            </tr></thead>
            <tbody>
              {shownDays.map((d) => {
                const i = data!.days.indexOf(d)
                return (
                  <tr key={d} className="border-t border-border/40">
                    <td className="py-1.5 pr-3 font-mono">{d}</td>
                    {EMAIL_EVENTS.map(([e]) => <td key={e} className="py-1.5 px-2 text-right tabular-nums">{fmt(data?.series[e]?.[i])}</td>)}
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      </section>

      <section className="mt-10">
        <h2 className="text-lg font-bold">Latest errors</h2>
        <div className="glass rounded-2xl p-5 mt-3 overflow-x-auto">
          {(data?.recent_errors.length ?? 0) === 0 ? <p className="text-text-muted text-[13px]">None in this window.</p> : (
            <table className="w-full text-[12.5px]">
              <thead><tr className="text-left font-mono text-[11px] uppercase tracking-wide text-text-muted/70">
                <th className="py-1.5 pr-3">When</th><th className="py-1.5 pr-3">Kind</th><th className="py-1.5 pr-3">What</th><th className="py-1.5 pr-3">Domain</th><th className="py-1.5 pr-3">Reason</th>
              </tr></thead>
              <tbody>
                {data!.recent_errors.map((r, i) => (
                  <tr key={i} className="border-t border-border/40">
                    <td className="py-1.5 pr-3 whitespace-nowrap">{new Date(r.at).toLocaleString()}</td>
                    <td className="py-1.5 pr-3">{KIND_LABELS[r.kind] ?? r.kind}</td>
                    <td className="py-1.5 pr-3">{r.event}</td>
                    <td className="py-1.5 pr-3 font-mono">{r.domain || '—'}</td>
                    <td className="py-1.5 pr-3 break-all">{r.error || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </section>
    </div>
  )
}
