/** Connect Reddit Ads: the admin pastes the Reddit app's App ID and Secret, selects
 * Connect, and Allows on Reddit. Reddit sends the browser back to the server's callback
 * (/api/v1/admin/ad-spend/reddit/callback), which redirects here with
 * ?reddit=connected (or reconnected / read_only after "Reconnect to allow edits") or
 * ?reddit=error&reason=…. The server keeps the secret and tokens
 * encrypted and never sends them back; this panel only ever sees status.
 * Full admins only (the server 403s everyone else). */
import { useEffect, useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useSearchParams } from 'react-router-dom'

import api from '../../lib/api'
import RedditCampaignsPanel from './AdminRedditCampaigns'

interface RedditStatus {
  status: 'not_connected' | 'pending' | 'choose_account' | 'connected'
  env_configured: boolean
  encryption_ready: boolean
  redirect_uri: string
  account_id?: string | null
  account_name?: string | null
  accounts?: { id: string; name: string }[]
  connected_at?: string | null
  last_sync_at?: string | null
  last_error?: string | null
  can_edit?: boolean
  edit_scope_missing?: boolean
}
interface SyncResult { status: string; rows: number | null; imported: number | null; error: string | null }

const REASONS: Record<string, string> = {
  state: 'The connect link expired or was already used. Select Connect again.',
  not_admin: 'The account that started the connect is no longer an admin.',
  not_started: 'No connect was waiting. Select Connect again.',
  denied: 'Reddit says Allow was not selected.',
  no_code: 'Reddit sent no code back. Select Connect again.',
  token_exchange: 'Reddit refused the App ID / Secret or the code. Check the Secret and that the app’s Redirect URL matches exactly, then connect again.',
  no_refresh_token: 'Reddit sent no long-lived token. Connect again.',
  crypto: 'The server could not read the saved Secret. Disconnect and connect again.',
  other_account: 'That Reddit login cannot see the connected ad account. Nothing changed; reconnect with the login that owns it.',
}
const OUTCOMES: Record<string, string> = {
  connected: 'Reddit Ads is connected.',
  reconnected: 'Reddit Ads is reconnected and can now edit campaigns.',
  read_only: 'Reddit Ads is reconnected, but Reddit allowed reading only. Reconnect and allow editing.',
}

const utc = (iso?: string | null) => (iso ? `${iso.slice(0, 10)} ${iso.slice(11, 16)} UTC` : 'never')
const input = 'bg-surface rounded-lg px-2 py-1 font-mono text-[12px]'
const btn = 'px-2.5 py-1 rounded-lg font-mono text-[12px] bg-primary/15 text-primary-light hover:bg-primary/25 disabled:opacity-50'
const detailOf = (e: unknown, fallback: string) => {
  const d = (e as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
  return typeof d === 'string' ? d : fallback
}

export default function RedditConnectPanel({ onSynced }: { onSynced?: () => void }) {
  const qc = useQueryClient()
  const [sp, setSp] = useSearchParams()
  // Back from Reddit: the outcome is read once from the URL, then dropped from it.
  const [notice, setNotice] = useState<{ ok: boolean; text: string } | null>(() => {
    const result = sp.get('reddit')
    if (!result) return null
    if (result in OUTCOMES) return { ok: result !== 'read_only', text: OUTCOMES[result] }
    return { ok: false, text: REASONS[sp.get('reason') || ''] ?? 'Reddit Ads could not be connected. Try again.' }
  })
  const [appId, setAppId] = useState('')
  const [secret, setSecret] = useState('')
  const [account, setAccount] = useState('')
  const [msg, setMsg] = useState<string | null>(null)
  const ref = useRef<HTMLDivElement>(null)

  const status = useQuery<RedditStatus>({
    queryKey: ['admin-reddit-connection'],
    queryFn: async () => (await api.get('/admin/ad-spend/reddit')).data,
  })
  const refresh = () => qc.invalidateQueries({ queryKey: ['admin-reddit-connection'] })

  useEffect(() => {
    if (!sp.get('reddit')) return
    const next = new URLSearchParams(sp)
    next.delete('reddit')
    next.delete('reason')
    setSp(next, { replace: true })
    ref.current?.scrollIntoView({ block: 'center' })
  }, [sp, setSp])

  const connect = useMutation<{ authorize_url: string }>({
    mutationFn: async () => (await api.post('/admin/ad-spend/reddit/connect', { client_id: appId.trim(), client_secret: secret.trim() })).data,
    onSuccess: (d) => {
      setSecret('')
      // Only ever leave for Reddit's own consent page.
      const u = new URL(d.authorize_url)
      if (u.protocol === 'https:' && u.hostname === 'www.reddit.com') window.location.assign(u.toString())
      else setMsg('unexpected consent URL')
    },
    onError: (e) => setMsg(detailOf(e, 'could not start the connection')),
  })
  const reconnect = useMutation<{ authorize_url: string }>({
    mutationFn: async () => (await api.post('/admin/ad-spend/reddit/reconnect')).data,
    onSuccess: (d) => {
      const u = new URL(d.authorize_url)
      if (u.protocol === 'https:' && u.hostname === 'www.reddit.com') window.location.assign(u.toString())
      else setMsg('unexpected consent URL')
    },
    onError: (e) => setMsg(detailOf(e, 'could not start the reconnect')),
  })
  const choose = useMutation({
    mutationFn: async () => (await api.post('/admin/ad-spend/reddit/account', { account_id: account.trim() })).data,
    onSuccess: () => { setMsg(null); refresh() },
    onError: (e) => setMsg(detailOf(e, 'could not save the ad account')),
  })
  const sync = useMutation<SyncResult>({
    mutationFn: async () => (await api.post('/admin/ad-spend/reddit/sync')).data,
    onSuccess: (d) => {
      setMsg(d.status === 'ok' ? `synced: ${d.rows ?? 0} rows, ${d.imported ?? 0} saved` : `sync failed: ${d.error ?? 'unknown error'}`)
      refresh(); onSynced?.()
    },
    onError: (e) => setMsg(detailOf(e, 'sync failed')),
  })
  const [confirmDisconnect, setConfirmDisconnect] = useState(false)
  const disconnect = useMutation({
    mutationFn: async () => (await api.delete('/admin/ad-spend/reddit')).data,
    onSuccess: () => { setMsg('disconnected'); setNotice(null); refresh() },
    onError: () => setMsg('could not disconnect'),
  })

  const s = status.data
  if (status.isError) return null
  return (
    <div ref={ref} className="glass rounded-2xl p-5 mt-3 text-[12.5px]">
      <div className="text-[11.5px] font-mono uppercase tracking-wide text-text-muted mb-2">Connect Reddit Ads · spend imports every 6 hours</div>
      {notice && <p className={`mb-2 ${notice.ok ? 'text-primary-light' : 'text-danger'}`}>{notice.text}</p>}
      {!s ? <p className="text-text-muted">Loading…</p> : s.status === 'connected' ? (
        <div className="space-y-1.5">
          <p>
            <span className="text-primary-light font-semibold">Connected</span>
            {' · '}ad account <span className="font-mono">{s.account_name?.trim() ? `${s.account_name.trim()} (${s.account_id})` : (s.account_id || 'unknown')}</span>
          </p>
          <p className="text-text-muted">Last sync: {utc(s.last_sync_at)}{s.last_error && <span className="text-danger"> · last error: {s.last_error}</span>}</p>
          {s.edit_scope_missing && (
            <p className="text-text-muted">This connection reads spend only. To change budgets, spend caps or pause campaigns here, reconnect once and select Allow on Reddit.</p>
          )}
          <div className="flex items-center gap-2 flex-wrap">
            <button className={btn} disabled={sync.isPending} onClick={() => { setMsg(null); sync.mutate() }}>{sync.isPending ? 'syncing…' : 'Sync now'}</button>
            {s.edit_scope_missing && (
              <button className={btn} disabled={reconnect.isPending} onClick={() => { setMsg(null); reconnect.mutate() }}>{reconnect.isPending ? 'opening Reddit…' : 'Reconnect to allow edits'}</button>
            )}
            {/* In-page confirm step (no native dialog, so browser automation can drive it). */}
            {confirmDisconnect ? (
              <span className="inline-flex items-center gap-2 flex-wrap">
                <span>Disconnect Reddit Ads? Spend already imported stays.</span>
                <button className="px-2.5 py-1 rounded-lg font-mono text-[12px] bg-danger/15 text-danger hover:bg-danger/25 disabled:opacity-50" disabled={disconnect.isPending}
                  onClick={() => { setConfirmDisconnect(false); disconnect.mutate() }}>Confirm disconnect</button>
                <button className="px-2.5 py-1 rounded-lg font-mono text-[12px] text-text-muted hover:text-text" onClick={() => setConfirmDisconnect(false)}>Cancel</button>
              </span>
            ) : (
              <button className="px-2.5 py-1 rounded-lg font-mono text-[12px] text-text-muted hover:text-danger disabled:opacity-50" disabled={disconnect.isPending}
                onClick={() => setConfirmDisconnect(true)}>Disconnect</button>
            )}
            {msg && <span className="text-text-muted">{msg}</span>}
          </div>
          <RedditCampaignsPanel />
        </div>
      ) : s.status === 'choose_account' ? (
        <div className="space-y-2">
          <p>Reddit allowed the connection. Pick the ad account to import spend from.</p>
          {s.last_error && <p className="text-danger">{s.last_error}</p>}
          <form className="flex items-center gap-2 flex-wrap" onSubmit={(e) => { e.preventDefault(); choose.mutate() }}>
            {s.accounts && s.accounts.length > 0 ? (
              <select value={account} onChange={(e) => setAccount(e.target.value)} aria-label="Ad account" className={input}>
                <option value="">choose…</option>
                {s.accounts.map((a) => <option key={a.id} value={a.id}>{a.name ? `${a.name} (${a.id})` : a.id}</option>)}
              </select>
            ) : (
              <input value={account} onChange={(e) => setAccount(e.target.value)} placeholder="ad account id (from Reddit Ads Manager)" aria-label="Ad account id" className={`${input} min-w-[18rem]`} />
            )}
            <button type="submit" className={btn} disabled={!account.trim() || choose.isPending}>Use this account</button>
            <button type="button" className="px-2.5 py-1 rounded-lg font-mono text-[12px] text-text-muted hover:text-danger" onClick={() => disconnect.mutate()}>Cancel</button>
            {msg && <span className="text-text-muted">{msg}</span>}
          </form>
        </div>
      ) : (
        <div className="space-y-2">
          <p className="text-text-muted">
            Not connected{s.status === 'pending' ? ' (a connect was started but Allow did not finish)' : ''}.
            {s.env_configured && ' The server settings still sync Reddit spend until you connect here.'}
          </p>
          <ol className="list-decimal pl-5 text-text-muted space-y-0.5">
            <li>In Reddit Ads → Business → Developer Portal, create an app with Redirect URL exactly <span className="font-mono text-text select-all">{s.redirect_uri}</span></li>
            <li>Paste its App ID and Secret here and select Connect.</li>
            <li>Select Allow on Reddit’s page. You come back here when it is done.</li>
          </ol>
          {!s.encryption_ready && <p className="text-danger">The server has no encryption key (WEBHOOK_ENCRYPTION_KEY), so it cannot store the Secret yet.</p>}
          <form className="flex items-center gap-2 flex-wrap" onSubmit={(e) => { e.preventDefault(); setMsg(null); connect.mutate() }}>
            <input value={appId} onChange={(e) => setAppId(e.target.value)} placeholder="App ID" aria-label="Reddit App ID" autoComplete="off" spellCheck={false} className={`${input} min-w-[14rem]`} />
            <input type="password" value={secret} onChange={(e) => setSecret(e.target.value)} placeholder="Secret" aria-label="Reddit app Secret" autoComplete="new-password" spellCheck={false} className={`${input} min-w-[16rem]`} />
            <button type="submit" className={btn} disabled={!appId.trim() || !secret.trim() || connect.isPending || !s.encryption_ready}>{connect.isPending ? 'opening Reddit…' : 'Connect'}</button>
            {msg && <span className="text-text-muted">{msg}</span>}
          </form>
        </div>
      )}
    </div>
  )
}
