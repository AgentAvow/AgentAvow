/** Reddit "New ad": pick an ad group (or duplicate one first), upload the image, write
 * the headline, pick the call to action and the agentavow.com destination, preview,
 * then Create (paused) and Launch. The server checks everything again (image type,
 * size and dimensions, the headline, the CTA list and the destination allowlist),
 * holds the Reddit token, and audit-logs every create and launch. In-page confirms
 * only. Full admins only. */
import { useEffect, useMemo, useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'

import api from '../../lib/api'

export interface NewAdGroup {
  id: string
  name: string
  configured_status: string | null
  is_campaign_budget_optimization: boolean
  type: string
}
export interface NewAdCampaign { id: string; name: string; ad_groups: NewAdGroup[] }

interface Options {
  profiles: { id: string; name: string }[]
  calls_to_action: string[]
  headline_max: number
  image_max_bytes: number
  image_sizes: string[]
  destination_host: string
  lead_values: string[]
  daily_budget_min_usd: number
  daily_budget_max_usd: number
}
interface Uploaded { image_id: string; sha256: string; width: number; height: number; bytes: number }
interface Created { id: string; name: string; post_id: string; ad_group_id: string; configured_status: string; destination_url: string }
interface Duplicated { id: string; name: string; configured_status: string }
export interface Launched { changed: boolean; ad_group_activated: boolean; campaign_status: string | null }

const CAMPAIGNS_KEY = ['admin-reddit-campaigns']
const field = 'bg-surface rounded-lg px-2 py-1 font-mono text-[12px]'
const btn = 'px-2.5 py-1 rounded-lg font-mono text-[12px] bg-primary/15 text-primary-light hover:bg-primary/25 disabled:opacity-50'
const quiet = 'px-2.5 py-1 rounded-lg font-mono text-[12px] text-text-muted hover:text-text disabled:opacity-50'
const detailOf = (e: unknown, fallback: string) => {
  const d = (e as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
  return typeof d === 'string' ? d : fallback
}
const once = () => ({ 'Idempotency-Key': crypto.randomUUID() })
const live = (g: NewAdGroup) => g.configured_status !== 'ARCHIVED' && g.configured_status !== 'DELETED' && g.type === 'MANUAL'

/** The same rule the server applies; the server's answer is the one that counts. */
function destinationProblem(raw: string, host: string, leads: string[]): string | null {
  let u: URL
  try { u = new URL(raw) } catch { return 'not a URL' }
  if (u.protocol !== 'https:') return 'must use https'
  if (u.host !== host || u.username || u.password) return `must be on ${host}`
  if (u.hash || raw.includes('#')) return 'no #fragment'
  if (!/^\/[A-Za-z0-9/._~-]{0,200}$/.test(u.pathname) || u.pathname.includes('//')) return 'path not allowed'
  const seen = new Set<string>()
  for (const [k, v] of u.searchParams) {
    if (seen.has(k)) return `repeats ${k}`
    seen.add(k)
    if (k === 'lead') { if (!leads.includes(v)) return 'lead must be safe or dnc' }
    else if (!/^utm_[a-z0-9_]{1,30}$/.test(k)) return `query key ${k} not allowed`
    else if (!/^[A-Za-z0-9._~-]{1,100}$/.test(v)) return `${k} value not allowed`
  }
  return null
}

function imageSize(file: File): Promise<{ w: number; h: number }> {
  return new Promise((resolve, reject) => {
    const url = URL.createObjectURL(file)
    const img = new Image()
    img.onload = () => { resolve({ w: img.naturalWidth, h: img.naturalHeight }); URL.revokeObjectURL(url) }
    img.onerror = () => { reject(new Error('unreadable')); URL.revokeObjectURL(url) }
    img.src = url
  })
}

/** "Duplicate from…": a new ad group with the source's targeting, bidding and
 * schedule, a new name and daily budget; created paused. */
function Duplicate({ groups, opts, onCreated }: {
  groups: { g: NewAdGroup; label: string }[]; opts: Options; onCreated: (id: string, msg: string) => void
}) {
  const qc = useQueryClient()
  const [source, setSource] = useState('')
  const [name, setName] = useState('')
  const [budget, setBudget] = useState('')
  const [confirming, setConfirming] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const src = groups.find((x) => x.g.id === source)?.g
  const cbo = !!src?.is_campaign_budget_optimization
  const n = Number(budget)
  const budgetOk = cbo || (budget.trim() !== '' && Number.isFinite(n) && n >= opts.daily_budget_min_usd
    && n <= opts.daily_budget_max_usd && Math.round(n * 100) === n * 100)
  const valid = !!src && name.trim().length >= 3 && name.trim().length <= 200 && budgetOk
  const dup = useMutation<Duplicated>({
    mutationFn: async () => (await api.post(`/admin/reddit-ads/ad-groups/${encodeURIComponent(source)}/duplicate`,
      { name: name.trim(), daily_budget_usd: cbo ? null : n }, { headers: once() })).data,
    onSuccess: (d) => {
      setConfirming(false); setName(''); setBudget(''); setError(null)
      qc.invalidateQueries({ queryKey: CAMPAIGNS_KEY })
      onCreated(d.id, `Ad group “${d.name}” created (paused).`)
    },
    onError: (e) => { setConfirming(false); setError(detailOf(e, 'could not duplicate the ad group')) },
  })
  return (
    <div className="space-y-1.5 pl-3 border-l border-border/40">
      <div className="flex items-center gap-2 flex-wrap">
        <select className={field} value={source} onChange={(e) => setSource(e.target.value)} aria-label="Ad group to duplicate">
          <option value="">Duplicate from…</option>
          {groups.map(({ g, label }) => <option key={g.id} value={g.id}>{label}</option>)}
        </select>
        <input className={`${field} w-48`} value={name} maxLength={200} onChange={(e) => setName(e.target.value)} placeholder="New ad group name" aria-label="New ad group name" />
        {!cbo && (
          <input className={`${field} w-28`} type="number" inputMode="decimal" step="0.01" min={opts.daily_budget_min_usd} max={opts.daily_budget_max_usd}
            value={budget} onChange={(e) => setBudget(e.target.value)} placeholder={`$${opts.daily_budget_min_usd}–${opts.daily_budget_max_usd}/day`} aria-label="New ad group daily budget, US dollars" />
        )}
        {cbo && <span className="text-text-muted">budget is the campaign’s</span>}
      </div>
      {confirming ? (
        <span className="inline-flex items-center gap-2 flex-wrap">
          <span>Create ad group <b>{name.trim()}</b>, a copy of {src?.name}{cbo ? '' : <> at <b>${n.toFixed(2)}/day</b></>}, paused?</span>
          <button className={btn} disabled={dup.isPending} onClick={() => dup.mutate()}>{dup.isPending ? 'creating…' : 'Confirm'}</button>
          <button className={quiet} disabled={dup.isPending} onClick={() => setConfirming(false)}>Cancel</button>
        </span>
      ) : (
        <button className={btn} disabled={!valid} onClick={() => setConfirming(true)}>Duplicate ad group</button>
      )}
      {error && <p className="text-danger">{error}</p>}
    </div>
  )
}

/** "Launch": in-page confirm, then the ad (and its paused ad group) go ACTIVE. */
export function LaunchButton({ adId, adName, onDone }: { adId: string; adName: string; onDone: (msg: string) => void }) {
  const qc = useQueryClient()
  const [confirming, setConfirming] = useState(false)
  const launch = useMutation<Launched>({
    mutationFn: async () => (await api.post(`/admin/reddit-ads/ads/${encodeURIComponent(adId)}/launch`, null, { headers: once() })).data,
    onSuccess: (d) => {
      setConfirming(false)
      qc.invalidateQueries({ queryKey: CAMPAIGNS_KEY })
      const paused = d.campaign_status && d.campaign_status !== 'ACTIVE'
      onDone(`${adName}: launched${d.ad_group_activated ? ' (its ad group too)' : ''}.${paused ? ' The campaign is paused: Resume it to start spending.' : ''}`)
    },
    onError: (e) => { setConfirming(false); onDone(detailOf(e, 'could not launch the ad')) },
  })
  if (!confirming) return <button className={btn} onClick={() => setConfirming(true)}>Launch</button>
  return (
    <span className="inline-flex items-center gap-2 flex-wrap">
      <span>Launch <b>{adName}</b>? It goes live, and its ad group too if paused. It starts spending once the campaign is active.</span>
      <button className={btn} disabled={launch.isPending} onClick={() => launch.mutate()}>{launch.isPending ? 'launching…' : 'Confirm'}</button>
      <button className={quiet} disabled={launch.isPending} onClick={() => setConfirming(false)}>Cancel</button>
    </span>
  )
}

export default function NewAdForm({ campaigns }: { campaigns: NewAdCampaign[] }) {
  const qc = useQueryClient()
  const [open, setOpen] = useState(false)
  const opts = useQuery<Options>({
    queryKey: ['admin-reddit-new-ad'],
    queryFn: async () => (await api.get('/admin/reddit-ads/new-ad')).data,
    enabled: open,
    staleTime: 300_000,
  })
  const groups = useMemo(() => campaigns.flatMap((c) => c.ad_groups.filter(live)
    .map((g) => ({ g, label: `${c.name || c.id} › ${g.name || g.id}` }))), [campaigns])
  const [mode, setMode] = useState<'existing' | 'duplicate'>('existing')
  const [groupId, setGroupId] = useState('')
  const [file, setFile] = useState<File | null>(null)
  const [preview, setPreview] = useState<string | null>(null)
  const [fileError, setFileError] = useState<string | null>(null)
  const [headline, setHeadline] = useState('')
  const [cta, setCta] = useState('Learn More')
  const [url, setUrl] = useState('https://agentavow.com/?utm_source=reddit&utm_medium=paid')
  const [profileId, setProfileId] = useState('')
  const [msg, setMsg] = useState<string | null>(null)
  const [created, setCreated] = useState<Created | null>(null)
  // The upload for the current file (re-sent only when the file changes), and one
  // Idempotency-Key per submission: a retry of the same form replays the first answer
  // instead of creating a second ad.
  const [uploaded, setUploaded] = useState<Uploaded | null>(null)
  const submission = useRef<{ sig: string; key: string } | null>(null)

  useEffect(() => () => { if (preview) URL.revokeObjectURL(preview) }, [preview])

  const o = opts.data
  const pickFile = async (f: File | null) => {
    setFile(null); setFileError(null); setUploaded(null)
    setPreview(null)
    if (!f || !o) return
    if (f.type !== 'image/png' && f.type !== 'image/jpeg') { setFileError('PNG or JPEG only'); return }
    if (f.size > o.image_max_bytes) { setFileError('over 3 MB'); return }
    try {
      const { w, h } = await imageSize(f)
      if (!o.image_sizes.includes(`${w}x${h}`)) { setFileError(`${w}x${h}; must be ${o.image_sizes.join(' or ')}`); return }
    } catch { setFileError('could not read the image'); return }
    setFile(f)
    setPreview(URL.createObjectURL(f))
  }

  const urlProblem = o ? destinationProblem(url, o.destination_host, o.lead_values) : null
  const headlineOk = headline.trim().length > 0 && headline.trim().length <= (o?.headline_max ?? 300) && !/[\r\n]/.test(headline)
  const needProfile = (o?.profiles.length ?? 0) > 1
  const ready = !!o && !!groupId && !!file && headlineOk && !urlProblem && (!needProfile || !!profileId)

  const create = useMutation<Created>({
    mutationFn: async () => {
      let up = uploaded
      if (!up) {
        up = (await api.post('/admin/reddit-ads/images', file, { headers: { 'Content-Type': file!.type } })).data as Uploaded
        setUploaded(up)
      }
      const body = {
        ad_group_id: groupId, image_id: up.image_id, headline: headline.trim(), call_to_action: cta,
        destination_url: url, profile_id: needProfile ? profileId : null,
      }
      const sig = JSON.stringify(body)
      if (submission.current?.sig !== sig) submission.current = { sig, key: crypto.randomUUID() }
      // Above the server's 100 s cap, so the server's answer (or its 504) arrives first.
      return (await api.post('/admin/reddit-ads/ads', body,
        { headers: { 'Idempotency-Key': submission.current.key }, timeout: 115_000 })).data
    },
    onSuccess: (d) => { setCreated(d); setMsg(null); submission.current = null; qc.invalidateQueries({ queryKey: CAMPAIGNS_KEY }) },
    onError: (e) => {
      // The held image expired (30 minutes): upload it again on the next try.
      if ((e as { response?: { status?: number } })?.response?.status === 404) setUploaded(null)
      setMsg(detailOf(e, 'could not create the ad'))
    },
  })

  if (!open) return <button className={`${btn} mt-2`} onClick={() => setOpen(true)}>New ad</button>
  if (opts.isLoading) return <p className="text-text-muted mt-2">Loading…</p>
  if (opts.isError || !o) return <p className="text-danger mt-2">{detailOf(opts.error, 'Could not load the New ad options.')}</p>

  const reset = () => { setCreated(null); setFile(null); setUploaded(null); setPreview(null); setHeadline(''); setMsg(null); submission.current = null }
  const host = (() => { try { return new URL(url).host } catch { return o.destination_host } })()

  return (
    <div className="mt-3 pt-3 border-t border-border/40 space-y-2">
      <div className="flex items-center gap-2">
        <div className="text-[11.5px] font-mono uppercase tracking-wide text-text-muted">New ad</div>
        <button className={quiet} onClick={() => setOpen(false)}>Close</button>
      </div>
      {created ? (
        <div className="space-y-1.5">
          <p>Created <b>{created.name}</b> (paused) → <span className="font-mono">{created.destination_url}</span></p>
          <div className="flex items-center gap-2 flex-wrap">
            <LaunchButton adId={created.id} adName={created.name} onDone={setMsg} />
            <button className={quiet} onClick={reset}>Another ad</button>
          </div>
          {msg && <p className="text-text-muted">{msg}</p>}
        </div>
      ) : (
        <>
          <div className="flex items-center gap-3 flex-wrap">
            <label className="inline-flex items-center gap-1"><input type="radio" checked={mode === 'existing'} onChange={() => setMode('existing')} /> Ad group</label>
            <label className="inline-flex items-center gap-1"><input type="radio" checked={mode === 'duplicate'} onChange={() => setMode('duplicate')} /> Duplicate from…</label>
          </div>
          {mode === 'duplicate' && (
            <Duplicate groups={groups} opts={o} onCreated={(id, m) => { setGroupId(id); setMode('existing'); setMsg(m) }} />
          )}
          <select className={field} value={groupId} onChange={(e) => setGroupId(e.target.value)} aria-label="Ad group for the new ad">
            <option value="">Pick an ad group…</option>
            {groups.map(({ g, label }) => <option key={g.id} value={g.id}>{label}{g.configured_status === 'PAUSED' ? ' (paused)' : ''}</option>)}
          </select>
          {needProfile && (
            <select className={`${field} ml-2`} value={profileId} onChange={(e) => setProfileId(e.target.value)} aria-label="Post as profile">
              <option value="">Post as…</option>
              {o.profiles.map((p) => <option key={p.id} value={p.id}>u/{p.name || p.id}</option>)}
            </select>
          )}
          <div className="flex items-center gap-2 flex-wrap">
            <input type="file" accept="image/png,image/jpeg" aria-label="Ad image, PNG or JPEG"
              onChange={(e) => { void pickFile(e.target.files?.[0] ?? null) }} className="font-mono text-[12px]" />
            <span className="text-text-muted">{o.image_sizes.join(' or ')}, PNG or JPEG, up to 3 MB</span>
            {fileError && <span className="text-danger">{fileError}</span>}
          </div>
          <div className="flex items-center gap-2 flex-wrap">
            <input className={`${field} w-[28rem] max-w-full`} value={headline} maxLength={o.headline_max} onChange={(e) => setHeadline(e.target.value)} placeholder="Headline" aria-label="Headline" />
            <span className="font-mono text-text-muted">{headline.trim().length}/{o.headline_max}</span>
            <select className={field} value={cta} onChange={(e) => setCta(e.target.value)} aria-label="Call to action">
              {o.calls_to_action.map((c) => <option key={c} value={c}>{c}</option>)}
            </select>
          </div>
          <div className="flex items-center gap-2 flex-wrap">
            <input className={`${field} w-[32rem] max-w-full`} value={url} onChange={(e) => setUrl(e.target.value)} aria-label="Destination URL" />
            {urlProblem && <span className="text-danger">{urlProblem}</span>}
          </div>
          <p className="text-text-muted">Destination: https://{o.destination_host}/… with only utm_* and lead=safe|dnc.</p>
          {(preview || headline) && (
            <div className="max-w-sm rounded-lg border border-border/60 overflow-hidden" aria-label="Ad preview">
              <div className="px-3 py-2 text-[11.5px] text-text-muted">u/{(needProfile ? o.profiles.find((p) => p.id === profileId)?.name : o.profiles[0]?.name) || 'agentavow'} · Promoted</div>
              <div className="px-3 pb-2 font-semibold">{headline.trim() || 'Headline'}</div>
              {preview && <img src={preview} alt="Ad image preview" className="w-full block" />}
              <div className="flex items-center justify-between px-3 py-2">
                <span className="font-mono text-[11.5px] text-text-muted">{host}</span>
                <span className="px-2.5 py-1 rounded-full bg-primary/20 text-primary-light text-[12px]">{cta}</span>
              </div>
            </div>
          )}
          <div className="flex items-center gap-2 flex-wrap">
            <button className={btn} disabled={!ready || create.isPending} onClick={() => create.mutate()}>
              {create.isPending ? 'creating… (Reddit makes the post; this can take a minute)' : 'Create (paused)'}
            </button>
          </div>
          {msg && <p className="text-text-muted">{msg}</p>}
        </>
      )}
    </div>
  )
}
