/** Reddit campaigns: the connected ad account's campaigns with their daily budget,
 * spend cap, status and ads, and the controls to change them (set the daily budget,
 * remove the spend cap, pause or resume, launch a paused ad, New ad). Every change goes through the server
 * (/api/v1/admin/reddit-ads/…), which holds the Reddit token, checks the $5–$200/day
 * bounds and audit-logs the before and after. Full admins only. */
import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'

import api from '../../lib/api'
import NewAdForm, { LaunchButton } from './AdminRedditNewAd'

interface Ad {
  id: string
  name: string
  configured_status: string | null
  effective_status: string | null
  created_here?: boolean
  can_launch: boolean
}
interface AdGroup {
  id: string
  name: string
  configured_status: string | null
  effective_status: string | null
  goal_type: string | null
  daily_budget_usd: number | null
  budget_editable: boolean
  is_campaign_budget_optimization: boolean
  type: string
  ads: Ad[]
}
interface Campaign {
  id: string
  name: string
  objective: string | null
  configured_status: string | null
  effective_status: string | null
  budget_target: 'campaign' | 'ad_group' | 'per_ad_group' | 'lifetime_budget' | 'no_ad_groups'
  daily_budget_usd: number | null
  spend_cap_usd: number | null
  can_pause: boolean
  can_resume: boolean
  ad_groups: AdGroup[]
}
interface CampaignList {
  connected: boolean
  can_edit: boolean
  edit_blocked_reason: string | null
  daily_budget_min_usd: number
  daily_budget_max_usd: number
  campaigns: Campaign[]
}
interface Change { changed: boolean; before: Record<string, unknown>; after: Record<string, unknown> }

const KEY = ['admin-reddit-campaigns']
const input = 'bg-surface rounded-lg px-2 py-1 font-mono text-[12px] w-24'
const btn = 'px-2.5 py-1 rounded-lg font-mono text-[12px] bg-primary/15 text-primary-light hover:bg-primary/25 disabled:opacity-50'
const quiet = 'px-2.5 py-1 rounded-lg font-mono text-[12px] text-text-muted hover:text-text disabled:opacity-50'
const dollars = (n: number | null | undefined) => (n == null ? '—' : `$${n.toFixed(2)}`)
const detailOf = (e: unknown, fallback: string) => {
  const d = (e as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
  return typeof d === 'string' ? d : fallback
}
// One key per admin action, so a retried request is not applied twice (ADR 0007).
const once = () => ({ headers: { 'Idempotency-Key': crypto.randomUUID() } })

const BUDGET_NOTE: Record<Campaign['budget_target'], string> = {
  campaign: '',
  ad_group: '',
  per_ad_group: 'per ad group',
  lifetime_budget: 'lifetime budget',
  no_ad_groups: 'no ad groups',
}

/** "Set daily budget": type the new $/day, then confirm a step that shows old and new. */
function BudgetEditor({ label, current, path, min, max, disabled, onDone }: {
  label: string; current: number | null; path: string; min: number; max: number
  disabled: boolean; onDone: (msg: string) => void
}) {
  const [value, setValue] = useState('')
  const [confirming, setConfirming] = useState(false)
  const n = Number(value)
  const valid = value.trim() !== '' && Number.isFinite(n) && n >= min && n <= max && Math.round(n * 100) === n * 100
  const set = useMutation<Change>({
    mutationFn: async () => (await api.post(path, { daily_budget_usd: n }, once())).data,
    onSuccess: () => { setConfirming(false); setValue(''); onDone(`${label}: daily budget is now ${dollars(n)}/day`) },
    onError: (e) => { setConfirming(false); onDone(detailOf(e, 'could not set the daily budget')) },
  })
  if (confirming) {
    return (
      <span className="inline-flex items-center gap-2 flex-wrap">
        <span>Change {label}’s daily budget from <b>{dollars(current)}/day</b> to <b>{dollars(n)}/day</b>?</span>
        <button className={btn} disabled={set.isPending} onClick={() => set.mutate()}>{set.isPending ? 'saving…' : 'Confirm'}</button>
        <button className={quiet} disabled={set.isPending} onClick={() => setConfirming(false)}>Cancel</button>
      </span>
    )
  }
  return (
    <form className="inline-flex items-center gap-1.5" onSubmit={(e) => { e.preventDefault(); if (valid) setConfirming(true) }}>
      <input type="number" inputMode="decimal" min={min} max={max} step="0.01" value={value} disabled={disabled}
        onChange={(e) => setValue(e.target.value)} placeholder={`$${min}–${max}`} aria-label={`New daily budget for ${label}, US dollars`} className={input} />
      <button type="submit" className={btn} disabled={disabled || !valid}>Set daily budget</button>
    </form>
  )
}

function CampaignRow({ c, list, onDone }: { c: Campaign; list: CampaignList; onDone: (msg: string) => void }) {
  const qc = useQueryClient()
  const locked = !list.can_edit
  const after = (msg: string) => { onDone(msg); qc.invalidateQueries({ queryKey: KEY }) }
  const removeCap = useMutation<Change>({
    mutationFn: async () => (await api.post(`/admin/reddit-ads/campaigns/${encodeURIComponent(c.id)}/spend-cap`, { spend_cap_usd: null }, once())).data,
    onSuccess: () => after(`${c.name}: spend cap removed`),
    onError: (e) => after(detailOf(e, 'could not remove the spend cap')),
  })
  const status = useMutation<Change, unknown, 'ACTIVE' | 'PAUSED'>({
    mutationFn: async (s) => (await api.post(`/admin/reddit-ads/campaigns/${encodeURIComponent(c.id)}/status`, { status: s }, once())).data,
    onSuccess: (_d, s) => after(`${c.name}: ${s === 'PAUSED' ? 'paused' : 'resumed'}`),
    onError: (e) => after(detailOf(e, 'could not change the status')),
  })
  // In-page confirm step (no native dialog) for Remove spend cap, Pause and Resume.
  const [asking, setAsking] = useState<'cap' | 'pause' | 'resume' | null>(null)
  const name = c.name || c.id
  const QUESTION = {
    cap: <>Remove the <b>{dollars(c.spend_cap_usd)}</b> spend cap on {name}? It can then spend without a lifetime limit.</>,
    pause: <>Pause {name}?</>,
    resume: <>Resume {name}? It starts spending again.</>,
  }
  const busy = removeCap.isPending || status.isPending
  const confirmAsk = () => {
    const what = asking
    setAsking(null)
    if (what === 'cap') removeCap.mutate()
    else if (what === 'pause') status.mutate('PAUSED')
    else if (what === 'resume') status.mutate('ACTIVE')
  }
  const shownStatus = c.effective_status && c.effective_status !== c.configured_status
    ? `${(c.configured_status || '').toLowerCase()} (${c.effective_status.toLowerCase().replace(/_/g, ' ')})`
    : (c.configured_status || 'unknown').toLowerCase()
  const budgetHere = c.budget_target === 'campaign' || c.budget_target === 'ad_group'
  return (
    <li className="py-2 border-t border-border/40 first:border-t-0 space-y-1">
      <div className="flex items-baseline gap-2 flex-wrap">
        <span className="font-semibold">{c.name || c.id}</span>
        <span className={`font-mono text-[11.5px] ${c.configured_status === 'ACTIVE' ? 'text-primary-light' : 'text-text-muted'}`}>{shownStatus}</span>
        {c.objective && <span className="font-mono text-[11.5px] text-text-muted">{c.objective.toLowerCase().replace(/_/g, ' ')}</span>}
      </div>
      <div className="text-text-muted">
        Daily budget: <span className="text-text font-mono">{budgetHere ? `${dollars(c.daily_budget_usd)}/day` : BUDGET_NOTE[c.budget_target]}</span>
        {' · '}Spend cap: <span className="text-text font-mono">{c.spend_cap_usd == null ? 'none' : dollars(c.spend_cap_usd)}</span>
      </div>
      <div className="flex items-center gap-2 flex-wrap">
        {budgetHere && (
          <BudgetEditor label={c.name || c.id} current={c.daily_budget_usd} min={list.daily_budget_min_usd} max={list.daily_budget_max_usd}
            path={`/admin/reddit-ads/campaigns/${encodeURIComponent(c.id)}/daily-budget`} disabled={locked} onDone={after} />
        )}
        {asking === null && c.spend_cap_usd != null && (
          <button className={quiet} disabled={locked || removeCap.isPending} onClick={() => setAsking('cap')}>
            Remove spend cap
          </button>
        )}
        {asking === null && c.can_pause && (
          <button className={quiet} disabled={locked || status.isPending} onClick={() => setAsking('pause')}>Pause</button>
        )}
        {asking === null && c.can_resume && (
          <button className={btn} disabled={locked || status.isPending} onClick={() => setAsking('resume')}>Resume</button>
        )}
        {asking !== null && (
          <span className="inline-flex items-center gap-2 flex-wrap">
            <span>{QUESTION[asking]}</span>
            <button className={btn} disabled={busy} onClick={confirmAsk}>{busy ? 'saving…' : 'Confirm'}</button>
            <button className={quiet} disabled={busy} onClick={() => setAsking(null)}>Cancel</button>
          </span>
        )}
      </div>
      {c.ad_groups.some((g) => g.ads.length > 0) && (
        <ul className="pl-4 space-y-1">
          {c.ad_groups.flatMap((g) => g.ads.map((a) => (
            <li key={a.id} className="flex items-center gap-2 flex-wrap">
              <span className="text-text-muted">{g.name || g.id} ›</span>
              <span>{a.name || a.id}</span>
              <span className={`font-mono text-[11.5px] ${a.configured_status === 'ACTIVE' ? 'text-primary-light' : 'text-text-muted'}`}>
                {(a.effective_status || a.configured_status || 'unknown').toLowerCase().replace(/_/g, ' ')}
              </span>
              {a.can_launch && !locked && <LaunchButton adId={a.id} adName={a.name || a.id} onDone={onDone} />}
            </li>
          )))}
        </ul>
      )}
      {c.budget_target === 'per_ad_group' && (
        <ul className="pl-4 space-y-1">
          {c.ad_groups.filter((g) => g.configured_status !== 'ARCHIVED' && g.configured_status !== 'DELETED').map((g) => (
            <li key={g.id} className="flex items-center gap-2 flex-wrap">
              <span>{g.name || g.id}</span>
              <span className="font-mono text-text-muted">{g.budget_editable ? `${dollars(g.daily_budget_usd)}/day` : 'lifetime budget'}</span>
              {g.budget_editable && (
                <BudgetEditor label={g.name || g.id} current={g.daily_budget_usd} min={list.daily_budget_min_usd} max={list.daily_budget_max_usd}
                  path={`/admin/reddit-ads/ad-groups/${encodeURIComponent(g.id)}/daily-budget`} disabled={locked} onDone={after} />
              )}
            </li>
          ))}
        </ul>
      )}
    </li>
  )
}

export default function RedditCampaignsPanel() {
  const [msg, setMsg] = useState<string | null>(null)
  const q = useQuery<CampaignList>({
    queryKey: KEY,
    queryFn: async () => (await api.get('/admin/reddit-ads/campaigns')).data,
    staleTime: 60_000,
  })
  const list = q.data
  return (
    <div className="mt-3 pt-3 border-t border-border/40">
      <div className="text-[11.5px] font-mono uppercase tracking-wide text-text-muted mb-1">Reddit campaigns</div>
      {q.isLoading ? <p className="text-text-muted">Loading…</p>
        : q.isError ? <p className="text-danger">{detailOf(q.error, 'Could not read the campaigns from Reddit.')}</p>
          : !list?.connected ? <p className="text-text-muted">Not connected.</p>
            : (
              <>
                {!list.can_edit && list.edit_blocked_reason && <p className="text-danger mb-1">{list.edit_blocked_reason}</p>}
                {list.can_edit && <p className="text-text-muted mb-1">Daily budgets ${list.daily_budget_min_usd}–${list.daily_budget_max_usd}/day. Every change is logged.</p>}
                {msg && <p className="text-text-muted mb-1">{msg}</p>}
                {list.campaigns.length === 0 ? <p className="text-text-muted">No campaigns in this ad account.</p> : (
                  <ul>{list.campaigns.map((c) => <CampaignRow key={c.id} c={c} list={list} onDone={setMsg} />)}</ul>
                )}
                {list.can_edit && <NewAdForm campaigns={list.campaigns} />}
              </>
            )}
    </div>
  )
}
