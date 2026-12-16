import { useEffect, useId, useRef, useState, type ReactNode } from 'react'
import { useQuery } from '@tanstack/react-query'

import { decisionOf, decisionPhrase, isCertified } from '../../components/trust/gradeSystem'
import { trackCheckSubmit, trackResultView, type CtaPlacement } from '../../lib/analytics'
import { fetchTargetScan, ScanStillCheckingError } from '../../lib/scanApi'
import { rp } from '../basePath'
import { CLAUDE_CODE_CHIPS, routeCheckInput, type CheckTarget } from '../lib/checkRoute'
import type { ResultKind } from '../lib/resultPage'
import { inSnapshot } from '../lib/snapshot'
import { InstallOffer } from './InstallOffer'
import { CertifiedBadge } from './TrustMark'
import type { PluginApp } from './PluginLines'

/**
 * The check box in the /claude-code and /codex heroes (landing-conversion proposal
 * 2026-11-30, Option 3, mockup 3b): a visitor tries a check on a server they already
 * use, and the answer shows on this page. It never navigates: /claude-code loads the ad
 * pixel, and every link out of it is a full page load (see ClaudeCode.tsx).
 *
 * Input routing is the homepage's (lib/checkRoute.ts). The scan is the report pages' own
 * request, with the same 202 "checking" polling (lib/scanApi.ts getScan). A run counts
 * as check_submit and the answer as result_view, both tagged with the page's
 * `placement` (`claude_code_hero` by default, `codex_hero` on /codex); the install offer
 * under the answer counts its copies, emails and shares with the same tag, and shows the
 * lines for `app` (Claude Code by default, Codex on /codex). On phones the offer leaves
 * out its email and share buttons (`phoneSetup={false}`): both heroes already show them.
 * Nothing runs or counts
 * until someone submits, so the prerendered page sends nothing.
 */

type InlineTarget = Exclude<CheckTarget, { kind: 'erc8004' }>

const KIND: Record<InlineTarget['kind'], ResultKind> = {
  package: 'package', mcp: 'mcp', repo: 'repo', skill: 'skill', a2a: 'a2a',
}

/** What the answer line calls the tool. */
function targetLabel(t: InlineTarget): string {
  switch (t.kind) {
    case 'package': return `${t.surface}:${t.name}`
    case 'mcp': {
      try {
        const u = new URL(t.endpoint)
        return u.hostname + (u.pathname !== '/' ? u.pathname : '')
      } catch {
        return 'this MCP server'
      }
    }
    case 'repo':
    case 'skill': return `${t.owner}/${t.repo}`
    case 'a2a': return 'this agent card'
  }
}

const TONE = {
  safe: { text: 'text-success', icon: '✓', bg: 'bg-success/15', border: 'border-success/40' },
  review: { text: 'text-warning', icon: '!', bg: 'bg-warning/15', border: 'border-warning/40' },
  do_not_connect: { text: 'text-danger', icon: '✕', bg: 'bg-danger/15', border: 'border-danger/40' },
} as const

const sentence = (s: string) => (s ? `${s[0].toUpperCase()}${s.slice(1)}${/[.!?]$/.test(s) ? '' : '.'}` : '')

function errorText(error: unknown): string {
  if (error instanceof ScanStillCheckingError) {
    return 'Still checking. The first check of this one is taking longer than usual, and it keeps running on our side. Try again in a minute.'
  }
  const status = (error as { response?: { status?: number } })?.response?.status
  if (status === 429) return 'Too many checks from here just now. Try again in a minute.'
  if (status === 404 || status === 422 || status === 400) return 'We couldn’t find that one. Check the name or link.'
  return 'We couldn’t check that just now.'
}

export function InlineCheck({ onCopied, onSelectionCopy, placement = 'claude_code_hero', chips = CLAUDE_CODE_CHIPS, app = 'claude_code', bare = false, offer, heading = 'See it work on a server you use', placeholder = 'URL, package or repo', skillRepos = false }: {
  /** the install offer's counted copy (the page's ad pixel) */
  onCopied?: () => void
  onSelectionCopy?: () => void
  /** tags check_submit, result_view and the install offer's CTAs */
  placement?: CtaPlacement
  /** the "Try:" examples under the box */
  chips?: { label: string; input: string }[]
  /** whose install lines the offer under the answer shows */
  app?: PluginApp
  /** The landing pages' "Check another server or package" box (components/LandingTop):
   * the box alone, no heading or examples. The install offer still follows an answer, so
   * its copy counts where the visitor is looking. */
  bare?: boolean
  /** The box's heading and placeholder (not the bare box). /skills-security asks for a
   * skill's repo instead of a server. */
  heading?: string
  placeholder?: string
  /** A bare GitHub repo (owner/name or its github.com link) is checked as agent skills
   * (`skill:owner/name`), so the answer is the skills' answer the report page leads with. */
  skillRepos?: boolean
  /** Shown under an answer in place of the Claude Code install offer (/chatgpt shows its
   * ChatGPT group here). */
  offer?: ReactNode
}) {
  const inputId = useId()
  const [value, setValue] = useState('')
  const [run, setRun] = useState<{ target: InlineTarget; path: string } | null>(null)
  const [message, setMessage] = useState<{ text: string; href?: string } | null>(null)
  // The path whose scan answered 202: a slow earlier check never marks a newer one.
  const [slowPath, setSlowPath] = useState<string | null>(null)
  const outRef = useRef<HTMLDivElement>(null)

  const submit = (input: string) => {
    const typed = input.trim()
    const repo = skillRepos ? typed.match(/^(?:(?:https?:\/\/)?(?:www\.)?github\.com\/)?([\w-]+\/[\w.-]+?)(?:\.git)?\/?$/i) : null
    const v = repo ? `skill:${repo[1]}` : typed
    setMessage(null)
    if (!v) {
      setMessage({ text: skillRepos ? 'Paste the GitHub repo that holds the skill, as owner/name.' : 'Paste an MCP server URL, an npm or PyPI package, or a GitHub repo.' })
      return
    }
    const route = routeCheckInput(v)
    if ('notice' in route) { setRun(null); setMessage({ text: route.notice }); return }
    const t = route.target
    if (!t) {
      setRun(null)
      setMessage({ text: 'We can’t check that as typed. Paste an MCP server URL (https://…), an npm or PyPI package (npm:name, or its npmjs.com or pypi.org link), or a GitHub repo (owner/name).' })
      return
    }
    if (t.kind === 'erc8004') {
      setRun(null)
      setMessage({ text: 'On-chain agents get their answer on the report page.', href: rp(route.path) })
      return
    }
    // Counted only when a check actually runs (not hints or notices).
    if (!inSnapshot()) trackCheckSubmit(placement)
    setSlowPath(null)
    setRun({ target: t, path: route.path })
  }

  const { data: scan, error, isFetching, refetch } = useQuery({
    queryKey: ['inline-check', placement, run?.path ?? ''],
    queryFn: () => { const p = run!.path; return fetchTargetScan(run!.target, () => setSlowPath(p)) },
    enabled: !!run,
    retry: 0,
    staleTime: 10 * 60_000,
    // An answer on screen stays put: no background refetch, flicker or second result_view.
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
  })
  const slow = !!run && slowPath === run.path
  const answered = !!run && !!scan && typeof scan.trust_score === 'number' && !isFetching

  // One result_view per answer shown (a new target, or a retry that answers).
  useEffect(() => {
    if (answered && !inSnapshot()) trackResultView(placement)
  }, [answered, run?.path, placement])

  // On a phone the answer lands under the fold: bring its top into view (no jump when it's
  // already on screen).
  useEffect(() => {
    if (!answered) return
    const el = outRef.current
    if (el && el.getBoundingClientRect().top > window.innerHeight - 80) {
      el.scrollIntoView({ behavior: 'smooth', block: 'start' })
    }
  }, [answered, run?.path])

  const d = answered ? decisionOf(scan) : null
  const tone = d ? TONE[d.decision] ?? TONE.review : null

  return (
    <section aria-labelledby={`${inputId}-h`} data-testid="inline-check"
      className={bare ? '' : 'glass rounded-2xl border border-border/60 px-4 py-3.5 md:px-5 md:py-4'}>
      {bare ? (
        <h2 id={`${inputId}-h`} className="sr-only">Check another server or package</h2>
      ) : (
        <>
          <h2 id={`${inputId}-h`} className="text-[16px] font-bold tracking-tight">{heading}</h2>
          <p className="mt-0.5 text-[13.5px] text-text-muted">Free, no account. The answer shows right here.</p>
        </>
      )}
      <form onSubmit={(e) => { e.preventDefault(); submit(value) }} className={`${bare ? '' : 'mt-2.5 '}flex gap-2`}>
        <label htmlFor={inputId} className="sr-only">MCP server URL, package or GitHub repo to check</label>
        <input
          id={inputId}
          value={value}
          onChange={(e) => setValue(e.target.value)}
          placeholder={bare ? 'Check another server or package' : placeholder}
          autoComplete="off"
          autoCapitalize="none"
          spellCheck={false}
          className={`flex-1 min-w-0 rounded-xl border border-border bg-background font-mono text-text placeholder:font-sans placeholder:text-text-muted outline-none focus:border-primary-light ${bare ? 'px-3.5 md:px-4 py-3 text-[14.5px] md:text-[15px]' : 'min-h-[44px] px-3.5 py-[10px] text-[14.5px]'}`}
        />
        <button type="submit" disabled={isFetching}
          className={bare
            ? 'shrink-0 font-semibold text-[15px] px-4 md:px-5 py-3 rounded-xl border border-border text-text hover:border-primary-light hover:text-primary-light transition-colors whitespace-nowrap disabled:opacity-70'
            : 'shrink-0 min-h-[44px] font-semibold text-[15px] px-4 md:px-5 py-[10px] rounded-xl border border-primary-light text-primary-light hover:bg-primary/10 transition-colors whitespace-nowrap disabled:opacity-70'}>
          {bare ? 'Check' : 'Check it'}
        </button>
      </form>
      {!bare && <div className="mt-2 flex flex-wrap items-center gap-x-2 gap-y-1.5 text-[12.5px] text-text-muted">
        <span>Try:</span>
        {chips.map((c) => (
          <button key={c.label} type="button" title={c.input}
            onClick={() => { setValue(c.input); submit(c.input) }}
            className="relative rounded-full border border-border px-2.5 py-[3px] text-[13px] after:absolute after:-inset-y-[9px] after:inset-x-0 after:content-[''] text-text hover:border-primary-light hover:text-primary-light transition-colors">
            {c.label}
          </button>
        ))}
      </div>}

      {message && (
        <p role="alert" className="mt-3 text-[13.5px] text-warning">
          {message.text}{message.href && <> <a href={message.href} className="font-semibold text-primary-light hover:text-primary">Open the report →</a></>}
        </p>
      )}

      {run && !message && (
        <div ref={outRef} aria-live="polite" className="mt-3 scroll-mt-20">
          {isFetching && (
            <p role="status" className="flex items-center gap-2 text-[14px] text-text-muted">
              <span className="inline-block w-3.5 h-3.5 rounded-full border-2 border-primary-light border-t-transparent animate-spin" aria-hidden="true" />
              {slow ? 'Checking, this can take about a minute.' : `Checking ${targetLabel(run.target)}…`}
            </p>
          )}
          {!isFetching && (error || (scan && !answered)) && (
            <div role="alert" className="text-[13.5px] text-warning">
              {errorText(error)}{' '}
              <button type="button" onClick={() => { setSlowPath(null); void refetch() }} className="font-semibold text-primary-light hover:text-primary underline underline-offset-2">Try again</button>
            </div>
          )}
          {answered && d && tone && (
            <>
              <div className={`rounded-xl border ${tone.border} bg-background/60 px-3.5 py-3`}>
                <div className="grid grid-cols-[22px_1fr] gap-x-2.5">
                  <span className={`mt-[2px] w-[22px] h-[22px] rounded-full inline-grid place-items-center text-[12px] font-extrabold ${tone.text} ${tone.bg}`} aria-hidden="true">{tone.icon}</span>
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
                      <b className={`text-[16px] font-bold ${tone.text}`}>{decisionPhrase(d.decision).phrase}</b>
                      {/* Certified is the rosette, never a text tag. */}
                      {isCertified(scan) && <CertifiedBadge score={scan.trust_score} size="sm" className="self-center" />}
                      {!d.final && <span className="font-mono text-[10.5px] uppercase tracking-wide px-1.5 py-0.5 rounded bg-surface border border-border text-text-muted">provisional</span>}
                    </div>
                    <p className="mt-0.5 font-mono text-[12.5px] text-text-muted [overflow-wrap:anywhere]">{targetLabel(run.target)} · trust score {scan.trust_score}/100</p>
                    {d.reason && <p className="mt-1 text-[14px] text-text">{sentence(d.reason)}</p>}
                    {/* Full page load on purpose: the ad pixel stays on this page. */}
                    <a href={rp(run.path)} className="mt-1.5 inline-block text-[13.5px] font-semibold text-primary-light hover:text-primary">See the full report →</a>
                  </div>
                </div>
              </div>
              {offer ?? (
                <InstallOffer kind={KIND[run.target.kind]} decision={d.decision} placement={placement} app={app}
                  otherHref={rp('/rebrand/get')} onCopied={onCopied} onSelectionCopy={onSelectionCopy}
                  phoneSetup={false} />
              )}
            </>
          )}
        </div>
      )}
    </section>
  )
}
