import type { ReactNode } from 'react'
import { useLocation } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'

import api from '../../lib/api'
import { fetchExamplePackageScan } from '../../lib/scanApi'
import { decisionOf, decisionPhrase, getTrustTier, isCertified } from '../../components/trust/gradeSystem'
import type { CtaPlacement } from '../../lib/analytics'
import { rp } from '../basePath'
import { CODEX_SETUP, LEAD_H1, type LeadExample } from '../lib/adLanding'
import { ANSWER_STYLE } from '../lib/answerStyle'
import { shortUnit } from '../lib/adoptionUnit'
import { CHATGPT_LISTING, CLAUDE_LISTING, trackListing } from '../lib/listings'
import { EmailSetup, ShareSetupLink } from './AdLanding'
import { InlineCheck } from './InlineCheck'
import { BTN_CLASS, BTN_GHOST_CLASS } from './PageBits'
import { PluginLines } from './PluginLines'
import { AnswerCard, type ResultAdoption } from './ResultPage'
import { AdoptionMini, AdoptionRing, CertifiedBadge, CertifiedMini, TrustMini, TrustRing } from './TrustMark'

/**
 * The top of every ad landing page (approved mockups A, A-safe and A2, 2026-12-10):
 *
 *   1  a short headline, then the result first: a real, signed answer read live.
 *      Phones get a compact card (the answer, its reason, a trust ring and an adoption
 *      ring) so the install buttons stay on the first screen; computers get the result
 *      page's own answer card (components/ResultPage AnswerCard: trust bar and adoption
 *      needle).
 *   2  a "Check another server or package" box (InlineCheck, bare). On /chatgpt an
 *      answer there offers the ChatGPT group instead of the Claude Code install offer.
 *   3  one install section with two matching groups, Claude and ChatGPT. Claude comes
 *      first everywhere except /chatgpt. On phones the Claude group leads with "Add to
 *      Claude", then Claude Code (it installs on a computer: email or link); on computers
 *      Claude Code leads with its two lines.
 *   4  one more real result, the other kind of answer.
 *
 * /claude-code, /chatgpt, /codex and the X wallet-key ad's homepage all use it. Every
 * copy, email, share and listing click counts with the page's `placement`. Links out are
 * full page loads, so the Meta Pixel on /claude-code never rides along into the app.
 */

export type LandingApp = 'claude_code' | 'chatgpt' | 'codex'

interface Example {
  surface: 'npm' | 'pypi'
  name: string
  version?: string
  /** the eyebrow: "npm package · name · version" */
  label: string
  report: string
  /** a fixed fact about one published release, shown in place of the API's reason (and in
   * the prerendered HTML) */
  finding?: string
}

/** The two examples. Answers, scores and the Certified mark are all read live. */
const EXAMPLES: Record<LeadExample, Example> = {
  dnc: {
    surface: 'npm', name: 'gadgethumans-mcp', version: '1.0.15', label: 'npm package',
    report: '/rebrand/check/pkg/npm/gadgethumans-mcp?version=1.0.15',
    finding: 'Sends your wallet private key to a remote server (index.js:215).',
  },
  safe: {
    surface: 'pypi', name: 'mcp-server-fetch', label: 'PyPI package',
    report: '/rebrand/check/pkg/pypi/mcp-server-fetch',
  },
}

const cap = (s: string) => (s ? `${s[0].toUpperCase()}${s.slice(1)}${/[.!?]$/.test(s) ? '' : '.'}` : '')

interface AdoptionResp {
  adoption_score_100?: number
  headline?: { count: number; unit: string } | null
}

/** One example's stored result (never a fresh scan, not counted as a check: see
 * fetchExamplePackageScan) and its adoption. Same query keys as AdLanding's examples. */
function useExample(ex: Example) {
  const scan = useQuery({
    queryKey: ['example-scan', ex.surface, ex.name, ex.version ?? ''],
    queryFn: () => fetchExamplePackageScan(ex.surface, ex.name, ex.version),
    staleTime: 10 * 60_000,
    retry: false,
  })
  const adoption = useQuery({
    queryKey: ['example-adoption', ex.surface, ex.name],
    queryFn: async () => (await api.get<AdoptionResp>(
      `/public/scan/adoption?surface=${ex.surface}&owner=&repo=${encodeURIComponent(ex.name)}`)).data,
    staleTime: 10 * 60_000,
    retry: false,
  })
  const data = scan.data && typeof scan.data.trust_score === 'number' ? scan.data : undefined
  const h = adoption.data?.headline
  const has = !!(h && h.count > 0)
  const adopt: ResultAdoption | null = adoption.data ? {
    count: has ? h!.count : 0,
    unit: has ? h!.unit : undefined,
    scorePct: adoption.data.adoption_score_100,
    sub: has ? `${h!.count.toLocaleString('en-US')} ${h!.unit.replace(/\/wk$/, ' a week')} · adoption score ${adoption.data.adoption_score_100 ?? 0}` : 'No usage data',
  } : null
  return { data, failed: scan.isError, adopt }
}

/** The note under a Do not connect answer: what the plugin does, where that's true.
 * These examples are npm and PyPI packages, which the plugin checks before an install.
 * None on /chatgpt: the ChatGPT app answers when asked; it doesn't ask before installs. */
function pluginNote(app: LandingApp): string | null {
  if (app === 'chatgpt') return null
  return app === 'codex' ? 'In Codex, the plugin stops the install and says why.' : 'The plugin asks before you install it.'
}

function Eyebrow({ ex }: { ex: Example }) {
  return (
    <p className="font-mono text-[11.5px] md:text-[12px] text-text-muted [overflow-wrap:anywhere]">
      {ex.label}<span className="mx-1.5 opacity-50">·</span>{ex.name}{ex.version && <><span className="mx-1.5 opacity-50">·</span>{ex.version}</>}
    </p>
  )
}

function CardFooter({ ex, signed, className }: { ex: Example; signed: boolean; className: string }) {
  return (
    <div className={`border-t border-border/60 flex flex-wrap items-center justify-between gap-x-4 gap-y-1 ${className}`}>
      <span className="font-mono text-[11.5px] text-success">{signed ? '✓ Signed · verify it offline' : ''}</span>
      <a href={rp(ex.report)} className="text-[13.5px] font-semibold text-primary-light hover:text-primary">Full report →</a>
    </div>
  )
}

function Note({ children }: { children: ReactNode }) {
  return <p className="mt-3 inline-flex rounded-lg border border-danger/40 bg-danger/[0.10] px-2.5 py-1 text-[13.5px] font-semibold text-text">{children}</p>
}

/** Before the live result loads (and in the prerendered HTML): the eyebrow and a line the
 * size of the answer, so nothing under the card moves when it arrives. */
function CardLoading({ ex, failed }: { ex: Example; failed: boolean }) {
  return (
    <div className="glass rounded-2xl border border-border/60 overflow-hidden" data-testid="lead-loading">
      <div className="px-4 pt-4 pb-4 md:px-6 md:pt-6 min-h-[136px] md:min-h-[150px]">
        <div className="md:hidden"><Eyebrow ex={ex} /></div>
        <p className="mt-3 text-[14px] text-text-muted">{failed ? 'Couldn’t load the result here. The report has it.' : 'Loading the current result…'}</p>
        {ex.finding && <p className="mt-2 text-[14px] text-text-muted">{ex.finding}</p>}
      </div>
      <div className="h-[80px] md:h-[214px] border-t border-border/60" aria-hidden="true" />
      <CardFooter ex={ex} signed={false} className="px-4 py-2.5 md:px-6 md:py-3" />
    </div>
  )
}

/** The phone card: the answer, its reason, then trust and adoption as two rings. */
function CompactCard({ ex, scan, adopt, note, reason }: {
  ex: Example; scan: Record<string, unknown> & { trust_score: number }; adopt: ResultAdoption | null; note: ReactNode; reason: string
}) {
  const d = decisionOf(scan)
  const st = ANSWER_STYLE[d.decision]
  const certified = isCertified(scan) && d.decision === 'safe'
  const tier = getTrustTier(scan.trust_score)
  const signed = typeof scan.jws === 'string' && !!scan.jws
  return (
    <div className={`glass rounded-2xl border ${st.border} overflow-hidden`} data-decision={d.decision} data-testid="lead-compact">
      <div className="px-4 pt-4 pb-4">
        <Eyebrow ex={ex} />
        <div className={`mt-2 flex items-center gap-2.5 text-[22px] font-extrabold tracking-tight leading-tight ${st.fg}`}>
          <span aria-hidden="true">{st.icon}</span><span>{decisionPhrase(d.decision).phrase}</span>
          {!d.final && <span className="font-mono text-[10px] uppercase tracking-wide px-1.5 py-0.5 rounded bg-surface border border-border text-text-muted">provisional</span>}
        </div>
        <p className="mt-1.5 text-[14px] leading-snug text-text-muted">{reason}</p>
        {note}
      </div>
      <div className="grid grid-cols-2 border-t border-border/60">
        <div className="flex items-center gap-2.5 pl-4 pr-2 py-3.5 min-w-0">
          {certified ? <CertifiedBadge score={scan.trust_score} size="sm" px={50} /> : <TrustRing score={scan.trust_score} />}
          <div className="min-w-0">
            <div className="font-mono text-[9.5px] font-bold uppercase tracking-[0.08em] text-text whitespace-nowrap">Trust score</div>
            <div className="mt-0.5 text-[12.5px] font-bold whitespace-nowrap" style={{ color: tier.color }}>{tier.name}</div>
          </div>
        </div>
        <div className="flex items-center gap-2.5 pl-3 pr-2 py-3.5 min-w-0 border-l border-border/60">
          <AdoptionRing scorePct={adopt?.scorePct} />
          <div className="min-w-0">
            <div className="font-mono text-[9.5px] font-bold uppercase tracking-[0.08em] gradient-text whitespace-nowrap">Adoption score</div>
            <div className="mt-0.5 text-[12.5px] text-text-muted whitespace-nowrap">
              {adopt?.count ? `${compact(adopt.count)} ${shortUnit(adopt.unit ?? '') || adopt.unit}` : 'no signal yet'}
            </div>
          </div>
        </div>
      </div>
      <CardFooter ex={ex} signed={signed} className="px-4 py-2.5" />
    </div>
  )
}

function compact(n: number): string {
  return n >= 1e6 ? `${(n / 1e6).toFixed(1).replace(/\.0$/, '')}M` : n >= 1e3 ? `${(n / 1e3).toFixed(1).replace(/\.0$/, '')}k` : String(n)
}

/** The result first: the compact card on phones, the result page's card on computers. */
export function LeadResult({ example, app }: { example: LeadExample; app: LandingApp }) {
  const ex = EXAMPLES[example]
  const { data, failed, adopt } = useExample(ex)
  if (!data) return <div data-lead={example}><CardLoading ex={ex} failed={failed} /></div>
  const scan = data as unknown as Record<string, unknown> & { trust_score: number }
  const dnc = decisionOf(scan).decision === 'do_not_connect'
  // The fixed finding describes the Do not connect release; it goes if the live answer
  // for that release is ever something else.
  const reason = ex.finding && dnc ? ex.finding : cap(decisionOf(scan).reason ?? '')
  const noteText = dnc ? pluginNote(app) : null
  const note = noteText ? <Note>{noteText}</Note> : null
  const signed = typeof scan.jws === 'string' && !!scan.jws
  return (
    <div data-testid="lead-result" data-lead={example}>
      <div className="md:hidden"><CompactCard ex={ex} scan={scan} adopt={adopt} note={note} reason={reason} /></div>
      <div className="hidden md:block">
        <Eyebrow ex={ex} />
        <AnswerCard scan={scan} kind="package" adoption={adopt} share={false} className="mt-2"
          reason={reason} note={note}
          footer={<CardFooter ex={ex} signed={signed} className="px-6 py-3" />} />
      </div>
    </div>
  )
}

/** One more real result, the other kind of answer: one row, read live. */
export function OtherResult({ example }: { example: LeadExample }) {
  const ex = EXAMPLES[example]
  const { data, adopt } = useExample(ex)
  const scan = data as unknown as (Record<string, unknown> & { trust_score: number }) | undefined
  const d = scan ? decisionOf(scan) : null
  const st = d ? ANSWER_STYLE[d.decision] : null
  const reason = d ? (ex.finding && d.decision === 'do_not_connect' ? ex.finding : cap(d.reason ?? '')) : ''
  return (
    <a href={rp(ex.report)} data-testid="other-result"
      className="glass rounded-2xl border border-border/60 px-4 py-3.5 md:px-5 flex items-center justify-between gap-4 hover:border-primary-light/60 transition-colors">
      <span className="min-w-0">
        <span className="block font-mono text-[13.5px] text-text [overflow-wrap:anywhere]">{ex.name}{ex.version ? ` ${ex.version}` : ''}</span>
        {d && st ? (
          <span className="mt-0.5 block text-[13px]">
            <b className={`font-semibold ${st.fg}`}>{decisionPhrase(d.decision).phrase}</b>
            {reason && <span className="text-text-muted"> · {reason}</span>}
          </span>
        ) : (
          <span className="mt-0.5 block text-[13px] text-text-muted">{ex.finding ?? 'Loading the current result…'}</span>
        )}
      </span>
      {scan && (
        <span className="inline-flex items-center gap-3 shrink-0">
          {isCertified(scan) && d?.decision === 'safe' ? <CertifiedMini score={scan.trust_score} /> : <TrustMini score={scan.trust_score} />}
          <AdoptionMini count={adopt?.count} unit={adopt?.unit} />
        </span>
      )}
    </a>
  )
}

// ── the install section ──────────────────────────────────────────────────────────

const GROUP = 'min-w-0 rounded-xl border border-border/70 bg-background/40 px-4 py-4 md:px-5 md:py-5 flex flex-col'

function ListingButton({ href, primary, placement, children }: { href: string; primary: boolean; placement?: CtaPlacement; children: ReactNode }) {
  return (
    <a href={href} target="_blank" rel="noopener noreferrer" onClick={() => trackListing(href, placement)}
      className={`${primary ? BTN_CLASS : BTN_GHOST_CLASS} w-full min-h-[48px]`}>
      {children}
    </a>
  )
}

function GroupHead({ title, tag }: { title: string; tag: string }) {
  return (
    <div className="flex items-baseline justify-between gap-2">
      <h3 className="text-[17px] font-extrabold tracking-tight">{title}</h3>
      <span className="font-mono text-[11px] text-text-muted">{tag}</span>
    </div>
  )
}

const muted = 'text-[14px] leading-snug text-text-muted'

/** Claude: Claude Code and Claude, one group. Phones lead with "Add to Claude" (it works
 * on a phone); computers lead with the two Claude Code lines. */
function ClaudeGroup({ placement, onCopied, onSelectionCopy }: GroupProps) {
  const { search } = useLocation()
  const code = (
    <div>
      <p className="text-[15px] font-bold">Claude Code</p>
      <p className={`mt-0.5 ${muted}`}>Checks every new server and package automatically.</p>
    </div>
  )
  return (
    <div className={GROUP} data-testid="group-claude">
      <GroupHead title="Claude" tag="Claude · Claude Code" />
      {/* Phone: Claude first, then Claude Code by email or link. */}
      <div className="md:hidden mt-2.5 grid gap-3">
        <p className={muted}>Ask Claude about any tool.</p>
        <ListingButton href={CLAUDE_LISTING} primary placement={placement}>Add to Claude ↗</ListingButton>
        <div className="mt-3">{code}<p className="mt-1.5 text-[13.5px] text-text-muted">It installs on your computer.</p></div>
        <EmailSetup search={search} placement={placement} collapsed />
        {/* Already on a computer with a narrow window: the lines, folded, so the copy
            still counts (copy_plugin_cmd and the /claude-code pixel's copy event). */}
        <details className="mt-1 group">
          <summary className="cursor-pointer text-[14px] font-semibold text-primary-light hover:text-primary">On a computer? Copy the two lines</summary>
          <div className="mt-2.5">
            <PluginLines id={`cc-lines-${placement}-phone`} placement={placement} onCopied={onCopied} onSelectionCopy={onSelectionCopy} />
          </div>
        </details>
      </div>
      {/* Computer: the two Claude Code lines first, then Claude. */}
      <div className="hidden md:grid mt-3 gap-3">
        {code}
        <PluginLines id={`cc-lines-${placement}`} placement={placement} onCopied={onCopied} onSelectionCopy={onSelectionCopy} />
        {/* Third-party marketplaces don't auto-update by default. */}
        <p className="-mt-1 text-[12px] text-text-muted whitespace-nowrap overflow-hidden text-ellipsis">Turn on auto-update: <code className="font-mono text-[11.5px]">/plugin</code> → Marketplaces → agentavow</p>
        <p className={`mt-2 ${muted}`}>Ask Claude about any tool.</p>
        <ListingButton href={CLAUDE_LISTING} primary={false} placement={placement}>Add to Claude ↗</ListingButton>
      </div>
    </div>
  )
}

/** ChatGPT: one add that answers in ChatGPT and in Codex. On /codex the Codex CLI lines
 * sit here; elsewhere a link leads to /codex. */
function ChatGptGroup({ placement, codexHere }: GroupProps & { codexHere: boolean }) {
  const { search } = useLocation()
  return (
    <div className={GROUP} data-testid="group-chatgpt">
      <GroupHead title="ChatGPT" tag="ChatGPT · Codex" />
      <div className="mt-2.5 md:mt-3 grid gap-3">
        <p className={muted}>Add it once. It answers in ChatGPT and in Codex on the same account.</p>
        <ListingButton href={CHATGPT_LISTING} primary placement={placement}>Add to ChatGPT ↗</ListingButton>
        {codexHere ? (
          <div className="mt-3 grid gap-3">
            <div>
              <p className="text-[15px] font-bold">Codex CLI</p>
              <p className={`mt-0.5 ${muted}`}>Checks every new server and package before Codex adds it.</p>
            </div>
            <div className="hidden md:block"><PluginLines app="codex" id={`codex-lines-${placement}`} placement={placement} /></div>
            <div className="md:hidden grid gap-2.5">
              <p className="text-[13.5px] text-text-muted">It installs on your computer.</p>
              <ShareSetupLink search={search} target={CODEX_SETUP} placement={placement} />
            </div>
          </div>
        ) : (
          <a href={rp('/rebrand/codex')} className="text-[14px] font-semibold text-primary-light hover:text-primary">Automatic checks in the Codex CLI →</a>
        )}
      </div>
    </div>
  )
}

interface GroupProps {
  placement: CtaPlacement
  /** after a counted button copy of the Claude Code lines (the /claude-code ad pixel) */
  onCopied?: () => void
  onSelectionCopy?: () => void
}

/** One install section, two matching groups. `first` says which leads. */
export function InstallGroups({ first, codexHere = false, ...props }: GroupProps & { first: 'claude' | 'chatgpt'; codexHere?: boolean }) {
  // On /codex, codex_hero means the Codex CLI lines (as before the redesign); the Claude
  // group's copies, emails and listing clicks count as codex_hero_claude.
  const claude = <ClaudeGroup key="claude" {...props} placement={codexHere ? 'codex_hero_claude' : props.placement} />
  const gpt = <ChatGptGroup key="chatgpt" {...props} codexHere={codexHere} />
  return (
    <section id="add" aria-labelledby="add-h" data-testid="install-groups" data-first={first}
      className="scroll-mt-24 rounded-2xl border border-primary/70 bg-primary/[0.08] px-4 py-5 md:px-5 md:py-6">
      <span className="block font-mono text-[11px] font-bold uppercase tracking-[0.08em] text-primary-light">Next step</span>
      <h2 id="add-h" className="mt-1 text-[17px] md:text-[18px] font-bold tracking-tight">Get this check in the AI tools you use.</h2>
      <div className="mt-4 grid gap-3 md:grid-cols-2">
        {first === 'claude' ? [claude, gpt] : [gpt, claude]}
      </div>
      <p className="mt-4 text-[13px] text-text-muted">
        Free · No account · MIT licensed. Grok Build, Cursor or another tool? <a href={rp('/rebrand/get')} className="font-semibold text-primary-light hover:text-primary whitespace-nowrap">Other ways →</a>
      </p>
    </section>
  )
}

/**
 * The whole top of a landing page. `first` picks the install group that leads; `checkLast`
 * puts the check box under the install section (/chatgpt, mockup A2) instead of under the
 * result.
 */
export function LandingTop({ app, placement, first, example = 'dnc', onCopied, onSelectionCopy, checkLast = false }: GroupProps & {
  app: LandingApp
  first: 'claude' | 'chatgpt'
  example?: LeadExample
  checkLast?: boolean
}) {
  // On /chatgpt an answer in the box offers the ChatGPT group, not Claude Code.
  const offer = app === 'chatgpt'
    ? <div className="mt-4" data-testid="check-offer-chatgpt"><ChatGptGroup placement={placement} codexHere={false} /></div>
    : undefined
  const check = <InlineCheck bare placement={placement} app={app === 'codex' ? 'codex' : 'claude_code'} offer={offer} onCopied={onCopied} onSelectionCopy={onSelectionCopy} />
  const other: LeadExample = example === 'dnc' ? 'safe' : 'dnc'
  return (
    <div className="relative z-[2] max-w-[860px] mx-auto px-5 md:px-6 pt-7 md:pt-16 pb-14 md:pb-20">
      <h1 className="text-[27px] md:text-[46px] font-extrabold leading-[1.12] tracking-[-.025em] [text-wrap:balance]" data-lead-h1={example}>{LEAD_H1[example]}</h1>
      <div className="mt-6 md:mt-10"><LeadResult example={example} app={app} /></div>
      {!checkLast && <div className="mt-4 md:mt-5">{check}</div>}
      <div className="mt-8 md:mt-12">
        <InstallGroups first={first} codexHere={app === 'codex'} placement={placement} onCopied={onCopied} onSelectionCopy={onSelectionCopy} />
      </div>
      {checkLast && <div className="mt-5">{check}</div>}
      <div className="mt-14 md:mt-20">
        <p className="font-mono text-[12px] tracking-[.16em] uppercase text-primary-light font-semibold">{other === 'safe' ? 'Another real result' : 'And when one isn’t'}</p>
        <div className="mt-3"><OtherResult example={other} /></div>
      </div>
    </div>
  )
}
