import { useId, useState } from 'react'
import { Link } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'

import api from '../../lib/api'
import { fetchExamplePackageScan } from '../../lib/scanApi'
import { decisionOf, isCertified } from '../../components/trust/gradeSystem'
import { trackCta, type CtaPlacement } from '../../lib/analytics'
import { rp } from '../basePath'
import { adTags, setupUrl } from '../lib/adLanding'
import { BTN_CLASS, BTN_GHOST_CLASS } from './PageBits'

/**
 * The pieces the ad landings share: the phone path to Claude Code (email me the setup,
 * get the link; used by components/LandingTop and the result pages' install offer) and
 * /codex's live one-package-two-versions example.
 */

async function writeClipboard(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text)
    return true
  } catch {
    return false
  }
}

/** What a shared link is for: the Claude Code setup unless a page passes its own (/codex). */
export interface SetupTarget {
  page: string
  title: string
  text: string
  /** No "Email me the setup" beside the button, so its label drops "instead". */
  alone?: boolean
}

const CLAUDE_CODE_SETUP: SetupTarget = {
  page: '/claude-code',
  title: 'AgentAvow for Claude Code',
  text: 'Set up AgentAvow in Claude Code on my computer',
}

/** "Get the link": opens the share sheet where the phone has one (Web Share API), copies otherwise. */
export function ShareSetupLink({ search, className = '', target = CLAUDE_CODE_SETUP, placement }: { search: string; className?: string; target?: SetupTarget; placement?: CtaPlacement }) {
  // No share sheet (most computers, the prerender): copy instead.
  const [canShare] = useState(() => typeof navigator !== 'undefined' && typeof navigator.share === 'function')
  const [state, setState] = useState<'idle' | 'copied' | 'manual'>('idle')
  const url = setupUrl(search, target.page)
  const onClick = async () => {
    if (canShare) {
      try {
        await navigator.share({ title: target.title, text: target.text, url })
        trackCta('share_link', placement)
        return
      } catch (e) {
        // Closed the sheet: nothing to do. Any other failure falls back to copying.
        if ((e as { name?: string })?.name === 'AbortError') return
      }
    }
    if (await writeClipboard(url)) {
      trackCta('share_link', placement)
      setState('copied')
      window.setTimeout(() => setState('idle'), 2000)
    } else {
      setState('manual')
    }
  }
  return (
    <div className={className}>
      <button type="button" onClick={onClick} className={`${BTN_GHOST_CLASS} w-full`}>
        {state === 'copied' ? 'Link copied' : `Get the link${target.alone ? '' : ' instead'}`}
      </button>
      {state === 'manual' && (
        <p role="status" className="mt-1.5 text-[12.5px] text-text-muted [overflow-wrap:anywhere]">
          This browser blocked copying. The link: <span className="font-mono text-text select-all">{url}</span>
        </p>
      )}
    </div>
  )
}

/**
 * "Email me the setup": one fixed email with the two install commands and a link back
 * to /claude-code that keeps the ad's tags. The address isn't kept (see
 * src/api/send_setup_router.py). The no-email option sits right under the button.
 */
/** `share={false}` leaves out "Get the link instead" so a page can place it elsewhere.
 * `collapsed` starts as one "Email me the setup" button that opens the form (the
 * landing pages' phone install section, so the buttons stay on the first screen). */
export function EmailSetup({ search, label = 'Email me the setup', placement, share = true, collapsed = false }: { search: string; label?: string; placement?: CtaPlacement; share?: boolean; collapsed?: boolean }) {
  const inputId = useId()
  const [open, setOpen] = useState(!collapsed)
  const [email, setEmail] = useState('')
  const [state, setState] = useState<'idle' | 'sending' | 'sent' | 'error'>('idle')
  const [error, setError] = useState('')
  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (state === 'sending') return
    setState('sending')
    setError('')
    try {
      await api.post('/public/send-setup', { email: email.trim(), utm: adTags(search) })
      trackCta('email_setup', placement)
      setState('sent')
    } catch (err) {
      const status = (err as { response?: { status?: number } })?.response?.status
      setError(status === 422 ? 'That email address doesn\'t look right.'
        : status === 429 ? 'Too many requests for now. Get the link instead.'
          : 'We couldn\'t send it just now. Get the link instead.')
      setState('error')
    }
  }
  if (!open) {
    return (
      <div className="grid gap-2.5">
        <button type="button" onClick={() => setOpen(true)} className={`${BTN_GHOST_CLASS} w-full`}>{label}</button>
        {share && <ShareSetupLink search={search} placement={placement} />}
      </div>
    )
  }
  return (
    <div>
      {state === 'sent' ? (
        <p role="status" className="rounded-xl border border-success/40 bg-success/[0.08] px-4 py-3 text-[14.5px] text-text">
          <b className="text-success">Sent.</b> Open it on your computer and paste the two lines into Claude Code.
        </p>
      ) : (
        <form onSubmit={submit} className="grid gap-2">
          <label htmlFor={inputId} className="sr-only">Your email</label>
          <input
            id={inputId}
            type="email"
            inputMode="email"
            autoComplete="email"
            required
            maxLength={254}
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="you@example.com"
            autoFocus={collapsed}
            className="w-full rounded-xl border border-border bg-background px-4 py-[11px] text-[15.5px] text-text placeholder:text-text-muted outline-none focus:border-primary-light"
          />
          <button type="submit" disabled={state === 'sending'} className={`${BTN_CLASS} w-full disabled:opacity-70`}>
            {state === 'sending' ? 'Sending…' : label}
          </button>
          {error && <p role="alert" className="text-[13px] text-warning">{error}</p>}
        </form>
      )}
      <p className="mt-1.5 text-[12.5px] leading-snug text-text-muted">We send one email with the setup. We don&apos;t keep your address or add you to a list.</p>
      {share && <ShareSetupLink search={search} className="mt-2.5" placement={placement} />}
    </div>
  )
}

type Answer = 'safe' | 'review' | 'dnc'
const TONE: Record<Answer, { text: string; icon: string; bg: string; phrase: string }> = {
  safe: { text: 'text-success', icon: '✓', bg: 'bg-success/15', phrase: 'Safe to connect' },
  review: { text: 'text-warning', icon: '!', bg: 'bg-warning/15', phrase: 'Review before you connect' },
  dnc: { text: 'text-danger', icon: '✕', bg: 'bg-danger/15', phrase: 'Do not connect' },
}
const ANSWER_OF: Record<string, Answer> = { safe: 'safe', review: 'review', do_not_connect: 'dnc' }

/** What a row shows once its live result is in. */
interface LiveResult {
  answer: Answer
  score: number
  certified: boolean
  /** the answer can still change (the sandbox hasn't finished), as result pages say */
  provisional: boolean
  /** the API's reason, as a sentence, plus the registry's archived / deprecated notice */
  why: string
  version: string
}

const sentence = (s: string) => (s ? `${s[0].toUpperCase()}${s.slice(1)}${/[.!?]$/.test(s) ? '' : '.'}` : '')

/**
 * One example's live result: the stored result the report page also serves
 * (fetchExamplePackageScan: never a scan inline, not counted as a check, a short time
 * budget). Until it loads, and in the prerendered HTML (which doesn't fetch it), the row
 * shows no answer and no score.
 */
function useLiveExample(surface: string, name: string, version?: string): { result?: LiveResult; failed: boolean } {
  const { data, isError } = useQuery({
    queryKey: ['example-scan', surface, name, version ?? ''],
    queryFn: () => fetchExamplePackageScan(surface, name, version),
    staleTime: 10 * 60_000,
    retry: false,
  })
  if (!data || typeof data.trust_score !== 'number') return { failed: isError }
  const d = decisionOf(data)
  const answer = ANSWER_OF[d.decision] ?? 'review'
  const dep = typeof data.deprecation === 'string' ? data.deprecation : ''
  const notice = !dep ? '' : /archived/i.test(dep) ? ' Archived by its maintainer.' : ' Marked deprecated by its maintainer.'
  return {
    result: {
      answer,
      score: data.trust_score,
      certified: isCertified(data),
      provisional: !d.final,
      why: `${sentence(d.reason)}${notice}`,
      version: data.package_version ?? '',
    },
    failed: false,
  }
}

/** The wallet-key example: one old release that reads Do not connect, and the latest. */
const WALLET_PKG = 'gadgethumans-mcp'
const WALLET_OLD = '1.0.15'

/**
 * A report link. On /claude-code (`full`) it's a full page load, like that page's other
 * links, so the Meta Pixel loaded there never rides along into the app (see the Meta Pixel loader).
 */
function ReportLink({ to, full, className, children }: { to: string; full: boolean; className: string; children: React.ReactNode }) {
  return full
    ? <a href={rp(to)} className={className}>{children}</a>
    : <Link to={rp(to)} className={className}>{children}</Link>
}

/** The answer and score, or, until they load, a line the same size (so nothing under the
 * card moves when they arrive). */
function AnswerSlot({ live, failed, compact }: { live?: LiveResult; failed: boolean; compact?: boolean }) {
  if (live) {
    const t = TONE[live.answer]
    return (
      <>
        <span className={`text-[14.5px] font-bold ${t.text}`}>{t.phrase}{live.certified ? ' · Certified' : ''}</span>
        {live.provisional && <span className="font-mono text-[10.5px] uppercase tracking-wide px-1.5 py-0.5 rounded bg-surface border border-border text-text-muted">provisional</span>}
        <span className="text-[12.5px] text-text-muted">· {compact ? '' : 'trust score '}{live.score}</span>
      </>
    )
  }
  return (
    // As wide as the longest answer with its score ("Review before you connect · 00"),
    // so the row wraps the same way before and after it loads. Width only, no stand-in text.
    <span className="inline-block min-w-[min(100%,15.5rem)] text-[12.5px] leading-[21px] text-text-muted">
      {failed ? 'Couldn’t load the result here. The report has it.' : 'Loading the current result…'}
    </span>
  )
}

function Row({ name, live, failed, dnc, children, report, compact }: {
  name: string; live?: LiveResult; failed: boolean
  /** a row whose story is a Do not connect release: tinted and shown in full while loading too */
  dnc?: boolean
  children?: React.ReactNode; report: string; compact?: boolean
}) {
  const answer = live?.answer
  const t = answer ? TONE[answer] : null
  const red = dnc ? answer === undefined || answer === 'dnc' : answer === 'dnc'
  // Compact (/claude-code): Safe and Review rows are one line; each name links to its report.
  const body = children ?? live?.why
  const showBody = !!body && (!compact || red)
  return (
    <li className={`grid grid-cols-[22px_1fr] gap-x-2.5 gap-y-1 px-4 ${compact ? 'py-2.5' : 'py-3.5'} ${red ? 'bg-danger/[0.07]' : ''}`}>
      <span className={`mt-[1px] w-[22px] h-[22px] rounded-full inline-grid place-items-center text-[12px] font-extrabold ${t ? `${t.text} ${t.bg}` : 'text-text-muted bg-surface-hover'}`} aria-hidden="true">{t ? t.icon : '·'}</span>
      <div className="min-w-0">
        <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
          {compact
            ? <ReportLink to={report} full className="font-mono text-[13.5px] text-text [overflow-wrap:anywhere] underline decoration-border underline-offset-2 hover:text-primary-light">{name}</ReportLink>
            : <span className="font-mono text-[13.5px] text-text [overflow-wrap:anywhere]">{name}</span>}
          <AnswerSlot live={live} failed={failed} compact={compact} />
        </div>
        {showBody && <div className={`${compact ? 'mt-0.5' : 'mt-1'} text-[13.5px] text-text-muted`}>{body}</div>}
        {!compact && !body && <div className="mt-1 min-h-[20px]" aria-hidden="true" />}
        {!compact && <Link to={rp(report)} className="mt-1 inline-block text-[13px] font-semibold text-primary-light hover:text-primary">See the report →</Link>}
      </div>
    </li>
  )
}

/**
 * /codex: one package, two versions. The 1.0.15 finding is a fact about one fixed
 * published release, so it is static (and in the prerendered HTML); both answers and
 * scores, and the latest version's number, are read live like WalletAdExamples'. Links
 * are full page loads, like the rest of /codex.
 */
export function CodexVersionExample() {
  const old = useLiveExample('npm', WALLET_PKG, WALLET_OLD)
  const latest = useLiveExample('npm', WALLET_PKG)
  const stillDnc = !old.result || old.result.answer === 'dnc'
  const v = latest.result?.version
  return (
    <div className="glass rounded-2xl border border-border/60 overflow-hidden text-left" data-testid="codex-version-example">
      <div className="px-4 py-2.5 border-b border-border/60 text-[12.5px] font-semibold text-text-muted">Real results and trust scores, read live from each report</div>
      <ul className="divide-y divide-border/60">
        <Row name={`${WALLET_PKG} ${WALLET_OLD}`} live={old.result} failed={old.failed} dnc compact
          report={`/rebrand/check/pkg/npm/${WALLET_PKG}?version=${WALLET_OLD}`}>
          <p>Sends your wallet private key over the network (index.js:215).</p>
          {stillDnc && <p className="mt-1.5 rounded-lg bg-danger/[0.10] px-2.5 py-1.5 text-[13px] text-text">In Codex, the plugin stops a <code className="font-mono text-[12.5px]">codex mcp add</code> of this version and tells you why.</p>}
        </Row>
        <Row name={v ? `${WALLET_PKG} ${v} (latest)` : `${WALLET_PKG} (latest)`} live={latest.result} failed={latest.failed} compact
          report={`/rebrand/check/pkg/npm/${WALLET_PKG}`} />
      </ul>
    </div>
  )
}
