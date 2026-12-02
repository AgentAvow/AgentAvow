import { useLocation } from 'react-router-dom'

import type { DecisionValue } from '../../components/trust/gradeSystem'
import type { CtaPlacement } from '../../lib/analytics'
import type { ResultKind } from '../lib/resultPage'
import { EmailSetup } from './AdLanding'
import { PluginLines } from './PluginLines'

/** What the plugin checks, as it fits the result's type: it checks MCP servers and the
 * packages Claude Code installs, not repos or skills as such. */
const HEADLINE: Record<ResultKind, string> = {
  mcp: 'Get this answer every time Claude Code adds a server.',
  package: 'Get this answer every time Claude Code installs a package.',
  repo: 'Get answers like this every time Claude Code adds a server or installs a package.',
  skill: 'Get answers like this every time Claude Code adds a server or installs a package.',
  a2a: 'Get answers like this every time Claude Code adds a server or installs a package.',
}

/** What the plugin does on this result's answer (the /claude-code legend's wording). */
const ON_ANSWER: Record<DecisionValue, string> = {
  safe: 'Safe to connect stays quiet.',
  review: 'On Review before you connect, it gives one line with the reason, and the install goes ahead.',
  do_not_connect: 'On Do not connect, it asks before you install it, and stops calls to a server that\'s already connected.',
}

/**
 * The Claude Code offer directly under the answer on every check result
 * (landing-conversion proposal 2026-11-30, Option 1, approved). Computers get the two
 * plugin lines and "Copy both lines"; phones (below md, by CSS only, like /claude-code)
 * get "Email me the setup", since the plugin installs on a computer. Copies, emails and
 * shares count as the same CTAs /claude-code sends, tagged `placement: answer_offer`.
 * The full chooser (Cursor, Codex, ChatGPT ...) stays in Next steps further down.
 *
 * The inline check on /claude-code reuses it with its own placement, its ad pixel's copy
 * event and an "Other ways" link to /get (that page has no Next steps section).
 */
export function InstallOffer({ kind, decision, placement = 'answer_offer', otherHref = '#next-steps', onCopied, onSelectionCopy }: {
  kind: ResultKind
  decision: DecisionValue
  placement?: CtaPlacement
  otherHref?: string
  onCopied?: () => void
  onSelectionCopy?: () => void
}) {
  const { search } = useLocation()
  const other = (
    <a href={otherHref} aria-label="Other ways to get AgentAvow" className="font-semibold text-primary-light hover:text-primary whitespace-nowrap">Other ways {otherHref.startsWith('#') ? '↓' : '→'}</a>
  )
  return (
    <section aria-label="Next step: AgentAvow in Claude Code" data-testid="install-offer"
      className="mt-4 rounded-2xl border border-primary/70 bg-primary/[0.08] px-4 py-4 sm:px-5">
      <span className="block font-mono text-[11px] font-bold uppercase tracking-[0.08em] text-primary-light">Next step</span>

      {/* Computer: paste the two lines. */}
      <div className="hidden md:block">
        <h2 className="mt-1 text-[16.5px] font-bold tracking-tight">{HEADLINE[kind] ?? HEADLINE.repo}</h2>
        <p className="mt-1 text-[14px] text-text-muted max-w-[68ch]">
          The free plugin checks each new MCP server and package before Claude Code uses it. {ON_ANSWER[decision] ?? ON_ANSWER.review}
        </p>
        <div className="mt-3"><PluginLines id={`plugin-lines-${placement}`} placement={placement} onCopied={onCopied} onSelectionCopy={onSelectionCopy} /></div>
        <p className="mt-2.5 text-[13px] text-text-muted">
          <b className="font-semibold text-text">Free · No account · MIT licensed.</b> Paste into Claude Code, then start a new session.
          Use Cursor, Codex or ChatGPT? {other}
        </p>
      </div>

      {/* Phone: the plugin needs a computer, so send the setup there. */}
      <div className="md:hidden">
        <h2 className="mt-1 text-[16px] font-bold tracking-tight">Get this check automatically in Claude Code.</h2>
        <p className="mt-1 mb-2.5 text-[14px] text-text-muted">It installs on your computer. We&apos;ll email you the two lines.</p>
        <EmailSetup search={search} placement={placement} />
        <p className="mt-2.5 text-[13px] text-text-muted">Use ChatGPT or Codex? {other}</p>
      </div>
    </section>
  )
}
