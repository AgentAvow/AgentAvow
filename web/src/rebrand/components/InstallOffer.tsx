import { useLocation } from 'react-router-dom'

import type { DecisionValue } from '../../components/trust/gradeSystem'
import type { CtaPlacement } from '../../lib/analytics'
import type { ResultKind } from '../lib/resultPage'
import { rp } from '../basePath'
import { CODEX_SETUP } from '../lib/adLanding'
import { CHATGPT_LISTING, trackListing } from '../lib/listings'
import { BTN_CLASS } from './PageBits'
import { EmailSetup, ShareSetupLink } from './AdLanding'
import { PluginLines, type PluginApp } from './PluginLines'

/** What the plugin checks, as it fits the result's type: it checks MCP servers and the
 * packages Claude Code installs, not repos or skills as such. */
const HEADLINE: Record<ResultKind, string> = {
  mcp: 'Get this answer every time Claude Code adds a server.',
  package: 'Get this answer every time Claude Code installs a package.',
  repo: 'Get answers like this every time Claude Code adds a server or installs a package.',
  skill: 'Get answers like this every time Claude Code adds a server or installs a package.',
  a2a: 'Get answers like this every time Claude Code adds a server or installs a package.',
}

/** Result pages: one headline for every agent, then Claude Code and Codex as equals
 * (Kenne, 12-03). */
const AGENT_HEADLINE: Record<ResultKind, string> = {
  mcp: 'Get this answer every time your AI agent adds a server.',
  package: 'Get this answer every time your AI agent installs a package.',
  repo: 'Get answers like this every time your AI agent adds a server or installs a package.',
  skill: 'Get answers like this every time your AI agent adds a server or installs a package.',
  a2a: 'Get answers like this every time your AI agent adds a server or installs a package.',
}

/** What the plugin does on this result's answer (the /claude-code legend's wording). */
const ON_ANSWER: Record<DecisionValue, string> = {
  safe: 'Safe to connect stays quiet.',
  review: 'On Review before you connect, it gives one line with the reason, and the install goes ahead.',
  do_not_connect: 'On Do not connect, it asks before you install it, and stops calls to a server that\'s already connected.',
}

/** The same offer for the Codex CLI plugin (the inline check on /codex). A Codex hook
 * can't ask, so on Do not connect it stops the step and says why; it makes no claim
 * about servers that are already connected (see Codex.tsx). */
const CODEX_HEADLINE: Record<ResultKind, string> = {
  mcp: 'Get this answer every time Codex adds a server.',
  package: 'Get this answer every time Codex installs a package.',
  repo: 'Get answers like this every time Codex adds a server or installs a package.',
  skill: 'Get answers like this every time Codex adds a server or installs a package.',
  a2a: 'Get answers like this every time Codex adds a server or installs a package.',
}

const CODEX_ON_ANSWER: Record<DecisionValue, string> = {
  safe: 'On Safe to connect, the step goes ahead.',
  review: 'On Review before you connect, it gives one line with the reason, and the step goes ahead.',
  do_not_connect: 'On Do not connect, it stops the step and says why.',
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
 *
 * `app="codex"` (the inline check on /codex) shows the Codex CLI lines and wording. Its
 * phone side shares the /codex link instead of "Email me the setup", whose email carries
 * the Claude Code lines.
 */
export function InstallOffer({ kind, decision, placement = 'answer_offer', otherHref = '#next-steps', onCopied, onSelectionCopy, app = 'claude_code', phoneSetup = true }: {
  kind: ResultKind
  decision: DecisionValue
  placement?: CtaPlacement
  otherHref?: string
  onCopied?: () => void
  onSelectionCopy?: () => void
  app?: PluginApp
  /** Phones: show "Email me the setup" / "Get the link" here. The /claude-code and
   * /codex heroes pass false: those buttons already sit in the hero, so the offer
   * only points at them. Result pages keep the default. */
  phoneSetup?: boolean
}) {
  const { search } = useLocation()
  // Result pages offer Codex users their own quick way in. The /claude-code hero keeps
  // its offer about Claude Code only (no OpenAI link there; Kenne, 12-03).
  const codexLink = placement === 'answer_offer'
  const other = (
    <a href={otherHref} aria-label="Other ways to get AgentAvow" className="font-semibold text-primary-light hover:text-primary whitespace-nowrap">Other ways {otherHref.startsWith('#') ? '↓' : '→'}</a>
  )
  if (app === 'codex') {
    return (
      <section aria-label="Next step: AgentAvow in Codex" data-testid="install-offer"
        className="mt-4 rounded-2xl border border-primary/70 bg-primary/[0.08] px-4 py-4 sm:px-5">
        <span className="block font-mono text-[11px] font-bold uppercase tracking-[0.08em] text-primary-light">Next step</span>

        {/* Computer: paste the two Codex lines. */}
        <div className="hidden md:block">
          <h2 className="mt-1 text-[16.5px] font-bold tracking-tight">{CODEX_HEADLINE[kind] ?? CODEX_HEADLINE.repo}</h2>
          <p className="mt-1 text-[14px] text-text-muted max-w-[68ch]">
            The free plugin checks each new MCP server before Codex adds it, and each package before it installs. {CODEX_ON_ANSWER[decision] ?? CODEX_ON_ANSWER.review}
          </p>
          <div className="mt-3"><PluginLines app="codex" id={`plugin-lines-${placement}`} placement={placement} onCopied={onCopied} onSelectionCopy={onSelectionCopy} /></div>
          <p className="mt-2.5 text-[13px] text-text-muted">
            <b className="font-semibold text-text">Free · No account · MIT licensed.</b> Paste into your terminal, start Codex, then choose Trust all and continue.
            Use Claude Code, Cursor or another tool? {other}
          </p>
        </div>

        {/* Phone: the plugin needs a computer, so send this page there. */}
        <div className="md:hidden">
          <h2 className="mt-1 text-[16px] font-bold tracking-tight">Get this check automatically in Codex.</h2>
          {phoneSetup ? (
            <>
              <p className="mt-1 mb-2.5 text-[14px] text-text-muted">It installs on your computer. Send yourself this page:</p>
              <ShareSetupLink search={search} target={CODEX_SETUP} placement={placement} />
            </>
          ) : (
            <p className="mt-1 text-[14px] text-text-muted">It installs on your computer. Send yourself this page with &ldquo;Get the link&rdquo; below.</p>
          )}
          <p className="mt-2.5 text-[13px] text-text-muted">Use ChatGPT or Claude Code? {other}</p>
        </div>
      </section>
    )
  }
  if (codexLink) {
    const card = 'min-w-0 rounded-xl border border-border/70 bg-background/40 px-4 py-4 flex flex-col'
    return (
      <section aria-label="Next step: get this answer automatically" data-testid="install-offer"
        className="mt-4 rounded-2xl border border-primary/70 bg-primary/[0.08] px-4 py-4 sm:px-5">
        <span className="block font-mono text-[11px] font-bold uppercase tracking-[0.08em] text-primary-light">Next step</span>
        <h2 className="mt-1 text-[16.5px] font-bold tracking-tight">{AGENT_HEADLINE[kind] ?? AGENT_HEADLINE.repo}</h2>
        <p className="mt-1 text-[14px] text-text-muted">Free, no account. Pick the tool you use.</p>

        <div className="mt-3 grid gap-3 lg:grid-cols-2">
          <div className={card} data-testid="offer-claude-code">
            <h3 className="text-[16px] font-bold tracking-tight">Claude Code</h3>
            <p className="mt-1 text-[14px] text-text-muted">The free plugin checks each new MCP server and package before Claude Code uses it. {ON_ANSWER[decision] ?? ON_ANSWER.review}</p>
            {/* Computer: paste the two lines. */}
            <div className="hidden md:block">
              <div className="mt-3"><PluginLines id={`plugin-lines-${placement}`} placement={placement} onCopied={onCopied} onSelectionCopy={onSelectionCopy} /></div>
              <p className="mt-2 text-[13px] text-text-muted">Paste into Claude Code, then start a new session.</p>
            </div>
            {/* Phone: it installs on a computer, so email the two lines. */}
            <div className="md:hidden mt-3">
              {phoneSetup ? (
                <>
                  <p className="mb-2.5 text-[14px] text-text-muted">It installs on your computer. We&apos;ll email you the two lines.</p>
                  <EmailSetup search={search} placement={placement} />
                </>
              ) : (
                <p className="text-[14px] text-text-muted">It installs on your computer. Email yourself the two lines from the top of this page.</p>
              )}
            </div>
          </div>

          <div className={card} data-testid="offer-codex">
            <h3 className="text-[16px] font-bold tracking-tight">Codex</h3>
            <p className="mt-1 text-[14px] text-text-muted">Add the AgentAvow app from OpenAI&apos;s plugin directory in one click. It answers in Codex and ChatGPT when you ask about a tool.</p>
            <a href={CHATGPT_LISTING} target="_blank" rel="noopener noreferrer" onClick={() => trackListing(CHATGPT_LISTING)}
              className={`${BTN_CLASS} mt-3 w-full`}>Add it from OpenAI&apos;s directory ↗</a>
            <a href={rp('/rebrand/codex')} className="mt-2.5 text-[13.5px] font-semibold text-primary-light hover:text-primary">Automatic checks in the Codex CLI →</a>
          </div>
        </div>

        <p className="mt-3 text-[13px] text-text-muted">
          <b className="font-semibold text-text">Free · No account · MIT licensed.</b> Grok Build, Cursor or another tool? {other}
        </p>
      </section>
    )
  }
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
        {phoneSetup ? (
          <>
            <p className="mt-1 mb-2.5 text-[14px] text-text-muted">It installs on your computer. We&apos;ll email you the two lines.</p>
            <EmailSetup search={search} placement={placement} />
          </>
        ) : (
          <p className="mt-1 text-[14px] text-text-muted">It installs on your computer. Email yourself the two lines from the top of this page.</p>
        )}
        <p className="mt-2.5 text-[13px] text-text-muted">Use Codex or another tool? {other}</p>
      </div>
    </section>
  )
}
