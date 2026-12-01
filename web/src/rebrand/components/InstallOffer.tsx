import { useLocation } from 'react-router-dom'

import { EmailSetup } from './AdLanding'
import { PluginLines } from './PluginLines'

/**
 * The Claude Code offer directly under the answer on every check result
 * (landing-conversion proposal 2026-11-30, Option 1, approved). Computers get the two
 * plugin lines and "Copy both lines"; phones (below md, by CSS only, like /claude-code)
 * get "Email me the setup", since the plugin installs on a computer. Copies, emails and
 * shares count as the same CTAs /claude-code sends, tagged `placement: answer_offer`.
 * The full chooser (Cursor, Codex, ChatGPT ...) stays in Next steps further down.
 */
export function InstallOffer({ dnc = false }: { dnc?: boolean }) {
  const { search } = useLocation()
  const other = (
    <a href="#next-steps" className="font-semibold text-primary-light hover:text-primary whitespace-nowrap">Other ways ↓</a>
  )
  return (
    <section aria-label="Next step: AgentAvow in Claude Code" data-testid="install-offer"
      className="mt-4 rounded-2xl border border-primary/70 bg-primary/[0.08] px-4 py-4 sm:px-5">
      <span className="block font-mono text-[11px] font-bold uppercase tracking-[0.08em] text-primary-light">Next step</span>

      {/* Computer: paste the two lines. */}
      <div className="hidden md:block">
        <h3 className="mt-1 text-[16.5px] font-bold tracking-tight">Get this answer every time Claude Code adds a server.</h3>
        <p className="mt-1 text-[14px] text-text-muted max-w-[68ch]">
          The free plugin checks each new MCP server and package before Claude Code uses it.{' '}
          {dnc
            ? <>On Do not connect, it asks before you install it, and stops calls to a server that&apos;s already connected.</>
            : <>Safe to connect stays quiet.</>}
        </p>
        <div className="mt-3"><PluginLines id="plugin-lines-answer" placement="answer_offer" /></div>
        <p className="mt-2.5 text-[13px] text-text-muted">
          <b className="font-semibold text-text">Free · No account · MIT licensed.</b> Paste into Claude Code, then start a new session.
          Use Cursor, Codex or ChatGPT? {other}
        </p>
      </div>

      {/* Phone: the plugin needs a computer, so send the setup there. */}
      <div className="md:hidden">
        <h3 className="mt-1 text-[16px] font-bold tracking-tight">Get this check automatically in Claude Code.</h3>
        <p className="mt-1 mb-2.5 text-[14px] text-text-muted">It installs on your computer. We&apos;ll email you the two lines.</p>
        <EmailSetup search={search} placement="answer_offer" />
        <p className="mt-2.5 text-[13px] text-text-muted">Use ChatGPT or Codex? {other}</p>
      </div>
    </section>
  )
}
