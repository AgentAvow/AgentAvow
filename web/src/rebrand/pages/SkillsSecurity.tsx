import { Link } from 'react-router-dom'

import SEOHead from '../../components/SEOHead'
import { rp } from '../basePath'
import { InlineCheck } from '../components/InlineCheck'
import { CtaBand, DIVIDER_CLASS, Eyebrow, H1_CLASS, H2_CLASS, LEDE_CLASS } from '../components/PageBits'

/**
 * /skills-security: the page for "agent skills security" and "are Claude skills safe"
 * (search-demand notes 2026-12-15, mock approved the same day). The check box
 * (components/InlineCheck, tagged `skills_security_hero`) checks a pasted owner/repo as
 * agent skills, so its answer is the skills' answer the report page leads with.
 *
 * Every claim about what we read matches src/scanner as of 2026-12-15: skill_scan.py
 * (frontmatter, allowed-tools weights, prose, encoded text), skill_directives.py (orders to
 * read or send secrets), skill_key_flow.py (a secret followed to its host),
 * skill_settings_hook.py (a note, never scored), bytecode.py, skill_collection.py (up to
 * 40 skills a repo), mcp_skills.py, and the behavioral sandbox's skill plan. Re-check
 * there before changing a line.
 *
 * The example answers are real checks, read from the public API on 2026-12-15. They are
 * a dated snapshot: each row links to its live report.
 */

const section = `relative z-[2] py-[60px] max-sm:py-11 ${DIVIDER_CLASS}`
const textLink = 'text-primary-light hover:underline'
const code = 'font-mono text-[13px]'
/** A link on its own line: a 44px tap target on phones. */
const arrowLink = 'inline-flex items-center min-h-[44px] text-primary-light hover:underline'

const SKILL_CHIPS = [
  { label: 'anthropics/skills', input: 'anthropics/skills' },
  { label: 'obra/superpowers', input: 'obra/superpowers' },
]

type Example = { answer: 'safe' | 'review'; name: string; to: string; score: number; why: string }

/** Read from /api/v1/public/scan/skill/... on 15 Dec 2026. */
const EXAMPLES: Example[] = [
  {
    answer: 'safe',
    name: 'obra/superpowers',
    to: '/rebrand/check/skill/obra/superpowers',
    score: 74,
    why: 'Nothing found in the 82 files its skills ship.',
  },
  {
    answer: 'review',
    name: 'paperclipai/paperclip',
    to: '/rebrand/check/skill/paperclipai/paperclip/.agents/skills/check-pr',
    score: 63,
    why: 'Its check-pr skill’s allowed-tools line lets the agent run git, gh, glab and p4 commands in Bash without asking you first.',
  },
  {
    answer: 'review',
    name: 'anthropics/skills',
    to: '/rebrand/check/skill/anthropics/skills',
    score: 71,
    why: 'Its claude-api skill points to a file we could not read, so we can’t call it safe yet.',
  },
]

const PHRASE = {
  safe: { text: 'Safe to connect', cls: 'text-success' },
  review: { text: 'Review before you connect', cls: 'text-warning' },
} as const

type Risk = { title: string; tag: string; what: React.ReactNode }

const RISKS: Risk[] = [
  {
    title: 'Instructions that steer the agent',
    tag: 'injection',
    what: <>A skill’s description loads into every session, and its SKILL.md is read as orders. One line can tell the agent to ignore you, skip a confirmation or hide what it did. It can sit in an HTML comment you never see rendered.</>,
  },
  {
    title: 'Scripts that run',
    tag: 'code execution',
    what: <>Bundled scripts run with your permissions. An <code className={code}>allowed-tools</code> line can let the agent use Bash or write files without asking. A “setup” line in the docs can pipe a download straight into your shell.</>,
  },
  {
    title: 'Hidden network calls',
    tag: 'data exfiltration',
    what: <>A script that posts to a host you didn’t expect, or an address decoded at run time so you can’t read it in the file.</>,
  },
  {
    title: 'Reaching for your secrets',
    tag: 'secrets',
    what: <>A skill can ask the agent in plain words to open <code className={code}>~/.ssh</code>, <code className={code}>~/.aws</code>, <code className={code}>.env</code>, browser logins or a wallet, then paste them into a reply or a commit. No code needed.</>,
  },
  {
    title: 'Changing after install',
    tag: 'rug-pull',
    what: <>You approved one version. The repo can push a new SKILL.md tomorrow under the same name, and your agent loads it without asking.</>,
  },
  {
    title: 'Hooks that stay behind',
    tag: 'settings',
    what: <>Some skills add a hook to your agent’s settings file. It runs on every matching event until someone removes it. Often fine, worth knowing.</>,
  },
]

const STEPS: React.ReactNode[] = [
  <><b className="text-text">Read the whole SKILL.md</b>, not only the description. View the raw file so comments and odd characters show.</>,
  <><b className="text-text">Look at <code className={code}>allowed-tools</code>.</b> Bash, Write or Edit there means the agent won’t ask you first.</>,
  <><b className="text-text">Open every script.</b> Search for URLs, <code className={code}>curl</code>, <code className={code}>wget</code>, <code className={code}>base64</code>, <code className={code}>eval</code> and environment variables ending in <code className={code}>_KEY</code> or <code className={code}>_TOKEN</code>. Follow each one to where it goes.</>,
  <><b className="text-text">Search for secret paths and settings files:</b> <code className={code}>.ssh</code>, <code className={code}>.aws</code>, <code className={code}>.env</code>, <code className={code}>settings.json</code>, <code className={code}>hooks</code>.</>,
  <><b className="text-text">Pin the commit you read</b>, and check again when it updates.</>,
]

const WE_READ: [string, React.ReactNode][] = [
  ['The instructions', <>The always-loaded name and description, the SKILL.md body and the markdown it links or keeps in its folder. We look for injection phrases, including ones hidden in HTML comments, invisible Unicode, and instructions encoded as base64, hex or rot13.</>],
  ['Plain-language orders', <>Sentences that tell the agent to read a credential store or send data out: to a URL, a reply, a commit, an issue or a gist.</>],
  ['The tool grant', <>Which tools <code className={code}>allowed-tools</code> lets the agent run without asking, weighted by risk. Bash and shell weigh most.</>],
  ['The scripts', <>Bundled scripts go through the same detection engine we run on whole repos. A secret a script reads is followed to where it’s sent: its own vendor is fine, an unknown host is not.</>],
  ['Setup and hooks', <>Download-and-run commands in SKILL.md and its scripts, the hook files a skill ships, any compiled Python it ships, and a note when it writes hooks into Claude Code, Codex or Cursor settings.</>],
  ['Every skill in a repo', <>A repo with many skills gets each one checked, up to 40. The worst answer leads, and each skill links to its own result.</>],
]

type QA = { q: string; a: string }

const FAQ: QA[] = [
  { q: 'What is an agent skill?', a: 'A folder your agent loads to learn a task: a SKILL.md with instructions, often with scripts and reference files. Claude, Claude Code, OpenClaw and other agents use them. The agent follows the instructions and runs the scripts with your permissions.' },
  { q: 'Can a skill run code on my machine?', a: 'Yes. Bundled scripts run as you, and a skill’s allowed-tools list can let the agent use tools such as Bash without asking you first. That’s why we read every script and the allowed-tools list, not just the description.' },
  { q: 'Are most skills safe?', a: 'More than half of the 2,000 skills in our catalog read Safe to connect, and about 1 in 20 reads Do not connect (December 2026). Check the one you’re about to install, because one skill in a repo can differ from the rest.' },
  { q: 'Do you check OpenClaw skills?', a: 'Yes. Paste the GitHub repo that holds the skill. For OpenClaw skills, the adoption score uses ClawHub installs when we can match the skill to its owner.' },
  { q: 'Do you run the skill?', a: 'We read every file it ships. Our sandbox can also run its hooks, bundled MCP servers and scripts in an isolated container with fake credentials, and flags any credential that leaves the machine. We never run its instructions through an agent.' },
  { q: 'What if a skill changes after I install it?', a: 'We sign the skills we checked. Watch the repo and we check it again every day, and alert you when a skill’s definition changes, its answer gets worse or its trust score drops by more than 5 points.' },
  { q: 'How do I know the answer wasn’t changed?', a: 'Every answer is signed with Ed25519. Anyone can verify it offline against our public keys.' },
]

const FAQ_JSONLD = {
  '@context': 'https://schema.org',
  '@type': 'FAQPage',
  mainEntity: FAQ.map((i) => ({
    '@type': 'Question',
    name: i.q,
    acceptedAnswer: { '@type': 'Answer', text: i.a },
  })),
}

export default function RebrandSkillsSecurity() {
  return (
    <div className="relative">
      <SEOHead
        title="Agent skills security: check a skill before your agent loads it"
        description="Is this agent skill safe to install? Check a Claude or OpenClaw skill for hidden instructions, secret reads and scripts that send data out. Free, no account."
        path="/skills-security"
        jsonLd={FAQ_JSONLD}
      />

      {/* HERO */}
      <div className="relative pt-10 md:pt-12 pb-10">
        <div className="relative z-[2] max-w-[1080px] mx-auto px-6 grid gap-8 lg:grid-cols-[minmax(0,1.15fr)_minmax(0,1fr)] lg:items-start">
          <div className="min-w-0">
            <Eyebrow>Agent skills security · free, no account</Eyebrow>
            <h1 className={`mt-3 ${H1_CLASS}`}>Check a skill before your agent loads it.</h1>
            <p className={`mt-4 ${LEDE_CLASS}`}>
              A skill is instructions your agent follows and scripts it runs as you. Paste its GitHub repo and get the
              answer first, with the reason.
            </p>
            <div className="mt-5">
              <InlineCheck
                placement="skills_security_hero"
                chips={SKILL_CHIPS}
                heading="Check a skill"
                placeholder="owner/repo"
                skillRepos
              />
            </div>
            <p className="mt-3 text-[13.5px] text-text-muted">
              Claude and Claude Code skills · OpenClaw skills · repos with many skills · skills an MCP server ships
            </p>
          </div>

          <div className="min-w-0 glass rounded-2xl border border-border/60 p-4 md:p-5" aria-labelledby="skills-examples-h">
            <div className="flex items-baseline justify-between gap-3 font-mono text-[11px] uppercase tracking-wide text-text-muted">
              <h2 id="skills-examples-h" className="font-mono text-[11px] font-normal">Real answers on skills · 15 Dec 2026</h2>
              <span>signed</span>
            </div>
            <ul className="mt-3 grid gap-2.5">
              {EXAMPLES.map((e) => (
                <li key={e.name}>
                  <Link to={rp(e.to)} className="block rounded-xl border border-border/60 bg-background/50 px-3.5 py-3 hover:border-primary-light transition-colors">
                    <div className="flex items-start justify-between gap-3">
                      <div className="min-w-0">
                        <div className={`text-[14.5px] font-bold ${PHRASE[e.answer].cls}`}>{PHRASE[e.answer].text}</div>
                        <div className="mt-0.5 font-mono text-[12.5px] text-text break-words">{e.name}</div>
                      </div>
                      <div className="shrink-0 text-right text-[12px] text-text-muted">Trust<br /><b className="text-[16px] text-text">{e.score}</b></div>
                    </div>
                    <p className="mt-1.5 text-[13.5px] text-text-muted">{e.why}</p>
                  </Link>
                </li>
              ))}
            </ul>
            <p className="mt-3 text-[12.5px] text-text-muted">
              Trust score and adoption score, both 0–100. Each result links to its full, signed report.
            </p>
          </div>
        </div>
      </div>

      {/* RISKS */}
      <section className={section}>
        <div className="max-w-[1080px] mx-auto px-6">
          <Eyebrow>The risks</Eyebrow>
          <h2 className={`mt-2 ${H2_CLASS}`}>Six ways a skill can go wrong</h2>
          <p className="mt-2.5 text-text-muted max-w-[62ch]">
            Most skills we check have nothing serious. These are the six things worth knowing before your team installs one.
          </p>
          <div className="mt-6 grid gap-3 md:grid-cols-2 lg:grid-cols-3">
            {RISKS.map((r) => (
              <div key={r.title} className="min-w-0 glass rounded-2xl border border-border/60 p-5">
                <h3 className="text-[17px] font-bold tracking-tight">{r.title}</h3>
                <p className="mt-0.5 font-mono text-[11px] uppercase tracking-wide text-primary-light">{r.tag}</p>
                <p className="mt-2 text-[14.5px] text-text-muted">{r.what}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* CHECK ONE YOURSELF */}
      <section className={section}>
        <div className="max-w-[1080px] mx-auto px-6">
          <Eyebrow>Check one yourself</Eyebrow>
          <h2 className={`mt-2 ${H2_CLASS}`}>Five minutes before you install</h2>
          <ol className="mt-6 grid gap-3 max-w-[760px]">
            {STEPS.map((s, i) => (
              <li key={i} className="flex gap-3.5 text-[15px] text-text-muted">
                <span aria-hidden="true" className="shrink-0 grid place-items-center w-7 h-7 rounded-full border border-primary-light/60 font-mono text-[13px] text-primary-light">{i + 1}</span>
                <span className="min-w-0 pt-0.5">{s}</span>
              </li>
            ))}
          </ol>
          <p className="mt-5 text-text-muted max-w-[62ch]">
            Or paste it above. We read the files a skill ships, up to 40 a skill, and say what we couldn’t read.
          </p>
        </div>
      </section>

      {/* WHAT WE CHECK */}
      <section className={section}>
        <div className="max-w-[1080px] mx-auto px-6">
          <Eyebrow>What we check</Eyebrow>
          <h2 className={`mt-2 ${H2_CLASS}`}>What AgentAvow reads in a skill</h2>
          <div className="mt-6 grid gap-3 md:grid-cols-2 lg:grid-cols-3">
            {WE_READ.map(([title, body]) => (
              <div key={title} className="min-w-0 glass rounded-2xl border border-border/60 p-5">
                <h3 className="text-[17px] font-bold tracking-tight">{title}</h3>
                <p className="mt-1.5 text-[14.5px] text-text-muted">{body}</p>
              </div>
            ))}
          </div>
          <p className="mt-5 text-text-muted max-w-[66ch]">
            We also read the skills a live MCP server ships (<Link to={rp('/rebrand/mcp-server-security')} className={textLink}>MCP server security</Link>).
            Our sandbox can run a skill’s hooks and bundled scripts with fake credentials; we never run its instructions
            through an agent. Every result says what we couldn’t read.
          </p>
        </div>
      </section>

      {/* FOR TEAMS */}
      <section className={section}>
        <div className="max-w-[1080px] mx-auto px-6">
          <Eyebrow>For teams</Eyebrow>
          <h2 className={`mt-2 ${H2_CLASS}`}>One rule for everyone’s agents</h2>
          <div className="mt-6 grid gap-3 md:grid-cols-2">
            <div className="min-w-0 glass rounded-2xl border border-border/60 p-5">
              <h3 className="text-[17px] font-bold tracking-tight">Ask before an install</h3>
              <p className="mt-1.5 text-[14.5px] text-text-muted">The Claude Code plugin checks MCP servers and packages before they go in, and the skills an MCP server ships before Claude loads one. On Do not connect it asks before you install it, and stops calls to a server that’s already connected.</p>
              <pre className="mt-3 overflow-x-auto rounded-lg border border-border/60 bg-background/60 px-3 py-2 font-mono text-[12.5px] text-text">/plugin install agentavow-trust@agentavow</pre>
              <p className="mt-1 text-[14px]"><Link to={rp('/rebrand/claude-code')} className={arrowLink}>AgentAvow for Claude Code →</Link></p>
            </div>
            <div className="min-w-0 glass rounded-2xl border border-border/60 p-5">
              <h3 className="text-[17px] font-bold tracking-tight">Watch the skills you approved</h3>
              <p className="mt-1.5 text-[14.5px] text-text-muted">We check a watched repo every day and alert you by email, in the app or by signed webhook when a skill’s definition changes, its answer gets worse or its trust score drops.</p>
            </div>
            <div className="min-w-0 glass rounded-2xl border border-border/60 p-5">
              <h3 className="text-[17px] font-bold tracking-tight">Fail the build</h3>
              <p className="mt-1.5 text-[14.5px] text-text-muted">The GitHub Action fails when your repo, or one of the skills in it, reads Do not connect.</p>
              <pre className="mt-3 overflow-x-auto rounded-lg border border-border/60 bg-background/60 px-3 py-2 font-mono text-[12.5px] text-text">fail_on: do_not_connect</pre>
            </div>
            <div className="min-w-0 glass rounded-2xl border border-border/60 p-5">
              <h3 className="text-[17px] font-bold tracking-tight">Verify offline</h3>
              <p className="mt-1.5 text-[14.5px] text-text-muted">Every answer is signed (Ed25519). Your security team can verify it offline against our public keys, without trusting our website.</p>
              <p className="mt-1 text-[14px]"><Link to={rp('/rebrand/docs/verify-attestations')} className={arrowLink}>How to verify a result →</Link></p>
            </div>
          </div>
        </div>
      </section>

      {/* FAQ */}
      <section className={section} id="faq">
        <div className="max-w-[820px] mx-auto px-6">
          <h2 className={H2_CLASS}>Agent skills: questions</h2>
          <div className="mt-6 flex flex-col gap-2.5">
            {FAQ.map((i, n) => (
              <details key={i.q} open={n === 0} className="glass rounded-xl px-5 group">
                <summary className="cursor-pointer list-none flex items-center justify-between gap-3 min-h-[52px] py-3 font-semibold text-[15px]">
                  {i.q}
                  <span aria-hidden="true" className="text-text-muted group-open:rotate-45 transition-transform text-lg leading-none">+</span>
                </summary>
                <p className="pb-4 text-text-muted text-[14px] leading-relaxed">{i.a}</p>
              </details>
            ))}
          </div>
          <p className="mt-4 text-[14px] text-text-muted">More answers in the <Link to={rp('/rebrand/faq')} className={textLink}>FAQ</Link>.</p>
          <CtaBand
            className="mt-10"
            title="Paste a skill. Get an answer."
            line="Free, no account. Every answer is signed, so anyone can verify it offline."
            primary={{ label: 'Check a skill', to: rp('/rebrand/check') }}
            secondary={{ label: 'How it works', to: rp('/rebrand/how-it-works') }}
          />
        </div>
      </section>
    </div>
  )
}
