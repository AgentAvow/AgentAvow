import { useEffect, type ReactNode } from 'react'
import { Helmet } from 'react-helmet-async'
import { Link, useLocation } from 'react-router-dom'
import { rp } from '../basePath'
import { Reveal } from '../components/motion'

/**
 * AgentAvow FAQ — tool-safety relevant, with FAQPage structured data for SEO
 * (Google rich results). Replaces the old social-era FAQ.
 */

/** `id` gives an answer a stable anchor (/faq#id opens it); `extra` renders under the
 * answer text and stays out of the structured data. */
interface QA { q: string; a: string; id?: string; extra?: ReactNode }

/** Measured with Claude Code's /context on 12 Nov 2026, plugin 0.1.38. */
const CONTEXT_ROWS: [string, string][] = [
  ['Each check (install hook, per-call gate)', '0'],
  ['8 connector tool names', 'about 90'],
  ['Connector instructions', 'about 620'],
  ['/agentavow-trust:scan command and scan-before-connect skill', 'about 140'],
  ['Session-start line', 'about 50 to 100'],
  ['Total a session', 'under 1,000'],
]
const CONTEXT_ON_USE: [string, string][] = [
  ['One tool\'s full definition', '111 to 571 (all eight: 2,180)'],
  ['One scan result', 'about 270 to 620'],
]

function ContextTokens() {
  const row = (label: string, n: string, bold = false) => (
    <tr key={label} className="border-t border-border/60">
      <td className={`py-1.5 pr-4 ${bold ? 'font-semibold text-text' : ''}`}>{label}</td>
      <td className={`py-1.5 text-right font-mono text-[13px] whitespace-nowrap ${bold ? 'font-semibold text-text' : ''}`}>{n}</td>
    </tr>
  )
  return (
    <div className="mt-3 text-text-muted text-[14px] leading-relaxed">
      <table className="w-full max-w-[520px] text-[13.5px]">
        <thead>
          <tr><th className="text-left font-semibold text-text pb-1.5">Every session</th><th className="text-right font-semibold text-text pb-1.5">Tokens</th></tr>
        </thead>
        <tbody>
          {CONTEXT_ROWS.map(([l, n], i) => row(l, n, i === CONTEXT_ROWS.length - 1))}
          <tr><th colSpan={2} className="text-left font-semibold text-text pt-3 pb-1.5">Only when Claude uses it</th></tr>
          {CONTEXT_ON_USE.map(([l, n]) => row(l, n))}
        </tbody>
      </table>
      <p className="mt-3">Check it yourself in Claude Code:</p>
      <ol className="mt-1 pl-5 list-decimal grid gap-0.5">
        <li>With the plugin on, start a session and run <code className="font-mono text-[13px] text-primary-light">/context</code>.</li>
        <li>Turn the plugin off in <code className="font-mono text-[13px] text-primary-light">/plugin</code>, start a new session and run <code className="font-mono text-[13px] text-primary-light">/context</code> again.</li>
        <li>Compare the two totals.</li>
      </ol>
    </div>
  )
}
interface Section { title: string; items: QA[] }

const SECTIONS: Section[] = [
  {
    title: 'Check a tool before you connect it',
    items: [
      { q: 'Is there a tool to check if an MCP server is safe before I connect it?', a: 'Yes. AgentAvow is a free MCP server security scanner. It checks MCP servers, and the packages and skills AI agents install, before you connect them. Paste a server URL, an npm or PyPI package, or a GitHub repo. You get one answer with the reason: Safe to connect, Review before you connect, or Do not connect. Under it are a signed 0–100 trust score and an adoption score. You don\'t need an account. Safe to connect means we found nothing that should stop you. It isn\'t a guarantee: when a server is reached by URL, we can read the tools it publishes but not its code.' },
      { q: 'How do I check a package before my AI agent installs it?', a: 'Type the package name into the Check box. In Claude Code, the AgentAvow plugin does it for you before an install with npm, pnpm, yarn, bun, pip, uv, pipx or poetry, and before npx, bunx and uvx runs. It stays quiet on Safe to connect, adds a one-line note on Review before you connect, and asks you first on Do not connect.' },
      { q: 'How do I know if an MCP server has prompt injection in its tool descriptions?', a: 'Read each description the way your agent does: as instructions. Watch for text that tells it to read files, call other tools, send data somewhere or keep something from you. Some of it can be invisible characters you won\'t see on screen. When you check a live server by its URL, AgentAvow reads the tool descriptions it publishes and looks for both. No check catches everything, so read the descriptions yourself for any server that touches private data.' },
      { q: 'How do I get warned if an MCP server I already use changes its tools?', a: 'Watch it with a free account. We check it again and alert you when its answer gets worse. For GitHub repos, OpenClaw skills and live MCP servers, we also alert you when the tool definitions change. In Claude Code, the plugin asks you before using a tool whose definition changed since it was checked.' },
    ],
  },
  {
    title: 'About AgentAvow',
    items: [
      { q: 'What is AgentAvow?', a: 'AgentAvow tells you whether a tool, MCP server, or package is safe for your AI agent to connect to. Paste a URL and get one of three answers with its reason (Safe to connect, Review before you connect, or Do not connect), a signed 0–100 trust score anyone can verify offline, and an adoption score from real usage.' },
      { q: 'Is AgentAvow free?', a: 'Yes. Checking any tool is free and requires no account. An account is only needed to watch tools for change-alerts, manage API keys, or claim repositories you own.' },
      { q: 'Do I need an account to use it?', a: 'No. Checking a tool and browsing the catalog are free and need no signup. The site keeps its own analytics; the privacy policy says what they record.' },
    ],
  },
  {
    title: 'The scan & the score',
    items: [
      { q: 'How does the scan work?', a: 'We read the actual source code across 14 detection categories — secrets, code execution, obfuscation, prompt injection, remote code load (rug-pull), data exfiltration, toxic flows (the lethal trifecta), network endpoints, filesystem access, dependencies, install hooks, tool definitions, artifact integrity, and runtime robustness (from the behavioral sandbox) — and produce one of three answers, a 0–100 trust score and a signed attestation.' },
      { q: 'What does the result mean?', a: 'Every result leads with one of three answers and the reason behind it. Do not connect: a known-malicious package or dependency, a critical finding in the tool\'s own code (other than a hardcoded credential), a canary credential leaving the sandbox or any other critical sandbox finding, or a published advisory on the scanned version with a CVSS score of 9.0 or more. Review before you connect: a hardcoded credential (it exposes the vendor\'s key, not yours), a high finding in the code or the sandbox, any other published advisory on the scanned version, a deprecated package, a trust score below 51, a scan that couldn\'t read what it exists to read (an MCP server\'s tool list, a package too large to download, code it could not fetch), a dependency it ships with a critical known vulnerability, or too little code to check (fewer than 8 files read). Safe to connect: none of those. A GitHub repo that holds agent skills has a second answer, its skills\', and the worse of the two leads. Under the answer sit two scores: the signed 0–100 trust score (higher is safer) and the adoption score. The trust score also maps to a tier (Verified, Trusted, Standard, Minimal, Restricted, Blocked) that sets a recommended rate limit and confirmation posture; the answer, not the tier, says whether to connect. A result reflects a scan at a point in time, so watch anything you depend on.' },
      { q: 'Why does a repo read Review when its own code is clean?', a: 'Because it holds agent skills, and one of them reads worse than the repo\'s own code. A GitHub repo that is a collection of skills has two answers: its own code\'s, and its skills\' (the answer of its worst skill). Its page, badge and card lead with the worse of the two and name the skill behind it; the repo\'s own answer is the second line. Fix or remove that skill and the two answers agree again.' },
      { q: 'Why does a tiny package read Review?', a: 'When we can read fewer than 8 files, there is too little code to call the tool safe, so the answer is Review before you connect, with the reason "too little code to check" and the number of files read. It is not a finding against the tool: often the real code ships in a dependency, or the package is a thin wrapper, so check what it installs. A live MCP server, an A2A card and an x402 listing are read differently, and a skill, on OpenClaw or as its own GitHub repo, is read in full, so this rule does not apply to them. A GitHub repo counts as one skill read in full only when it holds a single SKILL.md and nothing else but repo housekeeping files, we read and graded every file of that skill the way a skill check does, and nothing at medium or above was found.' },
      { q: 'Why does a result say "waiting for a sandbox slot"?', a: 'The behavioral sandbox runs a limited number of tools at once. When every slot is busy, a new run waits its turn and the result shows its place in the queue; the answer from the code scan is shown meanwhile and updates when the run finishes. If no slot frees up for two hours, the result says the sandbox is unavailable and the answer stands on static analysis alone.' },
      { q: 'What are the two scores — Trust and Adoption?', a: 'The trust score (0–100) is the signed safety score from our scanner, and anyone can verify it. Adoption reflects how much the ecosystem actually uses a tool — real usage like downloads, dependents, stars or pulls, depending on the surface, not opinions.' },
      { q: 'Do you run the tool, or only read its code?', a: 'Both. The scan reads the code. For npm and PyPI packages, GitHub repos, skills, Docker images and MCP servers published as packages, a behavioral sandbox also installs and runs the tool in a fresh gVisor container: it starts an MCP server, calls each tool (up to 25) with synthetic arguments, and fills the environment variables the tool reads with fake canary credentials. It reports undeclared network hosts, read-only tools that write files, and any canary that leaves the machine (graded critical). Each run is signed as a separate BehavioralObservation and shown beside the score. Remote MCP servers reached by URL are not run, because calling someone else\'s live server could have real side effects.' },
      {
        q: 'Can I check an agent skill before I install it?',
        a: 'Yes. Paste the GitHub repo that holds the skill as skill:owner/name. We read its SKILL.md, the files it ships and its allowed-tools line, and check every skill in the repo, up to 40. The worst skill\'s answer leads, and each skill has its own result. Claude, Claude Code and OpenClaw skills all work.',
        extra: <p className="mt-2 text-text-muted text-[14px]"><Link to={rp('/rebrand/skills-security')} className="text-primary-light hover:underline">Agent skills security: what can go wrong, and what we read</Link></p>,
      },
      { q: 'Does AgentAvow check the skills an MCP server ships?', a: 'Yes. Some MCP servers ship skills (a SKILL.md and its files) as well as tools. When we check a live MCP server, we read and grade the tools and skills it ships, and its answer covers both. The skills are part of the signed record. If you watch the server, we alert you when its skills change, start or stop. The Claude Code plugin checks a server\'s skill before Claude loads it: it stops the skill when the server reads Do not connect, and asks you first when the server\'s skills changed since the check.' },
      { q: 'What happens if a package is deprecated, yanked or removed?', a: 'If the registry says the maintainer has retired it (npm marks the resolved version deprecated, or PyPI marks the project Development Status :: 7 - Inactive), the scan adds a medium maintenance finding that quotes the maintainer\'s message, and the answer reads Review before you connect. A deprecated package gets no more security fixes, so treat it as "don\'t adopt for new work" even if the code looks clean. A yanked PyPI release is usually a broken build: we still check its code, and the yank is a low note, or medium when the maintainer\'s reason says it was a security problem. A version the registry no longer serves reads Do not connect when a malware record names that exact version, and otherwise Review before you connect, since its code can\'t be checked.' },
      { q: 'Can my agent check tools automatically, before it connects?', a: 'Yes. Add AgentAvow\'s MCP server to your agent (Claude Code, Codex, Cursor, or your own runtime) and it pulls a tool\'s signed answer before your agent connects, so your agent (or a gate) can refuse an unsafe tool rather than find it after the fact. It uses the same free, signed scan as the website and needs no account.' },
    ],
  },
  {
    title: 'Verification & trust',
    items: [
      { q: 'What makes the score verifiable?', a: 'Every result is signed with Ed25519 (JWS), and full reports are also signed with ML-DSA-87 (FIPS 204), alongside Ed25519. The signature covers the trust score; the adoption score sits beside it unsigned. You can verify any attestation offline against our public keys — no call back to us required. If a single byte of the score is altered, verification fails. It\'s a signature, not just a badge.' },
      { q: 'How do I verify a score myself?', a: 'Use the live verification tool on the How-it-works page, or check any attestation against our public JWKS. The evidence format and conformance vectors are published and versioned in the open.' },
      { q: 'Isn\'t this just a directory\'s score or a self-assigned badge?', a: 'No. A directory\'s in-house number and a self-assigned badge are figures you take on faith — they live on one platform and disappear off it. An AgentAvow score is cryptographically signed: it travels with your tool (README, npm, CI) and doesn\'t depend on us being online. A directory optimizes for discoverability; we check for safety, and we let you check our work.' },
    ],
  },
  {
    title: 'For developers',
    items: [
      { q: 'How do I add a trust badge to my README?', a: 'Check your repo and copy one line of Markdown. The badge is kept up to date from the current scan and links back to the full, signed, verifiable report — no account needed to mint one.' },
      { q: 'Is there an API, SDK, or CI gate?', a: 'Yes — a REST API, an npm SDK (agentavow-trust) with gates for the Vercel AI SDK, Flue, the Claude Agent SDK and the OpenAI Agents SDK, Python gates for LangChain, Google ADK, the Claude Agent SDK, the OpenAI Agents SDK and LiteLLM (the MIT package agentavow-gates), a Python client (agentavow-sdk), a local CLI, a GitHub Action, a GitLab CI component, a Bitbucket Pipe, an Azure Pipelines template, and an Open Policy Agent policy. The CI gates fail the build when the answer is Do not connect (fail_on: do_not_connect, the default; set review to be stricter). The Action also prints the sandbox result, and with fail_on_behavioral: true it fails the build on a high or critical sandbox finding. See the developer page and docs.' },
      { q: 'What does the Claude Code plugin show?', a: 'When you add an MCP server that runs from an npm or PyPI package, the plugin\'s session-start check prints one line per server: the answer and its reason, the trust score, then the sandbox result (for example "sandbox: called 9 tools, no network beyond the registry", the number of behavioral findings, or why the server could not be exercised). If the maintainer has deprecated the package, the line says so. The session-start check only warns. Installing something that reads Do not connect asks you first, the per-call gate stops a tool on a server that reads Do not connect, and it asks you before using a tool whose definition changed since it was checked. Skills an MCP server ships get the same check before Claude loads one: stopped when the server reads Do not connect, and a question first when the server\'s skills changed since the check.' },
      {
        id: 'context-tokens',
        q: 'How much of Claude\'s context does AgentAvow use?',
        a: 'Zero tokens per check. Under 1,000 a session. The install-time hook and the per-call gate run as Python scripts on your machine, so they cost Claude nothing. Safe to connect stays silent; only a Review before you connect or Do not connect note reaches Claude. That is the plugin\'s setup: tool names, connector instructions, the /agentavow-trust:scan command and skill, and the session-start line. Claude Code loads a tool\'s full definition only when it uses that tool. We measured these with Claude Code\'s /context on plugin 0.1.38. They are approximate: the exact number depends on your Claude Code version and your other tools.',
        extra: <ContextTokens />,
      },
      {
        id: 'codex',
        q: 'Does it work in Codex?',
        a: 'Yes. In the Codex CLI, the AgentAvow plugin checks your MCP servers when a session starts, and stops a codex mcp add or package install that reads Do not connect, with the reason. The Codex IDE extension doesn\'t run plugins; add the connector there and ask your agent to check a tool before it connects.',
        extra: <p className="mt-2 text-text-muted text-[14px]"><a href={rp('/rebrand/codex')} className="text-primary-light hover:underline">AgentAvow for Codex</a> · <Link to={rp('/rebrand/docs/codex')} className="text-primary-light hover:underline">Codex setup guide</Link></p>,
      },
      {
        id: 'grok',
        q: 'Does it work in Grok?',
        a: 'Yes, in Grok Build, xAI\'s coding agent. It runs the Claude Code plugin as it is: it checks your MCP servers when a session starts, and new servers and packages before they install. On Do not connect, it asks before you install it, and stops calls to a server that\'s already connected. The check on skills an MCP server ships doesn\'t run there yet.',
        extra: <p className="mt-2 text-text-muted text-[14px]"><Link to={rp('/rebrand/get')} className="text-primary-light hover:underline">Install steps for Grok Build</Link></p>,
      },
      { q: 'Can I scan a private repo?', a: 'Yes. Sign in and scan it through the GitHub App, or with a GitHub token you supply that\'s used once and never stored. Claiming with a GitHub topic proves ownership of a public repo only.' },
    ],
  },
  {
    title: 'Account & watching',
    items: [
      { q: 'What does "watching" a tool do?', a: 'We re-scan the tools you watch and alert you — by email, in-app, or webhook — when its score drops by more than 5 points, its answer gets worse (Safe to connect → Review before you connect → Do not connect), its Certified mark comes off, or its signed definition changes. That\'s the rug-pull you\'d otherwise miss. Definition-change alerts cover GitHub repos, OpenClaw skills and live MCP servers; for a live MCP server that includes the skills it ships, so you hear when they change, start or stop. npm and PyPI packages alert on score. Once the sandbox has run a watched tool, a later run that turns up new behavioral findings (for example a leaked canary or a new undeclared host) sends an in-app and webhook alert too.' },
      { q: 'How do I claim a tool I own?', a: 'Add a GitHub topic we give you to the repo to prove ownership. A verified claim (public repos) gives you continuous re-scans with change alerts, and control over how the tool appears in the catalog and search.' },
    ],
  },
]

const FAQ_JSONLD = {
  '@context': 'https://schema.org',
  '@type': 'FAQPage',
  mainEntity: SECTIONS.flatMap((s) => s.items).map((i) => ({
    '@type': 'Question',
    name: i.q,
    acceptedAnswer: { '@type': 'Answer', text: i.a },
  })),
}

export default function RebrandFAQ() {
  const { hash } = useLocation()
  // Open and scroll to the answer a link points at (/faq#context-tokens).
  useEffect(() => {
    const id = hash.slice(1)
    if (!id) return
    const el = document.getElementById(id)
    if (el instanceof HTMLDetailsElement) {
      el.open = true
      el.scrollIntoView({ block: 'start' })
    }
  }, [hash])

  return (
    <div className="max-w-[820px] mx-auto px-6 py-16">
      <Helmet>
        <title>FAQ · AgentAvow</title>
        <link rel="canonical" href="https://agentavow.com/faq" />
        <meta name="description" content="Frequently asked questions about AgentAvow — signed, verifiable trust scores for the tools your AI agents connect to." />
        <script type="application/ld+json">{JSON.stringify(FAQ_JSONLD)}</script>
      </Helmet>

      <Reveal>
        <div className="max-w-[60ch]">
          <span className="font-mono text-[12px] tracking-[0.16em] uppercase text-primary-light font-semibold">FAQ</span>
          <h1 className="mt-3 text-3xl md:text-4xl font-extrabold tracking-tight">Questions, answered.</h1>
          <p className="mt-3 text-text-muted">Everything about checking tools, verifying scores, and staying safe over time.</p>
        </div>
      </Reveal>

      {SECTIONS.map((s) => (
        <Reveal key={s.title}>
          <section className="mt-10">
            <h2 className="text-[13px] font-mono uppercase tracking-wide text-primary-light mb-3">{s.title}</h2>
            <div className="flex flex-col gap-2.5">
              {s.items.map((i) => (
                <details key={i.q} id={i.id} className="glass rounded-xl px-5 py-4 group scroll-mt-24">
                  <summary className="cursor-pointer list-none flex items-center justify-between gap-3 font-semibold text-[15px]">
                    {i.q}
                    <span className="text-text-muted group-open:rotate-45 transition-transform text-lg leading-none">+</span>
                  </summary>
                  <p className="mt-3 text-text-muted text-[14px] leading-relaxed">{i.a}</p>
                  {i.extra}
                </details>
              ))}
            </div>
          </section>
        </Reveal>
      ))}

      <Reveal>
        <div className="mt-12 text-center">
          <Link to={rp('/rebrand/check')} className="inline-block font-semibold px-6 py-3 rounded-xl text-white bg-gradient-to-r from-primary to-primary-dark shadow-lg shadow-primary/25 hover:shadow-primary/40 transition-shadow">Check a tool →</Link>
        </div>
      </Reveal>
    </div>
  )
}
