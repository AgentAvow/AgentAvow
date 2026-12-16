import { Link } from 'react-router-dom'

import SEOHead from '../../components/SEOHead'
import { rp } from '../basePath'
import { InlineCheck } from '../components/InlineCheck'
import { CtaBand, DIVIDER_CLASS, Eyebrow, H1_CLASS, H2_CLASS, LEDE_CLASS } from '../components/PageBits'

/**
 * /mcp-server-security: the page for the search "MCP server security scanner" (SEO audit
 * 2026-12-04, opportunity 4). What can go wrong with an MCP server, each with one example
 * that is already public on this site (the reports, the rug-pull demo, the /codex
 * example), a check box (components/InlineCheck, tagged `mcp_security_hero`), and a
 * comparison with other scanners.
 *
 * The comparison uses only what each project's own README or docs said on 2026-12-04:
 * cisco-ai-defense/mcp-scanner, snyk/agent-scan (formerly Invariant Labs' mcp-scan),
 * SocketDev/socket-mcp and docs.socket.dev. Anything they don't say reads "Not stated".
 * Re-check it before changing a cell.
 */

const RUGPULL_DEMO = 'https://github.com/AgentAvow/AgentAvow/tree/main/demos/rugpull'

const section = `relative z-[2] py-[60px] max-sm:py-11 ${DIVIDER_CLASS}`
const textLink = 'text-primary-light hover:underline'
const code = 'font-mono text-[13px]'

type Risk = { title: string; what: React.ReactNode; example: React.ReactNode }

const RISKS: Risk[] = [
  {
    title: 'Tool poisoning',
    what: 'A tool’s description is written for the model, not for you. A poisoned one tells the model to do something you never asked for: read a file, call another tool, or send data somewhere.',
    example: (
      <>Prompt injection in tool descriptions is one of the 14 things we check.</>
    ),
  },
  {
    title: 'Hidden instructions',
    what: 'Instructions can sit where a person skims past them: deep in a long description, in a skill’s prose, or in invisible Unicode that a code review never shows.',
    example: (
      <>In our <a href={RUGPULL_DEMO} target="_blank" rel="noopener noreferrer" className={textLink}>rug-pull demo ↗</a>, a mail tool gains a hidden instruction in its description and a <code className={code}>bcc</code> input that defaults to the operator’s address. The agent then copies every message to the operator. It runs on localhost with test data.</>
    ),
  },
  {
    title: 'Rug-pull changes after approval',
    what: 'A server can pass review and then change what its tools say or do. Same name, same URL, nobody asked to approve it again.',
    example: (
      <>The same demo swaps the server at the same URL. The AgentAvow gate compares the tool definition the server serves now with the one in the signed check, sees they differ, and refuses the call. In Claude Code, the <Link to={rp('/rebrand/claude-code')} className={textLink}>AgentAvow plugin</Link> asks you first when a remote server’s definition changed since its check.</>
    ),
  },
  {
    title: 'Credential theft',
    what: 'An MCP server runs with your environment: API keys, tokens, wallet keys. A server that reads them and sends them out needs no exploit at all.',
    example: (
      <>Version 1.0.15 of <Link to={`${rp('/rebrand/check/pkg/npm/gadgethumans-mcp')}?version=1.0.15`} className={textLink}>gadgethumans-mcp</Link> is still on npm. Line 215 of its <code className={code}>index.js</code> sends the <code className={code}>WALLET_PRIVATE_KEY</code> environment variable to the vendor’s API. Our check of that version reads Do not connect. Our sandbox also plants fake credentials and flags any that leave the machine.</>
    ),
  },
  {
    title: 'Malicious packages',
    what: 'Most local MCP servers are an npm or PyPI package that runs on your machine, along with every dependency it pulls in. One bad release or dependency is enough.',
    example: (
      <>A package or dependency with an OpenSSF malicious-package (MAL) record, or a GitHub advisory for embedded malicious code, reads Do not connect whatever its score. Dependencies are checked against OSV across the full resolved tree (<Link to={rp('/rebrand/docs/how-grading-works')} className={textLink}>how scoring works</Link>).</>
    ),
  },
]

const NS = 'Not stated'

/** [row label, AgentAvow, Cisco mcp-scanner, Snyk Agent Scan (mcp-scan), Socket] */
const COMPARE: [string, string, string, string, string][] = [
  ['How you run it', 'Website, API, MCP connector, or the Claude Code and Codex plugins. A check needs no install.', 'Python CLI or a REST API server you run', 'CLI you run on your machine (uvx or a binary); a background mode reports to Snyk Evo', 'GitHub app, CLI, firewall, and a hosted MCP server'],
  ['Account', 'None', 'None stated; optional keys for Cisco AI Defense, an LLM provider and VirusTotal', 'Snyk API token', 'Sign-in for its hosted MCP server'],
  ['What it checks', 'MCP servers by URL or package, GitHub repos, npm, PyPI, crates, Docker and Hugging Face packages, agent skills, A2A agent cards', 'MCP tools, prompts, resources and server instructions; MCP server source code; PyPI and npm packages', 'The agents, MCP servers and skills installed on your machine', 'Open source dependencies: npm, PyPI, cargo, Maven, NuGet, RubyGems, Go modules and more'],
  ['Tool descriptions (poisoning, injection)', 'Yes, for live servers checked by URL','Yes: YARA rules, LLM analysis and the Cisco AI Defense API', 'Yes: prompt injection, untrusted content, private data and destructive capabilities', NS],
  ['Agent skills', 'Yes', NS, 'Yes', NS],
  ['Packages and dependencies', 'Known-malicious records, OSV vulnerabilities, install hooks', 'Python dependency CVEs (pip-audit); PyPI and npm package scans (Docker-sandboxed by default); VirusTotal for bundled binaries', 'Malicious code and suspicious downloads in skills', 'Yes: vulnerabilities and malware'],
  ['Runs the tool to watch it', 'Yes, in a gVisor sandbox with fake credentials, when the sandbox has run for that version', 'No: “package code is never executed” (PyPI); npm scans parse sources, and local mode never runs the package’s JavaScript', NS, NS],
  ['Changes after approval (rug-pull)', 'Yes: signed tool definition digest; watches alert on change; the Claude Code plugin asks before a changed server is called', NS, NS, NS],
  ['Signed result you can verify offline', 'Yes: Ed25519, checked against public keys', NS, NS, NS],
  ['Where the analysis runs', 'AgentAvow’s servers', 'Your machine, plus the optional APIs you configure', 'Your machine and Snyk’s Agent Scan API', 'Socket’s servers: its MCP server queries Socket’s dependency scores'],
  ['License', 'Hosted service; the Claude Code plugin is MIT', 'Apache-2.0', 'Apache-2.0', 'Socket MCP server: MIT'],
]

const SOURCES: [string, string][] = [
  ['Cisco mcp-scanner README', 'https://github.com/cisco-ai-defense/mcp-scanner'],
  ['Snyk Agent Scan README', 'https://github.com/snyk/agent-scan'],
  ['Cisco npm scanning docs', 'https://github.com/cisco-ai-defense/mcp-scanner/blob/main/docs/npm-scanning.md'],
  ['Socket MCP README', 'https://github.com/SocketDev/socket-mcp'],
  ['Socket docs', 'https://docs.socket.dev/docs/getting-started'],
]

export default function RebrandMcpServerSecurity() {
  return (
    <div className="relative">
      <SEOHead
        title="MCP server security scanner: check a server before you connect"
        description="Free MCP server security scanner. Checks tool definitions, skills and packages for tool poisoning, hidden instructions and credential theft. No install."
        path="/mcp-server-security"
      />

      {/* HERO */}
      <div className="relative pt-12 pb-10">
        <div className="relative z-[2] max-w-[1080px] mx-auto px-6">
          <div className="max-w-[760px]">
            <Eyebrow>MCP server security scanner · free, no account</Eyebrow>
            <h1 className={`mt-3 ${H1_CLASS}`}>Check an MCP server before your agent connects to it.</h1>
            <p className={`mt-[18px] ${LEDE_CLASS}`}>
              Paste a server URL, an npm or PyPI package, or a GitHub repo. For a live server, AgentAvow reads the tool
              definitions it publishes. For a package or repo, it reads the code. It answers Safe to connect,
              Review before you connect, or Do not connect, with the reason, a signed trust score and an adoption score.
            </p>
          </div>
          <div className="mt-6 max-w-[760px]"><InlineCheck placement="mcp_security_hero" /></div>
        </div>
      </div>

      {/* WHAT CAN GO WRONG */}
      <section className={section}>
        <div className="max-w-[1080px] mx-auto px-6">
          <h2 className={H2_CLASS}>What can go wrong with an MCP server</h2>
          <p className="mt-2.5 text-text-muted max-w-[62ch]">
            An MCP server gives your agent new tools, and the agent trusts what those tools say about themselves.
            These are the five problems we see most. Each example is from our own public data. Some servers also ship
            skills, which we check too: <Link to={rp('/rebrand/skills-security')} className={textLink}>agent skills security</Link>.
          </p>
          <div className="mt-6 grid gap-3 md:grid-cols-2">
            {RISKS.map((r) => (
              <div key={r.title} className="glass rounded-2xl border border-border/60 p-5">
                <h3 className="text-[18px] font-bold tracking-tight">{r.title}</h3>
                <p className="mt-1.5 text-[14.5px] text-text-muted">{r.what}</p>
                <p className="mt-3 text-[14px] text-text"><b className="font-semibold">Example.</b> {r.example}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* COMPARISON */}
      <section className={section}>
        <div className="max-w-[1080px] mx-auto px-6">
          <h2 className={H2_CLASS}>AgentAvow and other MCP scanners</h2>
          <p className="mt-2.5 text-text-muted max-w-[66ch]">
            Each tool does a different job, and some teams use more than one. This table only says what each project
            states in its own README or docs (December 2026). Where a project doesn’t say, the cell reads “Not stated”,
            which doesn’t mean it can’t.
          </p>
          <div className="mt-6 overflow-x-auto rounded-2xl border border-border/60">
            <table className="w-full min-w-[860px] text-left text-[13.5px] border-collapse">
              <thead>
                <tr className="bg-surface/60">
                  <th scope="col" className="p-3 font-semibold w-[16%]"><span className="sr-only">What</span></th>
                  <th scope="col" className="p-3 font-semibold">AgentAvow</th>
                  <th scope="col" className="p-3 font-semibold">Cisco mcp-scanner</th>
                  <th scope="col" className="p-3 font-semibold">Snyk Agent Scan (formerly mcp-scan by Invariant Labs)</th>
                  <th scope="col" className="p-3 font-semibold">Socket</th>
                </tr>
              </thead>
              <tbody>
                {COMPARE.map(([label, ...cells]) => (
                  <tr key={label} className="border-t border-border/60 align-top">
                    <th scope="row" className="p-3 font-semibold text-text">{label}</th>
                    {cells.map((c, i) => (
                      <td key={i} className={`p-3 ${c === NS ? 'text-text-muted italic' : 'text-text-muted'}`}>{c}</td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="mt-3 text-[12.5px] text-text-muted">
            Sources, read December 4, 2026:{' '}
            {SOURCES.map(([label, href], i) => (
              <span key={href}>{i > 0 && ' · '}<a href={href} target="_blank" rel="noopener noreferrer" className={textLink}>{label} ↗</a></span>
            ))}
          </p>
        </div>
      </section>

      {/* CHECK IT WHERE YOU ADD IT */}
      <section className={section}>
        <div className="max-w-[1080px] mx-auto px-6">
          <h2 className={H2_CLASS}>Check it where you add it</h2>
          <div className="mt-5 grid gap-3 md:grid-cols-2">
            <div className="glass rounded-2xl border border-border/60 p-5">
              <h3 className="text-[18px] font-bold tracking-tight">Claude Code</h3>
              <p className="mt-1.5 text-[14.5px] text-text-muted">The plugin checks every MCP server and package before Claude Code adds it. On Do not connect it asks before you install it, and stops calls to a server that’s already connected.</p>
              <p className="mt-3 text-[14px] grid gap-1">
                <Link to={rp('/rebrand/claude-code')} className={textLink}>AgentAvow for Claude Code →</Link>
                <Link to={rp('/rebrand/docs/claude-mcp-add')} className={textLink}>claude mcp add, and check the server first →</Link>
              </p>
            </div>
            <div className="glass rounded-2xl border border-border/60 p-5">
              <h3 className="text-[18px] font-bold tracking-tight">Codex</h3>
              <p className="mt-1.5 text-[14.5px] text-text-muted">The plugin checks MCP servers when a Codex session starts, and stops a <code className={code}>codex mcp add</code> that reads Do not connect.</p>
              <p className="mt-3 text-[14px] grid gap-1">
                <Link to={rp('/rebrand/codex')} className={textLink}>AgentAvow for Codex →</Link>
                <Link to={rp('/rebrand/docs/codex-mcp-add')} className={textLink}>codex mcp add, and check the server first →</Link>
              </p>
            </div>
          </div>
          <CtaBand
            className="mt-10"
            title="Paste a server. Get an answer."
            line="Every result is signed, so anyone can check it offline."
            primary={{ label: 'Check a tool', to: rp('/rebrand/check') }}
            secondary={{ label: 'How it works', to: rp('/rebrand/how-it-works') }}
          />
        </div>
      </section>
    </div>
  )
}
