import { useEffect, useId, useState } from 'react'

import SEOHead from '../../components/SEOHead'
import { DECISIONS, getTrustTier, type DecisionValue } from '../../components/trust/gradeSystem'
import { H2_CLASS, PageHeader, SECTION_CLASS } from '../components/PageBits'

/**
 * /for-directories: the "show our answer" kit for stores, registries and directories
 * (approved 12-14). A mock listing with the widget, the copy-paste snippet, the bulk
 * lookup and the promises. Self-contained on purpose: the site gets an overhaul later.
 * No brand or competitor names on this page.
 *
 * The mock listing draws sample pills in React (labelled as examples). web/public/answer.js
 * has no option to show an answer it did not get from the lookup. That doesn't stop a
 * host from drawing a look-alike; what proves an answer is ours is the report it links to
 * and the signed attestation, which anyone can check offline. The live widgets below
 * load the real script and show AgentAvow's own tools.
 */

const CONTACT = 'hello@agentavow.com'

const SNIPPET = `<script async src="https://agentavow.com/answer.js"></script>

<!-- one per listing -->
<span data-agentavow-answer="npm/your-package"></span>
<span data-agentavow-answer="your-org/your-repo" data-size="card"></span>`

const CURL = `curl -s https://agentavow.com/api/v1/public/scan/lookup \\
  -H 'Content-Type: application/json' \\
  -d '{"ids": ["your-org/your-repo", "npm/your-package",
               "https://mcp.example.com/mcp"]}'`

const RESPONSE = `{
  "results": [
    {
      "id": "your-org/your-repo",
      "status": "graded",
      "answer": "review",
      "answer_label": "Review before you connect",
      "trust_score": 64,
      "adoption_score": 38,
      "certified": false,
      "report_url": "https://agentavow.com/check/your-org/your-repo",
      "attestation_url": "https://agentavow.com/api/v1/public/scan/your-org/your-repo/verdict.json"
    },
    { "id": "npm/your-package", "status": "not_scanned", ... }
  ],
  "schema_version": 1
}`

const MOCK: { name: string; blurb: string; answer: DecisionValue; trust: number; adoption: number }[] = [
  { name: 'weather-lookup', blurb: 'Current conditions and forecasts for any city.', answer: 'safe', trust: 91, adoption: 72 },
  { name: 'repo-search', blurb: 'Search code and issues across your repositories.', answer: 'review', trust: 63, adoption: 45 },
  { name: 'file-sync-pro', blurb: 'Keeps a local folder in sync with cloud storage.', answer: 'do_not_connect', trust: 28, adoption: 12 },
]

const PROMISES: [string, string][] = [
  ['Free for small and open-source directories.', 'No key, no sign-up. Add the line and it works.'],
  ['Every viewer sees the same answer.', 'The answer comes from the same signed result our own pages show, for every site and every visitor.'],
  ['No payment changes an answer.', 'Listing with us, paying us or embedding the widget never moves a score or an answer.'],
]

const GRAD_TEXT = { background: 'linear-gradient(100deg,#2dd4bf,#e879f9)', WebkitBackgroundClip: 'text', backgroundClip: 'text', color: 'transparent' } as const
const LBL = 'text-[10px] font-bold tracking-[.08em] uppercase text-text-muted'

/** The adoption half-gauge at pill size (the same drawing as answer.js and AdoptionMini). */
function MiniGauge({ pct }: { pct: number }) {
  const gid = useId()
  const cx = 50, cy = 46, r = 36
  const ang = 180 + (pct / 100) * 180
  const pt = (deg: number, rad: number) => [cx + rad * Math.cos((deg * Math.PI) / 180), cy + rad * Math.sin((deg * Math.PI) / 180)]
  const arc = (a0: number, a1: number) => {
    const [x0, y0] = pt(a0, r), [x1, y1] = pt(a1, r)
    return `M${x0.toFixed(1)} ${y0.toFixed(1)} A${r} ${r} 0 0 1 ${x1.toFixed(1)} ${y1.toFixed(1)}`
  }
  const [nx, ny] = pt(ang, r - 8)
  return (
    <svg width="30" height="16" viewBox="0 0 100 52" className="overflow-visible shrink-0" aria-hidden="true">
      <defs>
        <linearGradient id={gid} gradientUnits="userSpaceOnUse" x1="14" y1="0" x2="86" y2="0">
          <stop stopColor="#2dd4bf" /><stop offset="1" stopColor="#e879f9" />
        </linearGradient>
      </defs>
      <path d={arc(180, ang)} fill="none" stroke={`url(#${gid})`} strokeWidth={7} />
      <path d={arc(ang, 360)} fill="none" stroke="#9399b2" strokeWidth={7} opacity={0.25} />
      <line x1={cx} y1={cy} x2={nx.toFixed(1)} y2={ny.toFixed(1)} stroke="#2dd4bf" strokeWidth={3} strokeLinecap="round" />
      <circle cx={cx} cy={cy} r={4.2} fill="#2dd4bf" />
    </svg>
  )
}

/** The widget's pill, drawn in React for the sample listing (same look as answer.js):
 * the answer, the trust score as the six-segment bar in its tier colour, and the
 * adoption gauge with the score in the brand gradient. */
function SamplePill({ answer, trust, adoption }: { answer: DecisionValue; trust: number; adoption: number }) {
  const d = DECISIONS.find((x) => x.value === answer)!
  const t = getTrustTier(trust)
  const lv = Math.round((trust / 100) * 6)
  return (
    <span className="inline-flex flex-wrap max-w-full items-center gap-x-2.5 gap-y-1 rounded-2xl border border-[#2A4040] bg-[#0A0F0F] pl-2.5 pr-3 py-[5px] text-[12.5px] font-medium">
      <span className="inline-flex items-center gap-2.5 whitespace-nowrap">
        <span className="w-2 h-2 rounded-full shrink-0" style={{ background: d.color }} />
        <span className="font-semibold" style={{ color: d.color }}>{d.phrase}</span>
      </span>
      <span className="inline-flex flex-wrap items-center gap-x-2.5 gap-y-1">
        <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
          <span className={LBL}>Trust</span>
          <span className="inline-flex gap-[2px] items-end" aria-hidden="true">
            {Array.from({ length: 6 }).map((_, i) => (
              <span key={i} className="w-[5px] h-[10px] rounded-[1px]" style={{ background: i < lv ? t.color : '#2A4040' }} />
            ))}
          </span>
          <span className="text-[14px] font-extrabold tabular-nums leading-none" style={{ color: t.color }}>{trust}</span>
        </span>
        <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
          <span className={LBL}>Adoption</span>
          <MiniGauge pct={adoption} />
          <span className="text-[14px] font-extrabold tabular-nums leading-none" style={GRAD_TEXT}>{adoption}</span>
        </span>
        <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
          <span className="text-[#2A4040]">|</span>
          <span className="text-primary-light font-semibold">AgentAvow</span>
        </span>
      </span>
    </span>
  )
}

function CodeBlock({ code, label }: { code: string; label: string }) {
  const [copied, setCopied] = useState(false)
  const copy = () => {
    void navigator.clipboard?.writeText(code).then(() => {
      setCopied(true)
      setTimeout(() => setCopied(false), 1500)
    })
  }
  return (
    <div className="mt-3 bg-background border border-border rounded-[10px] overflow-hidden">
      <div className="flex items-center justify-between px-4 py-1.5 border-b border-border/60">
        <span className="text-[12px] text-text-muted">{label}</span>
        <button type="button" onClick={copy} aria-label={`Copy ${label}`} className="text-[12px] font-semibold px-2.5 py-1 rounded-md border border-border text-text-muted hover:text-primary-light hover:border-primary-light transition-colors">
          {copied ? 'Copied' : 'Copy'}
        </button>
      </div>
      <pre className="px-4 py-3 font-mono text-[12.5px] leading-relaxed overflow-x-auto">{code}</pre>
    </div>
  )
}

/** Loads the real answer.js once, and asks it to draw again on a repeat visit. */
function useAnswerScript() {
  useEffect(() => {
    if (document.querySelector('script[data-agentavow-answer-script]')) {
      document.dispatchEvent(new CustomEvent('agentavow:render'))
      return
    }
    const s = document.createElement('script')
    s.src = '/answer.js'
    s.async = true
    s.setAttribute('data-agentavow-answer-script', '')
    document.body.appendChild(s)
  }, [])
}

export default function RebrandForDirectories() {
  useAnswerScript()
  return (
    <div>
      <SEOHead
        title="For stores and directories: show the answer next to each listing"
        description="Show AgentAvow's answer, with a trust score and an adoption score, beside every tool you list. Free for small and open-source directories."
        path="/for-directories"
      />
      <PageHeader
        eyebrow="For stores and directories"
        title="Show AgentAvow's answer next to every listing."
        lede={<>One line of HTML puts the answer beside each tool you list: <b className="font-medium text-text">Safe to connect</b>, <b className="font-medium text-text">Review before you connect</b> or <b className="font-medium text-text">Do not connect</b>, with its trust score and adoption score. It links to the full report.</>}
      />

      <div className={SECTION_CLASS}>
        <div className="max-w-[1080px] mx-auto px-6">
          <h2 className={H2_CLASS}>What your visitors see.</h2>
          <div className="mt-5 glass rounded-2xl border border-border/60 overflow-hidden">
            <div className="px-5 py-3 border-b border-border/60 text-[12px] font-mono uppercase tracking-[.12em] text-text-muted">Example directory</div>
            <ul>
              {MOCK.map((m) => (
                <li key={m.name} className="px-5 py-4 border-b border-border/40 last:border-b-0 flex flex-col sm:flex-row sm:items-center gap-2.5 sm:gap-6">
                  <div className="min-w-0 flex-1">
                    <div className="font-semibold text-[15.5px]">{m.name}</div>
                    <div className="text-text-muted text-[14px]">{m.blurb}</div>
                  </div>
                  <div className="max-w-full"><SamplePill answer={m.answer} trust={m.trust} adoption={m.adoption} /></div>
                </li>
              ))}
            </ul>
          </div>
          <p className="mt-2.5 text-[13px] text-text-muted">Sample listings and answers. The live widget, on our own tools:</p>
          <div className="mt-4 flex flex-col gap-4 items-start">
            <span data-agentavow-answer="AgentAvow/AgentAvow" />
            <span data-agentavow-answer="npm/agentavow-trust" data-size="card" />
          </div>
        </div>
      </div>

      <div className={SECTION_CLASS}>
        <div className="max-w-[1080px] mx-auto px-6">
          <h2 className={H2_CLASS}>Add it to your listings.</h2>
          <p className="mt-2.5 text-text-muted max-w-[62ch]">Load the script once, then add one element per listing. The script looks up every listing on the page in one request. A tool id is a GitHub <code className="font-mono text-[13px]">owner/repo</code>, a package such as <code className="font-mono text-[13px]">npm/name</code> or <code className="font-mono text-[13px]">pypi/name</code>, or an MCP server&apos;s https URL.</p>
          <CodeBlock code={SNIPPET} label="HTML" />
          <ul className="mt-4 grid gap-1.5 text-[14.5px] text-text-muted max-w-[68ch] list-disc pl-5">
            <li>Two sizes: a pill (the default) or <code className="font-mono text-[13px]">data-size=&quot;card&quot;</code>. Add <code className="font-mono text-[13px]">data-theme=&quot;light&quot;</code> on a light page.</li>
            <li>No cookies, no storage, no tracking. Each widget draws in its own shadow root, so your styles and ours never mix.</li>
            <li>It never starts a scan. A tool we haven&apos;t checked shows &quot;Not checked yet&quot; and links to a page where anyone can run the check.</li>
            <li>Using a Content-Security-Policy? Add <code className="font-mono text-[13px]">https://agentavow.com</code> to <code className="font-mono text-[13px]">script-src</code> and <code className="font-mono text-[13px]">connect-src</code>. Current browsers need no <code className="font-mono text-[13px]">style-src</code> change.</li>
          </ul>
        </div>
      </div>

      <div className={SECTION_CLASS}>
        <div className="max-w-[1080px] mx-auto px-6">
          <h2 className={H2_CLASS}>Or look up your whole catalog.</h2>
          <p className="mt-2.5 text-text-muted max-w-[62ch]">Send up to 50 tool ids per call and store the answers with your listings. Results come back in the order you sent them, each with its report and its signed attestation, which anyone can check offline. From a browser, use <code className="font-mono text-[13px]">GET ?id=…&amp;id=…</code> instead.</p>
          <CodeBlock code={CURL} label="Request" />
          <CodeBlock code={RESPONSE} label="Response" />
        </div>
      </div>

      <div className={SECTION_CLASS}>
        <div className="max-w-[1080px] mx-auto px-6">
          <h2 className={H2_CLASS}>What we promise.</h2>
          <div className="grid md:grid-cols-3 gap-3.5 mt-[22px]">
            {PROMISES.map(([h, p]) => (
              <div key={h} className="glass rounded-2xl border border-border/60 p-5 flex flex-col gap-[7px]">
                <h3 className="text-[16.5px] font-bold">{h}</h3>
                <p className="text-text-muted text-[14.5px]">{p}</p>
              </div>
            ))}
          </div>
          <p className="mt-5 text-[14.5px] text-text-muted">Questions, or a large catalog? Write to <a href={`mailto:${CONTACT}`} className="text-primary-light hover:underline">{CONTACT}</a>.</p>
        </div>
      </div>
    </div>
  )
}
