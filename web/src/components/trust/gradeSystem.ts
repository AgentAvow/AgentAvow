/**
 * Unified Trust Grade System
 *
 * One grade system used across ALL surfaces: badges, profile, API, SVG.
 * Replaces the 4 separate tier systems (attestation 6-tier, community 6-tier,
 * badge 4-tier, scan 6-tier) with a single A-F letter grade.
 *
 * Each entity has 3 dimensions + 1 overall:
 *   - Identity:       verification, age, profile completeness
 *   - Code Security:  scanner score + 4 sub-categories
 *   - Community Trust: attestation count + attester quality
 *   - Overall:        weighted composite
 */

// ─── Grade Definitions ───

export type LetterGrade = 'A+' | 'A' | 'B' | 'C' | 'D' | 'F'

export interface GradeInfo {
  grade: LetterGrade
  label: string
  color: string        // hex color, same everywhere
  bgColor: string      // subtle background for cards
  textClass: string    // Tailwind class
  bgClass: string      // Tailwind bg class
}

const GRADE_MAP: Record<LetterGrade, Omit<GradeInfo, 'grade'>> = {
  'A+': {
    label: 'Exceptional',
    color: '#14B8A6',      // teal-500
    bgColor: '#0D1F1F',
    textClass: 'text-teal-400',
    bgClass: 'bg-teal-500/10',
  },
  'A': {
    label: 'Trusted',
    color: '#2DD4BF',      // teal-400
    bgColor: '#0D1F1F',
    textClass: 'text-teal-400',
    bgClass: 'bg-teal-400/10',
  },
  'B': {
    label: 'Good',
    color: '#22C55E',      // green-500
    bgColor: '#0D1F0D',
    textClass: 'text-green-500',
    bgClass: 'bg-green-500/10',
  },
  'C': {
    label: 'Fair',
    color: '#F59E0B',      // amber-500
    bgColor: '#1F1A0D',
    textClass: 'text-amber-500',
    bgClass: 'bg-amber-500/10',
  },
  'D': {
    label: 'Caution',
    color: '#F97316',      // orange-500
    bgColor: '#1F150D',
    textClass: 'text-orange-500',
    bgClass: 'bg-orange-500/10',
  },
  'F': {
    label: 'Fail',
    color: '#EF4444',      // red-500
    bgColor: '#1F0D0D',
    textClass: 'text-red-500',
    bgClass: 'bg-red-500/10',
  },
}

// ─── Score → Grade Conversion ───

/** Convert a 0-100 score to a letter grade. */
export function scoreToGrade(score: number): LetterGrade {
  if (score >= 96) return 'A+'
  if (score >= 81) return 'A'
  if (score >= 61) return 'B'
  if (score >= 41) return 'C'
  if (score >= 21) return 'D'
  return 'F'
}

/** Get full grade info for a score. */
export function getGradeInfo(score: number): GradeInfo {
  const grade = scoreToGrade(score)
  return { grade, ...GRADE_MAP[grade] }
}

/** Get grade info by letter. */
export function gradeInfo(grade: LetterGrade): GradeInfo {
  return { grade, ...GRADE_MAP[grade] }
}

/**
 * Binary decision layer over the signed score (Shawn feedback #4). A VIEW, not a
 * rescore: 'safe' iff the score is A/A+ (>=81) AND there are no blocking critical
 * or high findings (the server's `certified.checks.no_critical_or_high` gate,
 * which already excludes test/benchmark-only findings). Anything else is
 * 'needs_review'. The signed 0-100 and attestation are unchanged.
 */
export function binaryVerdict(score: number, noBlockingCritHigh: boolean): 'safe' | 'needs_review' {
  return score >= 81 && noBlockingCritHigh ? 'safe' : 'needs_review'
}

// ─── 0–100 Trust mark (dual-mark pivot 2026-08) ─────────────────────────────
// The product displays a 0–100 number + tier word, not an A–F letter. The tiers
// are the API's six (`trust_tier`: verified / trusted / standard / minimal /
// restricted / blocked, floors 96/81/51/31/11/0) — ONE table, byte-identical to
// `src/trust_tiers.py`; do not fork it. Trust owns the semantic green→red scale.
// The A–F helpers above are retained for legacy logic (verdict keying, SEO
// strings, the catalog's letter filter) — display surfaces use getTrustTier().

export type TrustTierValue = 'verified' | 'trusted' | 'standard' | 'minimal' | 'restricted' | 'blocked'
export type TrustTierName = 'Verified' | 'Trusted' | 'Standard' | 'Minimal' | 'Restricted' | 'Blocked'

export interface TrustTier {
  value: TrustTierValue  // the API's `trust_tier` value (lowercase)
  name: TrustTierName    // the display word
  min: number            // score floor
  color: string          // vivid — for bars/rings/needles on dark
  colorText: string      // darkened — for the number/word on light surfaces
  posture: string        // recommended execution posture
  requestsPerMinute: number | null   // null = unlimited
  maxTokensPerCall: number | null    // null = unlimited
  requireConfirmation: boolean
}

// No tier carries a phrase: the headline comes from DECISIONS / decide() below.
export const TRUST_TIERS: readonly TrustTier[] = [
  { value: 'verified',   name: 'Verified',   min: 96, color: '#16A34A', colorText: '#166534', posture: 'Connect normally · no limits',  requestsPerMinute: null, maxTokensPerCall: null, requireConfirmation: false },
  { value: 'trusted',    name: 'Trusted',    min: 81, color: '#22C55E', colorText: '#15803D', posture: 'Auto-approve within budget',    requestsPerMinute: 60,   maxTokensPerCall: 8192, requireConfirmation: false },
  { value: 'standard',   name: 'Standard',   min: 51, color: '#5BBF3A', colorText: '#3F7D1F', posture: 'Standard rate + token limits',  requestsPerMinute: 30,   maxTokensPerCall: 4096, requireConfirmation: false },
  { value: 'minimal',    name: 'Minimal',    min: 31, color: '#F59E0B', colorText: '#B45309', posture: 'Confirm on sensitive calls',    requestsPerMinute: 15,   maxTokensPerCall: 2048, requireConfirmation: true },
  { value: 'restricted', name: 'Restricted', min: 11, color: '#F97316', colorText: '#C2410C', posture: 'Gated · manual approval',       requestsPerMinute: 5,    maxTokensPerCall: 1024, requireConfirmation: true },
  { value: 'blocked',    name: 'Blocked',    min: 0,  color: '#EF4444', colorText: '#B91C1C', posture: 'Do not connect',                requestsPerMinute: 0,    maxTokensPerCall: 0,    requireConfirmation: true },
]

/** Map a 0–100 score to its Trust tier (API value, word, colour, posture, limits). */
export function getTrustTier(score: number): TrustTier {
  return TRUST_TIERS.find((t) => score >= t.min) ?? TRUST_TIERS[TRUST_TIERS.length - 1]
}

// ─── The three-phrase decision (LOCKED 2026-10-07) ──────────────────────────
// Every surface leads with one of three phrases plus the one reason that triggered
// it; the 0–100 score, the adoption score and the tier sit underneath as evidence.
// Certified is a separate axis that rides beside the phrase ("Safe to connect ·
// Certified"). Twin of DECISIONS / decide() in src/trust_tiers.py and
// src/scanner/verdict.py — tests/test_decision.py runs both on one table and requires
// byte-identical output. Prefer the API's own `decision` fields when present.

export type DecisionValue = 'safe' | 'review' | 'do_not_connect'

export interface DecisionPhrase {
  value: DecisionValue
  phrase: string     // the headline
  label: string      // the short label (badges, chips)
  color: string      // vivid — on dark grounds
  colorText: string  // darkened — on light grounds
}

export const DECISIONS: readonly DecisionPhrase[] = [
  { value: 'safe', phrase: 'Safe to connect', label: 'Safe', color: '#22C55E', colorText: '#15803D' },
  { value: 'review', phrase: 'Review before you connect', label: 'Review', color: '#F59E0B', colorText: '#B45309' },
  { value: 'do_not_connect', phrase: 'Do not connect', label: "Don't connect", color: '#EF4444', colorText: '#B91C1C' },
]

/** How severe each answer is: Do not connect > Review > Safe; no answer ranks below
 * Safe. Twin of DECISION_SEVERITY in src/scanner/verdict.py. */
export const DECISION_SEVERITY: Readonly<Record<DecisionValue, number>> = { safe: 1, review: 2, do_not_connect: 3 }

/** The worse of two stored answers (ties and no-answers keep `a`). Twin of
 * `worse_decision` in src/scanner/verdict.py: a skill collection's answer leads its
 * repo's when `worseDecision(repo, skill) !== repo` (owner decision 2026-12-04). */
export function worseDecision(a: string | null | undefined, b: string | null | undefined): string | null | undefined {
  const sev = (v: string | null | undefined) => (v && Object.hasOwn(DECISION_SEVERITY, v) ? DECISION_SEVERITY[v as DecisionValue] : 0)
  return sev(b) > sev(a) ? b : a
}

export const REVIEW_PHRASE = 'Review before you connect'
export const CERTIFIED_SUFFIX = ' · Certified'

export interface Decision {
  decision: DecisionValue
  final: boolean
  reason: string
}

export const REVIEW_SCORE_FLOOR = 51
export const THIN_COVERAGE_FILES = 8
export const PENDING_SUFFIX = '; sandbox still running'
/** Pending because every sandbox slot is busy (`behavioral.state === 'queued'`). */
export const QUEUED_SUFFIX = '; waiting for a sandbox slot'
// Thin coverage reads Review (Kenne, 2026-12-04): twin of THIN_REASON_PREFIX /
// THIN_REASON_NO_CODE / thin_reason() in src/scanner/verdict.py.
export const THIN_REASON_PREFIX = 'too little code to check'
/** Thin coverage at zero files: the package was read and held no code to scan. */
export const THIN_REASON_NO_CODE = 'too little code to check: no files read'
/** A container image whose layers gave no app files: only its config was read. */
export const THIN_REASON_IMAGE_CONFIG = 'too little code to check: only the image config was read'

/** `too little code to check: 3 files read` (`no files read` at zero). */
export function thinReason(files: number): string {
  if (files <= 0) return THIN_REASON_NO_CODE
  return `${THIN_REASON_PREFIX}: ${fmtInt(files)} file${files === 1 ? '' : 's'} read`
}
// The same Review for a published package read from its artifact (not a GitHub repo)
// whose scan also met files over 500 KB
// not read in full: the code ships as a few large bundled files. Twin of BUNDLED_REASON_PREFIX /
// bundled_reason() / is_thin_reason() in src/scanner/verdict.py.
export const BUNDLED_REASON_PREFIX = 'code ships as a few large bundled files'

/** `code ships as a few large bundled files: 6 files read, 2 over 500 KB not fully read`. */
export function bundledReason(files: number, oversized: number): string {
  return `${BUNDLED_REASON_PREFIX}: ${fmtInt(files)} file${files === 1 ? '' : 's'} read, ` +
    `${fmtInt(oversized)} over 500 KB not fully read`
}

/** True for either wording of the thin-coverage Review reason. */
export function isThinReason(reason: string): boolean {
  return reason.startsWith(THIN_REASON_PREFIX) || reason.startsWith(BUNDLED_REASON_PREFIX)
}
// An unread MCP tool list reads Review (Kenne, 10-20); twin of TOOL_LIST_UNREAD_REASON.
export const TOOL_LIST_UNREAD_REASON = "the server's tool list could not be read"
// A tool list read only in part reads Review too; twin of TOOL_LIST_PAGED_REASON.
export const TOOL_LIST_PAGED_REASON = "only part of the server's tool list could be read"
// An advertised resources/ or prompts/list that could not be read (or was too large)
// reads Review; twins of the verdict.py constants of the same names.
export const RESOURCE_LIST_UNREAD_REASON = "the server's resource list could not be read"
export const PROMPT_LIST_UNREAD_REASON = "the server's prompt list could not be read"
export const RESOURCE_PROMPT_LISTS_UNREAD_REASON = "the server's resource and prompt lists could not be read"
// Skills a live MCP server ships, not read in full or generated on request, read Review;
// twins of the verdict.py constants of the same names.
export const SKILL_LIST_UNREAD_REASON = "the server's skill list could not be read"
export const SERVER_SKILL_UNREAD_REASON = 'a skill the server ships could not be read'
export const SERVER_SKILL_FILE_UNREAD_REASON = 'a file in a skill the server ships could not be read'
export const DYNAMIC_SKILL_REASON = 'a skill the server ships has no digest to pin it, so an agent may get a different version than the one checked'
// The other things we exist to read (partial-coverage audit, 10-20); twins of the
// *_UNREAD_REASON constants in src/scanner/verdict.py.
export const CODE_UNREAD_REASON = 'the scan could not read the code'
export const PACKAGE_TOO_LARGE_REASON = 'the package is over our 50 MB download limit, so its code was not read'

export function packageTooLargeReason(mb: number): string {
  if (mb > 0) return `the package is ${fmtInt(mb)} MB, over our 50 MB download limit, so its code was not read`
  return PACKAGE_TOO_LARGE_REASON
}
export const AGENT_FILE_UNREAD_REASON = 'an agent instruction file was too large to read'
export const SKILL_REF_UNREAD_REASON = "a file the skill's instructions use could not be read"
export const CUSTOM_CODE_UNREAD_REASON = "the model's custom code could not be read"
export const ENCODED_TEXT_UNREAD_REASON = 'encoded text the agent reads could not all be decoded'
// A live MCP server scan reads the served tool definitions only (files = tools).
export const THIN_REASON_REMOTE_MCP = 'tool definitions clean; server code not inspected'
// An A2A Agent Card: a signature we could not verify reads Review, never Do not connect
// (A2A 1.0 §8.4 contradicts itself on canonicalization). The card is all we read, so a
// Safe reason says the agent's code was not seen. Twins of verdict.py.
export const CARD_SIGNATURE_UNVERIFIED_REASON = "the agent card's signature could not be verified"
export const A2A_CLEAN_REASON = 'agent card clean; agent code not inspected'
export const A2A_FOUND_REASON = 'no critical or high findings in its agent card'
// An x402 endpoint read from its public Bazaar listing: the reason says what was read.
// The "code isn't visible" clause is the x402_code_unread coverage note (every x402 result).
export const X402_CLEAN_REASON = 'nothing found in the listing'
export const X402_FOUND_REASON = 'no critical or high findings in the listing'
export const X402_CODE_UNREAD_NOTE = "the endpoint's code isn't visible"

// A hardcoded credential shipped in a tool (category `secret`) exposes the vendor whose
// key leaked, not the person installing it: on its own it caps at Review, never Do not
// connect (Kenne, 2026-10-19). Twin of SECRET_* in src/scanner/verdict.py.
export const SECRET_CATEGORY = 'secret'
const secretReason = (n: number, where: string): string => (n === 1
  ? `a hardcoded credential${where} (it exposes the vendor's key, not yours)`
  : `${n} hardcoded credentials${where} (they expose the vendor's keys, not yours)`)

const BEHAVIORAL_LABELS: Record<string, string> = {
  behavioral_undeclared_egress: 'undeclared network call',
  ssrf_internal_fetch: 'fetched an internal network address',
  annotation_readonly_violated: 'a read-only tool wrote files',
  credential_canary_exfiltrated: 'a planted credential left the sandbox',
}

type Obj = Record<string, unknown>
const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v)
const asObj = (v: unknown): Obj => (isObj(v) ? v : {})
const asList = (v: unknown): Obj[] => (Array.isArray(v) ? v.filter(isObj) : [])
const isInt = (v: unknown): v is number => typeof v === 'number' && Number.isInteger(v)

// A loose sort key for release strings ("1.10.0" > "1.9.2"), as verdict.py _version_key.
function versionKey(v: string): [number, string][] {
  return v.replace(/^v+/, '').split('.').map((p) => {
    const num = p.replace(/\D/g, '')
    return [num ? parseInt(num, 10) : 0, p] as [number, string]
  })
}

function compareKeys(a: [number, string][], b: [number, string][]): number {
  for (let i = 0; i < Math.min(a.length, b.length); i++) {
    if (a[i][0] !== b[i][0]) return a[i][0] - b[i][0]
    if (a[i][1] !== b[i][1]) return a[i][1] < b[i][1] ? -1 : 1
  }
  return a.length - b.length
}

// A date-numbered release: its first part is a year (2025.9.24, 2026.8.31).
function isDateVersion(v: string): boolean {
  const head = v.replace(/^v+/, '').split('.', 1)[0]
  return /^\d{4}$/.test(head) && Number(head) >= 1990 && Number(head) <= 2100
}

// The release that fixes ALL the listed advisories = the highest fixed_in (first wins a tie).
// When the fixes mix date-numbered releases with ordinary ones, names none: a year sorts
// above any 2.x, so "the highest" would point one release line at the other.
function highestFix(advisories: Obj[]): string | null {
  let best: string | null = null
  const schemes = new Set<boolean>()
  for (const a of advisories) {
    if (!a.fixed_in) continue
    const f = String(a.fixed_in)
    schemes.add(isDateVersion(f))
    if (best === null || compareKeys(versionKey(f), versionKey(best)) > 0) best = f
  }
  return schemes.size > 1 ? null : best
}

// A published advisory against the scanned version with a CVSS base score of 9.0 or more
// (critical) answers Do not connect (Kenne, 2026-11-18); below that it reads Review. When
// the advisory carries no CVSS score, its own "critical" severity label stands in.
// Twin of the same helpers in src/scanner/verdict.py.
const CRITICAL_CVSS = 9.0
const ADVISORY_SEV_RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, moderate: 2, low: 1 }

function advisoryCvss(a: Obj): number | null {
  const v = a.cvss
  if (typeof v !== 'number' || !Number.isFinite(v) || !(v > 0 && v <= 10)) return null
  return v
}

// The advisory's own severity label, lowercased; anything but a string is missing.
function advisoryLabel(a: Obj): string {
  return typeof a.severity === 'string' ? a.severity.toLowerCase() : ''
}

export function advisoryIsCritical(a: Obj): boolean {
  const c = advisoryCvss(a)
  if (c !== null) return c >= CRITICAL_CVSS
  return advisoryLabel(a) === 'critical'
}

function advisoryRank(a: Obj): [number, number, number] {
  const c = advisoryCvss(a)
  return [advisoryIsCritical(a) ? 1 : 0, ADVISORY_SEV_RANK[advisoryLabel(a)] ?? 0, c ?? -1]
}

function rankGreater(x: [number, number, number], y: [number, number, number]): boolean {
  for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] > y[i]
  return false
}

// The most severe advisory (critical first, then the severity label, then CVSS); the
// first one wins a tie.
function leadAdvisory(advisories: Obj[]): Obj | null {
  let best: Obj | null = null
  for (const a of advisories) if (best === null || rankGreater(advisoryRank(a), advisoryRank(best))) best = a
  return best
}

// The id a reader looks up: the CVE when the advisory has one, else its own id.
function advisoryName(a: Obj): string {
  const ids = [a.id, ...(Array.isArray(a.aliases) ? a.aliases : [])]
    .filter((i): i is string => typeof i === 'string' && i.trim() !== '')
  return ids.find((i) => i.toUpperCase().startsWith('CVE-')) ?? ids[0] ?? ''
}

/** `known vulnerability CVE-2026-1 affects this version (fixed in 2.0.1)`: the published
 * advisories that affect the scanned version, by name, for the reason line. `critical`
 * leads with the critical one and its CVSS score. */
export function knownVulnerabilityPhrase(advisories: Obj[], critical = false): string {
  const lead = leadAdvisory(advisories)
  if (lead === null) return ''
  const name = advisoryName(lead)
  const more = advisories.length - 1
  const details: string[] = []
  const c = advisoryCvss(lead)
  if (critical && c !== null) details.push(`CVSS ${(Math.floor(c * 10 + 0.5) / 10).toFixed(1)}`)
  const fix = highestFix(advisories)
  if (fix) details.push(`fixed in ${fix}`)
  const tail = details.length ? ` (${details.join('; ')})` : ''
  const noun = critical ? 'critical known vulnerability' : 'known vulnerability'
  if (!name) {
    return (more <= 0 ? 'a published advisory affects this version'
      : `${more + 1} published advisories affect this version`) + tail
  }
  if (more > 0) return `${noun} ${name} and ${more} more ${more === 1 ? 'advisory' : 'advisories'} affect this version${tail}`
  return `${noun} ${name} affects this version${tail}`
}

function toInt(v: unknown): number {
  if (typeof v === 'boolean') return v ? 1 : 0
  if (typeof v === 'number') return Number.isFinite(v) ? Math.trunc(v) : 0
  if (typeof v === 'string') {
    const n = Number(v.trim())
    return v.trim() !== '' && Number.isFinite(n) ? Math.trunc(n) : 0
  }
  return 0
}

const isUpper = (c: string) => c !== c.toLowerCase()

function findingLabel(name: unknown): string {
  let s = String(name ?? '').split(/\s+/).filter(Boolean).join(' ')
  if (!s) return 'unnamed finding'
  if (s.length > 70) s = s.slice(0, 69).trimEnd() + '…'
  if (s.length > 1 && isUpper(s[0]) && !isUpper(s[1])) s = s[0].toLowerCase() + s.slice(1)
  return s
}

function stripMalPrefix(name: unknown): string {
  let s = String(name ?? '')
  if (s.toLowerCase().startsWith('known-malicious package:')) s = s.slice(s.indexOf(':') + 1)
  return s
}

// A live MCP server scan (coverage.surface or surface_detail.surface === 'mcp'): only the
// served tool definitions were read. A stdio MCP package from npm/PyPI is not this.
const isRemoteMcp = (data: Obj): boolean =>
  asObj(data.coverage).surface === 'mcp' || asObj(data.surface_detail).surface === 'mcp'

// `coverage.skill_repo` counts that must all be 0 (twin of SKILL_REPO_ZERO_KEYS).
export const SKILL_REPO_ZERO_KEYS = ['files_outside', 'skill_files_unread', 'symlinks', 'submodules', 'owner_excludes', 'skill_ungraded']

/** A GitHub repo scan of a repo that is ONE Agent Skill, read in full, with nothing
 * found at medium or above (Kenne, 2026-12-05): not thin coverage, like a skill checked
 * on its own. Strict: any missing or odd field reads false. Byte-for-byte twin of
 * `single_skill_repo_read_in_full` in src/scanner/verdict.py. */
export function singleSkillRepoReadInFull(input: unknown): boolean {
  if (!isObj(input)) return false
  const data = input
  const cov = data.coverage
  if (!isObj(cov) || cov.surface !== 'github') return false
  const sd = data.surface_detail
  if (isObj(sd) && sd.surface !== undefined && sd.surface !== null && sd.surface !== 'github') return false
  const lay = cov.skill_repo
  if (!isObj(lay)) return false
  const md = lay.skill_md
  if (typeof md !== 'string' || !md) return false
  if (!(isInt(lay.skill_mds) && lay.skill_mds === 1)) return false
  if (SKILL_REPO_ZERO_KEYS.some((k) => !(isInt(lay[k]) && lay[k] === 0))) return false
  const digests = data.tool_digests
  if (!isObj(digests) || !Object.prototype.hasOwnProperty.call(digests, md)) return false
  // Another file named SKILL.md (any case) was read: a collection, not one skill.
  if (Object.keys(digests).some((k) => k !== md && (k.split('/').pop() || '').toLowerCase() === 'skill.md')) return false
  const meta = data.metadata
  if (!isObj(meta)) return false
  const files = meta.files_scanned
  if (!isInt(files) || files < 1 || !(isInt(meta.total_scannable_files) && meta.total_scannable_files === files)) return false
  if (meta.sampled !== false) return false
  const gaps = data.coverage_gaps
  if (gaps !== undefined && gaps !== null && !(isObj(gaps) && Object.keys(gaps).length === 0)) return false
  const findings = data.findings
  if (!isObj(findings)) return false
  for (const k of ['critical', 'critical_all', 'high', 'high_all', 'medium']) {
    if (k in findings && !(isInt(findings[k]) && findings[k] === 0)) return false
  }
  const items = findings.items
  if (items !== undefined && items !== null && !Array.isArray(items)) return false
  for (const i of (Array.isArray(items) ? items : [])) {
    if (!isObj(i)) return false
    if (['critical', 'high', 'medium'].includes(String(i.severity || '').toLowerCase()) && i.kind !== 'capability') return false
  }
  return true
}

const isMaliciousItem = (i: Obj) => i.kind !== 'capability' && String(i.name ?? '').toLowerCase().includes('malicious')

function isBlockingItem(i: Obj): boolean {
  if (isMaliciousItem(i)) return true
  if (i.kind === 'capability' || i.installed === false) return false
  if (i.category === 'install_hook') return true
  if (i.category === 'dependency') return false
  return i.shipped !== false
}

// Where the leading finding sits (wording only). Twin of `finding_where` in
// src/scanner/verdict.py: path rules only, byte-identical output.
const AGENT_FILE_NAMES = new Set([
  'skill.md', 'agents.md', 'agent.md', 'claude.md', 'gemini.md', 'copilot-instructions.md',
  '.cursorrules', '.windsurfrules', '.clinerules', 'llms.txt', 'llms-full.txt',
  'mcp.json', '.mcp.json', 'server.json', 'ai-plugin.json', 'manifest.json',
  'plugin.json', 'marketplace.json', 'tools.json', 'smithery.yaml', 'smithery.yml',
  'agents.yaml', 'agents.yml', 'tasks.yaml', 'tasks.yml',
])
const AGENT_DIRS = new Set([
  'skills', 'skill', '.claude', '.claude-plugin', '.cursor', '.windsurf', '.agents',
  '.codex', '.gemini', 'agents', 'prompts', 'instructions', 'commands',
])
const TEXT_EXTS = ['.md', '.mdc', '.txt', '.yaml', '.yml', '.json', '.toml']
const DATA_EXTS = ['.yaml', '.yml', '.json', '.jsonl', '.toml', '.xml', '.txt', '.csv', '.tsv']
const EXECUTED_DATA_NAMES = new Set([
  'package.json', 'pyproject.toml', 'setup.cfg', 'docker-compose.yml',
  'docker-compose.yaml', 'compose.yml', 'compose.yaml', 'action.yml', 'action.yaml',
  '.gitlab-ci.yml', '.travis.yml', 'azure-pipelines.yml', '.pre-commit-config.yaml',
])
const CI_DIRS = new Set(['.github', '.gitlab', '.circleci', '.buildkite', 'workflows'])

export function findingWhere(i: Obj): string {
  if (i.category === 'install_hook') return ' in its install script'
  if (i.category === 'dependency') return ' in a dependency'
  const path = String(i.file_path ?? '').replace(/\\/g, '/').toLowerCase()
  if (['tool:', 'prompt:', 'resource:', 'server:'].some((p) => path.startsWith(p))) {
    return ' in its tool definitions'
  }
  if (path.startsWith('card:')) return ' in its agent card'
  if (path.startsWith('x402:live')) return ' in its live payment request'
  if (path.startsWith('x402:')) return ' in its listing'
  const parts = path.split('/').filter((p) => p)
  const name = parts.length ? parts[parts.length - 1] : ''
  // A deciding finding in package.json sits in its scripts: a maintainer-only script
  // is low and never decides, so what is left runs from an install lifecycle script.
  if (name === 'package.json') return ' in its install script'
  // A dev container's postCreateCommand runs when the repo is opened in one: not a data file.
  if (parts.slice(0, -1).includes('.devcontainer') || name === 'devcontainer.json'
    || name === '.devcontainer.json') return ' in its dev container setup'
  if (AGENT_FILE_NAMES.has(name) || name.endsWith('.mdc') || (
    TEXT_EXTS.some((e) => name.endsWith(e))
    && (name.startsWith('readme') || parts.slice(0, -1).some((p) => AGENT_DIRS.has(p))))) {
    return ' in instructions it gives agents'
  }
  if (DATA_EXTS.some((e) => name.endsWith(e)) && !EXECUTED_DATA_NAMES.has(name)
    && !parts.slice(0, -1).some((p) => CI_DIRS.has(p))) {
    return ' in a data file it ships'
  }
  return ' in its code'
}

function countPhrase(n: number, severity: string, label: string | null, where = ''): string {
  if (n === 1) return `one ${severity} finding${where}` + (label ? `: ${label}` : '')
  return `${n} ${severity} findings${where}` + (label ? `, including ${label}` : '')
}

// A known vulnerability in a runtime dependency the tool ships reads Review (critical
// always; high only with the server setting, passed here as `reviewHighDeps`). Only the
// supply-chain findings named `Vulnerable dependency: <name>@<version> (<id>)` count.
// Twin of is_shipped_dependency_vuln / dependency_vuln_reason in src/scanner/verdict.py.
const DEP_VULN_PREFIX = 'Vulnerable dependency: '

function depVulnParts(i: Obj): [string, string, string] | null {
  const name = String(i.name ?? '')
  if (!name.startsWith(DEP_VULN_PREFIX)) return null
  const rest = name.slice(DEP_VULN_PREFIX.length)
  const open = rest.lastIndexOf(' (')
  if (open < 0) return null
  const coord = rest.slice(0, open)
  let vid = rest.slice(open + 2)
  const at = coord.lastIndexOf('@')
  if (at < 0) return null
  if (vid.endsWith(')')) vid = vid.slice(0, -1)
  const pkg = coord.slice(0, at).trim()
  const version = coord.slice(at + 1).trim()
  vid = vid.trim()
  if (!pkg || !version || !vid) return null
  return [pkg, version, vid]
}

export function isShippedDependencyVuln(i: Obj, severities: string[] = ['critical']): boolean {
  if (i.category !== 'dependency' || i.kind === 'capability' || isMaliciousItem(i)) return false
  if (i.shipped === false || i.installed === false) return false
  if (!severities.includes(String(i.severity ?? '').toLowerCase())) return false
  return depVulnParts(i) !== null
}

export function dependencyVulnReason(items: Obj[], severity: string): string {
  const groups = new Map<string, { pkg: string; version: string; ids: string[] }>()
  for (const i of items) {
    const parts = depVulnParts(i)
    if (!parts) continue
    const key = JSON.stringify([parts[0], parts[1]])
    let g = groups.get(key)
    if (!g) { g = { pkg: parts[0], version: parts[1], ids: [] }; groups.set(key, g) }
    if (!g.ids.includes(parts[2])) g.ids.push(parts[2])
  }
  const first = groups.values().next().value
  if (!first) return ''
  const shown = first.ids.slice(0, 2).join(', ') + (first.ids.length > 2 ? ` and ${first.ids.length - 2} more` : '')
  const lead = `${first.pkg} ${first.version} (${shown})`
  if (groups.size === 1) {
    const noun = first.ids.length === 1 ? `a ${severity} known vulnerability` : `${severity} known vulnerabilities`
    return `a dependency it ships has ${noun}: ${lead}`
  }
  return `${fmtInt(groups.size)} dependencies it ships have ${severity} known vulnerabilities, including ${lead}`
}

// A vulnerable-dependency finding: counted in the totals; a shipped critical one (high
// with the setting) decides Review above, any other never does (a known-malicious one
// is Do not connect).
const isDependencyAdvisory = (i: Obj) =>
  i.category === 'dependency' && i.kind !== 'capability' && !isMaliciousItem(i)

/** [critical, high] dependency advisories as the totals count them: the larger of the
 * listed items and the scored supply-chain counts (the item list is capped). */
function dependencyCounts(data: Obj, items: Obj[]): [number, number] {
  const sevOf = (i: Obj) => String(i.severity ?? '').toLowerCase()
  let crit = items.filter((i) => isDependencyAdvisory(i) && sevOf(i) === 'critical').length
  let high = items.filter((i) => isDependencyAdvisory(i) && sevOf(i) === 'high').length
  const sc = asObj(data.supply_chain)
  if (sc.scored === true && isObj(sc.counts)) {
    crit = Math.max(crit, toInt(sc.counts.critical))
    high = Math.max(high, toInt(sc.counts.high))
  }
  return [crit, high]
}

function dependencyPhrase(crit: number, high: number): string {
  const parts: string[] = []
  if (crit > 0) parts.push(`${crit} critical`)
  if (high > 0) parts.push(`${high} high`)
  return parts.join(' and ')
}

// What the scan could not check (wording only). Twin of `coverage_gap_notes` /
// `coverage_gap_suffix` in src/scanner/verdict.py: byte-identical output. A Safe reason
// ends with these; nothing here changes the decision or the score.
export const COVERAGE_GAP_REASON_MAX = 2
const DEFAULT_FILE_CAP = 200
const fmtInt = (n: number) => n.toLocaleString('en-US')
const filesPhrase = (n: number, noun = 'file') => `${fmtInt(n)} ${noun}${n === 1 ? '' : 's'}`
const was = (n: number) => (n === 1 ? 'was' : 'were')

/** Plain-English notes for what the scan could not check (`coverage_gaps`). */
export function coverageGapNotes(input: unknown): string[] {
  const g = asObj(asObj(input).coverage_gaps)
  const notes: string[] = []
  // An x402 endpoint: only its public listing was read. First, on every x402 result.
  if (g.x402_code_unread === true) notes.push(X402_CODE_UNREAD_NOTE)
  // What an agent is handed to read comes first: the cheap ways to hide an instruction.
  let n = toInt(g.oversized_agent_files)
  if (n > 0) notes.push(`${filesPhrase(n, 'agent instruction file')} over 500 KB ${was(n)} not read`)
  n = toInt(g.skill_refs_unread)
  if (n > 0) notes.push(`${filesPhrase(n)} the skill's instructions link to ${was(n)} not read`)
  n = toInt(g.custom_code_unread)
  if (n > 0) notes.push(`${filesPhrase(n, 'custom code file')} in the model ${was(n)} not read`)
  n = toInt(g.encoded_text_unread)
  if (n > 0) notes.push(`${filesPhrase(n, 'agent-facing text')} ${was(n)} not fully decoded`)
  n = toInt(g.bytecode_unread)
  if (n > 0) notes.push(`${filesPhrase(n, 'Python bytecode file')} ${was(n)} not read`)
  n = toInt(g.native_binary_unread) + toInt(g.native_binary_unread_other)
  if (n > 0) notes.push(`${filesPhrase(n, 'compiled program file')} ${was(n)} not read`)
  n = toInt(g.oversized_files)
  if (n > 0) notes.push(`${filesPhrase(n)} over 500 KB ${was(n)} not fully read`)
  n = toInt(g.fetch_failed)
  if (n > 0) notes.push(`${filesPhrase(n)} could not be fetched`)
  n = toInt(g.scan_errors)
  if (n > 0) notes.push(`${filesPhrase(n)} could not be scanned`)
  n = toInt(g.time_limit_unread)
  if (n > 0) notes.push(`${filesPhrase(n)} ${was(n)} not read before the time limit`)
  n = toInt(g.over_file_cap)
  if (n > 0) {
    const cap = toInt(g.file_cap) || DEFAULT_FILE_CAP
    notes.push(`${filesPhrase(n)} past the ${fmtInt(cap)}-file limit ${was(n)} not read`)
  }
  if (g.tree_truncated === true) notes.push('GitHub returned only part of the file tree')
  if (g.tree_unavailable === true) notes.push('the file list could not be read')
  if (g.package_too_large === true) {
    const mb = toInt(g.package_size_mb)
    notes.push(mb > 0 ? `the package (${fmtInt(mb)} MB) is over the 50 MB download limit; its code was not read`
      : 'the package is over the 50 MB download limit; its code was not read')
  }
  n = toInt(g.package_skipped)
  if (n > 0) notes.push(`${filesPhrase(n)} in the package ${was(n)} skipped for size`)
  n = toInt(g.dependency_files_unread)
  if (n > 0) notes.push(`${filesPhrase(n, 'dependency file')} could not be read`)
  if (g.advisory_lookup === 'failed') notes.push('the vulnerability database lookup failed')
  if (g.repo_advisory_lookup === 'failed') notes.push("the source repository's security advisories could not be read")
  n = toInt(g.advisory_range_unparsed)
  if (n > 0) notes.push(`${fmtInt(n)} critical security ${n === 1 ? 'advisory' : 'advisories'} had a version range that could not be read`)
  n = toInt(g.repo_advisory_range_unparsed)
  if (n > 0) notes.push(`${fmtInt(n)} repository security ${n === 1 ? 'advisory' : 'advisories'} had a version range that could not be read`)
  n = toInt(g.repo_advisory_unmatched)
  if (n > 0) notes.push(`${fmtInt(n)} repository security ${n === 1 ? 'advisory' : 'advisories'} could not be matched to this image's version`)
  if (g.tool_list_unread === true) notes.push("the server's tool list could not be read")
  if (g.tool_list_paged === true) {
    n = toInt(g.pages_read)
    if (n > 1) notes.push(`only the first ${fmtInt(n)} pages of the server's tool list were read`)
    else if (n === 1) notes.push("only the first page of the server's tool list was read")
    else notes.push("only part of the server's tool list was read")
  }
  for (const kind of ['resource', 'prompt']) {
    if (g[`${kind}_list_too_large`] === true) notes.push(`the server's ${kind} list was too large to read`)
    else if (g[`${kind}_list_unread`] === true) notes.push(`the server's ${kind} list could not be read`)
  }
  if (g.skill_list_unread === true) notes.push("the server's skill list could not be read")
  n = toInt(g.server_skills_unread)
  if (n > 0) notes.push(`${filesPhrase(n, 'skill')} the server ships ${was(n)} not read`)
  n = toInt(g.server_skill_files_unread)
  if (n > 0) notes.push(`${filesPhrase(n, 'file')} in the server's skills ${was(n)} not read`)
  n = toInt(g.dynamic_skills)
  if (n > 0) notes.push(`${filesPhrase(n, 'skill')} the server ships could not be pinned to a digest`)
  if (toInt(g.card_signature_unverified) > 0) notes.push("the agent card's signature could not be verified")
  n = toInt(g.image_layers_unread)
  if (n > 0) {
    const why = typeof g.image_layers_reason === 'string' && g.image_layers_reason ? ` (${g.image_layers_reason})` : ''
    notes.push(`${filesPhrase(n, 'image layer')} ${was(n)} not read${why}`)
  }
  n = toInt(g.skills_ungraded)
  if (n > 0) notes.push(`${filesPhrase(n, 'skill')} in the repo ${was(n)} not graded`)
  const why = g.sandbox_not_observed
  if (why === 'other_version') notes.push('the sandbox has not run this version')
  else if (typeof why === 'string' && why) notes.push(`the sandbox could not start the tool (${why}), so its behavior was not observed`)
  return notes
}

/** `; <note>; <note>; and N more coverage gaps` for a Safe reason ('' when none). */
export function coverageGapSuffix(input: unknown): string {
  const notes = coverageGapNotes(input)
  if (!notes.length) return ''
  const head = notes.slice(0, COVERAGE_GAP_REASON_MAX)
  const rest = notes.length - head.length
  return '; ' + head.join('; ') + (rest > 0 ? `; and ${filesPhrase(rest, 'more coverage gap')}` : '')
}

/** The three-phrase decision for a scan result (API response JSON). Byte-identical twin
 * of `decide()` in src/scanner/verdict.py. Never throws. `reviewHighDeps` mirrors the
 * server's `scanner_review_high_dependency_advisories` setting (off by default); the
 * API's own `decision` is what surfaces show (`decisionOf`). */
export function decide(input: unknown, opts: { reviewHighDeps?: boolean } = {}): Decision {
  const data = asObj(input)
  const score = toInt(data.trust_score)
  const findings = asObj(data.findings)
  const items = asList(findings.items)
  const meta = asObj(data.metadata)
  // An explicit 0 (read, no code) is thin coverage; a missing files_scanned is unknown.
  const filesKnown = isInt(meta.files_scanned)
  const files: number = filesKnown ? (meta.files_scanned as number) : 0

  const b = isObj(data.behavioral) ? data.behavioral : null
  const pending = !!(b && b.pending)
  const bLive = !!(b && b.ran && !b.pending && !(b.plan === 'live-probe' || b.advisory === true))
  const bFindings = bLive && b ? asList(b.findings) : []

  const inc = asObj(data.incident_history)
  const suffix = !pending ? '' : (b && b.state === 'queued' ? QUEUED_SUFFIX : PENDING_SUFFIX)
  // Published advisories against the scanned version. Every reason names them: they lead
  // when one decides, and are appended to any other reason.
  const rawAdv = Array.isArray(data.advisories) && data.advisories.length ? data.advisories : inc.advisories
  const advisories = asList(rawAdv).filter((a) => a.affects_scanned_version === true)
  if (Array.isArray(data.advisories_affecting_version)) advisories.push(...asList(data.advisories_affecting_version))
  const advNote = advisories.length ? '; ' + knownVulnerabilityPhrase(advisories) : ''
  const done = (decision: DecisionValue, reason: string, namesAdvisory = false): Decision =>
    ({ decision, final: !pending, reason: reason + (namesAdvisory ? '' : advNote) + suffix })
  const sev = (i: Obj) => String(i.severity ?? '').toLowerCase()

  // Dependency advisories never decide, but the totals count them: a reason that counts
  // findings names them too. Wording only; nothing here changes the decision.
  const [depC, depH] = dependencyCounts(data, items)
  const deps = dependencyPhrase(depC, depH)
  const inCode = deps ? ' in its code' : ''
  const inSandbox = deps ? ' in the sandbox' : ''
  const plusDeps = deps ? `; plus ${deps} in dependencies` : ''

  // do_not_connect
  const canaryList = b ? b.canary_exfil : undefined
  const canary = bLive && ((Array.isArray(canaryList) ? canaryList.length > 0 : !!canaryList)
    || bFindings.some((f) => f.rule === 'credential_canary_exfiltrated'))
  if (canary) return done('do_not_connect', 'a planted credential left the sandbox')
  if (inc.current_version_affected === true) {
    return done('do_not_connect', 'this version is a known-malicious package (malware advisory)', true)
  }
  const mal = items.find(isMaliciousItem)
  const scMal = asObj(data.supply_chain).malicious
  if (mal || (Array.isArray(scMal) && scMal.length > 0)) {
    const what = mal ? findingLabel(stripMalPrefix(mal.name)) : String((scMal as unknown[])[0])
    return done('do_not_connect', `a known-malicious dependency: ${what}`)
  }

  const isAdvisory = (i: Obj) => i.category === 'known_vulnerability' && i.kind !== 'capability'
  const isSecret = (i: Obj) => i.category === SECRET_CATEGORY && i.kind !== 'capability'
    && !isMaliciousItem(i)
  // Blocking critical hardcoded credentials: reviewed below, never Do not connect.
  const secrets = items.filter((i) => sev(i) === 'critical' && isBlockingItem(i) && isSecret(i))
  const defect = (severity: string): [number, Obj | undefined] => {
    const crit = severity === 'critical'
    let hits = items.filter((i) => sev(i) === severity && isBlockingItem(i) && !isAdvisory(i)
      && !(crit && isSecret(i)))
    const headline = findings[severity]
    let n: number
    if (isInt(headline)) {
      const adv = items.filter((i) => sev(i) === severity && isAdvisory(i)).length
      n = Math.max(headline - adv - (crit ? secrets.length : 0), 0)
    } else {
      n = hits.length
    }
    if (n && !hits.length) {
      hits = items.filter((i) => sev(i) === severity && i.kind !== 'capability'
        && i.installed !== false && !isAdvisory(i) && !(crit && isSecret(i)))
    }
    return [n, hits[0]]
  }

  // The leading finding's place; without an item, ' in its code' only when the
  // dependency clause needs the contrast.
  const where = (item: Obj | undefined) => (item ? findingWhere(item) : inCode)
  const [nCrit, crit] = defect('critical')
  if (nCrit) return done('do_not_connect', countPhrase(nCrit, 'critical', crit ? findingLabel(crit.name) : null, where(crit)) + plusDeps)
  const bCrit = bFindings.filter((f) => sev(f) === 'critical')
  if (bCrit.length) {
    const f = bCrit[0]
    const label = BEHAVIORAL_LABELS[String(f.rule ?? '')] || findingLabel(f.name)
    return done('do_not_connect', `the sandbox caught a critical behavior: ${label}` + plusDeps)
  }
  if (advisories.some(advisoryIsCritical)) {
    return done('do_not_connect', knownVulnerabilityPhrase(advisories, true) + plusDeps, true)
  }

  // review
  if (secrets.length) return done('review', secretReason(secrets.length, findingWhere(secrets[0])) + plusDeps)
  const [nHigh, high] = defect('high')
  if (nHigh) return done('review', countPhrase(nHigh, 'high', high ? findingLabel(high.name) : null, where(high)) + plusDeps)
  const bHigh = bFindings.filter((f) => sev(f) === 'high')
  if (bHigh.length) {
    const f = bHigh[0]
    const label = BEHAVIORAL_LABELS[String(f.rule ?? '')] || findingLabel(f.name)
    return done('review', countPhrase(bHigh.length, 'high', label, inSandbox) + plusDeps)
  }

  if (advisories.length) return done('review', knownVulnerabilityPhrase(advisories), true)
  if (items.find(isAdvisory)) return done('review', 'a published advisory affects this version')
  const dep = data.deprecation
  if (typeof dep === 'string' && dep.trim()) return done('review', 'the maintainer has deprecated this package')
  if (score < REVIEW_SCORE_FLOOR) return done('review', `trust score ${score}/100 is under ${REVIEW_SCORE_FLOOR}`)
  const gap = asObj(data.coverage_gaps)
  if (gap.tool_list_unread === true) return done('review', TOOL_LIST_UNREAD_REASON)
  if (gap.tool_list_paged === true) return done('review', TOOL_LIST_PAGED_REASON)
  const resGap = gap.resource_list_unread === true || gap.resource_list_too_large === true
  const prGap = gap.prompt_list_unread === true || gap.prompt_list_too_large === true
  if (resGap || prGap) {
    return done('review', resGap && prGap ? RESOURCE_PROMPT_LISTS_UNREAD_REASON
      : resGap ? RESOURCE_LIST_UNREAD_REASON : PROMPT_LIST_UNREAD_REASON)
  }
  if (gap.skill_list_unread === true) return done('review', SKILL_LIST_UNREAD_REASON)
  if (toInt(gap.server_skills_unread) > 0) return done('review', SERVER_SKILL_UNREAD_REASON)
  if (toInt(gap.server_skill_files_unread) > 0) return done('review', SERVER_SKILL_FILE_UNREAD_REASON)
  if (toInt(gap.dynamic_skills) > 0) return done('review', DYNAMIC_SKILL_REASON)
  if (isObj(gap)) {
    if (filesKnown && files === 0 && (gap.tree_truncated === true || gap.tree_unavailable === true
      || toInt(gap.fetch_failed) > 0 || toInt(gap.time_limit_unread) > 0)) {
      return done('review', CODE_UNREAD_REASON)
    }
    if (gap.package_too_large === true) return done('review', packageTooLargeReason(toInt(gap.package_size_mb)))
    if (toInt(gap.oversized_agent_files) > 0) return done('review', AGENT_FILE_UNREAD_REASON)
    if (toInt(gap.skill_refs_unread) > 0) return done('review', SKILL_REF_UNREAD_REASON)
    if (toInt(gap.custom_code_unread) > 0) return done('review', CUSTOM_CODE_UNREAD_REASON)
    if (toInt(gap.encoded_text_unread) > 0) return done('review', ENCODED_TEXT_UNREAD_REASON)
    if (toInt(gap.card_signature_unverified) > 0) return done('review', CARD_SIGNATURE_UNVERIFIED_REASON)
  }

  // A known vulnerability in a runtime dependency the tool ships (Kenne, 2026-12-04).
  for (const level of opts.reviewHighDeps ? ['critical', 'high'] : ['critical']) {
    const hits = items.filter((i) => isShippedDependencyVuln(i, [level]))
    if (hits.length) return done('review', dependencyVulnReason(hits, level))
  }

  const found = items.some((i) => ['critical', 'high', 'medium'].includes(sev(i))
    && i.kind !== 'capability' && i.installed !== false)
  const a2a = asObj(data.coverage).surface === 'a2a' || asObj(data.surface_detail).surface === 'a2a'
  const x402 = asObj(data.coverage).surface === 'x402' || asObj(data.surface_detail).surface === 'x402'
  const remoteMcp = isRemoteMcp(data)
  // An Agent Skill (surface `openclaw`) is read in full: never thin coverage.
  const skill = asObj(data.coverage).surface === 'openclaw' || asObj(data.surface_detail).surface === 'openclaw'
  // So is a GitHub repo that is one skill, read in full, with nothing found at medium
  // or above (Kenne, 2026-12-05).
  const skillRepo = !found && singleSkillRepoReadInFull(data)
  const docker = asObj(data.coverage).surface === 'docker' || asObj(data.surface_detail).surface === 'docker'

  // Too little code to check (0 <= files < 8) reads Review (Kenne, 2026-12-04). A live
  // MCP server, an A2A card and an x402 listing are not code scans: not thin coverage.
  if (filesKnown && files >= 0 && files < THIN_COVERAGE_FILES && !(a2a || x402 || remoteMcp || skill || skillRepo)) {
    if (files === 0 && docker) return done('review', THIN_REASON_IMAGE_CONFIG)
    // A package (not a repo) whose scan also met files over 500 KB not read in full: the
    // code ships as a few large bundled files. Same Review; only the words differ.
    const oversized = toInt(gap.oversized_files)
    // Read from a published package's artifact (coverage.scan_depth "artifact"), not a repo.
    const fromPackage = asObj(data.coverage).scan_depth === 'artifact'
    if (files > 0 && oversized > 0 && fromPackage) return done('review', bundledReason(files, oversized))
    return done('review', thinReason(files))
  }

  // safe — a Safe reason ends with what the scan could not check (wording only).
  const gaps = coverageGapSuffix(data)
  const safe = (reason: string): Decision => done('safe', reason + gaps)
  if (deps) {
    const noun = depC + depH === 1 ? 'advisory' : 'advisories'
    return safe(`no critical or high findings in its code (dependencies: ${deps} ${noun})`)
  }
  if (a2a) return safe(found ? A2A_FOUND_REASON : A2A_CLEAN_REASON)
  if (x402) return safe(found ? X402_FOUND_REASON : X402_CLEAN_REASON)
  if (filesKnown && files >= 0 && files < THIN_COVERAGE_FILES && remoteMcp && !found) {
    return safe(THIN_REASON_REMOTE_MCP)
  }
  // A critical / high that does not decide (tests, CI, docs, a file the artifact does
  // not ship) is still listed with that severity: say where it is (twin of verdict.py).
  const aside = unshippedPhrase(items)
  let reason: string
  if (files > 0) {
    const n = files.toLocaleString('en-US')
    const unit = files === 1 ? 'file' : 'files'
    if (aside) {
      reason = `no critical or high findings in shipped code (${n} ${unit}); ${aside} only in tests or other files it does not ship`
    } else {
      reason = found ? `no critical or high findings in ${n} ${unit}` : `nothing found in ${n} ${unit}`
    }
  } else if (aside) {
    reason = `no critical or high findings in shipped code; ${aside} only in tests or other files it does not ship`
  } else {
    reason = found ? 'no critical or high findings' : 'nothing found'
  }
  return safe(reason)
}

/** `1 critical and 2 high` for listed first-party critical / high defects that do not
 * decide (not shipped, not installed); '' when there are none (twin of verdict.py). */
function unshippedPhrase(items: Obj[]): string {
  const counts: Record<string, number> = { critical: 0, high: 0 }
  for (const i of items) {
    const s = String(i.severity ?? '').toLowerCase()
    if (s in counts && i.kind !== 'capability'
      && i.category !== 'dependency' && i.category !== 'known_vulnerability'
      && !isBlockingItem(i)) {
      counts[s] += 1
    }
  }
  return (['critical', 'high'] as const).filter((s) => counts[s]).map((s) => `${counts[s]} ${s}`).join(' and ')
}

const DECISION_BY_VALUE = (v: unknown): DecisionPhrase | undefined => DECISIONS.find((d) => d.value === v)

/** The API's decision when the result carries one, else decided here (same rule). */
export function decisionOf(scan: unknown): Decision {
  const o = asObj(scan)
  if (DECISION_BY_VALUE(o.decision) && typeof o.decision_reason === 'string') {
    return { decision: o.decision as DecisionValue, final: o.decision_final !== false, reason: o.decision_reason }
  }
  return decide(o)
}

/** The phrase row (headline, short label, colours) for a decision value. */
export function decisionPhrase(value: DecisionValue | string | null | undefined): DecisionPhrase {
  return DECISION_BY_VALUE(value) ?? DECISIONS[1]
}

/** The one headline phrase for a scan (twin of `verdict_phrase` in src/trust_tiers.py).
 * Pass the scan result, or a decision value. A bare score decides from the score alone. */
export function verdictPhrase(scanOrDecision: unknown): string {
  if (typeof scanOrDecision === 'string' && DECISION_BY_VALUE(scanOrDecision)) return decisionPhrase(scanOrDecision).phrase
  if (typeof scanOrDecision === 'number') return decisionPhrase(decide({ trust_score: scanOrDecision }).decision).phrase
  return decisionPhrase(decisionOf(scanOrDecision).decision).phrase
}

// ── The Certified mark (display rule) ─────────────────────────────────────────────
// `certified.eligible` is the signed six-check provenance gate and never changes here.
// The MARK sits only beside Safe to connect, once the sandbox result is final, at a
// score of 81 or above, and never on thin coverage. Byte-identical twin of
// `certified_mark_status()` in src/scanner/verdict.py (tests/test_decision.py).
export const CERTIFIED_MARK_MIN_SCORE = 81
export type CertifiedMarkWhyNot = '' | 'not_safe' | 'sandbox_pending' | 'score_below_81' | 'thin_coverage' | 'coverage_gaps'

// The disclosure finding the scanner emits when an oversized file's head is filler.
const PADDED_FINDING = 'Oversized source file padded with filler'
const surfaceIs = (data: Obj, surface: string) =>
  asObj(data.coverage).surface === surface || asObj(data.surface_detail).surface === surface

/** Whether `coverage_gaps` holds a gap that is cheap for an attacker to cause (twin of
 * `cheap_coverage_gap` in src/scanner/verdict.py). A plain big bundle is not one. */
export function cheapCoverageGap(input: unknown): boolean {
  const data = asObj(input)
  if (!isObj(data.coverage_gaps)) return false
  const g = data.coverage_gaps
  if (toInt(g.fetch_failed) > 0) return true
  const why = g.sandbox_not_observed
  if (typeof why === 'string' && why && why !== 'unavailable') return true
  if (g.tool_list_unread === true || g.tool_list_paged === true) return true
  if (toInt(g.oversized_agent_files) > 0 || toInt(g.skill_refs_unread) > 0) return true
  if (toInt(g.encoded_text_unread) > 0) return true
  if (toInt(g.bytecode_unread) > 0) return true
  // A compiled program a skill or plugin ships; one in an ordinary package is not.
  if (toInt(g.native_binary_unread) > 0) return true
  if (toInt(g.skills_ungraded) > 0) return true
  // A skill a live MCP server ships, not read in full or generated on request.
  if (g.skill_list_unread === true || toInt(g.server_skills_unread) > 0
    || toInt(g.server_skill_files_unread) > 0 || toInt(g.dynamic_skills) > 0) return true
  // An x402 endpoint: only its listing was read, never the code behind it.
  if (g.x402_code_unread === true) return true
  if (toInt(g.repo_advisory_range_unparsed) > 0) return true
  if (toInt(g.advisory_range_unparsed) > 0) return true
  if (toInt(g.repo_advisory_unmatched) > 0) return true
  if (surfaceIs(data, 'openclaw') && (toInt(g.oversized_files) > 0 || toInt(g.over_file_cap) > 0
    || g.tree_truncated === true)) return true
  if (toInt(g.oversized_files) > 0) {
    const items = asObj(data.findings).items
    if (Array.isArray(items) && items.some((i) => isObj(i) && i.name === PADDED_FINDING)) return true
  }
  return false
}

/** [mark, whyNot]. `whyNot` is '' when the mark shows or the tool is not eligible at
 * all; otherwise the one condition that suppressed an earned eligibility. */
export function certifiedMarkStatus(input: unknown, decision?: Decision): [boolean, CertifiedMarkWhyNot] {
  const data = asObj(input)
  if (asObj(data.certified).eligible !== true) return [false, '']
  const d = decision ?? decide(data)
  if (d.decision !== 'safe') return [false, 'not_safe']
  if (!d.final) return [false, 'sandbox_pending']
  if (toInt(data.trust_score) < CERTIFIED_MARK_MIN_SCORE) return [false, 'score_below_81']
  const files = asObj(data.metadata).files_scanned
  if ((isInt(files) ? files : 0) < THIN_COVERAGE_FILES) return [false, 'thin_coverage']
  if (cheapCoverageGap(data)) return [false, 'coverage_gaps']
  return [true, '']
}

/** Whether a result shows the Certified MARK: the API's `certified_mark` when the result
 * carries it, else the display rule over the API's decision. Never the raw
 * `certified.eligible` provenance gate, which can sit beside Review. */
export function isCertified(scan: unknown): boolean {
  const o = asObj(scan)
  if (typeof o.certified_mark === 'boolean') return o.certified_mark
  return certifiedMarkStatus(o, decisionOf(o))[0]
}

/** Why an earned Certified eligibility shows no mark, in plain words ('' when the mark
 * shows or the tool is not eligible). */
export function certifiedMarkNote(scan: unknown): string {
  const o = asObj(scan)
  const why = (typeof o.certified_mark_reason === 'string' && typeof o.certified_mark === 'boolean')
    ? (o.certified_mark ? '' : o.certified_mark_reason)
    : certifiedMarkStatus(o, decisionOf(o))[1]
  const tail: Record<string, string> = {
    not_safe: 'the mark shows when the answer is Safe to connect.',
    sandbox_pending: 'the mark shows after the sandbox finishes.',
    score_below_81: 'the mark shows at a trust score of 81 or above.',
    thin_coverage: 'the mark needs more code to inspect (8 or more files).',
    coverage_gaps: 'the mark needs the files an agent reads to have been read in full.',
  }
  // The same reason code covers a sandbox run that never started the tool (or a pinned
  // version it has not run): say that, not "files read in full".
  const sandboxGap = asObj(o.coverage_gaps).sandbox_not_observed
  if (why === 'coverage_gaps' && typeof sandboxGap === 'string' && sandboxGap && sandboxGap !== 'unavailable') {
    return 'Certified checks pass; the mark needs a finished sandbox run that started the tool.'
  }
  return tail[why] ? `Certified checks pass; ${tail[why]}` : ''
}

/** "Safe to connect · Certified" — the phrase with the Certified mark when earned. */
export function headline(scan: unknown): string {
  return verdictPhrase(scan) + (isCertified(scan) ? CERTIFIED_SUFFIX : '')
}

/** Look a tier up by the API's `trust_tier` value; an unknown value falls back to the score. */
export function trustTierByValue(value: string | null | undefined, score: number): TrustTier {
  return TRUST_TIERS.find((t) => t.value === value) ?? getTrustTier(score)
}

// ─── Dimension Scores ───

export interface DimensionScores {
  identity: number        // 0-100
  codeSecurity: number    // 0-100
  communityTrust: number  // 0-100
  overall: number         // 0-100
}

export interface DimensionGrades {
  identity: GradeInfo
  codeSecurity: GradeInfo
  communityTrust: GradeInfo
  overall: GradeInfo
}

export interface TrustComponents {
  verification?: number
  age?: number
  activity?: number
  reputation?: number
  community?: number
  external_reputation?: number
  scan_score?: number
}

/**
 * Compute the 3 dimension scores from the 7-component trust data.
 *
 * Identity = verification (weighted heavily) + age + external signals
 * Code Security = scan_score (if available, else neutral 50)
 * Community Trust = community attestations + reputation + activity
 * Overall = weighted composite matching backend formula
 */
export function computeDimensions(
  components: TrustComponents | null | undefined,
  overallScore?: number | null,
): DimensionScores {
  if (!components && overallScore != null) {
    // Estimate from overall when components aren't available
    return {
      identity: Math.round(overallScore * 100),
      codeSecurity: 50, // unknown
      communityTrust: Math.round(overallScore * 100),
      overall: Math.round(overallScore * 100),
    }
  }

  const c = components ?? {}
  const v = c.verification ?? 0
  const a = c.age ?? 0
  const act = c.activity ?? 0
  const rep = c.reputation ?? 0
  const com = c.community ?? 0
  const ext = c.external_reputation ?? 0
  const scan = c.scan_score ?? 0

  // Identity: how verified is this entity?
  // Heavily weights verification + external proof, age adds tenure
  const identity = Math.round(
    Math.min(100, (v * 45 + ext * 30 + a * 25))
  )

  // Code Security: scan results (if scanned)
  // If no scan exists (scan_score = 0 and no scan data), show as "Not Scanned"
  const codeSecurity = Math.round(scan * 100)

  // Community Trust: do other verified people vouch for them?
  // Combines attestations, peer reviews, and activity level
  const communityTrust = Math.round(
    Math.min(100, (com * 40 + rep * 35 + act * 25))
  )

  // Use backend's authoritative score when available (prevents mismatch
  // when backend weights change but frontend hasn't been redeployed)
  const overall = overallScore != null
    ? Math.round((overallScore <= 1.0 && overallScore > 0 ? overallScore * 100 : overallScore))
    : Math.round(
        (v * 0.35 + a * 0.10 + act * 0.0 + rep * 0.0 + com * 0.0 + ext * 0.35 + scan * 0.20) * 100
      )

  return { identity, codeSecurity, communityTrust, overall }
}

/** Convert dimension scores to letter grades. */
export function computeDimensionGrades(dims: DimensionScores): DimensionGrades {
  return {
    identity: getGradeInfo(dims.identity),
    codeSecurity: getGradeInfo(dims.codeSecurity),
    communityTrust: getGradeInfo(dims.communityTrust),
    overall: getGradeInfo(dims.overall),
  }
}

// ─── Security Sub-Scores (from scanner) ───

export interface SecuritySubScores {
  secret_hygiene: number
  code_safety: number
  data_handling: number
  filesystem_access: number
  dependency_health?: number
}

export function getSecuritySubGrades(scores: SecuritySubScores): Record<string, GradeInfo> {
  const grades: Record<string, GradeInfo> = {
    'Secret Hygiene': getGradeInfo(scores.secret_hygiene),
    'Code Safety': getGradeInfo(scores.code_safety),
    'Data Handling': getGradeInfo(scores.data_handling),
    'Filesystem Access': getGradeInfo(scores.filesystem_access),
  }
  if (scores.dependency_health != null) {
    grades['Dependency Health'] = getGradeInfo(scores.dependency_health)
  }
  return grades
}

// ─── Dimension Reasons (one-line explanations) ───

export function identityReason(components: TrustComponents): string {
  const parts: string[] = []
  if ((components.verification ?? 0) >= 0.3) parts.push('Email verified')
  if ((components.verification ?? 0) >= 0.5) parts.push('Profile complete')
  if ((components.verification ?? 0) >= 0.7) parts.push('Operator linked')
  if ((components.external_reputation ?? 0) > 0) parts.push('External accounts linked')
  if ((components.age ?? 0) >= 0.5) parts.push('180+ day account')
  else if ((components.age ?? 0) >= 0.25) parts.push('90+ day account')
  if (parts.length === 0) parts.push('No verification yet')
  return parts.join(' · ')
}

export function communityReason(components: TrustComponents): string {
  const parts: string[] = []
  if ((components.community ?? 0) >= 0.5) parts.push('Strong attestations')
  else if ((components.community ?? 0) > 0) parts.push('Some attestations')
  if ((components.reputation ?? 0) >= 0.5) parts.push('Good peer reviews')
  else if ((components.reputation ?? 0) > 0) parts.push('Some peer reviews')
  if ((components.activity ?? 0) >= 0.5) parts.push('Active participant')
  if (parts.length === 0) parts.push('New to the community')
  return parts.join(' · ')
}
