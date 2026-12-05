import { publicApi } from '../lib/scanApi'

/**
 * Minimal typed access to the public scan catalog for the /rebrand pages.
 * (Scans.tsx keeps its own private CatalogResponse interface; we define our own
 * slim shape here so the rebrand sandbox stays self-contained.)
 */

export interface CatalogSummary {
  total_scans: number
  by_surface: Record<string, number>
  by_category?: Record<string, number>
  by_surface_critical?: Record<string, number>
  /** high-only: rows with a high finding and no critical (exclusive of by_surface_critical) */
  by_surface_high?: Record<string, number>
  by_surface_scanned?: Record<string, number>
  by_surface_skipped?: Record<string, number>
  /** every non-x402 row, graded or not */
  repo_scans_total?: number
  /** rows with a verdict; the honest "repos graded" count */
  repo_scans_scanned?: number
  repo_scans_skipped?: number
  /** x402 listings read */
  x402_endpoints_total?: number
  /** x402 listings scored from their listing (#312) */
  x402_scored?: number
  x402_compliant?: number
}

export interface CatalogRow {
  surface: string
  name: string
  full_name: string | null
  repository_url: string | null
  endpoint_url?: string | null
  trust_score: number | null
  grade?: string | null  // letter grade WITH the A+ certified gate (roadmap §7)
  certified_mark?: boolean | null  // the Certified display mark; lists read this, never grade
  critical: number | null
  high: number | null
  findings_count: number | null
  is_mcp_server?: boolean | null
  primary_language?: string | null
  category?: string | null
  adoption_score?: number | null
  adoption_count?: number | null
  adoption_unit?: string | null
  scan_error?: string | null
  skipped?: string | null
  has_x402_header?: boolean | null
  http_status?: number | null
  /** x402 rows scored from their listing: medium / low counts and the top findings. */
  medium?: number | null
  low?: number | null
  top_findings?: { severity: string; name: string }[] | null
  /** Behavioral sandbox summary — only on npm/pypi/docker rows with a cached run. */
  sandbox?: CatalogSandbox | null
  /** The three-phrase headline (safe | review | do_not_connect) + reason; null when unscored. */
  decision?: 'safe' | 'review' | 'do_not_connect' | null
  decision_reason?: string | null
  /** The /check page this row opens (no /rebrand prefix); Browse lists one row per page. */
  page_path?: string | null
  /** When this row's data was scanned (ISO); null for an undated launch-corpus row. */
  last_scanned_at?: string | null
  /** 'live': a scan kept fresh by the re-scan loop; 'launch': the one-time launch corpus. */
  scan_source?: 'live' | 'launch' | null
  /** A GitHub repo that is a collection of agent skills: the answer that does NOT lead
   * (option A: the worse of the repo's and its skills' answers leads the row). 'skill' =
   * its skills' answer; 'repository' = the repo's own, when the skill's worse answer leads. */
  other_answer?: { subject: 'skill' | 'repository'; decision?: 'safe' | 'review' | 'do_not_connect' | null; trust_score?: number | null; page_path: string } | null
}

export interface CatalogSandbox {
  ran: boolean
  exercised?: boolean | null  // MCP server launched OK in the sandbox (null: not an MCP plan)
  findings: number
  unexpected_egress: number
  timed_out?: boolean  // the run hit its time limit: partial
}

export interface CatalogResponse {
  summary: CatalogSummary
  rows: CatalogRow[]
  total?: number
  offset?: number
  limit?: number
}

export async function fetchCatalog(
  params: Record<string, string | number> = {},
): Promise<CatalogResponse> {
  // Prune empty/undefined values — the API 422s on an empty `severity=` (not a
  // valid enum) and treats empty `q=` as a no-match filter. Only send real ones.
  const clean: Record<string, string | number> = {}
  for (const [k, v] of Object.entries(params)) {
    if (v === '' || v == null) continue
    clean[k] = v
  }
  const { data } = await publicApi.get<CatalogResponse>('/public/scan-catalog', { params: clean })
  return data
}

/** surface value → human label used in the UI. */
export const SURFACE_LABEL: Record<string, string> = {
  mcp: 'MCP servers',
  npm: 'npm packages',
  pypi: 'Python packages',
  crates: 'Rust crates',
  huggingface: 'Hugging Face models',
  docker: 'Container images',
  openclaw: 'Agent skills',
  x402: 'x402 endpoints',
}

/** A display name + a repo path (owner/repo) if this row is a scannable repo. */
export function rowIdentity(row: CatalogRow): { display: string; repoPath: string | null } {
  const display = row.full_name || row.name || row.endpoint_url || 'unknown'
  const repoPath = row.full_name && row.full_name.includes('/') ? row.full_name : null
  return { display, repoPath }
}

/** Exclusive severity counts over tools that received a verdict. A tool is in exactly one of
 * critical / high_only / clean; `flagged` = critical + high_only; `skipped` rows (never
 * graded) are NOT in `scanned_total`, which is the denominator of every pct. */
export interface FlaggedCounts {
  scanned_total: number
  critical: number
  high_only: number
  flagged: number
  clean: number
  skipped: number
  total: number
  pct: number | null
  flagged_pct: number | null
  critical_pct: number | null
}

/** The answer mix, server-computed over the rows the all-kinds Browse list holds (equals
 * the /public/scan-catalog?decision=… and ?grade=certified totals). */
export interface StatAnswerMix {
  safe: number
  review: number
  do_not_connect: number
  certified: number
  tools_checked: number
  x402_scored: number
}

export interface FlaggedStat extends FlaggedCounts {
  /** legacy alias of scanned_total */
  scanned: number
  by_surface: Record<string, FlaggedCounts>
  /** absent on a backend older than 2026-11-15 */
  answer_mix?: StatAnswerMix
}

/** The headline stat (% of SCANNED tools with a high/critical finding), server-computed so
 * the homepage, the Index and the research report always show the same number. */
export async function fetchFlaggedStat(): Promise<FlaggedStat> {
  const { data } = await publicApi.get<FlaggedStat>('/public/scan-catalog/flagged-stat')
  return data
}

/** One /public/scan-catalog/recent item: the newest checks, newest first. */
export interface RecentItem {
  surface: string
  name: string
  full_name: string | null
  trust_score: number | null
  critical?: number | null
  high?: number | null
  at: string | null
}

/** One tool on a Trust Index weekly card. `page_path` has no /rebrand prefix. */
export interface WeeklyTool {
  page_path: string
  surface: string
  name: string
  full_name: string | null
  endpoint_url: string | null
}

/** "Do not connect this week": answers a person confirmed in the last 7 days first, then
 * ones that need no judgment (this version is known malicious, a known-malicious
 * dependency, a planted credential seen leaving the sandbox). `listed_because` says
 * which; `confirmed_at` is null on the automatic ones. */
export interface DncWeekItem extends WeeklyTool {
  decision: 'do_not_connect'
  decision_reason: string | null
  listed_because?: 'confirmed' | 'known_malicious' | 'malicious_dependency' | 'sandbox'
  confirmed_at: string | null
  scanned_at?: string | null
}

/** "Most checked this week": the answer, the Certified mark and the 7-day check count. */
export interface MostCheckedItem extends WeeklyTool {
  trust_score: number
  decision: 'safe' | 'review' | 'do_not_connect'
  certified_mark: boolean
  critical: number | null
  high: number | null
  checks: number
}

export async function fetchDncWeek(): Promise<DncWeekItem[]> {
  const { data } = await publicApi.get<{ items: DncWeekItem[] }>('/public/trust-index/do-not-connect-week')
  return data.items || []
}

export async function fetchMostChecked(): Promise<MostCheckedItem[]> {
  const { data } = await publicApi.get<{ items: MostCheckedItem[] }>('/public/trust-index/most-checked-week')
  return data.items || []
}

export async function fetchRecent(limit: number): Promise<RecentItem[]> {
  const { data } = await publicApi.get<{ items: RecentItem[] }>('/public/scan-catalog/recent', { params: { limit } })
  return data.items || []
}

/** A tool page listed for search engines (the same set as /sitemap-tools.xml). */
export interface ToolPageLink { path: string; name: string; surface: string }

/** The checked tools whose result pages pass the quality gate (src/api/tool_pages_router.py). */
export async function fetchToolPageLinks(): Promise<ToolPageLink[]> {
  const { data } = await publicApi.get<{ pages: ToolPageLink[] }>('/public/scan-catalog/tool-pages')
  return data.pages || []
}
