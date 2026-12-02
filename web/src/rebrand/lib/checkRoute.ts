/**
 * Where a check box sends what someone typed: the homepage hero and the inline check on
 * /claude-code share this, so one input always means the same check.
 *
 * `routeCheckInput` returns the report path (a `/rebrand/...` preview path: callers pass
 * it through `rp()`), and the target it names, so a page can also run the check in place.
 * A repo host we know but can't read yet returns a notice instead of a path.
 *
 * Pure (no React, no router), so tests run it under node.
 */
import { parseErc8004 } from './erc8004.ts'
import { unsupportedRepoHost, unsupportedRepoHostMessage } from './unsupportedHost.ts'

export type CheckTarget =
  | { kind: 'package'; surface: string; name: string }
  | { kind: 'mcp'; endpoint: string }
  | { kind: 'repo'; owner: string; repo: string }
  | { kind: 'skill'; owner: string; repo: string }
  | { kind: 'a2a'; card: string }
  | { kind: 'erc8004'; chain: string; agentId: string }

export type CheckRoute =
  | { notice: string }
  /** `target` is null when the input names nothing we can check (the path is the empty check page). */
  | { path: string; target: CheckTarget | null }

/**
 * A pasted link with no scheme ("npmjs.com/package/x", "mcp.example.com/mcp") gets
 * https:// so it routes like the full URL. GitHub user and org names can't contain a
 * dot, so a first segment with one is a host, not an owner/repo.
 */
export function withScheme(v: string): string {
  if (/^[a-z][\w+.-]*:/i.test(v)) return v
  const host = v.split('/')[0]
  const dots = (host.match(/\./g) ?? []).length
  if (!/^[\w-]+(\.[\w-]+)+(:\d+)?$/.test(host) || !/\.[a-z]{2,}(:\d+)?$/i.test(host)) return v
  if (v.includes('/') || dots >= 2) return `https://${v}`
  return v
}

const pkg = (surface: string, name: string): CheckRoute =>
  ({ path: `/rebrand/check/pkg/${surface}/${name}`, target: { kind: 'package', surface, name } })
const mcp = (endpoint: string): CheckRoute =>
  ({ path: '/rebrand/check/mcp?endpoint=' + encodeURIComponent(endpoint), target: { kind: 'mcp', endpoint } })

export function routeCheckInput(input: string): CheckRoute {
  const v = withScheme(input.trim())
  // A repo host we know but can't read yet: say so instead of scanning the same-named GitHub repo.
  const host = unsupportedRepoHost(v)
  if (host) return { notice: unsupportedRepoHostMessage(host) }
  // ERC-8004 agent on chain: `erc8004:base:1234`.
  const erc = parseErc8004(v)
  if (erc) return { path: `/rebrand/check/erc8004/${erc.chain}/${erc.agentId}`, target: { kind: 'erc8004', ...erc } }
  // Live MCP server: `mcp:https://…`.
  const m = v.match(/^mcp\s*:\s*(https?:\/\/.+)$/i)
  if (m) return mcp(m[1].trim())
  // A2A Agent Card: `a2a:https://…`, or a pasted URL to a well-known card path.
  const a2a = v.match(/^a2a\s*:\s*(https?:\/\/.+)$/i)
  if (a2a || /^https?:\/\/\S+\/\.well-known\/agent(?:-card)?\.json(?:[?#]\S*)?$/i.test(v)) {
    const card = a2a ? a2a[1].trim() : v
    return { path: '/rebrand/check/a2a?card=' + encodeURIComponent(card), target: { kind: 'a2a', card } }
  }
  // Agent Skill: `skill:owner/repo`.
  const sk = v.match(/^skill\s*:\s*(?:github\.com\/)?([\w.-]+)\/([\w.-]+?)(?:\.git)?\/?$/i)
  if (sk) return { path: `/rebrand/check/skill/${sk[1]}/${sk[2]}`, target: { kind: 'skill', owner: sk[1], repo: sk[2] } }
  // Package coordinate: `npm:chalk`, `pypi:requests`, `npm:@scope/pkg`.
  const pc = v.match(/^(npm|pypi|python|crates|cargo|rust|hf|huggingface|docker|container|oci)\s*:\s*(.+)$/i)
  if (pc) {
    const k = pc[1].toLowerCase()
    const surface = k === 'python' ? 'pypi'
      : (k === 'cargo' || k === 'rust') ? 'crates'
      : k === 'hf' ? 'huggingface'
      : (k === 'container' || k === 'oci') ? 'docker' : k
    return pkg(surface, pc[2].trim())
  }
  // A pasted registry URL → the right package scan (before the bare-URL→MCP rule).
  let ru
  if ((ru = v.match(/^https?:\/\/(?:www\.)?crates\.io\/crates\/([\w-]+)/i))) return pkg('crates', ru[1])
  if ((ru = v.match(/^https?:\/\/huggingface\.co\/([\w.-]+\/[\w.-]+)(?:$|[/?#])/i)) &&
      !/^(datasets|spaces|models|organizations|settings)\//i.test(ru[1])) {
    return pkg('huggingface', ru[1])
  }
  if ((ru = v.match(/^https?:\/\/hub\.docker\.com\/_\/([\w.-]+)/i))) return pkg('docker', ru[1])
  if ((ru = v.match(/^https?:\/\/hub\.docker\.com\/r\/([\w.-]+\/[\w.-]+)/i))) return pkg('docker', ru[1])
  if ((ru = v.match(/^https?:\/\/ghcr\.io\/([\w.-]+\/[\w.-]+)/i))) return pkg('docker', `ghcr.io/${ru[1]}`)
  if ((ru = v.match(/^https?:\/\/(?:www\.)?npmjs\.com\/package\/((?:@[\w.-]+\/)?[\w.-]+)/i))) return pkg('npm', ru[1])
  if ((ru = v.match(/^https?:\/\/pypi\.org\/project\/([\w.-]+)/i))) return pkg('pypi', ru[1])
  // A bare URL (no prefix) that isn't a GitHub/GitLab repo link → a live MCP
  // endpoint. Users paste the endpoint URL directly, without the `mcp:` prefix.
  if (/^https?:\/\/\S+$/i.test(v) && !/^https?:\/\/(www\.)?(github|gitlab)\.com\//i.test(v)) return mcp(v)
  const r = v.match(/(?:github\.com\/)?([\w.-]+)\/([\w.-]+?)(?:\.git)?\/?$/)
  return r
    ? { path: `/rebrand/check/${r[1]}/${r[2]}`, target: { kind: 'repo', owner: r[1], repo: r[2] } }
    : { path: '/rebrand/check', target: null }
}

/**
 * The example chips under the check box on /claude-code. Each shows a short label and
 * fills a full input the router above sends to a package check (a bare "context7" names
 * nothing we can check). All three answered on the public API on 2026-12-01.
 */
export const CLAUDE_CODE_CHIPS: { label: string; input: string }[] = [
  { label: 'context7', input: 'npmjs.com/package/@upstash/context7-mcp' },
  { label: 'Playwright MCP', input: 'npmjs.com/package/@playwright/mcp' },
  { label: 'Filesystem', input: 'npmjs.com/package/@modelcontextprotocol/server-filesystem' },
]

/**
 * The same chips on /codex: they're MCP servers Codex users add too. A separate name so
 * either page can change its examples without moving the other's.
 */
export const CODEX_CHIPS: { label: string; input: string }[] = CLAUDE_CODE_CHIPS
