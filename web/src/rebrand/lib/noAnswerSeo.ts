import { isAxiosError } from 'axios'

/**
 * When a tool page (/check/...) may carry `noindex`.
 *
 * The same URL has a server-rendered answer for crawlers (src/api/tool_pages_router.py),
 * and the sitemap lists it. A crawler that runs the SPA instead (Google's URL Inspection
 * live test, for one) snapshots the page while the scan loads, and its /api fetch is
 * blocked by robots.txt, so it fails. If either state said noindex, Google would apply it
 * to the page it should index. So noindex only when the API itself answered that there
 * is no answer for this coordinate: a 4xx (bad name, not found, not scannable), not a
 * timeout or rate limit. A network failure, a blocked fetch, a 5xx or a scan that is
 * still running is not a "no".
 */
export function isDefinitiveMiss(err: unknown): boolean {
  if (!isAxiosError(err)) return false
  const s = err.response?.status
  return s !== undefined && s >= 400 && s < 500 && s !== 408 && s !== 425 && s !== 429
}
