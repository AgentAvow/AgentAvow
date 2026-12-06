/**
 * Writes dist/sitemap-pages.xml, the pages half of the sitemap index (web/public/sitemap.xml
 * lists it beside /sitemap-tools.xml).
 *
 * The page list is web/sitemap-pages.json. Each page's <lastmod> is the date of the last
 * git commit that touched any of its source files, following first parents (so a merged
 * branch counts on the day it reached main). It moves only when the page does.
 * The prod build runs in a git checkout (scripts/deploy-prod.sh pulls, then
 * `npm run build`), so the history is there. With no git, or a shallow clone where every
 * file would get the same date, a page goes out without <lastmod> rather than with a wrong
 * one. scripts/indexnow_ping.py reads the same JSON and works out the same dates, so it
 * pings exactly the pages whose <lastmod> moved.
 *
 * Run by scripts/prerender.mjs; also `node scripts/sitemap.mjs` on its own.
 */
import { spawnSync } from 'node:child_process'
import { readFileSync, writeFileSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const WEB = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const ROOT = path.resolve(WEB, '..')

function git(args) {
  const r = spawnSync('git', args, { cwd: ROOT, encoding: 'utf8' })
  return r.status === 0 ? r.stdout.trim() : null
}

/** Path -> YYYY-MM-DD ('' when git can't say). */
export function pageDates(config) {
  const usable = git(['rev-parse', '--is-shallow-repository']) === 'false'
  const dates = {}
  for (const page of config.pages) {
    const date = usable ? git(['log', '-1', '--first-parent', '--format=%cs', '--', ...page.sources]) : null
    dates[page.path] = /^\d{4}-\d{2}-\d{2}$/.test(date ?? '') ? date : ''
  }
  return dates
}

export function renderPagesSitemap(config, dates) {
  const urls = config.pages.map((page) => {
    const lastmod = dates[page.path] ? `<lastmod>${dates[page.path]}</lastmod>` : ''
    return `  <url><loc>${config.site}${page.path}</loc>${lastmod}</url>`
  })
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
    ...urls,
    '</urlset>',
    '',
  ].join('\n')
}

/** Writes <dist>/sitemap-pages.xml; returns how many pages have no lastmod. */
export function writePagesSitemap(dist = path.join(WEB, 'dist')) {
  const config = JSON.parse(readFileSync(path.join(WEB, 'sitemap-pages.json'), 'utf8'))
  const dates = pageDates(config)
  writeFileSync(path.join(dist, 'sitemap-pages.xml'), renderPagesSitemap(config, dates))
  return Object.values(dates).filter((d) => !d).length
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const undated = writePagesSitemap()
  console.log(`sitemap: wrote dist/sitemap-pages.xml${undated ? `, ${undated} page(s) without lastmod (no git history)` : ''}`)
}
