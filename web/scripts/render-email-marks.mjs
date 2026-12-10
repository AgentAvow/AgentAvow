// Renders the PNG marks the emails use (Gmail strips SVG) into web/public/email/:
//   certified-rosette.png      the CertifiedBadge rosette + CERTIFIED ribbon, a check in
//                              place of the score (the email prints the score beside it)
//   adoption-gauge-NNN.png     the AdoptionMini needle gauge at pct 0, 5, ... 100
//   adoption-gauge-none.png    the gauge with no signal (no fill, dim hub)
// Same geometry and colours as web/src/rebrand/components/TrustMark.tsx, on the email
// panel colour (#0a0e18), transparent outside the drawing, at 3x the size shown.
//
//   node web/scripts/render-email-marks.mjs     (CHROME=/path/to/chrome to override)
import { spawn } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const OUT = join(dirname(fileURLToPath(import.meta.url)), '..', 'public', 'email')
const CHROME = process.env.CHROME || '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'
const S = 3
const GRAD = '<stop stop-color="#2DD4BF"/><stop offset="1" stop-color="#E879F9"/>'

const P = (cx, cy, r, d) => { const a = (d * Math.PI) / 180; return [cx + r * Math.cos(a), cy + r * Math.sin(a)] }
const ARC = (cx, cy, r, a0, a1) => {
  const [x0, y0] = P(cx, cy, r, a0), [x1, y1] = P(cx, cy, r, a1)
  return `M${x0.toFixed(1)} ${y0.toFixed(1)} A${r} ${r} 0 ${a1 - a0 > 180 ? 1 : 0} 1 ${x1.toFixed(1)} ${y1.toFixed(1)}`
}
function rosettePath(cx, cy, R, r, n) {
  const step = (Math.PI * 2) / n
  let d = ''
  for (let i = 0; i < n; i++) {
    const a0 = i * step - Math.PI / 2, a1 = a0 + step, am = a0 + step / 2
    const x0 = cx + r * Math.cos(a0), y0 = cy + r * Math.sin(a0)
    const x1 = cx + r * Math.cos(a1), y1 = cy + r * Math.sin(a1)
    const xm = cx + R * 1.08 * Math.cos(am), ym = cy + R * 1.08 * Math.sin(am)
    d += (i ? '' : `M${x0.toFixed(1)} ${y0.toFixed(1)}`) + `Q${xm.toFixed(1)} ${ym.toFixed(1)} ${x1.toFixed(1)} ${y1.toFixed(1)}`
  }
  return d + 'Z'
}

const rosette = () => ({
  w: 60, h: 64,
  svg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 120 128" width="${60 * S}" height="${64 * S}">
<defs><linearGradient id="g" x1="10" y1="4" x2="110" y2="104" gradientUnits="userSpaceOnUse">${GRAD}</linearGradient></defs>
<path d="${rosettePath(60, 54, 50, 45, 22)}" fill="url(#g)"/>
<circle cx="60" cy="54" r="38" fill="#0a0e18"/>
<circle cx="60" cy="54" r="33.5" fill="none" stroke="url(#g)" stroke-width="1.3" opacity=".55"/>
<path d="M44 54 L55 65 L77 42" fill="none" stroke="url(#g)" stroke-width="7" stroke-linecap="round" stroke-linejoin="round"/>
<path d="M2 96H118L111 107L118 118H2L9 107Z" fill="url(#g)"/>
<text x="60" y="111" text-anchor="middle" font-family="Menlo,monospace" font-size="10.5" font-weight="800" letter-spacing="2.4" fill="#06231f">CERTIFIED</text>
</svg>`,
})

// AdoptionMini: viewBox 0 0 100 52, arc r 36 around (50,46), needle to r-8.
const gauge = (pct) => {
  const has = pct !== null
  const p = has ? pct : 0
  const cx = 50, cy = 46, r = 36, a0 = 180, a1 = 360
  const ang = a0 + (p / 100) * 180
  const [nx, ny] = P(cx, cy, r - 8, ang)
  const fill = has && ang > a0 + 2
    ? `<path d="${ARC(cx, cy, r, a0, ang)}" fill="none" stroke="url(#g)" stroke-width="5"/>` : ''
  const hub = has
    ? `<line x1="${cx}" y1="${cy}" x2="${nx.toFixed(1)}" y2="${ny.toFixed(1)}" stroke="#2dd4bf" stroke-width="2.4" stroke-linecap="round"/><circle cx="${cx}" cy="${cy}" r="3.4" fill="#2dd4bf"/>`
    : `<circle cx="${cx}" cy="${cy}" r="3.4" fill="#93a1c0" opacity="0.3"/>`
  return {
    w: 56, h: 30,
    svg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="-2 0 104 56" width="${56 * S}" height="${30 * S}">
<defs><linearGradient id="g" gradientUnits="userSpaceOnUse" x1="14" y1="0" x2="86" y2="0">${GRAD}</linearGradient></defs>
${fill}<path d="${ARC(cx, cy, r, Math.max(ang, a0 + 0.5), a1)}" fill="none" stroke="#93a1c0" stroke-width="5" opacity="0.2"/>
${hub}</svg>`,
  }
}

const jobs = [['certified-rosette.png', rosette()], ['adoption-gauge-none.png', gauge(null)]]
for (let p = 0; p <= 100; p += 5) jobs.push([`adoption-gauge-${String(p).padStart(3, '0')}.png`, gauge(p)])

const tmp = mkdtempSync(join(tmpdir(), 'email-marks-'))
const chrome = spawn(CHROME, ['--headless=new', '--disable-gpu', '--hide-scrollbars', '--no-first-run',
  '--remote-debugging-port=9336', `--user-data-dir=${tmp}/prof`, 'about:blank'], { stdio: 'ignore' })
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
try {
  let wsUrl
  for (let i = 0; i < 50 && !wsUrl; i++) {
    await sleep(200)
    try { wsUrl = (await (await fetch('http://127.0.0.1:9336/json')).json()).find((t) => t.type === 'page')?.webSocketDebuggerUrl } catch { /* not up yet */ }
  }
  const ws = new WebSocket(wsUrl); await new Promise((r) => { ws.onopen = r })
  let id = 0; const pend = new Map()
  ws.onmessage = (m) => { const d = JSON.parse(m.data); if (d.id && pend.has(d.id)) { pend.get(d.id)(d); pend.delete(d.id) } }
  const send = (method, params = {}) => new Promise((r) => { const i = ++id; pend.set(i, r); ws.send(JSON.stringify({ id: i, method, params })) })
  await send('Page.enable')
  await send('Emulation.setDefaultBackgroundColorOverride', { color: { r: 0, g: 0, b: 0, a: 0 } })
  for (const [name, { w, h, svg }] of jobs) {
    writeFileSync(`${tmp}/m.html`, `<!doctype html><html><body style="margin:0;background:transparent">${svg}</body></html>`)
    await send('Emulation.setDeviceMetricsOverride', { width: w * S, height: h * S, deviceScaleFactor: 1, mobile: false })
    await send('Page.navigate', { url: `file://${tmp}/m.html` }); await sleep(300)
    const r = await send('Page.captureScreenshot', { format: 'png', clip: { x: 0, y: 0, width: w * S, height: h * S, scale: 1 } })
    writeFileSync(join(OUT, name), Buffer.from(r.result.data, 'base64'))
  }
  await send('Browser.close').catch(() => {}); ws.close()
} finally {
  const exited = new Promise((r) => chrome.once('exit', r))
  chrome.kill()
  await Promise.race([exited, sleep(5000)])
  await sleep(500)
  try { rmSync(tmp, { recursive: true, force: true }) } catch { /* the OS clears tmp */ }
}
console.log(`wrote ${jobs.length} marks to ${OUT}`)
process.exit(0)
