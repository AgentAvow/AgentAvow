// agentavow-trust CLI: `npx agentavow-trust scan <target>` and `badge`.
//
// Asks the free public AgentAvow API "is this tool safe to connect?" and prints the
// answer (Safe to connect / Review before you connect / Do not connect), the trust
// score, the adoption score, the top finding and the report link. `--fail-on` turns
// the answer into an exit code so a build can stop on it.
//
// `main()` takes its fetch, output and sleep from `io` so the tests run with no network.

import { createRequire } from 'node:module';

const SITE = 'https://agentavow.com';
const DEFAULT_API = `${SITE}/api/v1`;

/** Exit codes. Documented in the README ("CLI exit codes"). */
export const EXIT = Object.freeze({
  OK: 0, // an answer came back and it does not match --fail-on
  FAILED: 1, // the answer matches --fail-on (the build should stop)
  ERROR: 2, // the check could not run: bad arguments, a refused URL, an API or network error
  // Still checking: the first check has not finished. Only with --fail-on set; with the
  // default --fail-on none a still-running check exits 0, as before 0.5.0.
  CHECKING: 3,
});

const PHRASES = {
  safe: 'Safe to connect',
  review: 'Review before you connect',
  do_not_connect: 'Do not connect',
};
const RANK = { safe: 0, review: 1, do_not_connect: 2 };
const FAIL_ON = ['do_not_connect', 'review', 'none'];

// The CLI's own package surfaces, and the API's names for them.
const PACKAGE_SURFACES = { npm: 'npm', pypi: 'pypi', crates: 'crates', docker: 'docker', hf: 'huggingface', huggingface: 'huggingface' };

const USAGE = `usage: npx agentavow-trust scan <target> [--fail-on do_not_connect|review|none] [--retry <n>]
       npx agentavow-trust badge <owner/repo>

targets:
  owner/repo                       a GitHub repo
  npm:<name>  pypi:<name>          a package (also crates:, docker:, hf:)
  https://mcp.example.com/mcp      a live MCP server (or mcp:<https-url>)
  skill:owner/repo[/path]          an agent skill in a GitHub repo

options:
  --fail-on <answer>  exit 1 when the answer is this or worse:
                      do_not_connect, review, or none (default: none)
  --retry <n>         while the first check is still running, ask again up to n times

exit codes: 0 answer below --fail-on, 1 answer matches --fail-on,
            2 could not check (bad input, API or network error),
            3 still checking (only with --fail-on set; otherwise 0)`;

function pkgVersion() {
  try {
    return createRequire(import.meta.url)('../package.json').version || '0';
  } catch {
    return '0';
  }
}

// ── MCP endpoint: only the public part of the URL is ever sent ───────────────
// A port of public_endpoint() in the Python gates (sdk/python-gates core.py), itself a stricter
// superset of mcp_endpoint_identity() in src/ssrf.py, which the API applies again.

/** The URL carries what looks like a credential in a place that cannot be dropped. */
export class CredentialedURLError extends Error {}
/** The URL cannot be read safely. */
export class UnparseableURLError extends Error {}

const UUID_RE = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i;
const PREFIXED_KEY_RE = new RegExp(
  '(?:^|[^A-Za-z0-9])(?:'
  + 'sk[-_](?=[A-Za-z0-9_-]*\\d)[A-Za-z0-9_-]{20,}'
  + '|(?:xox[abpr]-|gh[posur]_|github_pat_)[A-Za-z0-9_-]{8,}'
  + '|hf_[A-Za-z0-9]{20,}'
  + '|eyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+)'
  + '|AKIA[0-9A-Z]{12,}');
const NAMED_SECRET_RE = /(?:^|[^A-Za-z0-9])(?:[A-Za-z0-9]*[-_])?(?:key|apikey|token|secret|password|passwd|pwd|auth|sig|signature|credential)s?\s*=\s*[^/]+/i;
const STILL_ENCODED_RE = /%[0-9A-Fa-f]{2}/;
const JOINED_RUN_RE = /[A-Za-z0-9]+(?:[-_][A-Za-z0-9]+)+/g;

const digits = (s) => (s.match(/\d/g) || []).length;
const letters = (s) => (s.match(/[A-Za-z]/g) || []).length;

function looksLikeKey(segment) {
  if (UUID_RE.test(segment) || PREFIXED_KEY_RE.test(segment)
      || NAMED_SECRET_RE.test(segment) || STILL_ENCODED_RE.test(segment)) return true;
  for (const run of segment.split(/[-_.~]/)) {
    if (run.length >= 32 && /^[A-Za-z0-9]+$/.test(run)) return true;
    if (run.length >= 16 && /[A-Za-z]/.test(run) && digits(run) >= 3) return true;
  }
  for (const m of segment.matchAll(JOINED_RUN_RE)) {
    const joined = m[0].replace(/[-_]/g, '');
    if (joined.length >= 24 && digits(joined) >= 6 && letters(joined) >= 6) return true;
  }
  return false;
}

function hostLooksLikeKey(hostname) {
  if (hostname.includes(':') || /^[\d.]+$/.test(hostname)) return false; // an IP address
  if (PREFIXED_KEY_RE.test(hostname)) return true;
  return hostname.split('.').some((label) => NAMED_SECRET_RE.test(label));
}

// Percent-decode once, like Python's unquote: a malformed escape is left as it is.
function unquoteOnce(s) {
  return s.replace(/(?:%[0-9A-Fa-f]{2})+/g, (m) => {
    try {
      return decodeURIComponent(m);
    } catch {
      return m;
    }
  });
}

// Percent-encode like Python's quote(path, safe="/:@!$&'()*+,=-._~").
function quotePath(s) {
  return encodeURIComponent(s).replace(/%(2F|3A|40|24|26|2B|2C|3D)/gi, (m) => decodeURIComponent(m));
}

/**
 * Refuse a URL before WHATWG `new URL` can reinterpret it. `new URL` strips tabs and
 * newlines anywhere, and turns `https:///<token>/mcp` or `https:/<token>/mcp` (an
 * empty authority) into a URL whose host is the token, so the token would be sent.
 * The raw text must be `http(s)://` followed by a non-empty host.
 * @param {string} url
 */
function checkRawAuthority(url) {
  if (url.includes('\\')) throw new UnparseableURLError('the URL contains a backslash');
  // eslint-disable-next-line no-control-regex
  if (/[\x00-\x20\x7f]/.test(url)) throw new UnparseableURLError('the URL contains a space or control character');
  const m = url.match(/^https?:\/\/([^/?#]*)/i);
  if (!m) throw new UnparseableURLError('the URL has no host');
  const authority = m[1];
  const hostPart = authority.slice(authority.lastIndexOf('@') + 1);
  if (!hostPart || hostPart.startsWith(':')) throw new UnparseableURLError('the URL has no host');
}

/**
 * The form of an MCP endpoint that is safe to send to AgentAvow: scheme, lowercased
 * host[:port] and path. The login (`user:pass@`), query string, fragment and any
 * `;params` are dropped. A path segment or host that looks like a key throws
 * CredentialedURLError, and nothing is sent.
 * @param {string} url
 * @returns {string}
 */
export function publicEndpoint(url) {
  checkRawAuthority(url);
  let u;
  try {
    u = new URL(url);
  } catch {
    throw new UnparseableURLError('the URL is not readable');
  }
  const hostname = u.hostname.toLowerCase();
  if (!hostname) throw new UnparseableURLError('the URL has no host');
  const bare = hostname.replace(/^\[|\]$/g, '');
  if (hostLooksLikeKey(bare)) throw new CredentialedURLError('the host looks like a key or token');
  const host = u.port ? `${hostname}:${u.port}` : hostname;
  const path = unquoteOnce(u.pathname || '').split(/[;?#]/, 1)[0];
  for (const segment of path.split('/')) {
    if (looksLikeKey(segment)) throw new CredentialedURLError('the path looks like it holds a key or token');
  }
  return `${u.protocol.toLowerCase()}//${host}${quotePath(path)}`;
}

// ── targets ──────────────────────────────────────────────────────────────────

const SAFE_CHARS = /^[A-Za-z0-9._-]+$/;
/** An owner, repo or path part: safe characters, and never only dots (`.`, `..`). */
const safeName = (s) => typeof s === 'string' && SAFE_CHARS.test(s) && !/^\.+$/.test(s);

/** What `publicEndpoint` dropped from the raw URL, for the note on stderr. */
function droppedParts(url) {
  const m = url.match(/^https?:\/\/([^/?#]*)/i) || ['', ''];
  const authority = m[1];
  const rest = url.slice(m[0].length);
  const parts = [];
  if (authority.includes('@')) parts.push('the login');
  if (/[;?]/.test(rest.split('#')[0]) || /%3[bf]/i.test(rest.split('#')[0])) parts.push('the query string');
  if (rest.includes('#') || /%23/.test(rest)) parts.push('the fragment');
  return parts;
}

/**
 * Parse a CLI target into what to ask the API and where the report lives.
 * Throws an Error with a user-facing message on bad input.
 * @param {string} raw
 */
export function parseTarget(raw) {
  const s = String(raw ?? '').trim();
  if (!s) throw new Error('no target given');
  const low = s.toLowerCase();

  if (low.startsWith('skill:')) {
    const parts = s.slice(6).trim().replace(/^\/+|\/+$/g, '').split('/');
    const [owner, repo, ...rest] = parts;
    if (!safeName(owner) || !safeName(repo) || !rest.every(safeName)) {
      throw new Error('a skill is skill:owner/repo, or skill:owner/repo/path/to/skill');
    }
    const coord = [owner, repo, ...rest].join('/');
    return {
      kind: 'skill',
      label: `skill:${coord}`,
      apiPath: `/public/scan/skill/${coord}`,
      report: `${SITE}/check/skill/${coord}`,
      adoption: { surface: 'openclaw', owner, repo },
    };
  }

  let url = null;
  if (low.startsWith('mcp:')) url = s.slice(4).trim();
  else if (low.startsWith('https:') || low.startsWith('http:')) url = s; // incl. malformed https:/x
  if (url !== null) {
    if (!url.toLowerCase().startsWith('https:')) {
      throw new Error('MCP servers are checked by their https:// URL');
    }
    let endpoint;
    try {
      // A GitHub page (github.com/owner/repo/<anything>) is the repo, not an MCP
      // server. Only owner/repo is taken from it; nothing else in the URL is sent.
      checkRawAuthority(url);
      const u = new URL(url);
      if (/^(www\.)?github\.com$/i.test(u.hostname)) {
        const [, owner, repo] = u.pathname.split('/');
        const name = (repo || '').replace(/\.git$/i, '');
        if (!safeName(owner) || !safeName(name)) throw new Error('a GitHub URL is https://github.com/owner/repo');
        return parseTarget(`${owner}/${name}`);
      }
      endpoint = publicEndpoint(url);
    } catch (e) {
      if (e instanceof CredentialedURLError) {
        throw new Error(`${e.message}, so it was not sent. Remove the key from the URL and try again`);
      }
      if (e instanceof UnparseableURLError || e instanceof TypeError) {
        throw new Error(`${e instanceof TypeError ? 'the URL is not readable' : e.message}; it was not sent`);
      }
      throw e;
    }
    const q = encodeURIComponent(endpoint);
    return {
      kind: 'mcp',
      label: endpoint,
      changed: endpoint !== url,
      dropped: droppedParts(url),
      apiPath: `/public/scan/mcp?endpoint=${q}`,
      report: `${SITE}/check/mcp?endpoint=${q}`,
      adoption: { surface: 'mcp', owner: 'mcp', repo: endpoint },
    };
  }

  const m = s.match(/^([a-z]+):(.+)$/i);
  if (m) {
    const surface = PACKAGE_SURFACES[m[1].toLowerCase()];
    if (!surface) {
      throw new Error(`unknown registry "${m[1]}:" (use npm:, pypi:, crates:, docker: or hf:)`);
    }
    const name = m[2].trim();
    const cliSurface = m[1].toLowerCase() === 'huggingface' ? 'hf' : m[1].toLowerCase();
    return {
      kind: 'package',
      label: `${cliSurface}:${name}`,
      apiPath: `/public/scan/package/${cliSurface}/${encodeURIComponent(name)}`,
      report: `${SITE}/check/pkg/${cliSurface}/${name}`,
      adoption: { surface, owner: surface, repo: name },
    };
  }

  const repo = s.replace(/^\/+|\/+$/g, '');
  const [owner, name, extra] = repo.split('/');
  if (extra !== undefined || !safeName(owner) || !safeName(name)) {
    throw new Error('a GitHub repo is owner/repo');
  }
  return {
    kind: 'github',
    label: repo,
    apiPath: `/public/scan/${repo}`,
    report: `${SITE}/check/${repo}`,
    adoption: { surface: 'github', owner, repo: name },
  };
}

// GitHub owners whose short badge address can also mean a package or another page
// (src/saved_names.py, repo_api_path).
const UNCLEAR_OWNERS = /^(npm|pypi|crates|docker|huggingface|mcp|a2a|skill|package|wallet)\//i;

export function badgeLine(target) {
  const path = UNCLEAR_OWNERS.test(target) ? `repo/${target}` : target;
  return `[![AgentAvow Trust](${SITE}/api/v1/public/scan/${path}/badge)](${SITE}/check/${target})`;
}

// ── output ───────────────────────────────────────────────────────────────────

function compact(n) {
  const v = Number(n);
  if (!Number.isFinite(v)) return String(n);
  if (v >= 1e6) return `${(v / 1e6).toFixed(1).replace(/\.0$/, '')}M`;
  if (v >= 1e3) return `${(v / 1e3).toFixed(1).replace(/\.0$/, '')}K`;
  return String(Math.round(v));
}

/** The answer to act on: the worse of `decision` and `effective_decision`. */
export function answerOf(d) {
  let decision = PHRASES[d.decision] ? d.decision : null;
  let reason = d.decision_reason || '';
  const eff = d.effective_decision;
  if (PHRASES[eff] && (decision === null || RANK[eff] > RANK[decision])) {
    decision = eff;
    reason = d.effective_reason || reason;
  }
  return { decision, reason };
}

function topFinding(d) {
  const items = (d.findings && Array.isArray(d.findings.items)) ? d.findings.items : [];
  const it = items.find((x) => x && x.kind !== 'capability' && x.shipped !== false)
    || items.find((x) => x && x.kind !== 'capability');
  if (!it) {
    const caps = items.filter((x) => x && x.kind === 'capability').length;
    return caps ? `none (${caps} capability note${caps === 1 ? '' : 's'}, not scored)` : 'none';
  }
  const where = it.file_path
    ? `, ${it.file_path}${Number(it.line_number) > 0 ? ':' + it.line_number : ''}`
    : '';
  return `${it.severity || 'finding'}: ${it.name || it.category || 'unnamed'}${where}`;
}

function adoptionText(a, kind) {
  if (a === undefined) return 'not available right now (see the report)';
  const h = a && a.headline;
  if (h && h.count) {
    const score = Number.isFinite(Number(a.adoption_score_100)) ? `${a.adoption_score_100}/100 ` : '';
    return `${score}(${compact(h.count)} ${h.unit || ''})`.replace(' )', ')');
  }
  return kind === 'mcp'
    ? 'no public data for a hosted endpoint'
    : 'new (no established public data yet)';
}

/** The lines `scan` prints for a finished answer. */
export function formatResult(t, d, adoption) {
  const { decision, reason } = answerOf(d);
  const lines = ['', `  ${t.label}`];
  if (decision) {
    const certified = d.certified_mark === true && decision === 'safe' ? ' · Certified' : '';
    const provisional = d.decision_final === false ? ' (provisional: the sandbox run is still going)' : '';
    lines.push(`  ${PHRASES[decision]}${certified}${reason ? ': ' + reason : ''}${provisional}`);
  }
  const score = Number.isFinite(Number(d.trust_score)) && d.trust_score !== null ? `${d.trust_score}/100` : 'n/a';
  const f = d.findings || {};
  lines.push(
    `  Trust score     ${score}`,
    `  Adoption score  ${adoptionText(adoption, t.kind)}`,
    `  Top finding     ${topFinding(d)}`,
    `  Findings        ${f.critical || 0} critical, ${f.high || 0} high, ${f.total || 0} total`,
    `  Report          ${t.report}`,
    `  Signed          ${d.jws ? 'yes, verify offline against ' + (d.jwks_url || 'https://agentgraph.co/.well-known/jwks.json') : 'no'}`,
  );
  // The README badge is served for GitHub repos only.
  if (t.kind === 'github') lines.push('', `  Badge           ${badgeLine(t.label)}`);
  lines.push('');
  return lines;
}

// ── HTTP ─────────────────────────────────────────────────────────────────────

async function getJson(fetchFn, url, timeoutMs, headers, ctrl = new AbortController()) {
  let timedOut = false;
  const timer = setTimeout(() => { timedOut = true; ctrl.abort(); }, timeoutMs);
  let res;
  let text;
  try {
    res = await fetchFn(url, { headers, signal: ctrl.signal });
    text = await res.text();
  } catch (e) {
    if (timedOut) {
      const t = new Error('the API did not answer in time');
      t.name = 'TimeoutError';
      throw t;
    }
    throw e;
  } finally {
    clearTimeout(timer);
  }
  let body = null;
  try {
    body = text ? JSON.parse(text) : null;
  } catch {
    body = null;
  }
  return { status: res.status, headers: res.headers, body, text };
}

function errorDetail(r) {
  const d = r.body && (r.body.detail ?? r.body.message);
  if (typeof d === 'string' && d) return d;
  if (r.status === 429) return 'too many checks in a short time; try again in a minute';
  return '';
}

// ── main ─────────────────────────────────────────────────────────────────────

function parseArgs(argv) {
  const out = { pos: [], failOn: 'none', retry: 0, help: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const take = (name) => {
      const eq = a.indexOf('=');
      if (eq !== -1) return a.slice(eq + 1);
      if (i + 1 >= argv.length) throw new Error(`${name} needs a value`);
      return argv[++i];
    };
    if (a === '-h' || a === '--help') out.help = true;
    else if (a === '--fail-on' || a.startsWith('--fail-on=')) {
      const v = take('--fail-on').toLowerCase().replace(/-/g, '_');
      if (!FAIL_ON.includes(v)) throw new Error('--fail-on takes do_not_connect, review or none');
      out.failOn = v;
    } else if (a === '--retry' || a.startsWith('--retry=')) {
      const v = take('--retry');
      if (!/^\d+$/.test(v) || Number(v) > 20) throw new Error('--retry takes a whole number from 0 to 20');
      out.retry = Number(v);
    } else if (a.startsWith('-') && a.length > 1) throw new Error(`unknown option ${a}`);
    else out.pos.push(a);
  }
  return out;
}

/**
 * Run the CLI. Returns the exit code (see EXIT).
 * @param {string[]} argv  arguments after the program name
 * @param {{fetch?: typeof fetch, out?: (s: string) => void, err?: (s: string) => void,
 *          sleep?: (ms: number) => Promise<void>, env?: Record<string, string|undefined>}} [io]
 */
export async function main(argv, io = {}) {
  const out = io.out || ((s) => process.stdout.write(s + '\n'));
  const err = io.err || ((s) => process.stderr.write(s + '\n'));
  const fetchFn = io.fetch || globalThis.fetch;
  const sleep = io.sleep || ((ms) => new Promise((r) => setTimeout(r, ms)));
  const env = io.env || process.env;
  const api = String(env.AGENTAVOW_API || DEFAULT_API).replace(/\/+$/, '');

  let args;
  try {
    args = parseArgs(argv);
  } catch (e) {
    err(`agentavow-trust: ${e.message}`);
    err(USAGE);
    return EXIT.ERROR;
  }
  const [cmd, raw, extra] = args.pos;
  if (args.help || !cmd) {
    out(USAGE);
    return EXIT.OK;
  }
  if (!['scan', 'badge'].includes(cmd) || !raw || extra !== undefined) {
    err(USAGE);
    return EXIT.ERROR;
  }

  let t;
  try {
    t = parseTarget(raw);
  } catch (e) {
    err(`agentavow-trust: ${e.message}`);
    return EXIT.ERROR;
  }

  if (cmd === 'badge') {
    if (t.kind !== 'github') {
      err('agentavow-trust: the README badge is for GitHub repos (owner/repo)');
      return EXIT.ERROR;
    }
    out(badgeLine(t.label));
    return EXIT.OK;
  }

  // Say only what is true: the URL actually sent, and the parts known to be dropped.
  if (t.changed) {
    const d = t.dropped || [];
    const list = d.length > 1 ? `${d.slice(0, -1).join(', ')} and ${d[d.length - 1]}` : d[0];
    err(`  (sent as ${t.label}${list ? `; ${list} ${d.length > 1 ? 'were' : 'was'} not sent` : ''})`);
  }

  const headers = { accept: 'application/json', 'user-agent': `agentavow-trust-cli/${pkgVersion()} (js)` };
  const a = t.adoption;
  const adoptionUrl = `${api}/public/scan/adoption?surface=${encodeURIComponent(a.surface)}`
    + `&owner=${encodeURIComponent(a.owner)}&repo=${encodeURIComponent(a.repo)}`;
  // Fail-open: no adoption answer never stops the check.
  const adoptionCtrl = new AbortController();
  const adoptionP = getJson(fetchFn, adoptionUrl, 8000, headers, adoptionCtrl)
    .then((r) => (r.status === 200 && r.body && typeof r.body === 'object' ? r.body : undefined))
    .catch(() => undefined);
  try {
    return await scanLoop(t, args, { api, fetchFn, headers, out, err, sleep, adoptionP });
  } finally {
    adoptionCtrl.abort(); // an unfinished adoption lookup never holds the process open
  }
}

async function scanLoop(t, args, { api, fetchFn, headers, out, err, sleep, adoptionP }) {
  for (let attempt = 0; ; attempt++) {
    let r;
    try {
      r = await getJson(fetchFn, api + t.apiPath, 90000, headers);
    } catch (e) {
      const why = e && e.name === 'TimeoutError' ? 'the API did not answer in time' : String(e && e.message ? e.message : e);
      err(`agentavow-trust: could not reach AgentAvow for ${t.label}: ${why}`);
      return EXIT.ERROR;
    }

    if (r.status === 202) {
      const after = Number((r.body && r.body.retry_after) || (r.headers && r.headers.get && r.headers.get('retry-after')) || 15);
      const wait = Math.min(Math.max(Number.isFinite(after) ? after : 15, 5), 60);
      if (attempt < args.retry) {
        err(`  Still checking ${t.label}; asking again in ${wait}s (${attempt + 1} of ${args.retry})`);
        await sleep(wait * 1000);
        continue;
      }
      // A 202 can already carry an answer (a skill collection's effective_decision):
      // print it and let it decide --fail-on. The score itself is not in yet.
      const early = r.body && typeof r.body === 'object' ? answerOf({ ...r.body, decision: undefined }) : { decision: null };
      if (early.decision) {
        out('');
        out(`  ${t.label}`);
        out(`  ${PHRASES[early.decision]}${early.reason ? ': ' + early.reason : ''}`);
      }
      err(`  Still checking ${t.label}: this is the first check of this tool, and it takes about a minute.`);
      err(`  Try again in about ${wait} seconds${args.retry ? '' : ', or add --retry 4 to wait for it'}. Report: ${t.report}`);
      if (args.failOn === 'none') return EXIT.OK; // as before 0.5.0: no --fail-on, no failing exit
      if (early.decision && RANK[early.decision] >= RANK[args.failOn]) {
        err(`agentavow-trust: failing because the answer is ${PHRASES[early.decision]} (--fail-on ${args.failOn})`);
        return EXIT.FAILED;
      }
      return EXIT.CHECKING;
    }

    if (r.status !== 200 || !r.body || typeof r.body !== 'object') {
      const detail = errorDetail(r);
      err(`agentavow-trust: could not check ${t.label} (HTTP ${r.status})${detail ? ': ' + detail : ''}`);
      return EXIT.ERROR;
    }

    const d = r.body;
    for (const line of formatResult(t, d, await adoptionP)) out(line);

    const { decision } = answerOf(d);
    if (args.failOn !== 'none') {
      if (!decision) {
        err(`agentavow-trust: the answer for ${t.label} is missing, so --fail-on ${args.failOn} cannot pass`);
        return EXIT.ERROR;
      }
      if (RANK[decision] >= RANK[args.failOn]) {
        err(`agentavow-trust: failing because the answer is ${PHRASES[decision]} (--fail-on ${args.failOn})`);
        return EXIT.FAILED;
      }
    }
    return EXIT.OK;
  }
}
