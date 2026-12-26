// What may be sent to AgentAvow about a server, a package or a repo, and nothing else.
// The gates (gate.ts) and the command line (cli.js) both use it; types in endpoint.d.ts.
// The same rules as sdk/python-gates/src/agentavow_gates/endpoint.py; one table of cases
// (sdk/js/test/client_addresses.json) keeps them together.
//
//  * an MCP endpoint is cut to scheme, host and path (publicEndpoint);
//  * an endpoint whose path or host holds what looks like a key is not sent, nor is one
//    inside a private network (to a public AgentAvow);
//  * a package is sent only by a name its registry would take, a repo by owner/repo.
//
// What isn't sent throws an Error whose text never repeats the value.

/** The URL carries what looks like a credential in a place that cannot be dropped. */
export class CredentialedURLError extends Error {}
/** The URL cannot be read safely. */
export class UnparseableURLError extends Error {}
/** The URL is inside a private network: a public AgentAvow can't reach it. */
export class PrivateURLError extends Error {}
/** Something in the place of a package or repo name that isn't one. */
export class NotANameError extends Error {}

const UUID_RE = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i;
const PREFIXED_KEY_RE = new RegExp(
  '(?:^|[^A-Za-z0-9])(?:'
  + 'sk[-_](?=[A-Za-z0-9_-]*\\d)[A-Za-z0-9_-]{20,}'
  + '|(?:xox[abposr]-|gh[posur]_|github_pat_|glpat-)[A-Za-z0-9_-]{3,}'
  + '|hf_[A-Za-z0-9]{20,}'
  + '|eyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+)'
  + '|A[KS]IA[0-9A-Z]{12,}');
const NAMED_SECRET_RE = /(?:^|[^A-Za-z0-9])(?:[A-Za-z0-9]*[-_])?(?:key|apikey|token|secret|password|passwd|pwd|auth|sig|signature|credential)s?\s*=\s*[^/]+/i;
// Still percent-encoded after one decode: double encoding, which hides what's there.
const STILL_ENCODED_RE = /%[0-9A-Fa-f]{2}/;
const JOINED_RUN_RE = /[A-Za-z0-9]+(?:[-_][A-Za-z0-9]+)+/g;
// A whole key, for a name: a real package can start like one ("sk-tools-2024").
const WHOLE_KEY_RE = new RegExp(
  '(?:^|[^A-Za-z0-9])(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}'
  + '|glpat-[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{30,}|pypi-AgE[A-Za-z0-9_-]{30,}'
  + '|hf_[A-Za-z0-9]{30,}'
  + '|sk-(?:proj-|ant-(?:[a-z0-9]{1,8}-)?)?(?=[A-Za-z0-9_]*\\d)[A-Za-z0-9_]{20,}'
  + '|xox[abposr]-[A-Za-z0-9-]{10,}|A[KS]IA[0-9A-Z]{16}'
  + '|eyJ[A-Za-z0-9_-]{5,}\\.[A-Za-z0-9_-]{5,}\\.[A-Za-z0-9_-]+)');
// Hosting services that give every app a random name: a long one or a UUID there is no key.
const RANDOM_HOSTS = ['.on.aws', '.amazonaws.com', '.azurewebsites.net', '.cloudfront.net',
  '.run.app', '.azurecontainerapps.io', '.vercel.app', '.workers.dev', '.replit.dev', '.lovable.app'];

const digits = (s) => (s.match(/\d/g) || []).length;
const letters = (s) => (s.match(/[A-Za-z]/g) || []).length;

export function looksLikeKey(segment) {
  if (segment.includes('=') || UUID_RE.test(segment) || PREFIXED_KEY_RE.test(segment)
      || STILL_ENCODED_RE.test(segment)) return true;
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
  const random = RANDOM_HOSTS.some((h) => hostname.endsWith(h));
  return hostname.split('.').some((label) => NAMED_SECRET_RE.test(label)
    || (!random && (UUID_RE.test(label) || /^[a-z0-9]{32,}$/.test(label))));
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
export function checkRawAuthority(url) {
  if (url.includes('\\')) throw new UnparseableURLError('the URL contains a backslash');
  // eslint-disable-next-line no-control-regex
  if (/[\x00-\x20\x7f]/.test(url)) throw new UnparseableURLError('the URL contains a space or control character');
  const m = url.match(/^https?:\/\/([^/?#]*)/i);
  if (!m) throw new UnparseableURLError('the URL has no host');
  const authority = m[1];
  const hostPart = authority.slice(authority.lastIndexOf('@') + 1);
  if (!hostPart || hostPart.startsWith(':')) throw new UnparseableURLError('the URL has no host');
  if (hostPart.includes('%')) throw new UnparseableURLError("the URL's host is percent-encoded");
}

function read(url) {
  checkRawAuthority(url);
  let u;
  try {
    u = new URL(url);
  } catch {
    throw new UnparseableURLError('the URL is not readable');
  }
  if (!u.hostname) throw new UnparseableURLError('the URL has no host');
  return u;
}

const bareHost = (u) => u.hostname.toLowerCase().replace(/^\[|\]$/g, '');

/**
 * The form of an MCP endpoint that is safe to send to AgentAvow: scheme, lowercased
 * host[:port] and path. The login (`user:pass@`), query string, fragment and any
 * `;params` are dropped. A path segment or host that looks like a key throws
 * CredentialedURLError, and nothing is sent.
 * @param {string} url
 * @returns {string}
 */
export function publicEndpoint(url) {
  const u = read(url);
  if (hostLooksLikeKey(bareHost(u))) throw new CredentialedURLError('the host looks like a key or token');
  const host = u.port ? `${u.hostname.toLowerCase()}:${u.port}` : u.hostname.toLowerCase();
  const path = unquoteOnce(u.pathname || '').split(/[;?#]/, 1)[0];
  for (const segment of path.split('/')) {
    if (looksLikeKey(segment)) throw new CredentialedURLError('the path looks like it holds a key or token');
  }
  return `${u.protocol.toLowerCase()}//${host}${quotePath(path)}`;
}

// Last parts of names used only inside a network: reserved ones, and those offices, homes
// and clusters use though nobody registers them.
const LOCAL_ENDINGS = new Set(('localhost local internal lan corp home intranet localdomain private '
  + 'test example invalid corpnet domain workgroup priv lab dmz cluster consul k8s svc vpn '
  + 'server router gateway loc intern extranet').split(' '));
// Names that often lead back into a network: *.10.0.0.5.nip.io, a tailnet, a home router.
const UNCLEAR_HOSTS = ['.home.arpa', '.nip.io', '.sslip.io', '.xip.io', '.localtest.me', '.lvh.me',
  '.vcap.me', '.lacolhost.com', '.ts.net', '.fritz.box', '.onion'];

function publicIPv4(a, b, c) {
  return !(a === 0 || a === 10 || a === 127 || a >= 224 || (a === 100 && b >= 64 && b < 128)
    || (a === 169 && b === 254) || (a === 172 && b >= 16 && b < 32) || (a === 192 && b === 168)
    || (a === 192 && b === 0 && (c === 0 || c === 2)) || (a === 198 && (b === 18 || b === 19))
    || (a === 198 && b === 51 && c === 100) || (a === 203 && b === 0 && c === 113));
}

// 2000::/3 without the blocks kept for documentation (2001:db8::/32, 3fff::/20), for
// protocols and tunnels (2001::/23) and for 6to4 (2002::/16), whose address holds an IPv4 one.
function publicIPv6(host) {
  const [a, b] = host.split(':').map((part) => parseInt(part || '0', 16));
  return a >= 0x2000 && a < 0x4000 && a !== 0x2002 && !(a === 0x2001 && (b < 0x200 || b === 0xdb8))
    && !(a === 0x3fff && b < 0x1000);
}

/**
 * Whether the URL's host is clearly one on the public internet. A single-label name, one
 * used only inside a network and a private IP (however it is spelled) are not.
 * @param {string} url
 */
export function isPublicUrl(url) {
  let host;
  try {
    host = bareHost(new URL(url)).replace(/\.$/, '');
  } catch {
    return false;
  }
  if (host.includes(':')) return publicIPv6(host);
  if (/^\d+(\.\d+){3}$/.test(host)) return publicIPv4(...host.split('.').map(Number));
  const labels = host.split('.');
  const last = labels[labels.length - 1];
  return labels.length > 1 && labels.every(Boolean) && !LOCAL_ENDINGS.has(last)
    && !UNCLEAR_HOSTS.some((h) => `.${host}`.endsWith(h)) && /^([a-z]{2,24}|xn--[a-z0-9-]+)$/.test(last);
}

const IMAGE = '[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*';
const NAMES = {
  npm: /^(?:@[a-z0-9~_-][a-z0-9._~-]*\/)?[a-z0-9~_-][a-z0-9._~-]*$/i,
  pypi: /^[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?$/i,
  crates: /^[a-z0-9][a-z0-9_-]{0,63}$/i,
  docker: new RegExp(
    `^(?:ghcr\\.io(?:/${IMAGE})+|(?!(?:ghcr|docker)\\.io(?:[/:@]|$))(?:${IMAGE}/)?${IMAGE})`
    + '(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?(?:@sha256:[0-9a-f]{64})?$'),
  huggingface: /^[a-z0-9][a-z0-9._-]*\/[a-z0-9][a-z0-9._-]*$/i,
  github: /^(?!\.+\/)[a-z0-9._-]{1,100}\/(?!\.+$)[a-z0-9._-]{1,100}$/i,
};
const FILE_ENDING = /\.(?:tgz|tar|tar\.(?:gz|bz2|xz)|whl|zip|egg)$/i;
const WHAT = {
  npm: 'an npm package', pypi: 'a PyPI package', crates: 'a crates.io package',
  docker: 'a container image', huggingface: 'a Hugging Face model', github: 'a GitHub repo',
};

/** Whether the text holds a whole key of a well-known kind. */
export const holdsKey = (text) => WHOLE_KEY_RE.test(text);

/** A container image without Docker Hub's own address in front; any other name as it is. */
export function tidyName(kind, name) {
  return kind === 'docker' ? name.replace(/^(?:(?:index\.|registry-1\.)?docker\.io)\//, '') : name;
}

/**
 * Whether `name` can be a package on this registry (`kind` is also "github", for
 * owner/repo). A path, an address, a file, a placeholder or a key can't.
 */
export function validName(kind, name) {
  const rule = Object.hasOwn(NAMES, kind) ? NAMES[kind] : null;
  return rule !== null && name.length <= (kind === 'docker' ? 300 : 214) && rule.test(name)
    && !name.includes('..') && (kind === 'github' || kind === 'docker' || !FILE_ENDING.test(name))
    && !holdsKey(name);
}

/**
 * `target` as it may be sent to the AgentAvow at `baseUrl`: an endpoint's public form
 * (`kind` "mcp"), or the name as it is. Throws when it isn't sent.
 */
export function sendable(kind, target, baseUrl = 'https://agentavow.com') {
  if (kind !== 'mcp') {
    const name = tidyName(kind, target);
    if (!validName(kind, name)) throw new NotANameError(`that isn't the name of ${WHAT[kind] ?? 'a package'}`);
    return name;
  }
  // An AgentAvow someone runs inside their own network can check servers there.
  read(target); // one that can't be read is that, wherever it is
  if (isPublicUrl(baseUrl) && !isPublicUrl(target)) {
    throw new PrivateURLError('the URL is inside a private network');
  }
  return publicEndpoint(target);
}

/**
 * `target` as it may be shown to a model, a log or a payload: a name, an endpoint in its
 * public form, `https://<host>/… (path withheld)` when its path looks like a key, or only
 * what it is. Never throws.
 */
export function shown(kind, target) {
  if (kind !== 'mcp') return validName(kind, tidyName(kind, target)) ? target : WHAT[kind] ?? 'a package';
  try {
    return publicEndpoint(target);
  } catch (e) {
    if (!(e instanceof CredentialedURLError)) return 'an MCP server';
    const u = read(target);
    return hostLooksLikeKey(bareHost(u)) ? 'an MCP server' : `https://${u.hostname.toLowerCase()}/… (path withheld)`;
  }
}
