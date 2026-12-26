// What of a word given to TrustClient may go to AgentAvow: only the form the call takes.
//
// People paste addresses with a login or a key in them. Each function here gives back the word as
// it is sent, or throws an Error whose text never repeats it. The same rules as the Python SDK
// (sdk/agentgraph_sdk/given.py, 0.4.3); those for names and keys are in endpoint.js. A short key
// that reads like a name can't be told from one.

import { holdsKey, looksLikeKey, validName } from './endpoint.js';

// Kinds of key endpoint.js doesn't know yet: Stripe's restricted and publishable ones, Google,
// Figma, Tavily, Resend, Brave Search and our own agw_.
const NEWER_KEY_RE = new RegExp(
  '(?<![A-Za-z0-9])(?:[srp]k_(?:live|test)_(?=[A-Za-z]{0,40}\\d)[A-Za-z0-9]{16,}'
  + '|AIza[A-Za-z0-9_-]{35}|figd_(?=[A-Za-z_-]{0,40}\\d)[A-Za-z0-9_-]{20,}'
  + '|tvly-(?:dev-|prod-)?(?=[A-Za-z]{0,40}\\d)[A-Za-z0-9]{20,}'
  + '|re_(?=[a-z0-9_]{0,40}[A-Z])(?=[A-Za-z_]{0,40}\\d)(?:[A-Za-z0-9]{6,12}_)?[A-Za-z0-9]{20,}'
  + '|BSA(?=[A-Za-z_-]{0,27}\\d)[A-Za-z0-9_-]{28}(?![A-Za-z0-9_-])'
  + '|agw_[A-Za-z0-9_-]{20,})');
const ID_RE = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
const DID_RE = /^did:(?:web:([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)(?:%3A\d{1,5})?((?::[A-Za-z0-9._-]+)*)|key:z[1-9A-HJ-NP-Za-km-z]{20,200})$/;

/**
 * A `did:web` or a `did:key`. A UUID in a did:web is an entity's ID; anything else in it that
 * looks like a key isn't sent.
 * @param {string} value
 * @returns {string}
 */
export function did(value) {
  const text = String(value).trim();
  const m = text.match(DID_RE);
  const host = m?.[1] ?? '';
  if (!m || holdsKey(host) || NEWER_KEY_RE.test(host) || (m[2] ?? '').split(':').some(
    (part) => !ID_RE.test(part) && (looksLikeKey(part) || NEWER_KEY_RE.test(part)))) {
    throw new Error("Not sent: that isn't a DID. Pass one like did:web:example.com.");
  }
  return text;
}

/**
 * `owner/name` of a GitHub repo.
 * @param {string} owner
 * @param {string} name
 * @returns {string}
 */
export function repo(owner, name) {
  const text = `${String(owner ?? '').trim()}/${String(name ?? '').trim()}`;
  if (!validName('github', text) || NEWER_KEY_RE.test(text)) {
    throw new Error("Not sent: that isn't a GitHub repo's owner and name. Pass them as "
      + "checkRepo('modelcontextprotocol', 'servers').");
  }
  return text;
}
