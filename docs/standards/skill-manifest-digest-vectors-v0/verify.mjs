// Checks skill-manifest-digest-v0-vectors.json. Node 18+, zero deps, nothing fetched.
//   node verify.mjs
// Recomputes every digest from the listing in each case with its own implementation of
// the profile (written from the "definition" block, not imported from generate.mjs),
// then checks the expectations: positive cases equal the reference manifest digest,
// negative cases differ from it in exactly the keys they name. Exits non-zero on any
// failure.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

const file = JSON.parse(readFileSync(new URL('./skill-manifest-digest-v0-vectors.json', import.meta.url), 'utf8'));
const PROFILE = 'agentavow.mcp-skill-manifest.v1';

// RFC 8785 for the values a served listing holds (strings, integers, booleans, null,
// arrays, objects). Keys sorted by UTF-16 code units.
function canon(v) {
  if (Array.isArray(v)) return `[${v.map(canon).join(',')}]`;
  if (v && typeof v === 'object') {
    const keys = Object.keys(v).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    return `{${keys.map(k => `${JSON.stringify(k)}:${canon(v[k])}`).join(',')}}`;
  }
  if (typeof v === 'number' && !Number.isSafeInteger(v)) throw new Error('non-integer number in a listing');
  return JSON.stringify(v);
}
const h = (s) => `sha256:${createHash('sha256').update(Buffer.from(s, 'utf8')).digest('hex')}`;
const present = (o, k) => Object.prototype.hasOwnProperty.call(o, k) && o[k] !== null && o[k] !== undefined;

function body(entry) {
  const b = {};
  for (const k of ['uri', 'name', 'title', 'description', 'frontmatter']) if (present(entry, k)) b[k] = entry[k];
  const r = entry.resources;
  if (r === 'dynamic') b.resources = 'dynamic';
  else if (Array.isArray(r)) {
    const list = r.flatMap(x => {
      if (typeof x === 'string') return [{ uri: x }];
      if (x && typeof x === 'object' && !Array.isArray(x) && typeof x.uri === 'string') {
        const o = {};
        for (const k of ['uri', 'digest', 'size']) if (present(x, k)) o[k] = x[k];
        return [o];
      }
      return [];
    });
    const lt = (a, c) => (a < c ? -1 : a > c ? 1 : 0);
    list.sort((a, c) => lt(a.uri, c.uri) || lt(canon(a), canon(c)));
    b.resources = list;
  }
  return b;
}

function key(uri) {
  const parts = [];
  for (const ch of uri) {
    const cp = ch.codePointAt(0);
    if (cp >= 0x21 && cp <= 0x7e && ch !== '%' && ch !== '=') parts.push(ch);
    else for (const byte of new TextEncoder().encode(ch)) parts.push('%' + byte.toString(16).toUpperCase().padStart(2, '0'));
  }
  let enc = parts.join('');
  if (enc.length > 128) enc = `${enc.slice(0, 96)}~${createHash('sha256').update(Buffer.from(uri, 'utf8')).digest('hex').slice(0, 16)}`;
  return `skill:${enc}`;
}

function digests(skills) {
  const groups = {};
  for (const e of skills) {
    if (!e || typeof e !== 'object' || typeof e.uri !== 'string') continue;
    (groups[key(e.uri)] ||= []).push(h(canon({ profile: PROFILE, skill: body(e) })));
  }
  const out = {};
  for (const [k, ds] of Object.entries(groups)) {
    out[k] = ds.length === 1 ? ds[0] : h(`${PROFILE}.duplicates\n${[...ds].sort().join('\n')}`);
  }
  return out;
}
const manifest = (d) => (Object.keys(d).length ? h(canon({ profile: PROFILE, skills: d })) : null);
const same = (a, b) => canon(a) === canon(b);

let pass = 0, fail = 0;
function check(label, ok, detail = '') {
  if (ok) pass++; else { fail++; console.log(`FAIL ${label}${detail ? ': ' + detail : ''}`); }
}

check('suite', file.suite === 'skill-manifest-digest-v0');
check('profile', file.profile === PROFILE);

// Reference: digests, the published preimages, and the manifest digest.
const ref = file.reference;
const refD = digests(ref.skills);
check('reference skill_digests', same(refD, ref.skill_digests));
check('reference skill_manifest_digest', manifest(refD) === ref.skill_manifest_digest);
for (const e of ref.skills) {
  const pre = canon({ profile: PROFILE, skill: body(e) });
  check(`reference preimage ${e.uri}`, ref.preimages[key(e.uri)] === pre);
  check(`reference preimage hash ${e.uri}`, h(pre) === ref.skill_digests[key(e.uri)]);
}

const cases = file.vectors;
check('has positive and negative cases',
  cases.some(c => c.kind === 'positive') && cases.some(c => c.kind === 'negative'));
for (const c of cases) {
  const d = digests(c.skills);
  const m = manifest(d);
  check(`${c.name}: skill_digests`, same(d, c.expect.skill_digests));
  check(`${c.name}: skill_manifest_digest`, m === c.expect.skill_manifest_digest, `${m}`);
  const equal = m === ref.skill_manifest_digest;
  check(`${c.name}: manifest_equals_reference`, equal === c.expect.manifest_equals_reference);
  check(`${c.name}: ${c.kind}`, c.kind === 'positive' ? equal : !equal);
  const changed = [...new Set([...Object.keys(refD), ...Object.keys(d)])]
    .filter(k => refD[k] !== d[k]).sort();
  check(`${c.name}: changed_keys`, same(changed, c.expect.changed_keys), JSON.stringify(changed));
  if (c.kind === 'negative') check(`${c.name}: names what moved`, changed.length > 0);
}

for (const kv of file.key_vectors) check(`key ${JSON.stringify(kv.uri)}`, key(kv.uri) === kv.key, key(kv.uri));

console.log(`${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
