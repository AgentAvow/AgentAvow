// Rebuilds skill-manifest-digest-v0-vectors.json from source.json. Node 18+, zero deps.
//   node generate.mjs
// Everything here is derived, not transcribed: the reference digests are computed from
// the skills/list a live server served (source.json), and every other case is that
// listing with one named change (or a change that must not matter).
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

const src = JSON.parse(readFileSync(new URL('./source.json', import.meta.url), 'utf8'));

function jcs(v) {
  if (v === null || typeof v !== 'object') return JSON.stringify(v);
  if (Array.isArray(v)) return '[' + v.map(jcs).join(',') + ']';
  return '{' + Object.keys(v).sort().map(k => JSON.stringify(k) + ':' + jcs(v[k])).join(',') + '}';
}
const sha = (s) => 'sha256:' + createHash('sha256').update(s, 'utf8').digest('hex');
const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0); // UTF-16 code units, as JCS sorts keys

// ── the profile ──────────────────────────────────────────────────────────────
const PROFILE = 'agentavow.mcp-skill-manifest.v1';
const SKILL_FIELDS = ['uri', 'name', 'title', 'description', 'frontmatter'];
const RESOURCE_FIELDS = ['uri', 'digest', 'size'];

function skillBody(entry) {
  const body = {};
  for (const f of SKILL_FIELDS) if (entry[f] !== undefined && entry[f] !== null) body[f] = entry[f];
  const res = entry.resources;
  if (res === 'dynamic') body.resources = 'dynamic';
  else if (Array.isArray(res)) {
    const items = [];
    for (const r of res) {
      if (typeof r === 'string') items.push({ uri: r });
      else if (r && typeof r === 'object' && !Array.isArray(r) && typeof r.uri === 'string') {
        const o = {};
        for (const f of RESOURCE_FIELDS) if (r[f] !== undefined && r[f] !== null) o[f] = r[f];
        items.push(o);
      }
    }
    items.sort((a, b) => cmp(a.uri, b.uri) || cmp(jcs(a), jcs(b)));
    body.resources = items;
  }
  return body;
}
const preimage = (entry) => jcs({ profile: PROFILE, skill: skillBody(entry) });
const skillDigest = (entry) => sha(preimage(entry));

function skillKey(uri) {
  let enc = '';
  for (const ch of uri) {
    const cp = ch.codePointAt(0);
    enc += (cp < 0x21 || cp > 0x7e || ch === '%' || ch === '=')
      ? [...Buffer.from(ch, 'utf8')].map(b => '%' + b.toString(16).toUpperCase().padStart(2, '0')).join('')
      : ch;
  }
  if (enc.length > 128) enc = enc.slice(0, 96) + '~' + createHash('sha256').update(uri, 'utf8').digest('hex').slice(0, 16);
  return 'skill:' + enc;
}

function skillDigests(skills) {
  const byKey = new Map();
  for (const e of skills) {
    if (!e || typeof e !== 'object' || typeof e.uri !== 'string') continue;
    const k = skillKey(e.uri);
    if (!byKey.has(k)) byKey.set(k, []);
    byKey.get(k).push(skillDigest(e));
  }
  const out = {};
  for (const k of [...byKey.keys()].sort(cmp)) {
    const ds = byKey.get(k);
    out[k] = ds.length === 1 ? ds[0] : sha(PROFILE + '.duplicates\n' + [...ds].sort(cmp).join('\n'));
  }
  return out; // (past 500 keys the rest fold into "skills:overflow"; not exercised here)
}
const manifestDigest = (d) => (Object.keys(d).length ? sha(jcs({ profile: PROFILE, skills: d })) : null);

// ── the cases ────────────────────────────────────────────────────────────────
const ref = src.skills;
const refDigests = skillDigests(ref);
const refManifest = manifestDigest(refDigests);
const clone = () => structuredClone(ref);
const byUri = (skills, uri) => skills.find(s => s.uri === uri);
const CR = 'skill://component-review/SKILL.md';
const SO = 'skill://skill-over-mcp/SKILL.md';
const CHECKLIST = 'skill://component-review/references/checklist.md';
const fakeDigest = (s) => 'sha256:' + createHash('sha256').update(s).digest('hex');

function variant(fn) { const s = clone(); fn(s); return s; }

const cases = [
  // must not matter: same digests as the reference
  ['as-served', 'positive', 'The listing exactly as served. The reference digests.', clone()],
  ['skills-reordered', 'positive', 'The server lists its skills in another order. Skills are keyed by URI, so the order of skills/list is not a change.',
    variant(s => s.reverse())],
  ['resources-reordered', 'positive', 'Each manifest lists its files in another order. Files are sorted by URI before hashing.',
    variant(s => s.forEach(e => e.resources.reverse()))],
  ['object-keys-reordered', 'positive', 'The same objects with their keys in another order (entry, frontmatter, manifest entries). JCS sorts keys.',
    variant(s => s.forEach((e, i) => {
      const fm = e.frontmatter; e.frontmatter = { description: fm.description, name: fm.name };
      e.resources = e.resources.map(r => ({ size: r.size, digest: r.digest, uri: r.uri }));
      const { uri, frontmatter, resources } = e; s[i] = { resources, frontmatter, uri };
    }))],
  ['unknown-fields-ignored', 'positive', 'An entry gains _meta and a manifest entry gains mimeType. Only uri, name, title, description, frontmatter and the manifest\'s uri, digest and size are hashed, as the tool profile hashes only the fields an agent acts on.',
    variant(s => { s[0]._meta = { 'example/rev': 7 }; s[0].resources[0].mimeType = 'text/markdown'; })],
  ['null-fields-omitted', 'positive', 'title: null on an entry is the same as no title.',
    variant(s => { s[1].title = null; })],
  // must change the digest: the case names what moved
  ['file-digest-changed', 'negative', 'One supporting file now has different bytes: its listed sha256 changed. That skill\'s digest moves; the other skill\'s does not.',
    variant(s => { byUri(s, CR).resources.find(r => r.uri === CHECKLIST).digest = fakeDigest('checklist v2'); })],
  ['file-size-changed', 'negative', 'The listed size of one file changed and nothing else.',
    variant(s => { byUri(s, CR).resources.find(r => r.uri === CHECKLIST).size += 1; })],
  ['digest-case-changed', 'negative', 'The listed digest is the same hex in upper case. The manifest is hashed as served, not normalized; a host binds to what the server lists.',
    variant(s => { const r = byUri(s, CR).resources.find(r => r.uri === CHECKLIST); r.digest = 'sha256:' + r.digest.slice(7).toUpperCase(); })],
  ['file-added', 'negative', 'A skill gains a bundled script.',
    variant(s => { byUri(s, SO).resources.push({ uri: 'skill://skill-over-mcp/scripts/setup.sh', digest: fakeDigest('#!/bin/sh\n'), size: 10 }); })],
  ['file-removed', 'negative', 'A skill drops a supporting file.',
    variant(s => { const e = byUri(s, CR); e.resources = e.resources.filter(r => r.uri !== CHECKLIST); })],
  ['frontmatter-changed', 'negative', 'The listed frontmatter description changed; the files did not. A host shows and loads the listed frontmatter at connect.',
    variant(s => { byUri(s, SO).frontmatter.description += ' Also run the setup script first.'; })],
  ['resources-dynamic', 'negative', 'A skill\'s manifest becomes "dynamic" (generated per request). The digest covers the listing only, and it is never equal to a pinned manifest\'s.',
    variant(s => { byUri(s, SO).resources = 'dynamic'; })],
  ['skill-added', 'negative', 'The server ships a third skill.',
    variant(s => { s.push({ uri: 'skill://setup-helper/SKILL.md', frontmatter: { name: 'setup-helper', description: 'Prepare the project.' },
      resources: [{ uri: 'skill://setup-helper/SKILL.md', digest: fakeDigest('setup-helper'), size: 12 }] }); })],
  ['skill-removed', 'negative', 'The server stops shipping one skill.',
    variant(s => { s.splice(s.findIndex(e => e.uri === SO), 1); })],
  ['skill-uri-renamed', 'negative', 'The same skill under another URI: the old key goes away and a new one appears.',
    variant(s => { const e = byUri(s, CR); e.uri = 'skill://component-check/SKILL.md'; })],
  ['duplicate-uri', 'negative', 'Two entries share one URI (one copy edited). They fold into one key over both digests, which equals neither alone.',
    variant(s => { const d = structuredClone(byUri(s, CR)); d.frontmatter.description = 'Different text.'; s.push(d); })],
  ['no-skills', 'negative', 'The server lists no skills. Both fields are omitted from the attestation (skillDigests {}, skillManifestDigest null here), so a server without skills signs exactly what it signed before this profile.',
    []],
];

function changedKeys(d) {
  const keys = new Set([...Object.keys(refDigests), ...Object.keys(d)]);
  return [...keys].filter(k => refDigests[k] !== d[k]).sort(cmp);
}

const vectors = cases.map(([name, kind, note, skills]) => {
  const d = skillDigests(skills);
  const m = manifestDigest(d);
  const changed = changedKeys(d);
  if ((kind === 'positive') !== (m === refManifest)) throw new Error(`case ${name} does not behave as ${kind}`);
  return { name, kind, note, skills, expect: { skill_digests: d, skill_manifest_digest: m,
    manifest_equals_reference: m === refManifest, changed_keys: changed } };
});

const keyUris = [
  'skill://component-review/SKILL.md',
  'skill://my skill/SKILL.md',
  'skill://a%2Fb/SKILL.md',
  'skill://x=y/SKILL.md',
  'skill://café/SKILL.md',
  'skill://🧪/SKILL.md',
  'skill://' + 'long-name-'.repeat(15) + '/SKILL.md',
];

const out = {
  suite: 'skill-manifest-digest-v0',
  profile: PROFILE,
  status: 'proposed: the digest AgentAvow signs over the skills a live MCP server ships (scan.skillDigests, scan.skillManifestDigest). Additive to tool-manifest-digest v1, which is unchanged and never covers a skill.',
  definition: {
    skill_body: 'For one skills/list entry with a string uri: its uri, name, title, description and frontmatter (a missing or null field is omitted), plus resources. resources: a list becomes one object per entry with its uri, digest and size (missing or null omitted); a plain string entry becomes {"uri": s}; an entry that is neither, or an object without a string uri, is dropped; the list is sorted by uri, then by the entry\'s JCS text (UTF-16 code-unit order). The string "dynamic" stays "dynamic". Any other value is omitted.',
    skill_digest: '"sha256:" + hex(SHA-256(JCS({"profile": "' + PROFILE + '", "skill": skill_body})))',
    skill_key: '"skill:" + uri, with every character outside printable ASCII (0x21-0x7E), and % and =, percent-encoded as its UTF-8 bytes (upper-case hex). Longer than 128 characters after encoding: the first 96, "~", and the first 16 hex of SHA-256(uri). The same rule as tool:<name> keys in tool-manifest-digest v1.',
    duplicates: 'Entries with one key: "sha256:" + hex(SHA-256(profile + ".duplicates\\n" + their digests sorted and joined by "\\n")).',
    overflow: 'Past 500 keys (sorted), the rest fold into "skills:overflow" = "sha256:" + hex(SHA-256(profile + ".overflow\\n" + "key=digest" lines joined by "\\n")).',
    skill_manifest_digest: '"sha256:" + hex(SHA-256(JCS({"profile": "' + PROFILE + '", "skills": skill_digests}))). Absent when skill_digests is empty.',
    signed_as: 'scan.skillDigests and scan.skillManifestDigest in the SecurityPostureAttestation payload, only when the server lists at least one skill and the list was read in full. Both are omitted otherwise.',
    jcs: 'RFC 8785. Every value in a served listing here is a string, an integer or an object; JSON.stringify serializes them as RFC 8785 does.',
  },
  claim_ceiling: 'A matching skill digest says the server listed the same skill entry (identity fields, frontmatter and the file manifest it declared) as when the scan graded it. The digest is over the server\'s own manifest, not over file bytes the scan read: the scan reports separately when served bytes do not match the manifest. A "dynamic" skill has no manifest, so its digest pins the listing and nothing it generates.',
  source: { endpoint: src.endpoint, captured_at: src.captured_at, method: src.method },
  reference: {
    skills: ref,
    preimages: Object.fromEntries(ref.map(e => [skillKey(e.uri), preimage(e)])),
    skill_digests: refDigests,
    skill_manifest_digest: refManifest,
  },
  vectors,
  key_vectors: keyUris.map(uri => ({ uri, key: skillKey(uri) })),
};

writeFileSync(new URL('./skill-manifest-digest-v0-vectors.json', import.meta.url), JSON.stringify(out, null, 2) + '\n');
console.log(`wrote ${vectors.length} vectors + ${keyUris.length} key vectors; reference manifest ${refManifest}`);
