// Tests for the optional post-quantum signature `jws_pq` (ML-DSA-87, ADR 0009):
// `verifyPqJws` in src/jws.ts and its use in the gate (src/gate.ts).
//
// No network. Keys are made in this process (Ed25519 with WebCrypto, ML-DSA-87 with
// @noble/post-quantum, a dev dependency). One test also reads the Python-signed
// fixture in tests/fixtures/pq_scan, so a signature from the server's own code
// (pyca/cryptography) is checked by this verifier. Runs against the built output.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { copyFileSync, existsSync, mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';

const mod = await import('../dist/gate.js');
const jws = await import('../dist/jws.js');

const here = path.dirname(fileURLToPath(import.meta.url));
const FIXTURE = path.resolve(here, '../../../tests/fixtures/pq_scan');

const SERVER = 'https://mcp.example.com/mcp';
const API = 'https://agentavow.test/api/v1';
const KID = 'agentgraph-security-v1';
const PQ_KID = 'agentgraph-security-mldsa87-v1';
const b64u = (bytes) => Buffer.from(bytes).toString('base64url');
const enc = (obj) => b64u(Buffer.from(JSON.stringify(obj)));

const signer = await (async () => {
  const kp = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const pub = await crypto.subtle.exportKey('jwk', kp.publicKey);
  const pq = ml_dsa87.keygen(new Uint8Array(32).fill(7));
  const jwks = { keys: [
    { kty: 'OKP', crv: 'Ed25519', x: pub.x, kid: KID, use: 'sig', alg: 'EdDSA' },
    { kty: 'AKP', alg: 'ML-DSA-87', pub: b64u(pq.publicKey), kid: PQ_KID, use: 'sig' },
  ] };
  const sign = async (payload) => {
    const h = enc({ alg: 'EdDSA', kid: KID });
    const p = enc(payload);
    const sig = await crypto.subtle.sign({ name: 'Ed25519' }, kp.privateKey, new TextEncoder().encode(`${h}.${p}`));
    return `${h}.${p}.${b64u(sig)}`;
  };
  const signPq = (compact, { header = { alg: 'ML-DSA-87', kid: PQ_KID }, secretKey = pq.secretKey } = {}) => {
    const h = enc(header);
    const sig = ml_dsa87.sign(new TextEncoder().encode(`${h}.${compact.split('.')[1]}`), secretKey);
    return `${h}..${b64u(sig)}`;
  };
  return { jwks, sign, signPq };
})();

function payloadFor(score = 92) {
  const now = Date.now();
  return {
    type: 'SecurityPostureAttestation',
    issuer: { id: 'did:web:agentgraph.co' },
    subject: { id: 'mcp:' + SERVER, repo: 'mcp:' + SERVER },
    scannedAt: new Date(now).toISOString(), issuedAt: new Date(now).toISOString(),
    expiresAt: new Date(now + 86_400_000).toISOString(),
    scan: { trustScore: score, trustTier: 'trusted', decision: 'safe',
      findings: { critical: 0, high: 0, medium: 0, total: 0, items: [] }, toolDigests: {} },
  };
}

async function response({ pq = true } = {}) {
  const compact = await signer.sign(payloadFor());
  const body = {
    repo: 'mcp:' + SERVER, trust_score: 92, trust_tier: 'trusted', verdict: 'safe', decision: 'safe',
    findings: { critical: 0, high: 0, medium: 0, total: 0, items: [] }, tool_digests: {},
    scanned_at: new Date().toISOString(), key_id: KID, jws: compact,
  };
  if (pq) body.jws_pq = signer.signPq(compact);
  return body;
}

const net = (grade) => async (url) => {
  if (url.startsWith(API + '/public/scan')) {
    return new Response(JSON.stringify(typeof grade === 'function' ? grade() : grade),
      { status: 200, headers: { 'content-type': 'application/json' } });
  }
  return new Response('{}', { status: 404 });
};
const quiet = { onWarn: () => {} };
const gateFor = (grade, extra = {}) =>
  mod.createGate({ baseUrl: API, fetch: net(grade), jwks: signer.jwks, ...quiet, ...extra });

// ── verifyPqJws ──────────────────────────────────────────────────────────────

test('verifyPqJws accepts a jws_pq over the same payload', async () => {
  const r = await response();
  assert.deepEqual(await jws.verifyPqJws(r.jws_pq, r.jws, signer.jwks),
    { status: 'verified', kid: PQ_KID, reason: 'ok' });
  // an injected implementation is used instead of loading the package
  let called = 0;
  const viaHook = await jws.verifyPqJws(r.jws_pq, r.jws, signer.jwks,
    { mlDsaVerify: (...a) => { called++; return ml_dsa87.verify(...a); } });
  assert.equal(viaHook.status, 'verified');
  assert.equal(called, 1);
});

test('verifyPqJws: absent, malformed, wrong key, wrong payload', async () => {
  const r = await response();
  const other = await response();
  const [h, , s] = r.jws_pq.split('.');
  const cases = [
    [undefined, 'absent', /no jws_pq/],
    [null, 'absent', /no jws_pq/],
    [42, 'invalid', /not a string/],
    [`${h}.${r.jws.split('.')[1]}.${s}`, 'invalid', /<protected>\.\.<signature>/],
    [`${enc({ alg: 'EdDSA', kid: PQ_KID })}..${s}`, 'invalid', /alg is EdDSA/],
    [`${enc({ alg: 'ML-DSA-87', kid: 'nope' })}..${s}`, 'invalid', /no ML-DSA-87 key nope/],
    [other.jws_pq, 'invalid', /signature invalid/], // a real signature, but over another payload
    [signer.signPq(r.jws, { secretKey: ml_dsa87.keygen(new Uint8Array(32).fill(9)).secretKey }),
      'invalid', /signature invalid/],
  ];
  for (const [pq, status, re] of cases) {
    const got = await jws.verifyPqJws(pq, r.jws, signer.jwks);
    assert.equal(got.status, status, String(pq).slice(0, 40));
    assert.match(got.reason, re);
  }
});

test('verifyPqJws: a null hook falls back to the package; a throwing hook is invalid', async () => {
  const r = await response();
  const got = await jws.verifyPqJws(r.jws_pq, r.jws, signer.jwks, { mlDsaVerify: null });
  // null means "not passed": the package (a dev dependency here) is loaded instead
  assert.equal(got.status, 'verified');
  const thrower = await jws.verifyPqJws(r.jws_pq, r.jws, signer.jwks, { mlDsaVerify: () => { throw new Error('boom'); } });
  assert.equal(thrower.status, 'invalid');
  assert.match(thrower.reason, /boom/);
});

test('verifyPqJws: without @noble/post-quantum it is unsupported, not invalid', async () => {
  // jws.js has no imports of its own: a copy outside this package cannot resolve the peer.
  const dir = mkdtempSync(path.join(tmpdir(), 'pq-no-noble-'));
  copyFileSync(path.resolve(here, '../dist/jws.js'), path.join(dir, 'jws.js'));
  const bare = await import(path.join(dir, 'jws.js'));
  const r = await response();
  const got = await bare.verifyPqJws(r.jws_pq, r.jws, signer.jwks);
  assert.equal(got.status, 'unsupported');
  assert.match(got.reason, /install @noble\/post-quantum or pass mlDsaVerify/);
  assert.equal((await bare.verifyPqJws(r.jws_pq, r.jws, signer.jwks, { mlDsaVerify: ml_dsa87.verify })).status, 'verified');
});

test('verifyPqJws checks the Python-signed fixture (server code, pyca/cryptography)', { skip: !existsSync(FIXTURE) }, async () => {
  const scan = JSON.parse(readFileSync(path.join(FIXTURE, 'scan.json'), 'utf8'));
  const keys = JSON.parse(readFileSync(path.join(FIXTURE, 'jwks.json'), 'utf8'));
  assert.equal((await jws.verifyJws(scan.jws, keys)).valid, true);
  assert.deepEqual(await jws.verifyPqJws(scan.jws_pq, scan.jws, keys), { status: 'verified', kid: PQ_KID, reason: 'ok' });
  const [h, p, s] = scan.jws.split('.');
  const tampered = `${h}.${p.slice(0, -2)}${p.endsWith('A') ? 'B' : 'A'}${p.slice(-1)}.${s}`;
  assert.equal((await jws.verifyPqJws(scan.jws_pq, tampered, keys)).status, 'invalid');
});

// ── the gate ─────────────────────────────────────────────────────────────────

test('gate: both signatures verify -> safe, pqSignature verified', async () => {
  const body = await response();
  const client = new mod.GradeClient({ baseUrl: API, fetch: net(body), jwks: signer.jwks, verifySignature: true });
  const g = await client.grade(SERVER);
  assert.equal(g.signature, 'verified');
  assert.equal(g.pqSignature, 'verified');
  assert.equal(g.jwsPq, body.jws_pq);
  assert.equal((await gateFor(body).check(SERVER)).decision, 'safe');
  assert.equal((await gateFor(body, { requirePq: true }).check(SERVER)).decision, 'safe');
});

test('gate: a bad jws_pq fails the grade even though Ed25519 verifies', async () => {
  const body = await response();
  body.jws_pq = (await response()).jws_pq; // genuine, but over another payload
  const client = new mod.GradeClient({ baseUrl: API, fetch: net(body), jwks: signer.jwks, verifySignature: true });
  const g = await client.grade(SERVER);
  assert.equal(g.signature, 'invalid');
  assert.equal(g.pqSignature, 'invalid');
  assert.match(g.signatureReason, /^post-quantum signature: ML-DSA-87 signature invalid/);
  const d = await gateFor(body).check(SERVER);
  assert.equal(d.allowed, false);
});

test('gate: no jws_pq passes by default, refused with requirePq', async () => {
  const body = await response({ pq: false });
  const client = new mod.GradeClient({ baseUrl: API, fetch: net(body), jwks: signer.jwks, verifySignature: true });
  const g = await client.grade(SERVER);
  assert.equal(g.signature, 'verified');
  assert.equal(g.pqSignature, 'absent');
  assert.equal((await gateFor(body).check(SERVER)).decision, 'safe');
  const strict = await gateFor(body, { requirePq: true }).check(SERVER);
  assert.equal(strict.allowed, false);
  const strictClient = new mod.GradeClient({ baseUrl: API, fetch: net(body), jwks: signer.jwks, verifySignature: true, requirePq: true });
  const sg = await strictClient.grade(SERVER);
  assert.equal(sg.signature, 'invalid');
  assert.match(sg.signatureReason, /^post-quantum signature required: response carries no jws_pq/);
});

test('gate: requirePq goes through resolvePolicy (default false)', () => {
  assert.equal(mod.resolvePolicy({}).requirePq, false);
  assert.equal(mod.resolvePolicy({ requirePq: true }).requirePq, true);
});

test('verifyGrade keeps working on a Grade built without the new fields', async () => {
  const body = await response();
  const grade = mod.gradeFromResponse(SERVER, body);
  delete grade.jwsPq;
  const g = await mod.verifyGrade(grade, signer.jwks);
  assert.equal(g.signature, 'verified');
  assert.equal(g.pqSignature, 'absent');
});

// ── review fixes: old JWKS, rotation refetch, reverse fixture ───────────────

const edOnly = () => ({ keys: signer.jwks.keys.filter((k) => k.kty === 'OKP') });

test('verifyPqJws: a JWKS with no ML-DSA key at all is unsupported, not invalid', async () => {
  const r = await response();
  const got = await jws.verifyPqJws(r.jws_pq, r.jws, edOnly());
  assert.equal(got.status, 'unsupported');
  assert.match(got.reason, /no ML-DSA-87 key/);
  // with ML-DSA keys present, an unknown kid is still invalid
  const bad = `${enc({ alg: 'ML-DSA-87', kid: 'nope' })}..${r.jws_pq.split('.')[2]}`;
  assert.equal((await jws.verifyPqJws(bad, r.jws, signer.jwks)).status, 'invalid');
});

test('gate: an inline JWKS saved before the ML-DSA key existed still allows (unless requirePq)', async () => {
  const body = await response();
  const client = new mod.GradeClient({ baseUrl: API, fetch: net(body), jwks: edOnly(), verifySignature: true });
  const g = await client.grade(SERVER);
  assert.equal(g.signature, 'verified');
  assert.equal(g.pqSignature, 'unsupported');
  const d = await mod.createGate({ baseUrl: API, fetch: net(body), jwks: edOnly(), ...quiet }).check(SERVER);
  assert.equal(d.decision, 'safe');
  assert.equal(d.allowed, true);
  const strict = await mod.createGate({ baseUrl: API, fetch: net(body), jwks: edOnly(), requirePq: true, ...quiet }).check(SERVER);
  assert.equal(strict.allowed, false);
});

test('gate: a jws_pq kid missing from the cached JWKS refetches it once (ML-DSA key rotation)', async () => {
  const JWKS = 'https://agentavow.test/.well-known/jwks.json';
  const oldPq = ml_dsa87.keygen(new Uint8Array(32).fill(3));
  const before = { keys: [...edOnly().keys,
    { kty: 'AKP', alg: 'ML-DSA-87', pub: b64u(oldPq.publicKey), kid: 'agentgraph-security-mldsa87-v0', use: 'sig' }] };
  const served = [before, signer.jwks]; // the second fetch has the new kid
  let jwksFetches = 0;
  const body = await response();
  const fetch = async (url) => {
    if (url === JWKS) {
      const doc = served[Math.min(jwksFetches++, served.length - 1)];
      return new Response(JSON.stringify(doc), { status: 200, headers: { 'content-type': 'application/json' } });
    }
    return net(body)(url);
  };
  const client = new mod.GradeClient({ baseUrl: API, fetch, jwksUrl: JWKS, verifySignature: true });
  const g = await client.grade(SERVER);
  assert.equal(g.signature, 'verified', g.signatureReason);
  assert.equal(g.pqSignature, 'verified');
  assert.equal(jwksFetches, 2);
  // the refreshed JWKS has both kids now: no further fetch
  client.clearCache();
  assert.equal((await client.grade(SERVER)).pqSignature, 'verified');
  assert.equal(jwksFetches, 2);
});

test('ResolvedPolicy literals written without requirePq still work with deriveDecision', () => {
  const policy = mod.resolvePolicy({});
  delete policy.requirePq;
  const grade = mod.gradeFromResponse(SERVER, { trust_score: 92, trust_tier: 'trusted', findings: { critical: 0, high: 0, items: [] }, scanned_at: new Date().toISOString() });
  assert.equal(typeof mod.deriveDecision(grade, { ...policy, verifySignature: false }).decision, 'string');
});

test('reverse fixture: noble signs, pyca verifies (tests/fixtures/pq_scan/noble_signed.json is reproducible)', { skip: !existsSync(FIXTURE) }, async () => {
  const fixture = JSON.parse(readFileSync(path.join(FIXTURE, 'noble_signed.json'), 'utf8'));
  const seed = Uint8Array.from({ length: 32 }, (_, i) => 32 + i); // the fixture's test seed
  const h = fixture.jws_pq.split('.')[0];
  const sig = ml_dsa87.sign(Buffer.from(`${h}.${fixture.jws.split('.')[1]}`), ml_dsa87.keygen(seed).secretKey, { extraEntropy: false });
  assert.equal(fixture.jws_pq, `${h}..${b64u(sig)}`);
  const keys = JSON.parse(readFileSync(path.join(FIXTURE, 'jwks.json'), 'utf8'));
  assert.equal((await jws.verifyPqJws(fixture.jws_pq, fixture.jws, keys)).status, 'verified');
});
