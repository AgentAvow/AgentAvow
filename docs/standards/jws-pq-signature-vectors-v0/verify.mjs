// Checks jws-pq-signature-v0-vectors.json. Nothing is fetched.
//   node verify.mjs
// Node 24.7 or later: zero dependencies (Ed25519 and ML-DSA-87 both from node:crypto).
// Older Node: ML-DSA-87 comes from @noble/post-quantum if it can be imported
// (npm i @noble/post-quantum); without it this script says so and exits 2.
// Verifies both signatures of every case with its own code (written from the
// "definition" block, not imported from generate.mjs), then checks each expectation.
// Exits non-zero on any failure.
import { createPublicKey, verify as nodeVerify } from 'node:crypto';
import { readFileSync } from 'node:fs';

const file = JSON.parse(readFileSync(new URL('./jws-pq-signature-v0-vectors.json', import.meta.url), 'utf8'));
let keys = file.jwks.keys;
const b64d = (s) => Buffer.from(s, 'base64url');
const json = (seg) => { try { return JSON.parse(b64d(seg).toString('utf8')); } catch { return null; } };

// ML-DSA-87 verify(sig, msg, jwk) -> boolean, from node:crypto or @noble/post-quantum.
async function mlDsa() {
  try {
    const probe = keys.find((k) => k.kty === 'AKP');
    createPublicKey({ key: probe, format: 'jwk' });
    return { name: `node:crypto (Node ${process.versions.node})`,
      verify: (sig, msg, jwk) => nodeVerify(null, msg, createPublicKey({ key: jwk, format: 'jwk' }), sig) };
  } catch { /* this Node has no ML-DSA */ }
  try {
    const { ml_dsa87 } = await import('@noble/post-quantum/ml-dsa.js');
    return { name: '@noble/post-quantum', verify: (sig, msg, jwk) => ml_dsa87.verify(sig, msg, b64d(jwk.pub)) };
  } catch { return null; }
}

function ed25519(jws) {
  const p = jws.split('.');
  if (p.length !== 3) return 'invalid';
  const h = json(p[0]);
  if (!h || h.alg !== 'EdDSA') return 'invalid';
  const jwk = keys.find((k) => k.kty === 'OKP' && k.crv === 'Ed25519' && k.kid === h.kid);
  if (!jwk) return 'invalid';
  const pub = createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: jwk.x }, format: 'jwk' });
  return nodeVerify(null, Buffer.from(`${p[0]}.${p[1]}`, 'ascii'), pub, b64d(p[2])) ? 'valid' : 'invalid';
}

function pq(jwsPq, jws, impl) {
  if (jwsPq === null || jwsPq === undefined) return { pq: 'absent' };
  const p = jwsPq.split('.');
  if (p.length !== 3 || p[1] !== '' || !p[0] || !p[2]) return { pq: 'invalid', pq_reason: 'format' };
  const h = json(p[0]);
  if (!h || h.alg !== 'ML-DSA-87') return { pq: 'invalid', pq_reason: 'alg' };
  const akp = keys.filter((k) => k.kty === 'AKP' && k.alg === 'ML-DSA-87' && typeof k.pub === 'string');
  if (akp.length === 0) return { pq: 'unsupported' }; // this JWKS cannot check jws_pq
  const jwk = akp.find((k) => k.kid === h.kid);
  if (!jwk) return { pq: 'invalid', pq_reason: 'key' };
  const payload = jws.split('.')[1];
  let good = false;
  try { good = impl.verify(b64d(p[2]), Buffer.from(`${p[0]}.${payload}`, 'ascii'), jwk); } catch { good = false; }
  return good ? { pq: 'verified' } : { pq: 'invalid', pq_reason: 'signature' };
}

const impl = await mlDsa();
if (!impl) {
  console.error('ML-DSA-87 is not available: use Node 24.7 or later, or `npm i @noble/post-quantum`.');
  process.exit(2);
}

let pass = 0, fail = 0;
const check = (label, cond, got) => {
  if (cond) pass++;
  else { fail++; console.error(`FAIL ${label}${got === undefined ? '' : `: got ${JSON.stringify(got)}`}`); }
};

// The sizes the definition states.
const akp = keys.find((k) => k.kty === 'AKP');
check('ML-DSA-87 public key is 2,592 bytes', b64d(akp.pub).length === 2592, b64d(akp.pub).length);
const valid = file.vectors.find((v) => v.id === 'valid-a');
check('ML-DSA-87 signature is 4,627 bytes', b64d(valid.jws_pq.split('.')[2]).length === 4627);
check('protected header is the published one',
  b64d(valid.jws_pq.split('.')[0]).toString('utf8') === '{"alg":"ML-DSA-87","kid":"agentgraph-security-mldsa87-v1"}');

for (const v of file.vectors) {
  keys = (v.jwks ? file[v.jwks] : file.jwks).keys;
  const ed = ed25519(v.jws);
  const q = pq(v.jws_pq, v.jws, impl);
  const got = {
    ed25519: ed, pq: q.pq, ...(q.pq_reason ? { pq_reason: q.pq_reason } : {}),
    accept: ed === 'valid' && q.pq !== 'invalid',
    accept_require_pq: ed === 'valid' && q.pq === 'verified',
  };
  const want = v.expect;
  const same = Object.keys(want).length === Object.keys(got).length
    && Object.entries(want).every(([k, val]) => got[k] === val);
  check(v.id, same, got);
}

console.log(`${pass} passed, ${fail} failed (ML-DSA-87 via ${impl.name})${fail ? '' : ': all checks passed'}`);
process.exit(fail ? 1 : 0);
