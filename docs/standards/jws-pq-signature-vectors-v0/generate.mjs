// Rebuilds jws-pq-signature-v0-vectors.json from source.json. Node 18+, zero deps.
//   node generate.mjs
// Nothing is signed here. source.json holds signatures made by AgentAvow's signing code
// with published test keys; every case below is one of those responses as served, or
// with one named change. So the output is a pure function of source.json, byte for byte.
import { readFileSync, writeFileSync } from 'node:fs';

const src = JSON.parse(readFileSync(new URL('./source.json', import.meta.url), 'utf8'));
const { a, b } = src.responses;

const b64u = (s) => Buffer.from(s, 'utf8').toString('base64url');
const parts = (t) => t.split('.');
const PQ_HEADER = '{"alg":"ML-DSA-87","kid":"agentgraph-security-mldsa87-v1"}';

// Flip one bit in a base64url string's decoded bytes at byte offset `at`.
function flip(seg, at) {
  const bytes = Buffer.from(seg, 'base64url');
  bytes[at] ^= 0x01;
  return bytes.toString('base64url');
}

const [aH, aP, aS] = parts(a.jws);
const [aqH, , aqS] = parts(a.jws_pq);

// Ed25519 must pass; jws_pq must pass when present. `accept` is the answer with the
// post-quantum signature optional (the default today), `accept_require_pq` with it
// required. A response with no jws_pq is accepted only in the first mode.
const ok = { ed25519: 'valid', pq: 'verified', accept: true, accept_require_pq: true };
const pqBad = (reason) => ({ ed25519: 'valid', pq: 'invalid', pq_reason: reason, accept: false, accept_require_pq: false });

const vectors = [
  { id: 'valid-a', description: 'Response A as served: both signatures verify.', jws: a.jws, jws_pq: a.jws_pq, expect: ok },
  { id: 'valid-b', description: 'Response B as served (another subject and score): both signatures verify.', jws: b.jws, jws_pq: b.jws_pq, expect: ok },
  {
    id: 'pq-absent', description: 'Response A with jws_pq removed (older response, or a relay stripped it). Ed25519 alone decides unless the post-quantum signature is required.',
    jws: a.jws, jws_pq: null,
    expect: { ed25519: 'valid', pq: 'absent', accept: true, accept_require_pq: false },
  },
  {
    id: 'payload-tampered', description: 'One bit of the jws payload flipped: Ed25519 fails, and so does ML-DSA-87, which signs the same payload segment.',
    jws: `${aH}.${flip(aP, 40)}.${aS}`, jws_pq: a.jws_pq,
    expect: { ed25519: 'invalid', pq: 'invalid', pq_reason: 'signature', accept: false, accept_require_pq: false },
  },
  {
    id: 'pq-signature-bit-flip', description: 'One bit of the ML-DSA-87 signature flipped.',
    jws: a.jws, jws_pq: `${aqH}..${flip(aqS, 100)}`, expect: pqBad('signature'),
  },
  {
    id: 'pq-from-other-response', description: "B's genuine jws_pq next to A's jws: a post-quantum signature does not transfer to another payload.",
    jws: a.jws, jws_pq: b.jws_pq, expect: pqBad('signature'),
  },
  {
    id: 'pq-other-key', description: 'A genuine ML-DSA-87 signature over the right signing input, by a key that is not in the JWKS, under the published kid.',
    jws: a.jws, jws_pq: `${aqH}..${src.other_key_signature_over_a}`, expect: pqBad('signature'),
  },
  {
    id: 'pq-header-changed', description: 'The protected header re-encoded with an extra member: the header is part of the signing input.',
    jws: a.jws, jws_pq: `${b64u('{"alg":"ML-DSA-87","kid":"agentgraph-security-mldsa87-v1","typ":"JOSE"}')}..${aqS}`, expect: pqBad('signature'),
  },
  {
    id: 'pq-alg-not-ml-dsa-87', description: 'Header alg changed to EdDSA: refused on the alg before any key lookup.',
    jws: a.jws, jws_pq: `${b64u('{"alg":"EdDSA","kid":"agentgraph-security-mldsa87-v1"}')}..${aqS}`, expect: pqBad('alg'),
  },
  {
    id: 'pq-unknown-kid', description: 'Header kid names no key in the JWKS.',
    jws: a.jws, jws_pq: `${b64u('{"alg":"ML-DSA-87","kid":"agentgraph-security-mldsa87-v9"}')}..${aqS}`, expect: pqBad('key'),
  },
  {
    id: 'pq-kid-of-ed25519-key', description: 'Header kid names the Ed25519 key: only an AKP key with alg ML-DSA-87 may verify jws_pq.',
    jws: a.jws, jws_pq: `${b64u('{"alg":"ML-DSA-87","kid":"agentgraph-security-v1"}')}..${aqS}`, expect: pqBad('key'),
  },
  {
    id: 'pq-payload-attached', description: 'The payload written between the dots: jws_pq must be <protected>..<signature> with nothing in the middle.',
    jws: a.jws, jws_pq: `${aqH}.${aP}.${aqS}`, expect: pqBad('format'),
  },
  {
    id: 'jwks-without-ml-dsa-key', description: 'Response A checked against a JWKS that holds no ML-DSA-87 key at all (one saved before the key was published): jws_pq cannot be checked, which is not a failure unless the post-quantum signature is required.',
    jwks: 'jwks_ed25519_only', jws: a.jws, jws_pq: a.jws_pq,
    expect: { ed25519: 'valid', pq: 'unsupported', accept: true, accept_require_pq: false },
  },
];

const out = {
  name: 'jws-pq-signature-vectors-v0',
  description: "Conformance vectors for AgentAvow's optional post-quantum signature on scan attestations (ADR 0009): an ML-DSA-87 (FIPS 204) jws_pq beside the Ed25519 jws, over the same payload bytes.",
  test_keys_warning: src.note,
  definition: {
    jws: 'Compact JWS (RFC 7515), header {"alg":"EdDSA","kid":"agentgraph-security-v1"}, Ed25519 over ASCII(header_b64 + "." + payload_b64). The payload is the RFC 8785 bytes of the SecurityPostureAttestation.',
    jws_pq: `Compact JWS with a detached payload (RFC 7515 Appendix F): protected_b64 + ".." + signature_b64. Protected header ${PQ_HEADER}.`,
    signing_input: 'ASCII(protected_b64 of jws_pq + "." + payload_b64 of jws). The payload segment is taken from jws, byte for byte; it is not sent twice.',
    algorithm: 'ML-DSA-87 (FIPS 204) with an empty context string, as RFC 9964 requires. Signature 4,627 bytes, public key 2,592 bytes.',
    key: 'The JWKS entry with kty "AKP", alg "ML-DSA-87" and the kid from the jws_pq header; the public key is base64url in "pub" (RFC 9964). The RFC 7638 thumbprint is over alg, kty and pub.',
    acceptance: 'Ed25519 must verify. When jws_pq is present it must verify too. A response without jws_pq is accepted only when the verifier does not require the post-quantum signature (accept vs accept_require_pq).',
    pq_reason: 'Why jws_pq fails, in the order a verifier meets it: "format" (not <protected>..<signature>), "alg" (header alg is not ML-DSA-87), "key" (no AKP ML-DSA-87 key with that kid), "signature" (ML-DSA-87 verification fails). A JWKS with no AKP ML-DSA-87 key at all is not a "key" failure: jws_pq is "unsupported" (it cannot be checked), accepted only when the post-quantum signature is not required. A vector with a "jwks" member names the top-level key set to use instead of "jwks".',
  },
  claim_ceiling: 'A passing jws_pq says the holder of the ML-DSA-87 key signed these payload bytes. It adds nothing about the payload beyond what jws already says, and because jws_pq sits outside the signed payload, its absence proves nothing: anyone relaying a response can drop it. Freshness (expiresAt) and subject checks are separate and not covered here.',
  jwks: src.jwks,
  jwks_ed25519_only: { keys: src.jwks.keys.filter((k) => k.kty !== 'AKP') },
  vectors,
};

writeFileSync(new URL('./jws-pq-signature-v0-vectors.json', import.meta.url), JSON.stringify(out, null, 2) + '\n');
console.log(`wrote ${vectors.length} vectors`);
