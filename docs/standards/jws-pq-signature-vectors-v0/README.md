# Post-quantum signature vectors (v0): `jws_pq` beside the Ed25519 `jws`

AgentAvow signs every scan attestation with Ed25519: `jws`, a compact JWS (RFC 7515) whose
payload is the RFC 8785 bytes of the attestation. Full scan reports also carry `jws_pq`, a
signature over the same payload bytes with ML-DSA-87 (FIPS 204), alongside Ed25519. The two
signatures use different kinds of maths, so a result can still be checked if one of them
weakens. The decision record is `docs/adr/0009-post-quantum-signatures.md`.

These vectors pin the format and the acceptance rule, so that a verifier written without our
code can check that it agrees with ours.

    node verify.mjs      # verifies both signatures of every case; exits non-zero on any failure
    node generate.mjs    # rebuilds the vector file from source.json, byte for byte

`generate.mjs` needs Node 18 or later and no dependencies. `verify.mjs` needs no dependencies on
Node 24.7 or later, which has ML-DSA in `node:crypto`. On older Node it uses
[`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum) if it can import it
(`npm i @noble/post-quantum`). Without either, it says so and exits 2. Nothing is fetched.

## The format

- `jws_pq` is a compact JWS with a detached payload (RFC 7515 Appendix F):
  `<protected>..<signature>`, with nothing between the two dots.
- The protected header is `{"alg":"ML-DSA-87","kid":"agentgraph-security-mldsa87-v1"}`. The JOSE
  names come from RFC 9964.
- The signing input is the ASCII bytes of `<protected of jws_pq>.<payload segment of jws>`. The
  payload is taken from `jws` byte for byte, so it is not sent twice.
- The algorithm is ML-DSA-87 with an empty context string, as RFC 9964 requires. A signature is
  4,627 bytes and a public key 2,592 bytes.
- The key is the JWKS entry with `kty` `AKP`, `alg` `ML-DSA-87` and the header's `kid`, with the
  public key in `pub` (base64url). Its RFC 7638 thumbprint is computed over `alg`, `kty` and `pub`.

## The acceptance rule

Ed25519 must verify. When `jws_pq` is present it must verify too. A response without `jws_pq`
is accepted only when the verifier does not require the post-quantum signature. Each case gives
both answers: `accept` (post-quantum optional, the default today) and `accept_require_pq`.

`jws_pq` sits outside the signed payload, so anyone who relays a response can remove it, and a
verifier cannot tell that it was there. Its absence proves nothing. A verifier that needs the
post-quantum signature must require it. ADR 0009 plans for AgentAvow's own verifiers to do that
in the second half of 2027.

When `jws_pq` fails, `pq_reason` says at which step, in the order a verifier meets them:
`format` (not `<protected>..<signature>`), `alg` (not ML-DSA-87), `key` (no `AKP` ML-DSA-87 key
with that `kid`) or `signature`.

A JWKS with no ML-DSA-87 key at all (one saved before the key was published) is not a `key`
failure: `jws_pq` is `unsupported`, because it cannot be checked, and the response is accepted
only when the post-quantum signature is not required. A vector with a `jwks` member names the
top-level key set to check it against (here `jwks_ed25519_only`) instead of `jwks`.

## The source: test keys, not production keys

`source.json` holds two responses (A and B), a JWKS, and one ML-DSA-87 signature by a key that is
not in the JWKS. They were signed by AgentAvow's own signing code (`src/signing.py`:
`create_jws` and `create_pq_jws`) with **published test keys**, whose seeds are in the file.
The `kid`s are the production ones, so the wire format is exactly what the API serves, but the
keys are not: the production JWKS will not verify these signatures, and a verifier must never
trust this JWKS. The test keys' thumbprints:

| `kid` | Test key | RFC 7638 thumbprint |
|---|---|---|
| `agentgraph-security-v1` | Ed25519 (test) | `1IG2tMH7J2wbJZnOf8LJzQitKf7LMvoAElsuDMVM54Y` |
| `agentgraph-security-mldsa87-v1` | ML-DSA-87 (test) | `Ndx__Es2p6U6t736nkidzeO2g8jZlR5dmfjLmI5PG0E` |

ML-DSA signing is randomized, so rebuilding `source.json` (`tests/standards/pq_vector_source.py`
in the repository) gives different signature bytes. `generate.mjs` signs nothing: every case is a
response from `source.json` as served, or with one named change, so the vector file is a pure
function of `source.json`.

## The cases

| case | Ed25519 | `jws_pq` | `accept` | `accept_require_pq` | what it shows |
|---|---|---|---|---|---|
| `valid-a` | valid | verified | yes | yes | response A as served |
| `valid-b` | valid | verified | yes | yes | response B as served |
| `pq-absent` | valid | absent | yes | no | an older or stripped response |
| `payload-tampered` | invalid | invalid (`signature`) | no | no | one payload bit breaks both signatures |
| `pq-signature-bit-flip` | valid | invalid (`signature`) | no | no | one signature bit flipped |
| `pq-from-other-response` | valid | invalid (`signature`) | no | no | B's real `jws_pq` does not transfer to A |
| `pq-other-key` | valid | invalid (`signature`) | no | no | a real signature by a key not in the JWKS |
| `pq-header-changed` | valid | invalid (`signature`) | no | no | the header is part of the signing input |
| `pq-alg-not-ml-dsa-87` | valid | invalid (`alg`) | no | no | only `ML-DSA-87` is accepted |
| `pq-unknown-kid` | valid | invalid (`key`) | no | no | the `kid` names no key |
| `pq-kid-of-ed25519-key` | valid | invalid (`key`) | no | no | only an `AKP` key verifies `jws_pq` |
| `pq-payload-attached` | valid | invalid (`format`) | no | no | the middle of `jws_pq` must be empty |
| `jwks-without-ml-dsa-key` | valid | unsupported | yes | no | a JWKS from before the ML-DSA key existed |

## What a pass establishes, and what it does not

A verified `jws_pq` says that the holder of the ML-DSA-87 key signed these payload bytes. It
says nothing about the payload that `jws` does not already say. Freshness (`expiresAt`), the
subject and the issuer are checked separately and are not covered here.

## Implementations

`verify.mjs` checks every case with `node:crypto`, or with `@noble/post-quantum` on older Node.
The issuer's Python code (pyca `cryptography`, `src/signing.py` `verify_pq_jws`) is checked
against the same file by `tests/standards/test_pq_signature_vectors.py`, which also runs
`generate.mjs` and compares the bytes.

## Licence

Apache-2.0 (`LICENSE`). Contributions are welcome: new cases, verifier fixes and reproductions.
See `CONTRIBUTING.md` at the repository root.
