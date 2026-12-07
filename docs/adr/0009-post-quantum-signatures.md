# 0009: Attestations get an optional post-quantum signature beside Ed25519

- **Status:** Accepted
- **Date:** 2026-12-07
- **Decided by:** the owner (approved 2026-12-07; plan in the internal post-quantum notes of the same date)

## Context

Every scan attestation is a compact JWS signed with Ed25519 (`alg` `EdDSA`, `kid`
`agentgraph-security-v1`), checked offline against the JWKS at
`/.well-known/jwks.json`. The signature is the product's proof, so it has to outlast the
algorithm under it.

On 2026-12-05 Anthropic and OpenAI said they had found weaknesses in some widely used
cryptography, named no algorithms, and said the NIST post-quantum standards are not
affected. Both plan to move to post-quantum by H1 2027.

ML-DSA in JOSE is now RFC 9964 (May 2026): `alg` `ML-DSA-65`, key type `AKP`, public key
in `pub`, private key as the 32-byte seed in `priv`, thumbprint members `alg`, `kty`,
`pub`. pyca `cryptography` signs and verifies ML-DSA in its PyPI wheels from 48.0.

## Decision

Sign scan attestations twice: Ed25519 exactly as today, plus an optional ML-DSA-65
(FIPS 204) signature over the same payload bytes. Nothing about the existing `jws`
changes.

**Format.**

- New response field `jws_pq`: a compact JWS with a detached payload (RFC 7515
  Appendix F), `<protected>..<signature>`.
- Protected header: `{"alg":"ML-DSA-65","kid":"agentgraph-security-mldsa65-v1"}`.
- Signing input: the `jws_pq` protected header, a dot, and the payload segment of `jws`.
  The payload is the same RFC 8785 bytes the Ed25519 signature covers, so it is not sent
  twice.
- To verify: put the middle segment of `jws` between the two dots of `jws_pq`, look up
  the `kid` in the JWKS, and verify with ML-DSA-65 and an empty context string, as RFC
  9964 requires.
- JWKS entry: `{"kty":"AKP","alg":"ML-DSA-65","pub":...,"kid":"agentgraph-security-mldsa65-v1","use":"sig"}`.

**Identifier.** We use the RFC 9964 names. If a later revision changes an identifier,
we change ours. Signatures are made each time a response is served, not stored, so a
change applies on the next deploy. We publish the new `kid` next to the old one for one
JWKS cache period (one hour).

**Key handling.**

- The private key lives only in `PQ_SIGNING_KEY_MLDSA65` (base64 of the 32-byte seed),
  in `.env.secrets` on the prod host and its Parameter Store copy.
- `scripts/gen_pq_signing_key.py --env-file <path>` makes the key and writes it straight
  into that file with mode 0600. It refuses to overwrite a key that is already there. It
  prints only the public JWK and its thumbprint, never the key.
- The key is never logged or committed. Rotation means a new `kid` and an entry in the
  key revocation list, the same as the Ed25519 key.

**Switch.** `PQ_SIGNING_ENABLED` defaults to `false`. With the flag off, or with no key,
the JWKS, the revocation list and every response stay byte-for-byte as they are today.

**Size.**

- An ML-DSA-65 signature is 3,309 bytes, about 4.4 KB in base64url. The public key is
  1,952 bytes, about 2.6 KB in the JWKS.
- `jws_pq` goes only on full attestation and report responses.
- It stays out of `/mcp` tool replies, badges, webhooks and the CI actions' outputs. The
  pinned `/mcp` tool list does not change.
- The detached payload keeps the added size to the signature itself.

**Rollout order.** Each step goes out in its own PR. A later step starts only after the
earlier one has run in prod.

1. ML-DSA public key in the JWKS (and in the revocation list's covered keys).
2. `jws_pq` on scan attestations (the public scan responses).
3. `jws_pq` on the AI catalog and agent card. They are ES256 today and re-signed every
   deploy, so a change spreads within their roughly 30-day expiry.
4. The verify page, new `docs/standards/` vectors (`generate.mjs` / `verify.mjs`) and the
   SDK verifiers check both signatures.

Steps 1 and 2 ship in one PR behind one flag. A verifier that sees an unknown `kid`
refetches the JWKS, and `jws_pq` is optional, so a stale cache causes no failures.

**Ed25519 deprecation path (2027).**

- H1 2027: `jws_pq` on every attestation surface in the order above. Our own verifiers
  require both signatures to pass when both are present.
- H2 2027: the docs call Ed25519-only verification legacy. `jws` keeps being issued for
  older verifiers.
- Removing `jws`, or making ML-DSA the only signature, needs a new ADR that supersedes
  this one.

**Triggers to move sooner.**

- The weakened algorithms are named and include Ed25519 or P-256. If Ed25519 is named as
  broken, new attestations switch to ML-DSA only right away (new ADR), and the Ed25519
  key is marked legacy in the JWKS and the revocation list.
- A customer or partner requires post-quantum signatures.
- Widely used JS and Python JOSE libraries verify ML-DSA. That gates step 4, not
  steps 1 to 3.

## Consequences

- Today's verifiers keep working without any change, because `jws` and the Ed25519 JWKS
  entries are untouched.
- `cryptography` is now a direct dependency (`>=48`, the first release with ML-DSA in
  its wheels). Before this it came only through `PyJWT[crypto]`.
- Full scan responses grow by about 4.4 KB when the flag is on. Anyone adding `jws_pq`
  to a new surface has to keep it off `/mcp` replies and badges, unless a later ADR says
  otherwise.
- Do not put `jws_pq` inside the signed payload. Do not change the `jws` header or
  payload to make room for it.
- Nothing is signed with ML-DSA in prod until the owner runs the key script and sets
  `PQ_SIGNING_ENABLED=true`.

## Evidence

- RFC 9964, ML-DSA for JOSE and COSE (https://www.rfc-editor.org/rfc/rfc9964)
- FIPS 204, Module-Lattice-Based Digital Signature Standard
- `src/signing.py` (`create_jws`, `KID`), `src/api/jwks_router.py` (`jwks_keys`)
- `src/api/public_scan_router.py` (`_package_response`)
- `src/key_revocations.py`
