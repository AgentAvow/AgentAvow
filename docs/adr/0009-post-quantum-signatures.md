# 0009: Attestations get an optional post-quantum signature beside Ed25519

- **Status:** Accepted
- **Date:** 2026-12-07
- **Decided by:** the owner (approved 2026-12-07; plan in the internal post-quantum notes of the same date)

## Context

Every scan attestation is a compact JWS signed with Ed25519 (`alg` `EdDSA`, `kid`
`agentgraph-security-v1`), checked offline against the JWKS at
`/.well-known/jwks.json`. The signature is the product's proof, so it has to outlast the
algorithm under it.

Three things happened in one week:

- **2026-11-30.** Anthropic published papers on lattice cryptography. One describes a
  theoretical quantum attack on structured (module) lattices, the family ML-DSA and
  ML-KEM belong to. Outside cryptographers called its cost "galactic": far beyond any
  machine, and not a threat to the real ML-DSA parameters. Anthropic said the work
  lowers its long-term confidence in structured lattices, while it still counts ML-DSA
  among the strongest options available. The reviewers' advice was to keep migrating,
  use hybrids, and pick the highest security level you can afford.
- **2026-12-02.** The US government (NSA, CISA and the National Cyber Director) said
  recent AI advances are no immediate, widespread threat to the codes in use, but told
  operators to speed up the move to post-quantum. Nine companies, Anthropic and OpenAI
  among them, signed a joint statement urging the same.
- **2026-12-05.** Anthropic and OpenAI said that, while testing unreleased models, each
  had separately found weaknesses in some widely used cryptography. The weaknesses are
  in the underlying maths. The statement names no algorithms, says the weaknesses are
  unrelated to the lattice papers and do not affect NIST's post-quantum standards, and
  says there is no immediate threat. Both are moving their own systems to post-quantum
  by H1 2027, with critical systems sooner.

So the classical algorithm under our signature may weaken, and the main post-quantum
replacement has a theoretical question mark of its own. The answer to both is a hybrid:
two signatures from different kinds of maths.

ML-DSA in JOSE is now RFC 9964 (May 2026): `alg` `ML-DSA-87`, key type `AKP`, public key
in `pub`, private key as the 32-byte seed in `priv`, thumbprint members `alg`, `kty`,
`pub`. pyca `cryptography` signs and verifies ML-DSA in its PyPI wheels from 48.0.

## Decision

Sign scan attestations twice: Ed25519 exactly as today, plus an optional ML-DSA-87
(FIPS 204) signature over the same payload bytes. Nothing about the existing `jws`
changes.

**Why ML-DSA-87 and not ML-DSA-65.** ML-DSA-87 is the highest FIPS 204 level. After
the lattice papers, the outside advice is to use a hybrid and the highest level you can
afford, and the owner chose ML-DSA-87 on 2026-12-07, before the flag was ever turned
on.

The cost is size:

| | Signature | Public key |
|---|---|---|
| ML-DSA-87 | 4,627 bytes (about 6.2 KB in base64url) | 2,592 bytes (about 3.5 KB in base64url) |
| ML-DSA-65 | 3,309 bytes (about 4.4 KB) | 1,952 bytes (about 2.6 KB) |

That is about 1.8 KB more per response than ML-DSA-65. It is affordable because
`jws_pq` goes only on full report responses.

**Fallback if lattices weaken.** SLH-DSA (FIPS 205) is the fallback. It is hash-based,
so it does not depend on lattices. Its signatures are larger (several KB to tens of KB),
so it would be a third signature, added only if lattices come into real doubt.

**Format.**

- New response field `jws_pq`: a compact JWS with a detached payload (RFC 7515
  Appendix F), `<protected>..<signature>`.
- Protected header: `{"alg":"ML-DSA-87","kid":"agentgraph-security-mldsa87-v1"}`.
- Signing input: the `jws_pq` protected header, a dot, and the payload segment of `jws`.
  The payload is the same RFC 8785 bytes the Ed25519 signature covers, so it is not sent
  twice.
- To verify: put the middle segment of `jws` between the two dots of `jws_pq`, look up
  the `kid` in the JWKS, and verify with ML-DSA-87 and an empty context string, as RFC
  9964 requires.
- JWKS entry: `{"kty":"AKP","alg":"ML-DSA-87","pub":...,"kid":"agentgraph-security-mldsa87-v1","use":"sig"}`.
- `jws_pq` sits outside the signed payload, so anyone who relays a response can strip
  it, and a verifier cannot tell that it was there. That is acceptable while it is
  optional. Requiring it is the job of the deprecation path below.

**Identifier.** We use the RFC 9964 names. If a later revision changes an identifier,
we change ours. Signatures are made each time a response is served, not stored, so a
change applies on the next deploy. We publish the new `kid` next to the old one for one
JWKS cache period (one hour).

**Key handling.**

- The private key lives only in `PQ_SIGNING_KEY_MLDSA87` (base64 of the 32-byte seed),
  in `.env.secrets` on the prod host and its Parameter Store copy.
- `scripts/gen_pq_signing_key.py --env-file <path>` makes the key and writes it straight
  into that file with mode 0600. It refuses to overwrite a key that is already there. It
  prints only the public JWK and its thumbprint, never the key.
- The key is never logged or committed. Rotation means a new `kid` and an entry in the
  key revocation list, the same as the Ed25519 key.

**Switch.** `PQ_SIGNING_ENABLED` defaults to `false`. With the flag off, or with no key,
the JWKS, the revocation list and every response stay byte-for-byte as they are today.

**Size.**

- An ML-DSA-87 signature is 4,627 bytes, about 6.2 KB in base64url. The public key is
  2,592 bytes, about 3.5 KB in the JWKS.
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

**Amended 2026-12-07 (owner decision): step 4 ships before step 3.** The verify page, the
SDK verifiers and the vectors only read `jws_pq` on scan reports, which is live since
steps 1 and 2. Nothing in them depends on the catalog or the agent card. Step 3 waits for
a separate design (see "Open items"): the catalog's ES256 signature covers the manifest,
so a new member is not purely additive, and the ML-DSA key is not yet in the DID
documents.

**Ed25519 deprecation path (2027).**

- H1 2027: `jws_pq` on every attestation surface in the order above. Our own verifiers
  require both signatures to pass when both are present.
- H2 2027: our verifiers, the verify page and the SDKs require `jws_pq` and refuse an
  attestation that carries only Ed25519; the docs tell other verifiers to do the same.
  This is what closes the stripping gap above. `jws` keeps being issued for older
  verifiers.
- Removing `jws`, or making ML-DSA the only signature, needs a new ADR that supersedes
  this one.

**Triggers to move sooner.**

- The weakened algorithms are named and include Ed25519 or P-256. Then, right away:
  turn `jws_pq` on everywhere and keep signing with ML-DSA; add the Ed25519 key to the
  key revocation list (not just marked legacy); and verifiers must refuse attestations
  that carry only Ed25519. If lattices are also in doubt by then, add an SLH-DSA
  signature as well. We never drop to a single algorithm: the hybrid stays.
- Lattice attacks move closer to the real ML-DSA parameters: add an SLH-DSA signature
  (we already use the highest ML-DSA level).
- A customer or partner requires post-quantum signatures.
- Widely used JS and Python JOSE libraries verify ML-DSA. Step 4 does not wait for
  them: it verifies with pyca `cryptography` (48 or later), `node:crypto` (Node 24.7 or
  later) and `@noble/post-quantum`.

## Consequences

- Today's verifiers keep working without any change, because `jws` and the Ed25519 JWKS
  entries are untouched.
- `cryptography` is now a direct dependency (`>=48`, the first release with ML-DSA in
  its wheels). Before this it came only through `PyJWT[crypto]`.
- Full scan responses grow by about 6.2 KB when the flag is on. Anyone adding `jws_pq`
  to a new surface has to keep it off `/mcp` replies and badges, unless a later ADR says
  otherwise.
- Do not put `jws_pq` inside the signed payload. Do not change the `jws` header or
  payload to make room for it.
- Nothing is signed with ML-DSA in prod until the owner runs the key script and sets
  `PQ_SIGNING_ENABLED=true`.

## Open items

**Step 3: `jws_pq` on the AI catalog and agent card (design not yet approved).** A
proposal, for the owner to decide:

1. Each catalog signature is a detached ES256 JWS over the RFC 8785 form of the manifest
   (or catalog) with only `signature.jws` removed (AI Catalog `did-web-v1` profile). A new
   `signature.jws_pq` member would therefore sit inside the bytes other verifiers hash.
   Proposal: sign ML-DSA-87 over the manifest with both `signature.jws` and
   `signature.jws_pq` removed, then sign ES256 over the manifest with `jws_pq` included.
   Existing verifiers keep working (they strip only `jws`), and because ES256 covers
   `jws_pq`, it cannot be stripped without breaking ES256.
2. Publish the ML-DSA key in both DID documents (`did:web:agentgraph.co` and
   `did:web:agentavow.com`) as `#agentgraph-security-mldsa87-v1` under `assertionMethod`,
   because `did-web-v1` resolves keys through the DID document, not the JWKS.
3. Teach `scripts/ai_catalog_wellknown.py verify` to check both signatures, and use the
   same scheme for the agent card. Size: about 6.2 KB per signature; the catalog has three
   today (the root and two manifests).

## Evidence

- Anthropic and OpenAI joint statement on cryptography, 2026-12-05
  (https://www.anthropic.com/news/joint-statement-cryptography)
- Joint statement on the transition to post-quantum cryptography, 2026-12-02
  (https://openai.com/index/joint-statement-post-quantum-cryptography/), and the US
  government statement of the same day
  (https://www.whitehouse.gov/wp-content/uploads/2026/12/Encryption-Statement.pdf)
- Anthropic's lattice papers (https://github.com/anthropics/formal-math/tree/main/lattices)
  and press on their cost: Decrypt
  (https://decrypt.co/384360/anthropic-break-cryptography-why-nobody-panicking), The
  Hacker News (https://thehackernews.com/2026/12/anthropics-ai-discovers-new-attack-on.html)
- FIPS 205, Stateless Hash-Based Digital Signature Standard (SLH-DSA)

- RFC 9964, ML-DSA for JOSE and COSE (https://www.rfc-editor.org/rfc/rfc9964)
- FIPS 204, Module-Lattice-Based Digital Signature Standard
- `src/signing.py` (`create_jws`, `KID`), `src/api/jwks_router.py` (`jwks_keys`)
- `src/api/public_scan_router.py` (`_package_response`)
- `src/key_revocations.py`
