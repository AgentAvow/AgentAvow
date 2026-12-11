# Verify an AgentAvow attestation

Every AgentAvow scan result ships with a **signed attestation** — a JWS (JSON Web Signature, EdDSA/Ed25519,
RFC 7515) over the verdict. Anyone can verify it **offline**, against our published keys, without trusting
our servers. That's the whole point: *not a score you take on faith — a signature you can check.*

Full scan reports are also signed with **ML-DSA-87** (FIPS 204, the JOSE `alg` `ML-DSA-87` from RFC 9964),
alongside Ed25519, in a second field, `jws_pq`. Both signatures cover the same bytes. See
[the post-quantum signature](#the-post-quantum-signature-jws_pq) below.

The signature covers the answer, the trust score, the trust tier and the findings. The adoption score is shown
beside them but is not part of the signed payload.

> The signing keys and namespaces below live on `agentgraph.co` and are **permanent identifiers** — they do
> not move to agentavow.com at rebrand. Product URLs (the scan/badge endpoints) use agentavow.com.

## What you're verifying

The scan response includes a `jws` field: a compact JWS whose payload is the canonical verdict — a
`SecurityPostureAttestation` with `issuer`, `subject` (`id` such as `github:owner/repo`, `npm:name` or
`mcp:https://…`), `scannedAt`, `issuedAt`, `expiresAt`, and a `scan` block (`trustScore`, `trustTier`,
`findings`, `categoryScores`, `toolDigests`, `toolManifestDigest`, …). The payload bytes are the RFC 8785
(JCS) canonical form of that object, so a verifier can re-serialize and compare byte-for-byte. The header
carries a `kid` (key id, e.g. `agentgraph-security-v1`) identifying the signing key.

The decision is signed too, so a client can verify the decision itself, not just the score. The `scan`
block of a public scan attestation carries:

| Member | Meaning |
|---|---|
| `scan.decision` | `safe`, `review` or `do_not_connect`: the same value as the response's `decision` |
| `scan.decisionLabel` | the phrase for it: "Safe to connect", "Review before you connect" or "Do not connect" |
| `scan.decisionFinal` | `false` while the sandbox run is still pending (the response's `decision_final`) |
| `scan.decisionReason` | the one condition behind the decision (the response's `decision_reason`) |
| `scan.verdict` | `safe` or `needs_review` (the response's `verdict`) |
| `scan.targetId` | what was scanned, in the form a client keys its stored result on: the normalized endpoint URL for a live MCP server (scheme, host[:port] and path), `<registry>:<name>` for a package, plus `==<version>` when a release was pinned; a container image keeps its reference form (`docker:<name>@sha256:<digest>`); else `subject.id` |
| `scan.issuedAt` | when the attestation was signed (equal to the top-level `issuedAt`) |

The response's plaintext `decision`, `decision_final`, `decision_reason` and `verdict` fields stay as they
were. Attestations signed before these members existed lack them; treat a missing `scan.decision` as
unverified, not as safe.

### Which scanner and rules produced it

The `scan` block also names the code behind the result, so you can tell which rules produced a score and run
the same ones yourself:

| Member | Meaning |
|---|---|
| `scan.scannerVersion` | the scanner that read the target, e.g. `1.0.0+src.c0886aef8401`. The part after `+src.` is a digest of the scanner's source files, so it changes with every scanner change and is the same on every machine running the same code |
| `scan.scoringRulesVersion` | the rules that turn findings into the score, the trust tier and the answer, e.g. `scoring-v1`. It moves only when those rules change |

To recompute with the pinned version, clone [the repository](https://github.com/AgentAvow/AgentAvow) and run
`python -m src.scanner.version --find <scannerVersion>`. It lists the commits whose scanner source matches
the signed digest; check one out, and `python -m src.scanner.version` prints the same two values. Both members
are signed, so changing either breaks the signature. Results signed before they were added lack both and
still verify. A result re-signed from our cache after a rules change leaves out `scoringRulesVersion` until
it is scanned again, rather than name rules that didn't produce its score.

## The public keys (JWKS)

Fetch the JSON Web Key Set once and cache it:

```
GET https://agentgraph.co/.well-known/jwks.json
```

Resolve the `kid` from the JWS header to the matching key. Always match by `kid`. The set
currently publishes four keys: `agentgraph-security-v1` (Ed25519 — scan attestations and behavioral
observations), `agentgraph-security-mldsa87-v1` (ML-DSA-87, key type `AKP` — the post-quantum `jws_pq` on
scan reports), `trust-v2-2026` (Ed25519 — trust-score envelopes) and `catalog-es256-v1` (P-256/ES256 — the
signed [`/.well-known/ai-catalog.json`](https://agentavow.com/.well-known/ai-catalog.json)). The Ed25519 scan
key is also published a second time under its RFC 7638 thumbprint as the `kid`, so the set lists five entries.

The issuer has two DID documents that resolve to the same keys: `did:web:agentgraph.co` (the identifier
inside every attestation) and `did:web:agentavow.com`. Each lists the other under `alsoKnownAs`, so a
verifier can start from either domain:

```
GET https://agentgraph.co/.well-known/did.json
GET https://agentavow.com/.well-known/did.json
```

Both documents carry the Ed25519 attestation key as `#agentgraph-security-v1` and the P-256 catalog key as
`#catalog-es256-v1` (under `assertionMethod` only), so `did:web:<either>#agentgraph-security-v1` resolves
to the key that signed a scan.

## Key changes and pinning

The keys are not rotated on a schedule. A key changes only when it is retired on purpose or compromised.

- **Planned change.** We announce it at least 30 days ahead on this page and in the repository, with the new
  key's RFC 7638 thumbprint. Each role (scan attestations, trust-score envelopes, the catalog) has one key at
  a time under a fixed `kid` (plus the scan key's thumbprint `kid`), so on the day of the change the new key
  replaces the old one under the same `kid`; tell them apart by thumbprint. The retired key's public JWK and thumbprint stay on this page and in
  the repository, so attestations it signed can still be checked.
- **Compromise.** We add the key to the revocation list below, with the time the revocation takes effect,
  remove it from the JWKS at once, and post a notice on this page and in the repository.

The JWKS and the DID documents are served from our own domains, so a verifier that trusts only them also
trusts whoever controls those domains. To check a key against a second source, compare its RFC 7638
thumbprint with the list below. This page is also kept in the
[public repository](https://github.com/AgentAvow/AgentAvow/blob/main/web/src/rebrand/docs/verify-attestations.md)
on GitHub, a separate origin, and any change to the list shows in its history.

| `kid` | Key | RFC 7638 thumbprint |
|---|---|---|
| `agentgraph-security-v1` | Ed25519, scan attestations and behavioral observations | `6U8Zqv4KpmzaI_MMt0-72wwKx7p72zvQdULYhS3uUWQ` |
| `trust-v2-2026` | Ed25519, trust-score envelopes | `xr4BogLMhNgo-RysVqQcjPCyfhXmtexql0Enihmi4e4` |
| `catalog-es256-v1` | P-256, signed AI catalog | `dzj8bdIChCQ-S1i7jI81Kcjh3p0kJuFII1tO3e9FrwA` |
| `agentgraph-security-mldsa87-v1` | ML-DSA-87 (`AKP`), post-quantum `jws_pq` on scan reports | `ke_r0koJPnmAtRl-q7KqRuXHNbeylJiaT2Yp2TIZIYM` |

The `AKP` thumbprint is computed over `alg`, `kty` and `pub`, as RFC 9964 specifies.

### The revocation list

A verifier that pins a key never needs the JWKS again, so removing a key from the JWKS does not reach it.
The signed revocation list does:

```
GET https://agentavow.com/.well-known/key-revocations.json
```

It returns `jws`, a compact JWS (`EdDSA`) over the RFC 8785 bytes of the list, and `payload`, an unsigned
copy for reading. The list gives:

- `type` (`agentavow-key-revocations-v1`) and `issuer` (`did:web:agentgraph.co`).
- `keysCovered`: every key in the JWKS, and every key ever revoked, by `kid` and RFC 7638 thumbprint.
- `revocations`: each revoked key with its `kid`, `thumbprint`, `effectiveFrom`, `reason` and a link to the
  public `notice`.
- `issuedAt`, the time the list was served, and `nextUpdate`, one day later.

To check it:

1. Verify the JWS with a key you already trust, chosen by its RFC 7638 thumbprint, not by the header `kid`
   alone. The list is signed under the `kid` `agentgraph-security-v1`, and a replacement scan key would
   reuse that name with a different key.
2. Read the list decoded from the JWS, not the unsigned copy. Accept it only if `type` and `issuer` are the
   values above.
3. Reject a list whose `issuedAt` is earlier than the last one you accepted. Once `nextUpdate` has passed,
   treat the list you hold as stale and fetch it again before you rely on a pinned key.
4. Entries are only ever added. Once you have seen a validly signed revocation, keep it, even if a later
   list leaves it out.

A covered key with no entry in `revocations` was not revoked in the record that was live when the list was
served. A key missing from `keysCovered` is one the list says nothing about.

If the scan key itself is compromised, we publish its revocation while that key is still the one signing,
so lists carrying the revocation are signed by the key you pinned. We keep that list live for at least two
days, so a verifier that fetches once a day sees it, and post the notice on this page and in the repository
(`src/key_revocations.py`). Only then do we change the key. Attestations issued in those two days are still
signed by the revoked key, so they count as revoked too. Later lists are signed by the new key under the same
`kid`; its thumbprint is added to the table above and to the repository before the swap, so check the new
thumbprint against both before you accept it.

Limits. The list is signed with the scan key, so whoever stole that key could sign a list that leaves it out;
they would still have to serve it to you in place of ours, and a revocation you have already seen stays
revoked. The record behind the list is kept in the public repository (`src/key_revocations.py`), a second
origin with its own history. Our attestations carry their own `issued_at`, not a timestamp from an outside
authority, so `effectiveFrom` cannot show that a given signature was made before a compromise: treat every
signature under a revoked key as revoked.

### The signed catalog

[`/.well-known/ai-catalog.json`](https://agentavow.com/.well-known/ai-catalog.json) follows the AI Catalog
specification's independent Trust Manifests. It lists the connector itself, with AgentAvow's own manifest
(a publisher endorsement, since the signer matches the `urn:air:agentavow.com` identifier), and one
third-party MCP server, GitHub's, with an AgentAvow assessor manifest that points to the signed scan
verdict for the repository its server card names. That entry uses an AgentAvow identifier, not a
`urn:air` one, because AgentAvow is not its publisher. Each manifest carries a `signature` object
(`signer`, `profile` `did-web-v1`, `issuedAt`, `expiresAt`, `jws`); the catalog root carries one too.
The `jws` is a detached compact JWS (RFC 7515 Appendix F, `header..signature`) with `alg` `ES256`, `kid`
`did:web:agentavow.com#catalog-es256-v1`, and `typ` `ai-catalog-trust-manifest+jws` (or `ai-catalog+jws`
for the root). The payload is the RFC 8785 canonical form of the whole manifest (or catalog) with only
`signature.jws` removed, so the signer, profile and timestamps are signed too. The ES256 rule comes from the
`did:web` Signer Profile, which is why the catalog uses the P-256 key rather than the Ed25519 key that
signs scans. The repo ships the check as a script: `python3 scripts/ai_catalog_wellknown.py verify
--resolve` applies the profile (exact profile name, `kid` under the signer, key authorized by
`assertionMethod`, no key-carrying headers), checks that each subject matches its entry and that the
artifact bytes match `entry.digest`, verifies every signature, and exits non-zero on any failure.

## Verify in Python

```python
import base64, json, httpx
from jwcrypto import jwk, jws

# 1. get the scan (which contains the signed attestation)
scan = httpx.get("https://agentavow.com/api/v1/public/scan/owner/repo").json()
token = scan["jws"]

# 2. resolve the signing key by kid from the published JWKS
header = json.loads(base64.urlsafe_b64decode(token.split(".")[0] + "=="))
jwks = httpx.get("https://agentgraph.co/.well-known/jwks.json").json()
key = jwk.JWK(**next(k for k in jwks["keys"] if k["kid"] == header["kid"]))

# 3. verify the signature — raises on tamper
verifier = jws.JWS()
verifier.deserialize(token)
verifier.verify(key)               # EdDSA / Ed25519
verdict = json.loads(verifier.payload)
print("verified:", verdict["subject"]["id"], verdict["scan"]["trustScore"], verdict["scan"]["trustTier"])
```

## Verify in JavaScript

```js
import { jwtVerify, createRemoteJWKSet } from 'jose'

const JWKS = createRemoteJWKSet(new URL('https://agentgraph.co/.well-known/jwks.json'))
const scan = await (await fetch('https://agentavow.com/api/v1/public/scan/owner/repo')).json()
const { payload } = await jwtVerify(scan.jws, JWKS)   // throws if tampered
console.log('verified:', payload.subject.id, payload.scan.trustScore)
```

If verification throws, the attestation was tampered with or the key doesn't match — do not trust the result.

## The post-quantum signature (`jws_pq`)

Full scan reports (the public scan responses) carry a second signature beside `jws`: `jws_pq`, an
ML-DSA-87 signature (FIPS 204) over the same payload. Ed25519 is still the signature every verifier has to
check; `jws_pq` is an additional check. It is there so the result stays verifiable if Ed25519 weakens. We
sign with two different kinds of maths so that a break in one is not a break in both. It is not on `/mcp`
tool replies, badges, webhooks or the CI actions' outputs.

`jws_pq` is a compact JWS with a detached payload (RFC 7515 Appendix F): `<protected>..<signature>`, with
nothing between the two dots. The protected header is `{"alg":"ML-DSA-87","kid":"agentgraph-security-mldsa87-v1"}`.
To check it:

1. Take the middle segment (the payload) of `jws` and put it between the two dots of `jws_pq`. The signing
   input is the ASCII bytes of `<protected of jws_pq>.<payload of jws>`.
2. Find the key whose `kid` matches the header's `kid` in the JWKS. It has `kty` `AKP`, `alg` `ML-DSA-87`
   and the public key in `pub` (base64url, 2,592 bytes).
3. Verify with ML-DSA-87 and an empty context string, as RFC 9964 requires. The signature is 4,627 bytes.

Accept the result only if both signatures pass. A response without `jws_pq` is not an error today: anyone who
relays a response can drop the field, and older responses never had it. If your setup needs the post-quantum
signature, refuse a response that lacks it. We plan to make our own verifiers do that in the second half of
2027 (ADR 0009 in the repository).

### In Python

Needs `cryptography` 48 or later, the first release that can verify ML-DSA-87 (`pip install "cryptography>=48" httpx`).
Check the Ed25519 signature first, as above.

```python
import base64, json, httpx
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PublicKey

def b64d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

scan = httpx.get("https://agentavow.com/api/v1/public/scan/owner/repo").json()
jwks = httpx.get("https://agentgraph.co/.well-known/jwks.json").json()

pq_header, empty, pq_sig = scan["jws_pq"].split(".")   # <protected>..<signature>
header = json.loads(b64d(pq_header))
assert empty == "" and header["alg"] == "ML-DSA-87"
key = next(k for k in jwks["keys"] if k["kid"] == header["kid"] and k["kty"] == "AKP")
payload = scan["jws"].split(".")[1]                    # the payload the Ed25519 signature covers

# raises cryptography.exceptions.InvalidSignature on tamper
MLDSA87PublicKey.from_public_bytes(b64d(key["pub"])).verify(
    b64d(pq_sig), f"{pq_header}.{payload}".encode())
print("ML-DSA-87 signature verified:", header["kid"])
```

### In JavaScript

Node 24.7 and later verify ML-DSA in `node:crypto` and import an `AKP` JWK directly:

```js
import { createPublicKey, verify } from 'node:crypto'

const scan = await (await fetch('https://agentavow.com/api/v1/public/scan/owner/repo')).json()
const jwks = await (await fetch('https://agentgraph.co/.well-known/jwks.json')).json()

const [pqHeader, empty, pqSig] = scan.jws_pq.split('.')   // <protected>..<signature>
const header = JSON.parse(Buffer.from(pqHeader, 'base64url'))
if (empty !== '' || header.alg !== 'ML-DSA-87') throw new Error('jws_pq is not a detached ML-DSA-87 JWS')
const jwk = jwks.keys.find((k) => k.kid === header.kid && k.kty === 'AKP')
const payload = scan.jws.split('.')[1]                     // the payload the Ed25519 signature covers

const ok = verify(null, Buffer.from(`${pqHeader}.${payload}`),
  createPublicKey({ key: jwk, format: 'jwk' }), Buffer.from(pqSig, 'base64url'))
if (!ok) throw new Error('ML-DSA-87 signature did not verify')
console.log('ML-DSA-87 signature verified:', header.kid)
```

On older Node and in browsers (which have no ML-DSA in Web Crypto yet), use the pure-JavaScript
[`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum) (MIT). The steps are the same;
only the last call changes:

```js
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js'

const ok = ml_dsa87.verify(Buffer.from(pqSig, 'base64url'),
  Buffer.from(`${pqHeader}.${payload}`), Buffer.from(jwk.pub, 'base64url'))
```

The [live check on How it works](/how-it-works#verify) runs both signatures in your browser and loads this
library only when the result carries `jws_pq`.

The format, the acceptance rule and thirteen test cases (valid, absent, tampered, wrong key, wrong `alg`,
unknown `kid`, payload not detached, …) are published as
[jws-pq-signature-vectors-v0](https://github.com/AgentAvow/AgentAvow/tree/main/docs/standards/jws-pq-signature-vectors-v0)
(`node verify.mjs`; Node 24.7 or later needs no dependencies).

## Tool definitions: per-tool digests and drift

For an MCP server (and for skills and tool manifests), the signed `scan` block also pins **what the server
served**, so a gate can check that the tool it is about to call is the one that was checked:

- `scan.toolDigests` — one digest per served tool, keyed `tool:<name>`. Each is `sha256:` over the RFC 8785
  canonical bytes of `{"profile": "agentavow.mcp-tool-definition.v1", "tool": {…}}`, where the tool is the
  served definition restricted to `name`, `title`, `description`, `inputSchema`, `outputSchema` and
  `annotations` (missing or null fields omitted; `_meta` never hashed).
- `scan.toolManifestDigest` — a fold over the per-tool digests: the whole served tool set in one value.
- `toolDrift` (top-level, only when present) — the diff against our previous scan of the same server: which
  tools were added, removed or changed since the last check.

A consumer holding the server's `tools/list` recomputes the digest of the tool it is authorizing, with no call
to us, and compares it with the signed one. A mismatch means the definition changed after the check — the
per-tool rug-pull — even if a fresh scan of the code would still come back clean. `annotations` is inside the
digest on purpose: a flipped `readOnlyHint` or `destructiveHint` is the cheapest redefinition.

### Skills a server ships

When a live MCP server ships skills (the `io.modelcontextprotocol/skills` extension), the `scan` block also
pins them, beside the tool digests and separate from them (`toolManifestDigest` never covers a skill):

- `scan.skillDigests` — one digest per listed skill, keyed `skill:<uri>`. Each is `sha256:` over the RFC 8785
  canonical bytes of `{"profile": "agentavow.mcp-skill-manifest.v1", "skill": {…}}`, where the skill is the
  `skills/list` entry restricted to `uri`, `name`, `title`, `description`, `frontmatter` and its `resources`
  manifest (each file's `uri`, `digest` and `size`, sorted by `uri`; `"dynamic"` kept as is).
- `scan.skillManifestDigest` — one digest over `skillDigests`: every skill the server ships in one value.

The digest is over the server's own manifest, the same URIs, sha256 digests and sizes an agent host binds its
approval to, so a changed, added or removed file moves it. Both fields are absent when the server lists no
skills, or when its skill list could not be read in full. The derivation and test cases, positive and negative,
are published as
[skill-manifest-digest-vectors-v0](https://github.com/AgentAvow/AgentAvow/tree/main/docs/standards/skill-manifest-digest-vectors-v0).

The exact derivation, the key-encoding rules for unusual tool names, a pinned real attestation with the
`tools/list` it was computed from, and six test cases (match, unknown tool, drift, wrong server, expiry,
tampered payload) are published as
[tool-manifest-digest-vectors-v1](https://github.com/AgentAvow/AgentAvow/tree/main/docs/standards/tool-manifest-digest-vectors-v1)
(`node verify.mjs`, zero dependencies, fetches nothing). Three implementations written without our code —
an APS-side consumer, Probity's signed-map reader and heldfast's profile — reproduce every digest and key
from the pinned bytes.

## Behavioral observations

A [sandbox run](./behavioral-sandbox.md) is also signed, with the **same key and JWKS** as the
score, but as a different document type: `BehavioralObservation` under
`https://schema.agentgraph.co/attestation/behavioral-observation/v1`. It is a dated witness
statement — "AgentAvow ran this package in gVisor on this date and observed these hosts, writes,
tool calls and findings" — not a recomputable score. You verify it the same way:

```python
scan = requests.get("https://agentavow.com/api/v1/public/scan/package/npm/left-pad").json()
obs = scan["behavioral"]["attestation"]          # None until the sandbox has run
jws = obs["jws"]                                 # header.payload.signature, kid in the header
# … resolve the key by kid from the JWKS exactly as above, verify, then decode the payload:
payload = json.loads(base64.urlsafe_b64decode(jws.split(".")[1] + "=="))
assert payload["type"] == "BehavioralObservation"
print(payload["observation"]["egressHosts"], payload["findings"])
```

Two things to keep straight: the observation's `subject.id` is `pkg:<surface>/<name>`, and its
`observedAt` is when the sandbox ran, which can be up to a day older than the score you fetched
it with. Re-run with `?behavioral=true` for a fresh, freshly signed observation.

## Freshness

Attestations are freshness-bounded (`expiresAt`, 24 hours after `issuedAt`). Re-fetch (or `?force=true`) for
a current signature; an expired attestation proves what was true at `scannedAt`, not now. `scannedAt` is when
the analysis ran and `issuedAt` when this signature was minted; a cached result can be re-signed, so diff the
two to judge evidence staleness.

## Why this matters

An opaque vendor score can't be checked — you either trust it or you don't. A signed, content-addressed
attestation can be **recomputed byte-for-byte** by anyone, which is why independent implementers can validate
our verdicts against their own verifiers and get the same result. The score is a product; the signature is
the proof under it.

## Standards

The attestation format is on the record as conformance work in `draft-etcheverry-action-ref` (an individual Internet-Draft) and the
CTEF envelope. See the [standards docs](https://github.com/AgentAvow/AgentAvow/tree/main/docs/standards) for the canonical spec.

## Next

- [Reading your scan score](./check-guide.md)
- [Add a trust badge to your README](./trust-badges.md)
