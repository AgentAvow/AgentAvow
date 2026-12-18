# AgentAvow signing keys

This folder is the second origin for AgentAvow's signing keys. The JWKS and the signed revocation list
are served from agentavow.com, so a verifier that trusts only them also trusts whoever controls that
domain. This copy lives on GitHub, a separate origin, and any change to it shows in the repository history.

- [`keys.json`](keys.json): every signing key, with its `kid`, its role, its RFC 7638 thumbprint and its
  public JWK. A retired or revoked key keeps its entry, so attestations it signed can still be checked.
- `revocations` in the same file: the revocation record behind the signed list at
  `https://agentavow.com/.well-known/key-revocations.json`. Entries are only ever added.

| `kid` | Key | RFC 7638 thumbprint |
|---|---|---|
| `agentgraph-security-v1` | Ed25519, scan attestations and behavioral observations | `6U8Zqv4KpmzaI_MMt0-72wwKx7p72zvQdULYhS3uUWQ` |
| `trust-v2-2026` | Ed25519, trust-score envelopes | `xr4BogLMhNgo-RysVqQcjPCyfhXmtexql0Enihmi4e4` |
| `catalog-es256-v1` | P-256, signed AI catalog | `dzj8bdIChCQ-S1i7jI81Kcjh3p0kJuFII1tO3e9FrwA` |
| `agentgraph-security-mldsa87-v1` | ML-DSA-87 (`AKP`), post-quantum `jws_pq` on scan reports | `ke_r0koJPnmAtRl-q7KqRuXHNbeylJiaT2Yp2TIZIYM` |

No key has been revoked.

To check a key, compute its RFC 7638 thumbprint (for `AKP`, over `alg`, `kty` and `pub`, as RFC 9964
specifies) and compare it with the table. The key policy, the revocation list format and the steps to
verify an attestation offline are at
[agentavow.com/docs/verify-attestations](https://agentavow.com/docs/verify-attestations#key-changes-and-pinning).
