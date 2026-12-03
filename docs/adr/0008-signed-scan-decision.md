# 0008: The scan decision is signed inside the attestation

- **Status:** Proposed
- **Date:** 2026-12-02
- **Decided by:** the owner's agent, pending owner review of the PR

## Context

A public scan answers with a three-phrase `decision` (Safe to connect / Review before
you connect / Do not connect) and a signed attestation (`jws`, EdDSA over the RFC 8785
form of a `SecurityPostureAttestation`). Until now the attestation's `scan` block carried
the score, findings, coverage and tool digests, but not the decision: a client could
verify the score offline, not the answer it acts on.

## Decision

Every `SecurityPostureAttestation` minted from a public scan result (the public scan
routes, the verdict widget and preflight, all through `_build_scan_payload` in
`src/api/public_scan_router.py`) signs these members in its `scan` block: `decision`,
`decisionLabel`, `decisionFinal`, `decisionReason`, `verdict`, `targetId` and `issuedAt`.
The signed decision comes from the same `decide()` call, on the same data and sandbox
block, as the plaintext `decision`; callers pass `behavioral=` to keep them equal.

## Consequences

- The plaintext `decision`, `decision_final`, `decision_reason` and `verdict` fields stay
  for older clients. New members are additive.
- `@context` stays `.../attestation/security/v1`: three producers share it and verifiers
  pin it, and new members do not break a v1 reader. A client detects the new shape by
  the presence of `scan.decision`. A breaking change to the payload needs a new context.
- `targetId` uses the form clients key stored results on: the normalized MCP endpoint
  URL (`src.ssrf.mcp_endpoint_identity`), `<surface>:<name>[==<version>]` for an npm,
  PyPI, crates or Hugging Face package, else `subject.id`. A container image is never
  rewritten to `==`: it keeps its image-reference form (`docker:name@sha256:...`), the
  form the client and the docker scanner use; the plugin keys no container targets
  today, so when it does, it keys on that form. Change it only together with the
  clients that compare against it.
- Every route that signs a scan signs the decision that route answers with. A route
  that serves a held (cached, stale or in-flight) scan of a target that can have a
  sandbox block attaches that block and signs from it, exactly as a normal cache-hit
  GET does (`_signed_cached_repo_response`). `_build_scan_payload` takes `behavioral`
  as a required keyword, so a new call site must say which block (or `None`) its
  plaintext decision used.
- The entity attestation (`src/api/security_attestation_router.py`) is not covered: it
  signs a framework scan record that has no three-phrase decision.
- Other signed payloads (gateway decisions, drift, history, behavioral observations,
  credentials, revocations) are different types and keep their own fields.

## Evidence

- `src/api/public_scan_router.py` (`_signed_decision`, `_scan_target_id`, `_build_scan_payload`)
- `src/api/preflight_router.py` (`_sign`)
- `tests/test_signed_scan_decision.py`
- `web/src/rebrand/docs/verify-attestations.md`
