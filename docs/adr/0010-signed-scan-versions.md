# 0010: Signed scan results name the scanner and scoring-rule versions

- **Status:** Proposed
- **Date:** 2026-12-11
- **Decided by:** the owner's agent, pending owner review of the PR

## Context

A scan attestation (ADR 0008) signs the score, the findings and the decision, but not
the code that produced them. A verifier could check the signature, not tell which
scanner read the target or which rules turned the findings into the score and the
answer. Without that, a result is verifiable but cannot be tied to the source that
produced it.

## Decision

Every `SecurityPostureAttestation` built by `_build_scan_payload` signs two more members
in its `scan` block:

- `scannerVersion`: `SCANNER_VERSION` from `src/scanner/version.py` plus build metadata,
  `<semver>+src.<12 hex>`. The suffix is a SHA-256 over the path and git blob id of every
  `.py` and `.json` file under `src/scanner/`, so it changes whenever the `src/scanner`
  source changes without anyone bumping anything, and
  `python -m src.scanner.version --find <version>` lists the commits whose `src/scanner`
  source matches it, so a verifier can find and inspect the exact source commit. `SCANNER_VERSION` is bumped by hand for a named
  release (major: output shape; minor: new detection family; patch: otherwise).
- `scoringRulesVersion`: `SCORING_RULES_VERSION` (`scoring-v1`), the id of the rules that
  turn findings into the score, tier and decision (`src/scanner/verdict.py`, the score
  functions and `_finding_is_blocking` in `src/scanner/scan.py`, `src/trust_tiers.py`).
  `tests/test_scan_versions.py`
  pins a fingerprint of those rules' code (AST, comments and docstrings ignored), so a
  rules change fails CI until the id is bumped and the pin updated in the same PR. When
  `scanner_review_high_dependency_advisories` is on, the id gains `+review-high-deps`.

Both are stamped into the result when the scan runs (`_scan_result_to_dict`) and signed
from that stamp, so a result re-signed from the cache names the scanner that read it.
The decision is recomputed at signing time, so the rules id is signed only when the
stamp equals the rules running now; otherwise it is left out.

## Consequences

- Additive members: `@context` stays `.../attestation/security/v1`. Attestations signed
  before this change lack both and still verify (a JWS verifies over its own bytes);
  verifiers read the members when present. No conformance vector changes.
- Cached results scanned before the deploy sign neither member until they are
  rescanned. After a rules bump, cached results sign `scannerVersion` only.
- The plaintext scan response, the hosted `/mcp` tool list and its structured content
  are unchanged.
- The sandbox's score effect keeps its own id (`behavioralEvidence.rules`).
- What the digest does not cover, so a matching `scannerVersion` does not by itself
  reproduce a result:
  - the fetchers (`src/source_import/`, the GitHub and registry download code);
  - the router's result shaping (`src/api/public_scan_router.py`);
  - scanner settings in `src/config.py` (only the one that changes the decision is
    named, in `scoringRulesVersion`);
  - live inputs: the target as it was at scan time, and OSV and registry data (the
    snapshots used are disclosed in `scan.coverage`).
- The digest is computed from the files on the host. A stray or hand-edited file under
  `src/scanner/` on a server would change it, so the app logs `scanner_version()` once
  at startup; a digest that matches no commit (`--find` returns nothing) points at such
  a file.
- `src/` is source-available for viewing and evaluation: the version names the source a
  verifier can inspect; it is not an invitation to run it.

## Evidence

- `src/scanner/version.py`
- `src/api/public_scan_router.py` (`_signed_versions`, `_scan_result_to_dict`)
- `tests/test_scan_versions.py`
- `web/src/rebrand/docs/verify-attestations.md`
