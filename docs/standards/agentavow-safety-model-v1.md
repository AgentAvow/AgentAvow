# AgentAvow Safety Model — v1 (`safety-model-v1`, `safety-model-v1.1`)

**Status:** Stable · **Model versions:** `safety-model-v1`, `safety-model-v1.1` (§4.2; selection rule in §10) · **Last updated:** 2026-10-09 (added §4.2 `safety-model-v1.1` graduated curve, the §10 selection rule, and §11.1 thin coverage; 2026-10-02: §5 tier table aligned with the API's six `trust_tier` values; 2026-12-24: the introduction, §9 and the conformance note now say what a signed result does and doesn't let you check, no rule changed)

This document specifies the **model** AgentAvow uses to turn a scan into a 0–100 safety
score, a tier, and a Certified verdict. It is the declarative, versioned counterpart to
the CTEF evidence format: CTEF says *"here is the signed evidence"*, this says *"here is
how that evidence composes into a score"*. The model is published so that anyone can see
what a score is made of.

The model (what is measured and how it composes) is specified here; it is deliberately
separate from the **implementation** (AgentAvow's scanner, which is not open source) and
the **evidence** (the signed JWS/CTEF envelope). An independent implementer can read this
document and build a scorer that follows the same rules. §9 says what the signed evidence
lets a reader check.

The key words MUST, SHOULD, MAY are to be interpreted per BCP 14 (RFC 2119/8174).

---

## 1. Scope & entities

A **target** is any coordinate an agent can connect to: a GitHub repo, an npm/PyPI/crates
package, a Hugging Face model, a Docker image, an MCP server, or an OpenClaw skill. The
model scores the **published artifact** where one exists (`scan_depth = artifact`), else
the source repo.

The score answers one question: **"is it safe to connect?"** — a code-safety posture. It
is explicitly **not** an adoption or popularity signal (that is a separate, never-mixed
axis) and not a correctness or quality rating.

## 2. Detection categories

A scan runs **14 detection categories**: 13 static ones that read the code, and runtime
robustness, which only the behavioral sandbox produces. Each finding carries a raw
`category` key, a `severity` (`critical` | `high` | `medium` | `low` | `info`), and a
location (`file_path[:line]` or a manifest entry). Every raw key rolls up into exactly one
detection category; the live list and mapping is served at
`https://agentavow.com/api/v1/public/scan/categories`. The categories:

| # | Detection category | What it detects | Raw `category` keys |
|---|---|---|---|
| 1 | Secrets | API keys, tokens, passwords or private keys written into the code or config | `secret` |
| 2 | Code execution | Shell or eval execution of input, unsafe deserialization, git configs that run commands on ordinary git operations | `unsafe_exec`, `insecure_deserialization`, `git_autorun` |
| 3 | Obfuscation | Encoded, packed or bytecode-only code; invisible or bidi Unicode that hides text from a reviewer | `obfuscation`, `hidden_unicode` |
| 4 | Prompt injection | Instruction-override or hidden-directive text in tool descriptions, metadata, skill prose or tool results | `prompt_injection` |
| 5 | Remote code load (rug-pull) | Code, config or tool definitions fetched from a mutable remote source that can change after approval | `dynamic_remote_load` |
| 6 | Data exfiltration | Credentials or local data sent to an outbound endpoint | `exfiltration` |
| 7 | Toxic flow (lethal trifecta) | Private-data access, untrusted input and an outbound send combined in one tool | `toxic_flow`, `lethal_trifecta` |
| 8 | Network endpoints | Unchecked caller-supplied URLs (SSRF), plain-HTTP or private-address endpoints, cross-site endpoints, weak or missing auth | `ssrf`, `insecure_transport`, `endpoint_origin`, `auth_scheme`, `data_handling` |
| 9 | Filesystem access | Unsandboxed reads and writes, path traversal, recursive deletes | `fs_access` |
| 10 | Dependencies | Known-vulnerable dependencies (OSV/deps.dev), advisories against the package itself, deprecated or yanked releases | `dependency`, `known_vulnerability`, `maintenance` |
| 11 | Install hooks | Scripts that run on install or around a skill's invocation without being called | `install_hook`, `skill_hook` |
| 12 | Tool definition | Risky input schemas, annotations that misstate what a tool does, skill permission grants that differ from the shipped code | `schema_risk`, `annotation_lie`, `skill_capability` |
| 13 | Artifact integrity | A published package that differs from its source repo; agent cards whose signature does not verify | `artifact_drift`, `card_signature` |
| 14 | Runtime robustness (sandbox only) | A tool call that crashes the server, or a read-only tool that fails on a read | `robustness` |

The detection categories are a grouping for people. Scoring (§3 onward), the five
`category_scores` sub-scores and the answer read the raw `category` key, not the group.

## 3. Severity weights

First-party **code** findings deduct from the score by severity. Dependency findings use a
separate bounded penalty (§6), never the linear per-finding model (so a monorepo's
transitive tail can't floor a whole library).

| Severity | Code deduction |
|---|---|
| critical | **22** each — uncapped, never scaled, never discounted |
| high | 8 each |
| medium | 3 each |
| low / info | 0 (surfaced, not scored) |

Findings in tests / fixtures / examples count at a fraction (shipped-vs-non-shipped
weighting), so test noise can't tank the grade of what a target actually ships.

## 4. Composition

Let `C`, `H`, `M` be the (shipped-weighted) counts of critical / high / medium **code**
findings.

1. **Base.** `score = 84` if `C+H+M < 0.5` (clean), else `68`. Hygiene bonuses (§5) are
   deliberately small so documentation alone cannot lift an unsafe tool to the top.
2. **Critical deduction.** `crit_ded = 22 × C`. Uncapped, and **not** file-ratio-scaled —
   a single critical always bites, so a tool with a critical can never sit in the Trusted
   band.
3. **High/medium deduction.** `hm = 8×H + 3×M`, then **capped at 42** (a large trusted lib
   that legitimately repeats a pattern isn't floored by volume), then **file-ratio scaled**
   (`0.4` at ~1% of files affected → `1.0` at ≥25%).
4. `score -= crit_ded + hm_capped_scaled`.
5. **Dependency / supply-chain** penalty (§6), subtracted.
6. **Provenance** delta (§7) and **maintainer** delta (§7), added (both bounded, absent = 0).
7. **Positive signals**: `+3` each, capped `+9`. **Good practices**: README `+2`, LICENSE
   `+2`, tests `+2`. Inline-suppression deterrent: >3 suppressions cost `−3` each beyond 3.
8. **Clamp** to `[0, 100]`.

### 4.1 MCP / media tools — expected capabilities
An MCP server or media tool legitimately touches `fs_access` and `unsafe_exec`. For those
targets, **high/medium** findings *in those expected categories* deduct at **50%**. A
**critical is never discounted** — MCP or not, a critical deducts in full. (This replaced an
earlier rule that zeroed expected-category findings entirely, which let MCP servers with
critical findings score 100.)

### 4.2 `safety-model-v1.1` — graduated curve when there is no critical or high
Effective for scores whose signed `scannedAt` is on or after **2026-10-08T17:36:57Z** (see
§10). Scores scanned before then follow §4 as written (`safety-model-v1`), and §4 stays
normative for them.

Under `safety-model-v1.1`, when the shipped-weighted counts give `C = 0` and `H = 0`, steps
1 and 3 of §4 are replaced:

1. **Base** is `84` whether or not mediums are present (no drop to `68`).
2. Each code **medium** costs a fixed `4` points (`2` when it falls in an expected or
   declared category, §4.1), times its shipped weight. The total medium cost is **capped at
   16**. There is no 42 cap and no file-ratio scaling on this branch.
3. **Low** findings cost nothing.

Every other step (dependencies, provenance, maintainer, positive signals, good practices,
suppressions, clamp) applies unchanged. Results with any critical or high keep the formula
in §4 exactly as written, including the ceilings: a shipped critical caps the score at
**45**, and a blocking high caps it at **90**.

## 5. Tiers & posture

The clamped score maps to a tier and a recommended execution posture a gateway MAY apply:

| Score | Tier (`trust_tier`) | Colour | Posture | Requests/min | Tokens/call | Confirmation |
|---|---|---|---|---|---|---|
| 96–100 | Verified (`verified`) | deep green | Connect normally · no limits | unlimited | unlimited | no |
| 81–95 | Trusted (`trusted`) | green | Auto-approve within budget | 60 | 8192 | no |
| 51–80 | Standard (`standard`) | light green | Standard rate + token limits | 30 | 4096 | no |
| 31–50 | Minimal (`minimal`) | amber | Confirm on sensitive calls | 15 | 2048 | yes |
| 11–30 | Restricted (`restricted`) | orange | Gated · manual approval | 5 | 1024 | yes |
| 0–10 | Blocked (`blocked`) | red | Do not connect | 0 | 0 | yes |

These are the six tiers the API has always emitted in `trust_tier` /
`recommended_limits`; earlier revisions of this table listed a five-word display
scheme at different floors, which no surface shows any more.

Adoption is a **separate** axis (teal→magenta, never a safety colour) and never alters the
safety score.

**Unscannable** is distinct from a low score: a target that can't be fetched (empty /
private / unreachable) is `trust_score = null` / "fetch error", **not** a 0/Blocked grade.

## 6. Dependencies (bounded)

Dependency / install-hook findings map to `dependency_health` and use a bounded penalty
(not linear per-finding), so a known-malicious dependency floors the target while a long
tail of low-severity transitive advisories does not dominate. The `dependency_health`
category card mirrors this bounded penalty.

## 7. Additive signals (bounded)

- **Provenance** (Phase 3): a package whose build provenance verifies and binds artifact→
  source earns a small bonus; one that *claims* provenance but fails verification takes a
  small penalty; absent = 0 (never penalised).
- **Maintainer** (Phase 5): clear negatives (archived / abandoned) deduct a small, capped
  amount; positives fold into the positive-signals bonus. Absent = 0.

## 8. Certified (the gate)

**Certified** is not "a high score" — it is a **6-point conjunctive gate**. A target is
Certified only when **all** hold:

1. `artifact_scanned` — the published artifact was scanned, not just the repo.
2. `provenance_verified` — build provenance verifies **and** matches the source claim.
3. `no_drift` — no injected/modified files, no install hook.
4. `no_critical_or_high` — zero critical/high across code + supply chain, and none from a live
   sandbox run (the same rule as the answer: not pending, not the advisory live probe; a
   leaked canary credential counts); no known-malicious dep.
5. `recompute_ready` — a signed verdict with pinned snapshots.
6. `full_coverage` — not a sampled / truncated scan.

Certified is **revocable**: it holds only while every check holds, re-evaluated on every
scan. It gates the top label only — it never lowers a grade.

## 9. Attestation & verification

The canonical verdict (this model applied to the findings) is serialized with RFC 8785 JCS
and signed with Ed25519 (JWS / EdDSA, RFC 7515). Anyone holding the attestation and the
public JWKS can verify the signature offline: it shows that AgentAvow issued this score,
this answer and the findings it lists, and that none of it changed since.

The attestation alone is not enough to derive the score again. The payload does not carry
every input of §4 (whether a README, a LICENSE or tests are present, for example), and the
scanner that produced the findings is not open source. For an MCP server, a reader can derive
the signed per-tool digests from the server's own `tools/list`; see
[tool-manifest-digest-vectors-v1](./tool-manifest-digest-vectors-v1/).

## 10. Versioning

A change to any weight, threshold, tier boundary, or the Certified gate is a new model
version. The signed payload carries no model-version field, so a reader finds the model a
score used by the attestation's signed `scannedAt` (the time the score was computed):

| Signed `scannedAt` | Model | Differs in |
|---|---|---|
| before 2026-10-08T17:36:57Z | `safety-model-v1` | — |
| on or after 2026-10-08T17:36:57Z | `safety-model-v1.1` | §4.2 graduated curve |

Compare `scannedAt` with the boundary as an instant, never as a string: attestations signed
before 2026-10-09 write it with microseconds and `+00:00`, later ones with milliseconds and `Z`
(`2026-10-08T17:36:57Z` and `2026-10-08T17:36:57.000Z` are the same instant).

`scannedAt` is stamped by the scoring run itself: every path that computes a score
(including catalog re-scores) runs a fresh scan and stamps a fresh `scannedAt`, and no path
works out a stored score again under its old timestamp. `scannedAt`, not `issuedAt`, selects
the model: a cached result can be re-signed later
(a new `issuedAt`) without being re-scored, so `issuedAt` can postdate the model that
computed the score. The boundary is the time production pulled the v1.1 change; the
first scan recorded after it is at 17:45:07Z, so no score sits between the pull and the
restart onto the new code. Every other section applies to both versions unchanged.
Non-normative examples and notes may change without a version bump.

## 11. The phrase layer (decision)

Every surface leads with one of three answers, derived from the scored result. The score,
tier and Certified verdict above are unchanged by it; it adds no input to sections 3–8.

| `decision` | Phrase | Short label |
|---|---|---|
| `safe` | Safe to connect | Safe |
| `review` | Review before you connect | Review |
| `do_not_connect` | Do not connect | Don't connect |

Rule, first match wins:

1. `do_not_connect` — a canary credential left the behavioral sandbox; the scanned version
   is named by a malware advisory for the package itself (an OpenSSF MAL record, or a
   GitHub advisory for embedded malicious code, CWE-506; listed versions or a range); a
   known-malicious dependency; a blocking critical defect
   (shipped, installed, `kind = defect`; a capability never counts); any other critical
   behavioral finding; a published advisory affecting the scanned version with a CVSS
   base score of 9.0 or more (section 11.3).
2. `review` — a blocking high defect; a high behavioral finding; any other published
   advisory affecting the scanned version; a deprecated package; a trust score below 51; or fewer
   than 8 files scanned with no critical, high or medium finding.
3. `safe` — otherwise.

The decision is computed from the result after the signed behavioral observation is
applied (section 9), so phrase and score agree. Adoption is never an input. Advisory
behavioral results (a live probe, a run that did not happen, needed credentials, or timed
out) contribute no finding. While the sandbox run is pending, the decision comes from the
static evidence and is marked provisional (`decision_final = false`); it may move to
`review` when the run lands.

Each decision carries `decision_reason`, one sentence naming the triggering condition.
The decision is **unsigned**: it travels beside the signed verdict, derived from the same
scan result; it is not part of the JWS payload. Certified (section 8) is a separate
axis and is shown beside the phrase ("Safe to connect · Certified").

### 11.1 Thin coverage reads safe (since 2026-10-08)
The phrase layer is unsigned (it rides beside the signed verdict and adds no input to the
score), so this change carries no model version.
The last clause of rule 2 ("fewer than 8 files scanned with no critical, high or medium
finding") no longer applies. A result with fewer than 8 files scanned and nothing found
reads `safe`, and its reason says how little there was to inspect:

- `nothing found; little code to inspect` — a package or repository;
- `tool definitions clean; server code not inspected` — a remote MCP server scanned by URL,
  where only the served tool definitions are visible.

The evidence-confidence cap still bounds the score of such a result (82 for a thin scan,
74 for a very thin one), so the score says how much was inspected and the answer says
whether anything was found.

### 11.2 The Certified mark (display note, non-normative)
The Certified mark is displayed only beside Safe to
connect, at a score of 81 or above, when the sandbox result is final and coverage is not
thin; `certified.eligible` is unchanged. Responses carry the display value as
`certified_mark` (with `certified_mark_reason` naming why an eligible result shows no
mark).

### 11.3 A critical published advisory reads do_not_connect (since 2026-11-18)
The phrase layer is unsigned, so this change carries no model version; the score is
unchanged. A published advisory (GHSA, CVE or another OSV record) for the package itself
that affects the scanned version reads `do_not_connect` when its CVSS base score is 9.0 or
more. The score is the numeric CVSS the publisher gives: for a GitHub repository advisory,
the higher of its CVSS v4 and v3 scores; for an OSV record, a severity score stated as a
number. A CVSS vector without a stated number is not scored. When no numeric score is
given, the advisory's own severity label decides: `critical` reads `do_not_connect`, any
other label (or none) reads `review`. Records that describe the same flaw (sharing an id
or alias) are merged first, keeping the highest label and the highest score, so the
result does not depend on record order. Any other affecting
advisory reads `review` as before, and an advisory that affects only other versions is
not an input. Every `decision_reason` names an affecting advisory by its CVE id (else its
own id), with the fixed release when one is listed: it leads the reason when the advisory
decides (`critical known vulnerability CVE-… affects this version (CVSS 9.8; fixed in
2.0.1)`), and is appended to any other reason.

---

*Conformance: an implementation conforms when, given the same findings and signals, it
produces the same clamped score, tier, and Certified verdict as specified here. AgentAvow's
own implementation is not open source.*
