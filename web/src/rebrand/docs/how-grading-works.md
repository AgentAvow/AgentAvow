# How scoring works

AgentAvow answers one question: **is this tool safe for your agent to connect to?** We point a scanner at a tool — a GitHub repo, a package (npm, PyPI, crates), a Hugging Face model, a container image, a live MCP server, or an Agent Skill — and answer with one of three phrases and the one reason behind it. Under the answer sit the evidence: a **signed, offline-verifiable 0–100 trust score**, the adoption score, and the findings.

**The signature under it is the proof.** Anyone can verify it offline: check the signature against our public keys, without trusting us.

## The answer: three phrases

| Answer | Short label | `decision` | When |
|---|---|---|---|
| **Safe to connect** | Safe | `safe` | nothing below applies |
| **Review before you connect** | Review | `review` | a hardcoded credential, a high finding, any other published advisory on this version, a deprecated package, a score under 51, a scan that could not read what it exists to read (see below), a critical known vulnerability in a dependency it ships, or too little code to check (fewer than 8 files) |
| **Do not connect** | Don't connect | `do_not_connect` | a critical finding (other than a hardcoded credential), a planted credential leaving the sandbox, a critical sandbox finding, a known-malicious package, or a published advisory on this version with a CVSS score of 9.0 or more |

The reason always rides next to the phrase: "one high finding: undeclared network call", "nothing found in 1,200 files", "too little code to check: 3 files read", "a planted credential left the sandbox". The API returns it as `decision_reason`.

A GitHub repo that holds agent skills has two answers: its own code's, and its skills' (the answer of its worst skill). Its page, badge and card lead with the worse of the two, with a reason that names the skill ("its skill pdf: one high finding: …"), and show the other as a second line. A tie keeps the repo's own. The API returns the leading answer as `effective_decision` / `effective_reason`; `decision` stays the repo's own signed answer.

The rule, in the order it is checked (the first match wins):

1. **Do not connect** — a canary credential left the [sandbox](./behavioral-sandbox.md); this version is a known-malicious package (malware advisory), from an OpenSSF MAL record or a GitHub advisory for embedded malicious code; a known-malicious dependency; a blocking critical finding in the code (shipped, installed, a defect — never a capability) other than a hardcoded credential; any other critical sandbox finding; a published advisory (CVE or GHSA) that affects the scanned version with a CVSS score of 9.0 or more. The score is the number the advisory's publisher gives (for a GitHub advisory, the higher of its CVSS v4 and v3 scores); when no number is given, the advisory's own severity label decides, and only "critical" counts.
2. **Review before you connect** — a hardcoded credential (an API key or token shipped in the code): it exposes the vendor whose key leaked, not you, so on its own it reads Review, with the reason "a hardcoded credential in its code (it exposes the vendor's key, not yours)" (beside any other critical finding the answer is still Do not connect); a blocking high finding in the code; a high sandbox finding (undeclared network call, an internal address fetched, a read-only tool that wrote files); any other published advisory that affects the scanned version; a deprecated package; a trust score under 51; a critical known vulnerability in a runtime dependency it ships ("a dependency it ships has a critical known vulnerability: lodash 4.17.20 (GHSA-…)"; dev-only dependencies are never counted, and an advisory the pinned version is already past is dropped); or too little code to check: fewer than 8 files read, whatever was found below high ("too little code to check: 3 files read", or "no files read" for a package that holds no code). Whatever decides the answer, the reason names an advisory that affects the scanned version by its CVE and the release that fixes it, as in "known vulnerability CVE-… affects this version (fixed in 2.0.1)".
3. **Safe to connect** — everything else. A few files read is not enough to call a tool safe, so fewer than 8 reads Review (above), and the trust score stays capped at 74 (3 files or fewer) or 82 (4 to 7 files), 5 more if the repo has tests. A remote MCP server is different: we read the tools and skills it serves in full, not its code, so a server with few tools and nothing found reads Safe with the reason "tool definitions clean; server code not inspected" (an A2A Agent Card and an x402 listing likewise say what was read). A skill, on OpenClaw or as its own GitHub repo, is not thin coverage either when it is read in full. Checked as a skill, we read its SKILL.md, every file it links and its scripts. A GitHub repo counts only when it holds exactly one SKILL.md and nothing else but repo housekeeping files, the repo check read and graded every file of that skill the way a skill check does, nothing was left unread, and nothing at medium or above was found. Any GitHub repo that holds exactly one SKILL.md, whatever its size, also gets the skill checks: the repo check reads and grades that skill the way a skill check does (its allowed-tools grant, such as `Bash(*)`, scripts that do more than the grant declares, hooks, its description), skipping paths the repo's own scan config excludes and README or LICENSE-type files SKILL.md does not link. A larger repo keeps its own read limit. A collection of skills, or a skill with other files beside it, still needs 8 files. A container image whose layers gave no app files reads "too little code to check: only the image config was read". When a package check of those few files also meets files over 500 KB that we could not read in full (we read only the start and end of a big source file), the code ships as a few large bundled files rather than too little code; the answer is the same Review, and the reason says so: "code ships as a few large bundled files: 6 files read, 2 over 500 KB not fully read". The API marks a Review that rests only on thin coverage with `review_kind: "thin_coverage"`. A high known vulnerability in a dependency does not change the answer today; it is listed and counted beside the reason.

"Nothing found" covers only what the scan read. When it selected something it could not read — a source file over 500 KB (an agent instruction file such as AGENTS.md or mcp.json is named on its own), a file that would not download or could not be scanned, files past the 200-file limit or the time limit, a truncated or unreadable file tree, package files skipped for size, a file a skill's instructions link to, a model's custom code, a container image layer, a skill in a collection that was not graded, a dependency file it could not fetch, a vulnerability lookup that failed, or an MCP tool list it could not read in full — a Safe reason ends with it ("nothing found in 120 files; 1 file over 500 KB was not fully read"), and every surface lists it under **Not checked**. The API returns the counts as `coverage_gaps` (signed as `scan.coverageGaps`) and the sentences as `not_checked`. These never change the score, and most never change the answer. The exception is when the scan could not read the thing it exists to read. In that case the answer is **Review before you connect**, with the reason: no code could be read at all because the file tree or every download failed, an agent instruction file was over 500 KB, a file a skill's instructions link to was not read, an MCP tool, resource or prompt list could not be read, a model's custom code was not read, encoded text ran past the decode budget, or an A2A Agent Card's own signature would not verify. Badges show a visible **partial** marker when anything was not checked.

Adoption is never an input. Advisory results never count either: a live probe of a remote server, a sandbox that did not run, needed credentials or timed out adds no finding. While the sandbox is still running, the answer comes from the static scan, says "sandbox still running", and carries `decision_final: false`; it can move to Review when the run lands, shown as an update.

The answer is signed, together with the trust score, the trust tier and the findings. See [verify a result offline](./verify-attestations.md). The adoption score is shown beside them and is not signed. Certified is a separate axis: a Certified tool reads **Safe to connect · Certified**, and the mark never sits beside any other answer.

## Two separate scores

We publish **two** scores and never mix them:

- **Trust** — *is it safe?* The signed 0–100 score, from static analysis + supply-chain + provenance.
- **Adoption** — *do real, independent parties rely on it?* A distinct signal (with "rising" vs "established" states) from downloads, reverse-dependents, stars, and first-party data.

A widely-adopted tool can still be a serious trust risk (bigger blast radius, not higher trust). A pristine unknown can be top-tier **Trusted** with near-zero adoption. **Popular is not the same as safe** — so adoption is never an input to the trust score or the three-phrase answer. A CVE costs the same points in a package with 40k dependents as in one with none. Adoption is the second score, reported beside the first: it tells you how many independent parties rely on the tool, which is what is at stake if the trust score is wrong.

## The trust score: 0–100

The score is evidence under the answer. It also maps to one of **six tiers** (the API's `trust_tier`), shown as detail, and a recommended execution posture (`recommended_limits`: requests per minute, token budget per call, whether to confirm first):

- **96–100 · Verified** — connect normally; no limits.
- **81–95 · Trusted** — auto-approve within budget (60 requests/min, 8192 tokens/call).
- **51–80 · Standard** — standard rate + token limits (30 requests/min, 4096 tokens/call).
- **31–50 · Minimal** — confirm on sensitive calls (15 requests/min, 2048 tokens/call).
- **11–30 · Restricted** — gated, manual approval (5 requests/min, 1024 tokens/call).
- **0–10 · Blocked** — execution denied (0 requests/min, 0 tokens).

The tier tells a gateway how hard to throttle; the phrase tells a person what to do. A known-malicious (MAL) dependency is **Do not connect** whatever the score.

### Findings vs. capabilities

Every static finding carries a `kind`. A **defect** is something a reviewer would agree is wrong — a shell command built from a variable, `node -e` / `python -c` with dynamic code, a `curl … | sh`, a PEM key body, a payload decoded and exec'd — and it moves the trust score. A **capability** is something the tool *does* — runs a fixed command (`git status`), evaluates its own expressions, writes a file at a path you give it, unpickles its own cache — and is listed in `capabilities` so you can see it, but it never moves the score and never blocks. A finding in a file a consumer never installs (an sdist's `Makefile`, `scripts/`, `bench/`; anything absent from the wheel) is reported with `installed: false` and is informational only.

A shell command is a **high** finding only when it is a real risk: untrusted input (a request, fetched content, a tool or bot-command parameter) is in reach of it, a decoded or fetched value builds it, or its text downloads, decodes, pipes into a shell, runs inline interpreter code or touches credential files. A shell library, test runner or REPL running a command built from its own values is a **medium** defect: reported and scored, but not on its own a reason to review.

### Certified — a separate mark beside Safe to connect

**Certified is a separate, cryptographically-earned mark** — not one of the six tiers and not just a high number; it shows beside Safe to connect. A clean 100 we only saw the *repo* for is **Trusted, not Certified**. Certification requires **all six** of:

1. We scanned the **published artifact**, not just the repo.
2. **Build provenance is verified** and cryptographically bound to the source (Sigstore / PEP-740).
3. **No drift** — the artifact matches its source; no install-time hooks.
4. **Zero critical/high** findings, and no known-malicious dependency.
5. The signed verdict **can be verified offline** and records its pinned snapshots.
6. **Complete scan** — the whole tree was read, not sampled or truncated.

The **Certified mark** shows only when all six pass **and** the answer is **Safe to connect** at a trust score of **81 or above**, the sandbox result is in, and there was enough code to inspect (8 or more files), and nothing an attacker could cheaply hide from the scan went unread (a failed fetch, an MCP tool list read only in part, a skill file not read, an agent instruction file over 500 KB, or an oversized file padded with filler; a large bundled file that was read at its head and tail keeps the mark). A tool that passes the six checks but reads Review (a deprecation, an advisory against this version, a high finding, a sandbox catch) shows "Certified checks pass" on its page with the reason, not the mark. The API carries both: `certified.eligible` (the six checks, signed) and `certified_mark` (what every surface displays). Gate on `certified_mark`.

Certification is **re-checked every scan and is revocable**: if provenance expires, drift appears, or a new critical lands, certification is revoked automatically. "Certified" means *currently, verifiably true* — not "was true once." It is not buyable, not self-attested, and not reachable by a repo-only scan no matter how clean.

See the [**Certified page**](/certified) for the live gate, the hard disqualifiers, and the tools that are Certified today.

## The 14 detection categories

Every finding falls into one of 14 detection categories. The first 13 come from reading the code; the last needs the behavioral sandbox to run the tool. The categories group findings for people. The score and the answer read each finding's own severity and raw category key, not the group. The canonical list, with the raw keys under each, is [`src/scanner/categories.py`](https://github.com/AgentAvow/AgentAvow/blob/main/src/scanner/categories.py).

1. **Secrets**: API keys, tokens, passwords or private keys written into the code or config.
2. **Code execution**: shell or eval execution of input, unsafe deserialization, and git configs that run commands on ordinary git operations.
3. **Obfuscation**: encoded, packed or bytecode-only code, and invisible or bidi Unicode that hides text from a human reviewer.
4. **Prompt injection**: instruction-override or hidden-directive text in tool descriptions, metadata, skill prose or tool results, aimed at the model that reads it.
5. **Remote code load (rug-pull)**: code, config or tool definitions fetched from a mutable remote source that can change after you approved the tool.
6. **Data exfiltration**: credentials or local data sent to an outbound endpoint.
7. **Toxic flow (lethal trifecta)**: private-data access, untrusted input and an outbound send combined in one tool, the prompt-injection-to-exfiltration chain.
8. **Network endpoints**: caller-supplied URLs fetched unchecked (SSRF), plain-HTTP or private-address endpoints, cross-site endpoints, and weak or missing auth schemes.
9. **Filesystem access**: unsandboxed reads and writes, path traversal, and recursive deletes.
10. **Dependencies**: dependencies with known vulnerabilities, published advisories against the package itself, and deprecated or yanked releases.
11. **Install hooks**: scripts that run on install or around a skill's invocation without being called (npm pre/postinstall, skill hook manifests).
12. **Tool definition**: risky input schemas, annotations that misstate what a tool does, and skill permission grants that differ from what the shipped code does.
13. **Artifact integrity**: a published package that differs from its source repo, and agent cards whose signature does not verify.
14. **Runtime robustness (sandbox only)**: a tool call that crashes the server or a read-only tool that fails on a read, seen only when the behavioral sandbox runs the tool.

## Coverage & offline verification

Every verdict carries a **coverage block** stating exactly what was measured: the surface, the scan depth (`repo-only` / `artifact` / `artifact+live`), the exact artifact digest, the provenance binding, and the dated snapshot of every external database consulted (OSV export, registry timestamp, Rekor index). The coverage block is inside the signed verdict, so anyone can **verify it offline** by checking the signature against our public keys (the JWKS), and see exactly which bytes and database dates the score was based on. See **Verify an attestation**.

## Supply-chain scoring

Dependencies are checked against a real vulnerability database (OSV) across the full resolved tree — not a regex list. Vulnerabilities apply a **bounded, saturating penalty** (a CVE-class hit is capped; it can't false-fail a healthy package on transitive noise), while a **known-malicious (MAL) package is disqualifying**. Dev-only dependencies are excluded — a consumer never installs them.

## Deprecated packages

A package can be clean and still a bad choice: its maintainer has retired it and no security fixes are coming. When the registry carries that signal, the scan reports it as a **medium maintenance finding** (dependency-health axis) that quotes the maintainer's message:

- **npm** — the resolved version is marked `deprecated`.
- **PyPI** — the release is **yanked** (with its reason, when given), or the project carries the `Development Status :: 7 - Inactive` classifier.

The finding lowers the score like any medium finding, and the answer reads **Review before you connect** ("the maintainer has deprecated this package"). It does not cap the score the way a critical does. The score page shows a deprecation banner, and the MCP server and Claude Code plugin lead with "deprecated by its maintainer" instead of "clean". GitHub repos already carry the equivalent signal when the repo is **archived**.

## The behavioral sandbox

Static analysis reads a tool. For packages, GitHub repos, skills and MCP servers published as packages we also **run** it: a fresh gVisor container installs it, starts an MCP server and calls each tool (up to 25) with synthetic arguments, and plants canary credentials in the environment variables it reads. The result (hosts contacted, files written, tool calls, findings) is signed as a separate **BehavioralObservation** with the same key as the score, and shown beside the score on the result page. The signed observation is also an input to the trust score by fixed rules: a leaked canary credential or critical behavioral finding caps the score at 45, a high finding costs 10 and caps it at 70, mediums cost 5, and a clean full exercise adds 3. The attestation records the evidence, so anyone can check how the number was reached. Details, and what a clean run does and does not prove, are in [Behavioral sandbox](./behavioral-sandbox.md#how-the-sandbox-moves-the-score).

## The surfaces we score

Point AgentAvow at anything your agent connects to — a repo, a package (npm, PyPI, crates), a model, a container, a live server, or a skill:

- **GitHub repo** (`github.com/owner/repo`) — the static scan of the source. Large monorepos are scored on a **shipped-code-first sample** (test/vendored files ranked last), disclosed as `sampled`.
- **npm package** (`npm:chalk`) — the **published artifact**: real bytes, drift vs source, install-hook detection, and its build provenance.
- **PyPI package** (`pypi:requests`) — the published sdist/wheel: real bytes, `setup.py` install-exec, drift, and provenance.
- **crates (Rust)** (`crates:serde`) — the published `.crate`, the real extracted tree through the same engine.
- **Hugging Face model** (`hf:org/model`) — the model card, configs, and any custom `modeling_*.py` — **plus a census of the weight format**: pickle-backed weights (`.bin`/`.pt`/`.ckpt`) execute arbitrary code on load, so they raise an `insecure_deserialization` finding (a safetensors copy lowers it).
- **Container image** (`docker:nginx`, `ghcr.io/org/img`) — the **image config** (runs-as-root, secrets baked into `ENV`/labels, exposed SSH, a stale base) **plus the image's layers**, pulled within a size and time budget and checked against their digests. The same static engine reads the image author's own files (app directories, entrypoint scripts, `/etc` config; the base OS and third-party package trees are skipped). The installed packages (Debian/Ubuntu `dpkg`, Alpine `apk`, Python and npm) are checked against OSV, and only CVEs with a released fix are reported, as dependency advisories; a critical one reads Review, like any other dependency the tool ships. A cosign signature or attestation on the image's digest counts as provenance. If an image is too large to read in full, the page says how many layers were read and why.
- **MCP server** (`mcp:https://…`) — the **live tool surface** it actually serves: schema risk, hidden instructions in tool descriptions, dangerous-capability taxonomy + the lethal trifecta, annotation truthfulness. When the server ships skills (the `io.modelcontextprotocol/skills` extension), we also read each skill's SKILL.md and files, check them against the server's own manifest digests, and grade them like an Agent Skill (below). A skill we couldn't read, or one with nothing to pin it to, reads Review.
- **A2A Agent Card** (`https://…/.well-known/agent-card.json`) — the card only, not the agent's code: interface URLs, auth schemes, skill text, and the card's own signature.
- **Agent Skill (OpenClaw)** (`owner/repo`) — the capability manifest: the `allowed-tools` **auto-exec grant**, always-loaded-description injection, lifecycle-hook escalation, credential-exfil in bundled scripts, and, when SKILL.md declares an `allowed-tools` grant, bundled scripts that make network calls or run processes the grant does not allow. A skill that declares no grant pre-approves nothing (your agent asks before each tool use), so that last check does not apply to it. Whatever the grant says, a bundled script that opens a reverse shell, downloads a program and runs it, or uploads a whole folder of your files is a high finding.

Every published surface is scanned on the **real artifact bytes** (`scan_depth = artifact`), and its signed score names the exact digest it was based on. Today **Certified** (verified provenance) is reachable for **npm & PyPI** packages (and GitHub repos that publish one) — the ecosystems that publish Sigstore / PEP-740 provenance we can cryptographically bind to source — and for a container whose image carries a cosign signature from a hosted CI build bound to its source repo. crates and Hugging Face are artifact-scored and can reach a top score, but can't be Certified yet — only because there's no provenance to verify, not because of any finding.

## Add it to your agent

Every score page has an **"Add to your agent"** button — the scored tool, ready to connect. **One click for Cursor, VS Code, or Goose** for any MCP server, whether it's a live endpoint or a package that runs one (`npx`/`uvx`) — plus copy commands for Claude Code, Gemini, and Codex. Other surfaces get the right install for what they are: `npm`/`pip`/`cargo add` for packages, `from_pretrained` / the hub CLI for models, `docker pull` for images, a clone for skills. The score travels with the install.

## Adoption, per surface

The second score is real and surface-specific — never a fabricated number. npm/PyPI use registry downloads + reverse-dependents; crates and Hugging Face use downloads (and HF likes); containers use Docker Hub pulls; repos, MCP servers, and skills use GitHub stars. A live MCP endpoint with no repo behind it shows **no adoption signal** rather than a guess. Adoption sorts the catalog ("widely relied upon") and is shown beside the trust score — it never moves it.
