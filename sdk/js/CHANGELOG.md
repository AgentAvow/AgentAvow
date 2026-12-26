# Changelog

## 0.6.1 (released 2026-12-26)

**If you gave `TrustClient` in 0.2.0 to 0.6.0 an address that holds a login or key, change that login or key.** Those versions sent what you gave `checkRepo`, `getAggregate`, `getContributions` and `verify` as it was, to the server you set (agentavow.com in the examples). The old package `agentgraph-trust` 0.1.0 did this too. 0.6.1 doesn't.

- **Each of these functions sends only the form it takes:** `checkRepo` a GitHub repo's owner and name, the others a DID such as `did:web:example.com`. An address, a query, a login or a known kind of key, such as `ghp_…`, is not sent.
- Instead the call fails with an `AgentGraphError` before a request is made. Its text starts with "Not sent:" and doesn't repeat what you gave. `statusCode` is `null`, as for a network error. Any other key given as an owner's or a repo's name can't be told from a name and is sent.
- `checkRepo` is for GitHub repos only. Something else in the place of the owner, such as `skill/<owner>`, is refused too.
- A call with a repo or a DID works as before. The gates and the command line are unchanged.
- The User-Agent / `clientInfo` version now reads 0.6.1.

## 0.6.0 (released 2026-12-25)

**If you gave the gate or the scan command in 0.2.1 to 0.5.0 a server, repo or package URL that holds a login or key, change that login or key.** Those versions could send the whole URL to agentavow.com and repeat it in their output. 0.6.0 doesn't.

The `headers` option was meant for requests to AgentAvow's API, and now only `Accept` is sent there. If you had put your server's `Authorization` into it, move it to `serverHeaders` (Vercel AI gate), which goes only to that server, and replace it.

**A gate can now stop calls that ran before.** That is why this is a minor version.

- **`onUnscanned` decides about a server at a private address** (`localhost`, `10.x`, `*.ts.net`, `*.nip.io` and the like, also when it is open to the internet). AgentAvow doesn't look those up, so such a server has no answer: with the default, `'block'`, its calls don't run. `onUnscanned: 'allow'` runs them with a warning. To allow one server only, or to check it as the package it runs, see "Servers at a private address" in the README. An AgentAvow you run yourself (`baseUrl`) can look them up.
- With the default settings one more case changes: an answer the gate doesn't know (such as `not_checked`) counts as no answer, whatever score stands beside it. Before, the score decided. `onApiError` now does, and its default blocks. (`onApiError: 'allow'` also lets every other server's calls run while AgentAvow is down.) The CLI treats such an answer, and a Safe without a score, as "couldn't run" (exit 2) when `--fail-on` is set.
- When several reasons apply to one call, the strictest decides. An `'allow'` lets only its own reason through: a call that is `review` or `do_not_connect` for another reason keeps that decision, and the reason that was let through is a warning.
- The commonest case is `onApiError: 'allow'` alone. It no longer lets a call through when the answer isn't signed and it also has no score, a low score or a critical finding. The same goes for an answer the gate doesn't know (such as `not_checked`) with a low score or a critical finding beside it.
- **What to set instead:** add `onUnscanned: 'allow'` to run calls with no score, and `onReview: 'warn'` to run calls with a low score. Nothing lifts a `do_not_connect`, which is what a critical finding gives.
- With `onApiError: 'allow'` or `onUnscanned: 'allow'`, a call that ran without a verified answer now has `decision: 'review'` (was `'safe'`). `allowed` is still true, so it still runs with a warning.
- `certified` is false when a changed definition makes the decision anything but `safe`.

Also in this version, cleaner input and output. No option or export was removed.

- **Addresses and names are cleaned before a lookup**, by one set of rules for the CLI and the gates (`src/endpoint.js`): an MCP server is looked up by scheme, host and path, a package or repo by a name its registry would take. An address that looks like it holds a key, a private one, and anything that isn't a name are not looked up. For a private address `onUnscanned` decides, for the others `onApiError` (both `'block'` by default). An AgentAvow you run yourself (`baseUrl`, `AGENTAVOW_API`) can still check servers in your own network. New exports `displayServer` and `publicEndpoint`.
- `gate`: a server URL with a query (`?tenant=1`), a login or a `#` part now gets that server's real answer. In 0.5.0 the default settings always blocked it, because the signed answer names the server without those parts.
- `gate`: reasons, warnings and `Decision.server` show an MCP server in that same form, and the signed attestation is checked against it. An AgentAvow you run yourself still gets all your `headers`.
- **Text quoted from a tool prints on one line of plain text**, in the CLI and in every gate's reason: the reason, a finding's name, a file path, a dependency's name, an API error and a tool's own name. Line breaks, terminal escape codes, invisible and right-to-left characters, Markdown links and bold marks go, and a long text is cut (400 characters, 160 for a name). Ordinary text prints as before.
- `gate`: a finding counts as a known-malicious dependency only when its name starts with "known-malicious". Before, a finding whose name held a path such as `tests/malicious_sample/` could block a tool.
- `gate`: the reasons and warnings say "check" and "answer", not "grade", with the same wording as the Python gates (`agentavow-gates`). When the API can't answer: "AgentAvow could not check {server}" (was "could not grade"). No result: "AgentAvow has not checked {server} yet" (was "has no grade for"). Allowed: "AgentAvow checked {server} (72/100, …)" (was "{server} graded 72/100"). Below the floor: "its trust score is below the floor of 51 (40/100, …)" (was "graded 40/100, below the floor of 51"). "the grade (…) carries" is now "the answer (…) carries", "the tools AgentAvow graded" / "since AgentAvow graded this server" now say "checked", "maps to no graded server" is now "maps to no server for AgentAvow to check", and the drift warning starts "the answer for {server} carries no signed tool digests". Identifiers (`Grade`, `verifyGrade`, `gradeUrl`, …) are unchanged. A script that matched the old text needs updating.
- The README uses the same words, and the package ships its MIT `LICENSE` file.
- The User-Agent / `clientInfo` version now reads 0.6.0.

## 0.5.0 (released 2026-12-11)

A minor version because the CLI's output and exit codes changed. The library exports are unchanged.

**What changes for existing CLI users:**

- **The output lines changed.** `scan` now prints the answer and its reason, then `Trust score`, `Adoption score`, `Top finding`, `Findings`, `Report` and `Signed` lines. The old `trust score: NN/100  (tier: …)`, `findings:`, `report:` and `signed:` lines are gone, and the trust tier is no longer printed. A script that parsed the old lines needs updating.
- **Exit 2 replaces exit 1 for "couldn't run"**: an HTTP error, a network error, bad arguments or a refused URL. Exit 1 now means only "the answer matches `--fail-on`".
- **Exit 3 (still checking) is used only when `--fail-on` is set** to `do_not_connect` or `review`. With the default `--fail-on none`, a check that is still running exits 0, as before. It also prints a "Still checking" note on stderr, where 0.4.x printed `trust score: undefined/100`.

**New:**

- `scan` checks a live MCP server by its URL (`scan https://mcp.example.com/mcp`, or `mcp:<https-url>`) and an agent skill (`scan skill:owner/repo[/path]`). It uses the same public routes as the hosted connector and the PyPI MCP server (`/public/scan/mcp`, `/public/scan/skill/...`). Only the public part of an MCP URL is sent. The login, query string, fragment and `;params` are dropped, and the stderr note names the parts that were dropped. A URL whose path or host looks like it holds a key is not sent at all (the rule of `public_endpoint` in `sdk/python-gates`). Neither is a URL with an empty host (`https:///…`, `https:/…`) or with spaces or control characters in it, because `new URL` would read part of the path as the host.
- A `https://github.com/owner/repo/<anything>` URL is read as the repo `owner/repo`. Nothing else in the URL is sent.
- An owner, repo or skill path part made only of dots (`.`, `..`) is refused.
- `--fail-on do_not_connect|review|none` (default `none`): exit 1 when the answer is that one or worse. The CLI fails on the worse of `decision` and `effective_decision`. A 202 that already carries an `effective_decision` (a skill collection's answer) prints that answer, and `--fail-on` acts on it.
- `--retry <n>`: while the first check is running, ask again up to `n` times, waiting the API's `retry_after` (at most 60 s).
- The adoption score comes from `/public/scan/adoption`. When the lookup fails, the `Adoption score` line says so and the check still finishes. An MCP endpoint with no public data says so too.
- Exit codes are documented in the README: 0 an answer below `--fail-on`, 1 the answer matches `--fail-on`, 2 couldn't run, 3 still checking (only with `--fail-on` set). `npx agentavow-trust` with no arguments still prints the usage and exits 0.
- The CLI sends `User-Agent: agentavow-trust-cli/<version> (js)`. Its logic moved to `src/cli.js` (tested in `test/cli.test.js`); `bin/cli.js` only runs it.
- The User-Agent / `clientInfo` version now reads 0.5.0.

## 0.4.7 (released)

- `gate` / `jws`: checks the optional post-quantum signature `jws_pq` (ML-DSA-87, FIPS 204, ADR 0009) that full scan reports carry alongside the Ed25519 `jws`. Ed25519 stays required; a `jws_pq` that is present must verify too, or the grade is `invalid`. New policy field `requirePq` (default `false`) also refuses a grade without a verified `jws_pq`. New hook `mlDsaVerify`; otherwise the check loads `@noble/post-quantum` (new optional peer dependency, `0.7.x`) when installed, and reads as `unsupported` (allowed unless `requirePq`) when not. A JWKS with no ML-DSA-87 key at all (an inline one saved before the key was published) makes `jws_pq` `unsupported`, not `invalid`. A `jws_pq` kid missing from the cached JWKS refetches it once. New exports `verifyPqJws`, `findPqJwk`, `hasPqKey`, `pqKidOf`, `loadMlDsaVerify`, `PQ_ALG`; new optional `Grade` fields `jwsPq` / `pqSignature`; `ResolvedPolicy.requirePq` is optional, so an existing `ResolvedPolicy` literal still compiles.
- The User-Agent / `clientInfo` version now reads 0.4.7.

## 0.4.6 (released 2026-12-05)

- `gate`: reads the API's new `effective_decision` / `effective_reason` (the worse of a GitHub repo's own answer and its skill collection's). Unsigned, so it only tightens: `do_not_connect` blocks with the reason naming the skill, `review` routes through `onReview`; it never loosens a signed `decision`. New optional `Grade` fields `effectiveDecision` / `effectiveReason` (a Grade built without them still works); an older API response without the fields behaves as before.
- The User-Agent / `clientInfo` version now reads 0.4.6.

## 0.4.5 (released 2026-12-04)

- Listing metadata only, no code change. The npm description says it is a CLI that checks whether a tool is safe to connect; `repository` and `bugs` now link the npm page to GitHub; keywords add security, scanner, MCP, agent-skill, Claude Code and Codex terms and drop `agentgraph`.
- The User-Agent / `clientInfo` version now reads 0.4.5.

## 0.4.4 (released 2026-11-19)

- `gate`: a published advisory against the installed version with a CVSS base score of 9.0 or more (or, with no numeric score, its own `critical` label) now answers `do_not_connect` when the response carries no signed `decision`, as the API does since 2026-11-18. Before, the gate read every such advisory as `review`. The reason names the advisory by its CVE id (else its own id), with the CVSS score and fixed release when listed: `critical known vulnerability CVE-… affects this version (CVSS 9.8; fixed in 2.0.1)`. Below 9.0 a numeric score outranks a `critical` label (`review`, unchanged). The advisories are read from `advisories` / `incident_history.advisories` (`affects_scanned_version: true`) and the MCP card's `advisories_affecting_version`. The hit only runs when the response carries no signed `decision` (a signed one stays the answer), and like an unsigned API `do_not_connect` it applies whatever `policy.blockOn` says, `blockOn: []` included. The advisories are unsigned, so they can tighten a verified grade that has no signed decision, never loosen it.
- New optional `Grade` field `advisories` (a Grade built by 0.4.3, without it, still works with `deriveDecision`); new exports `advisoryIsCritical`, `advisoryName`, `CRITICAL_CVSS`.
- The User-Agent / `clientInfo` version now reads 0.4.4.

## 0.4.3 (unreleased; prepared 2026-11-11)

- `gate`: the gate now reaches the same answer as the API on dependency advisories. It read the critical/high counts as `max(headline count, items with that severity)`, so the critical dependency advisories in `items` (counted in `critical_all`, never in the shipped `critical`) fired `blockOn: 'critical'`. `vercel/next.js` got Do not connect ("4 critical findings") while the API and MCP answered Safe to connect. The counts are now the shipped headline `critical` / `high` (never `*_all`). A response without headline counts falls back to the blocking items only (no `dependency` category, nothing `shipped: false`).
- `gate`: a shipped critical that the API's rule reads as Review (a hardcoded credential, or the tool's own published advisory) is now `review`, not `do_not_connect`, as on the API.
- `gate`: a `decision` inside the signed payload is the answer on the findings. Policy triggers (blocked tier, sandbox canary, known-malicious dependency, `high` when asked), the floor, staleness and drift still apply on top. An unsigned `decision` still only tightens. New `Grade` fields: `criticalReview`, `decisionSigned`.
- The User-Agent / `clientInfo` version now reads 0.4.3.

## 0.4.2 (unreleased; prepared 2026-11-07)

- `gate`: a served definition the gate cannot bind now fails closed. Before, a definition `canonicalize` refused (a number literal too large for a double, such as `1e400`, parses to `Infinity`) was allowed with the warning "drift not checked". Now it is a `drift` outcome, routed by `onDrift` (default `block`), and the deprecated `evaluate` blocks it the same way.
- `gate`: `toolDigest` now computes the issuer's `.noncanonical` fallback digest for a definition RFC 8785 cannot carry (a lone surrogate or a non-finite number), so a gate binds to such a tool when it is unchanged. When the gate cannot rebuild the issuer's bytes (a number written as `1.0` or `1e2`, an integer beyond 2^53), the digest does not match, and the gate reports drift, never a match. See `docs/standards/tool-manifest-digest-vectors-v1-noncanonical`.
- `gate`: new export `UNBOUND_DIGEST`, the issuer's content-free `.unhashable` digest. A tool signed with it is never treated as a match.
- `toolDigestInput` returns `null` for such definitions (there is no JCS preimage).
- The User-Agent / `clientInfo` version now reads 0.4.2. Before, it still said 0.4.0.

## 0.4.1 (unreleased; prepared 2026-10-11)

- `openai-agents`: `wrap()` now finds the URL of a real `@openai/agents` `MCPServerStreamableHttp` / `MCPServerSSE`, which keeps it on `server.underlying.params.url`. In 0.4.0 such a server was passed through with a "not gated" warning unless you gave it a coordinate. Found by a smoke test against the real SDK (0.20.0).
- `openai-agents`: `McpServerLike` no longer has an index signature, so the SDK's own server classes type-check when passed to `wrap()` / `connectAll()` under `strict`.

## 0.4.0 (published 2026-10-10)

- New `agentavow-trust/claude-agent-sdk`: `createClaudeAgentGate()` checks `mcpServers` before a Claude Agent SDK session (servers that fail are left out; drifted tools go into `disallowedTools`) and adds a `PreToolUse` hook that denies each `mcp__…` call that fails (`'ask'` for Review under `onReview: 'confirm'`), plus a `canUseTool` callback.
- New `agentavow-trust/openai-agents`: `createOpenAIAgentsGate()` wraps an OpenAI Agents SDK MCP server (`connect` refused on a failing answer, drifted tools dropped from `listTools`, `callTool` refused per call) and `connectAll()` connects the servers that pass.
- Both are optional peer dependencies; neither SDK is imported.

## 0.3.2 (unreleased; prepared 2026-10-09)

- CLI `scan` leads with the answer (Safe to connect / Review before you connect / Do not connect) and its reason, adds "· Certified" only from `certified_mark` beside Safe, and no longer prints a letter grade. Report links use `/check/pkg/...` for packages and `jwks_url` comes from the response.
- CLI: the unimplemented `verify` command is gone from the accepted commands; verify offline with the `./verify` export.
- `gate`: `certifiedOf()` reads `certified_mark` (never raw `certified.eligible`), and the mark is off whenever the answer isn't Safe.
- `vercel-ai`: the headline adds Certified only on Safe to connect.

## 0.3.1 (2026-10-08)

- See the README's 0.2.x → 0.3.1 table.
