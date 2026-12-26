# agentavow-trust

> **Formerly `agentgraph-trust`.** This package is now published as **`agentavow-trust`**.

JavaScript/TypeScript SDK for **AgentAvow**: a signed trust score (0 to 100)
that you can verify offline, and an adoption score for any tool, MCP server, package or
repo an AI agent connects to.

What is in the box:

- **`agentavow-trust/gate`**: the framework-agnostic gate. One policy object in,
  a `safe` / `review` / `do_not_connect` decision out, from AgentAvow's signed
  scan result (the EdDSA JWS is verified against the public JWKS, on WebCrypto,
  so it runs on Node 18+, Bun, Deno and Cloudflare Workers). Catches a tool whose
  definition changed after it was scanned.
- **`agentavow-trust/flue`**: the gate wired into the Flue agent framework
  (`@flue/runtime` 2.x): refuse a server at connect time, deny a drifted tool
  call at run time.
- **`agentavow-trust/vercel-ai`**: the same gate for the Vercel AI SDK (`wrapTools`).
- **`agentavow-trust/claude-agent-sdk`**: the gate for the Claude Agent SDK: check
  `mcpServers` before the session, and a `PreToolUse` hook that denies each
  `mcp__…` call that fails (0.4.0).
- **`agentavow-trust/openai-agents`**: the gate for the OpenAI Agents SDK: wrap an
  MCP server so `connect`, `listTools` and `callTool` are checked (0.4.0).
- **`agentavow-trust`** (root) and **`/verify`**: Trust Score v2 signed envelope
  verification, the JS peer of the Python `agentavow-sdk` verify module;
  both reproduce the server's JCS-canonical, Ed25519-over-SHA-256 check
  byte-for-byte (this part uses `node:crypto`).

One runtime dependency, [`canonicalize`](https://www.npmjs.com/package/canonicalize)
(RFC 8785 JCS, byte-matches Python's `rfc8785`). Node >= 18.

## Install

```bash
npm install agentavow-trust
```

## CLI: a signed answer from the terminal, no install

The package ships an `agentavow-trust` bin, so `npx` runs it without installing:

```bash
npx agentavow-trust scan modelcontextprotocol/servers     # GitHub repo
npx agentavow-trust scan npm:chalk                        # npm / pypi / crates / docker / hf
npx agentavow-trust scan https://mcp.deepwiki.com/mcp     # live MCP server (or mcp:<https-url>)
npx agentavow-trust scan skill:anthropics/skills/skills/pdf   # agent skill: skill:owner/repo[/path]
npx agentavow-trust badge you/your-repo                   # prints the README badge line
```

`scan` leads with the answer (Safe to connect, Review before you connect or Do not
connect) and its reason, then the trust score, the adoption score, the top finding
and the report link:

```
  modelcontextprotocol/servers
  Review before you connect: one high finding in its code: execSync / spawn (Node.js)
  Trust score     82/100
  Adoption score  55/100 (92.8K stars)
  Top finding     high: execSync / spawn (Node.js), scripts/sdk-watch.mjs:645
  Findings        0 critical, 1 high, 68 total
  Report          https://agentavow.com/check/modelcontextprotocol/servers
  Signed          yes, verify offline against https://agentgraph.co/.well-known/jwks.json
```

An MCP server URL is sent without its login (`user:pass@`), query string and
fragment, so a token there stays on your machine. A URL whose path or host looks
like it holds a key (a UUID, `sk-…`, `ghp_…`, a JWT, `token=…` and similar) is not
sent at all; remove the key and try again. Neither is a URL with no host
(`https:///…`), one at a private address (`*.nip.io`, `*.sslip.io` and `*.ts.net` count
as one), or something that isn't a name in the place of a package. A `https://github.com/owner/repo/…` URL is checked as the repo.
The gates below follow the same rules and block by default what isn't sent. For a private
address `onUnscanned` decides (see [below](#servers-at-a-private-address)), for the rest `onApiError`.

**If you gave the gate or the scan command in 0.2.1 to 0.5.0 a server, repo or package URL
that holds a login or key, change that login or key.** Those versions could send the whole URL
to agentavow.com and repeat it in their output. 0.6.0 doesn't.

**The same goes for an address you gave `TrustClient` in 0.2.0 to 0.6.0** (`checkRepo`,
`getAggregate`, `getContributions`, `verify`): it was sent as it was. 0.6.1 sends only a repo's
owner and name, or a DID.

**0.6.0 can also stop calls that ran before, with the default settings:** calls to a server at
a private address, such as `*.ts.net` (`onUnscanned` decides), and calls where AgentAvow's
answer is one the gate doesn't know, such as `not_checked`, whatever score stands beside it
(`onApiError` decides).

The first check of a tool can take about a minute. Until it lands, `scan` prints
"Still checking" on stderr. It exits 0 with the default `--fail-on none`, and 3
when `--fail-on` is set. `--retry <n>` asks again up to `n` times, waiting the
time the API suggests (at most 60 seconds) between tries.

### Fail a build on the answer

```bash
npx agentavow-trust scan owner/repo --fail-on do_not_connect   # exit 1 on Do not connect
npx agentavow-trust scan npm:some-pkg --fail-on review --retry 4   # exit 1 on Review or Do not connect
```

`--fail-on` takes `do_not_connect`, `review` (Review or worse) or `none` (the
default: the answer never changes the exit code).

### CLI exit codes

| Code | Meaning |
|------|---------|
| `0` | An answer came back and it is better than `--fail-on`. With the default `--fail-on none`, also any answer, and a check that is still running. |
| `1` | The answer matches `--fail-on` (that answer or worse). |
| `2` | The check could not run: bad arguments, a refused URL, or an API or network error. (0.4.x exited 1 here.) |
| `3` | Still checking, with `--fail-on` set: the first check of this tool has not finished. Try again in a minute, or pass `--retry`. |

Everything hits the free public API (`AGENTAVOW_API` overrides the base, default
`https://agentavow.com/api/v1`). `badge` prints the markdown for a live badge that
links to the full report (GitHub repos only).

## Trust Score v2: signed envelopes you verify yourself

Every v2 trust score is a signed envelope you can verify **without trusting our
server**: fetch it, then check the Ed25519 signature against our published JWKS
yourself.

```js
import { TrustClient } from 'agentavow-trust';

const client = new TrustClient('https://agentavow.com');
const did = 'did:web:agentgraph.co:agents:<id>';

// Signed envelope: score + per-source methodology breakdown + proof
const env = await client.getAggregate(did);
console.log(env.trust_score, env.contributions.map((c) => c.source));

// Verify it client-side (fetches JWKS, checks signature + freshness)
const result = await client.verify(did);
if (result.valid) {            // true iff signature valid AND fresh
  console.log('verified:', result.kid);
} else {
  console.log('NOT verified:', result.reason);
}

// Scan any GitHub repo -> trust score + findings + a verifiable envelope
const scan = await client.checkRepo('owner', 'repo');
if (scan.trust_envelope) {
  console.log(await client.verifyEnvelope(scan.trust_envelope));
}
```

> The signer identity (`did:web:agentgraph.co`) and the JWKS host intentionally
> keep the `agentgraph.co` name so existing attestations stay verifiable; the
> service and site are **AgentAvow** at `agentavow.com`.

### Standalone verification (no client)

`verifyEnvelope(envelope, jwks, { now })` only needs `canonicalize` plus
`node:crypto`, reproducing the server's JCS-canonical, Ed25519-over-SHA-256
check byte-for-byte.

```js
import { verifyEnvelope } from 'agentavow-trust';

const result = verifyEnvelope(envelope, jwks);
// => { valid, signatureValid, fresh, kid, reason }
```

It (1) strips the top-level `proof` key, (2) JCS-canonicalizes the rest,
(3) SHA-256s it, (4) reads `kid` from the detached JWS header, (5) finds the
matching `{ kty: 'OKP', crv: 'Ed25519', x }` key in the JWKS, (6) verifies the
Ed25519 signature over the digest, then (7) checks
`computed_at + freshness_ttl_seconds >= now`. `valid` is
`signatureValid && fresh`.

## The gate: `agentavow-trust/gate`

> New in 0.3.0.

```ts
import { createGate } from 'agentavow-trust/gate'

const gate = createGate({
  allowFloor: 51,          // trust score that is safe without review (81 = strict)
  onReview: 'block',       // what a review decision does: block | warn | confirm
  onDrift: 'block',        // a tool definition that changed since it was scanned
  onApiError: 'block',     // AgentAvow unreachable or the attestation did not verify
})

const d = await gate.check('https://mcp.deepwiki.com/mcp')   // or 'npm:chalk', 'owner/repo'
d.decision     // 'safe' | 'review' | 'do_not_connect'
d.allowed      // the bottom line after the policy switches
d.score        // 74 (the signed trust score)
d.certified    // the Certified mark, its own field (a reader can show "Safe to connect · Certified")
d.reason       // one sentence with the report link
d.attestation  // { jws, kid, verified: true, payload }

// Per tool call: an in-memory compare of the definition the agent was served
// against the per-tool digest signed into the attestation.
const c = await gate.checkToolCall({ server, toolName: 'ask_wiki_question', servedDefinition })
if (!c.allowed) throw new Error(c.reason)
```

How it decides. When more than one of these applies, the strictest decides: an `allow`
for one reason never lifts another.

1. AgentAvow could not answer, or the attestation did not verify: `onApiError`
   (default `block`, fail closed).
2. No answer for the target, or a server at a private address: `onUnscanned` (default `block`).
3. A `blockOn` trigger fired: `do_not_connect`. Defaults: a critical finding, a
   sandbox canary credential exfiltrated, a known-malicious dependency, the
   blocked tier (score 0 to 10). Add `'high'` to block on high findings too.
4. The score is under `allowFloor`, a high finding is on the result, or the
   analysis is older than `maxStaleMs` (default 30 days): `review`. `onReview`
   says what that means: `block`, `warn` (runs, `onWarn` is called), or `confirm`
   (your `confirm(decision)` hook decides, once per server and reason per cache
   period, per tool for drift; without a hook, `confirm` blocks).
5. Otherwise `safe`.

The Certified mark is never one of the three values and never changes them: it
rides along as `decision.certified` (from the API's `certified` field) so a
reader can show it next to the decision.

Then, for a tool call, the drift step: the served definition's digest
(`sha256` over JCS of `{profile, tool}`, profile `agentavow.mcp-tool-definition.v1`)
must equal the digest in the signed `tool_digests` map, or in your `pins` for
that server if you set any. A mismatch, or a tool the check never saw, follows
`onDrift` (`block` | `review` | `allow`).

The policy is one JSON-able object:

| Field | Default | Meaning |
|-------|---------|---------|
| `allowFloor` | `51` | Lowest score that is `safe` without review. `81` is strict. |
| `blockOn` | `['critical', 'sandbox_canary', 'malicious_dependency', 'blocked_tier']` | Hard stops, regardless of score. `'high'` is available. |
| `onReview` | `'block'` | `block` / `warn` / `confirm`. |
| `onDrift` | `'block'` | `block` / `review` / `allow` for a changed or unknown tool definition. |
| `onUnscanned` | `'block'` | `block` / `review` / `allow` when there is no answer (`allow` runs with a warning; the decision reads `review`). |
| `onApiError` | `'block'` | `block` (fail closed) / `allow` (run with a warning; the decision then reads `review`, never `safe`). `allow` lets every server's calls run while AgentAvow is down. Headless agents should keep the default. |
| `maxStaleMs` | 30 days | Older analysis is `review`. |
| `cacheTtlMs` | 1 hour | In-memory answer cache; a stale entry is served while one refresh runs. |
| `pins` | `{}` | `{ server: { toolName: 'sha256:…' } }`: expected digests you reviewed; they replace the signed map for that server. |
| `verifySignature` | `true` | Verify the JWS and decide on signed fields only. See below. |
| `requirePq` | `false` | Also require the post-quantum `jws_pq` (ML-DSA-87) to be present and verified. See below. |
| `unmapped` | `'allow'` | A tool that maps to no server (your own function). |
| `baseUrl`, `jwksUrl`, `timeoutMs`, `headers` | AgentAvow's public API and JWKS | Endpoints and transport. Of `headers` only `Accept` goes to agentavow.com; an AgentAvow you run yourself gets them all. |

#### Servers at a private address

AgentAvow doesn't look up private addresses: `localhost`, `10.x`, `192.168.x`, `*.corp`,
`*.ts.net` (Tailscale), `*.nip.io` and the like, also when the server is open to the
internet. Nothing is sent, and such a server has no answer. `onUnscanned` decides:

- `'block'` (the default): its calls don't run. The reason says "AgentAvow doesn't look up
  private addresses, so this server has no answer".
- `'allow'`: they run with a warning, and the decision reads `review`, never `safe`. That
  goes for every server without an answer.
- One server only: `onUnscanned: 'review'` with `onReview: 'confirm'` and a `confirm` hook
  that returns true for that `decision.server`. The hook is then asked about every `review`.

If the server runs a published package or a public repo, name that instead
(`toolToServer: { my_tool: 'npm:@scope/server' }`), and the gate checks it.

Hooks (not JSON): `fetch` (injected for tests and proxies), `confirm`,
`onWarn`, `jwks` (an inline JWKS for air-gapped verification), `mlDsaVerify`
(an ML-DSA-87 verify function for `jws_pq`, see below).

**Signatures.** Every scan response carries `jws`, `key_id` and `jwks_url`. With
`verifySignature: true` the gate verifies the EdDSA (Ed25519) JWS against the
JWKS at `https://agentgraph.co/.well-known/jwks.json` (the key is pinned by
`kid`; the JWKS is cached for an hour and refetched once on an unknown `kid`),
checks the subject is the coordinate you asked about and the attestation has not
expired, and then reads the score, tier, findings, tool digests and supply-chain
block from the signed payload. Fields that are not signed (the sandbox block,
a `decision` label) can only make the decision stricter, never looser. A
response whose signature does not verify is an API error (`onApiError`).
With `verifySignature: false` the unsigned JSON is trusted as served over https,
the same trust you place in the API itself; use it only where WebCrypto Ed25519
is unavailable.

**The post-quantum signature.** Full scan reports are also signed with ML-DSA-87
(FIPS 204), alongside Ed25519: `jws_pq`, a detached-payload JWS
(`<protected>..<signature>`) over the same payload as `jws`, with the `AKP` key
`agentgraph-security-mldsa87-v1` in the same JWKS. Ed25519 stays required. When
`jws_pq` is present it must verify too, or the answer is `invalid`. When it is
absent (older responses; a relay can also strip it) the gate decides on Ed25519
alone unless `requirePq: true`. Web Crypto has no ML-DSA yet, so the check uses
[`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum), an
optional peer dependency (`npm i @noble/post-quantum@0.7`). Without it, `jws_pq`
reads as `unsupported`: allowed by default, refused with `requirePq`. The same goes
for an inline `jwks` that holds no ML-DSA-87 key (one saved before the key was
published). A `jws_pq` kid the cached JWKS lacks refetches it once, as for Ed25519;
an inline `jwks` that has ML-DSA-87 keys but not that kid is `invalid`, so update a
pinned JWKS when the ML-DSA key rotates. In a
bundled app pass the function itself, since a runtime import may not resolve:

```js
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js'
const gate = createGate({ requirePq: true, mlDsaVerify: ml_dsa87.verify })
```

`grade.pqSignature` reports `verified`, `absent`, `unsupported` or `invalid`.

The hot path never scans. `check` reads the cache (the API's own result is
cached an hour server-side too), and `checkToolCall` is an in-memory digest
compare. `gate.observeTools(server, tools)` records a `tools/list` so later
`checkToolCall`s can omit `servedDefinition`; `gate.pin(server, tools)` records
the digests you reviewed.

Also exported: `deriveDecision` (the three-phrase rule, pure), `applyDrift`,
`resolvePolicy`, `GradeClient`, `verifyGrade`, `toolDigest` / `toolKey` /
`digestMap`, `parseCoordinate` / `subjectId`, `captureRpc` / `readRpc` (JSON-RPC
replies, plain or SSE-framed), `GateError`. `agentavow-trust/jws` exports the
bare `verifyJws(jws, jwks, { expectKid })`, `verifyPqJws(jwsPq, jws, jwks, { mlDsaVerify })`
and `JwksCache`.

## Flue: `agentavow-trust/flue`

For agents built on [Flue](https://flueframework.com) (`@flue/runtime` 2.x,
remote MCP servers). Two seams, both verified against the runtime source at
2.2.2:

```ts
// src/gate.ts
import { createFlueGate } from 'agentavow-trust/flue'

export const gate = createFlueGate({
  allowFloor: 51,
  onReview: 'block',
  onDrift: 'block',
  onApiError: 'block',
})
```

```ts
// src/app.ts (module scope, once)
import { instrument } from '@flue/runtime'
import { gate } from './gate.ts'

instrument(gate.instrumentation())     // every mcp__<server>__<tool> call is checked first
```

```ts
// src/agents/assistant.ts
'use agent'
import { useMcpConnection, useModel } from '@flue/runtime'
import { gate } from '../gate.ts'

export function Assistant() {
  useModel('anthropic/claude-sonnet-4-6')
  useMcpConnection(gate.connection({
    name: 'deepwiki',
    url: 'https://mcp.deepwiki.com/mcp',
    optional: true,       // do_not_connect mounts zero tools and tells the model why
  }))
  return 'Answer questions about public repositories.'
}
```

**Seam (a), `gate.connection(def)`:** returns the same definition with its
`fetch` wrapped (a field Flue's definition validator accepts, so it works with
`useMcpConnection` and `defineMcpConnection` unchanged). Flue hands that `fetch`
to the MCP transport, which POSTs every JSON-RPC message through it. On
`initialize` the wrapper fetches the server's answer and, on `do_not_connect`,
throws: the connect fails, and with `optional: true` Flue mounts no tools from
that server and announces the reason to the model as a `resources` signal.
Without `optional`, the submission fails with that reason. On `tools/list` the
wrapper reads the reply (plain JSON or SSE-framed), records each served
definition, checks it against the signed or pinned digest, and refuses the
connection when a tool drifted or is unknown under `onDrift: 'block'`. The
transport receives the same bytes. With `tools: [...]` on the definition, only
the mounted tools are judged.

**Seam (b), `gate.instrumentation()`:** a `FlueInstrumentation` for
`instrument(...)`. Its interceptor runs around every tool execution; for an
`mcp__<server>__<tool>` call it runs `checkToolCall` (an in-memory compare
against what `tools/list` served) and, when the call is not allowed, throws
instead of calling `next()`. Flue turns a tool's rejection into an error tool
outcome the model sees, and the conversation continues. This is the seam that
catches a server that redefines a tool after it connected: pin the digests you
reviewed with `gate.pin(server, tools)` or a `pins` policy entry and the next
call to a changed tool is denied.

Notes:

- Nothing runs at module scope; the answer is fetched inside the connect, which
  Flue performs in request context, so the Cloudflare Workers target works
  (the gate needs only `fetch` and WebCrypto).
- `onReview: 'confirm'` needs your `confirm` hook; Flue has no built-in approval
  pause, so without one `confirm` blocks.
- A server you proxy or check under a package coordinate: `coordinates: { deepwiki: 'npm:@scope/server' }`.
- An `mcp__` tool from a connection you did not wrap with `gate.connection` is
  not gated (`unmapped: 'block'` to refuse it).
- Legacy `transport: 'sse'`: replies arrive on the GET stream, so the connect
  cannot be refused on drift; the listing is still recorded and the per-call
  check applies.
- `gate.lookup('mcp__deepwiki__ask_wiki_question')` gives the server and
  original tool name behind an adapted name.

## Claude Agent SDK: `agentavow-trust/claude-agent-sdk`

```ts
import { query } from '@anthropic-ai/claude-agent-sdk'
import { createClaudeAgentGate } from 'agentavow-trust/claude-agent-sdk'

const gate = createClaudeAgentGate({ onReview: 'confirm' })
const { servers, disallowedTools, refused } = await gate.mcpServers({
  deepwiki: { type: 'http', url: 'https://mcp.deepwiki.com/mcp' },
})
for await (const m of query({ prompt, options: { mcpServers: servers, disallowedTools, hooks: gate.hooks() } })) { /* … */ }
```

- `mcpServers(config)` checks each server (its https URL, or `coordinates: { name: 'npm:…' }`) and returns only the ones that pass. For an https server it also reads the server's `tools/list` and puts any tool whose definition drifted from the signed digest into `disallowedTools` (`mcp__<server>__<tool>`).
- `hooks()` is a `PreToolUse` hook on `mcp__.*`. A call that fails returns `permissionDecision: 'deny'` with the reason (the model gets it as the tool result); it holds in every permission mode, including `bypassPermissions`. Review under `onReview: 'confirm'` with no `confirm` hook returns `'ask'`, the SDK's own approval flow.
- `canUseTool` gives the same decision in the `canUseTool` shape, for code that already routes approvals through it (auto-approved tools never reach it, so prefer the hook).
- Non-`mcp__` tools (Bash, Edit, your own tools) are not gated; an `mcp__` tool from a server the gate wasn't given follows `unmapped`.

## OpenAI Agents SDK: `agentavow-trust/openai-agents`

```ts
import { Agent, MCPServerStreamableHttp } from '@openai/agents'
import { createOpenAIAgentsGate } from 'agentavow-trust/openai-agents'

const gate = createOpenAIAgentsGate({ onReview: 'block' })
const { servers, refused } = await gate.connectAll([
  new MCPServerStreamableHttp({ name: 'deepwiki', url: 'https://mcp.deepwiki.com/mcp' }),
])
const agent = new Agent({ name: 'Assistant', mcpServers: servers })
```

- `wrap(server, coordinate?)` returns the same server with `connect`, `listTools` and `callTool` wrapped. `connect()` throws a `GateError` when the answer fails; `listTools()` drops a tool whose definition drifted; `callTool()` throws a `GateError` for a call that fails, which the SDK's `errorFunction` turns into model-visible text.
- `connectAll(servers)` connects the servers that pass and returns the rest as `refused`.
- A stdio server needs a coordinate: `gate.wrap(server, 'npm:@scope/server')` or `coordinates: { name: '…' }`.
- `onReview: 'confirm'` needs your `confirm` hook (MCP server tools have no SDK approval pause).

## Vercel AI SDK tool gate: `agentavow-trust/vercel-ai`

> Shipped in 0.2.2. From **0.3.1** it is a thin adapter over `agentavow-trust/gate`,
> the same core as the Flue adapter: one policy object, the three-phrase
> decision, signature verification on by default, and drift blocked by default.

`wrapTools(tools, policy)` returns the same AI SDK `ToolSet` with each tool's
`execute` wrapped. Before a tool runs, the gate reads the serving MCP server's
signed result from AgentAvow's free API (cached), verifies the EdDSA
attestation against AgentAvow's JWKS, and runs `checkToolCall`: the decision
(`safe` / `review` / `do_not_connect`, see "How it decides" above) plus the
drift check of the definition this agent was handed against the per-tool digest
signed into the attestation. A server that quietly changes a tool's definition
after it was scanned is blocked.

```ts
import { createMCPClient } from '@ai-sdk/mcp';
import { generateText } from 'ai';
import { wrapTools } from 'agentavow-trust/vercel-ai';

const SERVER = 'https://mcp.deepwiki.com/mcp';
const mcp = await createMCPClient({ transport: { type: 'http', url: SERVER } });
const listing = await mcp.listTools();
const tools = wrapTools(mcp.toolsFromDefinitions(listing), {
  server: SERVER,          // one server for the whole set
  servedTools: listing,    // the exact tools/list, for the drift check (optional; see below)
  allowFloor: 51,          // trust score that is safe without review (81 is strict)
  onReview: 'confirm',     // block | warn | confirm (the AI SDK's needsApproval)
  onDrift: 'block',        // a definition that changed since it was scanned
});

await generateText({ model, tools, prompt: '...' });
```

What a call does:

- **Safe to connect** (or `allowed` after the policy switches): the tool runs.
- **Do not connect**: the tool is not run. Its result is `{ error, agentavow }`:
  `error` is one line for the model that leads with the phrase
  (`"Do not connect — 'send_email' was not run. AgentAvow: the definition of …"`,
  with `· Certified` after the phrase when the tool carries the mark), and
  `agentavow` is the `Decision` (`decision`, `allowed`, `outcome`, `score`,
  `tier`, `certified`, `reportUrl`, `servedDigest`, `signedDigest`, `attestation`)
  without the raw answer and attestation payload. Nothing throws unless you set
  `onBlock: 'throw'` (a `GateError` whose `decision` is the same object).
- **Review before you connect**: per `onReview`. `block` (default) as above;
  `warn` runs and calls `onWarn`; `confirm` sets the tool's `needsApproval`, so
  `generateText`, `streamText` and `ToolLoopAgent` pause for the user and an
  approved call runs. `do_not_connect` is never put to the user. If you pass a
  `confirm(decision)` hook, the hook decides instead of `needsApproval`.

The served definition for the drift check comes from, in order: `servedTools`
(the `tools/list` you built the tools from; exact), then the wrapped tool itself
(its description and JSON input schema are what the model is shown;
`@ai-sdk/mcp` normalises a definition when it builds a tool, and the gate tries
the few definitions that normalise to what the tool carries), then the server's
own `tools/list` (`fetchServed`, default on), used only when it shows the model
the same thing the wrapped tool does. A server that serves the gate one
definition and the agent another is drift. If a tool declares an `outputSchema`
or other fields the AI SDK drops and the server cannot be fetched, pass
`servedTools`, or the call is reported as drift (fail closed).

| Option | Default | Meaning |
|--------|---------|---------|
| `server` / `toolToServer` / `resolveServer` | — | Map a tool to its server coordinate (`https://…` MCP URL, `owner/repo`, `npm:name`, …). An unmapped tool is not gated (`unmapped: 'block'` to refuse it). |
| every `createGate` policy field | see the gate table | `allowFloor` (51), `blockOn`, `onReview`, `onDrift`, `onUnscanned`, `onApiError`, `maxStaleMs`, `pins`, `verifySignature` (true), `cacheTtlMs`, `baseUrl`, `jwksUrl`, … |
| `servedTools` | — | A `tools/list` (array or `listTools()` result) for every server, a map keyed by coordinate, or `(server) => listing`. |
| `fetchServed` | `true` | Fetch the server's `tools/list` when the wrapped tool alone cannot decide the drift check. |
| `serverHeaders` | — | Per-server headers for that fetch. |
| `onBlock` | `'output'` | `output` returns `{ error, agentavow }`; `throw` throws `GateError`. |
| hooks | — | `onWarn`, `confirm`, `fetch`, `jwks`. |

`createVercelGate(policy)` gives the gate itself (`decide(toolName, tool?)`,
`wrap(tools)`, plus everything on `createGate`'s gate). Also exported:
`blockedOutput`, `gateMessage`, `headline`, `toolDigest` / `toolKey`,
`parseCoordinate`, `GateError`.

### Upgrading from 0.2.x

0.2.x options still work as deprecated aliases (a 0.3.1 name wins when both are given).
0.3.0 shipped `wrapTools` still on the 0.2.x evaluator; upgrade to 0.3.1 for the behaviour below:

| 0.2.x | 0.3.1 |
|-------|-------|
| `minScore: n` | `allowFloor: n` |
| `onFail: 'block'` | `onReview: 'block'` |
| `onFail: 'warn'` | `onReview: 'warn'` |
| `onFail: 'confirm'` | `onReview: 'confirm'` (sets `needsApproval`) |
| `onFail: 'throw'` | `onReview: 'block'` + `onBlock: 'throw'` |
| `failClosed: true` / `false` | `onApiError: 'block'` / `'allow'` |
| `blockOn: ['critical', 'high', 'medium']` | same; `'medium'` / `'low'` still block, the rest are gate triggers |

What changes for a 0.2.x caller:

- **The default floor is 51, not 81.** A tool with a trust score of 51 to 80 now runs. Pass
  `allowFloor: 81` (or keep `minScore: 81`) for the old floor.
- **A high finding is review, not a block,** unless `blockOn` includes `'high'`
  (the 0.2.x default `blockOn` did; passing it explicitly keeps that).
- **`onFail` / `onReview` only soften review.** A do-not-connect result (a
  critical finding, a known-malicious dependency, the blocked tier, drift under
  `onDrift: 'block'`) is blocked whatever `onReview` says. Use `onDrift` to soften drift.
- **The signature is verified by default.** A response whose attestation does
  not verify is an API error (`onApiError`, default block).
  `verifySignature: false` restores the 0.2.x behaviour.
- **The blocked output's `agentavow` is the full `Decision`**: the 0.2.x keys
  (`outcome`, `server`, `score`, `tier`, `reportUrl`, `servedDigest`,
  `signedDigest`) are still there, plus `decision`, `allowed`, `certified`.
  Messages lead with the phrase instead of "AgentAvow blocked …".
- **`onFail: 'throw'` throws `GateError`** (`err.decision` is a `Decision`), not `ToolGateError`.
- **`TrustGate`** is deprecated (use `createVercelGate`); its `check` / `decide`
  return a `Decision` (`allowed`) instead of a `GateDecision` (`allow`).
  `evaluate`, `GateDecision` and `ToolGateError` are still exported, deprecated.

## API

### `new TrustClient(baseUrl, { apiKey?, token?, timeout? })`

| Method | Description |
|--------|-------------|
| `getAggregate(did)` | Signed v2 envelope for a subject DID |
| `getContributions(did)` | Just the methodology breakdown |
| `checkRepo(owner, repo)` | Scan a GitHub repo -> trust score + findings + envelope |
| `getJwks()` | Issuer JWKS from `<baseUrl>/.well-known/jwks.json` |
| `verifyEnvelope(env, { now? })` | Fetch JWKS + verify an envelope client-side |
| `verify(did, { now? })` | `getAggregate` + `verifyEnvelope` in one call |

API base is `<baseUrl>/api/v1`; the JWKS is served outside that prefix.

A `did` or a repo is sent only when it has that form. Anything else, such as an address or
a known kind of key (`ghp_…`), throws an `AgentGraphError` that starts with "Not sent:",
before a request is made. Any other key given as an owner's or a repo's name can't be told
from a name and is sent.

### `verifyEnvelope(envelope, jwks, { now? })`

Returns `{ valid, signatureValid, fresh, kid, reason }`. `reason` is one of:
`ok`, `missing or unsupported proof`, `malformed jws`,
`no matching key in JWKS`, `signature invalid`, `envelope expired (stale)`.

Also exported: `envelopeDigest(envelope)` (raw 32-byte SHA-256 of the
JCS-canonical, proof-stripped envelope), `isFresh(envelope, { now? })`,
`PROOF_TYPE`.

## Verification / tests

```bash
npm install
npm run build     # tsc -> dist/ (the gate, flue, jws, vercel-ai, claude-agent-sdk and openai-agents entry points)
npm test          # builds first (pretest), then node --test against dist/
```

The gate tests use no network: the API, the JWKS and the MCP server are a fake
`fetch`, and signatures come from an Ed25519 key generated per run. To also run
the Flue adapter against a real `@flue/runtime` install, point
`FLUE_RUNTIME_DIR` at a directory whose `node_modules` holds it
(`FLUE_RUNTIME_DIR=/tmp/flue-install npm test`).

The v2 envelope test validates against **production**: it fetches the real JWKS and a
real signed aggregate from the `agentgraph.co` signing host and asserts the JS
verifier accepts it (`valid === true`, `kid === 'trust-v2-2026'`). A passing
live check proves byte-compatible JCS canonicalization + Ed25519 with the
Python/server side. If prod is unreachable it falls back to a pinned fixture
captured from prod.

## Spec

[`docs/standards/trust-score-envelope-v2.0.md`](../../docs/standards/trust-score-envelope-v2.0.md)
(§6 verification). MIT licensed.
