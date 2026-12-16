# Gate on the answer

A score you don't act on is trivia. AgentAvow is built so a **machine** can read the answer and decide — block a risky tool, throttle an unproven one, or wave a Certified one through — in CI and at your agent's runtime. Every path below reads the same signed result anyone can verify offline.

## The answer to gate on

Every result leads with one of three answers, in `decision`, with the reason in `decision_reason`:

| `decision` | Phrase | What a gate does |
|---|---|---|
| `safe` | Safe to connect | allow |
| `review` | Review before you connect | require approval, or allow with limits |
| `do_not_connect` | Do not connect | deny |

**Do not connect** means a critical finding other than a hardcoded credential (that alone reads Review), a planted credential leaving the sandbox, a critical sandbox finding, a known-malicious package or dependency, or a published advisory on this version with a CVSS score of 9.0 or more. **Review before you connect** means a hardcoded credential, a high finding (code or sandbox), any other published advisory on this version, a deprecated package, a score under 51, a scan that couldn't read what it exists to read, a critical known vulnerability in a dependency it ships, or too little code to check (fewer than 8 files). Adoption is never an input. `decision_final: false` means the sandbox is still running and the answer may still move to Review.

**A repo that holds agent skills** has two answers: its own code's, and its skills' (the worst skill's). Its page, badge and card lead with the worse of the two, and the API says so in `effective_decision` / `effective_reason` (the reason then names the skill). Gate on `effective_decision`, falling back to `decision` when it is absent: `decision` stays the repo's own signed answer, and `effective_decision` is unsigned and only ever stricter. The scan response and `verdict.json` both carry it. The full rule is in [How scoring works](./how-grading-works.md#the-answer-three-phrases). Certified rides beside the answer, never instead of it: read `certified_mark`, which is true only beside Safe to connect (a final sandbox result, a score of 81 or more, enough code inspected). `certified.eligible` alone can sit beside Review, so don't gate on it.

## What the score tells a machine to do

Under the answer, each result carries the **trust tier** (`trust_tier`) and a **recommended execution posture** (`recommended_limits`) — the detail a gateway uses to throttle what it admits:

- **96–100 · Verified** (`verified`) — connect normally; no limits.
- **81–95 · Trusted** (`trusted`) — auto-approve within budget: 60 requests/min, 8192 tokens/call, no confirmation.
- **51–80 · Standard** (`standard`) — standard rate + token limits: 30 requests/min, 4096 tokens/call, no confirmation.
- **31–50 · Minimal** (`minimal`) — rate-limit and cap the token budget (15 requests/min, 2048 tokens/call); prompt before high-impact tool calls.
- **11–30 · Restricted** (`restricted`) — human-in-the-loop; no autonomous execution (5 requests/min, 1024 tokens/call, confirm every call).
- **0–10 · Blocked** (`blocked`) — execution denied.

**Do not connect** is the hard stop (a known-malicious dependency lands there whatever the score). The tiers are a **dial**, not a gate — degrade capability instead of failing closed, so an unproven-but-fine tool still runs, just carefully.

## Gate your CI (GitHub Action)

Fail a pull request on the answer, and post it as a sticky PR comment that leads with the phrase and its reason:

```yaml
- uses: AgentAvow/AgentAvow/github-action@main
  with:
    fail_on: do_not_connect    # default; or "review" (Review or worse), or "none"
    comment_on_pr: true        # sticky PR comment: answer, reason, score, findings
    fail_on_behavioral: false  # optional: also fail on a high/critical sandbox finding
```

The action scans on AgentAvow's free API and fails the job on **Do not connect** by default, so a supply-chain regression blocks the merge instead of shipping. `fail_on: review` holds the stricter line.

The legacy score floor still works when you set it: `min_score` with `fail_on_findings: true` fails below that number. `min_score` no longer defaults to 60; `fail_on_findings: true` on its own checks against **51**, the score under which the answer reads Review.

```yaml
- uses: AgentAvow/AgentAvow/github-action@main
  with:
    min_score: 81              # legacy: hold the Trusted floor
    fail_on_findings: true
```

For private code, the [local scan](./run-locally.md) gates the same way inside your runner, and nothing leaves it: `agentavow scan . --fail-on do_not_connect` (or `--fail-on review`) exits non-zero on that answer or worse; `--fail-on critical|high|medium` still gates on finding severity.

## Gate your agent at runtime (SDK + bridges)

Check a tool's answer **before** your agent connects it. The client SDKs — `agentavow-trust` (npm) and the Python client (`agentavow-sdk` on PyPI) — read a repo's result over the same free API, so you can enforce it in code. The client takes the API origin; `checkRepo` returns the same JSON as the public scan endpoint:

```js
import { TrustClient } from 'agentavow-trust'
const client = new TrustClient('https://agentavow.com')
const r = await client.checkRepo('owner', 'repo')
// A repo's skills can make its answer worse: read the effective answer first.
const answer = r.effective_decision ?? r.decision
const why = r.effective_reason ?? r.decision_reason
if (answer === 'do_not_connect') throw new Error(`Do not connect: ${why}`)
if (answer === 'review') await confirmWithUser(`Review before you connect: ${why}`)
// then apply the recommended posture for r.trust_tier (rate limit / token cap / confirmation)
```

For a package or a live MCP server, call the scan endpoints under **Gate anything** below; the response shape is the same.

Framework bridges ship in `sdk/bridges/` (LangChain, CrewAI, AutoGen, Pydantic AI) so the pre-flight check drops into an existing agent, and the **trust gateway** (`POST /api/v1/gateway/check`) enforces a policy server-side when you'd rather not embed the logic: it denies a Do not connect tool whatever its tier, takes the same `fail_on` (`do_not_connect` by default, or `review`), and keeps `min_tier` as an extra floor.

### Python gates: install

The Python gates for LangChain, Google ADK, the Claude Agent SDK, the OpenAI Agents SDK and the LiteLLM proxy are one MIT-licensed package, `agentavow-gates`, with an extra per framework:

```bash
pip install "agentavow-gates[langchain]"   # or [google-adk], [claude-agent-sdk], [openai-agents], [litellm]
```

Or install from a checkout of the repository: `pip install ./sdk/python-gates` (add the extra the same way, `"./sdk/python-gates[langchain]"`).

It needs only `httpx` on top of your framework and talks to the free public API. An MCP endpoint is cut to scheme, host and path before it is sent, so a key in the query string is never sent to AgentAvow. When AgentAvow can't answer, the gates refuse the call by default (`fail_closed=False` lets it run with a warning).

### LangChain

A one-line middleware gates **every tool call** in a LangChain 1.x agent. Before a tool runs it fetches the server's signed result, allows the call when the answer is Safe to connect (and the score clears the floor, 51 by default, with no critical/high finding), and checks the definition the agent was served against the per-tool digest in the attestation — so a tool that was redefined after it was graded is stopped, not run. A block comes back to the model as a tool message that says why, leading with the tool's answer and its reason ("Do not connect (one critical finding: …) · 40/100, tier minimal"); nothing raises. The result also carries `decision`.

```python
from langchain.agents import create_agent
from agentavow_gates.langchain import AgentAvowGate          # pip install "agentavow-gates[langchain]"

gate = AgentAvowGate(
    servers={"deepwiki": "https://mcp.deepwiki.com/mcp"},    # or tool_to_server={tool: server}
    fail_on="review",                                         # default: stop Review and Do not connect;
                                                              # "do_not_connect" lets Review through
    on_fail="block",                                          # or "confirm" | "warn" | "raise"
)
agent = create_agent(model, tools=mcp_tools, middleware=[gate])
```

The mapping is yours to give — a LangChain tool doesn't carry its server's URL — by tool name (`tool_to_server`), by server name (`servers`, matched to `MCPAdapter`'s server name or a `<server>_` tool-name prefix), or a `resolve_server` callable. Tools that map to no server (your own functions) are not gated. `min_score=81` holds the stricter Trusted floor. `on_fail="confirm"` pauses the graph with a LangGraph interrupt until you resume with `"approve"`; `fail_closed=False` lets a call through, with a warning, when AgentAvow itself can't answer.

### Google ADK

The same gate is a `before_tool_callback`. For an `McpToolset` over HTTP it needs no mapping at all: the server URL comes off the tool's connection, and the drift check runs against the exact definition ADK was served — the raw `tools/list` entry the tool wraps. A block returns `{"error": …}` as the tool's result, so the model is told why and nothing raises.

```python
from google.adk.agents import LlmAgent
from google.adk.tools.mcp_tool import McpToolset, StreamableHTTPConnectionParams
from agentavow_gates.google_adk import AgentAvowToolGate     # pip install "agentavow-gates[google-adk]"

agent = LlmAgent(
    name="assistant", model="gemini-2.5-flash",
    tools=[McpToolset(connection_params=StreamableHTTPConnectionParams(url=SERVER_URL))],
    before_tool_callback=AgentAvowToolGate(fail_on="review", on_fail="block"),
)
```

A stdio server has no URL — give it a coordinate with `tool_to_server={"tool": "npm:@scope/server"}` and it's graded as a package (score and findings; nothing was served over the wire, so no drift check). `on_fail="confirm"` uses ADK's own tool-confirmation flow: the first call asks, the call runs once the user confirms.

### Vercel AI SDK

`wrapTools` from `agentavow-trust/vercel-ai` runs the same gate as the Flue adapter below: one policy object, the three answers, the attestation verified against AgentAvow's public JWKS by default, and a tool whose definition changed since it was scanned blocked by default. It wraps each tool's `execute`, because the SDK's `onToolExecutionStart` callback can watch a call but can't stop it. A tool that is not allowed returns `{ error, agentavow }` as its output: `error` leads with the answer ("Do not connect — 'send_email' was not run. …", with "· Certified" beside the answer when the tool carries the mark) and `agentavow` is the decision. `onReview: 'confirm'` sets `needsApproval`, so `generateText`, `streamText` and `ToolLoopAgent` pause for the user on a Review before you connect answer through the SDK's own approval flow. Do not connect is never put to the user.

```ts
import { createMCPClient } from '@ai-sdk/mcp'
import { generateText } from 'ai'
import { wrapTools } from 'agentavow-trust/vercel-ai'

const mcp = await createMCPClient({ transport: { type: 'http', url: SERVER_URL } })
const listing = await mcp.listTools()
const tools = wrapTools(mcp.toolsFromDefinitions(listing), {
  server: SERVER_URL,     // every tool in this set came from one server
  servedTools: listing,   // the exact definitions, for the drift check
  allowFloor: 51,         // trust score that is safe without review (81 is strict)
  onReview: 'confirm',    // or 'block' | 'warn'
  onDrift: 'block',       // a tool whose definition changed since it was scanned
})
const { text } = await generateText({ model, tools, prompt })
```

Tools from `createMCPClient().tools()` don't carry their server's URL, so name it once per set (`server`), per tool (`toolToServer`), or with `resolveServer`. Your own function tools map to no server and run ungated. The drift check compares the definition this agent was handed (the `tools/list` you pass as `servedTools`, else the wrapped tool itself, else the server's own listing when it shows the model the same thing) with the per-tool digest in the attestation, so a server that shows the check one definition and the agent another is caught. `onApiError: 'allow'` lets a call through, with a warning, when AgentAvow itself can't answer. Code written for 0.2.x keeps working: `minScore`, `onFail` and `failClosed` are accepted as `allowFloor`, `onReview` and `onApiError`; the default floor is now 51, so pass `allowFloor: 81` to keep the old one.

### Flue

For an agent built on [Flue](https://flueframework.com) (`@flue/runtime` 2.x, remote MCP servers), `agentavow-trust/flue` puts the same check at the two points Flue gives you. One policy object decides `safe`, `review` or `do_not_connect` from the server's signed result; the Certified mark travels next to the decision as its own field.

```ts
// src/app.ts (module scope, once)
import { instrument } from '@flue/runtime'
import { createFlueGate } from 'agentavow-trust/flue'

export const gate = createFlueGate({
  allowFloor: 51,        // trust score that is safe without review (81 is strict)
  onReview: 'block',     // or 'warn' | 'confirm'
  onDrift: 'block',      // a tool whose definition changed since it was scanned
  onApiError: 'block',   // fail closed when AgentAvow cannot answer
})
instrument(gate.instrumentation())
```

```ts
// src/agents/assistant.ts
'use agent'
import { useMcpConnection, useModel } from '@flue/runtime'
import { gate } from '../app.ts'

export function Assistant() {
  useModel('anthropic/claude-sonnet-4-6')
  useMcpConnection(gate.connection({ name: 'deepwiki', url: 'https://mcp.deepwiki.com/mcp', optional: true }))
  return 'Answer questions about public repositories.'
}
```

`gate.connection(def)` returns the same connection definition with its `fetch` wrapped. Flue hands that `fetch` to the MCP transport, so the gate sees the `initialize` and `tools/list` exchange: it fetches the server's signed result before the first message, refuses the connection on `do_not_connect` (with `optional: true` Flue mounts no tools from that server and tells the model why; without it the run fails with the reason), and when the listing arrives it checks each served definition against the per-tool digest in the attestation. A definition that changed since the server was graded refuses the connection too.

`gate.instrumentation()` plugs into Flue's `instrument()` so every `mcp__<server>__<tool>` call runs the in-memory check first. A call that is not allowed is denied before it runs; the model gets the reason as the tool's error and the conversation continues. Pin the definitions you reviewed (`gate.pin(server, tools)` or a `pins` entry in the policy) and a server that redefines a tool after it connected is caught on the next call.

The gate verifies the EdDSA attestation against AgentAvow's public JWKS and decides on the signed fields; it needs only `fetch` and WebCrypto, so it runs on Flue's Node and Cloudflare Workers targets. `onReview: 'confirm'` takes a `confirm` hook of yours, since Flue has no built-in approval pause. The same core, `agentavow-trust/gate`, works without Flue: `createGate(policy).check(target)` and `checkToolCall({ server, toolName, servedDefinition })`.

### Claude Agent SDK

For an agent built on the [Claude Agent SDK](https://code.claude.com/docs/en/agent-sdk/overview), `agentavow-trust/claude-agent-sdk` (TypeScript) and `agentavow_gates.claude_agent_sdk` (Python) put the check at two points: before the session starts, and before every MCP tool call.

```ts
import { query } from '@anthropic-ai/claude-agent-sdk'
import { createClaudeAgentGate } from 'agentavow-trust/claude-agent-sdk'

const gate = createClaudeAgentGate({ onReview: 'confirm' })   // or 'block' | 'warn'
const { servers, disallowedTools, refused } = await gate.mcpServers({
  deepwiki: { type: 'http', url: 'https://mcp.deepwiki.com/mcp' },
})
for await (const m of query({ prompt, options: { mcpServers: servers, disallowedTools, hooks: gate.hooks() } })) {
  // …
}
```

```python
from claude_agent_sdk import ClaudeAgentOptions, query
from agentavow_gates.claude_agent_sdk import AgentAvowClaudeGate  # pip install "agentavow-gates[claude-agent-sdk]"

gate = AgentAvowClaudeGate(fail_on="review", on_fail="block")    # or on_fail="confirm" | "warn" | "raise"
servers = await gate.check_mcp_servers({"deepwiki": {"type": "http", "url": "https://mcp.deepwiki.com/mcp"}})
options = ClaudeAgentOptions(mcp_servers=servers, hooks=gate.hooks())
```

`mcpServers` (`check_mcp_servers` in Python) reads each server's signed result and leaves out the ones whose answer fails your policy, so the session never connects to them. For an https server the TypeScript gate also reads the server's own `tools/list` and lists any tool whose definition changed since it was graded in `disallowedTools`. `hooks()` adds a `PreToolUse` hook for every `mcp__<server>__<tool>` call: it re-checks the call (the cached result plus the definition check) and, when the call is not allowed, returns `permissionDecision: "deny"` with the reason, which the model gets as the tool result. A `PreToolUse` deny holds in every permission mode, including `bypassPermissions`, which is why the gate uses a hook rather than `canUseTool` (auto-approved tools never reach `canUseTool`; `gate.canUseTool` is there if your code already routes approvals through it). Review before you connect with `onReview: 'confirm'` returns `permissionDecision: "ask"`, the SDK's own approval flow. A stdio server has no URL: give it a coordinate (`coordinates: { fs: 'npm:@scope/server' }`, `servers={...}` in Python) and it's graded as a package. Tools that aren't `mcp__…` (Bash, Edit, your own SDK tools) are not gated.

### OpenAI Agents SDK

For an agent built on the [OpenAI Agents SDK](https://openai.github.io/openai-agents-js/), `agentavow-trust/openai-agents` (TypeScript) and `agentavow_gates.openai_agents` (Python) wrap an MCP server object, so the same server you pass to `Agent({ mcpServers })` carries the check.

```ts
import { Agent, run, MCPServerStreamableHttp } from '@openai/agents'
import { createOpenAIAgentsGate } from 'agentavow-trust/openai-agents'

const gate = createOpenAIAgentsGate({ onReview: 'block' })
const { servers, refused } = await gate.connectAll([
  new MCPServerStreamableHttp({ name: 'deepwiki', url: 'https://mcp.deepwiki.com/mcp' }),
])
const agent = new Agent({ name: 'Assistant', instructions: '…', mcpServers: servers })
```

```python
from agents import Agent, Runner
from agents.mcp import MCPServerStreamableHttp
from agentavow_gates.openai_agents import AgentAvowMCPGate   # pip install "agentavow-gates[openai-agents]"

gate = AgentAvowMCPGate(fail_on="review")
async with gate.wrap(MCPServerStreamableHttp(name="deepwiki",
                                             params={"url": "https://mcp.deepwiki.com/mcp"})) as server:
    result = await Runner.run(Agent(name="Assistant", mcp_servers=[server]), prompt)
```

`gate.wrap(server)` wraps three methods on that server. `connect()` reads the server's signed result first and refuses the connection (a `GateError`, `ToolGateBlockedError` in Python) when the answer fails your policy; `connectAll` / `connect_all` connects the servers that pass and returns the rest as `refused`, so the agent starts without them. `listTools()` checks each served definition against the per-tool digest in the attestation and drops a tool that changed since it was graded, so the model never sees it. `callTool()` re-checks each call; a call that is not allowed never reaches the server, and the model gets the reason (TypeScript throws, which the SDK's `errorFunction` turns into model-visible text; Python returns an MCP error result). A stdio server needs a coordinate (`gate.wrap(server, 'npm:@scope/server')`, `servers={...}` in Python). `onReview: 'confirm'` needs a `confirm` hook of yours, since MCP server tools have no SDK approval pause.

### Open Policy Agent

If your gateway, sidecar or service mesh already asks [OPA](https://www.openpolicyagent.org/) for decisions, the AgentAvow policy (`integrations/opa/` in the repository) answers "may this agent connect to this server, or call this tool?" from the server's signed result. It refuses Do not connect (or Review too, with `fail_on: "review"`), and when you pass the served definition's digest it refuses a tool that changed since the scan or that the scan never saw.

```bash
opa run --server integrations/opa/policy
curl -s localhost:8181/v1/data/agentavow/authz/result \
  -d '{"input": {"server": "https://mcp.deepwiki.com/mcp", "tool": "read_wiki_structure", "tool_digest": "sha256:…"}}'
```

`server` takes an MCP endpoint URL, `npm:`/`pypi:`/`crates:`/`docker:`/`huggingface:` package, or `owner/repo`. OPA caches each answer for an hour (`cache_seconds`); `fail_closed` (default on) refuses when AgentAvow can't answer. The repository includes an Envoy `ext_authz` example that puts the check in front of MCP traffic and reads the tool name from each JSON-RPC `tools/call`.

### LiteLLM proxy

For agents that reach MCP servers through [LiteLLM](https://docs.litellm.ai/)'s MCP gateway, the AgentAvow guardrail (`agentavow_gates.litellm`, `pip install "agentavow-gates[litellm]"`) runs on every MCP tool call (`mode: pre_mcp_call`) and refuses one whose server reads Do not connect, or whose tool definition changed since the scan:

```yaml
guardrails:
  - guardrail_name: agentavow
    litellm_params:
      guardrail: agentavow_guardrail.AgentAvowGuardrail
      mode: pre_mcp_call
      default_on: true
      fail_on: do_not_connect          # or: review
      servers:                         # stdio servers: grade them as their package
        local_files: "npm:@modelcontextprotocol/server-filesystem"
```

LiteLLM loads a guardrail from a file next to its `config.yaml`, so put `agentavow_guardrail.py` there with one line: `from agentavow_gates.litellm import AgentAvowGuardrail`. https servers are graded by the URL in your `mcp_servers` config. A refused call returns to the caller as an MCP tool error with the reason, so the model sees why and the run continues. `on_fail: warn` logs instead of refusing. Tested with `litellm[proxy]` 1.105.

### Docker MCP Gateway

For agents that reach MCP servers through the [Docker MCP Gateway](https://github.com/docker/mcp-gateway), the AgentAvow interceptor (`integrations/docker-mcp-gateway/`) checks each tool call before the gateway runs it. If the server the tool belongs to reads **Do not connect**, the call doesn't run, and the agent gets a short notice with the reason and a link to the report.

```sh
docker mcp feature enable tool-name-prefix
docker mcp gateway run \
  --interceptor 'before:exec:python3 /path/to/agentavow_docker_gate.py'
```

It's one Python file with no dependencies. It reads the gateway's own server list (your profile) read-only and never reads your secrets. When it can't tie a call to exactly one server it knows, it stops the call and says why. `AGENTAVOW_FAIL_ON=review` also stops Review. For a remote server, it also stops a call to a tool whose definition changed since AgentAvow signed it, or that AgentAvow never saw; `AGENTAVOW_ON_DRIFT=warn` logs it instead. While the check is on, the gateway's own tools that run other servers' tools (`mcp-exec`, `code-mode`) are stopped, because they would skip it.

It stops calls to servers that you or your agent added. It is not a defence against someone who already controls your Docker settings; the [README](https://github.com/AgentAvow/AgentAvow/tree/main/integrations/docker-mcp-gateway) lists the limits. Tested with gateway v0.44.3 on macOS.

### Where each integration stands

| Integration | Status |
|---|---|
| Claude Code plugin (session-start check, install check, per-call gate) | Shipped; installs from our GitHub marketplace (`/plugin marketplace add AgentAvow/AgentAvow`) |
| MCP connector (`https://agentavow.com/mcp`) | Shipped; works in any MCP client |
| ChatGPT app | Shipped; in the ChatGPT plugin directory |
| npm `agentavow-trust`: core gate, Vercel AI SDK, Flue, Claude Agent SDK, OpenAI Agents SDK | Shipped (0.4.2) |
| LangChain, Google ADK, Claude Agent SDK and OpenAI Agents SDK gates (Python) | MIT package `agentavow-gates` (`sdk/python-gates/`): `pip install agentavow-gates` with your framework's extra |
| GitHub Action, local CLI, GitLab CI component, Bitbucket Pipe, Azure Pipelines template | Shipped |
| Open Policy Agent policy (with an Envoy `ext_authz` example) | In this repository (`integrations/opa/`) |
| LiteLLM proxy guardrail (MCP gateway) | In the same package: `pip install "agentavow-gates[litellm]"` (setup in `integrations/litellm/`) |
| Docker MCP Gateway interceptor | In this repository (`integrations/docker-mcp-gateway/`); tested with gateway v0.44.3 |

## Gate anything (the API)

Every surface is one auth-free GET, returning the score, tier, findings, the signed `coverage{}` block, and the JWS attestation:

```
GET /api/v1/public/scan/{owner}/{repo}                       # GitHub repo
GET /api/v1/public/scan/package/{npm|pypi|crates|huggingface|docker}/{name}
GET /api/v1/public/scan/mcp?endpoint=https://…               # live MCP server
GET /api/v1/public/scan/skill/{owner}/{repo}                 # OpenClaw skill
GET /api/v1/public/scan/{owner}/{repo}/adoption              # the second score
```

Read `effective_decision` / `effective_reason` to decide, falling back to `decision` / `decision_reason` when they are absent (`trust_score` / `trust_tier` underneath for throttling). For a repo that holds agent skills, `effective_decision` is the worse of the repo's own answer and its skills' answer; `decision` stays the repo's own signed answer. Read `jws` (the signed attestation) to prove the decision later. The scan response also carries `tool_description` (what the tool is), `package_coordinate` (the registry name a repo maps to), and `coverage{}` (surface, scan depth, artifact digest, DB snapshots). The **adoption** endpoint returns the independent-reliance headline separately — it never moves the trust score. Results cache for an hour; add `?force=true` to re-scan. Don't trust our word for it — **verify the verdict offline**: check the signature against our public keys (the JWKS) and read `coverage{}` for what was measured (see **Verify an attestation**).

## Catch the rug-pull after you've shipped

A one-time gate misses the tool that was clean when you adopted it and turned malicious in v2. **Watch** a tool and AgentAvow re-scans it on a schedule and sends an **HMAC-signed webhook** when its score drops by more than 5 points, **its answer gets worse** (Safe to connect → Review before you connect → Do not connect), **its Certified mark comes off**, **or its signed tool definition changes** (`tool_manifest_digest` drift — the silent redefinition you'd otherwise miss). For a live MCP server it also alerts when **the skills it ships change, start or stop**. One re-scan sends one alert, listing every reason it fired for. A better answer or a newly earned Certified mark is good news: it shows in your notifications and email, never on the webhook. The first re-scan of a watch records its answer without alerting. Wire the webhook to Slack or your CI to pull a now-unsafe tool automatically.

To see it end to end, run the [rug-pull demo](https://github.com/AgentAvow/AgentAvow/tree/main/demos/rugpull): an MCP server that was clean on approval day redefines its `send_email` tool, the ungated agent leaks the message, and the gated agent refuses the call before anything is sent.

Definition-change alerts cover GitHub repos, OpenClaw skills and live MCP servers, where the scan pins the tool definitions. For a live MCP server the digest is per tool name, taken from the `tools/list` the server actually serves. The skills it ships are pinned too, in a separate signed digest, and a change to them fires `skill_change` (below). npm and PyPI package watches alert on score only.

Set the webhook under **Account → Alert webhook**, or with the account API (JWT or API key):

```
GET    /api/v1/account/alert-webhook                 # the saved webhook and its last delivery status
PUT    /api/v1/account/alert-webhook  {"url": "…"}   # save or replace the URL
POST   /api/v1/account/alert-webhook/rotate-secret   # new signing secret; the old one stops verifying
POST   /api/v1/account/alert-webhook/test            # deliver a sample payload now
DELETE /api/v1/account/alert-webhook
```

The URL must be a public `https://` address. The first `PUT` (and every `rotate-secret`) returns a `signing_secret` of the form `whsec_…` in that one response only; it is stored encrypted and never shown again. Every delivery then carries two headers, and the signature covers the exact bytes of the body:

```
X-AgentAvow-Timestamp: 1790812800
X-AgentAvow-Signature: sha256=<hex>
```

The body is JSON with a `type` that says what happened:

- `agentavow.alert.grade_change` — `{type, owner, repo, old_score, new_score, reason, triggers[], reasons[], old_decision, old_certified_mark, decision, decision_final, decision_reason, certified}`. `decision` and `certified` are the tool's answer and Certified mark now; `old_decision` and `old_certified_mark` are the ones from the previous re-scan (`null` if none was recorded yet). `triggers[]` lists every reason this one alert fired for, in this order:

  | `triggers[]` | `reasons[]` | fires when |
  |---|---|---|
  | `score_drop` | `score dropped` | the score fell by more than 5 points |
  | `definition_change` | `signed definition changed` | `tool_manifest_digest` changed |
  | `skill_change` | `skills changed` | a live MCP server's signed skill manifest digest changed: the server added or removed a skill, a skill's listed files changed, a server that shipped no skills started shipping one, or a server stopped shipping skills. Skills a server can't pin (`dynamic`, or no file digests) read Review and can't be watched for edits |
  | `answer_worse` | `answer changed` | `safe` → `review`, `safe` → `do_not_connect`, or `review` → `do_not_connect` |
  | `certified_lost` | `Certified mark removed` | `old_certified_mark` was `true` and `certified` is now `false` |

  `reason` is the first entry of `reasons[]`, so a receiver written before `triggers[]` existed keeps working. Read `triggers[]` to act on a specific cause.

  A private repo you connected through the GitHub App sends the same `grade_change`, with the same fields and triggers, when its scheduled re-scan finds one of these changes.
- `agentavow.alert.behavioral_change` — a later [sandbox run](./behavioral-sandbox.md) added findings, leaked a canary or reached a new undeclared host. Carries the run's current state rather than a diff: `findings[]` (`rule`, `severity`, `name`), `unexpected_egress[]`, `canary_exfil[]`, `tools_exercised[]`, `plan`, `score`, the `package` the sandbox exercised, and the tool's answer now (`decision`, `decision_final`, `decision_reason`, `certified`).
- `agentavow.alert.icon_change` — a watched MCP server now serves different `icons` on its tools or in its `serverInfo`. Icons are not part of the signed tool definition, so this is separate from `signed definition changed` and the grade and attestation are not what moved. Carries `{type, event, owner, repo, surface, score, reason, old_icon_fingerprint, new_icon_fingerprint, icon_findings[]}` (`severity`, `name`, `where` for the icon findings of the new scan) and the tool's answer now (`decision`, `decision_final`, `decision_reason`, `certified`).
- `agentavow.alert.test` — what `POST …/test` sends, shaped like a grade change with a `message`.

Verify before you act on an alert:

```python
import hashlib, hmac

def verify(secret: str, timestamp: str, body: bytes, signature: str) -> bool:
    expected = "sha256=" + hmac.new(
        secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(expected, signature)
```

Reject a delivery whose timestamp is more than a few minutes old. Rotating the secret (on the account page or with `rotate-secret`) stops the old one verifying immediately.

## Put it together

1. **CI:** the GitHub Action blocks a merge on **Do not connect** (or on Review, if you choose).
2. **Runtime:** your gate refuses a tool that reads **Do not connect**, asks a person on **Review before you connect**, and throttles the ones it admits by tier.
3. **Ongoing:** a watch alerts you (wire the signed webhook to pull the tool) when a tool you already trust regresses or redefines itself.

Same answer, on the same signed score, enforced at every layer, verifiable offline by anyone.
