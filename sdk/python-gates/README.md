# agentavow-gates

Stop an AI agent from calling a tool that AgentAvow says not to connect.

Before your agent runs a tool from an MCP server (or a package or repo), the gate looks up
that server's signed answer on AgentAvow's free public API: **Safe to connect**, **Review
before you connect** or **Do not connect**, with the reason. Under the answer sit two
scores: a 0-100 trust score, signed with the answer, and an adoption score for how widely
the tool is relied on. The gate acts on the answer: the call runs only when it passes your
policy. For a live MCP server the gate also checks the tool definition the agent was
served against the per-tool digest signed into the check, so a tool that was quietly
redefined after it was checked (a rug-pull) is stopped too.

One small core, thin adapters for:

| Framework | Import | Where it hooks in |
|---|---|---|
| LangChain 1.x | `agentavow_gates.langchain.AgentAvowGate` | agent middleware (`wrap_tool_call`) |
| Google ADK | `agentavow_gates.google_adk.AgentAvowToolGate` | `before_tool_callback` |
| Claude Agent SDK | `agentavow_gates.claude_agent_sdk.AgentAvowClaudeGate` | MCP server check + `PreToolUse` hook |
| OpenAI Agents SDK | `agentavow_gates.openai_agents.AgentAvowMCPGate` | wraps an `agents.mcp` server |
| LiteLLM proxy | `agentavow_gates.litellm.AgentAvowGuardrail` | `pre_mcp_call` guardrail |

No account and no API key. MIT licensed.

**If you gave the gate in 0.1.0 a repo or package address that holds a login or key, change that
login or key.** 0.1.0 sent such an address (`github:https://<token>@github.com/owner/repo`,
`npm:https://<user>:<token>@host/x.tgz` and the like) whole to agentavow.com and repeated it in
the reason for a refused call. 0.2.0 doesn't. In the URL of an MCP server, 0.1.0 already cut the
login and the query before sending; the OpenAI Agents gate could still show them in the error for
a refused server.

**0.2.0 can also stop calls that ran before:** see "Servers at a private address" below. With
`fail_on="none"`, an answer the gate doesn't know, such as `not_checked`, is now refused too
(`fail_closed` decides).

## Install

```bash
pip install agentavow-gates                       # the core (needs only httpx)
pip install "agentavow-gates[langchain]"          # plus LangChain
pip install "agentavow-gates[google-adk]"
pip install "agentavow-gates[claude-agent-sdk]"
pip install "agentavow-gates[openai-agents]"
pip install "agentavow-gates[litellm]"
```

## LangChain

```python
from langchain.agents import create_agent
from agentavow_gates.langchain import AgentAvowGate

gate = AgentAvowGate(
    servers={"deepwiki": "https://mcp.deepwiki.com/mcp"},  # or tool_to_server={tool: server}
    fail_on="review",     # stop Review and Do not connect; "do_not_connect" lets Review run
    on_fail="block",      # or "confirm" | "warn" | "raise"
)
agent = create_agent(model, tools=mcp_tools, middleware=[gate])
```

A refused call comes back to the model as a `ToolMessage` that says why; nothing raises.
A LangChain tool doesn't carry its server's URL, so map it by tool name (`tool_to_server`),
by server name (`servers`, matched to `MCPAdapter`'s server name or a `<server>_` tool-name
prefix) or with a `resolve_server` callable. `on_fail="confirm"` pauses the graph with a
LangGraph interrupt until you resume with `"approve"`.

## Google ADK

```python
from google.adk.agents import LlmAgent
from google.adk.tools.mcp_tool import McpToolset, StreamableHTTPConnectionParams
from agentavow_gates.google_adk import AgentAvowToolGate

agent = LlmAgent(
    name="assistant", model="gemini-2.5-flash",
    tools=[McpToolset(connection_params=StreamableHTTPConnectionParams(url=SERVER_URL))],
    before_tool_callback=AgentAvowToolGate(fail_on="review", on_fail="block"),
)
```

For an `McpToolset` over HTTP no mapping is needed: the URL comes off the tool's connection
and the drift check uses the exact definition ADK was served. A stdio server needs a
coordinate: `tool_to_server={"tool": "npm:@scope/server"}`. A refusal returns `{"error": ...}`
as the tool result. `on_fail="confirm"` uses ADK's own tool-confirmation flow.

## Claude Agent SDK

```python
from claude_agent_sdk import ClaudeAgentOptions, query
from agentavow_gates.claude_agent_sdk import AgentAvowClaudeGate

gate = AgentAvowClaudeGate(fail_on="review", on_fail="block")
servers = await gate.check_mcp_servers(
    {"deepwiki": {"type": "http", "url": "https://mcp.deepwiki.com/mcp"}})
options = ClaudeAgentOptions(mcp_servers=servers, hooks=gate.hooks())
async for message in query(prompt="...", options=options):
    print(message)
```

`check_mcp_servers` leaves out a server whose answer fails your policy, so the session
never connects to it. `hooks()` adds a `PreToolUse` hook on every `mcp__<server>__<tool>`
call; a deny holds in every permission mode, including `bypassPermissions`.
`on_fail="confirm"` returns `permissionDecision: "ask"`. A stdio server needs
`servers={"name": "npm:@scope/server"}`.

## OpenAI Agents SDK

```python
from agents import Agent, Runner
from agents.mcp import MCPServerStreamableHttp
from agentavow_gates.openai_agents import AgentAvowMCPGate

gate = AgentAvowMCPGate(fail_on="review")
server = MCPServerStreamableHttp(name="deepwiki", params={"url": "https://mcp.deepwiki.com/mcp"})
async with gate.wrap(server) as server:
    agent = Agent(name="Assistant", mcp_servers=[server])
    result = await Runner.run(agent, "What does this repo do?")
```

`wrap()` checks the server before `connect()` (raising `ToolGateBlockedError` on a fail),
drops drifted or unknown tools from `list_tools()`, and re-checks each `call_tool()`.
`connect_all(servers)` connects the ones that pass and returns the rest as refused.

## LiteLLM proxy

LiteLLM loads a guardrail from a file next to its `config.yaml`. Create
`agentavow_guardrail.py` there with one line:

```python
from agentavow_gates.litellm import AgentAvowGuardrail  # noqa: F401
```

Then in `config.yaml`:

```yaml
guardrails:
  - guardrail_name: agentavow
    litellm_params:
      guardrail: agentavow_guardrail.AgentAvowGuardrail
      mode: pre_mcp_call
      default_on: true
      fail_on: do_not_connect          # or: review
      servers:                         # stdio servers: check them as their package
        local_files: "npm:@modelcontextprotocol/server-filesystem"
```

https servers are checked by the URL in your `mcp_servers` config. A refused call goes back
to the caller as an MCP tool error with the reason.

## Any other framework: the core

```python
from agentavow_gates import ToolGate

gate = ToolGate(fail_on="review")
decision = gate.check("ask_question", "https://mcp.deepwiki.com/mcp")
if not decision.allow:
    raise RuntimeError(decision.reason)   # "AgentAvow blocked 'ask_question' ...: Do not connect (...)"
print(decision.decision)                  # "safe" | "review" | "do_not_connect"
```

`await gate.acheck(...)` is the async form. A server coordinate is an `https://` MCP
endpoint, `owner/repo` for a GitHub repo, or `npm:`, `pypi:`, `crates:`, `docker:` or
`huggingface:` plus a package name.

## Options and defaults

Every adapter takes the same options (the LiteLLM guardrail takes them as `litellm_params`).

| Option | Default | What it does |
|---|---|---|
| `fail_on` | `"review"` (LiteLLM: `"do_not_connect"`) | The answer that fails the gate: `"review"` stops Review and Do not connect, `"do_not_connect"` stops only Do not connect, `"none"` ignores the answer. |
| `fail_closed` | `True` | When a server has no answer (a private address, a network error, a timeout, an error response), the call is **refused**. `False` lets it run and reports a warning. |
| `on_fail` | `"block"` | `"block"` returns the reason in place of the tool result; `"confirm"` asks first; `"warn"` runs and reports; `"raise"` raises `ToolGateBlockedError`. |
| `min_score` | `51` | Trust score floor (51 is the floor of Safe to connect; 81 is stricter). |
| `block_on` | `("critical", "high")` | Finding severities that fail the gate. |
| `unmapped` | `"allow"` | A tool that maps to no server (your own function tools) runs ungated; `"block"` refuses it. |
| `fetch_served` | `True` | For an https server with no served definition at hand, fetch its `tools/list` for the drift check. |
| `server_headers` | none | `{coordinate: {header: value}}` sent only to that MCP server when fetching its `tools/list`. |
| `cache_ttl` | `3600` | Seconds an answer (and a served `tools/list`) is reused. Errors are retried after 30 seconds. |
| `timeout` | `10` | Seconds per lookup. |
| `base_url` | `https://agentavow.com/api/v1` | The public API. |

**A response with no answer fails.** If AgentAvow's response carries no `decision`, the
gate doesn't guess one: the call is refused (outcome `no_decision`) and a warning is
reported, unless `fail_on="none"`.

**The default is fail-closed.** If you'd rather your agent keep working when AgentAvow is
unreachable, pass `fail_closed=False` and handle the warning (`on_warn=`). It then also runs
calls to servers the gate doesn't ask about (see below), unchecked, with the same warning.
It lets a call run only when nothing speaks against it: if the response has an answer the gate
doesn't know (such as `not_checked`) with a low score, a finding in `block_on`, an
`effective_decision` that fails `fail_on` or a digest that the tool's definition doesn't match
beside it, the call is still stopped. It also lets every server's calls run while AgentAvow is down.

## Servers at a private address

AgentAvow doesn't look up private addresses: `localhost`, `10.x`, `192.168.x`, `*.corp`,
`*.ts.net` (Tailscale), `*.nip.io` and the like, also when the server is open to the internet.
Nothing is sent, and such a server has no answer (outcome `unscanned`). `fail_closed` decides:

- `True` (the default): its calls are refused. The reason says "AgentAvow doesn't look up
  private addresses, so this server has no answer".
- `False`: they run with a warning. That goes for every server without an answer.
- One server only: `on_fail="confirm"` with
  `confirm=lambda d: d.outcome == "unscanned" and d.server == "https://box.example.ts.net/mcp"`.

If the server runs a published package or a public repo, name that instead
(`servers={"box": "npm:@scope/server"}`), and the gate checks it. That works in the LiteLLM
guardrail too. An AgentAvow you run yourself (`base_url`) can look up servers in your own network.

## What the gate sends, and what it never sends

- One HTTPS GET per server per `cache_ttl` to `https://agentavow.com/api/v1/public/scan/...`
  with the server's public coordinate. No account, no key, no tool arguments, no prompts.
- An MCP endpoint is cut to scheme, host and path before it is sent. A `user:pass@`, the
  query string, the fragment and any `;params` on the path are dropped.
- The path is percent-decoded once first, so an encoded `;`, `?` or `#` is cut as well.
- If the path itself looks like a key, the gate sends nothing and treats the server as
  unanswered, so `fail_closed` decides. Key-like means:
  - a UUID;
  - a prefixed key: `sk-` or `sk_` with 20+ characters including a digit, `xoxb-` and the
    other Slack prefixes, `ghp_`, `github_pat_`, `glpat-`, `hf_`, `AKIA`;
  - a JWT;
  - a `name=value` segment;
  - anything still percent-encoded after one decode;
  - a long run of letters and digits, including one split up by `-` or `_`.
- The host gets the same treatment for a UUID, a prefixed key, a JWT, a `key=…` style label
  or an unbroken label of 32+ characters. The random names of hosting services, such as AWS
  Lambda function URLs, `*.replit.dev` and `*.lovable.app`, still work.
- A private address (above), and anything that isn't a name its registry (or GitHub) would
  take in the place of a package or repo, is not sent either: `fail_closed` decides.
- A URL the gate can't read safely is never sent, and the call is always refused, whatever
  `fail_closed` or `on_fail` says (`warn` and `confirm` don't let it run). That covers a
  backslash, a malformed port or IPv6 host, a percent-encoded host, or no host.
- `httpx`, which the gate uses, logs the address of every request at INFO. For AgentAvow
  that is the cut-down form, but for the server's own `tools/list` it is the whole URL, with
  its query. If your app logs at INFO, add `logging.getLogger("httpx").setLevel("WARNING")`.
- Reasons, confirmation payloads, LangGraph interrupts and `GateDecision.as_dict()` name
  the server in that same cut-down form.
- No header you pass is sent to AgentAvow except `Accept`. A `User-Agent` you pass is
  dropped, whatever its case, so the gate's own always stands.
- For the drift check the gate may call the MCP server's own `tools/list`, with your
  `server_headers` for that server only. Redirects are not followed there, and are followed
  to `https://` only on AgentAvow lookups.

The public API is rate-limited per IP (20 scans a minute); the cache keeps each server to one
lookup per `cache_ttl`.

## Tests

```bash
pip install -e ".[test]"
pytest
```

The tests use `httpx.MockTransport` for both AgentAvow and the MCP server, so they need no
network. Tests that drive a real framework skip when it isn't installed.

## Licence

MIT. See [LICENSE](LICENSE). The rest of the AgentAvow repository has its own licensing;
see `CONTRIBUTING.md` there.
