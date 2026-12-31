# agentavow-trust

Ask your agent "is this MCP server, package or repo safe to connect?" and get **Safe to connect**, **Review before you connect** or **Do not connect**, with the reason, a signed 0–100 trust score and an adoption score.

```bash
uvx agentavow-trust
```

![AgentAvow catching a changed MCP tool definition](https://raw.githubusercontent.com/AgentAvow/AgentAvow/main/demos/rugpull/media/rugpull-demo.gif)

**If you gave versions 0.4.0 to 0.7.0 a URL that holds a login or key (of a server, repo or
package, or anything else you pasted), change that login or key.** Those versions could send the
whole URL to AgentAvow and repeat it in their output. 0.7.1 doesn't.

Try it in the browser and see its tools on [Glama](https://glama.ai/mcp/servers/AgentAvow/agentavow-trust-mcp).

## Install

```bash
uvx agentavow-trust        # zero-install run (recommended)
# or: pip install agentavow-trust
```

## Quick Start

Add to your MCP client configuration (Claude Code, Claude Desktop, Cursor, etc.):

```json
{
  "mcpServers": {
    "agentavow-trust": {
      "command": "uvx",
      "args": ["agentavow-trust"]
    }
  }
}
```

Then ask your AI assistant:

```
"Scan the npm package chalk before I install it"
"Scan the repo modelcontextprotocol/servers and tell me if it's safe to connect"
"Scan the MCP server at https://mcp.deepwiki.com/mcp"
"Is the DeepWiki MCP server safe to connect?"
```

This is the local/stdio build of the same service as the remote connector at
`https://agentavow.com/mcp`: the same tools and the **same signed answer and 0–100
trust score** (read straight from AgentAvow's API, so it never disagrees with the
site).

## Available Tools

All read-only and anonymous: no account or API key required.

| Tool | Description |
|------|-------------|
| `scan_repo` | Scan a public GitHub repo (`owner/name`) → Safe to connect / Review before you connect / Do not connect, the reason, a signed 0–100 trust score and the adoption score. |
| `scan_package` | Scan an npm / PyPI / crates / Docker / Hugging Face package. |
| `scan_mcp_server` | Scan a live MCP server's tool definitions for poisoning / prompt-injection, by its https URL or by name (`DeepWiki`, `Notion`), matched against the AgentAvow catalog. |
| `verify_trust` | Resolve an agent identity and return its current trust score. |
| `check_interaction_safety` | Check whether a given interaction (delegate/trade/…) with an agent is safe. |
| `lookup_identity` | Resolve a DID (`did:web:…` / `did:key:…`) or search agents by name. |
| `get_trust_badge` | Get a shields-style trust badge (SVG URL + README markdown) for an agent. |
| `about_agentavow` | What AgentAvow checks and how to read an answer. |

Every result leads with one of three answers, `decision` = `safe` (**Safe to
connect**), `review` (**Review before you connect**) or `do_not_connect` (**Do not
connect**), and `decision_reason`, the one condition that triggered it ("one high
finding: undeclared network call", "nothing found; little code to inspect"). The
`summary` line starts with the phrase (plus " · Certified" when the tool carries the
mark). Underneath: the 0–100 `trust_score`, the `tier` as detail, `certified`
eligibility, the `adoption` score (count + unit), the findings behind it, and the
binary `verdict` (`safe` / `needs_review`) with its `verdict_reason` (`clean` /
`blocking_findings` / `thin_coverage` / `low_signals`), unchanged for existing
consumers.

The first text block of a scan answer says it in words, answer first and then both
scores:

```
Review before you connect — one high finding: undeclared network call. Trust 72/100 (tier standard). Adoption 58/100 (697.6M downloads/wk).
Checked: npm:example (version 1.2.3)
Top finding: high: Undeclared network call (src/index.js:12)
Full report: https://agentavow.com/check/pkg/npm/example

Get an email if this tool changes or its answer moves: Watch it → https://agentavow.com/check/pkg/npm/example?watch=1&utm_source=claude-code&utm_medium=watch_line&utm_content=pypi-mcp
```

The JSON result follows as the last text block and as `structuredContent`. Since 0.7.0
the first block is words, not JSON: a client that parsed `content[0]` as JSON should
read `structuredContent` or the last text block.

### MCP servers by name

`scan_mcp_server` takes a name as well as a URL, for hosts that never show a
connector's URL. Common connectors (Notion, Linear, GitHub, Sentry, Atlassian,
DeepWiki, Context7, …) resolve through a reviewed list of their documented endpoints;
any other name is matched against the AgentAvow catalog of scanned MCP servers. Only a
single exact match is scanned (the catalog name, the part of its `full_name` after the
`/`, or the label of a plain two-part https host, e.g. `mcp.deepwiki.com` → `deepwiki`;
free subdomains, hyphens, punycode and non-ASCII labels never count);
otherwise you get up to five candidates and nothing is scanned. A server found by name gets a line
before the answer saying which catalog entry and URL it was matched to, so you can
pass the URL instead if it is not the one you connected.

### What leaves your machine

Only what a tool asks for, in the form it takes. An MCP URL is cut to scheme, host and path before it
is sent: a `user:pass@`, the query string (`?api_key=…`), the fragment and `;params` are
dropped. A URL whose path or host itself looks like a key or token is not sent at all.
Anything that looks like a URL (`mcp.example.com/mcp?api_key=…`, `mcp:https://…`) is
read as an https URL and cut the same way, never sent to the name search as text; other
schemes (`wss://`) and names that look like a key are refused. So is a server inside a
private network, which AgentAvow can't reach (`*.nip.io`, `*.sslip.io` and `*.ts.net` count
as one). A package or repo is sent only by a name its
registry or GitHub would take, never a path, an address or a file. The identity tools send
an entity's UUID, a DID or a name. Anything else gets a "Not sent" answer that doesn't
repeat it. A short key that reads like a name can't be told from one, so don't paste keys.

### The watch line

On a **Review before you connect** or **Do not connect** answer for something AgentAvow
can watch (a GitHub repo, an npm, PyPI or Docker package, or an MCP server), the text
ends with a link that opens the Watch box on its report page, so you get an email if the
tool changes or its answer moves. At most once per tool per day on this machine; the
days are kept in `watch-shown.json` under `$XDG_CACHE_HOME/agentavow-mcp/` (default
`~/.cache/agentavow-mcp/`, or `%LOCALAPPDATA%\agentavow-mcp\` on Windows). When that
file cannot be written, no line is shown. The link's `utm_source` names your MCP client
when it is a known one, else `pypi-mcp`. Set `AGENTAVOW_NO_WATCH_LINE=1` to turn it off.

## Signed attestations

Scan results are cryptographically signed (Ed25519, JWS per RFC 7515), so anyone can
verify them offline. Check signatures against the public JWKS endpoint:

```
https://agentgraph.co/.well-known/jwks.json
```

> The JWKS host and signing identity intentionally keep the `agentgraph.co` name so
> existing attestations stay verifiable; the service and site are **AgentAvow** at
> `agentavow.com`.

## Configuration

| Env var | Default | Purpose |
|---------|---------|---------|
| `AGENTAVOW_URL` | `https://agentavow.com` | API/site base. `AGENTGRAPH_URL` is still honored for back-compat. |
| `AGENTAVOW_NO_WATCH_LINE` | unset | Set to `1` to never add the watch line. |

## Links

- [AgentAvow](https://agentavow.com)
- [Source](https://github.com/AgentAvow/AgentAvow/tree/main/sdk/mcp-server)
- [Issues](https://github.com/AgentAvow/AgentAvow/issues)

<!-- mcp-name: com.agentavow/agentavow-trust -->

## Source and license

MIT (see `LICENSE`). This package's source lives in
[`AgentAvow/AgentAvow`](https://github.com/AgentAvow/AgentAvow/tree/main/sdk/mcp-server) and is
copied automatically to [`AgentAvow/agentavow-trust-mcp`](https://github.com/AgentAvow/agentavow-trust-mcp);
open issues and pull requests on the main repo. The MIT license covers this client package
only: the AgentAvow service it calls is not open source.

## Formerly agentgraph-trust

This distribution used to be published as `agentgraph-trust`. The import module is unchanged: `import agentgraph_trust` still works.
