# AgentAvow check for the Docker MCP Gateway

An interceptor for the [Docker MCP Gateway](https://github.com/docker/mcp-gateway) (`docker mcp gateway run`). Before the gateway runs a tool, the interceptor finds the server the tool belongs to and looks up its AgentAvow answer. If the answer is **Do not connect**, it stops the call, and the agent gets a short notice instead of the tool's result. For a remote server, it also stops a call to a tool whose definition changed after AgentAvow checked it, or that AgentAvow never saw (see [Changed tool definitions](#changed-tool-definitions)).

A stopped call comes back to the agent as a tool error like this:

```
AgentAvow stopped this call to 'bad-server': Do not connect · 12/100. Not run. The person running this Docker MCP Gateway can review the report and allow this server. Report: https://agentavow.com/check/pkg/docker/evil/bad-server
```

It is one Python file with no dependencies (Python 3.9 or later). Tested against gateway v0.44.3.

**What it is for:** it stops calls to servers that AgentAvow rates Do not connect, when you or your agent added them to the gateway. It is not a defence against someone who already controls your Docker config, your profiles or a `profiles.json` in the folder the gateway runs in; they can always choose what runs. See [What this does not protect against](#what-this-does-not-protect-against).

## Set up

1. Turn on server prefixes, so every tool name says which server it comes from (`<server>__<tool>`). The interceptor needs this. While it is off, it stops every server tool, unless every server has its own `prefix` in the catalog:

   ```sh
   docker mcp feature enable tool-name-prefix
   ```

2. Save `agentavow_docker_gate.py` on the machine that runs the gateway, and start the gateway with it as a `before` interceptor:

   ```sh
   docker mcp gateway run \
     --interceptor 'before:exec:python3 /path/to/agentavow_docker_gate.py'
   ```

## Unknown means stopped

A call runs only when the interceptor can tie the tool to exactly one server it knows, and that server's answer allows it. That requires all of these:
- Every known server's tools carry a prefix: prefixes are on, or each server has its own.
- The tool's prefix belongs to exactly one known server.
- The tool is in that server's tool list, when the catalog gives one. If a server has added a tool since the catalog was made, calls to that tool are stopped until the catalog and profile are updated; the message says so.
- What the server runs is an image or URL AgentAvow can check: a Docker Hub or ghcr.io image, or a public https URL.
- Every server name and own prefix uses only `A-Z a-z 0-9 _ . -`. A name with any other character (a `/`, `@` or a space, for example) stops every call in that profile.
- Every entry the interceptor reads is plain: server names and prefixes made of letters, digits, `_`, `.` and `-`; tool names, images, URLs and the JSON keys it reads in ASCII; catalog files with one YAML document in the plain layout Docker writes. Anything else could be read differently by the gateway, so it stops the call.

Anything else is stopped, and the gateway log says why. The person running the gateway can allow a server they have reviewed with `AGENTAVOW_DOCKER_ALLOW`.

## Which servers it knows

- **The gateway's profile.** The gateway keeps its servers in profiles, stored in `~/.docker/mcp/mcp-toolkit.db`. The interceptor reads the server list of the profile the gateway runs: its `--profile`, read from the gateway's command line, or `default` without one. It opens the database read-only and never reads the profile's secrets.
- **`profiles.json`.** Each time Claude Code connects, the gateway also loads every profile in a `profiles.json` in its working folder. The interceptor reads that file too. It can't see which client connected, so it always counts those servers. A server listed in both places with exactly the same settings counts once; the same name with different settings stops the call.
- **Catalog files.** If the gateway was started with `--servers`, `--catalog`, `--secrets <file>` or another flag that puts it in legacy mode, it uses catalog files instead. The interceptor reads the same files the gateway does (`docker-mcp.yaml`, the catalogs named in `~/.docker/mcp/catalog.json`, and any `--catalog` / `--additional-catalog` files), strictly: a file with anything it can't read exactly stops every call. Catalogs or registries loaded from URLs or OCI images can't be read, so they stop every call too.

The interceptor reads the gateway's command line flags the way the gateway defines them; a flag it doesn't know stops every call.

**Restart the gateway after you change a profile, `profiles.json` or a catalog**, so the gateway and the interceptor see the same servers.

For each server it grades what the gateway runs:
- the Docker image, at its pinned digest when there is one (the tag beside a digest is ignored, as Docker ignores it);
- the remote server's URL;
- for a server that runs each tool in its own container, that tool's container image.

## Changed tool definitions

A server can pass AgentAvow's check and then change what its tools say, for example by adding an instruction to a tool's description. This is the rug-pull. For remote servers (a profile or catalog entry with a URL), the interceptor checks for it on every call.

An interceptor only sees `tools/call` requests. The gateway's own `tools/list` never passes through it (gateway v0.44.3, `pkg/interceptors/interceptors.go`), so the interceptor reads the definitions from the server itself. The gateway changes only one thing about a tool it relays: it puts the server prefix in front of the name (`toolRegistration` in `pkg/gateway/tool_schema_dialect.go`; it also normalises the JSON Schema dialect of the input and output schemas). It calls the server with the original name. So the interceptor compares the server's own definition under that original name, which is also what AgentAvow signed.

1. AgentAvow's answer for the server's URL carries a signed attestation (Ed25519 JWS) with one digest per tool AgentAvow saw. The interceptor verifies the signature offline against AgentAvow's published key, which is pinned in the script, and checks that it was signed for this URL, names an expiry time, and has not expired. Digests are only ever read from a verified attestation.
2. If the tool being called isn't among the signed tools, the server added it after the check. The call is stopped without contacting the server.
3. Otherwise the interceptor reads the server's `tools/list` (an `initialize` request, then `tools/list`, following `nextCursor` for up to 20 pages, to the same URL, without credentials). The read looks like any MCP client: urllib's default User-Agent (`Python-urllib/3.x`) and the client name `mcp-client`. It computes the tool's digest exactly as the attestation does: SHA-256 over RFC 8785 canonical JSON of the tool's `name`, `title`, `description`, `inputSchema`, `outputSchema` and `annotations` (profile `agentavow.mcp-tool-definition.v1`; the conformance vectors are in [`docs/standards/tool-manifest-digest-vectors-v1`](../../docs/standards/tool-manifest-digest-vectors-v1)). If it differs from the signed digest, the call is stopped.
4. If the signed tool is missing from the list the server gives (an empty list, or one that leaves it out), the call is stopped. Its definition can't be compared, and the gateway may still be relaying the old one.
5. If the server answers the read with something other than its tool list, the call is stopped: an HTTP error such as 401 or 403, a redirect (never followed), a JSON-RPC error, a reply without a `result` or a tool list, a body that isn't JSON-RPC, or more than 8 MB.
6. A definition that can't be bound to a digest is treated as changed, because a change to it would not show.
7. If the server answers the connection and then doesn't finish the read, that counts as evasive. This covers a TLS handshake it aborts, fails or lets time out (including a certificate that doesn't verify), a connection it resets, an HTTP 408, 429 or 5xx, a dropped connection, a stall, or a slow drip that is still going at the time limit. A single evasive read lets the call run, because outages happen. When another one comes at least a minute after the last, however much later, with no tool list or refusal in between, the call is stopped. Calls keep being stopped until the server answers with its list again.
8. Failed reads of either kind (evasive, or unreachable as below) that go on for 5 minutes or more while calls keep arriving also stop the call, until the server answers with its list again. For this rule, a gap of more than 10 minutes between failed reads, with no calls in between, starts the count again. The cache keeps both runs (`fails`, `evasive_ago`, `failed_since`, `fail_reads`, `fail_span`), and keeps a failed read for 24 hours rather than the hour it keeps answers.

A stopped call reads like this:

```
Review before you connect: the definition of 'ask_wiki_question' on 'deepwiki' changed since AgentAvow checked it · 74/100. AgentAvow stopped this call. Not run. The person running this Docker MCP Gateway can review the report and have AgentAvow check the server again. Report: https://agentavow.com/check/mcp?endpoint=https%3A%2F%2Fmcp.deepwiki.com%2Fmcp Check again: https://agentavow.com/api/v1/public/scan/mcp?endpoint=https%3A%2F%2Fmcp.deepwiki.com%2Fmcp&force=true
```

The gateway log carries the same line, plus how to turn the check off for that server.

**Why it denies rather than asks.** The Claude Code plugin asks the person before such a call. An interceptor has no one to ask: the gateway runs it on its own, and only the agent sees its answer. So it stops the call, and the person decides what happens next:
- Review the report. If the change is fine, open the "Check again" link (or re-check on the report page). Once AgentAvow's new answer signs the new definitions, calls run again. Answers are cached for up to an hour, so it can take that long.
- `AGENTAVOW_DRIFT_ALLOW=<server>` turns this check off for that one server. Its answer is still checked.
- `AGENTAVOW_ON_DRIFT=warn` logs a changed or unknown tool in the gateway log and lets the call run, for every server. The default is `deny`. Any other value also denies.

A server's tool list is read at most once every 5 minutes (`AGENTAVOW_DRIFT_RECHECK_SECONDS`). A failed read is remembered for a minute, then tried again. The whole read, every page included, gets at most 8 seconds. A server that sends its answer a byte at a time is cut off at that limit.

The check is skipped, with a line in the gateway log, when:
- the server runs a Docker image. AgentAvow grades the image's code, not a live tool list, so its answer has no per-tool digests;
- AgentAvow's answer carries no attestation, no tool digests, or more tools than the signed list can hold;
- the attestation doesn't verify;
- the server can't be reached for its tool list: a DNS error, connection refused, or a TCP connect timeout, for less than 5 minutes (step 8). Once the server has answered any request in the read, a later failure counts as evasive (step 7);
- a single evasive read (step 7).

With `AGENTAVOW_FAIL_CLOSED=1`, the last three cases stop the call instead.

**Behind a TLS-inspecting proxy.** Some company networks re-sign HTTPS traffic with their own certificate authority. If Python doesn't trust that authority, every read of a server's tool list fails its TLS check. That counts as evasive, so after a minute the server's calls are stopped. Set `AGENTAVOW_DRIFT_ALLOW=<server>` for the servers you reach through such a proxy. Their answers are still checked; only the definition comparison is turned off. Alternatively, point Python at the proxy's CA with `SSL_CERT_FILE`.

A server you allowed with `AGENTAVOW_DOCKER_ALLOW` is still checked for changed definitions. You reviewed the definitions that existed then, not the new ones. A server that needs you to sign in normally has no signed tool digests, because AgentAvow couldn't read its tools either. The interceptor never reads your secrets or tokens.

## The gateway's own tools

Some of the gateway's own tools run other servers' tools, or change which servers run, from inside the gateway, where no interceptor sees them. While the check is on, these are stopped, and the agent is told to call the server's tool directly:

`mcp-exec`, `code-mode` (and the `code-mode-*` tools it makes), `mcp-add`, `mcp-remove`, `mcp-config-set`, `mcp-activate-profile`, `mcp-create-profile`, `mcp-registry-import`.

`mcp-find` and `find-tools` only search, and run as normal.

## What it decides

| Situation | What happens |
|---|---|
| The server's answer is Do not connect | Stopped. The agent sees the answer, the score and a link to the report. |
| A remote server's tool changed since AgentAvow checked it, isn't among the tools it checked, is missing from the server's list, the server answers the list read with an error, or it keeps taking the read without finishing it | Stopped, as Review before you connect (`AGENTAVOW_ON_DRIFT=warn` logs it instead; `AGENTAVOW_DRIFT_ALLOW` turns it off for one server). |
| Review before you connect | Runs (set `AGENTAVOW_FAIL_ON=review` to stop it too). |
| Safe to connect | Runs. |
| The tool can't be tied to exactly one known server, or what it runs can't be checked | Stopped. |
| One of the gateway tools above | Stopped. |
| AgentAvow has no answer yet, or can't be reached | Runs (set `AGENTAVOW_FAIL_CLOSED=1` to stop it instead). |
| AgentAvow has no answer yet, and the server's address has a long random name at a hosting service (such as `<uuid>.replit.dev`) | Stopped until there is an answer. `AGENTAVOW_DOCKER_ALLOW=<server>` lets that one server through. |
| The server is at a private address: `localhost`, `10.x`, `*.local`, `*.corp`, `*.ts.net` (Tailscale), `*.nip.io` and the like, also when it is open to the internet | Stopped. AgentAvow doesn't look those up, so it has no answer. `AGENTAVOW_DOCKER_ALLOW=<server>` lets that one server through. |

The script never crashes (the gateway would fail the call). On an unexpected error it lets the call run, or stops it with `AGENTAVOW_FAIL_CLOSED=1`.

## Settings

All are environment variables of the gateway process. Only the person who starts the gateway can set them. They can also go at the start of the interceptor command, for example `--interceptor 'before:exec:AGENTAVOW_FAIL_ON=review python3 /path/to/agentavow_docker_gate.py'`.

| Variable | Effect |
|---|---|
| `AGENTAVOW_DOCKER_ALLOW=a,b` | Server names you have reviewed and want to allow anyway. A changed tool definition still stops the call. **If you reach a server over Tailscale (`*.ts.net`) or at another private address, you need this setting:** since 0.6.1 such a server runs only when its name is here. |
| `AGENTAVOW_FAIL_ON=review` | Also stop Review before you connect. |
| `AGENTAVOW_DENY_BELOW=60` | Also stop any server scoring below this. |
| `AGENTAVOW_FAIL_CLOSED=1` | Stop the call when there's no answer, when AgentAvow's attestation doesn't verify, or when a remote server's tool list can't be read even once. |
| `AGENTAVOW_ON_DRIFT=warn` | Log a changed or unknown tool definition and let the call run. Default `deny`. |
| `AGENTAVOW_DRIFT_ALLOW=a,b` | Server names whose tool definitions are not compared. Their answers still are. |
| `AGENTAVOW_DRIFT_RECHECK_SECONDS=300` | How often a remote server's tool list is read again (default 300, at most 3600; 0 reads it on every call). |
| `AGENTAVOW_DOCKER_PROFILE=id` | The profile, if the gateway's command line can't be read. Without it, every call is then stopped. |
| `AGENTAVOW_DOCKER_GATEWAY_TOOLS=allow` | Let the gateway tools above run. They are then not checked. |
| `AGENTAVOW_GATE=off` | Turn the check off. |
| `AGENTAVOW_CACHE_DIR=dir` | Where answers are cached (default `~/.cache/agentavow`). |

## What leaves your machine

One request to `https://agentavow.com/api/v1/public/scan` per image or URL per hour. A URL is sent without its user name, password, query or fragment. A URL whose path looks like a key is never sent: calls to that server are stopped until you allow it. A server at a private address isn't asked about either; it has no answer (see the table above). Tool names, arguments and results are never sent.

For a remote server whose answer carries signed tool digests, the interceptor sends that server itself an `initialize` and a `tools/list` request (one per page), at the same URL (without user name, password, query or fragment), at most once per recheck window. No credentials, headers or tokens from your profile are sent. Nothing about it goes to AgentAvow.

Lookups run in parallel, and a call waits at most about 12 seconds for them, plus at most 8 seconds for a server's tool list. If AgentAvow is still checking a server it hasn't seen before, the call runs (or is stopped with `AGENTAVOW_FAIL_CLOSED=1`), and AgentAvow is asked again 30 seconds later.

The agent sees only the answer, the score and a link to the report, not the report's reasons, which quote the checked server's own text.

## What this does not protect against

These are limits of an interceptor; it can't fix them.

- **Changes after the gateway started.** The gateway reads its profile and its features (such as `tool-name-prefix`) once, at startup; `profiles.json` each time Claude Code connects; and, in legacy mode, its catalogs at startup and again when its registry, config or tools files change. The interceptor reads all of them on every call. If they change while the gateway runs, the interceptor may grade the new settings while the gateway runs the old ones. Any change to Docker's `config.json` after the gateway started (a `docker login`, a context switch, Docker Desktop updating it) stops every call until the gateway is restarted. For anything else, restart the gateway after a change.
- **What the agent read vs. what the interceptor reads.** The agent sees the tool definitions the gateway listed when it started, or when the server last sent `notifications/tools/list_changed`. The interceptor compares what the server lists when the tool is called. These can differ. A server that showed a changed description when the gateway started and the signed one later passes this check, and the agent has already read the changed text. Restart the gateway after a check stops a call, so the agent sees the current definitions.
- **A server that hides.** The interceptor reads the tool list as its own client, not as the gateway. It uses a neutral identity, and it stops calls when a server keeps failing to answer or can't be read for 5 minutes. But a server that deliberately targets the check can still serve one list to the gateway and another to everyone else, for example by telling the interceptor's TLS client apart from the gateway's. Such a server can't be caught this way. The check catches honest or careless changes, not a server that hides on purpose.
- **Local images under the same tag.** If an image with the same name and tag already exists on your machine (built locally, retagged, or pulled long ago), Docker runs that one, not the one AgentAvow graded. Pin images by digest to avoid this.
- **`--static` mode.** The gateway connects to containers started outside it, which the interceptor can't see. Every call is stopped in this mode.
- **No answer yet.** When AgentAvow hasn't finished checking a server, or can't be reached, the call runs. Set `AGENTAVOW_FAIL_CLOSED=1` to stop it instead.
- **Someone who controls your setup.** Anyone who can write your Docker config, your profiles, `profiles.json` in the gateway's folder, your catalogs, the gateway's command line or the interceptor's environment can choose what runs, including turning this check off.

## Limits

- **It stops tool calls only.** A Do not connect server in the profile still starts when the gateway starts, and its tool descriptions, prompts and resources still reach the agent. Remove such a server from the profile (`docker mcp profile server remove`).
- **Transports.** It works with the stdio and SSE transports. With `--transport streaming`, gateway v0.44.3 fails every tool call that has an exec interceptor; the gateway log says so once a day.
- It checks the server's published image or URL, not what the server does at run time. For a remote server it also compares the tool definitions the server lists now with the ones AgentAvow signed. It reads them from the server, not from the gateway (see above).
- Changed definitions are caught only on remote servers whose answers carry signed tool digests. Within a recheck window (5 minutes by default), a change isn't seen until the next read. When the server can't be reached for its list (for less than 5 minutes), or fails to finish the read just once, the call runs unless `AGENTAVOW_FAIL_CLOSED=1`.
- The allow lists are by server name, so a different image under an allowed name is also allowed. They are environment variables: anyone who can restart your gateway can change them, including an agent with shell access to the machine. The same is true of the answer cache in `~/.cache/agentavow`.
- The gateway's command line is read with `ps`. If it can't be read, set `AGENTAVOW_DOCKER_PROFILE`; otherwise every call is stopped.
- A gateway running inside a container (`DOCKER_MCP_IN_CONTAINER=1`): in profile mode the interceptor reads the container's own profile database, as the gateway does, and stops every call when there is none. In legacy catalog mode the gateway reads Docker's catalog from the network, which the interceptor can't, so every call is stopped.
