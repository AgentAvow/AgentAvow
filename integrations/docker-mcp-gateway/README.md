# AgentAvow check for the Docker MCP Gateway

An interceptor for the [Docker MCP Gateway](https://github.com/docker/mcp-gateway) (`docker mcp gateway run`). Before the gateway runs a tool, the interceptor finds the server the tool belongs to and looks up its AgentAvow answer. If the answer is **Do not connect**, it stops the call, and the agent gets a short notice instead of the tool's result.

A blocked call comes back to the agent as a tool error like this:

```
AgentAvow blocked this call to 'bad-server': Do not connect · 12/100. Not run. The person running this Docker MCP Gateway can review the report and allow this server. Report: https://agentavow.com/check/pkg/docker/evil/bad-server
```

It is one Python file with no dependencies (Python 3.9 or later). Tested against gateway v0.44.3.

## Set up

1. Turn on server prefixes, so every tool name says which server it comes from (`<server>__<tool>`). The interceptor needs this, and blocks every server tool while it is off:

   ```sh
   docker mcp feature enable tool-name-prefix
   ```

2. Save `agentavow_docker_gate.py` on the machine that runs the gateway, and start the gateway with it as a `before` interceptor:

   ```sh
   docker mcp gateway run \
     --interceptor 'before:exec:python3 /path/to/agentavow_docker_gate.py'
   ```

## Unknown means blocked

A call runs only when the interceptor can tie the tool to exactly one server it knows, and that server's answer allows it. That requires all of these:
- Prefixes are on.
- The tool's prefix belongs to exactly one known server.
- The tool is in that server's tool list, when the catalog gives one.
- What the server runs is an image or URL AgentAvow can check: a Docker Hub or ghcr.io image, or a public https URL.

Anything else is blocked, and the gateway log says why. The person running the gateway can allow a server they have reviewed with `AGENTAVOW_DOCKER_ALLOW`.

## Which servers it knows

- **The gateway's profile.** The gateway keeps its servers in profiles, stored in `~/.docker/mcp/mcp-toolkit.db`. The interceptor reads the server list of the profile the gateway runs: its `--profile`, read from the gateway's command line, or `default` without one. It opens the database read-only and never reads the profile's secrets.
- **`profiles.json`.** When Claude Code connects, the gateway also loads every profile in a `profiles.json` in its working folder. The interceptor reads that file too. It can't see which client connected, so it always counts those servers.
- **Catalog files.** If the gateway was started with `--servers`, `--catalog`, `--secrets <file>` or another flag that puts it in legacy mode, it uses catalog files instead. The interceptor then reads `~/.docker/mcp/catalogs` strictly: a file with anything it can't read exactly blocks every call. Catalogs or registries loaded from URLs or OCI images can't be read, so they block too.

The gateway reads its profile once, at startup. The interceptor reads it on every call. **Restart the gateway after you change a profile**, so both see the same servers.

For each server it grades what the gateway runs:
- the Docker image, with the pinned digest when there is one;
- the remote server's URL;
- for a server that runs each tool in its own container, that tool's container image.

## The gateway's own tools

Some of the gateway's own tools run other servers' tools, or change which servers run, from inside the gateway, where no interceptor sees them. While the check is on, these are blocked, and the agent is told to call the server's tool directly:

`mcp-exec`, `code-mode` (and the `code-mode-*` tools it makes), `mcp-add`, `mcp-remove`, `mcp-config-set`, `mcp-activate-profile`, `mcp-create-profile`, `mcp-registry-import`.

`mcp-find` and `find-tools` only search, and run as normal.

## What it decides

| Situation | What happens |
|---|---|
| The server's answer is Do not connect | Blocked. The agent sees the answer, the score and a link to the report. |
| Review before you connect | Runs (set `AGENTAVOW_FAIL_ON=review` to block it too). |
| Safe to connect | Runs. |
| The tool can't be tied to exactly one known server, or what it runs can't be checked | Blocked. |
| One of the gateway tools above | Blocked. |
| AgentAvow has no answer yet, or can't be reached | Runs (set `AGENTAVOW_FAIL_CLOSED=1` to block instead). |

The script never crashes (the gateway would fail the call). On an unexpected error it lets the call run, or blocks it with `AGENTAVOW_FAIL_CLOSED=1`.

## Settings

All are environment variables of the gateway process. Only the person who starts the gateway can set them. They can also go at the start of the interceptor command, for example `--interceptor 'before:exec:AGENTAVOW_FAIL_ON=review python3 /path/to/agentavow_docker_gate.py'`.

| Variable | Effect |
|---|---|
| `AGENTAVOW_DOCKER_ALLOW=a,b` | Server names you have reviewed and want to allow anyway. |
| `AGENTAVOW_FAIL_ON=review` | Also block Review before you connect. |
| `AGENTAVOW_DENY_BELOW=60` | Also block any server scoring below this. |
| `AGENTAVOW_FAIL_CLOSED=1` | Block when there's no answer. |
| `AGENTAVOW_DOCKER_PROFILE=id` | The profile, if the gateway's command line can't be read. Without it, every call is then blocked. |
| `AGENTAVOW_DOCKER_GATEWAY_TOOLS=allow` | Let the gateway tools above run. They are then not checked. |
| `AGENTAVOW_GATE=off` | Turn the check off. |
| `AGENTAVOW_CACHE_DIR=dir` | Where answers are cached (default `~/.cache/agentavow`). |

## What leaves your machine

One request to `https://agentavow.com/api/v1/public/scan` per image or URL per hour. A URL is sent without its user name, password, query or fragment. A URL whose path looks like a key is never sent: that server is blocked until you allow it. Tool names, arguments and results are never sent.

Lookups run in parallel, and a call waits at most about 12 seconds for them. If AgentAvow is still checking a server it hasn't seen before, the call runs (or is blocked with `AGENTAVOW_FAIL_CLOSED=1`), and AgentAvow is asked again 30 seconds later.

The agent sees only the answer, the score and a link to the report, not the report's reasons, which quote the checked server's own text.

## Limits

- **It stops tool calls only.** A Do not connect server in the profile still starts when the gateway starts, and its tool descriptions, prompts and resources still reach the agent. Remove such a server from the profile (`docker mcp profile server remove`).
- **Transports.** It works with the stdio and SSE transports. With `--transport streaming`, gateway v0.44.3 fails every tool call that has an exec interceptor; the gateway log says so once a day.
- It checks the server's published image or URL, not what the server does at run time.
- The allow list is by server name, so a different image under an allowed name is also allowed. It is an environment variable: anyone who can restart your gateway can change it, including an agent with shell access to the machine. The same is true of the answer cache in `~/.cache/agentavow`.
- The gateway's command line is read with `ps`. If it can't be read, set `AGENTAVOW_DOCKER_PROFILE`; otherwise every call is blocked.
- A gateway running inside a container (`DOCKER_MCP_IN_CONTAINER=1`) has no profile database next to it, so every call is blocked.
