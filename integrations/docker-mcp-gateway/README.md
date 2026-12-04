# AgentAvow check for the Docker MCP Gateway

An interceptor for the [Docker MCP Gateway](https://github.com/docker/mcp-gateway) (`docker mcp gateway run`). Before the gateway runs a tool, the interceptor looks up the AgentAvow answer for the server the tool could come from. If the answer is **Do not connect**, it stops the call, and the agent gets a short notice instead of the tool's result. Anything else runs as normal.

A blocked call comes back to the agent as a tool error like this:

```
AgentAvow blocked this call to 'bad-server': Do not connect · 12/100. Not run. The person running this Docker MCP Gateway can review the report and allow this server. Report: https://agentavow.com/check/pkg/docker/evil/bad-server
```

It is one Python file with no dependencies (Python 3.9 or later). Tested against gateway v0.44.3.

## Set up

Save `agentavow_docker_gate.py` on the machine that runs the gateway, and start the gateway with it as a `before` interceptor:

```sh
docker mcp gateway run \
  --interceptor 'before:exec:python3 /path/to/agentavow_docker_gate.py'
```

Recommended: turn on server prefixes, so each tool name says which server it comes from (`<server>__<tool>`) and each call is checked against its own server only:

```sh
docker mcp feature enable tool-name-prefix
```

## Which servers it checks

The gateway keeps its servers in **profiles**, stored in `~/.docker/mcp/mcp-toolkit.db`. The interceptor reads the server list of the profile the gateway is running. It opens the database read-only and never reads the profile's secrets. The profile is the gateway's `--profile`, read from the gateway's command line; with none, it is `default`, as in the gateway.

For each server it checks what the gateway runs: the Docker image, or the remote server's URL.

- With `tool-name-prefix` on, or for a server with its own prefix, a call is checked against the server whose prefix starts the tool name.
- A server without a prefix can expose a tool under any name, so it is checked on every call. With prefixes off, every call is checked against every server in the profile, and one Do not connect server blocks them all. Turning prefixes on avoids that.

If the gateway was started with `--servers`, `--catalog` or another legacy flag, it uses catalog files instead, and so does the interceptor: it reads `~/.docker/mcp/catalogs/*.yaml` strictly (a file with a line it can't read exactly blocks every call) and needs `tool-name-prefix` on.

## The gateway's own tools

Some of the gateway's own tools run other servers' tools, or change which servers run, from inside the gateway, where no interceptor sees them. While the check is on, these are blocked, and the agent is told to call the server's tool directly:

`mcp-exec`, `code-mode` (and the `code-mode-*` tools it makes), `mcp-add`, `mcp-remove`, `mcp-config-set`, `mcp-activate-profile`, `mcp-create-profile`, `mcp-registry-import`.

`mcp-find` and `find-tools` only search, and run as normal.

## What it decides

| Situation | What happens |
|---|---|
| A server's answer is Do not connect | Blocked. The agent sees the answer, the score and a link to the report. |
| Review before you connect | Runs (set `AGENTAVOW_FAIL_ON=review` to block it too). |
| Safe to connect | Runs. |
| One of the gateway tools above | Blocked. |
| A request or profile entry it can't read exactly | Blocked. |
| No answer yet, no profile, network error | Runs (set `AGENTAVOW_FAIL_CLOSED=1` to block instead). |

The gateway fails a tool call when an interceptor crashes, so the script catches every error and, by default, lets the call run.

## Settings

All are environment variables of the gateway process. Only the person who starts the gateway can set them. They can also go at the start of the interceptor command, for example `--interceptor 'before:exec:AGENTAVOW_FAIL_ON=review python3 /path/to/agentavow_docker_gate.py'`.

| Variable | Effect |
|---|---|
| `AGENTAVOW_DOCKER_ALLOW=a,b` | Server names you have reviewed and want to allow anyway. |
| `AGENTAVOW_FAIL_ON=review` | Also block Review before you connect. |
| `AGENTAVOW_DENY_BELOW=60` | Also block any server scoring below this. |
| `AGENTAVOW_FAIL_CLOSED=1` | Block when there's no answer. |
| `AGENTAVOW_DOCKER_PROFILE=id` | The profile to read if the gateway's command line can't be read. |
| `AGENTAVOW_DOCKER_GATEWAY_TOOLS=allow` | Let the gateway tools above run. They are then not checked. |
| `AGENTAVOW_GATE=off` | Turn the check off. |
| `AGENTAVOW_CACHE_DIR=dir` | Where answers are cached (default `~/.cache/agentavow`). |

## What leaves your machine

One request to `https://agentavow.com/api/v1/public/scan` per image or URL per hour. Tool names, arguments and results are never sent. The first check of a server AgentAvow hasn't seen before can take a few seconds; until there's an answer, the call runs (or is blocked with `AGENTAVOW_FAIL_CLOSED=1`), and AgentAvow is asked again on the next call. A call waits at most about 12 seconds for answers.

The agent sees only the answer, the score and a link to the report, not the report's reasons, which quote the checked server's own text.

## Limits

- It checks the server's published image or URL, not what the server does at run time.
- The profile comes from the gateway's command line, read with `ps`. If that can't be read, it reads `AGENTAVOW_DOCKER_PROFILE` or `default`, and the gateway log says so once a day.
- A gateway running inside a container (`DOCKER_MCP_IN_CONTAINER=1`) has no profile database next to it; calls then run unchecked, or are blocked with `AGENTAVOW_FAIL_CLOSED=1`.
- The allow list is an environment variable. Anyone who can restart your gateway can change it, including an agent with shell access to the machine.
