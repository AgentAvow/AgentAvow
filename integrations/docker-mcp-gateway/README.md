# AgentAvow check for the Docker MCP Gateway

An interceptor for the [Docker MCP Gateway](https://github.com/docker/mcp-gateway) (`docker mcp gateway run`). Before the gateway runs a tool, the interceptor looks up the AgentAvow answer for the server the tool belongs to. If the answer is **Do not connect**, it stops the call and the agent gets the reason instead of the tool's result. Anything else runs as normal.

A blocked call comes back to the agent as a tool error like this:

```
AgentAvow blocked 'bad-server__run' on bad-server (evil/bad-server): Do not connect (one critical finding) · 12/100. Not run. The person running this Docker MCP Gateway can review the report and allow this server. Report: https://agentavow.com/check/evil/bad-server
```

It is one Python file with no dependencies (Python 3.9 or later).

## Set up

1. Turn on server prefixes, so each tool name says which server it comes from (`<server>__<tool>`). The interceptor needs this to know which server to check.

   ```sh
   docker mcp feature enable tool-name-prefix
   ```

2. Save `agentavow_docker_gate.py` somewhere on the machine that runs the gateway, and start the gateway with it as a `before` interceptor:

   ```sh
   docker mcp gateway run \
     --interceptor 'before:exec:python3 /path/to/agentavow_docker_gate.py'
   ```

Without step 1 every call still runs, and the gateway log gets one note a day saying calls are not being checked.

## What it decides

| The server's answer | What happens |
|---|---|
| Do not connect | Blocked. The agent sees the reason and a link to the report. |
| Review before you connect | Runs (set `AGENTAVOW_FAIL_ON=review` to block it too). |
| Safe to connect | Runs. |
| No answer yet, not in your catalogs, network error | Runs (set `AGENTAVOW_FAIL_CLOSED=1` to block instead). |

The gateway fails a tool call when an interceptor crashes, so the script catches every error and, by default, lets the call run.

## Which server it checks

The interceptor reads your Docker MCP catalogs (`~/.docker/mcp/catalogs/*.yaml`) and finds the entries whose tools carry that prefix. It checks each one by the GitHub project in its `source:`, else the remote server's `url:`, else its Docker image. If an entry sets its own `prefix:`, both that entry and any server with the same name are checked, and the call is blocked if either would be.

## Settings

All are environment variables of the gateway process. Only the person who starts the gateway can set them.

| Variable | Effect |
|---|---|
| `AGENTAVOW_DOCKER_ALLOW=a,b` | Servers you have reviewed and want to allow anyway. |
| `AGENTAVOW_FAIL_ON=review` | Also block Review before you connect. |
| `AGENTAVOW_DENY_BELOW=60` | Also block any server scoring below this. |
| `AGENTAVOW_FAIL_CLOSED=1` | Block when there's no answer. |
| `AGENTAVOW_GATE=off` | Turn the check off. |
| `AGENTAVOW_DOCKER_CATALOGS=a.yaml:b.yaml` | Read these catalog files instead. |
| `AGENTAVOW_CACHE_DIR=dir` | Where answers are cached (default `~/.cache/agentavow`). |

## What leaves your machine

One request to `https://agentavow.com/api/v1/public/scan` per server per hour, naming the GitHub project, URL or image being checked. Tool names, arguments and results are never sent. The first check of a server that AgentAvow has not seen before can take a few seconds. If it takes longer than 8 seconds, that call runs unchecked and the answer is used from the next call on.

## Limits

- It checks the server's code as published, not what the server does at run time.
- The allow list is an environment variable. Anyone who can restart your gateway can change it, including an agent with shell access to the machine.
- Servers in a catalog without a GitHub source, remote URL or image are not checked.
