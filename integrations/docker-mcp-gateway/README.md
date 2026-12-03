# AgentAvow check for the Docker MCP Gateway

An interceptor for the [Docker MCP Gateway](https://github.com/docker/mcp-gateway) (`docker mcp gateway run`). Before the gateway runs a tool, the interceptor looks up the AgentAvow answer for the server the tool belongs to. If the answer is **Do not connect**, it stops the call and the agent gets the reason instead of the tool's result. Anything else runs as normal.

A blocked call comes back to the agent as a tool error like this:

```
AgentAvow blocked this call to 'bad-server': Do not connect · 12/100. Not run. The person running this Docker MCP Gateway can review the report and allow this server. Report: https://agentavow.com/check/pkg/docker/evil/bad-server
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

The interceptor reads your Docker MCP catalogs (`~/.docker/mcp/catalogs/*.yaml`) and finds every entry whose tools could carry the call's name: the gateway names them `<prefix>__<tool>`, where the prefix is the entry's `prefix:` or its name. It checks what the gateway runs for each of those entries: the remote server's `url:`, or else its Docker image. If `source:` names a whole GitHub repo, that is checked too. `source:` is never checked on its own, because the gateway doesn't read it. The call is blocked if any of these would be.

The gateway's own tools that run other servers' tools are checked too:
- `mcp-exec`: the tool it is asked to run.
- `code-mode`: every server it names. The `code-mode-<name>` tool it creates is checked against those same servers.
- `mcp-add`: the server it adds.

`mcp-activate-profile` can't be checked, so it runs unless `AGENTAVOW_FAIL_CLOSED=1`.

## Settings

All are environment variables of the gateway process. Only the person who starts the gateway can set them.

| Variable | Effect |
|---|---|
| `AGENTAVOW_DOCKER_ALLOW=a,b` | Catalog entry names you have reviewed and want to allow anyway. Another entry that uses the same prefix is still checked. |
| `AGENTAVOW_FAIL_ON=review` | Also block Review before you connect. |
| `AGENTAVOW_DENY_BELOW=60` | Also block any server scoring below this. |
| `AGENTAVOW_FAIL_CLOSED=1` | Block when there's no answer. |
| `AGENTAVOW_GATE=off` | Turn the check off. |
| `AGENTAVOW_DOCKER_CATALOGS=a.yaml:b.yaml` | Read these catalog files instead. |
| `AGENTAVOW_CACHE_DIR=dir` | Where answers are cached (default `~/.cache/agentavow`). |

## What leaves your machine

One request to `https://agentavow.com/api/v1/public/scan` per image, URL or GitHub project per hour (5 minutes when there's no answer yet). Tool names, arguments and results are never sent. The first check of a server that AgentAvow hasn't seen before can take a few seconds. A call waits at most about 12 seconds for answers; after that it runs unchecked (or is blocked with `AGENTAVOW_FAIL_CLOSED=1`), and the answer is used from a later call on.

The agent sees only the answer, the score and a link to the report, not the report's reasons, which quote the checked server's own text.

## Limits

- It reads catalog YAML files. Newer gateway builds can also keep servers in profiles; servers that are only in a profile are not found (they run, or are blocked with `AGENTAVOW_FAIL_CLOSED=1`). Profile support is still being tested.
- It checks the server's published code, not what the server does at run time.
- The allow list is an environment variable. Anyone who can restart your gateway can change it, including an agent with shell access to the machine.
- Catalog entries written in YAML flow style, or not indented by two spaces, are not read. The gateway log says so once a day.
