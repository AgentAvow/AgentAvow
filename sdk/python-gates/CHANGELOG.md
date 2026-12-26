# Changelog

## 0.2.0 (2026-12-25)

**If you gave the gate in 0.1.0 a repo or package address that holds a login or key, change that login or key.** 0.1.0 sent such an address whole to agentavow.com and repeated it in the reason for a refused call. 0.2.0 doesn't. It concerns addresses written as `github:…` or `owner/repo…` (such as `github:https://<token>@github.com/owner/repo`) and as `npm:…`, `pypi:…`, `crates:…`, `docker:…` or `huggingface:…` (such as `npm:https://<user>:<token>@host/x.tgz`). In the URL of an MCP server, 0.1.0 already cut the login and the query before sending; the OpenAI Agents gate could still show them in the error for a refused server.

**A gate can now stop calls that ran before.** That is why this is a minor version.

- **`fail_closed` decides about a server at a private address** (`localhost`, `10.x`, `*.ts.net`, `*.nip.io` and the like, also when it is open to the internet). AgentAvow doesn't look those up, so such a server has no answer (outcome `unscanned`): with the default, `True`, its calls are refused. `False` runs them with a warning, and also lets every other server's calls run while AgentAvow is down. To allow one server only, or to check it as the package it runs, see "Servers at a private address" in the README.
- With `fail_on="none"`, a response whose answer the gate doesn't know (such as `not_checked`) ran when its score and findings were fine. Now it counts as no answer, so `fail_closed` decides, and the default refuses the call (outcome `api_error`). **What to set instead:** `fail_closed=False` runs it with a warning.
- `fail_closed=False` never lets a call run against what the response does say: beside an unknown answer, a low score, a finding in `block_on`, an `effective_decision` that fails `fail_on` or a changed tool definition still stops it.
- With `fail_on` left at its default, such a response was already refused (outcome `no_decision`). It still is, now as `api_error`. With `fail_closed=False` it now runs with a warning when nothing speaks against it; before, it was refused.

Also in this version, cleaner input and output. No option, class or function was removed.

- **Addresses and names are cleaned before a lookup.** An MCP server is looked up by scheme, host and path, a package or repo by a name its registry (or GitHub) would take. A private address, and anything that isn't a name, is not looked up. An AgentAvow you run yourself (`base_url`) can check servers in your own network. The README lists the rules.
- **Text quoted from a tool prints on one line of plain text** in every reason and warning: the reason AgentAvow gives, an API error and a tool's own name. Line breaks, terminal escape codes, invisible and right-to-left characters, Markdown links and bold marks go, and a long text is cut (400 characters, 160 for a name). `GateDecision.tool_name` is still the exact name.
- A finding counts as a known-malicious dependency only when its name starts with "known-malicious". Before, a finding whose name held a path such as `tests/malicious_sample/` could block a tool.
- The reasons and warnings say "check" and "answer", not "grade": "AgentAvow could not check {server}" (was "could not grade"), "its trust score is below the floor of 51 (40/100, …)" (was "graded 40/100, below the floor of 51"), "maps to no server for AgentAvow to check" (was "maps to no graded server"). A script that matched the old text needs updating.
- The Documentation link on PyPI points to https://agentavow.com/docs/gate-on-the-answer.

## 0.1.0 (2026-12-11)

- First release: tool-call gates for LangChain, Google ADK, the Claude Agent SDK, the OpenAI Agents SDK and the LiteLLM proxy.
