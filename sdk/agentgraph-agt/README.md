# agentavow-agt (retired)

**This package is retired, and 0.2.3 is its last version. It sends nothing to AgentAvow and answers
"unknown" for every agent.** It has no successor. Take it out of your trust providers in the
[Microsoft Agent Governance Toolkit](https://github.com/microsoft/agent-governance-toolkit).

We saw no sign that anyone uses it, so we stopped looking after it.

**Do you hold agents back by their AgentAvow score?** An agent that scored below 0.5 now gets 0.5,
so the toolkit may let it through. Set another rule for it before you update.

**If you gave an earlier version an agent ID that holds a login or key, change that login or key.**
Up to 0.2.2, also under the old name `agentgraph-agt`, the package sent that text whole to
AgentAvow.

## What it answers now

Your code still imports and runs. These are the answers 0.2.2 gave when AgentAvow couldn't be
reached:

| Method | Answer |
|---|---|
| `get_trust_score` | `0.5` |
| `check_sybil` | `risk` "unknown", `confidence` 0.0, and the `reason` |
| `get_trust_circle` | an empty list |
| `verify_identity` | `False` |

One sentence in your log says that the package is retired.

To check a tool before an agent connects to it (an MCP server, a package or a repo), use
[agentavow-gates](https://pypi.org/project/agentavow-gates/).
