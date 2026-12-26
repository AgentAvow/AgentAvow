# agentavow-bridge-langchain (retired)

**This package is retired, and 0.2.3 is its last version. It sends nothing to AgentAvow and stops
every tool it guards.** Use [agentavow-gates](https://pypi.org/project/agentavow-gates/) instead.
Both did the same check, so we now look after one.

**If you gave an earlier version a repo address that holds a login or key, change that login or
key.** Up to 0.2.2, also under the old name `agentgraph-bridge-langchain`, the package sent that
text whole to AgentAvow.

## What to use instead

`agentavow-gates` needs Python 3.10 or newer and LangChain 1.x:

```bash
pip install "agentavow-gates[langchain]"
```

```python
from langchain.agents import create_agent
from agentavow_gates.langchain import AgentAvowGate

gate = AgentAvowGate(
    tool_to_server={"wikipedia": "langchain-ai/langchain"},  # the tool's name, and its repo
    fail_on="review",   # stops Review before you connect and Do not connect
)
agent = create_agent(model, tools=tools, middleware=[gate])
```

To register an agent, use `register_agent` in
[agentavow-sdk](https://pypi.org/project/agentavow-sdk/).

## What your code does until then

It still imports and runs.

- A tool behind `trust_gated_tool` or `trust_gate_tools` isn't run. The model gets a sentence that
  says this package is retired.
- `check_trust` and `TrustGuard.check` answer `allowed=False` with that `reason`.
- `register_agent` and `register_graph` raise `httpx.ConnectError`, as they did when AgentAvow
  couldn't be reached.
- The sentence also goes to your log once.
