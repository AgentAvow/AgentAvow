# agentavow-bridge-crewai (retired)

**This package is retired, and 0.2.3 is its last version. It sends nothing to AgentAvow and stops
every tool it guards.** Use [agentavow-gates](https://pypi.org/project/agentavow-gates/) instead.
Both did the same check, so we now look after one.

**If you gave an earlier version a repo address that holds a login or key, change that login or
key.** Up to 0.2.2, also under the old name `agentgraph-bridge-crewai`, the package sent that text
whole to AgentAvow.

## What to use instead

`agentavow-gates` needs Python 3.10 or newer. It has no ready-made step for CrewAI, so call the
gate at the start of your tool:

```bash
pip install agentavow-gates
```

```python
from agentavow_gates import ToolGate
from crewai.tools import BaseTool

gate = ToolGate(fail_on="review")   # stops Review before you connect and Do not connect

class MySearchTool(BaseTool):
    name: str = "search"
    description: str = "Search the web"

    def _run(self, query: str) -> str:
        decision = gate.check("search", "owner/repo")
        if not decision.allow:
            return decision.reason
        return f"Results for {query}"
```

## What your code does until then

It still imports and runs.

- A tool behind `trust_gated_tool` or `trust_gate_tools` isn't run. The model gets a sentence that
  says this package is retired.
- `check_trust` and `TrustGuard.check` answer `allowed=False` with that `reason`.
- The sentence also goes to your log once.
