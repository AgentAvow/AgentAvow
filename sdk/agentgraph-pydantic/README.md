# agentavow-pydantic (retired)

**This package is retired, and 0.3.1 is its last version. It sends nothing to AgentAvow and
refuses every tool.** Use [agentavow-gates](https://pypi.org/project/agentavow-gates/) instead.
Both did the same check, so we now look after one.

**If you gave an earlier version a repo address that holds a login or key, change that login or
key.** Up to 0.3.0, also under the old name `agentgraph-pydantic`, the package sent that text whole
to AgentAvow.

## What to use instead

`agentavow-gates` needs Python 3.10 or newer. It has no ready-made step for PydanticAI, so call the
gate before your agent runs the tool:

```bash
pip install agentavow-gates
```

```python
from agentavow_gates import ToolGate

gate = ToolGate(fail_on="review")   # stops Review before you connect and Do not connect
decision = await gate.acheck("my_tool", "owner/repo")
if not decision.allow:
    raise ValueError(decision.reason)
```

## What your code does until then

It still imports and runs. `check_trust` and `TrustGuard.check` answer `allowed=False`, and the
`reason` says that this package is retired. The same sentence goes to your log once.
