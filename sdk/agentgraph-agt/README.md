# agentavow-agt

AgentAvow checks MCP servers, packages and skills before your AI agent connects to
them. You get a clear answer (Safe to connect, Review before you connect or Do not
connect), the reason, and two scores: trust and adoption.

`agentavow-agt` feeds an agent's AgentAvow trust score into the
[Microsoft Agent Governance Toolkit (AGT)](https://github.com/microsoft/agent-governance-toolkit)
as one of its trust signals.

Formerly `agentgraph-agt`. The import module keeps its old name
(`import agentmesh_agentgraph`), and `AgentGraphTrustProvider` still works as another
name for `AgentAvowTrustProvider`.

## Install

```bash
pip install agentavow-agt
```

## Usage

`AgentAvowTrustProvider` implements the external-provider interface AGT's
`TrustEngine` expects. Hand it to the engine:

```python
from agentmesh_agentgraph import AgentAvowTrustProvider

provider = AgentAvowTrustProvider(
    api_url="https://agentavow.com/api/v1",  # the default; pass your own host to override
    api_key=None,                            # optional bearer token for signed-in reads
    timeout=10.0,
)

engine = TrustEngine(external_providers=[provider])   # AGT's engine
score = await engine.get_trust_score("agent-id-here")
```

Or call it directly:

```python
# Trust score, scaled to 0.0-1.0 (0.5 when the agent is unknown or the API can't be reached)
score = await provider.get_trust_score("agent-id-here")

# Sybil-risk estimate from identity verification, linked accounts and community signals
sybil = await provider.check_sybil("agent-id-here")
# -> {"risk": "low" | "medium" | "high" | "unknown", "confidence": 0.0-1.0, ...}

# Direct trust connections (depth-1 ego graph)
circle = await provider.get_trust_circle("agent-id-here")   # list[str] of entity ids

# True when the entity exists and its identity is verified (email, operator link or OAuth)
ok = await provider.verify_identity("agent-id-here")

await provider.close()
```

| Method | Returns | AgentAvow endpoint |
|--------|---------|--------------------|
| `get_trust_score(agent_id)` | `float` 0.0-1.0 | `GET /entities/{id}/trust` |
| `check_sybil(agent_id)` | `dict` (`risk`, `confidence`, `identity_verified`, `external_accounts`, `community_attestations`) | `GET /entities/{id}/trust` |
| `get_trust_circle(agent_id)` | `list[str]` | `GET /graph/ego/{id}?depth=1` |
| `verify_identity(agent_id, credentials=None)` | `bool` | `GET /entities/{id}/trust` |
| `close()` | `None` | closes the HTTP client |

Every method fails soft (default score, `"unknown"` risk, empty circle, `False`) and
logs a warning instead of raising, so a network error never stops AGT.

To check a tool itself (an MCP server, package or repo) before an agent connects to
it, and get the answer with both scores, use the AgentAvow gates
(`pip install agentavow-gates`) or the API at https://agentavow.com/docs.

## License

MIT
