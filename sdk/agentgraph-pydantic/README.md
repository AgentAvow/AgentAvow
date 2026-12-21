# agentavow-pydantic

AgentAvow checks MCP servers, packages and skills before your AI agent connects to
them. You get a clear answer (Safe to connect, Review before you connect or Do not
connect), the reason, and two scores: trust and adoption.

`agentavow-pydantic` checks a GitHub repo before a PydanticAI agent runs its tools,
calls its code or loads it as an MCP server. No AgentAvow account needed.

Formerly `agentgraph-pydantic`. The import module keeps its old name
(`import agentgraph_pydantic`).

**Status:** early. [Feedback welcome](https://github.com/AgentAvow/AgentAvow/issues).

## Install

```bash
pip install agentavow-pydantic
```

## Quick start

```python
from agentgraph_pydantic import TrustGuard, check_trust

# One check
result = await check_trust("crewAIInc/crewAI")
print(result.decision, f"{result.score}/100", result.reason)

# A reusable guard with a minimum tier
guard = TrustGuard(min_tier="standard")
result = await guard.check("owner/repo")
if not result.allowed:
    raise ValueError(f"AgentAvow: {result.reason}")
```

`result.allowed` is false when the repo reads Do not connect, or when its trust score
falls below `min_tier`.

## API

### `check_trust(repo, min_tier="standard") -> TrustResult`

One trust check.

### `TrustGuard(min_tier, api_url=None, timeout=30.0)`

A reusable guard. Call `await guard.check(repo)` to check a repo.

### `TrustResult`

| Field | Type | Description |
|-------|------|-------------|
| `repo` | `str` | The repo checked |
| `allowed` | `bool` | Whether the repo passes: not Do not connect, and at or above the minimum tier |
| `decision` | `str` | The answer: `safe` (Safe to connect), `review` (Review before you connect) or `do_not_connect` (Do not connect); empty when the check didn't finish |
| `score` | `int` | Trust score, 0-100 |
| `tier` | `str` | Trust tier for the score (verified, trusted, standard, minimal, restricted) |
| `reason` | `str` | Why: the answer first, then the tier rule |
| `category_scores` | `dict[str, int]` | Score per category |
| `grade` | `str` | Deprecated, kept for existing callers. Read `decision` and `score` |

The adoption score (0-100, how widely a tool is relied on) is on the tool's report at
agentavow.com and from `GET /api/v1/public/scan/{owner}/{repo}/adoption`.

## Documentation

Full docs at [agentavow.com/docs](https://agentavow.com/docs).

## Contributing

This package is early. Issues, feedback and PRs are welcome.
