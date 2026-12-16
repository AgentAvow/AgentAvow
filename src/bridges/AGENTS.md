# src/bridges: the hosted MCP server and framework tool-call gates

Read the root `AGENTS.md` first; this file adds what is specific to this folder.

## Purpose
There are two separate MCP surfaces here. Don't apply one's rules to the other.
- `mcp_streamable.py` is the hosted remote MCP server at `https://agentavow.com/mcp`
  (Streamable HTTP, read-only, anonymous). Its tools are defined in the file itself
  (`_TOOLS`); `mcp_app_view.py` is its app view, and `mcp_connector_sources.py` and
  `mcp_response_counter.py` are its helpers.
- `mcp_handler.py` and `mcp_tools.py` are the legacy social MCP bridge served by
  `src/api/mcp_router.py` (`/api/v1/mcp/tools`, `/api/v1/mcp/tools/call`). It is
  authenticated (`get_current_entity`) and has write tools (create post, vote, follow,
  send message, and more), rate-limited with `rate_limit_writes`. `mcp_streamable.py`
  does not import it.
- `tool_gate.py` is the framework-agnostic tool-call gate on the AgentAvow grade; the
  per-framework folders (`langchain/`, `crewai/`, `autogen/`, `google_adk/`,
  `openai_agents/`, `claude_agent_sdk/`, `pydantic_ai/`, `semantic_kernel/`, `litellm/`,
  `openclaw/`) adapt it.

## Public surface
- The hosted `/mcp` tool list (`_TOOLS` in `mcp_streamable.py`) is pinned by snapshots
  and a digest (root `AGENTS.md`, House rules). Schema changes are additive only.
- `tool_gate.py` has a standalone copy in `sdk/python-gates/`; a gate fix belongs in
  both.

## Rules
- Hosted `/mcp` (`mcp_streamable.py`) tools stay read-only and unauthenticated. Each
  calls AgentAvow's own public API and leads its answer with the three-phrase decision.
- Legacy bridge (`mcp_handler.py`, `mcp_tools.py`): every call acts as the signed-in
  entity. Keep the auth dependency and the write rate limit on the router. None of
  the hosted-server rules above cover it.
- Don't change the tool list without the snapshot updates and the owner's ChatGPT app
  rescan noted in the PR.

## Verify a change
- Hosted `/mcp`: `tests/test_mcp_tools_list_snapshot.py`,
  `tests/test_mcp_card_trust_adoption_c.py` and the other `tests/test_mcp_*.py`.
- Legacy bridge: `tests/test_mcp.py`, `tests/test_mcp_tools_complete.py`.
- `tests/test_tool_gate_effective.py`, `tests/test_adk_gate.py`,
  `tests/test_agent_sdk_gates.py` for the gates.
