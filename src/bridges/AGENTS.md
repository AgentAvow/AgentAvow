# src/bridges: the hosted MCP server and framework tool-call gates

Read the root `AGENTS.md` first; this file adds what is specific to this folder.

## Purpose
- `mcp_streamable.py` is the remote MCP server at `https://agentavow.com/mcp`
  (Streamable HTTP, read-only, anonymous). `mcp_handler.py` and `mcp_tools.py` hold the
  tool handlers it serves; `mcp_app_view.py` the app view.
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
- Tools stay read-only and unauthenticated. Each handler calls AgentAvow's own public
  API and leads its answer with the three-phrase decision.
- Don't change the tool list without the snapshot updates and the owner's ChatGPT app
  rescan noted in the PR.

## Verify a change
- `tests/test_mcp_card_trust_adoption_c.py` and the other `tests/test_mcp_*.py`.
- `tests/test_tool_gate_effective.py`, `tests/test_adk_gate.py`,
  `tests/test_agent_sdk_gates.py` for the gates.
