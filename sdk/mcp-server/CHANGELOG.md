# Changelog

## 0.6.8 (unreleased; prepared 2026-12-04)

- Listing metadata only, no code change. The PyPI summary says what it answers (Safe to connect, Review before you connect or Do not connect, with a signed 0-100 trust score) and covers agent skills; the PyPI page gets Homepage, Documentation, Repository and Changelog links and keywords. `server.json` for the MCP registry gets `websiteUrl`, `repository` (this MIT mirror) and a shorter description.

## 0.6.7 (2026-11-30)

- Tool definitions now match the hosted server at https://agentavow.com/mcp exactly: the same names, titles, descriptions, annotations, input schemas and output schemas (#494). Before this, the two served different definitions for the same eight tools, so a client that pinned one saw the other as drift. The only field the package leaves out is the remote's `_meta` for its hosted trust-card view.
- New inputs, as on the remote: `scan_repo` takes `owner` separately; `scan_package` takes `version` (or a pin in the name, `chalk@5.3.0`, `requests==2.32.5`); `verify_trust` takes `min_trust` (0-1, default 0.3) and returns `meets_min_trust`; `check_interaction_safety.interaction_type` is required and one of delegate, trade, collaborate or follow.
- The three scan tools declare an output schema and return their result as `structuredContent` too. A failed call comes back with `isError: true`.
- `check_interaction_safety` returns `is_safe` and `risk_level` (`safe` stays), `lookup_identity` returns each match's type, trust score and tier, and `get_trust_badge` returns HTML beside the Markdown.
- A scan the API is still running (HTTP 202) comes back as a tool error, "Still checking <target>; ask again in about N seconds", where it used to read as a Review answer with a trust score of 0.
- Repo owner and name and entity ids are encoded as single URL path segments; the badge HTML escapes its attributes; `verify_trust` refuses a `min_trust` outside 0-1 before calling the API.
- `ping` gets an empty result, and a JSON-RPC batch or other non-object line gets one error answer instead of stopping the server.
- `initialize` answers with the protocol version the client asked for (2024-11-05 through 2025-11-25), where it always said 2024-11-05.

## 0.6.6 (2026-11-15)

- Tool definitions: every tool has a title, every parameter has a description, each description ends with one example call, and all five annotation hints are set explicitly (all read-only). Directory graders (Glama, VerifyMCP) mark the package down for missing parameter descriptions and examples.

## 0.6.5 (2026-10-09)

- `certified_mark` comes from the API's display rule (eligible AND Safe to connect AND a final sandbox result AND score >= 81 AND enough code inspected), where it was "eligible and verdict == safe".

## 0.6.4 (2026-10-08)

- Published release.
