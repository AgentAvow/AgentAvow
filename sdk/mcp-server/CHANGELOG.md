# Changelog

## 0.7.1 (2026-12-25)

**If you gave versions 0.4.0 to 0.7.0 a URL that holds a login or key (of a server, repo or package, or anything else you pasted), change that login or key.** Those versions could send the whole URL to AgentAvow and repeat it in their output. 0.7.1 doesn't. In detail:

- An MCP server's URL (`scan_mcp_server`): 0.5.0 to 0.6.8.
- A repo or package URL, such as `https://<token>@github.com/owner/repo` (`scan_repo`, `scan_package`; in 0.4.x `check_security` and `check_trust_tier`): 0.4.0 to 0.7.0.
- Any text given to `lookup_identity`, `verify_trust`, `check_interaction_safety` or `get_trust_badge`: 0.4.0 to 0.7.0. (`get_trust_badge` in 0.4.x sent nothing itself, but put the text in a badge link.)

Tool names are unchanged. The input schemas are too, except that `lookup_identity`'s `query` has no `pattern` any more: it refused names with emoji, quotes or other scripts, such as 🦞 ClawBot. The hosted connector still has it. The output schema allows one more value, for the hosted connector: `decision` can be `not_checked` (no answer yet, the first check is still running), and `trust_score` is then null. This server still answers "still checking" as a tool error, and reads an answer it doesn't know as Review before you connect.

- **Addresses and names are cleaned before a lookup.** `scan_package` and `scan_repo` look up only a name the registry or GitHub would take, and `version` only when it reads as one. Anything else, and an MCP server at a private address, gets a "Not sent" answer that says what to pass. `*.ts.net` (Tailscale) and `*.nip.io` count as private, also when the server is open to the internet. A container image may start with `docker.io/`.
- **The identity tools send only what they are made for.** `verify_trust`, `check_interaction_safety` and `get_trust_badge` take an entity's UUID, and `lookup_identity` a `did:web`, a `did:key` or a name. A name can hold any printable character, also in `scan_mcp_server`; it isn't sent when it reads as an address or holds what looks like a key. Anything else gets a "Not sent" answer that doesn't repeat it. An `interaction_type` AgentAvow doesn't know is refused, where it was judged by the bar for `delegate`.
- **A repo whose agent skills have a worse answer now leads with that answer.** Before, `scan_repo` read only the repository's own answer, so it could say Safe to connect for a repo that holds a skill reading Do not connect. Now `decision`, `decision_reason` and the first line give the worse of the two (the API's `effective_decision`), with the skills' trust score, no Certified mark, `verdict` `needs_review` and `verdict_reason` `skill_answer`. It only ever makes an answer stricter. `trust_score` and `tier` stay the repository's signed ones. Two fields appear on such an answer: `repository` ({decision, decision_reason, trust_score}) and `skills` ({decision, trust_score, report_url}). While the repository's first check is still running, the reply says the skills' answer when it is Review before you connect or Do not connect.
- **Text quoted from a checked tool comes back as one line of plain text**, by the same rules as the hosted connector: the reason, a finding's name and place, a version, a deprecation notice, a known compromise, a catalog name and an identity's name. Line breaks, terminal escape codes, invisible and right-to-left characters, Markdown links and bold marks go, and a long text is cut. Ordinary text is unchanged.
- The `initialize` instructions (also the `about` text) say every result can be verified offline, where they said "recomputable offline". A connector named without a URL that cannot be matched now reads "cannot check it from the name alone". The README uses the same words.

## 0.7.0 (2026-12-11)

Catches up with the hosted connector at https://agentavow.com/mcp. Tool names, input schemas and output schemas are unchanged.

**Breaking for clients that parse `content[0]` as JSON: read `structuredContent` or the last text block.** A scan result's first text block is now the answer in words (below).

- `scan_mcp_server` takes a connector or server NAME in `endpoint_url` (for example `DeepWiki`, `Notion`), as the hosted connector does. Common connectors (Notion, Linear, GitHub, DeepWiki, Context7, …) resolve through the same reviewed list of documented endpoints, with no catalog call; anything else is matched against the AgentAvow catalog of scanned MCP servers (`GET /api/v1/public/scan-catalog?surface=mcp&q=<name>`). Only one exact match is scanned: the row's name, the part of its `full_name` after the `/`, or, for rows named by their URL, the label of a plain two-part https host (`mcp.deepwiki.com` → `deepwiki`; a free subdomain such as `*.vercel.app`, a hyphen, punycode, a non-ASCII label or a suffix like `.co.uk` never counts) must equal the name. Otherwise you get up to five candidates with their URLs, and nothing is scanned. A server found by name gets a line before the answer, "Matched '<name>' by name to <catalog name> (<url>) in the AgentAvow catalog. If that is not the server you connected, pass its URL.", and a `matched_by_name` field ({query, name, url}).
- MCP URLs are cut to scheme, host and path before they leave your machine: a `user:pass@`, the query string (`?api_key=…`), the fragment and `;params` are dropped. A URL whose path or host itself looks like a key or token is not sent at all. The rule is a copy of `public_endpoint` from the MIT `agentavow-gates` package. Input that looks like a URL is never sent to the catalog search as text: anything with `://`, `/`, `?`, `#`, `@` or `=`, an `mcp:` prefix, or a bare host (`mcp.example.com/mcp?api_key=…`) is read as `https://…` and cut the same way. A scheme other than http or https (`wss://`) is refused with "pass the full https URL", and so is a name that looks like a key or token.
- Each scan answer now starts with a text block in words: the answer phrase and its reason first, then both scores, trust and adoption ("Review before you connect — one high finding: … Trust 85/100 (tier trusted). Adoption 58/100 (697.6M downloads/wk)."), then the top finding and the report link. The JSON result follows as the last text block, unchanged apart from the new fields below, and `structuredContent` is the same object.
- New `adoption` field ({count, unit, score_0_100}, or null) on `scan_repo` and `scan_package` results, from the public adoption API, the same shape the hosted connector returns. A hosted MCP endpoint has no downloads or stars, and the text says so. Adoption never changes the answer.
- On a Review before you connect or Do not connect answer for a tool AgentAvow can watch (a GitHub repo, an npm, PyPI or Docker package, or an MCP server), the text ends with "Get an email if this tool changes or its answer moves: Watch it → <report link>". At most once per tool per day on this machine, kept in `watch-shown.json` under `$XDG_CACHE_HOME/agentavow-mcp/` (default `~/.cache/agentavow-mcp/`; `%LOCALAPPDATA%\agentavow-mcp\` on Windows). No line when that file cannot be written. The link's `utm_source` names the MCP client from `clientInfo` when it is a known one (claude-code, cursor, vscode, codex, …), else `pypi-mcp`. `AGENTAVOW_NO_WATCH_LINE=1` turns the line off.

## 0.6.8 (2026-12)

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
