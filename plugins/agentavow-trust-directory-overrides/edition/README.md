# AgentAvow Trust (directory edition)

Check whether a tool is safe before your agent connects to it. Ask Claude to check an MCP
server, a package (npm, PyPI, crates, Docker, Hugging Face) or a GitHub repo, or run
`/agentavow-trust:scan <target>`.

Every result leads with one of three answers and its reason: **Safe to connect**,
**Review before you connect** or **Do not connect**. Under it are two scores: a 0-100
trust score with the findings behind it, and an adoption score built from real usage
(downloads, stars, installs). Every result is signed (Ed25519) and can be verified
offline. Scanning is free and needs no account.

## What this edition contains

- The AgentAvow connector, declared in `.mcp.json`. Its tools are read-only.
- The `/agentavow-trust:scan` command.
- The `scan-before-connect` skill, so Claude checks a new server, package or repo
  before adding it.

It is plain Markdown and JSON: nothing runs on your machine. What leaves your machine
is the server URL, package name or repo you ask about. This directory edition checks a
server, package or repo when you ask, or when you ask Claude to add one. Automatic checks
before every install need the full version from https://agentavow.com/claude-code.

## Links

- Privacy: https://agentavow.com/legal/privacy
- Terms: https://agentavow.com/legal/terms
- Security reports: security@agentavow.com
- License: MIT (see `LICENSE.md`)
