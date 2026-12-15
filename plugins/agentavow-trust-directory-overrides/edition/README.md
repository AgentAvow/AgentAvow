# AgentAvow Trust (directory edition)

This directory edition checks a server, package or repo when you run
`/agentavow-trust:scan <target>` or ask Claude to use the AgentAvow tools. For automatic
checks before every install, get the full version at https://agentavow.com/claude-code.
Each /agentavow-trust:scan result ends with one line pointing to the full AgentAvow plugin
at agentavow.com/claude-code.

Every result leads with one of three answers and its reason: **Safe to connect**,
**Review before you connect** or **Do not connect**. Under it are two scores: a 0-100
trust score with the findings behind it, and an adoption score built from real usage
(downloads, stars, installs). Every result is signed (Ed25519) and can be verified
offline. Scanning is free and needs no account.

## What this edition contains

- The AgentAvow connector, declared in `.mcp.json`. Its tools are read-only.
- The `/agentavow-trust:scan` command.

It is plain Markdown and JSON: nothing runs on your machine. What leaves your machine
is the server URL, package name or repo you ask about.

## Links

- Privacy: https://agentavow.com/legal/privacy
- Terms: https://agentavow.com/legal/terms
- Security reports: security@agentavow.com
- License: MIT (see `LICENSE.md`)
