# AGENTS.md

Guidance for coding agents (and people) working in this repository. When a file and this
page disagree, the file wins.

This repo holds AgentAvow's plugin, SDKs, CI templates, integrations and open standards.
The service behind agentavow.com is developed in a private repository; its code is not
here. `main` is published from that repository by an export, so don't rewrite history,
force-push or push to `main` directly. Changes come in as pull requests.

## Layout

- `plugins/agentavow-trust/` the Claude Code plugin (MIT). `.claude-plugin/marketplace.json` lists it.
- `integrations/claude-code/` copies of the plugin's hook scripts for a manual install. They must stay byte-identical to `plugins/agentavow-trust/scripts/`.
- `integrations/` also holds `openai-plugin/` (the Codex skill), `opa/` (an Open Policy Agent policy), `litellm/` and `docker-mcp-gateway/`.
- `sdk/` published packages: `mcp-server/` (the `agentavow-trust` stdio MCP server, MIT), `js/` (the npm gates), `python-gates/` (the `agentavow-gates` PyPI package, MIT) and older clients. See `sdk/PUBLISHING.md`.
- `github-action/`, `local-scan-action/` GitHub Actions. `gitlab/`, `bitbucket/`, `azure-devops/` CI templates around the scanner image `ghcr.io/agentavow/scanner`.
- `docs/standards/` open specs and test vectors (Apache-2.0 / CC BY 4.0). Each vector folder has `generate.mjs` and `verify.mjs`. `docs/conformance/` and `docs/protocol/` hold more fixtures and specs.
- `docs/api/openapi.json` the public REST API document. It is generated from the service; don't edit it by hand.
- `demos/rugpull/` a recorded rug-pull demo and its code. Its scan step needs the private scanner.

Only the standards folders, `plugins/agentavow-trust/` and `sdk/python-gates/` take
outside contributions (`CONTRIBUTING.md`).

## Checks

`.github/workflows/public-ci.yml` runs these on every pull request, one job per
folder. `bash .github/scripts/public-checks.sh all` runs them all locally (OPA needs
`opa` on your PATH outside Linux). By hand:

```bash
# npm gates (Node 22)
cd sdk/js && npm ci && npm test

# stdio MCP server (Python 3.10 and 3.12)
cd sdk/mcp-server && pip install -e ".[dev]" && pytest -q tests

# Python gates (Python 3.10 and 3.12)
cd sdk/python-gates && pip install -c ci-constraints.txt -e ".[test,langchain,claude-agent-sdk]" ruff
ruff check . && pytest -q

# OPA policy
opa check integrations/opa/policy integrations/opa/examples
opa test -v integrations/opa/policy integrations/opa/examples

# Standards vectors (Node 24 for the post-quantum set)
cd docs/standards/tool-manifest-digest-vectors-v1 && node generate.mjs && node verify.mjs
```

`generate.mjs` must reproduce the vector file byte for byte, and `verify.mjs` must pass.

## Rules

- **Pushing to `main` releases things.** The plugin reaches everyone who has it
  installed, and changes to `sdk/mcp-server/` and `plugins/agentavow-trust/` are
  mirrored to their own repos. Everything goes through a pull request.
- **Never push to the `directory` branch.** It is the edition the Anthropic directory
  lists, and only the owner updates it.
- **Plugin version bumps** change every one of these together: `version` in both
  `plugins/agentavow-trust/.claude-plugin/plugin.json` and
  `plugins/agentavow-trust/.codex-plugin/plugin.json`, `plugins[0].version` in
  `.claude-plugin/marketplace.json`, and `__version__` in the plugin's hook scripts and
  their copies in `integrations/claude-code/`.
- **Security problems go to admin@agentavow.com**, not to an issue, a pull request or a
  commit message. Don't publish ways to get past a check.
- **Commits for outside contributions** use DCO sign-off (`git commit -s`).
- Never commit secrets.
