# AgentAvow

AgentAvow checks MCP servers, packages and skills before your AI agent connects to them. You get a clear answer (**Safe to connect**, **Review before you connect** or **Do not connect**), the reason, and two scores: trust and adoption.

**[Check a tool now](https://agentavow.com/check)**: paste a server URL, a package or a GitHub repo. Free. No account.

[![AgentAvow Trust](https://agentavow.com/api/v1/public/scan/AgentAvow/AgentAvow/badge)](https://agentavow.com/check/AgentAvow/AgentAvow)
[![PyPI - agentavow-trust](https://img.shields.io/pypi/v/agentavow-trust?label=agentavow-trust&color=blue)](https://pypi.org/project/agentavow-trust/)

![AgentAvow catching a changed MCP tool definition](https://raw.githubusercontent.com/AgentAvow/AgentAvow/main/demos/rugpull/media/rugpull-demo.gif)

## What this repo holds

This repo holds the parts of AgentAvow you install, run in CI or build on. The scanner, the API and agentavow.com aren't open source. We develop them in a private repository, and their current code isn't here.

| Folder | What it is |
|---|---|
| [plugins/agentavow-trust/](plugins/agentavow-trust/) | The Claude Code plugin (MIT). [.claude-plugin/](.claude-plugin/) is its marketplace. |
| [sdk/](sdk/) | Published packages: the stdio MCP server [sdk/mcp-server/](sdk/mcp-server/) (MIT), the npm gates [sdk/js/](sdk/js/) (MIT), the Python gates [sdk/python-gates/](sdk/python-gates/) (MIT) and older clients. |
| [integrations/](integrations/) | Claude Code hook scripts, a Codex skill, an Open Policy Agent policy, a LiteLLM guardrail and a Docker MCP Gateway interceptor. |
| [github-action/](github-action/), [local-scan-action/](local-scan-action/) | GitHub Actions that check a repo and can fail a build on Do not connect. |
| [gitlab/](gitlab/), [bitbucket/](bitbucket/), [azure-devops/](azure-devops/) | The same check for GitLab CI, Bitbucket Pipelines and Azure Pipelines. |
| [docs/standards/](docs/standards/), [docs/conformance/](docs/conformance/), [docs/protocol/](docs/protocol/) | Open specs and test vectors, each with a verifier you can run offline. |
| [docs/api/openapi.json](docs/api/openapi.json) | The public REST API document. |
| [docs/keys/](docs/keys/) | Our signing key thumbprints and the key revocation record, a second place to check them. |
| [demos/rugpull/](demos/rugpull/) | A recorded demo, with its code, of a tool definition that changes after you connect it. |

## Add it to Claude

**Claude Code plugin.** It checks your MCP servers when a session starts, and checks a new server or package before Claude adds it. On Do not connect, Claude Code asks before you install it, and stops calls to a server that's already connected, unless you allow that server.

```
/plugin marketplace add AgentAvow/AgentAvow
/plugin install agentavow-trust@agentavow
```

Then try `/scan npm chalk`. [What the plugin reads and what leaves your machine](plugins/agentavow-trust/README.md#what-the-hook-reads-and-what-leaves-your-machine).

**Connector only.** In Claude, add AgentAvow from the [connector directory](https://claude.ai/directory/connectors/agentavow). In Claude Code without the plugin:

```
claude mcp add --transport http agentavow https://agentavow.com/mcp
```

## Add it to ChatGPT and Codex

AgentAvow is in the [ChatGPT plugin directory](https://chatgpt.com/plugins/plugin_asdk_app_6ac830ccc2d48191ac27974dec7d8344). There is also [a plugin for Codex](https://agentavow.com/codex).

## Other MCP clients and CI

The hosted MCP server is `https://agentavow.com/mcp` (Streamable HTTP, read-only, no sign-in). For a local stdio server, run `pip install agentavow-trust`; [sdk/mcp-server/](sdk/mcp-server/) has the setup.

To fail a build on Do not connect, use the [GitHub Action](github-action/) or the templates for [GitLab](gitlab/), [Bitbucket](bitbucket/) and [Azure DevOps](azure-devops/).

Every answer on agentavow.com is signed. You can [verify the signature offline](https://agentavow.com/docs/verify-attestations).

## Issues and pull requests

Report a bug in anything here, or a wrong answer for a tool, in [Issues](https://github.com/AgentAvow/AgentAvow/issues). Pull requests are welcome in the folders listed in [CONTRIBUTING.md](CONTRIBUTING.md). Report a security problem privately to admin@agentavow.com, not in a public issue.

## License

The plugin, the MCP server and the npm and Python gates are open source under MIT. The scanner isn't open source, and its current code isn't in this repo. A folder with its own license file is covered by that license:

- [plugins/agentavow-trust/](plugins/agentavow-trust/), [sdk/mcp-server/](sdk/mcp-server/), [sdk/js/](sdk/js/) and [sdk/python-gates/](sdk/python-gates/): MIT. Other packages in [sdk/](sdk/) carry their own license files.
- [docs/standards/](docs/standards/): Apache-2.0 and CC BY 4.0; see [CONTRIBUTING.md](CONTRIBUTING.md).
- Everything else in this repo: you can read and evaluate it, and all other rights are reserved. See [LICENSE](LICENSE).
