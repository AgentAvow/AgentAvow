# Publishing the AgentAvow packages

The owner publishes, in their own terminal. A token is never handed to an agent, never put
in a file, and deleted or scoped to one project afterwards.

| Package | Folder |
|---|---|
| `agentavow-sdk` (PyPI) | `sdk/` itself: `sdk/pyproject.toml` and `sdk/agentgraph_sdk/`. **Not** `sdk/python/`, which is retired and was never published. |
| `agentavow-gates` (PyPI) | `sdk/python-gates/` |
| `agentavow-trust` (PyPI, the MCP server) | `sdk/mcp-server/` |
| `agentavow-trust` (npm) | `sdk/js/` |

Retired: `agentavow-agt` 0.2.3 (`sdk/agentgraph-agt/`), `agentavow-pydantic` 0.3.1
(`sdk/agentgraph-pydantic/`) and `agentavow-bridge-langchain`, `-crewai` and `-autogen` 0.2.3
(`sdk/bridges/`) are last versions. They send nothing. Publish no other version of them.

`agentgraph-sdk` and `agentgraph-trust` on PyPI are pointers from `sdk/legacy/`.

---

## Python gates → PyPI (`agentavow-gates`, MIT)

The LangChain, Google ADK, Claude Agent SDK, OpenAI Agents SDK and LiteLLM gates
(`sdk/python-gates/`). The name `agentavow-gates` was free on PyPI on 2026-12-11.
`agentavow-trust` on PyPI is the MCP server (`sdk/mcp-server/`); don't publish the
gates under it. The owner publishes this one too; the token is never handed over.

**1. Token (one time):** pypi.org → Account settings → **API tokens** → **Add API
token**. For the first upload the project doesn't exist yet, so the scope has to be
**Entire account**. After the first upload, delete that token and make one scoped to
the `agentavow-gates` project.

**2. Build and upload** (from the repository root, on an up-to-date `main`):

```bash
cd sdk/python-gates
rm -rf dist
python3 -m pip install --upgrade build twine
python3 -m build                       # dist/agentavow_gates-<version>.tar.gz + .whl
python3 -m twine check dist/*
read -s PYPI_TOKEN                     # paste the pypi-… token; nothing is shown
TWINE_USERNAME=__token__ TWINE_PASSWORD="$PYPI_TOKEN" python3 -m twine upload dist/*
unset PYPI_TOKEN
```

**3. Verify** (a couple of minutes later, in a fresh venv):

```bash
python3 -m venv /tmp/gates-check && /tmp/gates-check/bin/pip install "agentavow-gates[langchain]"
/tmp/gates-check/bin/python -c "import agentavow_gates; print(agentavow_gates.__version__)"
```

**Next release:** bump `version` in `sdk/python-gates/pyproject.toml` and `__version__`
in `sdk/python-gates/src/agentavow_gates/core.py` (a test checks they agree), merge,
then repeat step 2. PyPI never accepts the same version twice. After the first upload,
change the "Where each integration stands" row in
`web/src/rebrand/docs/gate-on-the-answer.md` to "Shipped (<version>)".

---

## Python SDK → PyPI (`agentavow-sdk`)

The same three steps in `sdk/`, with a token scoped to the `agentavow-sdk` project. Build in
a clean checkout, and look at the list of files in the archive before the upload:

```bash
cd sdk
rm -rf dist
python3 -m build
tar -tzf dist/agentavow_sdk-*.tar.gz   # agentgraph_sdk/, README.md, CHANGELOG.md, pyproject.toml
python3 -m twine check --strict dist/*
```

**Next release:** bump `version` in `sdk/pyproject.toml` and `__version__` in
`sdk/agentgraph_sdk/__init__.py`, and write the entry in `sdk/CHANGELOG.md`.

---

## CLI and JS gates → npm (`agentavow-trust`)

`npm login`, then in `sdk/js/`: `npm pack --dry-run` to see the files, and `npm publish`.
Bump `version` in `sdk/js/package.json` first, and write the entry in `sdk/js/CHANGELOG.md`.
Run `npm logout` afterwards.

---

## After publishing

Install the package fresh in an empty folder and look at its version. PyPI and npm never
take the same version twice: a mistake is fixed with the next number.
