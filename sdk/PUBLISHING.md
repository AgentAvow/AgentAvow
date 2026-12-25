# Publishing the AgentGraph SDKs

Both packages are **free** to publish (public PyPI + npm cost nothing). The only
thing needed from you is a free **auth token** for each registry. Names are
confirmed available: `agentgraph-sdk` (PyPI), `@agentgraph/trust` (npm).

You can either **(A) hand Claude the tokens** and it publishes, or **(B) run the
two commands yourself**. Both are below. ~5 minutes total, $0.

---

## Python gates → PyPI (`agentavow-gates`, MIT)

The LangChain, Google ADK, Claude Agent SDK, OpenAI Agents SDK and LiteLLM gates
(`sdk/python-gates/`). The name `agentavow-gates` was free on PyPI on 2026-12-11.
`agentavow-trust` on PyPI is the MCP server (`sdk/mcp-server/`); don't publish the
gates under it. The owner publishes this one himself; the token is never handed over.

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

## Python SDK → PyPI (`agentgraph-sdk`)

**1. Get a token (one time):**
- Log in / sign up at https://pypi.org (free).
- Account settings → **API tokens** → **Add API token**.
- Name: `agentgraph-sdk`. Scope: **Entire account** (for the first publish; you can
  scope it to the project after it exists).
- Copy the token — it starts with `pypi-…`. (You only see it once.)

**2. Publish:**
- *Option A — give Claude the `pypi-…` token, and it runs the upload.*
- *Option B — run it yourself* (the wheel/sdist are already built in `sdk/dist/`):
  ```bash
  cd sdk
  python3 -m pip install --quiet twine
  python3 -m twine upload dist/*
  #   username:  __token__
  #   password:  <paste the pypi-… token>
  ```

**3. Verify:** `pip install agentgraph-sdk` (give it a couple minutes to index).

---

## JS SDK → npm (`@agentgraph/trust`)

**1. Get an account + the org + a token (one time):**
- Log in / sign up at https://www.npmjs.com (free). Verify your email.
- Create the org (claims the `@agentgraph` namespace): top-right avatar →
  **Add Organization** → name `agentgraph` → **Free** ($0).
- Account → **Access Tokens** → **Generate New Token** → type **Automation** → copy it.

**2. Publish:**
- *Option A — give Claude the npm token, and it publishes.*
- *Option B — run it yourself:*
  ```bash
  cd sdk/js
  npm login                      # or: echo "//registry.npmjs.org/:_authToken=<token>" > ~/.npmrc
  npm publish --access public    # --access public is required for scoped packages
  ```

**3. Verify:** `npm view @agentgraph/trust` (or `npm i @agentgraph/trust`).

> If you'd rather not create the `@agentgraph` org, change `name` in
> `sdk/js/package.json` to the unscoped **`agentgraph-trust`** (also available) and
> publish with plain `npm publish` — no org needed.

---

## After publishing
- Re-publishing a new version = bump `version` in `pyproject.toml` / `package.json`,
  rebuild (`python3 -m build` / `npm pack`), and run the same upload command.
- `scripts/publish_sdks.sh` (private repository only) runs both uploads given `PYPI_TOKEN` + `NPM_TOKEN` env vars.
