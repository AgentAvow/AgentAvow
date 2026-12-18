#!/usr/bin/env bash
# The public repo's checks, one section at a time:
#
#   bash .github/scripts/public-checks.sh js|mcp-server|python-gates|opa|standards|all
#
# Run it from the repo root, or set PUBLIC_CHECKS_ROOT to it. public-ci.yml runs each
# section as its own job; the private repo runs `all` on the exported tree before
# anything is published.
# Python sections install into their own venvs under $RUNNER_TEMP (or a temp folder),
# so they don't touch the Python that runs them. The OPA section downloads a Linux
# binary when `opa` isn't on PATH.
set -euo pipefail

cd "${PUBLIC_CHECKS_ROOT:-.}"
if [ -n "${RUNNER_TEMP:-}" ]; then
  work="$RUNNER_TEMP/public-checks"
else
  work="$(mktemp -d)"
fi
mkdir -p "$work"
PYTHON="${PYTHON:-python3}"

fresh_venv() {
  rm -rf "$1"
  "$PYTHON" -m venv "$1"
  "$1/bin/python" -m pip install -q --upgrade pip
}

check_js() {
  echo "== sdk/js: npm gate tests"
  (cd sdk/js && npm ci && npm test)
}

check_mcp_server() {
  echo "== sdk/mcp-server: tests, then the built wheel answers tools/list"
  local venv="$work/venv-mcp-server" wheel_venv="$work/venv-mcp-server-wheel"
  fresh_venv "$venv"
  (
    cd sdk/mcp-server
    "$venv/bin/pip" install -q -e ".[dev]" build
    "$venv/bin/python" -m pytest -q -p no:cacheprovider tests
    rm -rf dist
    "$venv/bin/python" -m build
    fresh_venv "$wheel_venv"
    "$wheel_venv/bin/pip" install -q dist/*.whl
  )
  (
    cd "$work"
    printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' \
      | "$wheel_venv/bin/agentavow-trust" | grep -q '"scan_mcp_server"'
  )
}

check_python_gates() {
  echo "== sdk/python-gates: lint, tests, then the tests again on the built wheel"
  local venv="$work/venv-python-gates" wheel_venv="$work/venv-python-gates-wheel"
  fresh_venv "$venv"
  (
    cd sdk/python-gates
    "$venv/bin/pip" install -q -c ci-constraints.txt -e ".[test,langchain,claude-agent-sdk]" ruff build
    "$venv/bin/ruff" check .
    "$venv/bin/python" -m pytest -q -p no:cacheprovider
    rm -rf dist
    "$venv/bin/python" -m build
    fresh_venv "$wheel_venv"
    wheel="$(ls dist/*.whl)"
    "$wheel_venv/bin/pip" install -q -c ci-constraints.txt "${wheel}[test,langchain,claude-agent-sdk]"
    "$wheel_venv/bin/python" -c "import agentavow_gates as g; assert 'site-packages' in g.__file__, g.__file__; print(g.__file__)"
    "$wheel_venv/bin/python" -m pytest -q -p no:cacheprovider tests
  )
}

check_opa() {
  echo "== integrations/opa: policy check and tests"
  local opa_bin
  if command -v opa > /dev/null; then
    opa_bin="$(command -v opa)"
  else
    opa_bin="$work/opa"
    curl -sSfL -o "$opa_bin" https://openpolicyagent.org/downloads/v1.21.2/opa_linux_amd64_static
    chmod +x "$opa_bin"
  fi
  "$opa_bin" version
  "$opa_bin" check integrations/opa/policy integrations/opa/examples
  "$opa_bin" test -v integrations/opa/policy integrations/opa/examples
}

check_standards() {
  echo "== docs/standards: generate.mjs reproduces each seeded vector file, verify.mjs passes"
  local d name copy log
  for d in docs/standards/*/; do
    d="${d%/}"
    name="$(basename "$d")"
    # Folders with a source.json are seeded and must rebuild byte for byte; the others
    # sign with a fresh key on every run, so only their verify.mjs is checked.
    if [ -f "$d/generate.mjs" ] && [ -f "$d/source.json" ]; then
      copy="$work/standards/$name"
      rm -rf "$copy"
      mkdir -p "$copy"
      cp -R "$d/." "$copy/"
      (cd "$copy" && node generate.mjs > /dev/null)
      if ! diff -r "$d" "$copy" > /dev/null; then
        echo "$d: generate.mjs does not reproduce the committed files"
        diff -r "$d" "$copy" || true
        exit 1
      fi
      echo "$d: generate.mjs reproduces the committed files"
    fi
    if [ -f "$d/verify.mjs" ]; then
      log="$work/standards-$name.log"
      if ! node "$d/verify.mjs" > "$log" 2>&1; then
        cat "$log"
        echo "$d: verify.mjs failed"
        exit 1
      fi
      echo "$d: verify.mjs: $(tail -n 1 "$log")"
    fi
  done
}

section="${1:-}"
case "$section" in
  js) check_js ;;
  mcp-server) check_mcp_server ;;
  python-gates) check_python_gates ;;
  opa) check_opa ;;
  standards) check_standards ;;
  all)
    check_standards
    check_opa
    check_js
    check_mcp_server
    check_python_gates
    ;;
  *)
    echo "usage: $0 js|mcp-server|python-gates|opa|standards|all" >&2
    exit 2
    ;;
esac
echo "== $section: passed"
