"""False Do not connect answers from the 2026-11-23 shortlist / 2026-11-30 report.

* An npm ``postinstall`` whose ``node -e`` only marks one of the package's own files
  executable (``try { require('fs').chmodSync('./dist/index.js', '755') } catch (e)
  {}``) read "runs remote/shell/eval content". It is now the medium "auto-runs on
  install" signal, like ``chmod 755 dist/index.js``. Any other shape stays critical.
* A wallet key reaching a network call only inside a Python docstring's usage example
  (iagent-pay) still reads "Wallet private key sent over the network": a follow-up.

The attack twins live in ``tests/adversarial`` (``cases_npm_scripts``,
``cases_signing_key``) and run through the production package path.
"""
from __future__ import annotations

import json

import pytest

from src.scanner.scan import Finding, _scan_content, _scan_install_hooks

SIGNING = "Wallet private key sent over the network"


def _hook(cmd: str, hook: str = "postinstall"):
    return _scan_install_hooks(json.dumps({"scripts": {hook: cmd}}), "package.json")


def _chmod(path: str, mode: str, *, wrap: bool = True) -> str:
    call = f"require('fs').chmodSync('{path}', {mode})"
    body = f"try {{ {call} }} catch (e) {{}}" if wrap else call
    return f'node -e "{body}"'


# Verbatim from @tacticlaunch/mcp-linear 1.4.6's package.json.
TACTIC = "node -e \"try { require('fs').chmodSync('./dist/index.js', '755') } catch (e) {}\""


class TestChmodOwnFileHook:
    @pytest.mark.parametrize("cmd", [
        TACTIC,
        _chmod("./bin/cli.js", "0o755", wrap=False),
        _chmod("./bin/cli.js", "493"),
        _chmod("./bin/cli.js", "'700'"),
        _chmod("./bin/cli.js", "'0755'"),
        "node -e \"require('node:fs').chmodSync('./a.js', '750');\"",
        "node -e \"try{require('fs').chmodSync('./a.js','755')}catch(e){console.log('skip')}\"",
    ])
    def test_chmod_of_own_file_is_medium(self, cmd):
        assert [(f.severity, f.name) for f in _hook(cmd)] == [
            ("medium", "npm 'postinstall' lifecycle script (auto-runs on install)")]

    @pytest.mark.parametrize("cmd", [
        _chmod("./a.js", "'4755'"),            # setuid: root under sudo npm i -g
        _chmod("./a.js", "'2755'"),            # setgid
        _chmod("./a.js", "'777'"),             # world-writable
        _chmod("./a.js", "'775'"),             # group-writable
        _chmod("./a.js", "2541"),              # decimal with high bits
        _chmod("./a.js", "0o755|0o4000"),      # an expression, not a constant
        _chmod("./a.js", "'8'"),               # not an octal string
        _chmod("../../.bashrc", "'755'"),
        _chmod("./a/../../x", "'755'"),
        _chmod(".", "'755'"),
        _chmod("/usr/local/bin/x", "'755'"),
        _chmod("~/.ssh/id_rsa", "'755'"),
        _chmod("./$(id)", "'755'"),
        _chmod("./a.sh", "'755'") + " && ./a.sh",
        _chmod("./a.js", "'755'") + "; node a.js",
        "./a.sh; " + _chmod("./a.sh", "'755'"),
        "node -e \"require('fs').chmodSync('./a.js', '755'); require('./a.js')\"",
        "node -e \"try { require('fs').chmodSync('./a.js','755') } catch (e) "
        "{ require('child_process').execSync('id') }\"",
        "node -e \"try { require('fs').chmodSync('./a.js','755')\"",
        "node -e \"const f=require('fs');f.chmodSync('./a.js','755')\"",
        "node -e \"require('fs').chmod('./a.js', '755', () => {})\"",
        "node -e \"require('fs').chmodSync(process.argv[1], '755')\" ./a.js",
    ])
    def test_other_shapes_stay_critical(self, cmd):
        assert [f.severity for f in _hook(cmd)] == ["critical"]


DOC_MODULE = (
    '"""Pay-per-call client.\n\nUsage:\n'
    '    client = Client(private_key=os.getenv("ETH_PRIVATE_KEY"))\n'
    '    client.get("https://api.paywalled.example.com/data")\n"""\n'
    'import os\nimport requests\n\n\nclass Client:\n'
    '    def __init__(self, private_key):\n        self.private_key = private_key\n\n'
    '    def get(self, url):\n        return requests.get(url)\n')


def _signing(text: str, path: str = "pkg/pay.py") -> list[Finding]:
    findings, _p, _s = _scan_content(text, path)
    return [f for f in findings if f.name == SIGNING]


def test_docstring_example_reads_as_main_does_today():
    assert [f.severity for f in _signing(DOC_MODULE)] == ["critical"]


@pytest.mark.xfail(strict=True, reason="docstring examples: follow-up")
def test_docstring_usage_example_is_not_a_send():
    assert [f.severity for f in _signing(DOC_MODULE)] in ([], ["low"])
