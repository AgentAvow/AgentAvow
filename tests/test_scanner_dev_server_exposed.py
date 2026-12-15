"""#687 part B: package.json scripts that run a dev server open to the network."""
from __future__ import annotations

import json

import pytest

from src.scanner.dev_server import NAME, exposed_dev_server_findings
from src.scanner.scan import Finding, _dependency_penalty, _scan_dependencies


def _pkg(**scripts):
    return json.dumps({"name": "app", "scripts": scripts}, indent=2)


@pytest.mark.parametrize("cmd", [
    "vite --host", "vite --host 0.0.0.0", "vite dev --host=0.0.0.0",
    "npm run build && vite preview --host", "astro dev --host", "nuxt dev --host 0.0.0.0",
    "next dev -H 0.0.0.0", "webpack serve --host 0.0.0.0", "./node_modules/.bin/vite --host",
    'concurrently "vite --host" "tsc -w"', "cross-env HOST=0.0.0.0 vite",
    "npx vite@5 --host",
])
def test_exposed_forms_are_shown(cmd):
    out = exposed_dev_server_findings(_pkg(dev=cmd), "package.json")
    assert len(out) == 1
    f = out[0]
    assert f["name"].startswith(NAME) and f["severity"] == "info" and f["installed"] is False
    assert f["line_number"] == 4  # the "dev" line
    Finding(**f)


@pytest.mark.parametrize("cmd", [
    "vite", "vite --host localhost", "vite --host 127.0.0.1", "next dev",
    "next dev -H localhost", "vite build", "node server.js --host 0.0.0.0", "tsc --watch",
    "next start -H 0.0.0.0", "vite --host $HOST", "vite --host 127.0.0.2", "echo vite --host",
    "vite build --host",
])
def test_loopback_or_no_server_is_quiet(cmd):
    assert exposed_dev_server_findings(_pkg(dev=cmd), "package.json") == []


def test_bad_json_and_no_scripts():
    assert exposed_dev_server_findings("{not json", "package.json") == []
    assert exposed_dev_server_findings(json.dumps({"name": "x"}), "package.json") == []


def test_wired_into_package_json_scan_and_never_graded():
    fs = [f for f in _scan_dependencies(_pkg(dev="vite --host"), "web/package.json")
          if f.name.startswith(NAME)]
    assert len(fs) == 1 and fs[0].file_path == "web/package.json"
    assert _dependency_penalty(fs) == 0


def test_every_server_in_a_script_is_checked():
    out = exposed_dev_server_findings(_pkg(dev="next dev & astro dev --host"), "package.json")
    assert [f["name"].split(" runs ")[1].split()[0] for f in out] == ["astro"]
    two = exposed_dev_server_findings(_pkg(dev="vite --host & astro dev --host"),
                                      "package.json")
    assert len(two) == 2
