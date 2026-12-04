"""A container image's own server package: the npm / PyPI package the image runs (found
from its entrypoint and contents, never from labels). Its published advisories count
like that package's own (a known_vulnerability finding, so Review), where the image
inventory's OSV check only adds dependency-class findings.

No live network: the image is built in memory and the advisory lookup is faked."""
from __future__ import annotations

import asyncio
import json

import httpx
import pytest

from src.scanner import incident_history as ih
from src.scanner import scan as scanmod
from src.scanner.artifact_fetch import ArtifactFetchResult, _make_file
from src.scanner.docker_image import own_packages
from src.scanner.docker_layers import ImagePackage
from src.scanner.verdict import decide


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    async def refuse(self, request, **kw):
        raise httpx.ConnectError(f"network refused in tests: {request.url}")
    monkeypatch.setattr(httpx.AsyncClient, "send", refuse)


def _img(entrypoint=None, cmd=None, workdir="/app", files=None, packages=None,
         labels=None, version_label=None):
    files = {p: _make_file(p, raw.encode() if isinstance(raw, str) else raw)
             for p, raw in (files or {}).items()}
    config = {"Entrypoint": entrypoint, "Cmd": cmd, "WorkingDir": workdir,
              "Labels": labels or {}}
    image = {"registry": "dockerhub", "repo": "mcp/x", "tag": "sha256:" + "a" * 64,
             "source_label": None, "version_label": version_label,
             "packages": packages or [], "os_release": {}}
    return ArtifactFetchResult(
        ecosystem="docker", name="mcp/x", version="sha256:" + "a" * 64, kind="image",
        ok=True, files=files, image=image,
        packaged_manifest={"docker": {"config": config}})


def _npm(name, version):
    return ImagePackage("npm", name, version, "lang")


def _py(name, version):
    return ImagePackage("PyPI", name, version, "lang")


FS_PKG = json.dumps({"name": "@modelcontextprotocol/server-filesystem", "version": "0.6.2"})
GIT_SCRIPT = ("#!/app/.venv/bin/python\nimport sys\nfrom mcp_server_git import main\n"
              "sys.exit(main())\n")


# ── which package the image runs ──────────────────────────────────────────────────────

def test_node_entrypoint_reads_the_nearest_package_json():
    # Docker's mcp/filesystem: ENTRYPOINT ["node", "/app/dist/index.js"], WORKDIR /app.
    f = _img(entrypoint=["node", "/app/dist/index.js"],
             files={"app/package.json": FS_PKG, "app/dist/index.js": "x"},
             packages=[_npm("@modelcontextprotocol/sdk", "0.5.0")])
    assert own_packages(f) == [("npm", "@modelcontextprotocol/server-filesystem", "0.6.2")]


def test_relative_script_and_entrypoint_wrapper():
    f = _img(entrypoint=["docker-entrypoint.sh"], cmd=["node", "dist/index.js"],
             files={"app/package.json": FS_PKG})
    assert own_packages(f) == [("npm", "@modelcontextprotocol/server-filesystem", "0.6.2")]


def test_globally_installed_npm_package_is_named_by_its_path():
    f = _img(entrypoint=["node", "/usr/local/lib/node_modules/@acme/srv/dist/index.js"],
             packages=[_npm("@acme/srv", "1.2.3"), _npm("left-pad", "1.0.0")])
    assert own_packages(f) == [("npm", "@acme/srv", "1.2.3")]


def test_console_script_named_like_its_package():
    # Docker's mcp/git: ENTRYPOINT ["mcp-server-git"] from a uv venv.
    f = _img(entrypoint=["mcp-server-git"],
             files={"app/.venv/bin/mcp-server-git": GIT_SCRIPT},
             packages=[_py("mcp", "1.1.0"), _py("mcp-server-git", "0.6.2")])
    assert own_packages(f) == [("pypi", "mcp-server-git", "0.6.2")]


def test_console_script_named_differently_maps_by_its_import():
    f = _img(entrypoint=["gitsrv"],
             files={"app/.venv/bin/gitsrv": GIT_SCRIPT},
             packages=[_py("mcp_server_git", "0.6.2")])
    assert own_packages(f) == [("pypi", "mcp_server_git", "0.6.2")]


def test_python_dash_m():
    f = _img(entrypoint=["python3", "-m", "mcp_server_git.server"],
             packages=[_py("mcp-server-git", "0.6.2")])
    assert own_packages(f) == [("pypi", "mcp-server-git", "0.6.2")]


@pytest.mark.parametrize("argv,want", [
    (["npx", "-y", "@acme/srv@1.2.3"], [("npm", "@acme/srv", "1.2.3")]),
    (["npx", "-y", "@acme/srv"], [("npm", "@acme/srv", "1.0.0")]),
    (["uvx", "mcp-server-git"], [("pypi", "mcp-server-git", "0.6.2")]),
    (["uv", "run", "mcp-server-git"], [("pypi", "mcp-server-git", "0.6.2")]),
])
def test_launchers(argv, want):
    f = _img(entrypoint=argv,
             packages=[_npm("@acme/srv", "1.0.0"), _py("mcp-server-git", "0.6.2")])
    assert own_packages(f) == want


def test_label_version_is_never_used():
    # The label claims a fixed release; what the image holds (0.6.2) is what counts.
    f = _img(entrypoint=["node", "/app/dist/index.js"], files={"app/package.json": FS_PKG},
             labels={"org.opencontainers.image.version": "2025.7.1"},
             version_label="2025.7.1")
    assert own_packages(f) == [("npm", "@modelcontextprotocol/server-filesystem", "0.6.2")]


@pytest.mark.parametrize("kw", [
    {},                                                         # no entrypoint
    {"entrypoint": ["sh", "-c", "node /app/dist/index.js"]},    # shell string: not parsed
    {"entrypoint": ["node", "/app/dist/index.js"]},             # no package.json
    {"entrypoint": ["node", "/app/dist/index.js"],
     "files": {"app/package.json": json.dumps({"name": "ws", "private": True})}},
    {"entrypoint": ["unknown-bin"], "packages": [_py("other", "1.0")]},
])
def test_nothing_found_reads_nothing(kw):
    assert own_packages(_img(**kw)) == []


# ── the advisories count like the package's own ──────────────────────────────────────

ADV_HIGH = {"id": "GHSA-hc55-p739-j48w", "aliases": ["CVE-2025-53110"], "severity": "high",
            "summary": "Path validation bypass", "affects_scanned_version": True,
            "fixed_in": "2025.7.1"}
ADV_OLD = {"id": "GHSA-old0-0000-0000", "aliases": [], "severity": "medium",
           "summary": "Old issue", "affects_scanned_version": False, "fixed_in": "0.5.0"}


def _result():
    r = scanmod.ScanResult(repo="docker:mcp/x", stars=0, description="", framework="")
    r.artifact_scan = {"version": "sha256:" + "a" * 64, "image": {}}
    r.incident_history = {"checked": False}
    r.files_scanned = 40
    return r


def _fake_history(monkeypatch, advisories, checked=True, seen=None):
    async def fake(surface, name, version=None):
        if seen is not None:
            seen.append((surface, name, version))
        return {"checked": checked, "advisories": advisories}
    monkeypatch.setattr(ih, "fetch_incident_history", fake)


FS_IMAGE = dict(entrypoint=["node", "/app/dist/index.js"],
                files={"app/package.json": FS_PKG})


def test_own_advisory_is_a_finding_and_reads_review(monkeypatch):
    seen: list = []
    _fake_history(monkeypatch, [ADV_HIGH, ADV_OLD], seen=seen)
    r = _result()
    asyncio.run(scanmod._apply_image_own_package_advisories(r, _img(**FS_IMAGE)))
    assert seen == [("npm", "@modelcontextprotocol/server-filesystem", "0.6.2")]
    (f,) = r.findings
    assert f.category == "known_vulnerability" and f.severity == "high"
    assert "2025.7.1" in f.remediation
    assert r.artifact_scan["image"]["server_packages"] == [
        {"ecosystem": "npm", "name": "@modelcontextprotocol/server-filesystem",
         "version": "0.6.2"}]
    d = decide({"trust_score": 66, "findings": {"items": [
        {"category": f.category, "name": f.name, "severity": f.severity,
         "file_path": f.file_path, "line_number": 0, "kind": "defect", "installed": True}]},
        "metadata": {"files_scanned": 40}, "incident_history": r.incident_history})
    assert d.decision == "review"


def test_fixed_version_adds_no_finding(monkeypatch):
    _fake_history(monkeypatch, [ADV_OLD])
    r = _result()
    asyncio.run(scanmod._apply_image_own_package_advisories(r, _img(**FS_IMAGE)))
    assert r.findings == []


def test_an_advisory_already_listed_is_not_added_twice(monkeypatch):
    _fake_history(monkeypatch, [ADV_HIGH])
    r = _result()
    r.incident_history = {"checked": False, "advisories": [
        {"id": "GHSA-other", "aliases": ["CVE-2025-53110"]}]}
    asyncio.run(scanmod._apply_image_own_package_advisories(r, _img(**FS_IMAGE)))
    assert r.findings == []


def test_a_failed_lookup_is_disclosed_never_clean(monkeypatch):
    _fake_history(monkeypatch, [], checked=False)
    r = _result()
    asyncio.run(scanmod._apply_image_own_package_advisories(r, _img(**FS_IMAGE)))
    assert r.findings == [] and r.coverage_gaps.get("advisory_lookup") == "failed"


def test_no_own_package_makes_no_lookup(monkeypatch):
    seen: list = []
    _fake_history(monkeypatch, [ADV_HIGH], seen=seen)
    r = _result()
    asyncio.run(scanmod._apply_image_own_package_advisories(r, _img()))
    assert seen == [] and r.findings == [] and not r.coverage_gaps


def test_scan_package_wires_it_for_docker(monkeypatch):
    from src.scanner import artifact_fetch as af

    async def fake_docker(name, version=None, **kw):
        return _img(**FS_IMAGE)
    monkeypatch.setattr(af, "fetch_docker_artifact", fake_docker)

    async def fake(surface, name, version=None):
        if surface == "npm":
            return {"checked": True, "advisories": [ADV_HIGH]}
        return {"checked": False}
    monkeypatch.setattr(ih, "fetch_incident_history", fake)
    res = asyncio.run(scanmod.scan_package("docker", "mcp/x", "sha256:" + "a" * 64))
    assert any(f.category == "known_vulnerability" and "2025.7.1" in f.remediation
               for f in res.findings)
