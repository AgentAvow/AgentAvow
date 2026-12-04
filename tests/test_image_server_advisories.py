"""A container image's own MCP server package: its open advisories count like a package
scan of it (at least Review for high), not as dependency counts.

No live network: every OSV answer is a stubbed record with neutral names, and every
HTTP call is refused."""
from __future__ import annotations

import asyncio
import json

import httpx
import pytest

from src.scanner import incident_history as ih
from src.scanner import scan as scanmod
from src.scanner.artifact_fetch import ArtifactFetchResult, ArtifactFile
from src.scanner.docker_layers import ImagePackage
from src.scanner.docker_server import (
    UNIDENTIFIED_NOTE,
    VIA_ENTRYPOINT,
    VIA_LABEL,
    VIA_WORKDIR,
    identify_server_package,
)
from src.scanner.verdict import decide

IMAGE = "example/files-server"
SERVER = "@example/mcp-server-files"
HELPER = "@example/helper-lib"
OPEN_VER, FIXED_VER = "0.6.2", "0.6.3"


def _osv(vid, pkg, fixed, severity="HIGH", eco="npm"):
    return {"id": vid, "aliases": [vid.replace("GHSA", "CVE")],
            "summary": "path escape in the example server",
            "database_specific": {"severity": severity},
            "affected": [{"package": {"ecosystem": eco, "name": pkg},
                          "ranges": [{"type": "SEMVER",
                                      "events": [{"introduced": "0"}, {"fixed": fixed}]}]}]}


SERVER_ADV = _osv("GHSA-test-0000-0001", SERVER, FIXED_VER)
HELPER_ADV = _osv("GHSA-test-0000-0002", HELPER, "2.0.0")


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    async def refuse(self, request, **kw):
        raise httpx.ConnectError(f"network refused in tests: {request.url}")
    monkeypatch.setattr(httpx.AsyncClient, "send", refuse)


def _file(path, text):
    return ArtifactFile(path=path, size=len(text), sha256="0" * 64, text=text)


def _pkgjson(name, version):
    return json.dumps({"name": name, "version": version})


def _fetched(*, version=OPEN_VER, config=None, files=None, packages=None):
    config = {"Entrypoint": ["node", "/app/dist/index.js"], "WorkingDir": "/app"} \
        if config is None else config
    files = {"app/package.json": _file("app/package.json", _pkgjson(SERVER, version)),
             "app/dist/index.js": _file("app/dist/index.js", "// server")} \
        if files is None else files
    packages = [ImagePackage("npm", HELPER, "1.0.0", "lang"),
                ImagePackage("npm", "zod", "3.0.0", "lang")] if packages is None else packages
    image = {"registry": "dockerhub", "repo": IMAGE, "tag": "latest",
             "source_label": None, "version_label": None, "packages": packages,
             "os_release": {}, "layers": {}}
    return ArtifactFetchResult(ecosystem="docker", name=IMAGE, version="latest",
                               kind="image", ok=True, image=image, files=files,
                               packaged_manifest={"docker": {"config": config}})


def _dep_finding(pkg, ver, vid, severity="high"):
    return scanmod.Finding(category="dependency",
                           name=f"Vulnerable dependency: {pkg}@{ver} ({vid})",
                           severity=severity, file_path="image packages", line_number=1,
                           snippet="", remediation="")


def _result(findings=None):
    r = scanmod.ScanResult(repo=f"docker:{IMAGE}", stars=0, description="", framework="")
    r.artifact_scan = {"version": "latest", "image": {"depth": "full"}}
    r.incident_history = {"checked": False}
    r.files_scanned = 40
    r.findings = list(findings or [])
    return r


def _stub_osv(monkeypatch, by_name, seen=None):
    async def fake(surface, name):
        if seen is not None:
            seen.append((surface, name))
        return list(by_name.get(name, []))
    monkeypatch.setattr(ih, "fetch_osv_vulns", fake)


def _decision(r):
    items = [{"category": f.category, "name": f.name, "severity": f.severity,
              "file_path": f.file_path, "line_number": f.line_number, "kind": "defect",
              "installed": True} for f in r.findings]
    return decide({"trust_score": 66, "findings": {"items": items},
                   "metadata": {"files_scanned": 40},
                   "incident_history": r.incident_history})


def _run(r, fetched):
    asyncio.run(scanmod._apply_image_server_advisories(r, fetched))


# ── the four pinned cases ──────────────────────────────────────────────────────────────

def test_image_primary_server_open_high(monkeypatch):
    """The server package the image runs, at a version with an open high advisory: the
    image reads Review, like a package scan of that version, not Safe."""
    seen: list = []
    _stub_osv(monkeypatch, {SERVER: [SERVER_ADV]}, seen)
    r = _result([_dep_finding(SERVER, OPEN_VER, "GHSA-test-0000-0001")])
    assert _decision(r).decision == "safe"   # main: a dep count only
    _run(r, _fetched())
    assert seen == [("npm", SERVER)]
    (f,) = r.findings   # the dependency duplicate is replaced, not counted twice
    assert f.category == "known_vulnerability" and f.severity == "high"
    assert FIXED_VER in f.remediation
    d = _decision(r)
    assert d.decision == "review"
    assert "GHSA-test-0000-0001" in d.reason or "CVE-test-0000-0001" in d.reason
    sp = r.artifact_scan["image"]["server_package"]
    assert sp["name"] == SERVER and sp["version"] == OPEN_VER and sp["affecting"] == 1


def test_image_primary_server_fixed_version(monkeypatch):
    _stub_osv(monkeypatch, {SERVER: [SERVER_ADV]})
    r = _result()
    _run(r, _fetched(version=FIXED_VER))
    assert r.findings == []
    assert _decision(r).decision == "safe"
    assert r.incident_history["advisories"][0]["affects_scanned_version"] is False


def test_ctl_image_dep_advisory_only(monkeypatch):
    """An advisory only on a transitive package stays a dependency count."""
    _stub_osv(monkeypatch, {HELPER: [HELPER_ADV]})
    dep = _dep_finding(HELPER, "1.0.0", "GHSA-test-0000-0002")
    r = _result([dep])
    before = _decision(r)
    _run(r, _fetched())
    assert r.findings == [dep]
    assert _decision(r).decision == before.decision == "safe"


def test_ctl_image_unidentified_server(monkeypatch):
    seen: list = []
    _stub_osv(monkeypatch, {SERVER: [SERVER_ADV]}, seen)
    dep = _dep_finding(SERVER, OPEN_VER, "GHSA-test-0000-0001")
    r = _result([dep])
    _run(r, _fetched(config={}, files={}))
    assert seen == [] and r.findings == [dep]
    assert _decision(r).decision == "safe"
    assert r.artifact_scan["image"]["server_package"] == {
        "identified": False, "note": UNIDENTIFIED_NOTE}


# ── fail-open and the critical ladder ──────────────────────────────────────────────────

def test_a_failed_lookup_is_disclosed_never_clean(monkeypatch):
    async def fail(surface, name):
        return None
    monkeypatch.setattr(ih, "fetch_osv_vulns", fail)
    r = _result()
    _run(r, _fetched())
    assert r.findings == [] and r.coverage_gaps.get("advisory_lookup") == "failed"


def test_critical_follows_the_package_ladder(monkeypatch):
    _stub_osv(monkeypatch, {SERVER: [_osv("GHSA-test-0000-0003", SERVER, FIXED_VER,
                                          severity="CRITICAL")]})
    r = _result()
    _run(r, _fetched())
    (f,) = r.findings
    assert f.severity == "critical"
    assert _decision(r).decision != "safe"


def test_scan_package_wires_it_for_docker(monkeypatch):
    from src.scanner import artifact_fetch as af
    from src.scanner import docker_image as di

    async def fake_docker(name, version=None, **kw):
        return _fetched()

    async def no_extras(result, fetched):
        return None
    monkeypatch.setattr(af, "fetch_docker_artifact", fake_docker)
    monkeypatch.setattr(di, "apply_docker_image_extras", no_extras)
    _stub_osv(monkeypatch, {SERVER: [SERVER_ADV]})
    res = asyncio.run(scanmod.scan_package("docker", IMAGE, "latest"))
    assert any(f.category == "known_vulnerability" and SERVER in f.snippet
               for f in res.findings)


# ── identification order ───────────────────────────────────────────────────────────────

def _inv(*pkgs):
    return [ImagePackage(e, n, v, "lang") for e, n, v in pkgs]


def test_label_names_a_contained_package():
    cfg = {"Labels": {"org.opencontainers.image.title": SERVER},
           "Entrypoint": ["node", f"/usr/lib/node_modules/{HELPER}/x.js"]}
    got = identify_server_package(cfg, {}, _inv(("npm", SERVER, "1.2.3"),
                                                ("npm", HELPER, "1.0.0")))
    assert got == {"ecosystem": "npm", "name": SERVER, "version": "1.2.3", "via": VIA_LABEL}


def test_label_for_a_package_the_image_lacks_is_ignored():
    cfg = {"Labels": {"io.modelcontextprotocol.server.name": "io.github.x/other"}}
    assert identify_server_package(cfg, {}, _inv(("npm", HELPER, "1.0.0"))) is None


@pytest.mark.parametrize("cfg,want", [
    ({"Entrypoint": ["node", f"/usr/local/lib/node_modules/{SERVER}/dist/index.js"]},
     ("npm", SERVER)),
    ({"Entrypoint": ["npx", "-y", f"{SERVER}@1.2.3"]}, ("npm", SERVER)),
    ({"Cmd": ["sh", "-c", f"exec npx {SERVER}"]}, ("npm", SERVER)),
    ({"Entrypoint": ["python", "-m", "mcp_server_files"]}, ("PyPI", "mcp-server-files")),
    ({"Entrypoint": ["uvx", "mcp-server-files"]}, ("PyPI", "mcp-server-files")),
    ({"Entrypoint": ["/usr/local/bin/mcp-server-files"]}, ("PyPI", "mcp-server-files")),
])
def test_entrypoint_forms(cfg, want):
    got = identify_server_package(cfg, {}, _inv(("npm", SERVER, "1.2.3"),
                                                ("PyPI", "mcp-server-files", "0.4.0")))
    assert got and (got["ecosystem"], got["name"]) == want and got["via"] == VIA_ENTRYPOINT


def test_node_file_resolves_to_its_package_json():
    got = identify_server_package(
        {"Entrypoint": ["node", "dist/index.js"], "WorkingDir": "/app"},
        {"app/package.json": _file("app/package.json", _pkgjson(SERVER, "0.6.2"))}, [])
    assert got == {"ecosystem": "npm", "name": SERVER, "version": "0.6.2",
                   "via": VIA_ENTRYPOINT}


def test_workdir_pyproject():
    py = '[project]\nname = "mcp-server-files"\nversion = "0.4.0"\n'
    got = identify_server_package({"WorkingDir": "/srv", "Cmd": ["serve"]},
                                  {"srv/pyproject.toml": _file("srv/pyproject.toml", py)}, [])
    assert got == {"ecosystem": "PyPI", "name": "mcp-server-files", "version": "0.4.0",
                   "via": VIA_WORKDIR}


def test_nothing_named_is_none():
    assert identify_server_package({}, {}, _inv(("npm", HELPER, "1.0.0"))) is None
    assert identify_server_package(None, None, None) is None
