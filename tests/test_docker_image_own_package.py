"""A container image's own server package: the npm / PyPI package the image runs, found
from its entrypoint and contents. Its published advisories count like that package's own
(a known_vulnerability finding, so Review), where the image inventory's OSV check only
adds dependency-class findings.

* Launchers, package managers, runtimes and frameworks are never the server.
* A registry release is read by version. A source build is read by the commit-date rule:
  an advisory counts only when its first fix was published after the commit named by the
  image's revision label, verified in the package's repo. The label only ever adds.

No live network: OSV records and release dates are recorded fixtures
(tests/fixtures/docker_own_package/, fetched 2026-12-04), and HTTP is refused."""
from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone
from pathlib import Path

import httpx
import pytest

from src.scanner import docker_image as di
from src.scanner import scan as scanmod
from src.scanner.artifact_fetch import ArtifactFetchResult, _make_file
from src.scanner.docker_image import OwnPackage, date_rule, own_packages
from src.scanner.docker_layers import (
    ImagePackage,
    direct_url_is_registry,
    parse_entry_points,
    parse_lock_registry,
    parse_npm_manifest,
)
from src.scanner.verdict import decide

FIX = Path(__file__).parent / "fixtures" / "docker_own_package"
OSV_FS = json.loads((FIX / "osv_filesystem.json").read_text())
OSV_GIT = json.loads((FIX / "osv_git.json").read_text())
_DATES = json.loads((FIX / "release_dates.json").read_text())


def _dt(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


REL_FS = {v: _dt(t) for v, t in _DATES["npm"].items()}
REL_GIT = {v: _dt(t) for v, t in _DATES["pypi"].items()}
OLD_COMMIT = datetime(2025, 4, 25, 8, 22, 29, tzinfo=timezone.utc)   # b4ee6230
NEW_COMMIT = datetime(2026, 11, 27, tzinfo=timezone.utc)
FS = "@modelcontextprotocol/server-filesystem"
SHA = "b4ee623039a6c60053ce67269701ad9e95073306"


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    async def refuse(self, request, **kw):
        raise httpx.ConnectError(f"network refused in tests: {request.url}")
    monkeypatch.setattr(httpx.AsyncClient, "send", refuse)
    di._cache.clear()
    yield
    di._cache.clear()


def _img(entrypoint=None, cmd=None, workdir="/app", files=None, packages=None, labels=None):
    files = {p: _make_file(p, raw.encode() if isinstance(raw, str) else raw)
             for p, raw in (files or {}).items()}
    config = {"Entrypoint": entrypoint, "Cmd": cmd, "WorkingDir": workdir,
              "Labels": labels or {}}
    image = {"registry": "dockerhub", "repo": "mcp/x", "tag": "sha256:" + "a" * 64,
             "source_label": None, "version_label": None,
             "packages": packages or [], "os_release": {}}
    return ArtifactFetchResult(
        ecosystem="docker", name="mcp/x", version="sha256:" + "a" * 64, kind="image",
        ok=True, files=files, image=image,
        packaged_manifest={"docker": {"config": config}})


def _npm(name, version, path=None, registry=True, bins=()):
    return ImagePackage("npm", name, version, "lang",
                        path=path or f"usr/local/lib/node_modules/{name}",
                        registry=registry, bins=bins)


def _py(name, version, registry=True, bins=(), urls=()):
    return ImagePackage("PyPI", name, version, "lang",
                        path=f"app/.venv/lib/python3.12/site-packages/{name}-{version}.dist-info",
                        registry=registry, bins=bins, urls=urls)


FS_PKG = json.dumps({"name": FS, "version": "0.6.2",
                     "bugs": "https://github.com/modelcontextprotocol/servers/issues"})
APP_PY = ('[project]\nname = "acme-srv"\nversion = "1.4.0"\n'
          '[project.urls]\nSource = "https://github.com/acme/srv"\n')


def _names(f):
    return [(p.surface, p.name, p.version, p.origin) for p in own_packages(f)]


# ── the walker records origin evidence ────────────────────────────────────────────────

def test_npm_manifest_registry_evidence_and_bins():
    p = parse_npm_manifest(json.dumps({
        "name": "@a/b", "version": "1.0.0", "bin": {"b-cli": "x.js"},
        "_resolved": "https://registry.npmjs.org/@a/b/-/b-1.0.0.tgz"}).encode(),
        "usr/lib/node_modules/@a/b/package.json")
    assert p.registry is True and p.bins == ("b-cli",)
    assert p.path == "usr/lib/node_modules/@a/b"
    q = parse_npm_manifest(json.dumps({"name": "x", "version": "1.0.0",
                                       "_resolved": "file:../x"}).encode(),
                           "node_modules/x/package.json")
    assert q.registry is None


def test_lockfile_registry_dirs():
    lock = {"packages": {"": {}, "node_modules/a": {
        "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz"},
        "node_modules/b": {"resolved": "file:../b"}}}
    got = parse_lock_registry(json.dumps(lock).encode(), "app/node_modules/.package-lock.json")
    assert got == {"app/node_modules/a"}


def test_entry_points_and_direct_url():
    assert parse_entry_points("[console_scripts]\nmcp-server-git = mcp_server_git:main\n"
                              "[gui_scripts]\nx = y:z\n") == ("mcp-server-git",)
    assert direct_url_is_registry(json.dumps({
        "url": "https://files.pythonhosted.org/packages/x/y.whl",
        "archive_info": {}}).encode())
    assert not direct_url_is_registry(json.dumps({"url": "file:///app",
                                                  "dir_info": {}}).encode())


# ── which package the image runs ──────────────────────────────────────────────────────

def test_node_app_is_a_source_build_with_its_repo():
    # Docker's mcp/filesystem: ENTRYPOINT ["node", "/app/dist/index.js"], WORKDIR /app.
    f = _img(entrypoint=["node", "/app/dist/index.js"],
             files={"app/package.json": FS_PKG,
                    "app/dist/package.json": json.dumps({"type": "module"})},
             packages=[_npm("@modelcontextprotocol/sdk", "0.5.0")])
    (p,) = own_packages(f)
    assert (p.name, p.version, p.origin, p.repo) == (
        FS, "0.6.2", "source", "modelcontextprotocol/servers")


@pytest.mark.parametrize("kw", [
    dict(entrypoint=["docker-entrypoint.sh"], cmd=["node", "dist/index.js"]),
    dict(entrypoint=["tini", "-s", "--", "node", "dist/index.js"]),
    dict(cmd=["/bin/sh", "-c", "exec node dist/index.js"]),
    dict(entrypoint=["node", "--enable-source-maps", "-r", "dotenv/config", "dist/index.js"]),
])
def test_wrappers_shell_form_and_node_flags(kw):
    f = _img(files={"app/package.json": FS_PKG}, **kw)
    assert _names(f) == [("npm", FS, "0.6.2", "source")]


def test_shell_syntax_is_left_alone():
    f = _img(cmd=["/bin/sh", "-c", "cd /app && node dist/index.js"],
             files={"app/package.json": FS_PKG})
    assert own_packages(f) == []


def test_global_npm_install_needs_registry_evidence():
    path = "usr/local/lib/node_modules/@acme/srv"
    ok = _img(entrypoint=["node", f"/{path}/dist/index.js"],
              packages=[_npm("@acme/srv", "1.2.3", path=path)])
    assert _names(ok) == [("npm", "@acme/srv", "1.2.3", "registry")]
    linked = _img(entrypoint=["node", f"/{path}/dist/index.js"],
                  packages=[_npm("@acme/srv", "1.2.3", path=path, registry=None)])
    assert own_packages(linked) == []


def test_console_script_by_its_entry_point():
    # Docker's mcp/git: ENTRYPOINT ["mcp-server-git"], installed from the source tree.
    f = _img(entrypoint=["mcp-server-git"],
             packages=[_py("mcp", "1.1.0"),
                       _py("mcp-server-git", "0.6.2", registry=False,
                           bins=("mcp-server-git",))])
    assert _names(f) == [("pypi", "mcp-server-git", "0.6.2", "source")]


def test_console_script_from_the_registry_is_read_by_version():
    f = _img(entrypoint=["gitsrv"], packages=[_py("mcp-server-git", "2025.9.25",
                                                  bins=("gitsrv",))])
    assert _names(f) == [("pypi", "mcp-server-git", "2025.9.25", "registry")]


@pytest.mark.parametrize("argv", [
    ["npm", "start"], ["npm", "run", "start"], ["yarn", "start"], ["pnpm", "start"],
    ["uvicorn", "app:app"], ["gunicorn", "-k", "uvicorn.workers.UvicornWorker", "app:app"],
    ["hypercorn", "app:app"], ["fastmcp", "run", "server.py"], ["mcp", "run", "server.py"],
    ["npx", "-y", "supergateway", "--stdio", "npx -y @acme/srv"],
    ["python", "main.py", "-m", "openai"], ["python", "-c", "import x"],
    ["bash", "/entrypoint.sh"], ["/entrypoint.sh"],
])
def test_launchers_are_never_the_server(argv):
    pkgs = [_npm("npm", "8.5.1"), _py("uvicorn", "0.20.0", bins=("uvicorn",)),
            _py("gunicorn", "21.2.0", bins=("gunicorn",)),
            _py("fastmcp", "2.10.0", bins=("fastmcp",)), _py("mcp", "1.1.0", bins=("mcp",)),
            _npm("supergateway", "3.0.0", bins=("supergateway",)), _py("openai", "1.0.0"),
            _npm("@acme/srv", "1.0.0")]
    assert own_packages(_img(entrypoint=argv, packages=pkgs)) == []


def test_framework_and_python_scripts_resolve_to_the_apps_own_package():
    files = {"app/pyproject.toml": APP_PY}
    want = [("pypi", "acme-srv", "1.4.0", "source")]
    assert _names(_img(entrypoint=["fastmcp", "run", "server.py"], files=files)) == want
    assert _names(_img(entrypoint=["python", "-u", "server.py"], files=files)) == want
    assert _names(_img(entrypoint=["uv", "run", "--directory", "/app", "python", "server.py"],
                       workdir="/", files=files)) == want


@pytest.mark.parametrize("argv,want", [
    (["python3", "-m", "mcp_server_git"], [("pypi", "mcp-server-git", "0.6.2", "registry")]),
    (["uvx", "mcp-server-git"], [("pypi", "mcp-server-git", "0.6.2", "registry")]),
    (["uvx", "--from", "mcp-server-git==0.6.2", "mcp-server-git"],
     [("pypi", "mcp-server-git", "0.6.2", "registry")]),
    (["uv", "run", "--with", "requests", "mcp-server-git"],
     [("pypi", "mcp-server-git", "0.6.2", "registry")]),
    (["npx", "-y", "@acme/srv@1.2.3"], [("npm", "@acme/srv", "1.2.3", "registry")]),
    # A range spec: the installed copy, never the spec (L1).
    (["npx", "-y", "@acme/other@1"], [("npm", "@acme/other", "1.4.0", "registry")]),
])
def test_launchers_with_flags(argv, want):
    f = _img(entrypoint=argv, packages=[
        _py("mcp-server-git", "0.6.2", bins=("mcp-server-git",)), _py("requests", "2.0.0"),
        _npm("@acme/other", "1.4.0", path="root/.npm/_npx/1/node_modules/@acme/other")])
    assert _names(f) == want


@pytest.mark.parametrize("pj", [
    {"name": "proxy", "version": "2.0.0", "private": True},          # private (M1)
    {"name": "srv", "version": "0.0.0-development"},                   # placeholder
    {"name": "srv", "version": "0.0.0"},
    {"name": "ws", "private": True},
])
def test_private_and_placeholder_packages_are_never_looked_up(pj):
    f = _img(entrypoint=["node", "dist/index.js"], files={"app/package.json": json.dumps(pj)})
    assert own_packages(f) == []


def test_two_installs_of_one_name_resolve_to_nothing():
    f = _img(entrypoint=["srv"], packages=[
        _npm("srv", "1.0.0", path="a/node_modules/srv", bins=("srv",)),
        _npm("srv", "2.5.0", path="b/node_modules/srv", bins=("srv",))])
    assert own_packages(f) == []


# ── the commit-date rule, on the recorded OSV records ─────────────────────────────────

def _affected(adv):
    return {a["id"]: (a["affects_scanned_version"], a.get("fixed_in")) for a in adv}


def test_date_rule_filesystem_old_commit_is_flagged():
    got = _affected(date_rule(OSV_FS, "npm", FS, OLD_COMMIT, REL_FS))
    assert got == {"GHSA-hc55-p739-j48w": (True, "2025.7.1"),
                   "GHSA-q66q-fx2p-7w4m": (True, "2025.7.1")}


def test_date_rule_new_commit_is_clear():
    assert not any(a for a, _ in _affected(
        date_rule(OSV_FS, "npm", FS, NEW_COMMIT, REL_FS)).values())
    assert not any(a for a, _ in _affected(
        date_rule(OSV_GIT, "PyPI", "mcp-server-git", NEW_COMMIT, REL_GIT)).values())


def test_date_rule_git_source_build():
    got = _affected(date_rule(OSV_GIT, "PyPI", "mcp-server-git", OLD_COMMIT, REL_GIT))
    assert {k: v[0] for k, v in got.items()} == {
        "GHSA-5cgr-j3jf-jw3v": True, "GHSA-9xwc-hfwc-8w59": True,
        "GHSA-j22h-9j4x-23w5": True, "GHSA-vjqx-cfc4-9h6v": True}
    # Mid-2025: only the fixes published after the commit count.
    mid = datetime(2025, 10, 1, tzinfo=timezone.utc)
    got = _affected(date_rule(OSV_GIT, "PyPI", "mcp-server-git", mid, REL_GIT))
    assert got["GHSA-5cgr-j3jf-jw3v"][0] is False and got["GHSA-vjqx-cfc4-9h6v"][0] is True


def test_date_rule_unknown_fix_date_adds_nothing():
    assert not any(a for a, _ in _affected(
        date_rule(OSV_FS, "npm", FS, OLD_COMMIT, {})).values())


def test_registry_version_reading_on_the_calver_ranges():
    from src.scanner.incident_history import summarize_advisories
    for ver, want in (("0.6.2", True), ("0.6.3", False), ("2025.1.14", True),
                      ("2025.7.1", False)):
        adv = summarize_advisories(OSV_FS, "npm", ver, FS, limit=None)
        assert all(a["affects_scanned_version"] is want for a in adv), ver


# ── own_package_history: the source rule needs a verified commit ─────────────────────

def _fake_net(monkeypatch, commit=OLD_COMMIT, commit_ok=True, vulns=OSV_FS,
              doc_repo="modelcontextprotocol/servers", released=None):
    async def osv(surface, name):
        return vulns

    async def doc(surface, name, client):
        return None if released == "fail" else {
            "released": REL_FS if released is None else released, "repo": doc_repo}

    async def cdate(slug, sha, client):
        return (commit if commit_ok else None), commit_ok
    monkeypatch.setattr(di, "_osv_vulns", osv)
    monkeypatch.setattr(di, "_registry_doc", doc)
    monkeypatch.setattr(di, "_commit_date", cdate)


SRC = OwnPackage("npm", FS, "0.6.2", "source", "modelcontextprotocol/servers")
LABEL = {"org.opencontainers.image.revision": SHA}


def test_source_build_with_a_verified_commit(monkeypatch):
    _fake_net(monkeypatch)
    (h,) = asyncio.run(di.own_packages_history([SRC], LABEL))
    assert h["checked"] is True and h["commit"]["sha"] == SHA
    assert all(a["affects_scanned_version"] for a in h["advisories"])


@pytest.mark.parametrize("labels,kw", [
    ({}, {}),                                                     # no label
    ({"org.opencontainers.image.revision": "main"}, {}),          # not a commit
    (LABEL, {"commit": None}),                                    # not in that repo
])
def test_source_build_without_a_verified_commit_adds_nothing(monkeypatch, labels, kw):
    _fake_net(monkeypatch, **kw)
    (h,) = asyncio.run(di.own_packages_history([SRC], labels))
    assert h == {"checked": True, "advisories": []}


def test_source_build_repo_from_the_registry_when_the_image_names_none(monkeypatch):
    _fake_net(monkeypatch, vulns=OSV_GIT, released=REL_GIT)
    pkg = OwnPackage("pypi", "mcp-server-git", "0.6.2", "source", None)
    (h,) = asyncio.run(di.own_packages_history([pkg], LABEL))
    assert h["commit"]["repo"] == "modelcontextprotocol/servers"
    assert sum(a["affects_scanned_version"] for a in h["advisories"]) == 4


def test_lookup_failures_are_unchecked(monkeypatch):
    _fake_net(monkeypatch, commit_ok=False)
    assert asyncio.run(di.own_packages_history([SRC], LABEL)) == [{"checked": False}]
    _fake_net(monkeypatch, released="fail")
    assert asyncio.run(di.own_packages_history([SRC], LABEL)) == [{"checked": False}]


def test_one_deadline_for_all_lookups(monkeypatch):
    async def slow(pkg, labels, client):
        await asyncio.sleep(5)
    monkeypatch.setattr(di, "own_package_history", slow)
    got = asyncio.run(di.own_packages_history([SRC, SRC], LABEL, deadline=0.05))
    assert got == [{"checked": False}, {"checked": False}]


def test_registry_release_reads_by_version(monkeypatch):
    _fake_net(monkeypatch)
    for ver, n in (("0.6.2", 2), ("2025.7.1", 0)):
        (h,) = asyncio.run(di.own_packages_history(
            [OwnPackage("npm", FS, ver, "registry")], {}))
        assert sum(a["affects_scanned_version"] for a in h["advisories"]) == n


# ── applied to a scan ─────────────────────────────────────────────────────────────────

ADV_HIGH = {"id": "GHSA-hc55-p739-j48w", "aliases": ["CVE-2025-53110"], "severity": "high",
            "summary": "Path validation bypass", "affects_scanned_version": True,
            "fixed_in": "2025.7.1"}


def _result():
    r = scanmod.ScanResult(repo="docker:mcp/x", stars=0, description="", framework="")
    r.artifact_scan = {"version": "sha256:" + "a" * 64, "image": {}}
    r.incident_history = {"checked": False}
    r.files_scanned = 40
    return r


def _fake_history(monkeypatch, histories, seen=None):
    async def fake(owned, labels, deadline=10.0):
        if seen is not None:
            seen.extend(owned)
        return histories
    monkeypatch.setattr(di, "own_packages_history", fake)


FS_IMAGE = dict(entrypoint=["node", "/app/dist/index.js"], files={"app/package.json": FS_PKG},
                labels=LABEL)


def _decide(r):
    return decide({"trust_score": 66, "findings": {"items": [
        {"category": f.category, "name": f.name, "severity": f.severity,
         "file_path": f.file_path, "line_number": 0, "kind": "defect", "installed": True}
        for f in r.findings]}, "metadata": {"files_scanned": 40},
        "incident_history": r.incident_history, "coverage_gaps": r.coverage_gaps})


def test_own_advisory_is_a_finding_and_reads_review(monkeypatch):
    _fake_history(monkeypatch, [{"checked": True, "advisories": [ADV_HIGH],
                                 "commit": {"repo": "modelcontextprotocol/servers",
                                            "sha": SHA, "date": "2025-04-25"}}])
    r = _result()
    asyncio.run(scanmod._apply_image_own_package_advisories(r, _img(**FS_IMAGE)))
    (f,) = r.findings
    assert f.category == "known_vulnerability" and "2025.7.1" in f.remediation
    assert f"built from {SHA[:12]}" in f.snippet
    assert r.artifact_scan["image"]["server_packages"][0]["origin"] == "source"
    assert _decide(r).decision == "review"


def test_the_inventory_copy_is_dropped(monkeypatch):
    _fake_history(monkeypatch, [{"checked": True, "advisories": [ADV_HIGH]}])
    r = _result()
    r.findings = [
        scanmod.Finding(category="dependency",
                        name=f"Vulnerable dependency: {FS}@0.6.2 (CVE-2025-53110)",
                        severity="high", file_path="image packages", line_number=1,
                        snippet="", remediation=""),
        scanmod.Finding(category="dependency", name="Vulnerable dependency: x@1.0.0 (CVE-1)",
                        severity="high", file_path="image packages", line_number=1,
                        snippet="", remediation="")]
    r.supply_chain = {"counts": {"high": 2}, "unique_vulns": 2}
    asyncio.run(scanmod._apply_image_own_package_advisories(r, _img(**FS_IMAGE)))
    names = [f.name for f in r.findings]
    assert "Vulnerable dependency: x@1.0.0 (CVE-1)" in names
    assert not any(FS in n and n.startswith("Vulnerable") for n in names)
    assert r.supply_chain["counts"] == {"high": 1} and r.supply_chain["unique_vulns"] == 1


def test_a_failed_lookup_is_disclosed_never_clean(monkeypatch):
    _fake_history(monkeypatch, [{"checked": False}])
    r = _result()
    asyncio.run(scanmod._apply_image_own_package_advisories(r, _img(**FS_IMAGE)))
    assert r.findings == [] and r.coverage_gaps.get("advisory_lookup") == "failed"


def test_malware_and_unreadable_criticals_follow_the_package_path(monkeypatch):
    crit = {"id": "GHSA-crit", "aliases": [], "severity": "critical",
            "affects_scanned_version": False, "range_unparsed": True}
    _fake_history(monkeypatch, [{
        "checked": True, "advisories": [crit], "unreadable_critical": ["GHSA-crit"],
        "current_version_affected": True, "has_incident": True,
        "incidents": [{"id": "MAL-2026-1", "current_version_affected": True}]}])
    r = _result()
    asyncio.run(scanmod._apply_image_own_package_advisories(r, _img(**FS_IMAGE)))
    assert r.coverage_gaps.get("advisory_range_unparsed") == 1
    assert r.incident_history["current_version_affected"] is True
    assert _decide(r).decision == "do_not_connect"


def test_no_own_package_makes_no_lookup(monkeypatch):
    seen: list = []
    _fake_history(monkeypatch, [], seen=seen)
    r = _result()
    asyncio.run(scanmod._apply_image_own_package_advisories(
        r, _img(entrypoint=["npm", "start"])))
    assert seen == [] and r.findings == [] and not r.coverage_gaps


def test_scan_package_wires_it_for_docker(monkeypatch):
    from src.scanner import artifact_fetch as af

    async def fake_docker(name, version=None, **kw):
        return _img(**FS_IMAGE)
    monkeypatch.setattr(af, "fetch_docker_artifact", fake_docker)
    _fake_net(monkeypatch)
    res = asyncio.run(scanmod.scan_package("docker", "mcp/x", "sha256:" + "a" * 64))
    assert sum(f.category == "known_vulnerability" for f in res.findings) == 2


# ── verification round: N1 (withdrawn, last_affected), N2 (fork commits), N3, N5 ──────

def _vuln(vid, events, withdrawn=None, name="pkg", eco="PyPI"):
    v = {"id": vid, "summary": vid, "affected": [{"package": {"name": name, "ecosystem": eco},
                                                  "ranges": [{"type": "ECOSYSTEM",
                                                              "events": events}]}]}
    if withdrawn:
        v["withdrawn"] = withdrawn
    return v


REL = {"1.0.0": datetime(2025, 1, 1, tzinfo=timezone.utc),
       "1.40.3.dev2": datetime(2025, 1, 5, tzinfo=timezone.utc),
       "1.40.12": datetime(2025, 1, 20, tzinfo=timezone.utc),
       "2.0.0": datetime(2025, 1, 30, tzinfo=timezone.utc),
       "3.0.0": datetime(2025, 9, 1, tzinfo=timezone.utc)}
JUNE = datetime(2025, 6, 1, tzinfo=timezone.utc)


@pytest.mark.parametrize("vuln,want", [
    (_vuln("A", [{"introduced": "1.40.3.dev2"}, {"last_affected": "1.40.12"}]), False),
    (_vuln("B", [{"introduced": "0"}, {"last_affected": "1.0.0"}]), False),
    (_vuln("C", [{"introduced": "0"}, {"last_affected": "3.0.0"}]), True),   # after commit
    (_vuln("D", [{"introduced": "0"}, {"last_affected": "9.9.9"}]), False),  # unknown date
    (_vuln("E", [{"introduced": "0"}], withdrawn="2025-05-01T00:00:00Z"), None),
    (_vuln("F", [{"introduced": "0"}]), True),                               # no fix at all
])
def test_date_rule_last_affected_and_withdrawn(vuln, want):
    got = date_rule([vuln], "PyPI", "pkg", JUNE, REL)
    if want is None:
        assert got == []
    else:
        (a,) = got
        assert a["affects_scanned_version"] is want


class _Resp:
    def __init__(self, status, body=None):
        self.status_code, self._body = status, body or {}

    def json(self):
        return self._body


class _Client:
    def __init__(self, compare):
        self.compare = compare

    async def get(self, url, headers=None):
        if "/compare/" in url:
            return self.compare
        if "/commits/" in url:
            return _Resp(200, {"sha": SHA, "commit": {"committer": {
                "date": "2025-04-25T08:22:29Z"}}})
        return _Resp(200, {"default_branch": "main"})


@pytest.mark.parametrize("compare,want", [
    (_Resp(200, {"status": "behind"}), (OLD_COMMIT, True)),
    (_Resp(200, {"status": "identical"}), (OLD_COMMIT, True)),
    (_Resp(200, {"status": "diverged"}), (None, True)),     # a fork's commit
    # A fork that changed source: unverified.
    (_Resp(200, {"status": "diverged", "ahead_by": 1, "files": [
        {"filename": "src/filesystem/index.ts"}, {"filename": "src/git/package.json"}],
        "merge_base_commit": {"commit": {"committer": {"date": "2025-04-23T22:21:46Z"}}}}),
     (None, True)),
    # A release pipeline's version-bump commit off main (Docker's b4ee6230): dated by
    # the merge base, the newest upstream code it holds.
    (_Resp(200, {"status": "diverged", "ahead_by": 1, "files": [
        {"filename": "src/memory/package.json"}, {"filename": "src/sqlite/pyproject.toml"}],
        "merge_base_commit": {"commit": {"committer": {"date": "2025-04-23T22:21:46Z"}}}}),
     (datetime(2025, 4, 23, 22, 21, 46, tzinfo=timezone.utc), True)),
    (_Resp(200, {"status": "diverged", "ahead_by": 40, "files": [
        {"filename": "src/memory/package.json"}],
        "merge_base_commit": {"commit": {"committer": {"date": "2025-04-23T22:21:46Z"}}}}),
     (None, True)),
    (_Resp(200, {"status": "ahead"}), (None, True)),
    (_Resp(404), (None, True)),                              # unrelated history
    (_Resp(500), (None, False)),                             # lookup failed
])
def test_commit_must_be_on_the_default_branch(compare, want):
    got = asyncio.run(di._commit_date("modelcontextprotocol/servers", SHA, _Client(compare)))
    assert got == want


def test_source_build_drops_inventory_copies_the_date_rule_cleared(monkeypatch):
    cleared = {**ADV_HIGH, "affects_scanned_version": False}
    _fake_history(monkeypatch, [{"checked": True, "advisories": [cleared],
                                 "commit": {"repo": "modelcontextprotocol/servers",
                                            "sha": SHA, "date": "2026-11-27"}}])
    r = _result()
    r.findings = [scanmod.Finding(
        category="dependency", name=f"Vulnerable dependency: {FS}@0.6.2 (GHSA-hc55-p739-j48w)",
        severity="high", file_path="image packages", line_number=1, snippet="",
        remediation="")]
    r.supply_chain = {"counts": {"high": 1}, "unique_vulns": 1}
    asyncio.run(scanmod._apply_image_own_package_advisories(r, _img(**FS_IMAGE)))
    assert r.findings == [] and r.supply_chain["counts"] == {"high": 0}


def test_no_budget_left_is_disclosed_without_a_lookup(monkeypatch):
    seen: list = []
    _fake_history(monkeypatch, [{"checked": True, "advisories": [ADV_HIGH]}], seen=seen)
    r = _result()
    asyncio.run(scanmod._apply_image_own_package_advisories(r, _img(**FS_IMAGE), deadline=0.2))
    assert seen == [] and r.findings == [] and r.coverage_gaps["advisory_lookup"] == "failed"


def test_registry_package_advisories_carry_kev_marks(monkeypatch):
    """The image's own registry package gets the same ``kev`` marks as a package scan."""
    from src.scanner import incident_history as ih
    _fake_net(monkeypatch)
    first = next(a for v in OSV_FS for a in [v] if not ih._is_mal(v))
    ids = {str(first.get("id", ""))} | {str(x) for x in first.get("aliases") or []}
    cve = next((i for i in sorted(ids) if i.startswith("CVE-")), sorted(ids)[0])

    async def catalog():
        return frozenset({cve.upper()})
    monkeypatch.setattr(ih, "kev_catalog", catalog)
    reg = OwnPackage("npm", FS, "0.6.2", "registry", None)
    h = asyncio.run(di.own_package_history(reg, {}, None))
    assert any(a.get("kev") for a in h["advisories"])
    monkeypatch.setattr(ih, "kev_catalog", lambda: _none())
    h2 = asyncio.run(di.own_package_history(reg, {}, None))
    assert not any(a.get("kev") for a in h2["advisories"])


async def _none():
    return None


def test_slow_kev_catalog_does_not_lose_the_osv_answer(monkeypatch):
    """KEV marks are display only: a CISA fetch slower than the own-package deadline
    must not turn the OSV advisories we already have into ``{"checked": False}``."""
    from src.scanner import incident_history as ih
    _fake_net(monkeypatch)

    async def slow_catalog():
        await asyncio.sleep(5)
        return frozenset({"CVE-0000-0000"})
    monkeypatch.setattr(ih, "kev_catalog", slow_catalog)
    monkeypatch.setattr(di, "KEV_WAIT", 0.05)
    monkeypatch.setattr(di, "_kev_task", None)
    reg = OwnPackage("npm", FS, "0.6.2", "registry", None)
    [h] = asyncio.run(di.own_packages_history([reg], {}, deadline=1.0))
    assert h["checked"] is True and h["advisories"]
    assert not any(a.get("kev") for a in h["advisories"])
