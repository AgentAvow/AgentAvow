"""Our own known-malicious package list (src/scanner/known_malicious.json): read like an
OSV MAL- record on every path OSV answers feed."""
from __future__ import annotations

import asyncio
import json
from datetime import date

import pytest

from src.scanner import incident_history as ih
from src.scanner import known_malicious as km
from src.scanner.docker_image import reduce_image_vulns
from src.scanner.lockfiles import Dep
from src.scanner.supply_chain import summarize_osv
from src.scanner.verdict import decide

TODAY = date(2026, 12, 4)
SRC = "https://example.com/report"


def _entry(**kw):
    e = {"id": "2026-0001", "ecosystem": "PyPI", "name": "evilpkg", "versions": ["1.0.0"],
         "source": SRC, "added": "2026-12-04", "reason": "test"}
    e.update(kw)
    return e


def _osv_mal(name="evilpkg", versions=("1.0.0",), vid="MAL-2026-1"):
    return {"id": vid, "affected": [{"package": {"ecosystem": "PyPI", "name": name},
                                     "versions": list(versions)}]}


# ── the data file ──

def test_shipped_list_loads_and_validates():
    entries = km.load_entries()
    assert entries, "the list ships with entries"
    km.validate(json.loads(km.LIST_PATH.read_text()))
    assert len({e["id"] for e in entries}) == len(entries)


@pytest.mark.parametrize("bad", [
    {},
    [{"id": "2026-0001"}],
    [_entry(id="1")],
    [_entry(), _entry()],
    [_entry(ecosystem="pypi")],
    [_entry(versions=[])],
    [_entry(versions="1.0.0")],
    [_entry(source="http://example.com")],
    [_entry(added="12/04/2026")],
    [_entry(expires="soon")],
    [_entry(reason="")],
    [_entry(extra=1)],
])
def test_bad_list_fails_loudly(bad):
    with pytest.raises(ValueError):
        km.validate(bad)


# ── matching ──

@pytest.mark.parametrize(("name", "hit"), [
    ("evilpkg", True), ("EvilPkg", True), ("evilpkg ", True),
    ("evil-pkg", False), ("evilpkg2", False), ("evil_pkg", False),
])
def test_name_rules_pypi(name, hit):
    recs = km.records_for("PyPI", name, "1.0.0", today=TODAY, entries=[_entry()])
    assert bool(recs) is hit


def test_pep503_separators_are_one():
    e = [_entry(name="mail_reader")]
    for n in ("mail-reader", "Mail.Reader", "mail__reader"):
        assert km.records_for("pypi", n, "1.0.0", today=TODAY, entries=e)


def test_npm_and_crates_names():
    npm = [_entry(ecosystem="npm", name="evil-js")]
    assert km.records_for("npm", "Evil-JS", "1.0.0", today=TODAY, entries=npm)
    assert not km.records_for("PyPI", "evil-js", "1.0.0", today=TODAY, entries=npm)
    crates = [_entry(ecosystem="crates.io", name="evil_crate")]
    assert km.records_for("crates", "evil-crate", "1.0.0", today=TODAY, entries=crates)


def test_version_matching():
    e = [_entry(versions=["1.0.0", "1.0.1"])]
    assert km.records_for("PyPI", "evilpkg", "1.0.1", today=TODAY, entries=e)
    assert not km.records_for("PyPI", "evilpkg", "1.0.2", today=TODAY, entries=e)
    every = [_entry(versions="*")]
    assert km.records_for("PyPI", "evilpkg", "9.9", today=TODAY, entries=every)


def test_expired_entry_is_ignored():
    e = [_entry(expires="2026-12-03")]
    assert not km.records_for("PyPI", "evilpkg", "1.0.0", today=TODAY, entries=e)
    e = [_entry(expires="2026-12-04")]
    assert km.records_for("PyPI", "evilpkg", "1.0.0", today=TODAY, entries=e)


def test_osv_mal_for_same_version_is_not_duplicated():
    e = [_entry()]
    assert not km.records_for("PyPI", "evilpkg", "1.0.0", osv_vulns=[_osv_mal()],
                              today=TODAY, entries=e)
    # an OSV MAL- record for a different version doesn't count
    assert km.records_for("PyPI", "evilpkg", "1.0.0", osv_vulns=[_osv_mal(versions=["0.9"])],
                          today=TODAY, entries=e)
    # a non-MAL OSV advisory doesn't count
    cve = {"id": "GHSA-x", "affected": [{"package": {"ecosystem": "PyPI", "name": "evilpkg"},
                                         "versions": ["1.0.0"]}]}
    assert km.records_for("PyPI", "evilpkg", "1.0.0", osv_vulns=[cve], today=TODAY, entries=e)


def test_osv_covers_finds_droppable_entries():
    assert km.osv_covers(_entry(versions=["1.0.0"]), [_osv_mal()])
    assert not km.osv_covers(_entry(versions=["1.0.0", "2.0"]), [_osv_mal()])
    assert not km.osv_covers(_entry(), [])
    every = {"id": "MAL-2026-9", "affected": [{
        "package": {"ecosystem": "PyPI", "name": "evilpkg"},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]}
    assert km.osv_covers(_entry(versions="*"), [every])
    assert not km.osv_covers(_entry(versions="*"), [_osv_mal()])


# ── the package itself (incident history -> Do not connect) ──

def _merged(version="1.0.0", osv=()):
    return km.merge_package_vulns("PyPI", "evilpkg", list(osv), today=TODAY,
                                  entries=[_entry()])


def test_direct_package_reads_do_not_connect():
    inc = ih.summarize_incidents(_merged(), "1.0.0", "PyPI", "evilpkg")
    assert inc["current_version_affected"] is True
    assert inc["incidents"][0]["id"] == "MAL-AGENTAVOW-2026-0001"
    assert decide({"incident_history": inc}).decision == "do_not_connect"


def test_other_version_of_listed_package_not_affected():
    inc = ih.summarize_incidents(_merged(), "1.0.5", "PyPI", "evilpkg")
    assert inc["current_version_affected"] is False


def test_osv_unreachable_still_reads_the_list():
    assert km.merge_package_vulns("PyPI", "evilpkg", None, today=TODAY,
                                  entries=[_entry()])
    assert km.merge_package_vulns("PyPI", "other", None, today=TODAY,
                                  entries=[_entry()]) is None


def test_removed_version_path_sees_the_list():
    assert ih.exact_version_incidents(_merged(), "1.0.0", "PyPI", "evilpkg") == [
        "MAL-AGENTAVOW-2026-0001"]


def test_fetch_osv_vulns_merges_the_list(monkeypatch):
    class Boom:
        def __init__(self, *a, **k):
            pass

        async def __aenter__(self):
            raise ih.httpx.ConnectError("down")

        async def __aexit__(self, *a):
            return False

    monkeypatch.setattr(ih.httpx, "AsyncClient", Boom)
    monkeypatch.setattr(km, "load_entries", lambda: [_entry(expires="2999-01-01")])
    got = asyncio.run(ih.fetch_osv_vulns("pypi", "evilpkg"))
    assert got and got[0]["id"] == "MAL-AGENTAVOW-2026-0001"
    assert asyncio.run(ih.fetch_osv_vulns("pypi", "requests")) is None


# ── dependencies and image inventory ──

def test_dependency_reads_known_malicious_critical():
    deps = [Dep("PyPI", "evilpkg", "1.0.0"), Dep("PyPI", "requests", "2.32.0")]
    batch, details = km.inject_batch(deps, [{}, {}], {}, today=TODAY, entries=[_entry()])
    findings, counts, malicious = summarize_osv(deps, batch, details)
    assert malicious == ["MAL-AGENTAVOW-2026-0001"]
    assert counts == {"critical": 1}
    f = findings[0]
    assert f["name"].startswith("Known-malicious package: evilpkg@1.0.0")
    assert "AgentAvow known-malicious list" in f["remediation"]


def test_dependency_with_osv_mal_gets_nothing_added():
    deps = [Dep("PyPI", "evilpkg", "1.0.0")]
    batch = [{"vulns": [{"id": "MAL-2026-1"}]}]
    details = {"MAL-2026-1": _osv_mal()}
    b2, d2 = km.inject_batch(deps, batch, details, today=TODAY, entries=[_entry()])
    assert [v["id"] for v in b2[0]["vulns"]] == ["MAL-2026-1"]


def test_unpinned_dependency_matches_only_every_version_entries():
    deps = [Dep("PyPI", "evilpkg", "")]
    b, _ = km.inject_batch(deps, [{}], {}, today=TODAY, entries=[_entry()])
    assert not (b[0] or {}).get("vulns")
    b, _ = km.inject_batch(deps, [{}], {}, today=TODAY, entries=[_entry(versions="*")])
    assert b[0]["vulns"]


def test_lookalike_dependency_unaffected():
    deps = [Dep("PyPI", "evilpkg2", "1.0.0"), Dep("npm", "evilpkg", "1.0.0")]
    b, d = km.inject_batch(deps, [{}, {}], {}, today=TODAY, entries=[_entry()])
    assert not any((r or {}).get("vulns") for r in b)
    assert not d


def test_image_inventory_keeps_known_malicious():
    deps = [Dep("PyPI", "evilpkg", "1.0.0")]
    batch, details = km.inject_batch(deps, [{}], {}, today=TODAY, entries=[_entry()])
    findings, summary = reduce_image_vulns(deps, batch, details, label="image packages")
    assert summary["malicious"] == ["MAL-AGENTAVOW-2026-0001"]
    assert findings and findings[0]["severity"] == "critical"


# ── the list applies with OSV down (local data, no network) ──

def test_lockfile_path_applies_list_when_osv_fails(monkeypatch):
    from src.scanner import lockfiles
    from src.scanner import supply_chain as sc

    monkeypatch.setattr(km, "load_entries", lambda: [_entry(expires="2999-01-01")])
    monkeypatch.setattr(lockfiles, "parse_all", lambda *a, **k: [
        Dep("PyPI", "evilpkg", "1.0.0"), Dep("PyPI", "requests", "2.32.0")])

    async def boom(*a, **k):
        raise sc.httpx.ConnectError("osv down")

    monkeypatch.setattr(sc, "_osv_querybatch", boom)
    res = asyncio.run(sc.analyze_supply_chain({"requirements.txt": "x"}, use_depsdev=False,
                                              use_scorecard=False))
    assert res.ok is False and "osv down" in (res.error or "")  # failure still disclosed
    assert res.malicious == ["MAL-AGENTAVOW-2026-0001"]
    assert any(f["name"].startswith("Known-malicious package: evilpkg@1.0.0")
               for f in res.findings)
    assert decide({"supply_chain": {"malicious": res.malicious}}).decision == "do_not_connect"


def test_image_path_applies_list_when_osv_fails(monkeypatch):
    from types import SimpleNamespace

    from src.scanner import docker_image as di
    from src.scanner.docker_layers import ImagePackage
    from src.scanner.scan import ScanResult

    monkeypatch.setattr(km, "load_entries", lambda: [_entry(expires="2999-01-01")])

    async def failed(*a, **k):
        return [], {"ok": False, "error": "vulnerability lookup failed"}

    monkeypatch.setattr(di, "check_image_vulnerabilities", failed)
    image = {"packages": [ImagePackage("PyPI", "evilpkg", "1.0.0", kind="lang"),
                          ImagePackage("PyPI", "requests", "2.32.0", kind="lang")],
             "os_release": {}, "layers": {}}
    result = ScanResult(repo="docker:x/y", stars=0, description="", framework="")
    result.artifact_scan = {}
    asyncio.run(di.apply_docker_image_extras(result, SimpleNamespace(image=image, name="x/y")))
    assert result.supply_chain["malicious"] == ["MAL-AGENTAVOW-2026-0001"]
    assert result.supply_chain["ok"] is False
    assert result.artifact_scan["image"]["vulnerabilities"]["ok"] is False  # still disclosed
    assert any("evilpkg@1.0.0" in f.name and f.severity == "critical"
               for f in result.findings)


def test_image_list_helper_ignores_unlisted(monkeypatch):
    from src.scanner.docker_image import known_list_image_findings
    from src.scanner.docker_layers import ImagePackage

    monkeypatch.setattr(km, "load_entries", lambda: [_entry(expires="2999-01-01")])
    f, s = known_list_image_findings([ImagePackage("PyPI", "evilpkg2", "1.0.0", kind="lang")],
                                     {})
    assert not f and s["malicious"] == []


# ── a package the registry removed entirely ──

def _gone_scan(monkeypatch, *, gone=True, vulns=None, version=None):
    from src.config import settings
    from src.scanner import artifact_fetch as af
    from src.scanner import scan as scan_mod

    monkeypatch.setattr(settings, "scanner_scan_artifact", True, raising=False)

    async def not_found(name, version=None):
        raise af.ArtifactFetchError(f"not found: https://pypi.org/pypi/{name}/json")

    async def is_gone(eco, name, **k):
        return gone

    async def osv(surface, name):
        return vulns

    monkeypatch.setattr(af, "fetch_pypi_artifact", not_found)
    monkeypatch.setattr(af, "package_gone", is_gone)
    monkeypatch.setattr(ih, "fetch_osv_vulns", osv)
    return asyncio.run(scan_mod.scan_package("pypi", "evilpkg", version))


def test_removed_malicious_package_reads_do_not_connect(monkeypatch):
    res = _gone_scan(monkeypatch, vulns=_merged())
    assert not res.error
    assert res.findings[0].severity == "critical"
    assert "MAL-AGENTAVOW-2026-0001" in res.findings[0].name
    data = {"findings": [f.__dict__ for f in res.findings],
            "incident_history": res.incident_history}
    assert decide(data).decision == "do_not_connect"


def test_removed_package_osv_mal_reads_do_not_connect(monkeypatch):
    res = _gone_scan(monkeypatch, vulns=[_osv_mal()], version="1.0.0")
    assert not res.error and "MAL-2026-1" in res.findings[0].name


def test_removed_package_without_record_stays_not_found(monkeypatch):
    res = _gone_scan(monkeypatch, vulns=[])
    assert res.error and res.error.startswith("not found: ")


def test_removed_package_other_version_stays_not_found(monkeypatch):
    res = _gone_scan(monkeypatch, vulns=[_osv_mal()], version="2.0.0")
    assert res.error


def test_package_still_on_registry_stays_not_found(monkeypatch):
    res = _gone_scan(monkeypatch, gone=False, vulns=[_osv_mal()])
    assert res.error
