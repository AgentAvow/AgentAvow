"""``agentavow scan --advisories``: opt-in OSV + KEV lookup in the local scan (#687 D).

Offline: ``analyze_supply_chain`` is replaced with a canned result, so no network.
"""
from __future__ import annotations

import json

from src.scanner import local_scan, supply_chain
from src.scanner.supply_chain import SupplyChainResult

LOCK = json.dumps({"lockfileVersion": 3, "packages": {
    "": {"name": "root"},
    "node_modules/lodash": {"version": "4.17.20"},
    "node_modules/vite": {"version": "7.3.1", "dev": True}}})


def _tree(tmp_path):
    (tmp_path / "package-lock.json").write_text(LOCK)
    (tmp_path / "index.js").write_text("module.exports = 1;\n")
    return tmp_path


def _canned(ok=True):
    async def fake(lockfiles, **kw):
        assert "package-lock.json" in lockfiles
        assert kw.get("use_depsdev") is False and kw.get("use_scorecard") is False
        r = SupplyChainResult(ok=ok, deps_total=1, ecosystems=["npm"])
        if not ok:
            r.error = "network down"
            return r
        r.counts = {"high": 1}
        r.findings = [{
            "category": "dependency", "name": "Vulnerable dependency: lodash@4.17.20 (GHSA-x)",
            "severity": "high", "file_path": "package-lock.json", "line_number": 1,
            "snippet": "", "remediation": "", "reachability": "direct"}]
        r.dev_toolchain_kev = [{
            "category": "dependency",
            "name": "Known-exploited vulnerability in the dev toolchain: vite@7.3.1 "
                    "(CVE-2026-140097)",
            "severity": "info", "file_path": "lockfile", "line_number": 1,
            "snippet": "", "remediation": "", "installed": False}]
        return r
    return fake


def test_off_by_default_makes_no_lookup(tmp_path, monkeypatch):
    def boom(*a, **k):
        raise AssertionError("network lookup without --advisories")
    monkeypatch.setattr(supply_chain, "analyze_supply_chain", boom)
    res = local_scan.scan_local(_tree(tmp_path))
    assert not any("lodash" in f.name for f in res.findings)


def test_advisories_adds_graded_and_dev_kev_findings(tmp_path, monkeypatch):
    monkeypatch.setattr(supply_chain, "analyze_supply_chain", _canned())
    base = local_scan.scan_local(_tree(tmp_path))
    res = local_scan.scan_local(tmp_path, advisories=True)
    names = [f.name for f in res.findings]
    assert any("lodash@4.17.20" in n for n in names)
    kev = [f for f in res.findings if "dev toolchain" in f.name]
    assert len(kev) == 1 and kev[0].severity == "info" and kev[0].installed is False
    assert res.supply_chain["ok"] is True
    assert res.supply_chain["dev_toolchain_kev"] == [kev[0].name]
    assert res.trust_score <= base.trust_score  # the prod CVE is graded


def test_advisories_fail_open(tmp_path, monkeypatch):
    monkeypatch.setattr(supply_chain, "analyze_supply_chain", _canned(ok=False))
    base = local_scan.scan_local(_tree(tmp_path))
    res = local_scan.scan_local(tmp_path, advisories=True)
    assert res.trust_score == base.trust_score
    assert res.coverage_gaps.get("advisory_lookup") == "failed"


def test_cli_flag(tmp_path, monkeypatch):
    monkeypatch.setattr(supply_chain, "analyze_supply_chain", _canned())
    out = tmp_path / "r.json"
    rc = local_scan.main(["scan", str(_tree(tmp_path)), "--advisories", "--quiet",
                          "--json", str(out)])
    assert rc == 0
    assert json.loads(out.read_text())["supply_chain"]["ok"] is True
