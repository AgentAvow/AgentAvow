"""Dev-only deps with a CISA KEV-listed CVE are shown, never graded (ADR 0011, #687).

Offline: the reducer is driven with canned OSV JSON and the orchestrator with a mock
transport (OSV + the KEV feed), so no network is hit.
"""
from __future__ import annotations

import httpx
import pytest

from src.scanner import supply_chain as sc
from src.scanner.lockfiles import Dep
from src.scanner.scan import Finding, _dependency_penalty

VITE = Dep("npm", "vite", "7.3.1", dev=True)
KEV = frozenset({"CVE-2026-140097"})
VITE_ADVISORY = {
    "id": "GHSA-vite-0001",
    "aliases": ["CVE-2026-140097"],
    "summary": "Vite dev server improper escaping",
    "affected": [{"package": {"ecosystem": "npm", "name": "vite"},
                  "ranges": [{"type": "SEMVER",
                              "events": [{"introduced": "0"}, {"fixed": "7.3.2"}]}]}],
}


def _batch(*ids):
    return [{"vulns": [{"id": i} for i in ids]}]


def test_kev_listed_dev_dep_is_an_info_not_installed_finding():
    out = sc.dev_toolchain_kev_findings(
        [VITE], _batch("GHSA-vite-0001"), {"GHSA-vite-0001": VITE_ADVISORY}, KEV)
    assert len(out) == 1
    f = out[0]
    assert f["severity"] == "info" and f["installed"] is False
    assert "vite@7.3.1" in f["name"] and "CVE-2026-140097" in f["name"]
    assert f["name"].startswith("Known-exploited vulnerability in the dev toolchain")
    Finding(**f)  # the scanner Finding accepts the dict as-is


def test_not_on_kev_is_not_shown():
    assert sc.dev_toolchain_kev_findings(
        [VITE], _batch("GHSA-vite-0001"), {"GHSA-vite-0001": VITE_ADVISORY},
        frozenset({"CVE-2000-0001"})) == []


def test_fixed_version_is_not_shown():
    fixed = Dep("npm", "vite", "7.3.2", dev=True)
    assert sc.dev_toolchain_kev_findings(
        [fixed], _batch("GHSA-vite-0001"), {"GHSA-vite-0001": VITE_ADVISORY}, KEV) == []


def test_cve_id_as_primary_id_matches():
    out = sc.dev_toolchain_kev_findings(
        [VITE], _batch("CVE-2026-140097"), {}, KEV)
    assert len(out) == 1


def test_never_moves_the_grade():
    f = Finding(**sc.dev_toolchain_kev_findings(
        [VITE], _batch("GHSA-vite-0001"), {"GHSA-vite-0001": VITE_ADVISORY}, KEV)[0])
    assert _dependency_penalty([f]) == 0


def _lock():
    return {"package-lock.json": (
        '{"lockfileVersion": 3, "packages": {'
        '"": {"name": "root"},'
        '"node_modules/react": {"version": "19.0.0"},'
        '"node_modules/vite": {"version": "7.3.1", "dev": true}}}'
    )}


@pytest.mark.asyncio
async def test_orchestrator_shows_dev_kev_and_keeps_graded_findings_clean(monkeypatch):
    monkeypatch.setattr(sc, "_kev_cache", None)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "www.cisa.gov":
            return httpx.Response(200, json={"vulnerabilities": [
                {"cveID": "CVE-2026-140097"}]})
        if request.url.path == "/v1/querybatch":
            import json
            names = [q["package"]["name"] for q in json.loads(request.content)["queries"]]
            return httpx.Response(200, json={"results": [
                {"vulns": [{"id": "GHSA-vite-0001"}]} if n == "vite" else {}
                for n in names]})
        if request.url.path == "/v1/vulns/GHSA-vite-0001":
            return httpx.Response(200, json=VITE_ADVISORY)
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        res = await sc.analyze_supply_chain(
            _lock(), use_depsdev=False, use_scorecard=False, client=client)
    assert res.ok is True
    assert res.findings == []  # graded findings: prod deps only
    assert res.counts == {}
    assert [f["name"] for f in res.dev_toolchain_kev] == [
        "Known-exploited vulnerability in the dev toolchain: vite@7.3.1 (CVE-2026-140097)"]
    assert res.db_snapshots.get("kev")


@pytest.mark.asyncio
async def test_orchestrator_fails_open_when_kev_unreachable(monkeypatch):
    monkeypatch.setattr(sc, "_kev_cache", None)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "www.cisa.gov":
            return httpx.Response(503)
        if request.url.path == "/v1/querybatch":
            return httpx.Response(200, json={"results": [{}]})
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        res = await sc.analyze_supply_chain(
            _lock(), use_depsdev=False, use_scorecard=False, client=client)
    assert res.ok is True
    assert res.dev_toolchain_kev == []
    assert "kev" not in res.db_snapshots
