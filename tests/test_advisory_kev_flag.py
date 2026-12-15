"""A package's own advisories carry ``kev: true`` when CISA lists them (#687 part C)."""
from __future__ import annotations

from types import SimpleNamespace

import httpx
import pytest

from src.scanner import incident_history as ih
from src.scanner import supply_chain as sc


def _vuln(vid: str = "GHSA-a", aliases: object = ("CVE-2026-1",)) -> dict:
    v = {"id": vid,
         "affected": [{"package": {"ecosystem": "npm", "name": "x"}, "versions": ["1.0.0"]}]}
    if aliases is not None:
        v["aliases"] = list(aliases) if isinstance(aliases, tuple) else aliases
    return v


@pytest.mark.asyncio
async def test_kev_catalog_off_in_tests_by_default():
    assert await ih.kev_catalog() is None


@pytest.mark.asyncio
async def test_kev_catalog_uses_fetch_and_fails_open(monkeypatch):
    monkeypatch.setattr(ih, "KEV_LOOKUP", True)

    async def listed(_client):
        return frozenset({"CVE-2026-140097"})
    monkeypatch.setattr(sc, "fetch_kev_ids", listed)
    assert await ih.kev_catalog() == frozenset({"CVE-2026-140097"})

    async def broken(_client):
        raise RuntimeError("boom")
    monkeypatch.setattr(sc, "fetch_kev_ids", broken)
    assert await ih.kev_catalog() is None


def test_summarize_matches_kev_beyond_the_five_kept_aliases():
    aliases = tuple(f"CVE-2026-{n}" for n in range(1, 9))  # 8 aliases; only 5 are kept
    out = ih.summarize_advisories([_vuln("GHSA-many", aliases)], "npm", "1.0.0", "x",
                                  limit=None, kev_ids={"CVE-2026-8"})
    assert "CVE-2026-8" not in out[0]["aliases"]  # cut from display
    assert out[0]["kev"] is True                  # still matched


def test_summarize_without_kev_ids_keeps_shape():
    assert "kev" not in ih.summarize_advisories([_vuln()], "npm", "1.0.0", "x")[0]


def test_summarize_matches_a_lowercase_alias():
    out = ih.summarize_advisories([_vuln("GHSA-a", ("cve-2026-140097",))], "npm",
                                  "1.0.0", "x", kev_ids={"CVE-2026-140097"})
    assert out[0]["kev"] is True


def test_summarize_matches_lowercase_kev_ids():
    out = ih.summarize_advisories([_vuln("GHSA-a", ("CVE-2026-140097",))], "npm",
                                  "1.0.0", "x", kev_ids={"cve-2026-140097"})
    assert out[0]["kev"] is True


def test_summarize_matches_the_record_id_without_aliases():
    out = ih.summarize_advisories([_vuln("CVE-2026-140097", None)], "npm", "1.0.0", "x",
                                  kev_ids={"CVE-2026-140097"})
    assert out[0]["kev"] is True
    assert out[0]["aliases"] == []


@pytest.mark.parametrize("bad", ["CVE-2026-140097", {"CVE-2026-140097": 1}, 7, None])
def test_summarize_reads_aliases_that_are_not_a_list_as_none(bad):
    out = ih.summarize_advisories([_vuln("GHSA-a", bad)], "npm", "1.0.0", "x",
                                  kev_ids={"CVE-2026-140097"})
    assert len(out) == 1
    assert out[0]["id"] == "GHSA-a"
    assert out[0]["aliases"] == []  # never a string's characters or a dict's keys
    assert "kev" not in out[0]


def test_summarize_string_aliases_never_merge_unrelated_records():
    # A string read as characters would give both records ids like "C" and merge them.
    out = ih.summarize_advisories(
        [_vuln("GHSA-a", "CVE-2026-1"), _vuln("GHSA-b", "CVE-2026-2")], "npm", "1.0.0", "x")
    assert sorted(a["id"] for a in out) == ["GHSA-a", "GHSA-b"]


def test_incidents_read_string_aliases_as_none():
    # Two MAL records whose aliases are strings: never merged by shared characters,
    # and no single-character alias is kept for display.
    out = ih.summarize_incidents([{"id": "MAL-2026-1", "aliases": "GHSA-a"},
                                  {"id": "MAL-2026-2", "aliases": "GHSA-b"}])
    assert out["count"] == 2
    assert all(i["aliases"] == [] for i in out["incidents"])


@pytest.mark.asyncio
async def test_incident_history_skips_kev_catalog_without_advisories(monkeypatch):
    calls = []

    async def catalog():
        calls.append(1)
        return frozenset({"CVE-2026-1"})
    monkeypatch.setattr(ih, "kev_catalog", catalog)

    async def none_found(_surface, _name):
        return []
    monkeypatch.setattr(ih, "fetch_osv_vulns", none_found)
    await ih.fetch_incident_history("npm", "x", "1.0.0")
    assert calls == []

    async def one_found(_surface, _name):
        return [_vuln()]
    monkeypatch.setattr(ih, "fetch_osv_vulns", one_found)
    out = await ih.fetch_incident_history("npm", "x", "1.0.0")
    assert calls == [1]
    assert out["advisories"][0]["kev"] is True


def _clock(monkeypatch) -> list[float]:
    """A fake clock for ``supply_chain`` only (the event loop keeps the real one)."""
    now = [1000.0]
    monkeypatch.setattr(sc, "time", SimpleNamespace(monotonic=lambda: now[0]))
    return now


@pytest.mark.asyncio
async def test_failed_kev_fetch_is_remembered_for_a_few_minutes(monkeypatch):
    monkeypatch.setattr(sc, "_kev_cache", None)
    hits = []

    def handler(request: httpx.Request) -> httpx.Response:
        hits.append(1)
        return httpx.Response(503)

    now = _clock(monkeypatch)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        assert await sc.fetch_kev_ids(client) is None
        assert await sc.fetch_kev_ids(client) is None  # answered from the negative cache
        assert len(hits) == 1
        now[0] += sc._KEV_FAIL_TTL_S + 1
        assert await sc.fetch_kev_ids(client) is None  # tried again once it expires
        assert len(hits) == 2


@pytest.mark.asyncio
async def test_failed_kev_fetch_keeps_serving_the_stale_catalog(monkeypatch):
    now = _clock(monkeypatch)
    monkeypatch.setattr(sc, "_kev_cache", (now[0], frozenset({"CVE-2026-1"})))
    hits = []

    def handler(request: httpx.Request) -> httpx.Response:
        hits.append(1)
        return httpx.Response(503)

    now[0] += sc._KEV_TTL_S + 1  # the good catalog is stale
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        assert await sc.fetch_kev_ids(client) == frozenset({"CVE-2026-1"})
        assert await sc.fetch_kev_ids(client) == frozenset({"CVE-2026-1"})
    assert len(hits) == 1


@pytest.mark.asyncio
async def test_kev_fetch_success_clears_the_failure(monkeypatch):
    monkeypatch.setattr(sc, "_kev_cache", None)
    now = _clock(monkeypatch)
    up = [False]

    def handler(request: httpx.Request) -> httpx.Response:
        if not up[0]:
            return httpx.Response(503)
        return httpx.Response(200, json={"vulnerabilities": [{"cveID": "cve-2026-9"}]})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        assert await sc.fetch_kev_ids(client) is None
        up[0] = True
        now[0] += sc._KEV_FAIL_TTL_S + 1
        assert await sc.fetch_kev_ids(client) == frozenset({"CVE-2026-9"})
    assert sc._kev_failed_at is None
