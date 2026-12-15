"""A package's own advisories carry ``kev: true`` when CISA lists them (#687 part C)."""
from __future__ import annotations

import pytest

from src.scanner import incident_history as ih
from src.scanner import supply_chain as sc


def _adv():
    return [{"id": "GHSA-p4f5-76q4-ffq7", "aliases": ["CVE-2026-140097"]},
            {"id": "GHSA-other", "aliases": ["CVE-2020-1"]}]


def test_apply_kev_marks_only_listed():
    a = _adv()
    ih.apply_kev(a, {"CVE-2026-140097"})
    assert a[0]["kev"] is True and "kev" not in a[1]


@pytest.mark.asyncio
async def test_mark_kev_off_in_tests_by_default():
    a = _adv()
    await ih.mark_kev(a)
    assert all("kev" not in x for x in a)


@pytest.mark.asyncio
async def test_mark_kev_uses_catalog_and_fails_open(monkeypatch):
    monkeypatch.setattr(ih, "KEV_LOOKUP", True)
    monkeypatch.setattr(sc, "_kev_cache", None)

    async def listed(_client):
        return frozenset({"CVE-2026-140097"})
    monkeypatch.setattr(sc, "fetch_kev_ids", listed)
    a = _adv()
    await ih.mark_kev(a)
    assert a[0].get("kev") is True

    async def down(_client):
        return None
    monkeypatch.setattr(sc, "fetch_kev_ids", down)
    b = _adv()
    await ih.mark_kev(b)
    assert all("kev" not in x for x in b)


def test_summarize_matches_kev_beyond_the_five_kept_aliases():
    aliases = [f"CVE-2026-{n}" for n in range(1, 9)]  # 8 aliases; only 5 are kept
    vuln = {"id": "GHSA-many", "aliases": aliases,
            "affected": [{"package": {"ecosystem": "npm", "name": "x"},
                          "versions": ["1.0.0"]}]}
    out = ih.summarize_advisories([vuln], "npm", "1.0.0", "x", limit=None,
                                  kev_ids={"CVE-2026-8"})
    assert "CVE-2026-8" not in out[0]["aliases"]  # cut from display
    assert out[0]["kev"] is True                  # still matched


def test_summarize_without_kev_ids_keeps_shape():
    vuln = {"id": "GHSA-a", "aliases": ["CVE-2026-1"],
            "affected": [{"package": {"ecosystem": "npm", "name": "x"}, "versions": ["1.0.0"]}]}
    assert "kev" not in ih.summarize_advisories([vuln], "npm", "1.0.0", "x")[0]
