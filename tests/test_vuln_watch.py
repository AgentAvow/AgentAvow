"""Vulnerability watch lane 1: feed poll, ranking, matching list (#689). Offline."""
from __future__ import annotations

import json

import httpx
import pytest

from src.jobs import vuln_watch as vw

CSV = ("2026-12-14T15:00:03Z,GHSA-new2\n"
       "2026-12-14T15:00:02Z,MAL-2026-1\n"
       "2026-12-14T14:00:00Z,GHSA-old\n")

VITE = {"id": "GHSA-vite", "aliases": ["CVE-2026-140097"],
        "affected": [{"package": {"ecosystem": "npm", "name": "vite"},
                      "ranges": [{"type": "SEMVER",
                                  "events": [{"introduced": "0"}, {"fixed": "7.3.2"}]}]}]}


def test_first_run_sets_cursor_and_returns_nothing():
    ids, cur = vw.parse_modified_csv(CSV, None)
    assert ids == [] and cur == "2026-12-14T15:00:03Z"


def test_reads_down_to_cursor():
    ids, cur = vw.parse_modified_csv(CSV, "2026-12-14T14:00:00Z")
    assert ids == ["GHSA-new2", "MAL-2026-1"] and cur == "2026-12-14T15:00:03Z"


def test_rank_kev_malicious_critical_daily():
    assert vw.rank(VITE, {"CVE-2026-140097"}) == ("now", "KEV CVE-2026-140097")
    assert vw.rank({"id": "MAL-2026-1"}, set())[0] == "now"
    crit = {"id": "GHSA-c", "database_specific": {"severity": "CRITICAL"}}
    assert vw.rank(crit, set()) == ("now", "critical")
    high = {"id": "GHSA-h", "database_specific": {"severity": "HIGH"}}
    assert vw.rank(high, set()) == ("daily", "high")


def test_affected_versions():
    assert vw.affected_packages(VITE, "npm") == ["vite"]
    assert vw.is_affected(VITE, "npm", "vite", "7.3.1") is True
    assert vw.is_affected(VITE, "npm", "vite", "7.3.2") is False


def test_merge_pending_dedupes_ranks_and_caps():
    c = lambda n, p: vw.Candidate(f"o/{n}", "github", "GHSA-x", "npm:x@1", p, "r")  # noqa: E731
    first = vw.merge_pending([], [c("a", "daily"), c("b", "now")], cap=50)
    assert [e["full_name"] for e in first] == ["o/b", "o/a"]
    again = vw.merge_pending(first, [c("a", "daily"), c("c", "daily")], cap=2)
    assert [e["full_name"] for e in again] == ["o/b", "o/a"]


class FakeRedis:
    def __init__(self):
        self.d = {}

    async def get(self, k):
        return self.d.get(k)

    async def set(self, k, v):
        self.d[k] = v


@pytest.mark.asyncio
async def test_tick_polls_matches_lists_and_never_rescans(monkeypatch):
    redis = FakeRedis()
    redis.d[vw.CURSOR_KEY.format(eco="npm")] = "2026-12-14T14:00:00Z"
    seen = []

    async def fake_match(db, record, eco, kev):
        seen.append((record["id"], eco))
        return [vw.Candidate("o/app", "github", record["id"], "npm:vite@7.3.1",
                             *vw.rank(record, kev), dev=True)]
    monkeypatch.setattr(vw, "match_record", fake_match)

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.host == "www.cisa.gov":
            return httpx.Response(200, json={"vulnerabilities": [{"cveID": "CVE-2026-140097"}]})
        if req.url.path.endswith("/npm/modified_id.csv"):
            return httpx.Response(200, text="2026-12-14T15:00:03Z,GHSA-vite\n" + CSV[-27:])
        if req.url.path.endswith("modified_id.csv"):
            return httpx.Response(503)  # other feeds down: fail-open
        if req.url.path == "/v1/vulns/GHSA-vite":
            return httpx.Response(200, json=VITE)
        return httpx.Response(404)

    from src.scanner import supply_chain
    monkeypatch.setattr(supply_chain, "_kev_cache", None)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        found = await vw.run_tick(None, redis, client)
    assert seen == [("GHSA-vite", "npm")]
    assert [(c.full_name, c.priority, c.reason) for c in found] == [
        ("o/app", "now", "KEV CVE-2026-140097")]
    pending = json.loads(redis.d[vw.PENDING_KEY])
    assert pending[0]["advisory"] == "GHSA-vite"
    assert redis.d[vw.CURSOR_KEY.format(eco="npm")] == "2026-12-14T15:00:03Z"
    assert "o/app" in vw.digest_html(found)


def _pending():
    return [{"full_name": "a", "priority": "now"}, {"full_name": "b", "priority": "daily"},
            {"full_name": "c", "priority": "now"}]


def test_select_approved_specs():
    assert [e["full_name"] for e in vw.select_approved(_pending(), "now")[0]] == ["a", "c"]
    ok, rest = vw.select_approved(_pending(), "2, 9, x")
    assert [e["full_name"] for e in ok] == ["b"]
    assert [e["full_name"] for e in rest] == ["a", "c"]
    assert vw.select_approved(_pending(), "all")[1] == []


def test_got_worse():
    assert vw.got_worse("safe", "review") and vw.got_worse("review", "do_not_connect")
    assert not vw.got_worse("review", "safe") and not vw.got_worse("safe", "safe")
    assert not vw.got_worse(None, "review") and not vw.got_worse("safe", None)


def test_approve_script_imports_and_prints_help():
    import subprocess
    import sys
    r = subprocess.run([sys.executable, "scripts/vuln_watch_approve.py", "--help"],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0 and "--approve" in r.stdout

ZOPE = {"id": "PYSEC-z", "database_specific": {"severity": "HIGH"},
        "affected": [{"package": {"ecosystem": "PyPI", "name": "zope.interface"},
                      "versions": ["5.0.0"]}]}
GO = {"id": "GO-1", "database_specific": {"severity": "HIGH"},
      "affected": [{"package": {"ecosystem": "Go", "name": "github.com/x/y"}}]}


@pytest.mark.asyncio
async def test_match_normalizes_pypi_names_and_holds_back_daily_go(db):
    from src.models import CommunityScan, ScanDependency
    from src.scanner import dependency_index as di

    for r in di.rows("o/py", "github", ["PyPI|Zope_Interface|5.0.0|0"]) + \
            di.rows("o/go", "github", ["Go|github.com/x/y|v1.0.0|0"]):
        db.add(ScanDependency(**r))
    db.add(CommunityScan(surface="pypi", owner="pypi", repo="zope-interface",
                         full_name="pypi:zope-interface"))
    await db.commit()

    found = await vw.match_record(db, ZOPE, "PyPI", set())
    assert {c.full_name for c in found} == {"o/py", "pypi:zope-interface"}
    assert await vw.match_record(db, GO, "Go", set()) == []          # daily: held back
    crit = {**GO, "database_specific": {"severity": "CRITICAL"}}
    assert [c.full_name for c in await vw.match_record(db, crit, "Go", set())] == ["o/go"]
