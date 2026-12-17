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


def _approve_mod():
    import importlib.util
    from pathlib import Path
    path = Path(__file__).resolve().parent.parent / "scripts" / "vuln_watch_approve.py"
    spec = importlib.util.spec_from_file_location("vw_approve", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _p(name, adv, prio="now"):
    return {"full_name": name, "advisory": adv, "priority": prio}


@pytest.mark.asyncio
async def test_remove_pending_keeps_entries_added_during_the_run():
    redis = FakeRedis()
    redis.d[vw.PENDING_KEY] = json.dumps([_p("a", "X"), _p("b", "Y")])
    # the watch pass adds an entry while the approval run is re-scanning
    redis.d[vw.PENDING_KEY] = json.dumps([_p("a", "X"), _p("b", "Y"), _p("c", "Z")])
    rest = await vw.remove_pending(redis, {("a", "X")})
    assert [e["full_name"] for e in rest] == ["b", "c"]
    assert json.loads(redis.d[vw.PENDING_KEY]) == rest


@pytest.mark.asyncio
async def test_approve_rescans_each_tool_once_and_keeps_unscanned_rows():
    mod = _approve_mod()
    calls = []

    async def rescan_one(name):
        calls.append(name)
        return {"a": ("safe", "review", True),       # really re-scanned, worse
                "b": ("review", "review", False),    # cached / still running
                "c": ("do_not_connect", "safe", True)}[name]

    chosen = [_p("a", "X"), _p("a", "X2"), _p("b", "Y"), _p("c", "Z")]
    done, report = await mod.approve_entries(chosen, rescan_one)
    assert calls == ["a", "b", "c"]                       # "a" once for two advisories
    assert done == {("a", "X"), ("a", "X2"), ("c", "Z")}  # "b" stays pending
    lines = dict(report)
    assert lines["a"].endswith("WORSE")
    assert lines["b"].startswith("NOT RE-SCANNED")
    assert "BETTER (unconfirmed)" in lines["c"]


@pytest.mark.asyncio
async def test_approve_failure_and_missing_row():
    mod = _approve_mod()

    async def rescan_one(name):
        if name == "boom":
            raise RuntimeError("down")
        return None

    done, report = await mod.approve_entries([_p("boom", "X"), _p("gone", "Y")], rescan_one)
    assert done == {("gone", "Y")}
    assert dict(report)["boom"].startswith("FAILED")


def test_got_better():
    assert vw.got_better("review", "safe") and vw.got_better("do_not_connect", "review")
    assert not vw.got_better("safe", "review") and not vw.got_better("safe", "safe")
    assert not vw.got_better(None, "safe") and not vw.got_better("review", None)


def test_select_approved_by_advisory_id_survives_a_shifted_list():
    pending = [_p("a", "GHSA-1111"), _p("b", "MAL-2026-7"), _p("c", "GHSA-1111")]
    ok, rest = vw.select_approved(pending, "ghsa-1111")
    assert [e["full_name"] for e in ok] == ["a", "c"] and rest == [pending[1]]
    shifted = [_p("new", "GHSA-9")] + pending
    ok, _ = vw.select_approved(shifted, "MAL-2026-7")
    assert [e["full_name"] for e in ok] == ["b"]


def test_unmatched_parts_names_typos_and_out_of_range_positions():
    pending = [{"full_name": "a", "advisory": "GHSA-1111"},
               {"full_name": "b", "advisory": "MAL-2026-7"}]
    assert vw.unmatched_parts(pending, "all") == []
    assert vw.unmatched_parts(pending, "now") == []
    assert vw.unmatched_parts(pending, "ghsa-1111, 2, 9, GHSA-typo") == ["9", "GHSA-typo"]
