"""Stricter "Safe to connect" (Kenne, 2026-12-04).

1. Too little code to check (fewer than 8 files read) reads Review, with the file count.
2. A critical known vulnerability in a runtime dependency the tool ships reads Review,
   naming the dependency and the advisory id. A high one does too only with the
   ``scanner_review_high_dependency_advisories`` setting (off by default). Dev-only
   dependencies never reach the decision, and an advisory whose fix the pinned version
   already has is dropped before it does.

The table cases live in ``tests/test_decision.py`` (shared with the TS twin); this file
covers the setting, the helpers, and the supply-chain end of the dependency rule.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import httpx
import pytest

from src.scanner import lockfiles as lf
from src.scanner.lockfiles import Dep
from src.scanner.supply_chain import (
    analyze_supply_chain,
    pinned_version_is_fixed,
    summarize_osv,
)
from src.scanner.verdict import (
    bundled_reason,
    certified_mark_status,
    decide,
    finding_decides,
    is_shipped_dependency_vuln,
    thin_reason,
    verdict_reason,
)

ROOT = Path(__file__).resolve().parent.parent


def _dep(severity: str, pkg: str = "lodash@4.17.20 (GHSA-35jh-r3h4-6jhm)", **kw) -> dict:
    return {"category": "dependency", "name": f"Vulnerable dependency: {pkg}",
            "severity": severity, "file_path": "lockfile", "line_number": 1,
            "shipped": True, "kind": "defect", "installed": True, **kw}


def _scan(score: int = 88, files: int = 120, items=(), **extra) -> dict:
    return {"trust_score": score, "findings": {"items": list(items)},
            "metadata": {"files_scanned": files}, **extra}


# ── rule 1: thin coverage ────────────────────────────────────────────────────────

@pytest.mark.parametrize("files,reason", [
    (0, "too little code to check: no files read"),
    (1, "too little code to check: 1 file read"),
    (7, "too little code to check: 7 files read"),
])
def test_thin_reason(files, reason):
    assert thin_reason(files) == reason
    d = decide(_scan(82, files))
    assert (d.decision, d.reason) == ("review", reason)


@pytest.mark.parametrize("files,oversized,reason", [
    (1, 1, "code ships as a few large bundled files: 1 file read, 1 over 500 KB not fully "
           "read"),
    (6, 2, "code ships as a few large bundled files: 6 files read, 2 over 500 KB not fully "
           "read"),
    (7, 1, "code ships as a few large bundled files: 7 files read, 1 over 500 KB not fully "
           "read"),
])
def test_bundled_reason(files, oversized, reason):
    assert bundled_reason(files, oversized) == reason
    d = decide(_scan(82, files, coverage={"surface": "npm", "scan_depth": "artifact"},
                     coverage_gaps={"oversized_files": oversized}))
    assert (d.decision, d.reason, d.kind) == ("review", reason, "thin_coverage")


def test_eight_files_is_not_thin():
    assert decide(_scan(88, 8)).decision == "safe"


def test_thin_verdict_reason_and_mark():
    data = _scan(82, 3, certified={"eligible": True})
    assert verdict_reason(data) == "thin_coverage"
    assert certified_mark_status(data) == (False, "not_safe")


def test_remote_mcp_tool_definitions_stay_safe():
    """A live MCP server scan reads its tool definitions in full: few tools is not thin
    coverage. An unread tool list is still Review."""
    d = decide(_scan(82, 2, coverage={"surface": "mcp"}))
    assert (d.decision, d.reason) == ("safe",
                                      "tool definitions clean; server code not inspected")
    d = decide(_scan(82, 0, coverage={"surface": "mcp"},
                     coverage_gaps={"tool_list_unread": True}))
    assert (d.decision, d.reason) == ("review", "the server's tool list could not be read")


def test_thin_never_moves_a_stricter_answer():
    """Do not connect and earlier Review reasons are untouched by the thin rule."""
    crit = {"category": "code_safety", "name": "Eval of input", "severity": "critical",
            "file_path": "src/x.py", "shipped": True, "kind": "defect", "installed": True}
    assert decide(_scan(30, 3, [crit])).decision == "do_not_connect"
    assert decide(_scan(40, 3)).reason == "trust score 40/100 is under 51"
    assert decide(_scan(80, 3, deprecation="use y")).reason == \
        "the maintainer has deprecated this package"


# ── rule 2: shipped dependency with a known vulnerability ────────────────────────

def test_critical_shipped_dependency_reads_review():
    d = decide(_scan(92, 300, [_dep("critical")]))
    assert d.decision == "review"
    assert d.reason == ("a dependency it ships has a critical known vulnerability: "
                        "lodash 4.17.20 (GHSA-35jh-r3h4-6jhm)")
    assert verdict_reason(_scan(92, 300, [_dep("critical")])) != "clean"


def test_dev_only_or_not_installed_dependency_never_decides():
    for item in (_dep("critical", installed=False), _dep("critical", shipped=False),
                 _dep("critical", kind="capability")):
        assert decide(_scan(92, 300, [item])).decision == "safe", item
        assert not is_shipped_dependency_vuln(item)


def test_malicious_dependency_is_still_do_not_connect():
    mal = {**_dep("critical"), "name": "Known-malicious package: evil@1.0.0 (MAL-2025-1)"}
    d = decide(_scan(30, 300, [mal]))
    assert (d.decision, d.reason) == ("do_not_connect",
                                      "a known-malicious dependency: evil@1.0.0 (MAL-2025-1)")


def test_high_dependency_is_safe_by_default_and_review_with_the_setting(monkeypatch):
    data = _scan(88, 300, [_dep("high", "tar@6.1.0 (GHSA-x)")])
    assert decide(data).decision == "safe"
    assert decide(data, review_high_deps=False).decision == "safe"
    on = decide(data, review_high_deps=True)
    assert (on.decision, on.reason) == (
        "review", "a dependency it ships has a high known vulnerability: tar 6.1.0 (GHSA-x)")
    # the setting is read when the caller passes nothing
    from src.config import settings
    monkeypatch.setattr(settings, "scanner_review_high_dependency_advisories", True)
    assert decide(data).decision == "review"


def test_critical_is_named_before_high_with_the_setting():
    data = _scan(88, 300, [_dep("high", "tar@6.1.0 (GHSA-x)"), _dep("critical")])
    assert decide(data, review_high_deps=True).reason.startswith(
        "a dependency it ships has a critical known vulnerability: lodash 4.17.20")


def test_listed_order_still_leads_with_the_tools_own_code():
    """finding_decides stays the tool's own deciding findings: a dependency advisory
    sorts right after them (shipped, critical), never ahead of what a reason names."""
    assert not finding_decides(_dep("critical"))


def test_setting_defaults_off():
    from src.config import Settings
    assert Settings.model_fields["scanner_review_high_dependency_advisories"].default is False


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_ts_twin_reads_the_high_dependency_option():
    cases = [_scan(88, 300, [_dep("high", "tar@6.1.0 (GHSA-x)")]),
             _scan(88, 300, [_dep("critical")])]
    script = (
        "const m = await import(process.argv[1]);"
        "let s='';process.stdin.on('data',d=>s+=d);process.stdin.on('end',()=>{"
        "const xs=JSON.parse(s);"
        "const out=xs.flatMap(x=>[m.decide(x), m.decide(x,{reviewHighDeps:true})]);"
        "process.stdout.write(JSON.stringify(out));});"
    )
    ts = ROOT / "web" / "src" / "components" / "trust" / "gradeSystem.ts"
    proc = subprocess.run(
        ["node", "--no-warnings", "--experimental-strip-types", "--input-type=module",
         "-e", script, str(ts)],
        input=json.dumps(cases), capture_output=True, text=True, timeout=60)
    if proc.returncode != 0 and "strip-types" in proc.stderr:
        pytest.skip("node lacks type stripping")
    assert proc.returncode == 0, proc.stderr
    want = []
    for c in cases:
        for flag in (False, True):
            d = decide(c, review_high_deps=flag)
            want.append({"decision": d.decision, "final": d.final, "reason": d.reason})
    assert json.loads(proc.stdout) == want


# ── the supply-chain end: not-affected versions and dev-only dependencies ────────

def _ghsa(fixed: str, eco: str = "npm", name: str = "lodash", sev: str = "CRITICAL") -> dict:
    return {"id": "GHSA-1", "database_specific": {"severity": sev},
            "affected": [{"package": {"ecosystem": eco, "name": name},
                          "ranges": [{"type": "SEMVER",
                                      "events": [{"introduced": "0"}, {"fixed": fixed}]}]}]}


def test_pinned_version_past_the_fix_is_not_affected():
    assert pinned_version_is_fixed(_ghsa("4.17.21"), Dep(lf.ECO_NPM, "lodash", "4.17.21"))
    assert not pinned_version_is_fixed(_ghsa("4.17.21"), Dep(lf.ECO_NPM, "lodash", "4.17.20"))


def test_unreadable_record_keeps_osvs_match():
    dep = Dep(lf.ECO_NPM, "lodash", "4.17.21")
    assert not pinned_version_is_fixed({"id": "GHSA-1"}, dep)          # not hydrated
    git_only = _ghsa("4.17.21")
    git_only["affected"][0]["ranges"][0]["type"] = "GIT"
    assert not pinned_version_is_fixed(git_only, dep)                  # commit ranges
    other = _ghsa("4.17.21", name="underscore")
    assert not pinned_version_is_fixed(other, dep)                     # another package
    deb = Dep("Debian:12", "openssl", "3.0.11-1~deb12u2")
    assert not pinned_version_is_fixed(_ghsa("3.0.0", eco="Debian:12", name="openssl"), deb)


def test_a_second_unreadable_range_that_covers_the_version_keeps_the_advisory():
    rec = _ghsa("4.17.21")
    rec["affected"][0]["ranges"].append(
        {"type": "GIT", "repo": "https://x", "events": [{"introduced": "0"}]})
    assert not pinned_version_is_fixed(rec, Dep(lf.ECO_NPM, "lodash", "4.17.21"))
    # the same with an unparseable event in a second SEMVER range
    rec = _ghsa("4.17.21")
    rec["affected"][0]["ranges"].append(
        {"type": "SEMVER", "events": [{"introduced": "5.0.0-x.y.z.w"}, {"fixed": "v-6"}]})
    assert not pinned_version_is_fixed(rec, Dep(lf.ECO_NPM, "lodash", "4.17.21"))


def test_a_versions_list_plus_a_git_only_range_keeps_the_advisory():
    rec = {"id": "GHSA-1", "affected": [{
        "package": {"ecosystem": "npm", "name": "lodash"},
        "versions": ["4.17.20"],
        "ranges": [{"type": "GIT", "repo": "https://x", "events": [{"introduced": "0"}]}]}]}
    assert not pinned_version_is_fixed(rec, Dep(lf.ECO_NPM, "lodash", "4.17.21"))


def test_versions_compare_normalised_pep440():
    """PyPI ``1.0`` is ``1.0.0``: listed as affected, so the advisory stays."""
    rec = {"id": "PYSEC-1", "affected": [{
        "package": {"ecosystem": "PyPI", "name": "foo"}, "versions": ["1.0"]}]}
    assert not pinned_version_is_fixed(rec, Dep(lf.ECO_PYPI, "foo", "1.0.0"))
    rng = {"id": "PYSEC-2", "affected": [{
        "package": {"ecosystem": "PyPI", "name": "foo"},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"},
                                                    {"fixed": "1.0.1"}]}]}]}
    assert not pinned_version_is_fixed(rng, Dep(lf.ECO_PYPI, "foo", "1.0"))
    assert pinned_version_is_fixed(rng, Dep(lf.ECO_PYPI, "foo", "1.0.1.0"))


def test_npm_alias_version_is_unreadable():
    assert not pinned_version_is_fixed(_ghsa("1.0.0", name="foo"),
                                       Dep(lf.ECO_NPM, "foo", "npm:foo@1.0.0"))


def test_four_part_npm_version_is_unreadable_not_truncated():
    # 1.2.3.4 must not be read as 1.2.3 (which would be past a 1.2.3 fix)
    assert not pinned_version_is_fixed(_ghsa("1.2.3", name="foo"),
                                       Dep(lf.ECO_NPM, "foo", "1.2.3.4"))


def test_summarize_osv_drops_an_advisory_the_pinned_version_is_past():
    deps = [Dep(lf.ECO_NPM, "lodash", "4.17.21"), Dep(lf.ECO_NPM, "lodash", "4.17.20")]
    batch = [{"vulns": [{"id": "GHSA-1"}]}, {"vulns": [{"id": "GHSA-1"}]}]
    findings, counts, _ = summarize_osv(deps, batch, {"GHSA-1": _ghsa("4.17.21")})
    assert [f["name"] for f in findings] == ["Vulnerable dependency: lodash@4.17.20 (GHSA-1)"]
    assert counts == {"critical": 1}


def test_summarize_osv_never_drops_a_malicious_record():
    mal = {**_ghsa("4.17.21"), "id": "MAL-2025-9"}
    findings, counts, malicious = summarize_osv(
        [Dep(lf.ECO_NPM, "lodash", "4.17.21")], [{"vulns": [{"id": "MAL-2025-9"}]}],
        {"MAL-2025-9": mal})
    assert malicious == ["MAL-2025-9"] and counts == {"critical": 1}


@pytest.mark.asyncio
async def test_dev_only_critical_never_reaches_the_decision():
    """A critical advisory on a dev-only dependency is never queried; the same advisory
    on a runtime dependency reads Review."""
    lock = {"package-lock.json": json.dumps({"lockfileVersion": 3, "packages": {
        "": {"name": "root"},
        "node_modules/lodash": {"version": "4.17.20", "dev": True},
        "node_modules/minimist": {"version": "1.2.0"}}})}
    queried: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/querybatch":
            qs = json.loads(request.content)["queries"]
            queried.extend(q["package"]["name"] for q in qs)
            return httpx.Response(200, json={"results": [
                {"vulns": [{"id": f"GHSA-{q['package']['name']}"}]} for q in qs]})
        if request.url.path.startswith("/v1/vulns/"):
            vid = request.url.path.rsplit("/", 1)[-1]
            return httpx.Response(200, json={
                "id": vid, "database_specific": {"severity": "CRITICAL"}})
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        sc = await analyze_supply_chain(lock, use_depsdev=False, use_scorecard=False,
                                        client=client)
    assert queried == ["minimist"]
    items = [{**f, "shipped": True, "kind": "defect", "installed": True} for f in sc.findings]
    d = decide(_scan(90, 200, items))
    assert (d.decision, d.reason) == (
        "review", "a dependency it ships has a critical known vulnerability: "
                  "minimist 1.2.0 (GHSA-minimist)")


# ── the one-off re-decide pass over stored answers ───────────────────────────────

def test_redecide_moves_only_safe_to_review():
    from scripts.redecide_stricter_safe import needs_rescan, redecide

    assert redecide("safe", "nothing found; little code to inspect", 3) == (
        "review", "too little code to check: 3 files read")
    assert redecide("safe", "no critical or high findings in 5 files", 5) == (
        "review", "too little code to check: 5 files read")
    assert redecide("safe", "nothing found in 40 files", 40) is None
    # a stored answer that is not Safe never moves, and a remote MCP reason stays
    assert redecide("review", "one high finding in its code: x", 3) is None
    assert redecide("safe", "tool definitions clean; server code not inspected", 2) is None
    # the dependency rule, from a page snapshot's listed advisories
    old = "no critical or high findings in its code (dependencies: 1 critical advisory)"
    assert redecide("safe", old, 120, [_dep("critical")]) == (
        "review", "a dependency it ships has a critical known vulnerability: "
                  "lodash 4.17.20 (GHSA-35jh-r3h4-6jhm)")
    # a not-installed high in the snapshot never blocks the move (only deps are read)
    assert redecide("safe", old, 120, [
        _dep("critical"), {"category": "code_safety", "name": "x", "severity": "high",
                           "file_path": "Makefile"}])[1].startswith("a dependency it ships")
    assert redecide("safe", old.replace("critical", "high"), 120,
                    [_dep("high", "tar@6.1.0 (GHSA-x)")]) is None
    assert needs_rescan("safe", old, 120) and not needs_rescan("review", old, 120)
    # the old thin reason with no stored count is decided from its text, not listed
    assert not needs_rescan("safe", "nothing found; little code to inspect", None)


def test_redecide_old_thin_reason_without_a_file_count():
    """Rows written before the file count was kept (react-is, certifi, minimist): the
    pre-12-04 Safe reason only ever read "little code to inspect" under 8 files."""
    from scripts.redecide_stricter_safe import count_from_reason, redecide

    assert redecide("safe", "nothing found; little code to inspect", None) == (
        "review", "too little code to check: fewer than 8 files read")
    assert redecide("safe", "nothing found; little code to inspect; a published advisory",
                    None, surface="pypi") == (
        "review", "too little code to check: fewer than 8 files read")
    assert redecide("safe", "nothing found; no code to inspect", None) == (
        "review", "too little code to check: no files read")
    assert redecide("safe", "nothing found; no code to inspect", None, surface="docker") == (
        "review", "too little code to check: only the image config was read")
    # a skill is read in full, a live MCP server is not a code scan: never moved
    assert redecide("safe", "nothing found; little code to inspect", None,
                    surface="openclaw") is None
    assert redecide("safe", "nothing found; little code to inspect", None,
                    surface="mcp") is None
    # a Safe reason that names its count is read for it (pkg-config, rustc_version)
    assert count_from_reason("no critical or high findings in 6 files") == 6
    assert count_from_reason("nothing found in 1,204 files") == 1204
    assert count_from_reason("no critical or high findings in shipped code (4 files); "
                             "1 high only in tests or other files it does not ship") == 4
    assert redecide("safe", "no critical or high findings in 6 files", None) == (
        "review", "too little code to check: 6 files read")
    assert redecide("safe", "nothing found in 40 files", None) is None
    # no count and no old thin reason: left alone, as before
    assert redecide("safe", "nothing found", None) is None
    assert redecide("review", "nothing found; little code to inspect", None) is None


def test_redecide_launch_rows_without_a_file_count(tmp_path):
    from scripts.redecide_stricter_safe import launch_moves

    pypi = {"results": [
        {"full_name": "certifi", "trust_score": 74, "critical": 0, "high": 0,
         "decision": "safe", "decision_reason": "nothing found; little code to inspect"},
        {"full_name": "big", "trust_score": 90, "decision": "safe",
         "decision_reason": "nothing found in 300 files"},
    ]}
    path = tmp_path / "pypi-agents-results.json"
    path.write_text(json.dumps(pypi))
    moves, rescan = launch_moves(tmp_path, apply=False)
    assert [m["name"] for m in moves] == ["certifi"] and rescan == []
    launch_moves(tmp_path, apply=True)
    rows = {r["full_name"]: r for r in json.loads(path.read_text())["results"]}
    assert (rows["certifi"]["decision"], rows["certifi"]["decision_reason"]) == (
        "review", "too little code to check: fewer than 8 files read")
    assert rows["big"]["decision"] == "safe"


def test_redecide_launch_files_dry_run_then_apply(tmp_path):
    from scripts.redecide_stricter_safe import launch_moves

    npm = {"results": [
        {"full_name": "a/thin", "trust_score": 74, "files_scanned": 2, "critical": 0,
         "high": 0, "decision": "safe", "decision_reason": "nothing found; little code to "
                                                           "inspect"},
        {"full_name": "a/big", "trust_score": 90, "files_scanned": 40, "decision": "safe",
         "decision_reason": "nothing found in 40 files"},
        {"full_name": "a/old", "trust_score": 82, "files_scanned": 5, "critical": 0,
         "high": 0},  # written before answers were stored: decided from the counts
        {"full_name": "a/dep", "trust_score": 88, "files_scanned": 90, "decision": "safe",
         "decision_reason": "no critical or high findings in its code (dependencies: "
                            "1 critical advisory)"},
        {"full_name": "a/err", "trust_score": None, "scan_error": "fetch"},
    ]}
    path = tmp_path / "npm-agents-results.json"
    path.write_text(json.dumps(npm))
    before = path.read_text()
    moves, rescan = launch_moves(tmp_path, apply=False)
    assert [m["name"] for m in moves] == ["a/thin", "a/old"]
    assert [r["name"] for r in rescan] == ["a/dep"]
    assert path.read_text() == before  # a dry run writes nothing
    launch_moves(tmp_path, apply=True)
    rows = {r["full_name"]: r for r in json.loads(path.read_text())["results"]}
    assert (rows["a/thin"]["decision"], rows["a/thin"]["decision_reason"]) == (
        "review", "too little code to check: 2 files read")
    assert rows["a/old"]["decision_reason"] == "too little code to check: 5 files read"
    assert rows["a/big"]["decision"] == "safe" and rows["a/dep"]["decision"] == "safe"


def test_decision_kind_names_a_thin_coverage_review():
    assert decide(_scan(82, 3)).kind == "thin_coverage"
    assert decide(_scan(80, 0, coverage={"surface": "docker"})).kind == "thin_coverage"
    pending = decide(_scan(82, 3, behavioral={"ran": False, "pending": True}))
    assert pending.kind == "thin_coverage" and not pending.final
    assert decide(_scan(92, 300, [_dep("critical")])).kind == ""
    assert decide(_scan(92, 300)).kind == ""
    # kind is not part of the three API fields or equality
    assert "kind" not in decide(_scan(82, 3)).as_dict()


def test_skill_surface_is_read_in_full_not_thin():
    d = decide(_scan(82, 1, coverage={"surface": "openclaw"}))
    assert (d.decision, d.reason, d.kind) == ("safe", "nothing found in 1 file", "")


def test_redecide_skips_skills_and_clears_the_certified_grade(monkeypatch):
    from scripts.redecide_stricter_safe import redecide, uncertified_grade

    assert redecide("safe", "nothing found; little code to inspect", 2,
                    surface="openclaw") is None
    assert redecide("safe", "nothing found; no code to inspect", 0, surface="docker") == (
        "review", "too little code to check: only the image config was read")
    from src.config import settings
    monkeypatch.setattr(settings, "scanner_certified_grade_gate", True)
    assert uncertified_grade("A+", 92, 0) == "A"
    assert uncertified_grade("A", 92, 0) == "A" and uncertified_grade("B", 70, 0) == "B"


@pytest.mark.integration  # reads and writes community_scans (Postgres)
@pytest.mark.asyncio
async def test_redecide_community_rows_streams_commits_and_uncertifies(monkeypatch):
    import uuid

    from sqlalchemy import delete, select
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
    from sqlalchemy.pool import NullPool

    from scripts.redecide_stricter_safe import community_moves
    from src.config import settings
    from src.models import CommunityScan

    # An engine of this test's own, on this test's event loop (the app's pooled engine
    # may hold connections opened on another test's loop).
    engine = create_async_engine(settings.database_url, poolclass=NullPool)
    async_session = async_sessionmaker(engine, expire_on_commit=False)

    monkeypatch.setattr(settings, "scanner_certified_grade_gate", True)
    dep_reason = "no critical or high findings in its code (dependencies: 1 critical advisory)"
    rows = [
        ("npm", "dep", 92, "A+", dep_reason, {"files_scanned": 120, "items": [_dep("critical")]}),
        ("npm", "thin", 74, "B", "nothing found; little code to inspect",
         {"files_scanned": 3, "items": []}),
        ("openclaw", "skill", 82, "A", "nothing found; little code to inspect",
         {"files_scanned": 2, "items": []}),
        ("npm", "big", 95, "A+", "nothing found in 300 files", {"files_scanned": 300,
                                                                "items": []}),
        # captured before page snapshots: no file count, the old reason decides
        ("crates", "nosnap", 74, "B", "nothing found; little code to inspect", None),
    ]
    # This test's own rows (a unique owner), so it passes whatever else the table holds,
    # and it removes them at the end.
    owner = f"o-{uuid.uuid4().hex[:8]}"
    mine = CommunityScan.owner == owner
    async with async_session() as db:
        for surface, name, score, grade, reason, snap in rows:
            db.add(CommunityScan(surface=surface, owner=owner, repo=name,
                                 full_name=f"{owner}/{name}",
                                 trust_score=score, grade=grade, critical=0, high=0,
                                 decision="safe", decision_reason=reason,
                                 page_snapshot=snap))
        await db.commit()
    try:
        moves, _ = await community_moves(apply=False, batch=1, session_factory=async_session)
        assert sorted(m["name"] for m in moves if m["name"].startswith(owner + "/")) == [
            f"{owner}/dep", f"{owner}/nosnap", f"{owner}/thin"]
        async with async_session() as db:
            assert {r.decision for r in (await db.execute(
                select(CommunityScan).where(mine))).scalars()} == {"safe"}  # dry run
        await community_moves(apply=True, batch=1, session_factory=async_session)
        async with async_session() as db:
            got = {r.repo: (r.decision, r.decision_reason, r.grade)
                   for r in (await db.execute(select(CommunityScan).where(mine))).scalars()}
    finally:
        async with async_session() as db:
            await db.execute(delete(CommunityScan).where(mine))
            await db.commit()
    assert got["dep"] == ("review", "a dependency it ships has a critical known "
                                    "vulnerability: lodash 4.17.20 (GHSA-35jh-r3h4-6jhm)", "A")
    assert got["thin"] == ("review", "too little code to check: 3 files read", "B")
    assert got["nosnap"] == ("review", "too little code to check: fewer than 8 files read",
                             "B")
    assert got["skill"][0] == "safe" and got["big"] == ("safe", "nothing found in 300 files",
                                                        "A+")
    await engine.dispose()
