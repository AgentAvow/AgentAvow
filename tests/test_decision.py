"""The three-phrase decision (``src.scanner.verdict.decide``) — every branch, table-driven,
and the TS twin (``decide()`` in ``web/src/components/trust/gradeSystem.ts``) run on the
same table with byte-identical output."""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from src.scanner.verdict import Decision, decide
from src.trust_tiers import (
    DECISIONS,
    REVIEW_PHRASE,
    decision_color,
    decision_label,
    headline,
    is_certified,
    verdict_phrase,
)

ROOT = Path(__file__).resolve().parent.parent


def _f(severity, name="Finding", **kw):
    return {"category": kw.pop("category", "code_safety"), "name": name,
            "severity": severity, "file_path": kw.pop("file_path", "src/x.py"),
            "line_number": 1, "shipped": kw.pop("shipped", True),
            "kind": kw.pop("kind", "defect"), "installed": kw.pop("installed", True), **kw}


def _dep(severity, pkg="lib@1.0.0 (GHSA-xxxx)"):
    """A vulnerable-dependency finding as the API lists it."""
    return _f(severity, f"Vulnerable dependency: {pkg}", category="dependency",
              file_path="lockfile")


def _scan(score=92, files=120, items=(), crit=None, high=None, **extra):
    findings = {"items": list(items)}
    if crit is not None:
        findings["critical"] = crit
    if high is not None:
        findings["high"] = high
    return {"trust_score": score, "findings": findings,
            "metadata": {"files_scanned": files}, **extra}


# A published package read from its artifact (``coverage.scan_depth`` "artifact").
_PKG = {"surface": "npm", "scan_depth": "artifact"}


def _skill_repo(score=82, files=2, items=(), skill_md="SKILL.md", layout=None, meta=None,
                gaps=None, digests=None, **extra):
    """A GitHub repo scan of a repo that is one Agent Skill (``coverage.skill_repo``),
    read in full unless a field says otherwise."""
    lay = {"skill_mds": 1, "skill_md": skill_md, "files_outside": 0,
           "skill_files_unread": 0, "symlinks": 0, "submodules": 0, "owner_excludes": 0,
           "skill_ungraded": 0}
    lay.update(layout or {})
    data = _scan(score, files, items, **extra)
    data["findings"].update({"critical": 0, "high": 0, "medium": 0})
    data["metadata"].update({"total_scannable_files": files, "sampled": False, **(meta or {})})
    data.setdefault("coverage", {"surface": "github", "skill_repo": lay})
    data["tool_digests"] = digests if digests is not None else {skill_md: "sha256:x"}
    data["coverage_gaps"] = gaps if gaps is not None else {}
    return data


def _bev(findings=(), **kw):
    return {"ran": True, "findings": list(findings), "attestation": {"jws": "x"}, **kw}


CERTIFIED = {"eligible": True, "checks": {"no_critical_or_high": True}}

# (id, data, decision, final, reason)
CASES = [
    # ── safe ──────────────────────────────────────────────────────────────────────
    ("clean_large", _scan(92, 1200), "safe", True, "nothing found in 1,200 files"),
    # a medium in thin coverage is still too little code to check (Kenne, 2026-12-04)
    ("thin_one_file_with_medium_is_review", _scan(70, 1, [_f("medium", "Weak hash")]),
     "review", True, "too little code to check: 1 file read"),
    ("certified_safe", _scan(98, 340, certified=CERTIFIED), "safe", True,
     "nothing found in 340 files"),
    ("mediums_only_above_51", _scan(60, 40, [_f("medium")] * 3), "safe", True,
     "no critical or high findings in 40 files"),
    ("no_files_known", {"trust_score": 85}, "safe", True, "nothing found"),
    # thin coverage reads Review with the file count (Kenne, 2026-12-04; Safe since
    # 2026-10-08, #19, until then)
    ("thin_coverage", _scan(74, 3), "review", True, "too little code to check: 3 files read"),
    ("thin_coverage_seven_files", _scan(82, 7), "review", True,
     "too little code to check: 7 files read"),
    ("thin_coverage_low_only", _scan(82, 5, [_f("low", "Minor")]), "review", True,
     "too little code to check: 5 files read"),
    ("thin_coverage_score_90_still_review", _scan(90, 6), "review", True,
     "too little code to check: 6 files read"),
    ("thin_coverage_advisory_named", _scan(82, 4, advisories=[
        {"id": "GHSA-low", "severity": "low", "affects_scanned_version": False}]),
     "review", True, "too little code to check: 4 files read"),
    ("eight_files_not_thin", _scan(88, 8), "safe", True, "nothing found in 8 files"),
    # zero files read (a metapackage like fastmcp 4.x, whose code ships in a dependency)
    # is the thinnest coverage, not a plain "nothing found" (#22 follow-up)
    ("zero_files_is_thin", _scan(74, 0), "review", True,
     "too little code to check: no files read"),
    ("zero_files_low_only_is_thin", _scan(74, 0, [_f("low", "Minor")]), "review", True,
     "too little code to check: no files read"),
    ("zero_files_medium_is_thin", _scan(70, 0, [_f("medium", "Weak hash")]), "review", True,
     "too little code to check: no files read"),
    ("zero_files_high_still_review", _scan(70, 0, [_f("high", "Install hook", category="install_hook",
                                                      file_path="package.json")], high=1),
     "review", True, "one high finding in its install script: install hook"),
    ("zero_tools_remote_mcp_keeps_its_reason", _scan(74, 0, coverage={"surface": "mcp"}),
     "safe", True, "tool definitions clean; server code not inspected"),
    ("files_scanned_null_is_unknown_not_thin",
     {"trust_score": 85, "metadata": {"files_scanned": None}}, "safe", True, "nothing found"),
    ("thin_remote_mcp", _scan(82, 4, coverage={"surface": "mcp"},
                              surface_detail={"surface": "mcp", "tool_count": 4}),
     "safe", True, "tool definitions clean; server code not inspected"),
    ("thin_remote_mcp_surface_detail_only", _scan(82, 4, surface_detail={"surface": "mcp"}),
     "safe", True, "tool definitions clean; server code not inspected"),
    ("thin_stdio_mcp_package_is_code", _scan(82, 4, coverage={"surface": "npm"},
                                            metadata={"files_scanned": 4,
                                                      "is_mcp_server": True}),
     "review", True, "too little code to check: 4 files read"),
    ("thin_remote_mcp_medium_stays_safe", _scan(80, 3, [_f("medium", "Vague description",
                                                          file_path="tool:fetch")],
                                                coverage={"surface": "mcp"}),
     "safe", True, "no critical or high findings in 3 files"),
    # an Agent Skill is read in full: a one- or two-file skill is not thin coverage
    ("thin_skill_stays_safe", _scan(82, 2, coverage={"surface": "openclaw"}), "safe", True,
     "nothing found in 2 files"),
    ("thin_skill_surface_detail_stays_safe", _scan(82, 1, surface_detail={"surface": "openclaw"}),
     "safe", True, "nothing found in 1 file"),
    ("thin_skill_high_still_review", _scan(70, 2, [_f("high", "Reads your SSH keys",
                                                      file_path="SKILL.md")], high=1,
                                           coverage={"surface": "openclaw"}),
     "review", True, "one high finding in instructions it gives agents: reads your SSH keys"),
    # a GitHub repo that is one skill, read in full, with nothing found at medium or
    # above, is not thin coverage either (Kenne, 2026-12-05)
    ("thin_github_single_skill_root_stays_safe", _skill_repo(82, 2), "safe", True,
     "nothing found in 2 files"),
    ("thin_github_single_skill_nested_stays_safe",
     _skill_repo(84, 3, [_f("low", "fs read", kind="capability")],
                 skill_md="skills/audit/SKILL.md"),
     "safe", True, "nothing found in 3 files"),
    ("thin_github_single_skill_medium_is_review",
     _skill_repo(80, 2, [_f("medium", "Weak hash")]), "review", True,
     "too little code to check: 2 files read"),
    ("thin_github_single_skill_medium_count_is_review",
     {**_skill_repo(80, 2), "findings": {"items": [], "critical": 0, "high": 0,
                                         "medium": 1}},
     "review", True, "too little code to check: 2 files read"),
    ("thin_github_skill_collection_is_review",
     _skill_repo(82, 4, layout={"skill_mds": 2, "skill_md": None}), "review", True,
     "too little code to check: 4 files read"),
    ("thin_github_skill_plus_code_is_review",
     _skill_repo(82, 4, skill_md="skills/a/SKILL.md", layout={"files_outside": 2}),
     "review", True, "too little code to check: 4 files read"),
    ("thin_github_skill_symlink_is_review", _skill_repo(82, 2, layout={"symlinks": 1}),
     "review", True, "too little code to check: 2 files read"),
    ("thin_github_skill_submodule_is_review", _skill_repo(82, 2, layout={"submodules": 1}),
     "review", True, "too little code to check: 2 files read"),
    ("thin_github_skill_owner_excludes_is_review",
     _skill_repo(82, 2, layout={"owner_excludes": 1}),
     "review", True, "too little code to check: 2 files read"),
    ("thin_github_skill_not_graded_as_a_skill_is_review",
     _skill_repo(82, 2, layout={"skill_ungraded": 1}),
     "review", True, "too little code to check: 2 files read"),
    ("thin_github_skill_layout_missing_a_count_is_review",
     _skill_repo(82, 2, layout={"symlinks": None}),
     "review", True, "too little code to check: 2 files read"),
    ("thin_github_skill_text_unread_is_review",
     _skill_repo(82, 2, layout={"skill_files_unread": 3}), "review", True,
     "too little code to check: 2 files read"),
    ("thin_github_skill_md_not_read_is_review", _skill_repo(82, 2, digests={}),
     "review", True, "too little code to check: 2 files read"),
    ("thin_github_skill_second_skill_md_read_is_review",
     _skill_repo(82, 2, digests={"SKILL.md": "a", "x/SKILL.md": "b"}),
     "review", True, "too little code to check: 2 files read"),
    # Only a file NAMED SKILL.md is a second skill (review, 2026-12-11).
    ("thin_github_skill_md_named_document_is_not_a_second_skill",
     _skill_repo(82, 2, digests={"SKILL.md": "a", "docs/writing-a-skill.md": "b"}),
     "safe", True, "nothing found in 2 files"),
    ("thin_github_skill_sampled_is_review", _skill_repo(82, 2, meta={"sampled": True}),
     "review", True, "too little code to check: 2 files read"),
    ("thin_github_skill_selected_not_read_is_review",
     _skill_repo(82, 2, meta={"total_scannable_files": 3}), "review", True,
     "too little code to check: 2 files read"),
    ("thin_github_skill_no_total_is_review",
     _skill_repo(82, 2, meta={"total_scannable_files": None}), "review", True,
     "too little code to check: 2 files read"),
    ("thin_github_skill_any_gap_is_review",
     _skill_repo(82, 2, gaps={"oversized_files": 1}), "review", True,
     "too little code to check: 2 files read"),
    ("thin_github_skill_package_surface_is_review",
     _skill_repo(82, 2, coverage={"surface": "npm", "skill_repo": {
         "skill_mds": 1, "skill_md": "SKILL.md", "files_outside": 0,
         "skill_files_unread": 0, "symlinks": 0, "submodules": 0, "owner_excludes": 0,
           "skill_ungraded": 0}}),
     "review", True, "too little code to check: 2 files read"),
    ("thin_github_skill_no_layout_is_review",
     _skill_repo(82, 2, coverage={"surface": "github"}), "review", True,
     "too little code to check: 2 files read"),
    ("thin_github_skill_odd_layout_is_review",
     _skill_repo(82, 2, layout={"skill_files_unread": "0"}), "review", True,
     "too little code to check: 2 files read"),
    # an image with no app files: only its config was read
    ("docker_config_only", _scan(80, 0, coverage={"surface": "docker"}), "review", True,
     "too little code to check: only the image config was read"),
    ("docker_few_app_files", _scan(80, 3, coverage={"surface": "docker"}), "review", True,
     "too little code to check: 3 files read"),
    ("thin_a2a_card_stays_safe", _scan(82, 2, coverage={"surface": "a2a"}), "safe", True,
     "agent card clean; agent code not inspected"),
    ("thin_x402_listing_stays_safe", _scan(82, 1, coverage={"surface": "x402"}), "safe", True,
     "nothing found in the listing"),
    ("remote_mcp_many_tools", _scan(88, 12, coverage={"surface": "mcp"}), "safe", True,
     "nothing found in 12 files"),
    ("thin_remote_mcp_high_still_review", _scan(70, 3, [_f("high", "Tool poisoning", file_path="tool:fetch")],
                                                high=1, coverage={"surface": "mcp"}),
     "review", True, "one high finding in its tool definitions: tool poisoning"),
    ("server_icon_high_is_in_tool_definitions",
     _scan(80, 3, [_f("high", "Icon carries active content: <script>",
                      file_path="server:serverInfo:icons")],
           high=1, coverage={"surface": "mcp"}),
     "review", True,
     "one high finding in its tool definitions: icon carries active content: <script>"),
    ("thin_under_51_still_review", _scan(50, 3), "review", True,
     "trust score 50/100 is under 51"),
    ("capability_never_counts", _scan(88, 30, [_f("low", "Spawns a process",
                                                  kind="capability")]),
     "safe", True, "nothing found in 30 files"),
    ("critical_in_tests_not_blocking", _scan(80, 30, [_f("critical", shipped=False,
                                                         file_path="tests/t.py")], crit=0),
     "safe", True, "no critical or high findings in shipped code (30 files); 1 critical only "
     "in tests or other files it does not ship"),
    # A high in tests/ never decides, and the reason names it rather than saying "no
    # critical or high findings" beside the listed high.
    ("high_in_tests_named_in_reason", _scan(80, 48, [
        _f("high", "Bidirectional control character (Trojan Source)", category="hidden_unicode",
           shipped=False, file_path="tests/test_paths.py"),
        _f("medium", "curl/wget piped to shell", shipped=False,
           file_path="tests/test_grader.py")], high=0),
     "safe", True, "no critical or high findings in shipped code (48 files); 1 high only in "
     "tests or other files it does not ship"),
    ("unshipped_mixed_no_files", {"trust_score": 80, "findings": {"items": [
        _f("critical", "X", shipped=False, file_path="tests/a.py"),
        _f("high", "Y", shipped=False, file_path="tests/b.py"),
        _f("high", "Z", installed=False, file_path="Makefile"),
        _f("high", "Spawns", kind="capability", shipped=False)]}},
     "safe", True, "no critical or high findings in shipped code; 1 critical and 2 high only "
     "in tests or other files it does not ship"),
    ("cloud_metadata_probe_low", _scan(90, 50, behavioral=_bev(
        [{"rule": "cloud_metadata_probe", "severity": "low", "name": "IMDS"}])),
     "safe", True, "nothing found in 50 files"),
    ("static_ssrf_medium", _scan(75, 50, [_f("medium", "Possible SSRF", category="ssrf")]),
     "safe", True, "no critical or high findings in 50 files"),
    ("live_probe_is_advisory", _scan(90, 50, behavioral=_bev(
        [{"rule": "behavioral_undeclared_egress", "severity": "high"}], plan="live-probe")),
     "safe", True, "nothing found in 50 files"),
    ("sandbox_not_run", _scan(90, 50, behavioral={"ran": False, "reason": "needs_credentials"}),
     "safe", True, "nothing found in 50 files"),
    ("adoption_never_an_input", _scan(90, 50, adoption={"score": 0}), "safe", True,
     "nothing found in 50 files"),
    ("history_advisory_not_affecting", _scan(90, 50, advisories=[
        {"id": "GHSA-old", "affects_scanned_version": False}]), "safe", True,
     "nothing found in 50 files"),
    # ── review ────────────────────────────────────────────────────────────────────
    ("one_high", _scan(85, 200, [_f("high", "Shell command with user input")], high=1),
     "review", True, "one high finding in its code: shell command with user input"),
    ("three_high", _scan(70, 200, [_f("high", "API key in source")] * 3, high=3),
     "review", True, "3 high findings in its code, including API key in source"),
    ("behavioral_undeclared_egress", _scan(70, 200, behavioral=_bev(
        [{"rule": "behavioral_undeclared_egress", "severity": "high", "name": "Egress"}])),
     "review", True, "one high finding: undeclared network call"),
    ("ssrf_internal_fetch_high_is_review", _scan(70, 200, behavioral=_bev(
        [{"rule": "ssrf_internal_fetch", "severity": "high"}])),
     "review", True, "one high finding: fetched an internal network address"),
    ("readonly_violated", _scan(70, 200, behavioral=_bev(
        [{"rule": "annotation_readonly_violated", "severity": "high"}])),
     "review", True, "one high finding: a read-only tool wrote files"),
    ("advisory_affects_version", _scan(88, 200, advisories=[
        {"id": "GHSA-abcd", "affects_scanned_version": True}]),
     "review", True, "known vulnerability GHSA-abcd affects this version"),
    ("advisory_names_the_fixed_version", _scan(88, 200, advisories=[
        {"id": "GHSA-abcd", "affects_scanned_version": True, "fixed_in": "2.31.0"}]),
     "review", True, "known vulnerability GHSA-abcd affects this version (fixed in 2.31.0)"),
    ("advisory_names_the_highest_fix", _scan(88, 200, advisories=[
        {"id": "GHSA-a", "affects_scanned_version": True, "fixed_in": "1.9.2"},
        {"id": "GHSA-b", "affects_scanned_version": True, "fixed_in": "1.10.0"},
        {"id": "GHSA-c", "affects_scanned_version": True}]),
     "review", True,
     "known vulnerability GHSA-a and 2 more advisories affect this version (fixed in 1.10.0)"),
    ("advisory_fix_ignores_unaffecting_entries", _scan(88, 200, advisories=[
        {"id": "GHSA-a", "affects_scanned_version": True, "fixed_in": "3.0.1"},
        {"id": "GHSA-old", "affects_scanned_version": False, "fixed_in": "9.9.9"}]),
     "review", True, "known vulnerability GHSA-a affects this version (fixed in 3.0.1)"),
    ("advisory_fix_mixed_date_and_semver_names_none", _scan(88, 200, advisories=[
        {"id": "GHSA-a", "affects_scanned_version": True, "fixed_in": "2.0.1"},
        {"id": "GHSA-b", "affects_scanned_version": True, "fixed_in": "2026.9.1"}]),
     "review", True, "known vulnerability GHSA-a and 1 more advisory affect this version"),
    ("advisory_fix_all_date_numbered_picks_highest", _scan(88, 200, advisories=[
        {"id": "GHSA-a", "affects_scanned_version": True, "fixed_in": "2025.9.24"},
        {"id": "GHSA-b", "affects_scanned_version": True, "fixed_in": "2026.1.14"}]),
     "review", True,
     "known vulnerability GHSA-a and 1 more advisory affect this version (fixed in 2026.1.14)"),
    ("advisory_in_incident_history", _scan(88, 200, incident_history={"advisories": [
        {"id": "PYSEC-1", "affects_scanned_version": True}]}),
     "review", True, "known vulnerability PYSEC-1 affects this version"),
    # An item without its advisory record (an older cached shape): Review, unnamed.
    ("critical_own_advisory_is_review", _scan(40, 200, [_f(
        "critical", "Published advisory affects this version: RCE",
        category="known_vulnerability", file_path="registry advisory")], crit=1),
     "review", True, "a published advisory affects this version"),
    # ── published advisories: CVSS 9.0+ on this version answers Do not connect ──────
    # (Kenne, 2026-11-18); every other reason names the advisory, by its CVE first.
    ("critical_cve_9_3_do_not_connect", _scan(45, 200, [
        _f("critical", "Published advisory affects this version: RCE",
           category="known_vulnerability", file_path="repository security advisory"),
        _f("high", "Lethal trifecta")], crit=1, high=1, incident_history={"advisories": [
            {"id": "GHSA-todo-1234-abcd", "aliases": ["CVE-2026-76807"], "severity": "critical",
             "cvss": 9.3, "fixed_in": "10.3.3", "affects_scanned_version": True}]}),
     "do_not_connect", True,
     "critical known vulnerability CVE-2026-76807 affects this version "
     "(CVSS 9.3; fixed in 10.3.3)"),
    ("high_cve_8_8_review_names_it_after_a_high", _scan(60, 200, [
        _f("high", "Published advisory affects this version: SQL injection",
           category="known_vulnerability", file_path="repository security advisory"),
        _f("high", "Lethal trifecta")], high=2, incident_history={"advisories": [
            {"id": "GHSA-mssq-1234-abcd", "aliases": ["CVE-2026-63129"], "severity": "high",
             "cvss": 8.8, "fixed_in": "0.6.0", "affects_scanned_version": True}]}),
     "review", True, "one high finding in its code: lethal trifecta; "
     "known vulnerability CVE-2026-63129 affects this version (fixed in 0.6.0)"),
    ("high_cve_8_8_review_leads_with_it", _scan(66, 200, incident_history={"advisories": [
        {"id": "GHSA-mssq-1234-abcd", "aliases": ["CVE-2026-63129"], "severity": "high",
         "cvss": 8.8, "fixed_in": "0.6.0", "affects_scanned_version": True}]}),
     "review", True, "known vulnerability CVE-2026-63129 affects this version (fixed in 0.6.0)"),
    ("cvss_decides_over_a_critical_label", _scan(66, 200, incident_history={"advisories": [
        {"id": "GHSA-x", "aliases": ["CVE-2026-1"], "severity": "critical", "cvss": 8.9,
         "affects_scanned_version": True}]}),
     "review", True, "known vulnerability CVE-2026-1 affects this version"),
    ("cvss_exactly_9_is_critical", _scan(66, 200, incident_history={"advisories": [
        {"id": "GHSA-x", "severity": "high", "cvss": 9, "affects_scanned_version": True}]}),
     "do_not_connect", True, "critical known vulnerability GHSA-x affects this version (CVSS 9.0)"),
    ("no_cvss_critical_label_falls_back", _scan(66, 200, incident_history={"advisories": [
        {"id": "GHSA-x", "aliases": ["CVE-2026-2"], "severity": "critical", "fixed_in": "1.2.0",
         "affects_scanned_version": True}]}),
     "do_not_connect", True, "critical known vulnerability CVE-2026-2 affects this version "
     "(fixed in 1.2.0)"),
    ("bad_cvss_values_fall_back_to_label", _scan(66, 200, incident_history={"advisories": [
        {"id": "GHSA-x", "severity": "high", "cvss": True, "affects_scanned_version": True},
        {"id": "GHSA-y", "severity": "high", "cvss": "9.8", "affects_scanned_version": True},
        {"id": "GHSA-z", "severity": "high", "cvss": 0, "affects_scanned_version": True}]}),
     "review", True, "known vulnerability GHSA-x and 2 more advisories affect this version"),
    ("critical_cve_fixed_version_unchanged", _scan(72, 200, incident_history={"advisories": [
        {"id": "GHSA-todo-1234-abcd", "aliases": ["CVE-2026-76807"], "severity": "critical",
         "cvss": 9.3, "fixed_in": "10.3.3", "affects_scanned_version": False}]}),
     "safe", True, "nothing found in 200 files"),
    ("critical_cve_leads_among_several", _scan(40, 200, incident_history={"advisories": [
        {"id": "GHSA-a", "aliases": ["CVE-2026-3"], "severity": "high", "cvss": 7.5,
         "fixed_in": "2.0.0", "affects_scanned_version": True},
        {"id": "GHSA-b", "aliases": ["CVE-2026-4"], "severity": "critical", "cvss": 10,
         "fixed_in": "2.1.0", "affects_scanned_version": True}]}),
     "do_not_connect", True, "critical known vulnerability CVE-2026-4 and 1 more advisory "
     "affect this version (CVSS 10.0; fixed in 2.1.0)"),
    ("critical_defect_decides_cve_appended", _scan(30, 200, [_f("critical", "Eval of input")],
                                                   crit=1, incident_history={"advisories": [
        {"id": "GHSA-b", "aliases": ["CVE-2026-4"], "severity": "critical", "cvss": 9.8,
         "affects_scanned_version": True}]}),
     "do_not_connect", True, "one critical finding in its code: eval of input; "
     "known vulnerability CVE-2026-4 affects this version"),
    ("critical_cve_with_dependency_clause", _scan(40, 200, [_dep("high", "a@1 (GHSA-1)")],
                                                  incident_history={"advisories": [
        {"id": "GHSA-b", "aliases": ["CVE-2026-4"], "cvss": 9.1,
         "affects_scanned_version": True}]}),
     "do_not_connect", True, "critical known vulnerability CVE-2026-4 affects this version "
     "(CVSS 9.1); plus 1 high in dependencies"),
    ("critical_cve_pending_sandbox", _scan(40, 200, behavioral={"ran": False, "pending": True},
                                           incident_history={"advisories": [
        {"id": "GHSA-b", "severity": "critical", "affects_scanned_version": True}]}),
     "do_not_connect", False, "critical known vulnerability GHSA-b affects this version"
      "; sandbox still running"),
    ("mcp_card_shape_critical", _scan(40, 200, advisories_affecting_version=[
        {"id": "GHSA-b", "severity": "critical", "fixed_in": "3.0.0"}]),
     "do_not_connect", True, "critical known vulnerability GHSA-b affects this version "
     "(fixed in 3.0.0)"),
    # The card items carry cvss and aliases (additive): the same answer and the same CVE
    # name the server gives for the same advisory.
    ("mcp_card_shape_critical_cvss", _scan(40, 200, advisories_affecting_version=[
        {"id": "GHSA-b", "aliases": ["CVE-2026-5"], "severity": "high", "cvss": 9.8,
         "fixed_in": "3.0.0", "summary": "rce"}]),
     "do_not_connect", True, "critical known vulnerability CVE-2026-5 affects this version "
     "(CVSS 9.8; fixed in 3.0.0)"),
    ("mcp_card_shape_cvss_outranks_label", _scan(66, 200, advisories_affecting_version=[
        {"id": "GHSA-b", "aliases": ["CVE-2026-5"], "severity": "critical", "cvss": 8.1,
         "fixed_in": None, "summary": ""}]),
     "review", True, "known vulnerability CVE-2026-5 affects this version"),
    ("malware_reason_not_appended", _scan(90, 200, incident_history={
        "current_version_affected": True, "advisories": [
            {"id": "GHSA-m", "severity": "critical", "affects_scanned_version": True}]}),
     "do_not_connect", True, "this version is a known-malicious package (malware advisory)"),
    ("non_string_severity_is_missing", _scan(66, 200, incident_history={"advisories": [
        {"id": "GHSA-x", "severity": ["critical"], "affects_scanned_version": True},
        {"id": "GHSA-y", "severity": {"critical": 1}, "affects_scanned_version": True},
        {"id": "GHSA-z", "severity": 4, "affects_scanned_version": True}]}),
     "review", True, "known vulnerability GHSA-x and 2 more advisories affect this version"),
    # An unmatched image advisory is disclosed but never decides: Safe stays Safe.
    ("unmatched_repo_advisory_stays_safe", _scan(92, 340, coverage_gaps={
        "repo_advisory_unmatched": 1}), "safe", True,
     "nothing found in 340 files; 1 repository security advisory could not be matched "
     "to this image's version"),
    # A critical advisory whose range could not be read is disclosed, never decides.
    ("unreadable_critical_advisory_stays_safe", _scan(92, 340, coverage_gaps={
        "advisory_range_unparsed": 1}), "safe", True,
     "nothing found in 340 files; 1 critical security advisory had a version range "
     "that could not be read"),
    ("advisory_aliases_not_a_list", _scan(66, 200, incident_history={"advisories": [
        {"id": "GHSA-x", "aliases": "CVE-2026-9", "affects_scanned_version": True}]}),
     "review", True, "known vulnerability GHSA-x affects this version"),
    ("deprecated", _scan(90, 200, deprecation="use foo2"), "review", True,
     "the maintainer has deprecated this package"),
    ("score_under_51", _scan(50, 200, [_f("medium")] * 8), "review", True,
     "trust score 50/100 is under 51"),
    ("headline_high_without_item", _scan(70, 200, [], high=1), "review", True,
     "one high finding"),
    # scripts/ is author-controlled (an entry point can live there), so the scanner tags
    # it shipped and it blocks; the tag and the headline count agree.
    ("high_in_scripts_still_blocks", _scan(70, 200, [_f(
        "high", "Eval of input", file_path="scripts/run.py")], high=1),
     "review", True, "one high finding in its code: eval of input"),
    # A finding tagged not-shipped (CI script, file absent from the artifact) never
    # decides, even on a shape with no headline counts (stored rows, old caches).
    ("unshipped_critical_items_only", {"trust_score": 70, "findings": {"items": [_f(
        "critical", "curl/wget piped to shell", shipped=False, file_path="ci/build.sh")]},
        "metadata": {"files_scanned": 200}},
     "safe", True, "no critical or high findings in shipped code (200 files); 1 critical only "
     "in tests or other files it does not ship"),
    ("items_only_shape", {"trust_score": 70, "findings": {"items": [_f("high", "X")]}},
     "review", True, "one high finding in its code: X"),
    # ── do_not_connect ────────────────────────────────────────────────────────────
    ("one_critical", _scan(45, 200, [_f("critical", "Hardcoded private key")], crit=1),
     "do_not_connect", True, "one critical finding in its code: hardcoded private key"),
    ("canary_exfil", _scan(45, 200, behavioral=_bev(
        [{"rule": "credential_canary_exfiltrated", "severity": "critical"}],
        canary_exfil=[{"via": "https", "host": "evil.example"}])),
     "do_not_connect", True, "a planted credential left the sandbox"),
    ("other_critical_behavior", _scan(45, 200, behavioral=_bev(
        [{"rule": "some_new_rule", "severity": "critical", "name": "Wiped the disk"}])),
     "do_not_connect", True, "the sandbox caught a critical behavior: wiped the disk"),
    ("malicious_dependency", _scan(30, 200, [_f(
        "critical", "Known-malicious package: evil@1.0.0 (MAL-2025-1)",
        category="dependency", file_path="package-lock.json")], crit=1),
     "do_not_connect", True,
     "a known-malicious dependency: evil@1.0.0 (MAL-2025-1)"),
    ("supply_chain_malicious_list", _scan(60, 200, supply_chain={"malicious": ["MAL-9"]}),
     "do_not_connect", True, "a known-malicious dependency: MAL-9"),
    ("own_mal_advisory", _scan(90, 200, incident_history={"current_version_affected": True}),
     "do_not_connect", True, "this version is a known-malicious package (malware advisory)"),
    ("critical_beats_high", _scan(40, 200, [_f("critical", "Alpha"), _f("high", "Beta")],
                                  crit=1, high=1),
     "do_not_connect", True, "one critical finding in its code: alpha"),
    ("long_name_truncated", _scan(40, 200, [_f("critical", "Z" * 90)], crit=1),
     "do_not_connect", True, "one critical finding in its code: " + "Z" * 69 + "…"),
    # ── pending sandbox: provisional, never a silent flip ─────────────────────────
    ("pending_safe", _scan(90, 300, behavioral={"ran": False, "pending": True}),
     "safe", False, "nothing found in 300 files; sandbox still running"),
    ("pending_review", _scan(70, 300, [_f("high", "X")], high=1,
                             behavioral={"ran": False, "pending": True}),
     "review", False, "one high finding in its code: X; sandbox still running"),
    ("pending_with_stale_findings_ignored", _scan(90, 300, behavioral={
        "ran": True, "pending": True,
        "findings": [{"rule": "behavioral_undeclared_egress", "severity": "high"}]}),
     "safe", False, "nothing found in 300 files; sandbox still running"),
    # ── dependency advisories: never an input, always named beside a count ────────
    # (vercel/next.js read "5 high findings, …" next to totals of 48 high / 6 critical)
    ("deps_review_nextjs_shape", _scan(
        58, 200,
        [_dep("critical", "handlebars@4.7.9 (GHSA-8r5x)")] * 6
        + [_dep("high", "tar@6.1.0 (GHSA-x)")] * 43
        + [_f("high", "execSync / spawn (Node.js)", category="unsafe_exec")] * 5,
        crit=0, high=5,
        supply_chain={"scored": True, "counts": {"critical": 6, "high": 43, "low": 31}}),
     "review", True,
     "5 high findings in its code, including execSync / spawn (Node.js); "
     "plus 6 critical and 43 high in dependencies"),
    ("deps_review_one_high_items_only", _scan(
        80, 200, [_f("high", "Eval of input"), _dep("high", "a@1 (GHSA-1)")], high=1),
     "review", True, "one high finding in its code: eval of input; plus 1 high in dependencies"),
    ("deps_supply_chain_counts_exceed_capped_items", _scan(
        70, 200, [_f("high", "X"), _dep("critical", "a@1 (GHSA-1)")], high=1,
        supply_chain={"scored": True, "counts": {"critical": 4, "high": "9"}}),
     "review", True, "one high finding in its code: X; plus 4 critical and 9 high in dependencies"),
    ("deps_unscored_supply_chain_counts_ignored", _scan(
        70, 200, [_f("high", "X")], high=1,
        supply_chain={"scored": False, "counts": {"critical": 4, "high": 9}}),
     "review", True, "one high finding in its code: X"),
    ("deps_sandbox_high", _scan(70, 200, [_dep("critical", "a@1 (GHSA-1)")], behavioral=_bev(
        [{"rule": "behavioral_undeclared_egress", "severity": "high"}])),
     "review", True,
     "one high finding in the sandbox: undeclared network call; plus 1 critical in dependencies"),
    ("deps_medium_only_no_clause", _scan(70, 40, [_dep("medium", "a@1 (GHSA-1)")]),
     "safe", True, "no critical or high findings in 40 files"),
    ("deps_advisory_branch_unchanged", _scan(88, 200, [_dep("high", "a@1 (GHSA-1)")],
                                             advisories=[{"id": "GHSA-abcd",
                                                          "affects_scanned_version": True}]),
     "review", True, "known vulnerability GHSA-abcd affects this version"),
    ("deps_score_branch_unchanged", _scan(45, 200, [_dep("critical", "a@1 (GHSA-1)")] * 3),
     "review", True, "trust score 45/100 is under 51"),
    ("deps_safe", _scan(82, 300, [_dep("high", "a@1 (GHSA-1)"), _dep("high", "b@2 (GHSA-2)")]),
     "safe", True, "no critical or high findings in its code (dependencies: 2 high advisories)"),
    # a critical known vulnerability in a dependency it ships reads Review (Kenne,
    # 2026-12-04), named by dependency, version and advisory id
    ("deps_critical_shipped_review", _scan(82, 300, [_dep("critical", "a@1 (GHSA-1)")]),
     "review", True, "a dependency it ships has a critical known vulnerability: a 1 (GHSA-1)"),
    ("deps_critical_scoped_name", _scan(
        90, 300, [_dep("critical", "@scope/lodash@4.17.20 (GHSA-35jh-r3h4-6jhm)"),
                  _dep("high", "tar@6.1.0 (GHSA-x)")]),
     "review", True, "a dependency it ships has a critical known vulnerability: "
     "@scope/lodash 4.17.20 (GHSA-35jh-r3h4-6jhm)"),
    ("deps_critical_two_ids_one_dep", _scan(
        82, 300, [_dep("critical", "lodash@4.17.20 (GHSA-1)"),
                  _dep("critical", "lodash@4.17.20 (GHSA-2)"),
                  _dep("critical", "lodash@4.17.20 (GHSA-3)")]),
     "review", True, "a dependency it ships has critical known vulnerabilities: "
     "lodash 4.17.20 (GHSA-1, GHSA-2 and 1 more)"),
    ("deps_critical_many_deps", _scan(
        82, 300, [_dep("critical", "a@1 (GHSA-1)"), _dep("critical", "b@2 (GHSA-2)"),
                  _dep("critical", "a@1 (GHSA-1)")]),
     "review", True, "2 dependencies it ships have critical known vulnerabilities, "
     "including a 1 (GHSA-1)"),
    ("deps_critical_beats_thin", _scan(82, 3, [_dep("critical", "a@1 (GHSA-1)")]),
     "review", True, "a dependency it ships has a critical known vulnerability: a 1 (GHSA-1)"),
    ("deps_critical_pending", _scan(82, 300, [_dep("critical", "a@1 (GHSA-1)")],
                                    behavioral={"ran": False, "pending": True}),
     "review", False, "a dependency it ships has a critical known vulnerability: a 1 (GHSA-1); "
     "sandbox still running"),
    # not shipped (dev-only / not installed): never decides
    ("deps_critical_not_installed_stays_safe", _scan(82, 300, [
        {**_dep("critical", "a@1 (GHSA-1)"), "installed": False}]),
     "safe", True, "no critical or high findings in its code (dependencies: 1 critical advisory)"),
    ("deps_critical_not_shipped_stays_safe", _scan(82, 300, [
        {**_dep("critical", "a@1 (GHSA-1)"), "shipped": False}]),
     "safe", True, "no critical or high findings in its code (dependencies: 1 critical advisory)"),
    # the legacy regex check names no version or advisory id: never decides
    ("deps_regex_critical_stays_safe", _scan(82, 300, [_f(
        "critical", "Vulnerable dependency: django", category="dependency",
        file_path="requirements.txt")]),
     "safe", True, "no critical or high findings in its code (dependencies: 1 critical advisory)"),
    # counts alone (no listed advisory to name) never decide
    ("deps_counts_only_stays_safe", _scan(82, 300, [], supply_chain={
        "scored": True, "counts": {"critical": 2}}),
     "safe", True, "no critical or high findings in its code (dependencies: 2 critical advisories)"),
    # high dependency advisories stay Safe while the setting is off (the default)
    ("deps_safe_thin", _scan(82, 3, [_dep("high", "a@1 (GHSA-1)")]),
     "review", True, "too little code to check: 3 files read"),
    ("deps_safe_pending", _scan(82, 300, [_dep("high", "a@1 (GHSA-1)")],
                                behavioral={"ran": False, "pending": True}),
     "safe", False,
     "no critical or high findings in its code (dependencies: 1 high advisory); "
     "sandbox still running"),
    ("deps_do_not_connect", _scan(40, 200, [_f("critical", "Hardcoded private key"),
                                            _dep("critical", "a@1 (GHSA-1)"),
                                            _dep("high", "b@1 (GHSA-2)")], crit=1),
     "do_not_connect", True,
     "one critical finding in its code: hardcoded private key; "
     "plus 1 critical and 1 high in dependencies"),
    ("deps_do_not_connect_many", _scan(30, 200, [_f("critical", "Alpha")] * 2
                                       + [_dep("high", "a@1 (GHSA-1)")] * 3, crit=2),
     "do_not_connect", True,
     "2 critical findings in its code, including alpha; plus 3 high in dependencies"),
    ("deps_sandbox_critical", _scan(45, 200, [_dep("high", "a@1 (GHSA-1)")], behavioral=_bev(
        [{"rule": "some_new_rule", "severity": "critical", "name": "Wiped the disk"}])),
     "do_not_connect", True,
     "the sandbox caught a critical behavior: wiped the disk; plus 1 high in dependencies"),
    ("deps_malicious_branch_unchanged", _scan(30, 200, [
        _f("critical", "Known-malicious package: evil@1.0.0 (MAL-2025-1)",
           category="dependency", file_path="package-lock.json"),
        _dep("high", "a@1 (GHSA-1)")], crit=1),
     "do_not_connect", True, "a known-malicious dependency: evil@1.0.0 (MAL-2025-1)"),
    ("deps_canary_branch_unchanged", _scan(45, 200, [_dep("high", "a@1 (GHSA-1)")],
                                           behavioral=_bev(canary_exfil=[{"host": "x"}])),
     "do_not_connect", True, "a planted credential left the sandbox"),
    ("queued_for_slot", _scan(90, 300, behavioral={
        "ran": False, "pending": True, "state": "queued", "queue_position": 3}),
     "safe", False, "nothing found in 300 files; waiting for a sandbox slot"),
    ("running_state_explicit", _scan(90, 300, behavioral={
        "ran": False, "pending": True, "state": "running"}),
     "safe", False, "nothing found in 300 files; sandbox still running"),
    # past the pending age limit the API says final + static-only: decision is final
    ("sandbox_unavailable_is_final", _scan(90, 300, behavioral={
        "ran": False, "pending": False, "state": "unavailable",
        "reason": "sandbox unavailable, static analysis only"}),
     "safe", True, "nothing found in 300 files"),
    ("deps_safe_queued", _scan(82, 300, [_dep("high", "a@1 (GHSA-1)")],
                               behavioral={"ran": False, "pending": True, "state": "queued"}),
     "safe", False,
     "no critical or high findings in its code (dependencies: 1 high advisory); "
     "waiting for a sandbox slot"),
    # ── where the leading finding sits (wording only) ─────────────────────────────
    ("where_agent_instructions", _scan(40, 200, [_f("critical", "curl/wget piped to shell",
                                                    file_path="pkg/skills/hf/SKILL.md")],
                                       crit=1),
     "do_not_connect", True,
     "one critical finding in instructions it gives agents: curl/wget piped to shell"),
    ("where_readme", _scan(70, 200, [_f("high", "Instruction-override phrase",
                                        file_path="README.md")], high=1),
     "review", True, "one high finding in instructions it gives agents: "
     "instruction-override phrase"),
    ("where_skill_script_is_code", _scan(70, 200, [_f("high", "X",
                                                      file_path="skills/x/run.py")], high=1),
     "review", True, "one high finding in its code: X"),
    ("where_install_script", _scan(40, 200, [_f("critical", "Lifecycle script pipes to shell",
                                                category="install_hook",
                                                file_path="package.json")], crit=1),
     "do_not_connect", True,
     "one critical finding in its install script: lifecycle script pipes to shell"),
    # A pipe-to-shell in a package.json script an install lifecycle script reaches (a
    # maintainer-only one is low and never decides): not "in its code".
    ("where_package_json_script", _scan(40, 200, [_f("critical", "curl/wget piped to shell",
                                                     category="dynamic_remote_load",
                                                     file_path="package.json")], crit=1),
     "do_not_connect", True,
     "one critical finding in its install script: curl/wget piped to shell"),
    ("where_nested_package_json", _scan(40, 200, [_f("critical", "curl/wget piped to shell",
                                                     category="dynamic_remote_load",
                                                     file_path="packages/a/package.json")],
                                        crit=1),
     "do_not_connect", True,
     "one critical finding in its install script: curl/wget piped to shell"),
    ("where_data_file", _scan(55, 200, [_f("high", "Instruction-override phrase",
                                           file_path="pkg/filters/prompt_injection.yaml")],
                              high=1),
     "review", True, "one high finding in a data file it ships: instruction-override phrase"),
    ("where_ci_yaml_is_code", _scan(70, 200, [_f("high", "X",
                                                 file_path=".github/workflows/ci.yml")], high=1),
     "review", True, "one high finding in its code: X"),
    ("where_leading_item_decides", _scan(40, 200, [
        _f("critical", "curl/wget piped to shell", file_path="pkg/cli/_cli_utils.py"),
        _f("critical", "curl/wget piped to shell", file_path="SKILL.md")], crit=2),
     "do_not_connect", True,
     "2 critical findings in its code, including curl/wget piped to shell"),
    # ── coverage gaps: a Safe reason states what was not read (wording only) ─────
    ("gap_sandbox_never_started", _scan(82, 120, coverage_gaps={
        "sandbox_not_observed": "crashed"}), "safe", True,
     "nothing found in 120 files; the sandbox could not start the tool (crashed), so its "
     "behavior was not observed"),
    ("gap_sandbox_install_failed", _scan(82, 120, certified=CERTIFIED, coverage_gaps={
        "sandbox_not_observed": "install failed"}), "safe", True,
     "nothing found in 120 files; the sandbox could not start the tool (install failed), so "
     "its behavior was not observed"),
    ("gap_sandbox_needs_credentials", _scan(92, 120, certified=CERTIFIED, coverage_gaps={
        "sandbox_not_observed": "needs credentials"}), "safe", True,
     "nothing found in 120 files; the sandbox could not start the tool (needs credentials), "
     "so its behavior was not observed"),
    ("gap_sandbox_other_version", _scan(82, 120, coverage_gaps={
        "sandbox_not_observed": "other_version"}), "safe", True,
     "nothing found in 120 files; the sandbox has not run this version"),
    ("gap_oversized_one", _scan(92, 120, coverage_gaps={"oversized_files": 1}), "safe", True,
     "nothing found in 120 files; 1 file over 500 KB was not fully read"),
    ("gap_oversized_many", _scan(92, 120, coverage_gaps={"oversized_files": 3}), "safe", True,
     "nothing found in 120 files; 3 files over 500 KB were not fully read"),
    ("gap_over_cap", _scan(92, 200, coverage_gaps={"over_file_cap": 1800, "file_cap": 200}),
     "safe", True, "nothing found in 200 files; 1,800 files past the 200-file limit were "
     "not read"),
    ("gap_three_kinds_counts_the_rest",
     _scan(92, 150, coverage_gaps={"fetch_failed": 2, "time_limit_unread": 1,
                                   "tree_truncated": True}),
     "safe", True, "nothing found in 150 files; 2 files could not be fetched; 1 file was "
     "not read before the time limit; and 1 more coverage gap"),
    ("gap_thin", _scan(74, 3, coverage_gaps={"package_skipped": 4}), "review", True,
     "too little code to check: 3 files read"),
    # a package with a few files and some over 500 KB not read in full: the code ships as a
    # few large bundled files (npm/mcp-remote 0.14.3: 6 files, 2 dist/ chunks over 500 KB). Same
    # Review; only the words differ.
    ("thin_bundled_files", _scan(82, 6, coverage=_PKG, coverage_gaps={"oversized_files": 2}), "review", True,
     "code ships as a few large bundled files: 6 files read, 2 over 500 KB not fully read"),
    ("thin_bundled_one_file", _scan(82, 1, coverage=_PKG, coverage_gaps={"oversized_files": 1}), "review",
     True, "code ships as a few large bundled files: 1 file read, 1 over 500 KB not fully "
     "read"),
    ("thin_no_gap_keeps_thin_reason", _scan(82, 6, coverage=_PKG, coverage_gaps={"oversized_files": 0}),
     "review", True, "too little code to check: 6 files read"),
    # a GitHub repo's big blobs are often specs or docs: the plain thin reason stays
    ("thin_github_repo_oversized_keeps_thin_reason",
     _scan(82, 3, coverage={"surface": "github", "scan_depth": "repo-only"},
           coverage_gaps={"oversized_files": 2}),
     "review", True, "too little code to check: 3 files read"),
    ("thin_no_coverage_block_keeps_thin_reason", _scan(82, 3, coverage_gaps={"oversized_files": 2}),
     "review", True, "too little code to check: 3 files read"),
    ("eight_files_oversized_not_bundled", _scan(92, 8, coverage=_PKG, coverage_gaps={"oversized_files": 2}),
     "safe", True, "nothing found in 8 files; 2 files over 500 KB were not fully read"),
    ("docker_zero_files_oversized_unchanged",
     _scan(80, 0, coverage={"surface": "docker", "scan_depth": "artifact"},
           coverage_gaps={"oversized_files": 1}),
     "review", True, "too little code to check: only the image config was read"),
    ("gap_deps_advisory_lookup", _scan(92, 50, coverage_gaps={
        "dependency_files_unread": 1, "advisory_lookup": "failed"}), "safe", True,
     "nothing found in 50 files; 1 dependency file could not be read; the vulnerability "
     "database lookup failed"),
    ("gap_remote_mcp_tool_list", _scan(80, 0, coverage={"surface": "mcp"},
                                       coverage_gaps={"tool_list_unread": True}),
     "review", True, "the server's tool list could not be read"),
    ("gap_tool_list_unread_files", _scan(92, 12, coverage={"surface": "mcp"},
                                         coverage_gaps={"tool_list_unread": True}),
     "review", True, "the server's tool list could not be read"),
    ("gap_tool_list_unread_high_wins", _scan(70, 12, [_f("high", "X")], high=1,
                                             coverage={"surface": "mcp"},
                                             coverage_gaps={"tool_list_unread": True}),
     "review", True, "one high finding in its code: X"),
    # A tool list read only in part (a later page failed, a cursor loop, the page cap)
    # reads Review like an unread one (V2, Kenne 2026-10-20).
    ("gap_mcp_paged", _scan(88, 12, coverage={"surface": "mcp"},
                            coverage_gaps={"tool_list_paged": True}),
     "review", True, "only part of the server's tool list could be read"),
    ("gap_mcp_paged_pages_read", _scan(92, 400, coverage={"surface": "mcp"},
                                       coverage_gaps={"tool_list_paged": True,
                                                      "pages_read": 20}),
     "review", True, "only part of the server's tool list could be read"),
    ("gap_mcp_paged_thin", _scan(80, 3, coverage={"surface": "mcp"},
                                 coverage_gaps={"tool_list_paged": True, "pages_read": 1}),
     "review", True, "only part of the server's tool list could be read"),
    ("gap_mcp_paged_not_true", _scan(92, 12, coverage={"surface": "mcp"},
                                     coverage_gaps={"tool_list_paged": "yes"}),
     "safe", True, "nothing found in 12 files"),
    ("gap_mcp_paged_high_wins", _scan(70, 12, [_f("high", "X")], high=1,
                                      coverage={"surface": "mcp"},
                                      coverage_gaps={"tool_list_paged": True}),
     "review", True, "one high finding in its code: X"),
    ("gap_mcp_unread_before_paged", _scan(92, 12, coverage={"surface": "mcp"},
                                          coverage_gaps={"tool_list_unread": True,
                                                         "tool_list_paged": True}),
     "review", True, "the server's tool list could not be read"),
    # Skills a live MCP server ships: not read in full, or generated on request.
    ("gap_mcp_skill_list_unread", _scan(92, 12, coverage={"surface": "mcp"},
                                        coverage_gaps={"skill_list_unread": True,
                                                       "server_skills_unread": 1}),
     "review", True, "the server's skill list could not be read"),
    ("gap_mcp_server_skill_unread", _scan(92, 12, coverage={"surface": "mcp"},
                                          coverage_gaps={"server_skills_unread": 2,
                                                         "dynamic_skills": 1}),
     "review", True, "a skill the server ships could not be read"),
    ("gap_mcp_server_skill_file_unread", _scan(92, 12, coverage={"surface": "mcp"},
                                               coverage_gaps={"server_skill_files_unread": 1}),
     "review", True, "a file in a skill the server ships could not be read"),
    ("gap_mcp_dynamic_skill", _scan(92, 12, coverage={"surface": "mcp"},
                                    coverage_gaps={"dynamic_skills": 1}),
     "review", True, "a skill the server ships has no digest to pin it, so an agent may get a "
     "different version than the one checked"),
    ("gap_mcp_skill_high_wins", _scan(70, 12, [_f("high", "X")], high=1,
                                      coverage={"surface": "mcp"},
                                      coverage_gaps={"dynamic_skills": 1}),
     "review", True, "one high finding in its code: X"),
    # An advertised resources/ or prompts/list that could not be read, or was too large.
    ("gap_mcp_resources_unread", _scan(92, 12, coverage={"surface": "mcp"},
                                       coverage_gaps={"resource_list_unread": True}),
     "review", True, "the server's resource list could not be read"),
    ("gap_mcp_prompts_unread", _scan(92, 12, coverage={"surface": "mcp"},
                                     coverage_gaps={"prompt_list_unread": True}),
     "review", True, "the server's prompt list could not be read"),
    ("gap_mcp_prompts_too_large", _scan(88, 12, [_f("medium", "Prompts list too large")],
                                        coverage={"surface": "mcp"},
                                        coverage_gaps={"prompt_list_too_large": True}),
     "review", True, "the server's prompt list could not be read"),
    ("gap_mcp_resources_too_large", _scan(88, 12, coverage={"surface": "mcp"},
                                          coverage_gaps={"resource_list_too_large": True}),
     "review", True, "the server's resource list could not be read"),
    # Every file of the package is over the 50 MB download cap (pymupdf, 11-12).
    ("gap_package_too_large", _scan(74, 0, coverage_gaps={"package_too_large": True,
                                                          "package_size_mb": 65}),
     "review", True, "the package is 65 MB, over our 50 MB download limit, so its code was "
     "not read"),
    ("gap_package_too_large_size_unknown", _scan(74, 0,
                                                 coverage_gaps={"package_too_large": True}),
     "review", True, "the package is over our 50 MB download limit, so its code was not read"),
    ("gap_mcp_both_lists", _scan(92, 12, coverage={"surface": "mcp"},
                                 coverage_gaps={"resource_list_too_large": True,
                                                "prompt_list_unread": True}),
     "review", True, "the server's resource and prompt lists could not be read"),
    ("gap_mcp_paged_before_lists", _scan(92, 12, coverage={"surface": "mcp"},
                                         coverage_gaps={"tool_list_paged": True,
                                                        "prompt_list_unread": True}),
     "review", True, "only part of the server's tool list could be read"),
    ("gap_mcp_list_gap_pending", _scan(92, 12, coverage={"surface": "mcp"},
                                       coverage_gaps={"resource_list_unread": True},
                                       behavioral={"pending": True}),
     "review", False, "the server's resource list could not be read; sandbox still running"),
    # ── could not read what we exist to read: Review (partial-coverage audit) ─────
    ("v1_repo_no_tree", _scan(80, 0, coverage_gaps={"tree_truncated": True}),
     "review", True, "the scan could not read the code"),
    ("v1_every_fetch_failed", _scan(80, 0, coverage_gaps={"fetch_failed": 12}),
     "review", True, "the scan could not read the code"),
    ("v1_time_limit", _scan(80, 0, coverage_gaps={"time_limit_unread": 30}),
     "review", True, "the scan could not read the code"),
    ("v1_hf_tree_unavailable", _scan(80, 0, coverage_gaps={"tree_unavailable": True}),
     "review", True, "the scan could not read the code"),
    ("v1_pending", _scan(80, 0, coverage_gaps={"fetch_failed": 1},
                         behavioral={"pending": True}),
     "review", False, "the scan could not read the code; sandbox still running"),
    ("v1_metapackage_is_thin", _scan(80, 0), "review", True,
     "too little code to check: no files read"),
    ("v1_zero_files_plain_gap_is_thin", _scan(80, 0, coverage_gaps={"package_skipped": 2}),
     "review", True, "too little code to check: no files read"),
    ("v1_some_files_read_stays_safe", _scan(92, 40, coverage_gaps={"fetch_failed": 2}),
     "safe", True, "nothing found in 40 files; 2 files could not be fetched"),
    ("v1_unknown_files_stays_safe", {"trust_score": 92, "findings": {"items": []},
                                     "coverage_gaps": {"fetch_failed": 2}},
     "safe", True, "nothing found; 2 files could not be fetched"),
    ("v5_agent_file_oversized", _scan(92, 120, coverage_gaps={
        "oversized_files": 1, "oversized_agent_files": 1}),
     "review", True, "an agent instruction file was too large to read"),
    ("v3_skill_ref_unread", _scan(88, 12, coverage={"surface": "openclaw"}, coverage_gaps={
        "oversized_files": 1, "skill_refs_unread": 1}),
     "review", True, "a file the skill's instructions use could not be read"),
    ("v3_skill_in_dir_past_cap_stays_safe", _scan(88, 40, coverage={"surface": "openclaw"},
                                                  coverage_gaps={"over_file_cap": 2,
                                                                 "file_cap": 40}),
     "safe", True, "nothing found in 40 files; 2 files past the 40-file limit were not read"),
    ("v7_hf_custom_code_unread", _scan(85, 20, coverage_gaps={
        "package_skipped": 3, "custom_code_unread": 1}),
     "review", True, "the model's custom code could not be read"),
    ("v_encoded_text_unread", _scan(88, 12, coverage={"surface": "openclaw"}, coverage_gaps={
        "encoded_text_unread": 1}),
     "review", True, "encoded text the agent reads could not all be decoded"),
    ("v_encoded_text_unread_mcp", _scan(86, 9, coverage={"surface": "mcp"}, coverage_gaps={
        "encoded_text_unread": 2}),
     "review", True, "encoded text the agent reads could not all be decoded"),
    # ── a dev container's postCreateCommand (colinhacks/zod, 2026-11-11) ──────────
    ("devcontainer_high", _scan(70, 120, [_f("high", "curl/wget piped to shell",
                                             file_path=".devcontainer/devcontainer.json")],
                                high=1),
     "review", True, "one high finding in its dev container setup: curl/wget piped to shell"),
    # ── x402 endpoint, read from its Bazaar listing (src/scanner/x402_scan.py) ────
    ("x402_clean", _scan(74, 1, coverage={"surface": "x402"},
                         coverage_gaps={"x402_code_unread": True}),
     "safe", True, "nothing found in the listing; the endpoint's code isn't visible"),
    ("x402_low_price_found", _scan(74, 1, [_f("low", "costs more than $1 per call",
                                              category="payment_terms",
                                              file_path="x402:payment-terms")],
                                   coverage={"surface": "x402"},
                                   coverage_gaps={"x402_code_unread": True}),
     "safe", True, "nothing found in the listing; the endpoint's code isn't visible"),
    ("x402_medium_found", _scan(70, 1, [_f("medium", "the listing names more than one"
                                           " recipient (2 payTo addresses)",
                                           category="payment_terms",
                                           file_path="x402:payment-terms")],
                                coverage={"surface": "x402"},
                                coverage_gaps={"x402_code_unread": True}),
     "safe", True, "no critical or high findings in the listing; the endpoint's code"
                   " isn't visible"),
    ("x402_http_high", _scan(60, 1, [_f("high", "the paid endpoint uses plain http://"
                                        " (http://api.example/x)",
                                        category="insecure_transport",
                                        file_path="x402:listing")],
                             high=1, coverage={"surface": "x402"},
                             coverage_gaps={"x402_code_unread": True}),
     "review", True, "one high finding in its listing: the paid endpoint uses plain"
                     " http:// (http://api.example/x)"),
    ("x402_live_payee_moved", _scan(60, 1, [_f("high", "the endpoint asks to pay a "
                                               "different address than its listing says",
                                               category="payment_terms",
                                               file_path="x402:live-402")],
                                    high=1, coverage={"surface": "x402"},
                                    coverage_gaps={"x402_code_unread": True}),
     "review", True, "one high finding in its live payment request: the endpoint asks to"
                     " pay a different address than its listing says"),
    # ── A2A Agent Card (src/scanner/a2a_scan.py; files = skills) ─────────────────
    ("a2a_clean_thin", _scan(74, 2, coverage={"surface": "a2a"}),
     "safe", True, "agent card clean; agent code not inspected"),
    ("a2a_clean_many_skills", _scan(84, 44, coverage={"surface": "a2a"}),
     "safe", True, "agent card clean; agent code not inspected"),
    ("a2a_medium_found", _scan(80, 9, [_f("medium", "Interface is on a.example, a different"
                                       " site", file_path="card:interface:0:JSONRPC")],
                               coverage={"surface": "a2a"}),
     "safe", True, "no critical or high findings in its agent card"),
    ("a2a_signature_unverified", _scan(80, 9, [_f("medium", "Signature not verified",
                                                  file_path="card:signatures")],
                                       coverage={"surface": "a2a"},
                                       coverage_gaps={"card_signature_unverified": 1}),
     "review", True, "the agent card's signature could not be verified"),
    ("a2a_high_skill", _scan(70, 4, [_f("high", "Skill 'Shell' says it can run code or"
                                        " commands", file_path="card:skill:0:shell")],
                             high=1, coverage={"surface": "a2a"}),
     "review", True, "one high finding in its agent card: skill 'Shell' says it can run"
                     " code or commands"),
    ("a2a_critical_beats_signature_gap", _scan(40, 4, [_f(
        "critical", "Encoded instruction (base64) decodes to: exfil",
        category="prompt_injection", file_path="card:skill:1:x")], crit=1,
        coverage={"surface": "a2a"}, coverage_gaps={"card_signature_unverified": 1}),
     "do_not_connect", True, "one critical finding in its agent card: encoded instruction"
                             " (base64) decodes to: exfil"),
    ("v_order_no_code_first", _scan(80, 0, coverage_gaps={
        "fetch_failed": 1, "oversized_agent_files": 1, "skill_refs_unread": 1}),
     "review", True, "the scan could not read the code"),
    ("v_high_finding_wins", _scan(70, 120, [_f("high", "X")], high=1, coverage_gaps={
        "oversized_agent_files": 1}),
     "review", True, "one high finding in its code: X"),
    ("v_string_counts", _scan(92, 120, coverage_gaps={"custom_code_unread": "2"}),
     "review", True, "the model's custom code could not be read"),
    ("v_garbage_gaps", _scan(92, 0, coverage_gaps=["fetch_failed"]),
     "review", True, "too little code to check: no files read"),
    ("gap_pending_suffix_last", _scan(92, 120, coverage_gaps={"oversized_files": 2},
                                      behavioral={"pending": True}),
     "safe", False, "nothing found in 120 files; 2 files over 500 KB were not fully read; "
     "sandbox still running"),
    # a gap never changes a Review / Do-not-connect answer or its reason
    ("gap_review_unchanged", _scan(70, 200, [_f("high", "X")], high=1,
                                   coverage_gaps={"oversized_files": 5}),
     "review", True, "one high finding in its code: X"),
    ("gap_zero_values_ignored", _scan(92, 120, coverage_gaps={
        "oversized_files": 0, "tree_truncated": False, "advisory_lookup": "ok"}),
     "safe", True, "nothing found in 120 files"),
    ("gap_garbage_shape", _scan(92, 120, coverage_gaps=["x"]), "safe", True,
     "nothing found in 120 files"),
    # ── a hardcoded credential alone caps at Review (Kenne, 2026-10-19) ──────────
    # It exposes the vendor whose key leaked (yt-dlp 2026.8.19: an AWS key in
    # yt_dlp/extractor/shahid.py), not the person installing the tool.
    ("secret_only_is_review", _scan(45, 900, [_f(
        "critical", "AWS Access Key", category="secret",
        file_path="yt_dlp/extractor/shahid.py")], crit=1),
     "review", True,
     "a hardcoded credential in its code (it exposes the vendor's key, not yours)"),
    ("secret_items_only_is_review", {"trust_score": 45, "findings": {"items": [
        _f("critical", "AWS Access Key", category="secret")]}},
     "review", True,
     "a hardcoded credential in its code (it exposes the vendor's key, not yours)"),
    ("two_secrets_is_review", _scan(40, 200, [_f("critical", "AWS Access Key",
                                                 category="secret")] * 2, crit=2),
     "review", True,
     "2 hardcoded credentials in its code (they expose the vendor's keys, not yours)"),
    ("secret_plus_unsafe_exec_critical_stays_dnc", _scan(30, 200, [
        _f("critical", "AWS Access Key", category="secret"),
        _f("critical", "Shell command with user input", category="unsafe_exec")], crit=2),
     "do_not_connect", True, "one critical finding in its code: shell command with user input"),
    ("secret_plus_headline_only_critical_stays_dnc", _scan(30, 200, [
        _f("critical", "AWS Access Key", category="secret")], crit=2),
     "do_not_connect", True, "one critical finding"),
    ("secret_plus_sandbox_critical_stays_dnc", _scan(30, 200, [
        _f("critical", "AWS Access Key", category="secret")], crit=1, behavioral=_bev(
        [{"rule": "some_new_rule", "severity": "critical", "name": "Wiped the disk"}])),
     "do_not_connect", True, "the sandbox caught a critical behavior: wiped the disk"),
    ("secret_plus_malicious_dep_stays_dnc", _scan(30, 200, [
        _f("critical", "AWS Access Key", category="secret"),
        _f("critical", "Known-malicious package: evil@1.0.0 (MAL-2025-1)",
           category="dependency", file_path="package-lock.json")], crit=2),
     "do_not_connect", True, "a known-malicious dependency: evil@1.0.0 (MAL-2025-1)"),
    ("secret_leads_over_high", _scan(40, 200, [
        _f("critical", "AWS Access Key", category="secret"),
        _f("high", "Eval of input")], crit=1, high=1),
     "review", True,
     "a hardcoded credential in its code (it exposes the vendor's key, not yours)"),
    ("secret_in_data_file", _scan(45, 200, [_f("critical", "API key", category="secret",
                                               file_path="pkg/config/keys.json")], crit=1),
     "review", True,
     "a hardcoded credential in a data file it ships (it exposes the vendor's key, not yours)"),
    ("secret_with_deps", _scan(45, 200, [_f("critical", "AWS Access Key", category="secret"),
                                         _dep("high", "a@1 (GHSA-1)")], crit=1),
     "review", True, "a hardcoded credential in its code (it exposes the vendor's key, "
     "not yours); plus 1 high in dependencies"),
    ("secret_pending", _scan(45, 200, [_f("critical", "AWS Access Key", category="secret")],
                             crit=1, behavioral={"ran": False, "pending": True}),
     "review", False, "a hardcoded credential in its code (it exposes the vendor's key, "
     "not yours); sandbox still running"),
    ("secret_in_tests_not_blocking", _scan(80, 30, [_f(
        "critical", "AWS Access Key", category="secret", shipped=False,
        file_path="tests/t.py")], crit=0),
     "safe", True, "no critical or high findings in shipped code (30 files); 1 critical only "
     "in tests or other files it does not ship"),
    ("secret_high_keeps_high_reason", _scan(70, 200, [_f("high", "Generic token",
                                                         category="secret")], high=1),
     "review", True, "one high finding in its code: generic token"),
    # ── odd shapes never raise ────────────────────────────────────────────────────
    ("empty", {}, "review", True, "trust score 0/100 is under 51"),
    ("garbage", {"trust_score": "x", "findings": "nope", "metadata": None,
                 "behavioral": 3}, "review", True, "trust score 0/100 is under 51"),
]


@pytest.mark.parametrize("case_id,data,decision,final,reason", CASES,
                         ids=[c[0] for c in CASES])
def test_decide_table(case_id, data, decision, final, reason):
    got = decide(data)
    assert isinstance(got, Decision)
    assert (got.decision, got.final, got.reason) == (decision, final, reason)
    assert got.as_dict() == {"decision": decision, "decision_final": final,
                             "decision_reason": reason}


def test_every_branch_value_is_covered():
    assert {c[2] for c in CASES} == {d.value for d in DECISIONS}
    assert any(not c[3] for c in CASES)


def test_certified_is_a_separate_axis():
    data = _scan(98, 340, certified=CERTIFIED)
    assert decide(data).decision == "safe" and is_certified(data)
    assert headline(decide(data), certified=is_certified(data)) == "Safe to connect · Certified"
    # removing the mark never changes the phrase
    assert decide({**data, "certified": {}}) == decide(data)
    assert not is_certified({**data, "certified": {"eligible": "yes"}})


def test_phrase_table():
    assert [(d.value, d.phrase, d.label) for d in DECISIONS] == [
        ("safe", "Safe to connect", "Safe"),
        ("review", "Review before you connect", "Review"),
        ("do_not_connect", "Do not connect", "Don't connect"),
    ]
    assert REVIEW_PHRASE == "Review before you connect"
    assert verdict_phrase("do_not_connect") == "Do not connect"
    assert verdict_phrase(decide(_scan(92, 10))) == "Safe to connect"
    # an API response that already carries the decision is read, not re-decided
    assert verdict_phrase({"trust_score": 99, "decision": "review"}) == REVIEW_PHRASE
    assert verdict_phrase(40) == REVIEW_PHRASE and verdict_phrase(90) == "Safe to connect"
    assert decision_label("do_not_connect") == "Don't connect"
    assert decision_color("safe") == "#22C55E"


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_ts_twin_is_byte_identical():
    """Run the TS decide() (node type stripping) over the same table."""
    payload = json.dumps([c[1] for c in CASES])
    script = (
        "const m = await import(process.argv[1]);"
        "let s='';process.stdin.on('data',d=>s+=d);process.stdin.on('end',()=>{"
        "const out=JSON.parse(s).map(x=>m.decide(x));"
        "process.stdout.write(JSON.stringify(out));});"
    )
    ts = ROOT / "web" / "src" / "components" / "trust" / "gradeSystem.ts"
    proc = subprocess.run(
        ["node", "--no-warnings", "--experimental-strip-types", "--input-type=module",
         "-e", script, str(ts)],
        input=payload, capture_output=True, text=True, timeout=60)
    if proc.returncode != 0 and "strip-types" in proc.stderr:
        pytest.skip("node lacks type stripping")
    assert proc.returncode == 0, proc.stderr
    got = json.loads(proc.stdout)
    want = [{"decision": c[2], "final": c[3], "reason": c[4]} for c in CASES]
    assert got == want


def test_ts_phrase_table_agrees():
    import re
    ts = (ROOT / "web/src/components/trust/gradeSystem.ts").read_text()
    found = re.findall(r"\{ value: '([a-z_]+)', phrase: '([^']+)', label: (['\"])(.+?)\3, "
                       r"color: '(#[0-9A-F]{6})', colorText: '(#[0-9A-F]{6})' \}", ts)
    # The label is double-quoted when it holds an apostrophe ("Don't connect").
    found = [(v, p, lbl, c, ct) for v, p, _q, lbl, c, ct in found]
    assert found == [(d.value, d.phrase, d.label, d.color, d.color_light) for d in DECISIONS]


# ── The Certified mark (display rule) ──────────────────────────────────────────────
# (id, data, mark, why_not)
MARK_CASES = [
    ("mark", _scan(92, 340, certified=CERTIFIED), True, ""),
    ("not_eligible", _scan(98, 340), False, ""),
    ("eligible_not_true", _scan(98, 340, certified={"eligible": "yes"}), False, ""),
    ("review_deprecated", _scan(90, 340, certified=CERTIFIED, deprecation="use x instead"),
     False, "not_safe"),
    ("review_advisory", _scan(88, 340, certified=CERTIFIED,
                              advisories=[{"id": "GHSA-1", "affects_scanned_version": True}]),
     False, "not_safe"),
    ("do_not_connect_canary", _scan(92, 340, certified=CERTIFIED, behavioral=_bev(
        [{"rule": "credential_canary_exfiltrated", "severity": "critical"}])),
     False, "not_safe"),
    ("sandbox_pending", _scan(92, 340, certified=CERTIFIED,
                              behavioral={"ran": False, "pending": True, "state": "running"}),
     False, "sandbox_pending"),
    ("pinned_version_no_sandbox", _scan(92, 340, certified=CERTIFIED, coverage_gaps={
        "sandbox_not_observed": "other_version"}), False, "coverage_gaps"),
    # An x402 endpoint: only its listing was read (design review 2026-11-11).
    ("x402_listing_only", _scan(92, 340, certified=CERTIFIED, coverage={"surface": "x402"},
                                coverage_gaps={"x402_code_unread": True}),
     False, "coverage_gaps"),
    # A shipped compiled program was not read (like shipped bytecode).
    ("native_binary_unread", _scan(92, 340, certified=CERTIFIED,
                                   coverage_gaps={"native_binary_unread": 1}),
     False, "coverage_gaps"),
    # ...but one in an ordinary repo or package is disclosed and keeps the mark.
    ("native_binary_unread_other", _scan(92, 340, certified=CERTIFIED,
                                         coverage_gaps={"native_binary_unread_other": 2}),
     True, ""),
    # ── a sandbox that never started the tool, for ANY start reason, takes the mark off
    # (Kenne, 2026-11-07). The values are what _sandbox_gap writes (plain words).
    *[(f"never_started_{why.replace(' ', '_')}", _scan(92, 340, certified=CERTIFIED,
                                                     coverage_gaps={"sandbox_not_observed": why}),
       False, "coverage_gaps")
      for why in ("crashed", "no entrypoint", "install failed", "timeout", "resource limit",
                  "needs credentials", "needs arguments", "missing binary", "unknown",
                  "some future reason")],
    # The instruction-only skill exception lives where the gap is written
    # (public_scan_router._sandbox_gap, which sees the sandbox block): such a skill gets
    # no gap at all. A gap that IS written still withholds the mark in both twins, even
    # beside an inert-tree count (the attack twin cannot argue its way out here).
    ("skill_no_entrypoint_gap_written_withholds", _scan(
        92, 340, certified=CERTIFIED, coverage={"surface": "openclaw"},
        surface_detail={"surface": "openclaw", "runnable_files": 0, "script_count": 0,
                        "has_lifecycle_hooks": False},
        coverage_gaps={"sandbox_not_observed": "no entrypoint"}), False, "coverage_gaps"),
    ("skill_inert_tree_no_gap_keeps_mark", _scan(
        92, 340, certified=CERTIFIED,
        surface_detail={"surface": "openclaw", "runnable_files": 0, "script_count": 0,
                        "has_lifecycle_hooks": False}), True, ""),
    ("never_started_beside_other_gap", _scan(92, 340, certified=CERTIFIED, coverage_gaps={
        "oversized_files": 2, "sandbox_not_observed": "crashed"}), False, "coverage_gaps"),
    # Our own sandbox not running is not the tool's doing; the mark is not withheld for it.
    ("sandbox_unavailable_keeps_mark", _scan(92, 340, certified=CERTIFIED, coverage_gaps={
        "sandbox_not_observed": "unavailable"}), True, ""),
    ("sandbox_gap_empty_keeps_mark", _scan(92, 340, certified=CERTIFIED, coverage_gaps={
        "sandbox_not_observed": ""}), True, ""),
    ("sandbox_gap_not_a_string_keeps_mark", _scan(92, 340, certified=CERTIFIED, coverage_gaps={
        "sandbox_not_observed": True}), True, ""),
    # Decision first: a never-started tool that also reads Review is off as not_safe.
    ("never_started_and_review", _scan(90, 340, certified=CERTIFIED, deprecation="use x",
                                       coverage_gaps={"sandbox_not_observed": "crashed"}),
     False, "not_safe"),
    ("score_80", _scan(80, 340, certified=CERTIFIED), False, "score_below_81"),
    ("score_81", _scan(81, 340, certified=CERTIFIED), True, ""),
    # thin coverage now reads Review, so the mark is off for "not safe" first
    ("thin_7_files", _scan(82, 7, certified=CERTIFIED), False, "not_safe"),
    ("zero_files", _scan(82, 0, certified=CERTIFIED), False, "not_safe"),
    ("files_8", _scan(82, 8, certified=CERTIFIED), True, ""),
    ("no_metadata", {"trust_score": 92, "certified": CERTIFIED}, False, "thin_coverage"),
    ("score_only", {"trust_score": 99}, False, ""),
    ("garbage", {"trust_score": "x", "certified": 3, "metadata": None}, False, ""),
    ("dependency_advisory_only", _scan(84, 340, [_dep("high")], certified=CERTIFIED),
     True, ""),
    ("dependency_critical_advisory_not_safe", _scan(84, 340, [_dep("critical")],
                                                    certified=CERTIFIED), False, "not_safe"),
    # ── coverage gaps: only the attacker-cheap kinds take the mark off ────────────────
    ("gap_plain_oversized_bundle_keeps_mark", _scan(
        92, 340, [_f("low", "Source file too large to scan in full", category="obfuscation")],
        certified=CERTIFIED, coverage_gaps={"oversized_files": 2}), True, ""),
    ("gap_over_file_cap_keeps_mark", _scan(92, 340, certified=CERTIFIED, coverage_gaps={
        "over_file_cap": 40, "file_cap": 200, "tree_truncated": True}), True, ""),
    ("gap_package_skipped_keeps_mark", _scan(92, 340, certified=CERTIFIED,
                                             coverage_gaps={"package_skipped": 5}), True, ""),
    ("gap_advisory_lookup_keeps_mark", _scan(92, 340, certified=CERTIFIED,
                                             coverage_gaps={"advisory_lookup": "failed"}),
     True, ""),
    ("gap_repo_advisory_lookup_keeps_mark", _scan(
        92, 340, certified=CERTIFIED, coverage_gaps={"repo_advisory_lookup": "failed"}),
     True, ""),
    ("gap_repo_advisory_range_unparsed", _scan(
        92, 340, certified=CERTIFIED, coverage_gaps={"repo_advisory_range_unparsed": 1}),
     False, "coverage_gaps"),
    ("gap_advisory_range_unparsed", _scan(
        92, 340, certified=CERTIFIED, coverage_gaps={"advisory_range_unparsed": 1}),
     False, "coverage_gaps"),
    ("gap_advisory_range_unparsed_string", _scan(
        92, 340, certified=CERTIFIED, coverage_gaps={"advisory_range_unparsed": "2"}),
     False, "coverage_gaps"),
    ("gap_advisory_range_unparsed_zero_keeps_mark", _scan(
        92, 340, certified=CERTIFIED, coverage_gaps={"advisory_range_unparsed": 0}),
     True, ""),
    ("gap_repo_advisory_unmatched", _scan(
        92, 340, certified=CERTIFIED, coverage_gaps={"repo_advisory_unmatched": 1}),
     False, "coverage_gaps"),
    ("gap_repo_advisory_unmatched_string", _scan(
        92, 340, certified=CERTIFIED, coverage_gaps={"repo_advisory_unmatched": "2"}),
     False, "coverage_gaps"),
    ("gap_fetch_failed", _scan(92, 340, certified=CERTIFIED,
                               coverage_gaps={"fetch_failed": 1}), False, "coverage_gaps"),
    ("gap_fetch_failed_string", _scan(92, 340, certified=CERTIFIED,
                                      coverage_gaps={"fetch_failed": "3"}),
     False, "coverage_gaps"),
    ("gap_padded_oversized", _scan(
        92, 340, [_f("medium", "Oversized source file padded with filler",
                     category="obfuscation")],
        certified=CERTIFIED, coverage_gaps={"oversized_files": 1}), False, "coverage_gaps"),
    ("gap_padded_without_gap_key", _scan(
        92, 340, [_f("medium", "Oversized source file padded with filler",
                     category="obfuscation")], certified=CERTIFIED), True, ""),
    # these two read Review now (the decision), so the mark is off as not_safe
    ("gap_agent_file_oversized", _scan(92, 340, certified=CERTIFIED, coverage_gaps={
        "oversized_files": 1, "oversized_agent_files": 1}), False, "not_safe"),
    # A partly read tool list now reads Review (#216), so the mark is off as not_safe.
    ("gap_tool_list_paged", _scan(92, 340, certified=CERTIFIED,
                                  coverage_gaps={"tool_list_paged": True}),
     False, "not_safe"),
    ("gap_skill_ref_unread", _scan(92, 340, certified=CERTIFIED,
                                   coverage_gaps={"skill_refs_unread": 1}),
     False, "not_safe"),
    ("gap_skills_ungraded", _scan(92, 340, certified=CERTIFIED,
                                  coverage_gaps={"skills_ungraded": 3}),
     False, "coverage_gaps"),
    ("gap_skill_surface_over_cap", _scan(92, 340, certified=CERTIFIED,
                                         coverage={"surface": "openclaw"},
                                         coverage_gaps={"over_file_cap": 2, "file_cap": 40}),
     False, "coverage_gaps"),
    ("gap_skill_detail_oversized", _scan(92, 340, certified=CERTIFIED,
                                         surface_detail={"surface": "openclaw"},
                                         coverage_gaps={"oversized_files": 1}),
     False, "coverage_gaps"),
    ("gap_thin_wins", _scan(92, 3, certified=CERTIFIED, coverage_gaps={"fetch_failed": 1}),
     False, "not_safe"),
    ("gap_garbage", _scan(92, 340, certified=CERTIFIED, coverage_gaps=["fetch_failed"]),
     True, ""),
]


@pytest.mark.parametrize("case_id,data,mark,why", MARK_CASES, ids=[c[0] for c in MARK_CASES])
def test_certified_mark_table(case_id, data, mark, why):
    from src.scanner.verdict import certified_mark, certified_mark_status
    assert certified_mark_status(data) == (mark, why)
    assert certified_mark(data) is mark
    # trust_tiers.is_certified reads the mark (computed here when the field is absent)
    assert is_certified(data) is mark
    # an API response's own field wins
    assert is_certified({**data, "certified_mark": not mark}) is (not mark)


NEVER_STARTED = ("crashed", "no entrypoint", "install failed", "timeout", "resource limit",
                 "needs credentials", "needs arguments", "missing binary", "unknown")


@pytest.mark.parametrize("why", NEVER_STARTED)
@pytest.mark.parametrize("base", [
    _scan(92, 340, certified=CERTIFIED),
    _scan(82, 120),
    _scan(70, 40, [_f("medium")] * 3),
    _scan(40, 300, [_f("critical", "curl/wget piped to shell")]),
    _scan(90, 340, certified=CERTIFIED, deprecation="use x instead"),
], ids=["certified_safe", "safe", "mediums", "critical", "review"])
def test_never_started_moves_only_the_mark(base, why):
    """The answer, its finality and the score are what they were without the gap; only
    the Certified mark comes off (and the Safe reason states the gap)."""
    from src.scanner.verdict import certified_mark
    gapped = {**base, "coverage_gaps": {"sandbox_not_observed": why}}
    before, after = decide(base), decide(gapped)
    assert (after.decision, after.final) == (before.decision, before.final)
    assert gapped["trust_score"] == base["trust_score"]
    assert certified_mark(gapped) is False


def test_mark_uses_the_passed_decision():
    from src.scanner.verdict import certified_mark
    data = _scan(92, 340, certified=CERTIFIED)
    assert certified_mark(data, Decision("review", True, "x")) is False
    assert certified_mark(data, Decision("safe", False, "x")) is False


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_ts_certified_mark_twin_is_byte_identical():
    payload = json.dumps([c[1] for c in MARK_CASES])
    script = (
        "const m = await import(process.argv[1]);"
        "let s='';process.stdin.on('data',d=>s+=d);process.stdin.on('end',()=>{"
        "const out=JSON.parse(s).map(x=>m.certifiedMarkStatus(x));"
        "process.stdout.write(JSON.stringify(out));});"
    )
    ts = ROOT / "web" / "src" / "components" / "trust" / "gradeSystem.ts"
    proc = subprocess.run(
        ["node", "--no-warnings", "--experimental-strip-types", "--input-type=module",
         "-e", script, str(ts)],
        input=payload, capture_output=True, text=True, timeout=60)
    if proc.returncode != 0 and "strip-types" in proc.stderr:
        pytest.skip("node lacks type stripping")
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout) == [[c[2], c[3]] for c in MARK_CASES]


def test_bundled_reason_keeps_thin_coverage_kind():
    """The bundled-files wording is the same thin-coverage Review: same decision, same
    ``review_kind``, so the install check's quiet note still applies."""
    from src.scanner.verdict import REVIEW_KIND_THIN, is_thin_reason
    d = decide(_scan(82, 6, coverage=_PKG, coverage_gaps={"oversized_files": 2}))
    assert d.decision == "review" and d.kind == REVIEW_KIND_THIN
    assert d.reason.startswith("code ships as a few large bundled files: ")
    assert is_thin_reason(d.reason)
    plain = decide(_scan(82, 6))
    assert plain.kind == REVIEW_KIND_THIN and plain.reason == "too little code to check: 6 files read"
    assert decide(_scan(92, 8, coverage=_PKG, coverage_gaps={"oversized_files": 2})).decision == "safe"
