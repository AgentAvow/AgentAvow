"""A GitHub repo that is one Agent Skill, read in full, is not thin coverage (Kenne,
2026-12-05), like a skill checked on its own (surface ``openclaw``).

The decision table cases live in ``tests/test_decision.py`` (shared with the TS twin);
this file covers the layout the repo scan records (``coverage.skill_repo``), the page
snapshot that keeps it, and the one-off re-decide script for stored rows.
"""
from __future__ import annotations

import json

import pytest

from src.scanner import scan as scanmod
from src.scanner.scan import repo_skill_layout
from src.scanner.verdict import decide, single_skill_repo_read_in_full


def _items(tree, modes=None):
    modes = modes or {}
    return [{"path": p, "size": 10, "type": "blob", "mode": modes.get(p, "100644")}
            for p in tree]


def _layout(tree, read=None, texts=None, modes=None, **kw):
    """The layout for ``tree`` with ``read`` the files read (default: what the repo
    scan's own selection would read)."""
    items = _items(tree, modes)
    if read is None:
        sel, _total, _sampled = scanmod._select_scan_files(items)
        read = [it["path"] for it in sel]
    texts = texts or {}
    # the skill pass graded everything unless a test says otherwise
    kw.setdefault("skill_graded", set(tree))
    return repo_skill_layout(items, set(read), {p: texts.get(p, "x") for p in read}, **kw)


ZERO = {"files_outside": 0, "skill_files_unread": 0, "symlinks": 0, "submodules": 0,
        "owner_excludes": 0, "skill_ungraded": 0}


def _exempt(lay, files=1) -> bool:
    return single_skill_repo_read_in_full(_repo_scan(lay, files))


# ── the layout the repo scan records ─────────────────────────────────────────────

def test_no_skill_md_records_nothing():
    assert _layout(["README.md", "src/a.py"]) is None


def test_root_skill_read_in_full():
    tree = ["SKILL.md", "README.md", "LICENSE", ".gitignore", "assets/logo.png",
            ".github/workflows/ci.yml", ".github/ISSUE_TEMPLATE/bug.md"]
    assert _layout(tree) == {"skill_mds": 1, "skill_md": "SKILL.md", **ZERO}


def test_root_skill_with_its_scripts_read():
    tree = ["SKILL.md", "README.md", "scripts/run.py", "scripts/setup.sh"]
    assert _layout(tree) == {"skill_mds": 1, "skill_md": "SKILL.md", **ZERO}


def test_skill_text_the_repo_scan_does_not_read_is_unread():
    """Linked reference files and other markdown in the skill's folder are what an agent
    reads; the repo scan reads no markdown but SKILL.md, so they count as unread."""
    tree = ["README.md", "LICENSE", "skills/audit/SKILL.md", "skills/audit/HUNTING.md",
            "skills/audit/RECON.md", "skills/audit/check.cjs"]
    text = "See [hunting](HUNTING.md) and RECON.md."
    got = _layout(tree, texts={"skills/audit/SKILL.md": text})
    assert got["skill_files_unread"] == 2 and got["files_outside"] == 0


def test_examples_folder_of_a_root_skill_is_part_of_it():
    assert _layout(["SKILL.md", "install.sh", "examples/a.md"])["skill_files_unread"] == 1


def test_root_readme_the_skill_links_is_part_of_it():
    got = _layout(["SKILL.md", "README.md"], texts={"SKILL.md": "Read README.md first."})
    assert got["skill_files_unread"] == 1


def test_code_outside_a_nested_skill_is_counted():
    tree = ["skills/x/SKILL.md", "skills/x/eval.md", "scripts/build.py",
            ".codex-plugin/plugin.json"]
    got = _layout(tree)
    assert got["files_outside"] == 2 and got["skill_files_unread"] == 1


@pytest.mark.parametrize("name,tree", [
    # files the scan never selects still count outside the skill's folder
    ("c_program_nested", ["skill/SKILL.md", "src/main.c", "src/util.h"]),
    ("skipped_dirs_outside", ["skill/SKILL.md", "dist/index.js", "build/x.py",
                              "vendor/lib.py", "node_modules/a/i.js", "target/x"]),
    ("binaries_outside", ["skill/SKILL.md", "bin/tool.exe", "lib/p.so", "app.jar",
                          "mod.wasm", "A.class", "x.dll"]),
    ("outside_markdown", ["skill/SKILL.md", "shared/x.md"]),
    # and inside a root skill they are part of the skill, unread
    ("c_program_root", ["SKILL.md", "src/main.c", "src/net.c"]),
    ("binaries_in_root_skill", ["SKILL.md", "lib/payload.so", "tools/x.wasm"]),
    ("skipped_dir_in_root_skill", ["SKILL.md", "dist/index.js"]),
    ("extensionless_tool_in_root_skill", ["SKILL.md", "tools/run"]),
    ("a_second_skill_md", ["SKILL.md", "dist/SKILL.md"]),
])
def test_files_the_scan_never_reads_disqualify(name, tree):
    lay = _layout(tree)
    assert not _exempt(lay), (name, lay)
    assert decide(_repo_scan(lay, 1)).decision == "review"


@pytest.mark.parametrize("text,tree", [
    ("run `../tools/run`", ["skill/SKILL.md", "tools/run"]),
    ("compile (../tools/run.c)", ["skill/SKILL.md", "tools/run.c"]),
    ("see (../shared/x.md)", ["skill/SKILL.md", "shared/x.md"]),
    ("run `./helper`", ["skill/SKILL.md", "skill/helper"]),
])
def test_a_file_skill_md_names_and_the_scan_did_not_read_disqualifies(text, tree):
    lay = _layout(tree, texts={"skill/SKILL.md": text})
    assert lay["skill_files_unread"] >= 1 and not _exempt(lay)


def test_urls_in_skill_md_name_no_file():
    lay = _layout(["SKILL.md", "README.md"],
                  texts={"SKILL.md": "Docs: https://example.com/README.md and http://x/y"})
    assert lay == {"skill_mds": 1, "skill_md": "SKILL.md", **ZERO}


def test_symlinks_disqualify():
    lay = _layout(["skill/SKILL.md", "docs/real.md"], read=["skill/SKILL.md"],
                  modes={"skill/SKILL.md": "120000"})
    assert lay["symlinks"] == 1 and not _exempt(lay)
    lay = _layout(["SKILL.md", "scripts/run.py"], modes={"scripts/run.py": "120000"})
    assert lay["symlinks"] == 1 and not _exempt(lay, 2)


def test_owner_excludes_and_submodules_disqualify():
    lay = _layout(["SKILL.md"], owner_excludes=1)
    assert lay["owner_excludes"] == 1 and not _exempt(lay)
    lay = _layout(["SKILL.md"], submodules=1)
    assert lay["submodules"] == 1 and not _exempt(lay)
    assert _exempt(_layout(["SKILL.md"]))


@pytest.mark.parametrize("tree", [
    # a housekeeping NAME with a code or binary extension is a file like any other
    ["skill/SKILL.md", "README.exe"],
    ["skill/SKILL.md", "version.so"],
    ["skill/SKILL.md", "security.py"],
    ["skill/SKILL.md", "LICENSE.sh"],
    # agent-facing or runnable files under .github are outside the skill
    ["skill/SKILL.md", ".github/copilot-instructions.md"],
    ["skill/SKILL.md", ".github/prompts/p.prompt.md"],
    ["skill/SKILL.md", ".github/actions/a/action.yml"],
    ["skill/SKILL.md", ".github/bin/run"],
    # images outside a nested skill's folder count
    ["skill/SKILL.md", "assets/x.png"],
])
def test_outside_files_that_are_not_housekeeping_count(tree):
    lay = _layout(tree)
    assert lay["files_outside"] == 1 and not _exempt(lay), lay


def test_repo_maintenance_files_are_housekeeping():
    tree = ["skill/SKILL.md", "README.md", "LICENSE", "SECURITY.md", "CHANGELOG.txt",
            ".gitignore", ".github/workflows/ci.yml", ".github/ISSUE_TEMPLATE/bug.md",
            ".github/PULL_REQUEST_TEMPLATE.md", ".github/FUNDING.yml",
            ".github/CODEOWNERS", ".github/dependabot.yml", "skill/logo.png",
            "skill/README.md"]
    assert _layout(tree) == {"skill_mds": 1, "skill_md": "skill/SKILL.md", **ZERO}


def test_a_skill_under_github_is_not_housekeeping():
    tree = [".github/skills/x/SKILL.md", ".github/skills/x/notes.md"]
    lay = _layout(tree)
    assert lay["skill_files_unread"] == 1 and not _exempt(lay)


def test_only_an_empty_gitkeep_is_inert():
    items = _items(["skill/SKILL.md", "out/.gitkeep", "skill/notes.md", "lib/.gitkeep",
                    "bin/.gitkeep"])
    items[1]["size"] = items[2]["size"] = items[4]["size"] = 0
    items[4]["mode"] = "100755"
    lay = repo_skill_layout(items, {"skill/SKILL.md"}, {"skill/SKILL.md": "x"},
                            skill_graded={"skill/SKILL.md", "skill/notes.md"})
    # out/.gitkeep (empty) is inert; an empty notes.md is a skill file not read; a
    # .gitkeep with content and an executable one are files outside the skill
    assert (lay["files_outside"], lay["skill_files_unread"]) == (2, 1)


@pytest.mark.parametrize("tree,modes", [
    (["skill/SKILL.md", "README.md"], {"README.md": "100755"}),
    (["skill/SKILL.md", "LICENSE"], {"LICENSE": "100755"}),
    (["skill/SKILL.md", ".github/workflows/ci.yml"], {".github/workflows/ci.yml": "100755"}),
])
def test_an_executable_housekeeping_name_is_a_file(tree, modes):
    lay = _layout(tree, modes=modes)
    assert lay["files_outside"] == 1 and not _exempt(lay)


@pytest.mark.parametrize("path", [".github/workflows/payload.bin",
                                  ".github/workflows/run.sh",
                                  ".github/ISSUE_TEMPLATE/x.exe"])
def test_github_maintenance_folders_hold_only_yaml_and_markdown(path):
    lay = _layout(["skill/SKILL.md", path])
    assert lay["files_outside"] == 1 and not _exempt(lay)


def test_merge_keeps_kinds_apart_and_drops_allowlisted():
    from src.scanner.scan import Finding, merge_skill_findings

    def f(kind, sev="high", line=1, name="X", path="s.sh"):
        return Finding(category="c", name=name, severity=sev, file_path=path,
                       line_number=line, snippet="", kind=kind)

    out = merge_skill_findings([f("defect", "medium")], [f("capability", "high")])
    assert sorted((x.kind, x.severity) for x in out) == [("capability", "high"),
                                                          ("defect", "medium")]
    # a file the repo pass scanned: the same rule at another line is already counted
    out = merge_skill_findings([f("defect", line=3)], [f("defect", line=2)],
                               repo_scanned={"s.sh"})
    assert len(out) == 1
    out = merge_skill_findings([], [f("defect")], allowlist={("s.sh", "X")})
    assert out == []


def test_a_file_the_engine_failed_on_is_ungraded(monkeypatch):
    from src.scanner import skill_scan

    def boom(*a, **k):
        raise RuntimeError("engine")

    monkeypatch.setattr(scanmod, "_scan_content", boom)
    res = skill_scan.analyze_skill({"SKILL.md": "---\nname: x\ndescription: d\n---\nhi\n",
                                    "run.sh": "#!/bin/sh\necho\n"})
    assert {"SKILL.md", "run.sh"} <= res.grading_failed


def test_a_member_the_skill_pass_did_not_grade_counts():
    lay = _layout(["SKILL.md", "run.sh"], skill_graded={"SKILL.md"})
    assert lay["skill_ungraded"] == 1 and not _exempt(lay, 2)


def test_a_collection_records_only_the_count():
    tree = ["skills/a/SKILL.md", "skills/b/SKILL.md", "templates/SKILL.md"]
    assert _layout(tree) == {"skill_mds": 3}


def test_a_skill_file_not_read_is_unread():
    """A script the scan did not read (over the cap, a failed fetch) is part of the
    skill and unread."""
    assert _layout(["SKILL.md", "scripts/big.py"], read=["SKILL.md"])[
        "skill_files_unread"] == 1


def test_finish_repo_coverage_records_the_layout():
    r = scanmod.ScanResult(repo="o/r", stars=0, description="", framework="")
    scanmod._finish_repo_coverage(r, {}, "abc", {"SKILL.md": "h"},
                                  tree_items=_items(["SKILL.md", "README.md"]),
                                  texts={"SKILL.md": "hi"},
                                  skill_graded={"SKILL.md", "README.md"})
    assert r.coverage["skill_repo"] == {"skill_mds": 1, "skill_md": "SKILL.md", **ZERO}
    assert r.coverage["selection"].endswith(scanmod.REPO_SKILL_SELECTION_RULE)
    # the skill pass did not run: the skill is not graded as a skill, no exemption
    r1 = scanmod.ScanResult(repo="o/r", stars=0, description="", framework="")
    scanmod._finish_repo_coverage(r1, {}, "abc", {"SKILL.md": "h"},
                                  tree_items=_items(["SKILL.md"]), texts={"SKILL.md": "hi"})
    assert r1.coverage["skill_repo"]["skill_ungraded"] == 1
    assert r1.coverage["selection"] == scanmod.REPO_SELECTION_RULE
    r2 = scanmod.ScanResult(repo="o/r", stars=0, description="", framework="")
    scanmod._finish_repo_coverage(r2, {}, None, {"a.py": "h"}, tree_items=_items(["a.py"]))
    assert "skill_repo" not in r2.coverage


def _repo_scan(layout, files=2, items=(), **over):
    data = {"trust_score": 82,
            "findings": {"items": list(items), "critical": 0, "high": 0, "medium": 0},
            "metadata": {"files_scanned": files, "total_scannable_files": files,
                         "sampled": False},
            "coverage": {"surface": "github", "skill_repo": layout},
            "tool_digests": {layout.get("skill_md") or "SKILL.md": "sha256:x"},
            "coverage_gaps": {}}
    data.update(over)
    return data


def test_layout_to_answer_end_to_end():
    """The layout the scan records, fed to decide(): one skill read in full reads Safe;
    the same repo with its linked text unread or code outside the skill stays Review."""
    ok = _layout(["SKILL.md", "README.md", "scripts/run.py"])
    d = decide(_repo_scan(ok))
    assert (d.decision, d.reason) == ("safe", "nothing found in 2 files")
    unread = _layout(["SKILL.md", "ref.md"])
    assert decide(_repo_scan(unread, 1)).decision == "review"
    outside = _layout(["s/SKILL.md", "app.py"])
    assert decide(_repo_scan(outside)).kind == "thin_coverage"
    many = _layout(["a/SKILL.md", "b/SKILL.md"])
    assert decide(_repo_scan(many)).decision == "review"


def test_unread_or_oversized_reads_review_before_the_thin_rule():
    """An oversized agent file or an unread linked skill file reads Review on its own
    reason before the thin rule, exemption or not."""
    lay = {"skill_mds": 1, "skill_md": "SKILL.md", **ZERO}
    d = decide(_repo_scan(lay, coverage_gaps={"oversized_agent_files": 1}))
    assert d.decision == "review" and "too little code" not in d.reason
    d = decide(_repo_scan(lay, coverage_gaps={"fetch_failed": 1}))
    assert d.reason == "too little code to check: 2 files read"


def test_openclaw_unchanged():
    d = decide({"trust_score": 82, "findings": {"items": []},
                "metadata": {"files_scanned": 1}, "coverage": {"surface": "openclaw"}})
    assert (d.decision, d.reason) == ("safe", "nothing found in 1 file")
    assert single_skill_repo_read_in_full({"coverage": {"surface": "openclaw"}}) is False


def test_page_snapshot_keeps_the_layout():
    from src.api.public_scan_router import page_snapshot

    lay = {"skill_mds": 1, "skill_md": "SKILL.md", **ZERO}
    snap = page_snapshot(_repo_scan(lay))
    assert snap["skill_repo"] == {**lay, "read_in_full": True}
    snap = page_snapshot(_repo_scan({**lay, "skill_files_unread": 1}))
    assert snap["skill_repo"]["read_in_full"] is False
    assert "skill_repo" not in page_snapshot({"trust_score": 90, "metadata": {}})


# ── the one-off re-decide script ─────────────────────────────────────────────────

LAY = {"skill_mds": 1, "skill_md": "SKILL.md", **ZERO}


def test_script_classifies_stored_rows():
    from scripts.redecide_single_skill_repos import (
        MOVE,
        NO_SKILL,
        RESCAN,
        STAY,
        classify,
    )

    thin2 = "too little code to check: 2 files read"
    assert classify("review", thin2, 2, 82, {**LAY, "read_in_full": True}) == (
        MOVE, ("safe", "nothing found in 2 files"))
    assert classify("review", thin2, 2, 82, {**LAY, "read_in_full": False})[0] == STAY
    # no layout stored: a SKILL.md in its digests or findings asks for a re-scan
    assert classify("review", thin2, 2, 82, None, ["SKILL.md"])[0] == RESCAN
    assert classify("review", thin2, 2, 82, None, ["skills/a/SKILL.md"])[0] == RESCAN
    assert classify("review", thin2, 2, 82, None, ["src/a.py"])[0] == NO_SKILL
    # a note appended to the reason cannot be rebuilt: re-scan
    noted = thin2 + "; known vulnerability: GHSA-x"
    assert classify("review", noted, 2, 82, {**LAY, "read_in_full": True})[0] == RESCAN
    # the count is read from the reason when the snapshot kept none
    assert classify("review", thin2, None, 82, {**LAY, "read_in_full": True})[0] == MOVE
    assert classify("review", "too little code to check: fewer than 8 files read", None,
                    82, None, ["SKILL.md"])[0] == RESCAN
    # never touched: other answers, other reasons, an image read only to its config
    assert classify("safe", "nothing found in 2 files", 2, 82, LAY) == ("", None)
    assert classify("review", "one high finding in its code: x", 2, 70, LAY) == ("", None)
    assert classify("review", "too little code to check: only the image config was read",
                    0, 80, None, ["SKILL.md"]) == ("", None)


def test_script_launch_rows_dry_run_then_apply(tmp_path):
    from scripts.redecide_single_skill_repos import launch_moves

    thin = "too little code to check: 2 files read"
    rows = [
        {"full_name": "o/skill", "trust_score": 82, "files_scanned": 2, "decision": "review",
         "decision_reason": thin, "skill_repo": {**LAY, "read_in_full": True}},
        {"full_name": "o/old", "trust_score": 82, "files_scanned": 2, "decision": "review",
         "decision_reason": thin, "tool_digests": {"SKILL.md": "x"}},
        {"full_name": "o/lib", "trust_score": 82, "files_scanned": 2, "decision": "review",
         "decision_reason": thin},
    ]
    path = tmp_path / "npm-agents-results.json"
    path.write_text(json.dumps({"results": rows}))
    got = launch_moves(tmp_path, apply=False)
    assert [m["name"] for m in got["move"]] == ["o/skill"]
    assert [m["name"] for m in got["needs_rescan"]] == ["o/old"]
    assert [m["name"] for m in got["no_skill"]] == ["o/lib"]
    assert json.loads(path.read_text())["results"][0]["decision"] == "review"  # dry run
    launch_moves(tmp_path, apply=True)
    after = json.loads(path.read_text())["results"]
    assert (after[0]["decision"], after[0]["decision_reason"]) == (
        "safe", "nothing found in 2 files")
    assert after[1]["decision"] == "review" and after[2]["decision"] == "review"


@pytest.mark.integration  # reads and writes community_scans + scan_history (Postgres)
@pytest.mark.asyncio
async def test_script_community_rows_dry_run_then_apply(monkeypatch):
    import uuid

    from sqlalchemy import delete, select
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
    from sqlalchemy.pool import NullPool

    from scripts.redecide_single_skill_repos import community_moves
    from src.config import settings
    from src.models import CommunityScan, ScanHistory

    engine = create_async_engine(settings.database_url, poolclass=NullPool)
    async_session = async_sessionmaker(engine, expire_on_commit=False)
    thin = "too little code to check: 2 files read"
    owner = f"o-{uuid.uuid4().hex[:8]}"
    rows = [
        ("github", "skill", "review", thin,
         {"files_scanned": 2, "items": [], "skill_repo": {**LAY, "read_in_full": True}}),
        ("github", "coll", "review", thin,
         {"files_scanned": 2, "items": [], "skill_repo": {"skill_mds": 2,
                                                          "read_in_full": False}}),
        ("github", "old", "review", thin, {"files_scanned": 2, "items": []}),
        ("github", "lib", "review", thin, {"files_scanned": 2, "items": []}),
        ("openclaw", "sk", "review", thin,
         {"files_scanned": 2, "items": [], "skill_repo": {**LAY, "read_in_full": True}}),
        ("github", "safe", "safe", "nothing found in 2 files", {"files_scanned": 2}),
        # re-scanned while the pass runs (below): the guarded UPDATE must skip it
        ("github", "raced", "review", thin,
         {"files_scanned": 2, "items": [], "skill_repo": {**LAY, "read_in_full": True}}),
    ]
    mine = CommunityScan.owner == owner
    async with async_session() as db:
        for surface, name, dec, reason, snap in rows:
            db.add(CommunityScan(surface=surface, owner=owner, repo=name,
                                 full_name=f"{owner}/{name}", trust_score=82, grade="B",
                                 critical=0, high=0, decision=dec, decision_reason=reason,
                                 page_snapshot=snap))
        db.add(ScanHistory(surface="github", owner=owner, repo="old",
                           full_name=f"{owner}/old", trust_score=82,
                           tool_digests={"skills/old/SKILL.md": "sha256:x"}))
        await db.commit()
    try:
        got = await community_moves(apply=False, batch=1, session_factory=async_session)

        def names(kind):
            return sorted(m["name"] for m in got[kind] if m["name"].startswith(owner + "/"))

        assert names("move") == [f"{owner}/raced", f"{owner}/skill"]
        assert names("stay") == [f"{owner}/coll"]
        assert names("needs_rescan") == [f"{owner}/old"]
        assert names("no_skill") == [f"{owner}/lib"]
        async with async_session() as db:
            assert {r.decision for r in (await db.execute(
                select(CommunityScan).where(mine, CommunityScan.surface == "github")
            )).scalars()} == {"review", "safe"}
            assert (await db.execute(select(CommunityScan.decision).where(
                mine, CommunityScan.repo == "skill"))).scalar_one() == "review"  # dry run
        from sqlalchemy import func, update

        import scripts.redecide_single_skill_repos as script
        real = script._latest_digest_keys

        async def racing(names, factory):
            # a concurrent re-scan between the read and the write
            async with factory() as db:
                await db.execute(update(CommunityScan).where(
                    mine, CommunityScan.repo == "raced").values(
                    last_scanned_at=func.now() + func.make_interval(0, 0, 0, 0, 0, 0, 5),
                    page_snapshot={"files_scanned": 2, "items": [], "skill_repo": {
                        **LAY, "skill_files_unread": 1, "read_in_full": False}}))
                await db.commit()
            return await real(names, factory)

        monkeypatch.setattr(script, "_latest_digest_keys", racing)
        await community_moves(apply=True, batch=1, session_factory=async_session)
        async with async_session() as db:
            after = {(r.surface, r.repo): (r.decision, r.decision_reason, r.grade)
                     for r in (await db.execute(select(CommunityScan).where(mine))).scalars()}
    finally:
        async with async_session() as db:
            await db.execute(delete(CommunityScan).where(mine))
            await db.execute(delete(ScanHistory).where(ScanHistory.owner == owner))
            await db.commit()
        await engine.dispose()
    assert after[("github", "skill")] == ("safe", "nothing found in 2 files", "B")
    for name in ("coll", "old", "lib", "raced"):
        assert after[("github", name)] == ("review", thin, "B")
    assert after[("openclaw", "sk")][0] == "review"
