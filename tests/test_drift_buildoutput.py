"""Build-output drift precision: a compiled package shipping dist/*.js built from
src/*.ts must NOT raise a spurious 'ships N source files not in the repo' drift,
but genuinely injected source (outside build dirs) still must."""
from __future__ import annotations

from src.scanner.artifact_fetch import ArtifactFetchResult, ArtifactFile
from src.scanner.artifact_scan import compute_drift


def _af(path: str) -> ArtifactFile:
    return ArtifactFile(path=path, size=10, sha256="x", text="//code", text_sha256="h")


def _fetched(paths):
    return ArtifactFetchResult(
        ecosystem="npm", name="pkg", version="1.0.0", kind="tarball", ok=True,
        files={p: _af(p) for p in paths},
    )


def test_build_output_not_flagged_as_drift():
    # dist/* is compiled from the repo's src/*.ts — expected, not injection
    fetched = _fetched([
        "dist/index.js", "dist/tools/browser.js", "dist/index.d.ts",
        "package.json", "README.md",
    ])
    repo_paths = {"src/index.ts", "src/tools/browser.ts", "package.json", "README.md"}
    drift, findings = compute_drift(fetched, repo_paths, {}, has_install_hook=False)
    drift_findings = [f for f in findings if f.category == "artifact_drift"]
    assert not drift_findings, f"build output wrongly flagged: {[f.name for f in drift_findings]}"


def test_injected_source_outside_build_dir_still_flags():
    fetched = _fetched([
        "dist/index.js",          # expected build output
        "lib/backdoor.py",        # NOT a build dir — genuinely injected source
        "README.md",              # shared file → the diff is comparable
        "package.json",
    ])
    repo_paths = {"src/index.ts", "README.md", "package.json"}
    drift, findings = compute_drift(fetched, repo_paths, {}, has_install_hook=False)
    names = [f.name for f in findings if f.category == "artifact_drift"]
    assert any("ships 1 source" in n for n in names), names


def test_build_output_excluded_from_drift_summary():
    # The Certified `no_drift` gate reads drift['added_files']/['modified_files'].
    # Build output must NOT appear there (else a compiled package can never certify),
    # while genuinely injected files still count — and build output stays visible in
    # its own key for transparency. Regression guard for the mcp-playwright case where
    # 80 dist/* files flipped no_drift=False despite a clean diff and zero findings.
    fetched = _fetched([
        "dist/index.js", "dist/index.d.ts", "dist/tools/browser.js",  # build output
        "lib/backdoor.py",                                            # injected source
        "package.json", "README.md",
    ])
    repo_paths = {"src/index.ts", "README.md", "package.json"}
    drift, _ = compute_drift(fetched, repo_paths, {}, has_install_hook=False)
    assert drift["added_files"] == ["lib/backdoor.py"], drift["added_files"]
    assert drift["added_count"] == 1
    assert set(drift["build_output_files"]) == {
        "dist/index.js", "dist/index.d.ts", "dist/tools/browser.js",
    }, drift["build_output_files"]
    assert drift["build_output_count"] == 3
    # the no_drift gate (added_files or modified_files or has_install_hook) is now clean
    assert not (drift["added_files"] and all(
        p.startswith("dist/") for p in drift["added_files"]
    ))


# --- folders the repo declares as build output (committed tsconfig outDir) ----------

import json  # noqa: E402

from src.scanner.artifact_scan import (  # noqa: E402
    repo_declared_build_dirs,
    tsconfig_out_dir,
)


def _drift_names(findings):
    return [f.name for f in findings if f.category == "artifact_drift"]


def test_distribution_folder_is_build_output():
    # sindresorhus/is: TypeScript in source/, compiled into distribution/ at publish.
    fetched = _fetched(["distribution/index.js", "distribution/index.d.ts",
                        "distribution/types.js", "package.json", "readme.md"])
    repo_paths = {"source/index.ts", "source/types.ts", "package.json", "readme.md"}
    _, findings = compute_drift(fetched, repo_paths, {}, has_install_hook=False)
    assert not _drift_names(findings)


def test_repo_declared_outdir_is_build_output():
    fetched = _fetched(["compiled/index.js", "compiled/util.js", "package.json", "readme.md"])
    repo_paths = {"src/index.ts", "src/util.ts", "tsconfig.json", "package.json", "readme.md"}
    dirs = repo_declared_build_dirs(
        {"tsconfig.json": '{"compilerOptions": {"outDir": "./compiled/"}}'}, repo_paths)
    assert dirs == {"compiled"}
    _, findings = compute_drift(fetched, repo_paths, {}, has_install_hook=False,
                                build_dirs=dirs)
    assert not _drift_names(findings)
    # without the repo's declaration the same package is flagged, as before
    _, findings = compute_drift(fetched, repo_paths, {}, has_install_hook=False)
    assert any("ships 2 source" in n for n in _drift_names(findings))


def test_injected_file_outside_the_declared_folder_still_flags():
    fetched = _fetched(["compiled/index.js", "scripts/postinstall.js",
                        "package.json", "readme.md"])
    repo_paths = {"src/index.ts", "package.json", "readme.md"}
    _, findings = compute_drift(fetched, repo_paths, {}, has_install_hook=False,
                                build_dirs=frozenset({"compiled"}))
    names = _drift_names(findings)
    assert any("ships 1 source" in n for n in names), names


def test_prefix_match_is_by_whole_folder():
    # "compiled" must not exempt "compiled-evil/"
    fetched = _fetched(["compiled-evil/x.js", "package.json", "readme.md"])
    _, findings = compute_drift(fetched, {"package.json", "readme.md"}, {},
                                has_install_hook=False, build_dirs=frozenset({"compiled"}))
    assert _drift_names(findings)


def test_declared_folder_the_repo_also_commits_is_refused():
    # If the repo commits files under the outDir, an extra file there isn't explained
    # by the build, so it is still compared.
    repo_paths = {"out2/keep.js", "src/a.ts"}
    assert repo_declared_build_dirs(
        {"tsconfig.json": '{"compilerOptions": {"outDir": "out2"}}'}, repo_paths
    ) == frozenset()


def test_tsconfig_with_comments_and_trailing_commas():
    text = """{
      // compiler settings
      "compilerOptions": {
        "outDir": "distribution", /* build output */
        "paths": {"a/*": ["src/*"]},
      },
    }"""
    assert tsconfig_out_dir(text) == "distribution"


def test_comment_markers_inside_strings_are_kept():
    # "//" and "/*" inside a string are text, not comments
    text = '{"compilerOptions": {"rootDir": "a//b /*x*/", "outDir": "out/js"}}'
    assert tsconfig_out_dir(text) == "out/js"


def test_outdir_values_that_are_never_accepted():
    for raw in ["", ".", "./", "src", "lib", "/abs/out", "C:/out", "../outside",
                "a/../../b", "node_modules", "tests"]:
        doc = json.dumps({"compilerOptions": {"outDir": raw}})
        assert tsconfig_out_dir(doc) is None, raw
    for text in [None, "", "not json", "[]", '{"compilerOptions": []}',
                 '{"compilerOptions": {"outDir": 5}}']:
        assert tsconfig_out_dir(text) is None


def test_build_output_content_is_still_scanned():
    # Exempting the path never skips the content scan: a declared folder only stops the
    # "not in the repo" finding. (scan_artifact_files reads every file; compute_drift
    # only decides drift.) Pin that the exempt file still lands in build_output_files.
    fetched = _fetched(["compiled/index.js", "package.json", "readme.md"])
    drift, _ = compute_drift(fetched, {"package.json", "readme.md"}, {},
                             has_install_hook=False, build_dirs=frozenset({"compiled"}))
    assert drift["build_output_files"] == ["compiled/index.js"]


import pytest  # noqa: E402


@pytest.mark.asyncio
async def test_repo_scan_reads_outdir_from_the_committed_tsconfig(monkeypatch):
    from src.scanner import scan as scan_mod

    reads: list[str] = []

    async def _fake_fetch(owner, repo, path, token=None, ref=None):
        reads.append(path)
        return '{"compilerOptions": {"outDir": "distribution"}}'

    monkeypatch.setattr(scan_mod, "_fetch_file_content", _fake_fetch)
    tree = [{"path": "tsconfig.json", "type": "blob"},
            {"path": "source/index.ts", "type": "blob"},
            {"path": "nested/tsconfig.json", "type": "blob"}]
    dirs = await scan_mod._repo_build_dirs("o", "r", tree, None, "main",
                                           {t["path"] for t in tree})
    assert dirs == {"distribution"}
    assert reads == ["tsconfig.json"]  # root only; a nested tsconfig is not read


@pytest.mark.asyncio
async def test_repo_scan_without_tsconfig_reads_nothing(monkeypatch):
    from src.scanner import scan as scan_mod

    async def _boom(*a, **k):
        raise AssertionError("no tsconfig in the tree, nothing to fetch")

    monkeypatch.setattr(scan_mod, "_fetch_file_content", _boom)
    tree = [{"path": "index.js", "type": "blob"}]
    assert await scan_mod._repo_build_dirs("o", "r", tree, None, None, {"index.js"}) == set()


@pytest.mark.asyncio
async def test_repo_scan_tsconfig_fetch_error_fails_open(monkeypatch):
    from src.scanner import scan as scan_mod

    async def _err(*a, **k):
        raise RuntimeError("github down")

    monkeypatch.setattr(scan_mod, "_fetch_file_content", _err)
    tree = [{"path": "tsconfig.json", "type": "blob"}]
    assert await scan_mod._repo_build_dirs("o", "r", tree, None, None, set()) == set()
