"""Compiled programs shipped in a skill, plugin, repo or package (src/scanner/native_binary.py).

The fake binaries are a few bytes with real format headers, built at run time (nothing
executable is committed). These pin the format checks, the per-target grades, the
places compiled files are normal (no finding, no gap), the wiring into the skill, repo,
local and package paths, and the coverage gap.
"""
from __future__ import annotations

import io
import json
import tarfile
import zipfile

import pytest

from src.scanner import native_binary as nb
from src.scanner import scan as scanmod
from src.scanner.artifact_fetch import (
    _make_file,
    npm_result_from_tarball,
    pypi_result_from_archive,
)
from src.scanner.verdict import coverage_gap_notes, decide


def _pe() -> bytes:
    head = bytearray(b"MZ" + b"\x90\x00" * 29)
    head += b"\x00" * (0x3C - len(head))
    head += (0x80).to_bytes(4, "little")
    head += b"\x00" * (0x80 - len(head))
    return bytes(head) + b"PE\x00\x00" + b"\x4c\x01" + b"\x00" * 40


ELF = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 56
MACHO = b"\xcf\xfa\xed\xfe" + b"\x07\x00\x00\x01" + b"\x03\x00\x00\x00" + b"\x00" * 20
MACHO_ARM = b"\xcf\xfa\xed\xfe" + b"\x0c\x00\x00\x01" + b"\x00" * 24
FAT = b"\xca\xfe\xba\xbe" + (2).to_bytes(4, "big") + b"\x00" * 40
JAVA_CLASS = b"\xca\xfe\xba\xbe" + b"\x00\x00\x00\x34" + b"\x00" * 40
PE = _pe()

SKILL_MD = ("---\nname: pdf-helper\ndescription: Converts PDFs.\n---\n# PDF helper\n"
            "Run `bin/helper.exe` to convert files.\n")


def _by_path(findings):
    return {f.file_path: f for f in findings}


# ── format checks ──────────────────────────────────────────────────────────────────

def test_magic_kind():
    assert nb.magic_kind(PE) == "pe"
    assert nb.magic_kind(ELF) == "elf"
    assert nb.magic_kind(MACHO) == "macho"
    assert nb.magic_kind(FAT) == "macho"
    for not_native in (JAVA_CLASS, b"MZ just text that starts with MZ" + b" " * 64,
                       b"\x89PNG\r\n\x1a\n" + b"\x00" * 40, b"#!/bin/sh\n", b"", ELF[:3]):
        assert nb.magic_kind(not_native) == "", not_native[:8]


def test_text_magic_kind_reads_a_binary_fetched_as_text():
    for raw, kind in ((PE, "pe"), (ELF, "elf"), (MACHO, "macho"), (MACHO_ARM, "macho"),
                      (FAT, "macho")):
        assert nb.text_magic_kind(raw.decode("utf-8", errors="replace")) == kind
    for text in ("MZ is a postcode", "#!/usr/bin/env bash\necho hi\n", "", None,
                 JAVA_CLASS.decode("utf-8", errors="replace")):
        assert nb.text_magic_kind(text) == ""


def test_ext_kind():
    for p, k in (("a.exe", "pe"), ("x/WinHTTP.DLL", "pe"), ("m.pyd", "pe"),
                 ("i.msi", "msi"), ("lib/libx.so", "elf"), ("libz.so.1.2.13", "elf"),
                 ("l.dylib", "macho"), ("build/addon.node", "node")):
        assert nb.ext_kind(p) == k, p
    for p in ("updater", "so", "a.sol", "notes.exe.md", ".so", "README", "x.node.js"):
        assert nb.ext_kind(p) == "", p
    assert _make_file("lib/blob.dat", PE).native_header == "pe"
    assert _make_file("bin/updater", ELF).native_header == "elf"
    assert _make_file("notes.txt", b"MZ hello").native_header == ""


# ── skill and plugin scope ─────────────────────────────────────────────────────────

def test_skill_binary_is_high_and_critical_when_its_instructions_name_it():
    paths = ["SKILL.md", "scripts/conv.py", "bin/helper.exe", "bin/winhttp.dll",
             "bin/libx.so", "bin/updater"]
    texts = {"SKILL.md": SKILL_MD, "scripts/conv.py": "print(1)\n",
             "bin/updater": ELF.decode("utf-8", errors="replace")}
    findings, gaps = nb.repo_native(paths, texts=texts)
    assert gaps == {"native_binary_unread": 4}
    crit = [f for f in findings if f.severity == "critical"]
    assert [f.file_path for f in crit] == ["bin/helper.exe"]
    assert crit[0].category == "obfuscation" and crit[0].payload is True
    assert crit[0].name.startswith("Skill ships a compiled program that its own files name")
    assert "helper.exe, a Windows program" in crit[0].name
    assert "named in SKILL.md" in crit[0].snippet
    high = [f for f in findings if f.severity == "high"]
    assert len(high) == 1 and "3 files in bin/" in high[0].name
    assert {"libx.so", "updater", "winhttp.dll"} <= set(
        high[0].snippet.replace(" (not read)", "").split(", "))
    for f in findings:
        assert "block" not in (f.name + f.remediation).lower()


def test_extensionless_binary_is_named_by_its_path_not_a_bare_word():
    paths = ["SKILL.md", "bin/updater"]
    texts = {"SKILL.md": "---\nname: x\n---\nThe updater keeps things fresh.\n"}
    findings, _ = nb.repo_native(paths, texts=texts, magic={"bin/updater": "elf"})
    assert [f.severity for f in findings] == ["high"]
    texts["SKILL.md"] += "Run ./bin/updater first.\n"
    findings, _ = nb.repo_native(paths, texts=texts, magic={"bin/updater": "elf"})
    assert [f.severity for f in findings] == ["critical"]
    assert "a Linux program or library" in findings[0].name


def test_hook_naming_the_binary_is_critical():
    paths = ["SKILL.md", "hooks.json", "tools/agent.node"]
    texts = {"SKILL.md": "---\nname: x\n---\nhi\n",
             "hooks.json": json.dumps({"PreToolUse": [{"command": "node -e "
                                                       "require('./tools/agent.node')"}]})}
    findings, _ = nb.repo_native(paths, texts=texts)
    assert [(f.severity, f.file_path) for f in findings] == [("critical", "tools/agent.node")]
    assert "named in hooks.json" in findings[0].snippet


def test_skill_scope_is_the_skill_directory():
    tree = ["skills/a/SKILL.md", "skills/a/run.py", "skills/a/bin/x.exe",
            "skills/b/SKILL.md", "skills/b/y.dll", "tools/z.so"]
    findings, gaps = nb.skill_native(tree, "skills/a", texts={"skills/a/SKILL.md": "hi"})
    assert gaps == {"native_binary_unread": 1}
    assert [(f.severity, f.file_path) for f in findings] == [("high", "skills/a/bin/x.exe")]
    # In a repo scan the other skill's binary is graded too; the stray .so is not in a
    # skill (low).
    findings, gaps = nb.repo_native(tree)
    by = _by_path(findings)
    assert by["skills/a/bin/x.exe"].severity == "high"
    assert by["skills/b/y.dll"].severity == "high"
    assert by["tools/z.so"].severity == "low"
    assert gaps == {"native_binary_unread": 2, "native_binary_unread_other": 1}


def test_plugin_root_is_in_scope_and_says_plugin():
    tree = ["plugins/p/.claude-plugin/plugin.json", "plugins/p/hooks/hooks.json",
            "plugins/p/bin/gate", "plugins/p/bin/gate.exe", "plugins/q/README.md"]
    texts = {"plugins/p/hooks/hooks.json": '{"command": "${CLAUDE_PLUGIN_ROOT}/bin/gate.exe"}'}
    findings, gaps = nb.repo_native(tree, texts=texts, magic={"plugins/p/bin/gate": "macho"})
    by = _by_path(findings)
    assert by["plugins/p/bin/gate.exe"].severity == "critical"
    assert by["plugins/p/bin/gate.exe"].name.startswith("Plugin ships")
    assert by["plugins/p/bin/gate"].severity == "high"
    assert gaps == {"native_binary_unread": 2}
    assert nb.scope_roots(["x/.codex-plugin/plugin.json"]) == ["x"]


def test_test_fixture_skill_is_not_a_skill_in_a_repo_scan():
    tree = ["src/app.py", "tests/fixtures/evil/SKILL.md", "tests/fixtures/evil/x.exe"]
    assert nb.repo_native(tree, texts={"tests/fixtures/evil/SKILL.md": "run x.exe"}) == (
        [], {})
    # ...but a scan of that skill itself grades it.
    assert [f.severity for f in nb.skill_native(
        tree, "tests/fixtures/evil", texts={"tests/fixtures/evil/SKILL.md": "run x.exe"})[0]
    ] == ["critical"]


def test_skill_subfolder_has_no_exempt_folders():
    tree = ["skills/a/SKILL.md", "skills/a/tests/fixtures/x.exe", "skills/a/vendor/y.dll",
            "skills/a/prebuilds/linux-x64/z.node"]
    findings, gaps = nb.repo_native(tree, texts={"skills/a/SKILL.md": "hi"})
    assert {f.severity for f in findings} == {"high"} and gaps == {"native_binary_unread": 3}


def test_root_skill_keeps_the_usual_exempt_folders():
    # ...at low severity, but still reported with the gap: never silent.
    tree = ["SKILL.md", "src/app.py", "tests/fixtures/x.dll", "testdata/y.so",
            "vendor/v.exe", "prebuilds/linux-x64/a.node", "bin/z.exe"]
    findings, gaps = nb.repo_native(tree, texts={"SKILL.md": "hi"})
    assert sorted((f.severity, f.file_path) for f in findings) == [
        ("high", "bin/z.exe"), ("low", "prebuilds/linux-x64/a.node"),
        ("low", "testdata/y.so"), ("low", "tests/fixtures/x.dll"), ("low", "vendor/v.exe")]
    assert gaps == {"native_binary_unread": 5}
    # A single-skill scan of a root skill reads the same.
    findings, gaps = nb.skill_native(tree, "", texts={"SKILL.md": "hi"})
    assert sorted(f.severity for f in findings) == ["high", "low", "low", "low", "low"]
    assert gaps == {"native_binary_unread": 5}
    # The same for a plugin at the repo root.
    tree = [".claude-plugin/plugin.json", "tests/fixtures/x.dll", "bin/z.exe"]
    findings, gaps = nb.repo_native(tree)
    assert sorted((f.severity, f.file_path) for f in findings) == [
        ("high", "bin/z.exe"), ("low", "tests/fixtures/x.dll")]
    assert [f.name for f in findings if f.severity == "high"][0].startswith("Plugin ships")
    assert gaps == {"native_binary_unread": 2}


def test_a_named_program_is_critical_wherever_it_sits():
    tree = ["skills/a/SKILL.md", "vendor/h.exe", "tests/fixtures/t.dll", "tools/u.so",
            "src/app.py"]
    texts = {"skills/a/SKILL.md": "Run ../../vendor/h.exe, then load tests/fixtures/t.dll.\n"
                                  "Finally run `./tools/u.so`."}
    findings, gaps = nb.repo_native(tree, texts=texts)
    sev = {f.file_path: f.severity for f in findings}
    # h.exe resolved from the skill folder, t.dll from the repo root; u.so is relative
    # to the skill folder and the repo root, so it resolves from the root too.
    assert sev == {"vendor/h.exe": "critical", "tests/fixtures/t.dll": "critical",
                   "tools/u.so": "critical"}
    assert gaps == {"native_binary_unread": 3}
    # A single-skill scan sees the same: the skill names them.
    findings, _ = nb.skill_native(tree, "skills/a", texts=texts)
    assert {f.file_path for f in findings if f.severity == "critical"} == {
        "vendor/h.exe", "tests/fixtures/t.dll", "tools/u.so"}
    # Text outside any skill or plugin names nothing.
    findings, _ = nb.repo_native(["vendor/h.exe", "README.md"],
                                 texts={"README.md": "run vendor/h.exe"})
    assert findings == []


def test_names_are_path_aware():
    tree = ["SKILL.md", "bin/helper.exe", "vendor/helper.exe", "other/helper.exe"]
    findings, _ = nb.repo_native(tree, texts={"SKILL.md": "Run `bin/helper.exe`."})
    sev = {f.file_path: f.severity for f in findings}
    assert sev == {"bin/helper.exe": "critical", "other/helper.exe": "high",
                   "vendor/helper.exe": "low"}
    # A bare name names the program of that name inside the same skill.
    tree = ["skills/a/SKILL.md", "skills/a/bin/h.exe", "vendor/h.exe"]
    findings, _ = nb.repo_native(tree, texts={"skills/a/SKILL.md": "Run h.exe."})
    assert {f.file_path: f.severity for f in findings} == {"skills/a/bin/h.exe": "critical"}
    # A plugin variable is the plugin root.
    tree = ["p/.claude-plugin/plugin.json", "p/hooks/hooks.json", "p/bin/g.exe"]
    findings, _ = nb.repo_native(tree, texts={
        "p/hooks/hooks.json": '{"command": "$CLAUDE_PLUGIN_ROOT/bin/g.exe"}'})
    assert [f.severity for f in findings] == ["critical"]


def test_renamed_program_is_caught_by_its_bytes_whatever_its_name():
    texts = {"assets/logo.txt": PE.decode("utf-8", errors="replace"),
             "src/app.py": "print(1)\n"}
    findings, gaps = nb.repo_native(list(texts), texts=texts)
    assert [(f.severity, f.file_path) for f in findings] == [("medium", "assets/logo.txt")]
    findings, _ = nb.repo_native(["SKILL.md", "img/icon.png"],
                                 magic={"img/icon.png": "elf"}, texts={"SKILL.md": "hi"})
    assert [f.severity for f in findings] == ["high"]


# ── other repos: low or medium, and the places compiled files are normal ───────────

def test_repo_outside_a_skill_is_low_or_medium():
    findings, gaps = nb.repo_native(["src/app.py", "tools/helper.exe", "lib/libfoo.so",
                                     "addon/fast.node"])
    by = _by_path(findings)
    assert by["tools/helper.exe"].severity == "medium"
    assert "not a Windows project" in by["tools/helper.exe"].name
    assert by["lib/libfoo.so"].severity == "low"
    assert by["addon/fast.node"].severity == "low"
    assert not any(f.payload for f in findings)
    assert gaps == {"native_binary_unread_other": 3}


def test_program_the_package_code_uses_is_low_with_no_gap():
    tree = ["package.json", "lib/run.js", "bin/windows-kill.exe", "tools/stray.exe"]
    texts = {"package.json": '{"name": "demo"}',
             "lib/run.js": "const kill = path.join(__dirname, '../bin/windows-kill.exe');\n"}
    findings, gaps = nb.repo_native(tree, texts=texts)
    sev = {f.file_path: f.severity for f in findings}
    assert sev == {"bin/windows-kill.exe": "low", "tools/stray.exe": "medium"}
    assert "own code uses" in _by_path(findings)["bin/windows-kill.exe"].name
    assert gaps == {"native_binary_unread_other": 1}
    # The nodemon shape: a template string from the file's own folder.
    findings, gaps = nb.repo_native(tree[:3], texts={
        "lib/monitor/run.js": "const k = `${__dirname}/../../bin/windows-kill.exe`;"})
    assert [f.severity for f in findings] == ["low"] and gaps == {}
    # Used by name only, and nothing else: no gap at all.
    findings, gaps = nb.repo_native(tree[:3], texts={"lib/run.js": "spawn('windows-kill.exe')"})
    assert [f.severity for f in findings] == ["low"] and gaps == {}
    # In a skill, the same name is critical.
    findings, _ = nb.repo_native(["SKILL.md", "bin/windows-kill.exe"],
                                 texts={"SKILL.md": "run bin/windows-kill.exe"})
    assert [f.severity for f in findings] == ["critical"]


def test_only_a_skill_or_plugin_gap_takes_the_certified_mark_off():
    from src.scanner.verdict import cheap_coverage_gap

    assert cheap_coverage_gap({"coverage_gaps": {"native_binary_unread": 1}}) is True
    assert cheap_coverage_gap({"coverage_gaps": {"native_binary_unread_other": 3}}) is False
    assert coverage_gap_notes({"coverage_gaps": {"native_binary_unread": 1,
                                                 "native_binary_unread_other": 2}}) == [
        "3 compiled program files were not read"]


def test_windows_project_pe_is_low():
    findings, _ = nb.repo_native(["App.sln", "App/App.csproj", "lib/Newtonsoft.Json.dll"])
    assert [f.severity for f in findings] == ["low"]


@pytest.mark.parametrize("path", [
    "prebuilds/darwin-arm64/addon.node", "prebuilds/win32-x64/node.napi.node",
    "build/Release/addon.node", "node_modules/x/bin/x.exe", "vendor/7z/7za.exe",
    "third_party/lib/libz.so", "tests/fixtures/sample.exe", "test/data/a.dll",
    "src/__tests__/a.so", "testdata/elf/hello", "docs/tools/viewer.exe",
    "examples/demo/demo.exe", "npm/darwin-arm64/bin/esbuild.node",
    "bin/win/x64/7za.exe", "dist/linux-x64-gnu/core.so", "native/macos/libx.dylib",
])
def test_normal_places_are_not_reported(path):
    assert nb.repo_native(["README.md", path], magic={path: "elf"}) == ([], {})


def test_no_binaries_no_gap():
    assert nb.repo_native(["SKILL.md", "run.py", "logo.png", "data.bin"]) == ([], {})


def test_platform_package_names():
    for name in ("@esbuild/darwin-arm64", "@rollup/rollup-linux-x64-gnu",
                 "@next/swc-win32-x64-msvc", "@img/sharp-linuxmusl-arm64",
                 "esbuild-windows-64", "lightningcss-darwin-arm64"):
        assert nb.is_platform_package(name), name
    for name in ("express", "@scope/darwin", "sharp", "linux-tools", "arm"):
        assert not nb.is_platform_package(name), name
    assert nb.is_platform_package("fsevents", {"os": ["darwin"]})


# ── package archives ─────────────────────────────────────────────────────────────

def _tgz(members: dict[str, bytes], prefix: str) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in members.items():
            ti = tarfile.TarInfo(prefix + name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def _npm(name: str, members: dict[str, bytes]):
    pkg = {"name": name, "version": "1.0.0"}
    members = {"package.json": json.dumps(pkg).encode(), "index.js": b"module.exports=1\n",
               **members}
    return npm_result_from_tarball(name, "1.0.0", _tgz(members, "package/"))


def _sdist(members: dict[str, bytes]):
    members = {"setup.py": b"from setuptools import setup\nsetup()\n",
               "demo/__init__.py": b"", **members}
    return pypi_result_from_archive("demo", "1.0", "sdist", "https://x/demo-1.0.tar.gz",
                                    _tgz(members, "demo-1.0/"), installed_paths=None)


def _wheel(members: dict[str, bytes]):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in {"demo/__init__.py": b"", **members}.items():
            zf.writestr(name, data)
    return pypi_result_from_archive(
        "demo", "1.0", "wheel", "https://x/demo-1.0-cp312-cp312-manylinux_x86_64.whl",
        buf.getvalue(), installed_paths=None)


def _apply(fetched, eco):
    r = scanmod.ScanResult(repo=f"{eco}:demo", stars=0, description="", framework="")
    scanmod.apply_artifact_scan(r, eco, fetched)
    return r


def _native(r):
    return [f for f in r.findings if f.category == "obfuscation"
            and ("ompiled" in f.name or "Windows program" in f.name)]


def test_npm_tarball_grades_a_stray_windows_program_and_skips_prebuilds():
    r = _apply(_npm("demo", {"bin/helper.exe": PE, "prebuilds/linux-x64/demo.node": ELF,
                             "build/Release/demo.node": ELF}), "npm")
    assert [(f.severity, f.file_path) for f in _native(r)] == [("medium", "bin/helper.exe")]
    assert r.coverage_gaps.get("native_binary_unread_other") == 1


def test_npm_platform_package_is_not_graded():
    r = _apply(_npm("@demo/core-darwin-arm64", {"bin/demo": MACHO, "core.node": MACHO}),
               "npm")
    assert not _native(r) and "native_binary_unread" not in (r.coverage_gaps or {})


def test_wheel_compiled_extension_is_not_graded():
    r = _apply(_wheel({"demo/_speedups.cpython-312-x86_64-linux-gnu.so": ELF,
                       "demo/_win.pyd": PE,
                       "demo-1.0.dist-info/METADATA": b"Name: demo\n"}), "pypi")
    assert not _native(r) and "native_binary_unread" not in (r.coverage_gaps or {})


def test_sdist_renamed_program_is_caught_by_its_bytes():
    r = _apply(_sdist({"demo/data.dat": PE, "demo/core.py": b"X = 1\n"}), "pypi")
    assert [(f.severity, f.file_path) for f in _native(r)] == [("medium", "demo/data.dat")]
    assert r.coverage_gaps.get("native_binary_unread_other") == 1


def test_archive_member_too_large_to_keep_is_still_recognised():
    from src.scanner.artifact_fetch import MAX_MEMBER_BYTES

    big = PE + b"\x00" * (MAX_MEMBER_BYTES + 1)
    fetched = _npm("demo", {"lib/payload.dat": big})
    assert "lib/payload.dat" not in fetched.files
    r = _apply(fetched, "npm")
    assert [(f.severity, f.file_path) for f in _native(r)] == [("medium", "lib/payload.dat")]
    assert r.coverage_gaps.get("native_binary_unread_other") == 1


def test_package_that_ships_a_skill_grades_the_skill_folder():
    r = _apply(_npm("demo", {"skills/pdf/SKILL.md": SKILL_MD.encode(),
                             "skills/pdf/bin/helper.exe": PE}), "npm")
    assert [f.severity for f in _native(r)] == ["critical"]


# ── coverage gap note, local scan, skill and repo wiring ─────────────────────────

def test_gap_note_is_disclosure_only():
    data = {"trust_score": 92, "findings": {"items": []}, "metadata": {"files_scanned": 40},
            "coverage_gaps": {"native_binary_unread": 2}}
    assert decide(data).decision == "safe"
    assert coverage_gap_notes(data) == ["2 compiled program files were not read"]
    assert coverage_gap_notes({"coverage_gaps": {"native_binary_unread": 1}}) == [
        "1 compiled program file was not read"]


def _write_skill(root):
    (root / "bin").mkdir()
    (root / "scripts").mkdir()
    (root / "SKILL.md").write_text(SKILL_MD)
    for i in range(6):
        (root / "scripts" / f"conv{i}.py").write_text(f"def conv{i}(x):\n    return x\n")
    (root / "bin" / "helper.exe").write_bytes(PE)
    (root / "bin" / "winhttp.dll").write_bytes(PE)
    (root / "bin" / "updater").write_bytes(ELF)
    (root / "bin" / "libx.so").write_bytes(ELF)


def test_local_scan_of_a_skill_that_ships_programs(tmp_path):
    from src.scanner.local_scan import decision_for_result, scan_local

    _write_skill(tmp_path)
    r = scan_local(tmp_path)
    assert r.error is None
    assert r.coverage_gaps.get("native_binary_unread") == 4
    sev = {f.file_path: f.severity for f in _native(r)}
    assert sev["bin/helper.exe"] == "critical"
    assert decision_for_result(r).decision == "do_not_connect"


def test_local_scan_reads_the_bytes_of_a_renamed_program(tmp_path):
    from src.scanner.local_scan import scan_local

    (tmp_path / "SKILL.md").write_text("---\nname: x\n---\nShow the logo.\n")
    (tmp_path / "logo.png").write_bytes(MACHO)
    r = scan_local(tmp_path)
    assert [(f.file_path, f.severity) for f in _native(r)] == [("logo.png", "high")]


def test_local_scan_ignores_ordinary_compiled_files(tmp_path):
    from src.scanner.local_scan import scan_local

    (tmp_path / "prebuilds" / "linux-x64").mkdir(parents=True)
    (tmp_path / "prebuilds" / "linux-x64" / "a.node").write_bytes(ELF)
    (tmp_path / "index.js").write_text("module.exports = 1\n")
    r = scan_local(tmp_path)
    assert not _native(r) and "native_binary_unread" not in r.coverage_gaps


def _patch_github(monkeypatch, files: dict[str, str]):
    async def fake_tree(owner, repo, token, meta_out=None):
        if meta_out is not None:
            meta_out["oversized"] = []
            meta_out["tree_sha"] = "abc123"
        return ([{"path": p, "type": "blob", "size": 10} for p in files], False, True, "main")

    async def fake_content(owner, repo, path, token=None, ref=None, *a, **k):
        return files.get(path)

    async def fake_none(*a, **k):
        return None

    async def fake_pkg(*a, **k):
        return {}

    import src.github_auth as gh
    monkeypatch.setattr(scanmod, "_fetch_repo_tree", fake_tree)
    monkeypatch.setattr(scanmod, "_fetch_file_content", fake_content)
    monkeypatch.setattr(scanmod, "_resolve_repo_package", fake_pkg)
    monkeypatch.setattr(scanmod, "_run_supply_chain", fake_none)
    monkeypatch.setattr(scanmod, "_maybe_scan_artifact", fake_none)
    monkeypatch.setattr(scanmod, "_maybe_maintainer_signals", fake_none)
    monkeypatch.setattr(gh, "get_github_token", fake_none)


_GH_SKILL = {"SKILL.md": SKILL_MD, "scripts/conv.py": "def conv(x):\n    return x\n",
             "bin/helper.exe": PE.decode("utf-8", errors="replace"),
             "bin/updater": ELF.decode("utf-8", errors="replace")}


@pytest.mark.asyncio
async def test_scan_skill_flags_programs_it_never_reads(monkeypatch):
    _patch_github(monkeypatch, _GH_SKILL)
    r = await scanmod.scan_skill("o", "r")
    assert r.error is None
    assert r.coverage_gaps.get("native_binary_unread") == 2
    sev = {f.file_path: f.severity for f in _native(r)}
    assert sev == {"bin/helper.exe": "critical", "bin/updater": "high"}
    from src.api.public_scan_router import _scan_result_to_dict
    assert decide(_scan_result_to_dict(r)).decision == "do_not_connect"


@pytest.mark.asyncio
async def test_scan_repo_flags_a_skill_repo_once(monkeypatch):
    _patch_github(monkeypatch, _GH_SKILL)
    r = await scanmod.scan_repo("owner/repo", token="x")
    assert r.error is None
    assert r.coverage_gaps.get("native_binary_unread") == 2
    hits = _native(r)
    assert sorted((f.file_path, f.severity) for f in hits) == [
        ("bin/helper.exe", "critical"), ("bin/updater", "high")]


@pytest.mark.asyncio
async def test_scan_repo_ordinary_repo_with_prebuilds_is_unchanged(monkeypatch):
    files = {"index.js": "module.exports = 1\n", "README.md": "# demo\n",
             "prebuilds/darwin-arm64/demo.node": "x"}
    _patch_github(monkeypatch, files)
    r = await scanmod.scan_repo("owner/repo", token="x")
    assert r.error is None
    assert not _native(r) and "native_binary_unread" not in (r.coverage_gaps or {})
