"""Compiled programs shipped in a skill, plugin, repo or package.

A compiled program (a Windows ``.exe`` / ``.dll``, a Linux ELF file, a macOS Mach-O
file, a ``.so`` / ``.dylib`` library, a ``.node`` addon) is code the static engine
cannot read: ``SKIP_EXTENSIONS`` and the non-source filter leave it out, and the
artifact unpack keeps it last. Nothing here disassembles it. The finding is the shipped
file itself, graded by where it sits:

* **skill or plugin** (a file under a folder holding a real ``SKILL.md``, or under a
  plugin's root, the folder holding ``.claude-plugin/plugin.json`` or
  ``.codex-plugin/plugin.json``): HIGH (Review). A skill is a folder of text an agent
  reads and scripts it runs; it has no reason to carry a compiled program. CRITICAL when
  a text file in the same skill or plugin (``SKILL.md``, a script, a hook manifest)
  names the file: the instructions or hooks run a program nobody can read.
* **any other repo, npm tarball or PyPI sdist**: MEDIUM for a Windows program in a
  project that is not a Windows project, LOW otherwise. Not reported where compiled
  files are normal: vendored, third-party, test, doc and example folders, npm
  ``prebuilds/`` and ``build/Release``, platform folders (``darwin-arm64``,
  ``win32-x64``, ``linux``), a platform package (``@scope/pkg-darwin-arm64``, or an npm
  manifest with ``os`` / ``cpu``), a wheel, and a container image.

Every reported file is also a coverage gap (``native_binary_unread``): never silent.
Category ``obfuscation`` (code a reviewer cannot read).

The format is read from the file's first bytes where they are in hand (a package
archive, a local scan, an extensionless file a skill scan fetched as text); a repo or
skill scan never downloads files it does not read, so there the extension decides.
"""
from __future__ import annotations

import posixpath
import re
from collections.abc import Iterable, Mapping

# Compiled programs in a skill or plugin (takes the Certified mark off), and in any
# other repo or package (disclosed only). The note counts both.
GAP_KEY = "native_binary_unread"
OTHER_GAP_KEY = "native_binary_unread_other"
CATEGORY = "obfuscation"
_MAX_EXAMPLES = 3
# The first bytes kept to recognise a format (a PE header sits at ``e_lfanew``).
HEAD_BYTES = 4096

# Format by extension. ``msi`` is a Windows installer package (not PE, but a program).
_EXT_KIND = {
    ".exe": "pe", ".dll": "pe", ".scr": "pe", ".sys": "pe", ".pyd": "pe", ".cpl": "pe",
    ".msi": "msi",
    ".so": "elf", ".elf": "elf",
    ".dylib": "macho",
    ".node": "node",
}
_SO_VERSIONED = re.compile(r"\.so(?:\.\d+)+$")

_WHAT = {
    "pe": "a Windows program",
    "msi": "a Windows installer",
    "elf": "a Linux program or library",
    "macho": "a macOS program or library",
    "node": "a compiled Node.js addon",
}

_MACHO_THIN = (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe",
               b"\xcf\xfa\xed\xfe")
_MACHO_FAT = (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf")


def magic_kind(head: bytes) -> str:
    """The executable format the bytes start with: ``pe``, ``elf``, ``macho`` or ``""``.

    PE: ``MZ`` with a ``PE\\0\\0`` signature at ``e_lfanew``. Fat Mach-O shares its magic
    with a Java class file; a fat header's architecture count is small (a class file's
    version word is 45 or more), which is how ``file(1)`` tells them apart."""
    if len(head) < 4:
        return ""
    if head[:4] == b"\x7fELF":
        return "elf"
    if head[:4] in _MACHO_THIN:
        return "macho"
    if head[:4] in _MACHO_FAT and len(head) >= 8:
        return "macho" if 0 < int.from_bytes(head[4:8], "big") < 20 else ""
    if head[:2] == b"MZ" and len(head) >= 0x40:
        off = int.from_bytes(head[0x3C:0x40], "little")
        if 0x40 <= off <= len(head) - 4 and head[off:off + 4] == b"PE\x00\x00":
            return "pe"
    return ""


def text_magic_kind(text: str | None) -> str:
    """The format of a binary file a fetch decoded as utf-8 text (bytes that are not
    utf-8 read as U+FFFD, so offsets move): ELF and PE keep their ASCII markers; a thin
    Mach-O reads as four replacement characters then its CPU type word, a fat one as
    four then a small architecture count."""
    if not text:
        return ""
    if text.startswith("\x7fELF"):
        return "elf"
    head = text[:HEAD_BYTES]
    if head.startswith("MZ") and "\x00" in head[:64] and "PE\x00\x00" in head:
        return "pe"
    if head.startswith("�" * 4) and len(head) >= 8:
        tail = head[4:8]
        if tail[1:] == "\x00\x00\x01" and tail[0] in "\x07\x0c\x12":   # x86_64/arm64/ppc64
            return "macho"
        if tail[:3] == "\x00\x00\x00" and 0 < ord(tail[3]) < 20:
            return "macho"
    return ""


def ext_kind(path: str) -> str:
    """The format a file's name says it is (``""`` when the name says nothing)."""
    low = path.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if _SO_VERSIONED.search(low):
        return "elf"
    dot = low.rfind(".")
    return _EXT_KIND.get(low[dot:], "") if dot > 0 else ""


def native_kind(path: str, magic: str = "") -> str:
    """A compiled program's format, by name first (``.node`` reads better than ELF),
    then by its bytes."""
    return ext_kind(path) or magic


# --- where compiled files are normal ------------------------------------------------
_EXEMPT_DIRS = frozenset({
    "node_modules", "vendor", "vendored", "third_party", "third-party", "thirdparty",
    "external", "externals", "extern", "prebuilds", "prebuilt", "prebuilts",
    "fixtures", "fixture", "testdata", "test_data", "test-data", "__fixtures__",
    "tests", "test", "spec", "__tests__", "testing", "docs", "doc", "examples",
    "example", "samples", "sample", "benchmarks", "bench",
    ".git", ".venv", "venv", "site-packages", "dist-packages",
})
_OS = r"(?:darwin|macos|osx|mac|linux|linuxmusl|musl|win32|win64|windows|win|freebsd|" \
      r"openbsd|netbsd|sunos|android|aix)"
_ARCH = r"(?:x64|x86|x86_64|amd64|arm|arm64|armv7|armv7l|armv6|aarch64|ia32|i386|i686|" \
        r"ppc64|ppc64le|s390x|riscv64|loong64|mips64el|universal|universal2|32|64)"
_PLATFORM_SEG = re.compile(
    rf"^(?:{_OS}|{_ARCH}|(?:.*[-_.])?{_OS}[-_.]{_ARCH}(?:[-_.].*)?|"
    rf"(?:.*[-_.])?{_ARCH}[-_.]{_OS}(?:[-_.].*)?)$", re.I)
_PLATFORM_PKG = re.compile(rf"[-_./]{_OS}[-_.]{_ARCH}(?:[-_.]\w+)*$", re.I)
_WINDOWS_PROJECT = (".sln", ".csproj", ".vcxproj", ".vbproj", ".fsproj", ".nuspec")


def _norm(path: str) -> str:
    p = path.replace("\\", "/")
    return p[2:] if p.startswith("./") else p


def is_exempt_path(path: str) -> bool:
    """A folder where shipped compiled files are normal (outside a skill or plugin)."""
    parts = [s.lower() for s in _norm(path).split("/")[:-1]]
    if any(s in _EXEMPT_DIRS for s in parts):
        return True
    if any(_PLATFORM_SEG.match(s) for s in parts):
        return True
    joined = "/".join(parts)
    return "build/release" in joined or "build/debug" in joined


def is_platform_package(name: str, manifest: Mapping | None = None) -> bool:
    """An npm / PyPI package that exists to carry one platform's compiled build
    (``@esbuild/darwin-arm64``, ``@rollup/rollup-linux-x64-gnu``, an npm manifest that
    declares ``os`` or ``cpu``)."""
    if name and _PLATFORM_PKG.search(name):
        return True
    if isinstance(manifest, Mapping) and (manifest.get("os") or manifest.get("cpu")):
        return True
    return False


# --- scope: skills and plugins ----------------------------------------------------
_PLUGIN_MANIFEST = re.compile(r"(?:^|/)\.(?:claude|codex)-plugin/plugin\.json$", re.I)


def scope_roots(paths: Iterable[str]) -> list[str]:
    """The skill and plugin folders in a tree: the folder of every real ``SKILL.md``
    (not a template / example / test skeleton: a scanner's fixtures are not a skill
    anyone installs) and the root of every plugin (the folder holding
    ``.claude-plugin/plugin.json``). ``""`` is the repo root. A single-skill scan names
    its own folder (``skill_native``), skeleton or not."""
    from src.scanner.skill_collection import real_skill_mds, skill_dir

    paths = [_norm(p) for p in paths]
    mds = [p for p in paths if p.rsplit("/", 1)[-1].lower() == "skill.md"]
    roots = {skill_dir(p) for p in real_skill_mds(mds)}
    for p in paths:
        if _PLUGIN_MANIFEST.search(p):
            d = posixpath.dirname(posixpath.dirname(p))
            roots.add(d)
    return sorted(roots)


def _root_of(path: str, roots: list[str]) -> str | None:
    """The deepest scope root ``path`` sits under (None outside every one)."""
    best: str | None = None
    for r in roots:
        if r == "" or path.startswith(r + "/"):
            if best is None or len(r) > len(best):
                best = r
    return best


# A path-like token in a skill's text: an optional ``${VAR}`` / ``$VAR`` / ``~`` prefix,
# then path characters. One pass per text file.
_TOKEN = re.compile(r"(?:\$\{\w+\}|\$\w+|~)?[\w@+.\-/\\]+")


def _named_binaries(texts: Mapping[str, str], roots: list[str],
                    binaries: Iterable[str]) -> dict[str, str]:
    """``{binary path: text path}`` for every compiled program a text file in a skill or
    plugin names, wherever the program sits in the tree. A token with a folder in it is
    resolved against the naming file's folder, the skill's folder and the repo root
    (``../../vendor/h.exe``, ``${CLAUDE_PLUGIN_ROOT}/bin/h.exe``), so ``bin/h.exe`` does
    not name ``vendor/h.exe``. A bare file name (``h.exe``) names a program of that name
    inside the same skill or plugin. A bare word with no extension (``updater``) is
    ordinary prose and names nothing."""
    by_path = {b.lower(): b for b in binaries}
    by_base: dict[str, list[str]] = {}
    for b in by_path.values():
        by_base.setdefault(posixpath.basename(b).lower(), []).append(b)
    out: dict[str, str] = {}
    for tp in sorted(texts):
        if tp.lower() in by_path:
            continue
        root = _root_of(tp, roots)
        if root is None:
            continue
        here = posixpath.dirname(tp)
        for m in _TOKEN.finditer(texts[tp] or ""):
            tok = m.group(0).replace("\\", "/").rstrip(".")
            base = tok.rsplit("/", 1)[-1].lower()
            if base not in by_base:
                continue
            hits: list[str] = []
            if tok.startswith(("$", "~")):
                rel = tok.split("/", 1)[1] if "/" in tok else ""
                # ``${CLAUDE_PLUGIN_ROOT}`` is the plugin root; ``${__dirname}`` /
                # ``$SCRIPT_DIR`` the naming file's own folder.
                cands = ([posixpath.join(root, rel), posixpath.join(here, rel), rel]
                         if rel else [])
            elif "/" in tok:
                cands = [posixpath.join(here, tok), posixpath.join(root, tok), tok]
            elif "." in base:
                hits = [b for b in by_base[base] if not root or b.startswith(root + "/")]
                cands = []
            else:
                cands = []
            for c in cands:
                n = posixpath.normpath(c).lower()
                if not n.startswith("../") and n in by_path:
                    hits.append(by_path[n])
            for h in hits:
                out.setdefault(h, tp)
    return out


# --- findings ---------------------------------------------------------------------
_WHY = {
    "named": ("{where} ships a compiled program that its own files name ({what})",
              "A compiled program cannot be read, and this {low}'s own instructions, "
              "scripts or hooks name it, so the agent is set up to run code nobody "
              "checked. Do not install it unless you trust the author and where this file "
              "comes from."),
    "scoped": ("{where} ships a compiled program ({what})",
               "A {low} has no reason to carry a compiled program, and the scan cannot "
               "read one. Check where the file comes from before you install it, or "
               "remove it and ship the source."),
    "windows": ("Windows program committed in a project that is not a Windows "
                "project ({what})",
                "The scan does not read compiled programs, so this file was not checked. "
                "Remove it, or confirm it is a build of source in this project."),
    "other": ("Compiled program or library shipped ({what})",
              "The scan does not read compiled code, so this file was not checked."),
    "used": ("Compiled program or library that the package's own code uses ({what})",
             "The scan does not read compiled code. The package's own code names this "
             "file, so it is part of what the package does; confirm it is built from "
             "source you trust."),
}
_SEVERITY = {"named": "critical", "scoped": "high", "windows": "medium", "other": "low",
             "used": "low"}
_PAYLOAD = frozenset({"named", "scoped"})


def _finding(grade: str, paths: list[str], kinds: dict[str, str],
             note: str = "", where: str = "Skill"):
    from src.scanner.scan import Finding

    paths = sorted(paths)
    d = posixpath.dirname(paths[0])
    if len(paths) == 1:
        what = f"{posixpath.basename(paths[0])}, {_WHAT[kinds[paths[0]]]}"
    else:
        what = f"{len(paths)} files in {d or '.'}/"
    names = ", ".join(posixpath.basename(p) for p in paths[:_MAX_EXAMPLES])
    more = len(paths) - _MAX_EXAMPLES
    title, remediation = _WHY[grade]
    snippet = names + (f" and {more} more" if more > 0 else "") + " (not read)"
    if note:
        snippet += f"; named in {note}"
    return Finding(
        category=CATEGORY,
        name=title.format(what=what, where=where),
        severity=_SEVERITY[grade],
        file_path=paths[0],
        line_number=0,
        snippet=snippet,
        remediation=remediation.format(low=where.lower()),
        payload=grade in _PAYLOAD,
    )


def classify(paths: Iterable[str], *, texts: Mapping[str, str] | None = None,
             magic: Mapping[str, str] | None = None, graded: bool = True,
             roots: list[str] | None = None) -> tuple[list, dict]:
    """Findings + coverage gap for the compiled programs among ``paths``.

    ``texts``: files read as text (for names, and for a binary fetched as text);
    ``magic``: format by first bytes, where they were in hand; ``graded``: False when
    only skill / plugin scope counts (a wheel, a platform package, a single-skill scan);
    ``roots``: skill and plugin folders (default: found in ``paths``).

    A program a skill or plugin names is critical wherever it sits. One inside a skill
    or plugin folder is high, except that a skill or plugin at the repo root keeps the
    usual exempt folders (tests, vendor, ...). Anything else is graded as a repo file."""
    texts = {_norm(p): t for p, t in (texts or {}).items()}
    magic = {_norm(p): k for p, k in (magic or {}).items()}
    all_paths = list(dict.fromkeys([_norm(p) for p in paths]))
    for p, t in texts.items():
        if p not in magic:
            k = text_magic_kind(t)
            if k:
                magic[p] = k
                if p not in all_paths:
                    all_paths.append(p)
    for p in magic:
        if p not in all_paths:
            all_paths.append(p)
    kinds = {p: native_kind(p, magic.get(p, "")) for p in all_paths}
    kinds = {p: k for p, k in kinds.items() if k}
    if not kinds:
        return [], {}
    roots = scope_roots(all_paths) if roots is None else roots
    windows_project = any(p.lower().endswith(_WINDOWS_PROJECT) for p in all_paths)
    named = _named_binaries(texts, roots, kinds)
    # Outside a skill or plugin: a program the repo's or package's own code names
    # (nodemon runs its windows-kill.exe) is part of what it does.
    used = _named_binaries(texts, [""], kinds)
    skill_dirs = {posixpath.dirname(p) for p in all_paths
                  if posixpath.basename(p).lower() == "skill.md"}

    def where(root: str | None) -> str:
        return "Skill" if root in skill_dirs else "Plugin"

    out: list = []
    grouped: dict[tuple[str, str], list[str]] = {}
    reported = 0      # in a skill or plugin
    other = 0         # in any other repo or package
    for p in sorted(kinds):
        if p in named:
            out.append(_finding("named", [p], kinds, note=named[p],
                                where=where(_root_of(named[p], roots))))
            reported += 1
            continue
        exempt = is_exempt_path(p)
        root = _root_of(p, roots)
        if root is not None and not (root == "" and exempt):
            grouped.setdefault(("scoped:" + where(root), posixpath.dirname(p)),
                               []).append(p)
            reported += 1
            continue
        if root == "":
            # A skill or plugin at the repo root installs the whole repo: an unnamed
            # program in an exempt folder (tests, vendor, ...) is low, never silent.
            grouped.setdefault(("other", posixpath.dirname(p)), []).append(p)
            reported += 1
            continue
        if not graded or exempt:
            continue
        if p in used:
            # Low, and no gap: the package uses it on purpose.
            grouped.setdefault(("used", posixpath.dirname(p)), []).append(p)
            continue
        grade = "windows" if kinds[p] in ("pe", "msi") and not windows_project else "other"
        grouped.setdefault((grade, posixpath.dirname(p)), []).append(p)
        other += 1
    for (grade, _d), ps in sorted(grouped.items(), key=lambda kv: (kv[0][1], kv[0][0])):
        grade, _, label = grade.partition(":")
        out.append(_finding(grade, ps, kinds, where=label or "Skill"))
    gaps = {k: v for k, v in ((GAP_KEY, reported), (OTHER_GAP_KEY, other)) if v}
    return out, gaps


def repo_native(paths: list[str], texts: Mapping[str, str] | None = None,
                magic: Mapping[str, str] | None = None) -> tuple[list, dict]:
    """A GitHub repo's tracked files (or a local tree)."""
    return classify(paths, texts=texts, magic=magic)


def skill_native(paths: list[str], skill_dir: str,
                 texts: Mapping[str, str] | None = None) -> tuple[list, dict]:
    """One skill: the compiled programs in its folder, and any program elsewhere in the
    repo that the skill's own files name."""
    return classify(paths, texts=texts, roots=[skill_dir.rstrip("/")], graded=False)


def artifact_native(fetched) -> tuple[list, dict]:
    """A package archive: an npm tarball or a PyPI sdist is graded; a wheel or a
    platform package only inside a skill or plugin it ships; a container image or
    another registry not at all (compiled files are what those are made of)."""
    eco = (getattr(fetched, "ecosystem", "") or "").lower()
    kind = (getattr(fetched, "kind", "") or "").lower()
    if eco not in ("npm", "pypi", "python"):
        return [], {}
    files = getattr(fetched, "files", None) or {}
    paths = list(files)
    skipped = getattr(fetched, "skipped", None)
    for ex in (getattr(skipped, "examples", None) or []):
        p = str(ex.get("path") or "") if isinstance(ex, dict) else ""
        if p and p not in files:
            paths.append(p)
    magic = {p: af.native_header for p, af in files.items()
             if getattr(af, "native_header", "")}
    # Members too large to keep, or over the budget: their first bytes were read.
    for p, k in (getattr(skipped, "native", None) or {}).items():
        if p not in files:
            magic[p] = k
            paths.append(p)
    texts = {p: af.text for p, af in files.items() if getattr(af, "text", None)}
    graded = (kind == "sdist") if eco != "npm" else True
    if graded and is_platform_package(getattr(fetched, "name", "") or "",
                                      getattr(fetched, "packaged_manifest", None)):
        graded = False
    return classify(paths, texts=texts, magic=magic, graded=graded)
