#!/usr/bin/env python3
"""Build the directory edition of the AgentAvow Claude Code plugin.

Anthropic's plugin directory reads ``plugins/agentavow-trust`` from our ``directory``
branch. Until the org is Verified it accepts only plain Markdown and JSON, so that
branch carries a smaller edition: the manifest, the connector (``.mcp.json``), the
/scan command, a short README and the license. No skills, no hooks, no scripts, no
icon, nothing for Codex.

The edition is generated from main's plugin plus the files in
``plugins/agentavow-trust-directory-overrides/``:

- ``edition/`` holds the edition's own text (README, ``.mcp.json`` tagged
  ``?via=directory`` and the command). It is copied as it is.
- ``manifest.json`` says what changes in main's ``plugin.json`` (the description,
  no icon, the version suffix) and records the sha256 of main's command the edition
  text was written from. When main's copy changes, the build stops until
  someone updates the edition text and the hash.
- main's ``LICENSE.md`` is copied as it is (main's file was ``LICENSE`` before
  plugin 0.1.73).

Main, our own marketplace and the Codex mirror never see the edition.

Usage:
    python3 scripts/plugin/build_directory_edition.py --out /tmp/edition
    # Refresh the directory branch (in a worktree of it, after merging main):
    python3 scripts/plugin/build_directory_edition.py \
        --source-ref origin/main --out plugins/agentavow-trust --replace
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PLUGIN_REL = "plugins/agentavow-trust"
OVERRIDES = ROOT / "plugins" / "agentavow-trust-directory-overrides"
EDITION = OVERRIDES / "edition"

# The directory takes these from an unverified org; everything else is refused.
ALLOWED_SUFFIXES = (".md", ".json")
FORBIDDEN_TOP = ("hooks", "scripts", "skills", ".codex-plugin", "bin")
# The whole edition: the connector and /scan, nothing else.
EDITION_FILES = (".claude-plugin/plugin.json", ".mcp.json", "README.md", "LICENSE.md",
                 "commands/scan.md")


class BuildError(Exception):
    pass


def _reader(source: Path | None, ref: str | None):
    """Return read(rel) -> bytes for a file of main's plugin."""
    if ref:
        def read(rel: str) -> bytes:
            res = subprocess.run(["git", "show", f"{ref}:{PLUGIN_REL}/{rel}"], cwd=ROOT,
                                 capture_output=True, check=False)
            if res.returncode != 0:
                raise BuildError(f"cannot read {PLUGIN_REL}/{rel} at {ref}: "
                                 f"{res.stderr.decode(errors='replace').strip()}")
            return res.stdout
        return read
    base = source or ROOT / PLUGIN_REL

    def read(rel: str) -> bytes:
        try:
            return (base / rel).read_bytes()
        except OSError as exc:
            raise BuildError(f"cannot read {base / rel}: {exc}") from exc
    return read


def _read_license(read) -> bytes:
    """Main's LICENSE.md, or LICENSE when building from a ref before plugin 0.1.73."""
    try:
        return read("LICENSE.md")
    except BuildError:
        return read("LICENSE")


def build_files(read) -> dict[str, bytes]:
    """The edition as {relative path: bytes}. Raises BuildError on any problem."""
    manifest = json.loads((OVERRIDES / "manifest.json").read_text(encoding="utf-8"))
    suffix = manifest["version_suffix"]

    plugin = json.loads(read(".claude-plugin/plugin.json"))
    version = plugin.get("version")
    if not isinstance(version, str) or not version:
        raise BuildError("main's plugin.json has no version")
    if version.endswith(suffix):
        raise BuildError(f"source is already a directory edition ({version}); "
                         "build from main's plugin")

    for rel, want in manifest["derived_from"].items():
        got = hashlib.sha256(read(rel)).hexdigest()
        if got != want:
            raise BuildError(
                f"main's {rel} changed since the directory edition's copy was written. "
                f"Carry the change into {EDITION.relative_to(ROOT)}/{rel} if it belongs "
                f"there, then set derived_from[{rel!r}] in manifest.json to {got}.")

    for key in manifest["plugin_json"]["drop"]:
        plugin.pop(key, None)
    plugin.update(manifest["plugin_json"]["set"])
    plugin["version"] = version + suffix

    files: dict[str, bytes] = {
        ".claude-plugin/plugin.json":
            (json.dumps(plugin, indent=2, ensure_ascii=False) + "\n").encode("utf-8"),
        "LICENSE.md": _read_license(read),
    }
    for path in sorted(EDITION.rglob("*")):
        if path.is_file():
            files[path.relative_to(EDITION).as_posix()] = path.read_bytes()

    problems = check_files(files)
    if problems:
        raise BuildError("the edition would be refused:\n  " + "\n  ".join(problems))
    return files


def check_files(files: dict[str, bytes]) -> list[str]:
    """Structural checks the directory applies to an unverified org's plugin."""
    problems = []
    for rel, data in files.items():
        parts = rel.split("/")
        if parts[0] in FORBIDDEN_TOP:
            problems.append(f"{rel}: {parts[0]}/ is not allowed")
        if not rel.endswith(ALLOWED_SUFFIXES):
            problems.append(f"{rel}: only {', '.join(ALLOWED_SUFFIXES)} files are allowed")
        if "__pycache__" in parts:
            problems.append(f"{rel}: cache files are not allowed")
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            problems.append(f"{rel}: not UTF-8 text")
            continue
        if rel.endswith(".json"):
            try:
                json.loads(text)
            except ValueError as exc:
                problems.append(f"{rel}: invalid JSON ({exc})")
    for need in EDITION_FILES:
        if need not in files:
            problems.append(f"{need}: missing")
    for extra in sorted(set(files) - set(EDITION_FILES)):
        problems.append(f"{extra}: not part of the edition")
    return problems


def write(files: dict[str, bytes], out: Path, replace: bool) -> None:
    out = out.resolve()
    if out in (ROOT, OVERRIDES.resolve()) or out in ROOT.parents or ROOT == out.parent:
        raise BuildError(f"refusing to write into {out}")
    if out.exists() and any(out.iterdir()):
        if not replace:
            raise BuildError(f"{out} is not empty (pass --replace to regenerate it)")
        if not (out / ".claude-plugin" / "plugin.json").is_file():
            raise BuildError(f"{out} does not look like a plugin folder; not removing it")
        shutil.rmtree(out)
    for rel, data in files.items():
        dest = out / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--out", required=True, type=Path, help="folder to write the edition to")
    ap.add_argument("--source", type=Path, help="main's plugin folder (default: the repo's)")
    ap.add_argument("--source-ref", help="read main's plugin from this git ref instead")
    ap.add_argument("--replace", action="store_true",
                    help="delete an existing plugin folder at --out first")
    args = ap.parse_args(argv)
    try:
        files = build_files(_reader(args.source, args.source_ref))
        write(files, args.out, args.replace)
    except BuildError as exc:
        print(f"build_directory_edition: {exc}", file=sys.stderr)
        return 1
    version = json.loads(files[".claude-plugin/plugin.json"])["version"]
    print(f"directory edition {version}: {len(files)} files in {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
