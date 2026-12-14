"""The directory edition of the Claude Code plugin (scripts/plugin/build_directory_edition.py).

Anthropic's plugin directory reads plugins/agentavow-trust from the `directory` branch
and, for an unverified org, refuses hooks, scripts, files it cannot read, credential use
and any server the text adds that the plugin does not declare. These tests build the
edition into a temp folder and check it the way the directory would.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "plugin" / "build_directory_edition.py"
MAIN_PLUGIN = ROOT / "plugins" / "agentavow-trust"
DECLARED_MCP = "https://agentavow.com/mcp?via=directory"
FULL_VERSION_URL = "https://agentavow.com/claude-code"

# Install routes other than this plugin, and other apps' installs.
BANNED_INSTALL = [
    r"/plugin\s+(marketplace|install)", r"claude\s+plugin", r"claude\s+mcp",
    r"\bnpx\b", r"\buvx\b", r"\bbunx\b", r"\bpipx\b", r"pip3?\s+install", r"\buv\s+add\b",
    r"npm\s+(install|i)\b", r"pnpm\s+(add|install)", r"yarn\s+add", r"brew\s+install",
    r"\bcodex\b", r"\bgemini\b", r"\bgrok\b", r"marketplace\s+add",
]
# Anything that would have Claude fetch or use a credential from the machine.
BANNED_CREDENTIAL = [
    r"GITHUB_TOKEN", r"GH_TOKEN", r"\bgh\s+auth\b", r"\btokens?\b", r"keychain",
    r"~/", r"\.config\b", r"\.netrc", r"\.npmrc", r"\.pypirc", r"\bssh\b",
    r"environment variable", r"\benv\s+var", r"\$(?!ARGUMENTS\b)[A-Z_]{3,}", r"api[\s_-]?key",
    r"Authorization", r"bearer", r"\.env\b", r"\bsecrets?\b", r"AGENTAVOW_",
    r"sign\s+in\s+(with|using)", r"log\s*in\s+with", r"credential", r"planted",
    # Plain words the directory reads as credential handling, even in a skip list.
    r"\bkeys?\b", r"\bpasswords?\b", r"\bsign[\s-]?ins?\b", r"\blog[\s-]?ins?\b",
    r"\bauth(entic\w*|oriz\w*)?\b", r"\bcredentials?\b", r"\bprivate[\s_-]?keys?\b",
]
CLOSING = ("This directory edition checks a server, package or repo when you ask, or when "
           "you ask Claude to add one. Automatic checks before every install need the full "
           "version from")


def _build(out: Path, *extra: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(SCRIPT), "--out", str(out), *extra],
                          cwd=ROOT, capture_output=True, text=True, check=False)


@pytest.fixture(scope="module")
def edition(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("directory") / "agentavow-trust"
    res = _build(out)
    assert res.returncode == 0, res.stderr
    return out


def _files(edition: Path) -> dict[str, str]:
    return {p.relative_to(edition).as_posix(): p.read_text(encoding="utf-8")
            for p in edition.rglob("*") if p.is_file()}


def test_only_markdown_and_json(edition):
    files = _files(edition)
    assert set(files) == {
        ".claude-plugin/plugin.json", ".mcp.json", "README.md", "LICENSE.md",
        "commands/scan.md", "skills/scan-before-connect/SKILL.md",
    }
    for rel in files:
        assert rel.endswith((".md", ".json")), rel


def test_no_hooks_scripts_icon_or_codex(edition):
    for name in ("hooks", "scripts", ".codex-plugin", ".codexignore", "icon.png", "LICENSE",
                 "SECURITY.md", "bin"):
        assert not (edition / name).exists(), name
    assert not list(edition.rglob("__pycache__"))
    plugin = json.loads((edition / ".claude-plugin" / "plugin.json").read_text())
    assert "icon" not in plugin and "hooks" not in plugin


@pytest.mark.parametrize("pattern", BANNED_INSTALL + BANNED_CREDENTIAL)
def test_no_banned_text(edition, pattern):
    for rel, text in _files(edition).items():
        if rel == "LICENSE.md":
            continue  # the MIT text, copied as it is
        m = re.search(pattern, text, flags=re.IGNORECASE)
        assert m is None, f"{rel}: {m.group(0)!r} matches {pattern!r}"


# Text about what a URL may carry, unreachable private targets or sandbox canaries reads
# to the directory as credential handling, so the command and skill leave it out.
BANNED_TARGET_TEXT = [
    r"canary", r"query\s+string", r"\?", r"(?<!name)@", r"private\s+repo",
    r"private[\s-]network",
]


@pytest.mark.parametrize("pattern", BANNED_TARGET_TEXT)
def test_no_url_private_target_or_sandbox_detail(edition, pattern):
    for rel in ("commands/scan.md", "skills/scan-before-connect/SKILL.md"):
        text = (edition / rel).read_text()
        m = re.search(pattern, text, flags=re.IGNORECASE)
        assert m is None, f"{rel}: {m.group(0)!r} matches {pattern!r}"


def test_only_the_declared_mcp_server(edition):
    mcp = json.loads((edition / ".mcp.json").read_text())
    assert mcp == {"mcpServers": {"agentavow": {"type": "http", "url": DECLARED_MCP}}}
    plugin = json.loads((edition / ".claude-plugin" / "plugin.json").read_text())
    assert plugin["mcpServers"] == "./.mcp.json"
    for rel, text in _files(edition).items():
        for url in re.findall(r"https?://[^\s\"'`)<>]+", text):
            if "mcp" in url.lower():
                assert url == DECLARED_MCP, f"{rel}: {url}"


def test_version_suffix_and_main_untouched(edition):
    main = json.loads((MAIN_PLUGIN / ".claude-plugin" / "plugin.json").read_text())
    ed = json.loads((edition / ".claude-plugin" / "plugin.json").read_text())
    assert not main["version"].endswith("-directory")
    assert ed["version"] == main["version"] + "-directory"
    assert ed["name"] == main["name"] == "agentavow-trust"
    # main keeps its own connector tag
    main_mcp = json.loads((MAIN_PLUGIN / ".mcp.json").read_text())
    assert main_mcp["mcpServers"]["agentavow"]["url"].endswith("?via=plugin")


def test_license_renamed(edition):
    assert (edition / "LICENSE.md").read_bytes() == (MAIN_PLUGIN / "LICENSE").read_bytes()


def test_user_messaging_points_to_the_full_version(edition):
    plugin = json.loads((edition / ".claude-plugin" / "plugin.json").read_text())
    desc = plugin["description"]
    assert "agentavow.com/claude-code" in desc
    assert not re.search(r"hook|automatically checks|before Claude uses", desc, re.I)
    scan = (edition / "commands" / "scan.md").read_text().strip()
    assert scan.splitlines()[-1].rstrip('"').endswith(FULL_VERSION_URL)
    skill = (edition / "skills" / "scan-before-connect" / "SKILL.md").read_text()
    assert FULL_VERSION_URL in skill and "first time you report a result in a session" in skill
    for rel in ("commands/scan.md", "skills/scan-before-connect/SKILL.md", "README.md"):
        flat = re.sub(r"\s+", " ", (edition / rel).read_text())
        assert CLOSING in flat, rel
    assert CLOSING.replace("version from", "version from agentavow.com") in desc
    for rel, text in _files(edition).items():
        assert "—" not in text, f"{rel}: em dash"
        for url in re.findall(r"https?://agentavow\.com/[^\s\"'`)<>]*", text):
            url = url.rstrip(".,;:")
            assert url in (FULL_VERSION_URL, DECLARED_MCP) or "/legal/" in url, f"{rel}: {url}"


def test_house_wording(edition):
    for rel in ("commands/scan.md", "skills/scan-before-connect/SKILL.md", "README.md"):
        text = (edition / rel).read_text()
        flat = re.sub(r"\s+", " ", text.replace("**", ""))
        for phrase in ("Safe to connect", "Review before you connect", "Do not connect",
                       "trust score", "adoption score"):
            assert phrase in flat, f"{rel}: {phrase}"
    for text in _files(edition).values():
        assert "letter grade" not in text.lower()


def test_skill_and_command_frontmatter_kept(edition):
    for rel, main_rel in (("commands/scan.md", "commands/scan.md"),
                          ("skills/scan-before-connect/SKILL.md",
                           "skills/scan-before-connect/SKILL.md")):
        def front(text: str) -> str:
            return text.split("---", 2)[1]
        assert front((edition / rel).read_text()) == front((MAIN_PLUGIN / main_rel).read_text())


def test_build_from_a_git_ref(tmp_path):
    res = _build(tmp_path / "e", "--source-ref", "HEAD")
    assert res.returncode == 0, res.stderr
    assert (tmp_path / "e" / ".claude-plugin" / "plugin.json").is_file()


def test_replace_refuses_a_folder_that_is_not_a_plugin(tmp_path):
    out = tmp_path / "notes"
    out.mkdir()
    (out / "keep.txt").write_text("x")
    res = _build(out, "--replace")
    assert res.returncode == 1 and (out / "keep.txt").exists()
    assert _build(out).returncode == 1


def test_replace_regenerates_a_plugin_folder(tmp_path, edition):
    out = tmp_path / "agentavow-trust"
    assert _build(out).returncode == 0
    (out / "hooks").mkdir()
    (out / "hooks" / "hooks.json").write_text("{}")
    res = _build(out, "--replace")
    assert res.returncode == 0, res.stderr
    assert not (out / "hooks").exists()


def test_refuses_to_build_from_an_edition(tmp_path, edition):
    res = _build(tmp_path / "again", "--source", str(edition))
    assert res.returncode == 1
    assert "already a directory edition" in res.stderr


def test_drift_in_mains_text_stops_the_build(tmp_path):
    src = tmp_path / "src"
    for rel in (".claude-plugin/plugin.json", "LICENSE", "commands/scan.md",
                "skills/scan-before-connect/SKILL.md"):
        (src / rel).parent.mkdir(parents=True, exist_ok=True)
        (src / rel).write_bytes((MAIN_PLUGIN / rel).read_bytes())
    with (src / "commands" / "scan.md").open("a") as fh:
        fh.write("\nA new rule.\n")
    res = _build(tmp_path / "out", "--source", str(src))
    assert res.returncode == 1
    assert "commands/scan.md changed" in res.stderr
