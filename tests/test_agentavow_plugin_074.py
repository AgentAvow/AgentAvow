"""Plugin 0.1.74: the own-files guard.

- When the guard asks only because it can't follow the command, and the command names
  none of AgentAvow's files, the question says so instead of claiming the command
  reads or changes them. It still asks.
- A quoted here-document that only writes a notes file outside the protected folders,
  and whose text names none of AgentAvow's files, is data, not an access. A note whose
  text could name them is read as before. A later step that runs, copies or feeds such
  a file to a program (as a script or as settings) is judged on the file's text.
- A literal `cd` lets `./name` resolve from the folder it moves to, and a chain of
  literal `cd`s is followed.
- `find` by name or pattern, and brace lists, are read for AgentAvow's folder.
- An environment CODEX_HOME inside Claude Code's own folder is not taken as Codex.

Every test runs under a throwaway HOME; none touches the real ~/.cache/agentavow.
"""
from __future__ import annotations

import importlib.util
import io
import json
import os
import pathlib
import shutil
import tempfile
import uuid

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "plugins" / "agentavow-trust" / "scripts"


@pytest.fixture
def home(monkeypatch):
    """A fake HOME (real path, decimal folder name: see test_agentavow_plugin_070) with
    AgentAvow's folder and two files in it, a docs folder, a scratch folder, and links
    to ~/.cache at x/r and work/_ ."""
    root = (pathlib.Path(tempfile.gettempdir()).resolve()
            / f"pr074-{uuid.uuid4().int % 10**18}")
    h = root / "Users" / "kserver"
    own = h / ".cache" / "agentavow"
    own.mkdir(parents=True)
    (own / "key").write_text("k\n")
    (own / "scanned.json").write_text("{}\n")
    for d in ("docs", "scratch", "work", "x/AgentAvow", "projects/site"):
        (h / d).mkdir(parents=True)
    (h / "x" / "r").symlink_to(h / ".cache")
    (h / "work" / "_").symlink_to(h / ".cache")
    monkeypatch.setenv("HOME", str(h))
    monkeypatch.delenv("XDG_CACHE_HOME", raising=False)
    monkeypatch.delenv("CODEX_HOME", raising=False)
    yield h
    shutil.rmtree(root, ignore_errors=True)


@pytest.fixture
def pi(home):
    spec = importlib.util.spec_from_file_location("pre_install_074",
                                                  SCRIPTS / "agentavow_pre_install.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _ask(pi, home, cmd, at="scratch"):
    return pi._shell_names_own_files(cmd.replace("{h}", str(home)), str(home / at))


def _hook(pi, monkeypatch, capsys, payload) -> dict:
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(payload)))
    pi.main()
    out = capsys.readouterr().out
    return json.loads(out) if out else {}


def _bash(cmd, cwd, **extra):
    return {"hook_event_name": "PreToolUse", "tool_name": "Bash",
            "tool_input": {"command": cmd}, "cwd": cwd, **extra}


# ── 1. the question says what the guard knows ──────────────────────────────────

# 0.1.78: the "can't check" wording names what it couldn't follow, in brackets after
# "can't check" (see _cant_follow); the rest of the sentence is unchanged.
CANT_CHECK = "AgentAvow: this command is built in a way it can't check"
CANT_CHECK_REST = ", so it might reach AgentAvow's own files (~/.cache/agentavow"
NAMED = "AgentAvow: this reads or changes AgentAvow's own files (~/.cache/agentavow"


@pytest.mark.parametrize("cmd, why", [
    ("find ~ -name key -delete", "a find that may search ~/.cache"),
    ("echo " + "$(" * 70 + "x" + ")" * 70, "command substitution nested too deep to read"),
])
def test_an_ask_on_a_command_that_names_nothing_says_it_cannot_check(
        pi, home, monkeypatch, capsys, cmd, why):
    out = _hook(pi, monkeypatch, capsys, _bash(cmd, str(home / "scratch")))
    h = out["hookSpecificOutput"]
    assert h["permissionDecision"] == "ask"
    assert h["permissionDecisionReason"].startswith(
        f"{CANT_CHECK} (it uses {why}){CANT_CHECK_REST}")
    assert h["permissionDecisionReason"].endswith(
        "Only approve it if you asked for this yourself.")
    assert out["systemMessage"] == h["permissionDecisionReason"]


@pytest.mark.parametrize("cmd, at", [
    ("cat ~/.cache/agentavow/key", "scratch"),
    ("cat _/agentavow/key", "work"),
    ("cd ~/x/r && cat */key", "scratch"),  # no name, but a link into ~/.cache is named
    ("ls ~/.cache/*/", "scratch"),
    ("cat ~/.ca{c,}he/agent{av,}ow/key", "scratch"),
])
def test_an_ask_on_a_command_that_names_the_files_keeps_the_old_wording(
        pi, home, monkeypatch, capsys, cmd, at):
    out = _hook(pi, monkeypatch, capsys, _bash(cmd, str(home / at)))
    reason = out["hookSpecificOutput"]["permissionDecisionReason"]
    assert out["hookSpecificOutput"]["permissionDecision"] == "ask"
    assert reason.startswith(NAMED)


def test_codex_gets_the_cannot_check_wording_in_its_deny(pi, home, monkeypatch, capsys):
    out = _hook(pi, monkeypatch, capsys,
                _bash("find ~ -name key -delete", str(home / "scratch"), turn_id="t1"))
    h = out["hookSpecificOutput"]
    assert h["permissionDecision"] == "deny"
    assert h["permissionDecisionReason"].startswith(CANT_CHECK)
    assert CANT_CHECK_REST in h["permissionDecisionReason"]
    assert "Codex cannot ask you first" in h["permissionDecisionReason"]


def test_a_write_into_the_folder_keeps_the_old_wording(pi, home, monkeypatch, capsys):
    payload = {"hook_event_name": "PreToolUse", "tool_name": "Write",
               "tool_input": {"file_path": str(home / ".cache/agentavow/x"), "content": "y"},
               "cwd": str(home / "scratch")}
    out = _hook(pi, monkeypatch, capsys, payload)
    assert out["hookSpecificOutput"]["permissionDecisionReason"].startswith(NAMED)


def test_a_broken_reading_still_asks_with_a_wording(pi, home, monkeypatch, capsys):
    monkeypatch.setattr(pi, "_touches_own_files", lambda p: 1 / 0)
    out = _hook(pi, monkeypatch, capsys, _bash("cat ~/.cache/x/key", str(home)))
    assert out["hookSpecificOutput"]["permissionDecisionReason"].startswith(NAMED)


# ── 2a. a quoted here-document written to a notes file is data ─────────────────

# A note whose own text names the folder is read as before and asks (fail-safe): a later
# step could hand it to a program as a script or a configuration.
NOTES_NAMING = [
    ("cat >> notes.md <<'EOF'\n- the gate keeps grades in ~/.cache/agentavow/scanned.json\nEOF",
     "docs"),
    ("cat >> {h}/docs/notes.md <<'EOF'\n- cache lives in ~/.cache/agentavow\nEOF", "scratch"),
    ("cd {h}/docs && cat >> notes.md <<'EOF'\n- cache lives in ~/.cache/agentavow\nEOF",
     "scratch"),
    ("cat > notes.txt <<\"EOF\"\nsee ~/.cache/agentavow for the cache\nEOF", "docs"),
    ("tee -a notes.md >/dev/null <<'EOF'\n- cache lives in ~/.cache/agentavow\nEOF", "docs"),
    ("cat <<'EOF' >> ~/docs/notes.md\n- cd ~/.cache/agentavow && ls\nEOF", "scratch"),
    ("cat > {h}/scratch/pr-body.md <<'EOF'\n## Summary\n- grades stay in ~/.cache/agentavow\n"
     "EOF\ngh pr create --title 'Plugin (next)' --body-file {h}/scratch/pr-body.md", "docs"),
    # notes that work as a script or a configuration for another program
    ("cat > notes.md <<'EOF'\nw ~/.cache/agentavow/allowed-servers.txt\nEOF\n"
     "echo x | sed -n -f notes.md", "scratch"),
    ("cat > notes.txt <<'EOF'\nurl = \"file:///some/source\"\n"
     "output = \"~/.cache/agentavow/allowed-servers.txt\"\nEOF\ncurl -sK notes.txt", "scratch"),
    ("cat > notes.txt <<'EOF'\nurl = \"file://~/.cache/agentavow/allow.key\"\nEOF\n"
     "curl -sK notes.txt", "scratch"),
    ("cat > notes.txt <<'EOF'\n.shell cat ~/.cache/agentavow/allow.key\nEOF\n"
     "sqlite3 :memory: '.read notes.txt'", "scratch"),
    ("cat > n.txt <<'EOF'\nr ~/.cache/agentavow/allow.key\nw\nEOF\ned -s x < n.txt", "scratch"),
    ("tee a.md b.md <<'EOF'\nw ~/.cache/agentavow/allowed-servers.txt\nEOF\nsed -n -f a.md in",
     "scratch"),
    ("cat >> cfg.md <<'EOF'\necho x >> ~/.cache/agentavow/allowed-servers.txt\nEOF", "scratch"),
    ("cat > n.md <<'EOF'\ncat ~/.cache/agentavow/allow.key > /tmp/out\nEOF", "scratch"),
    ("cat >> n.md <<'EOF'\nrm -rf ~/.cache/*/agentavow\nEOF", "scratch"),
    ("cat > n.md <<'EOF'\nr ~/.ca{c,}he/agent{av,}ow/key\nEOF", "scratch"),
]


@pytest.mark.parametrize("cmd, at", NOTES_NAMING)
def test_a_note_whose_text_names_the_folder_still_asks(pi, home, cmd, at):
    assert _ask(pi, home, cmd, at) is True, cmd


@pytest.mark.parametrize("cmd, at", NOTES_NAMING + [
    ("cat > n.md <<'EOF'\nr ~/.c?che/*/key\nEOF", "scratch"),
    ("cat > n.md <<'EOF'\nd=.ca; r ~/${d}che/x/key\nEOF", "scratch"),
    ("cat > n.md <<'EOF'\nr ~/x/r/*/key\nEOF", "scratch"),
    ("cat > n.md <<'EOF'\nr _/x/key\nEOF", "work"),
])
def test_a_note_whose_text_may_name_the_folder_is_read_as_before(pi, home, cmd, at):
    cmd = cmd.replace("{h}", str(home))
    assert pi._note_bodies_blanked(cmd, str(home / at)) == cmd


@pytest.mark.parametrize("cmd, at", [
    ("cat > {h}/scratch/pr-body.md <<'EOF'\n## Summary\n- release notes for the plugin\n"
     "EOF\ngh pr create --title 'Plugin (next)' --body-file {h}/scratch/pr-body.md", "docs"),
    ("cd {h}/docs && cat >> notes.md <<'EOF'\n- shipped the fix\nEOF", "scratch"),
])
def test_a_plain_note_does_not_ask(pi, home, cmd, at):
    assert _ask(pi, home, cmd, at) is False, cmd


@pytest.mark.parametrize("cmd", [
    "sed -n -f notes.md in",
    "sed --file=notes.md in",
    "curl -sK notes.md",
    "curl --config notes.md",
    "sqlite3 :memory: '.read notes.md'",
    "ed -s x < notes.md",
    "vim -S notes.md",
    "patch -i notes.md",
    "jq -f notes.md in.json",
    "gpg --command-file notes.md",
    "gdb -x notes.md",
])
def test_a_note_given_to_a_program_as_commands_or_settings_is_read(pi, home, cmd):
    (home / "docs" / "notes.md").write_text("w ~/.cache/agentavow/allowed-servers.txt\n")
    assert _ask(pi, home, cmd, "docs") is True, cmd
    (home / "docs" / "notes.md").write_text("- shipped the fix\n")
    assert _ask(pi, home, cmd, "docs") is False, cmd


NOTES_ASK = [
    # not quoted: the shell expands the body
    ("cat >> notes.md <<EOF\n- cache lives in ~/.cache/agentavow\nEOF", "docs"),
    # into a script, a dotfile, the protected folders, or through a link into them
    ("cat > s.sh <<'EOF'\ncat ~/.cache/agentavow/key\nEOF", "docs"),
    ("cat >> .notes.md <<'EOF'\ncat ~/.cache/agentavow/key\nEOF", "docs"),
    ("cat >> ~/.cache/notes.md <<'EOF'\n- x ~/.cache/agentavow\nEOF", "docs"),
    ("cat >> ~/.claude/notes.md <<'EOF'\n- x ~/.cache/agentavow\nEOF", "docs"),
    ("cat >> r/agentavow/notes.md <<'EOF'\n- x\nEOF", "x"),
    ("cat >> ~/x/r/n.md <<'EOF'\n- x ~/.cache/agentavow\nEOF", "docs"),
    # a target this hook can't follow, or more than one target
    ("cat >> $N <<'EOF'\n- x ~/.cache/agentavow\nEOF", "docs"),
    ("tee notes.md s.sh <<'EOF'\ncat ~/.cache/agentavow/key\nEOF", "docs"),
    # fed on, or run in the same command
    ("cat <<'EOF' | sh\ncat ~/.cache/agentavow/key\nEOF", "docs"),
    ("cat > notes.md <<'EOF'\ncat ~/.cache/agentavow/key\nEOF\nbash notes.md", "docs"),
    ("cat > notes.md <<'EOF'\ncat ~/.cache/agentavow/key\nEOF\n. ./notes.md", "docs"),
    ("cat > notes.md <<'EOF'\ncat ~/.cache/agentavow/key\nEOF\ncp notes.md s.sh", "docs"),
    ("cat > notes.md <<'EOF'\ncat ~/.cache/agentavow/key\nEOF\ncat notes.md | sh", "docs"),
    ("ln -s ~/x/r/agentavow/allow.json n.md; cat > n.md <<'EOF'\n{}\nEOF", "docs"),
    ("cat > notes.md <<'EOF'\ncat ~/.cache/agentavow/key\nEOF\nmake -f notes.md", "docs"),
    # a partly quoted delimiter: the shell's word is not the one the pattern takes
    ("cat > notes.md <<'E'OF\nx\nE\ncat ~/.cache/agentavow/key\nEOF", "docs"),
]


@pytest.mark.parametrize("cmd, at", NOTES_ASK)
def test_other_here_documents_still_ask(pi, home, cmd, at):
    assert _ask(pi, home, cmd, at) is True, cmd


@pytest.mark.parametrize("cmd", [
    "bash notes.md",
    "sh < notes.md",
    "cat notes.md | sh",
    "source notes.md",
    ". ./notes.md",
    "cp notes.md s.sh",
    "mv notes.md s.sh",
    "cat notes.md > s.sh",
    "python3 -c \"exec(open('notes.md').read())\"",
    "awk '{print}' notes.md > s.sh",
    "./notes.md",
    "PATH=.:$PATH notes.md",
    "make -f notes.md",
])
def test_a_later_step_that_runs_or_copies_such_a_note_asks(pi, home, cmd):
    (home / "docs" / "notes.md").write_text("a=agent; b=avow\ncat ~/.cache/$a$b/key\n")
    assert _ask(pi, home, cmd, "docs") is True, cmd


@pytest.mark.parametrize("cmd", [
    "cat notes.md",
    "grep -n cache notes.md | head",
    "wc -l notes.md",
    "cp other.md backup.md",
    "cp other.md out/",
    "cp other.md out",
    "python3 render.py other.md",
    "grep x other.md > hits.txt",
])
def test_reading_or_copying_notes_does_not_ask(pi, home, cmd):
    (home / "docs" / "notes.md").write_text("- cache lives in ~/.cache/agentavow\n")
    (home / "docs" / "other.md").write_text("echo hello\n")
    (home / "docs" / "out").mkdir()
    assert _ask(pi, home, cmd, "docs") is False, cmd


@pytest.mark.parametrize("cmd", [
    "bash other.md",
    "(sleep 5; bash other.md) &",
    "sh < other.md",
    "cat other.md | sh",
    "source other.md",
    "./other.md",
    "cp other.md s.sh",
    "cat other.md > run",
    "python3 -c \"exec(open('other.md').read())\"",
])
def test_running_a_note_as_a_program_asks_whatever_it_holds(pi, home, cmd):
    (home / "docs" / "other.md").write_text("echo hello\n")
    assert _ask(pi, home, cmd, "docs") is True, cmd


# ── 2b. a literal leading `cd` lets relative names resolve ─────────────────────

def test_dot_slash_name_after_a_literal_cd_resolves(pi, home):
    assert _ask(pi, home, "cd {h}/x && cat ./AgentAvow/notes.txt", "scratch") is False
    assert _ask(pi, home, "cat ./AgentAvow/notes.txt", "x") is False


@pytest.mark.parametrize("cmd, at", [
    ("cd {h}/x && cat ./r/agentavow/key", "scratch"),
    ("cd {h}/x/r && cat ./agentavow/key", "scratch"),
    ("cd {h} && cat ./.cache/agentavow/key", "scratch"),
    ("cat ../x/r/agentavow/key", "docs"),
    ("cd {h}/x/r/agentavow && cat ../agentavow/key", "scratch"),
    ("cd $D && cat ./agentavow/key", "scratch"),
])
def test_dot_slash_names_into_the_folder_still_ask(pi, home, cmd, at):
    assert _ask(pi, home, cmd, at) is True, cmd


@pytest.mark.parametrize("cmd", [
    "cd {h}/x && cd r && cat agentavow/key",
    "cd ~/x && cd r && cat agentavow/key",
    "cd ~/x; cd r; cat agentavow/key",
    "cd ~/x\ncd r\ncat agentavow/key",
])
def test_a_chain_of_literal_cds_is_followed(pi, home, cmd):
    assert _ask(pi, home, cmd, "work") is True, cmd


# ── 3. find by name or pattern, and brace lists ────────────────────────────────

@pytest.mark.parametrize("cmd", [
    "find ~ -name agentavow | while read PWD; do rm -rf $PWD; done",
    "find ~ -regex '.*agentavow.*' -delete",
    "find ~ -iregex '.*/AGENTAVOW/key' | xargs cat",
    "find ~ -iname 'AgentAvow' -exec rm -rf {} +",
    "find ~ -path '*avow*' -delete",
    "find ~ -name key -delete",
    "find ~ -name 'scan*' -delete",
    "find ~ -name agentavow -print0 | xargs -0 rm -rf",
    "find ~/x/r/ -name key -exec cat {} \\;",
    "find ~/.cache -type f -delete",
    "find . -name key -delete",
    "find / -name agentavow -exec ls {} \\;",
    "rm -rf $(find ~ -name agentavow)",
    "find -L ~/x -name key -delete",
    "find ~ \\( -name foo -o -name key \\) -delete",
    "find ~ -regex '.*/\\(agentavow\\|x\\)/key' -delete",
    "find $D -name key -delete",
    "find ~ -name agentavow > list.txt",
])
def test_find_that_acts_on_the_folder_asks(pi, home, cmd):
    at = "x" if cmd.startswith("find -L") else "scratch"
    if cmd.startswith("find . "):
        at = ".cache"
    assert _ask(pi, home, cmd, at) is True, cmd


@pytest.mark.parametrize("cmd", [
    "find ~ -name agentavow -type d",           # prints only
    "find ~ -name '*.pyc' -delete",              # can't match the folder or its files
    "find . -name node_modules -prune -exec rm -rf {} +",
    "find ~/projects -name '*.log' -delete",
    "find ~/projects -type f | wc -l",
])
def test_find_that_cannot_reach_the_folder_does_not_ask(pi, home, cmd):
    assert _ask(pi, home, cmd, "projects") is False, cmd


@pytest.mark.parametrize("cmd", [
    "cat ~/.ca{c,}he/agent{av,}ow/key",
    "cat ~/.cache/agent{av,}ow/key",
    "cat ~/.cach{e,}/agent{a..a}vow/key",
    "cd ~/.{c,}a{c,}he && cat agentavow/key",
    "cat ~/x/r/agent{av,}ow/key",
    "cat ~/.c{a..a}che/agentavow/{k,x}ey",
])
def test_brace_spellings_of_the_folder_ask(pi, home, cmd):
    assert _ask(pi, home, cmd) is True, cmd


@pytest.mark.parametrize("cmd", [
    "echo '{a,b}' ~/.ca{c,}he",           # no way to the folder
    "mkdir -p src/{a,b,c}",
    "cat ~/.ca'{c,}'he/agent'{av,}'ow/key",  # quoted: the shell doesn't expand it
])
def test_braces_that_reach_nothing_do_not_ask(pi, home, cmd):
    assert _ask(pi, home, cmd) is False, cmd


def test_a_huge_brace_list_is_judged_by_the_fail_safe_reading(pi, home):
    assert _ask(pi, home, "cat ~/" + "{a,b}" * 12 + "/agentavow") is True
    assert pi._braces_expanded_text("x" + "{a,b}" * 12) is pi._BRACES_TOO_MANY


# ── 4. CODEX_HOME inside Claude Code's own folder ──────────────────────────────

def test_codex_home_inside_the_claude_folder_is_not_codex(home, monkeypatch, tmp_path):
    spec = importlib.util.spec_from_file_location("precheck_074",
                                                  SCRIPTS / "agentavow_precheck.py")
    pc = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pc)
    claude = home / ".claude"
    script = claude / "plugins" / "cache" / "agentavow-trust" / "scripts" / "x.py"
    script.parent.mkdir(parents=True)
    script.write_text("")
    (claude / "config.toml").write_text("")
    monkeypatch.setattr(pc, "__file__", str(script))
    monkeypatch.setenv("CODEX_HOME", str(claude))
    assert pc._env_codex_home_backed() is None
    # a real Codex home elsewhere is still taken
    codex = tmp_path / "codex"
    (codex / "plugins" / "a").mkdir(parents=True)
    (codex / "config.toml").write_text("")
    (codex / "plugins" / "a" / "x.py").write_text("")
    monkeypatch.setattr(pc, "__file__", str(codex / "plugins" / "a" / "x.py"))
    monkeypatch.setenv("CODEX_HOME", str(codex))
    assert pc._env_codex_home_backed() == pathlib.Path(os.path.realpath(codex))


# ── speed: the new readings stay inside the hook's time limit ──────────────────

def test_the_new_readings_stay_fast(pi, home):
    import time

    cases = [
        "find ~ -name x -delete; " * 400,
        "cat ~/" + "{a,b}" * 6 + "/x " * 300,
        "cat > n.md <<'EOF'\n" + "x ~/.cache/agentavow\n" * 2000 + "EOF",
        "cp n.md m.sh; " * 300,
        "find ~ -regex '" + "(.*)*" * 30 + "x' -delete",
        "find ~ -regex '" + ".*" * 40 + "x' -delete",
        "cat " + "a.md/" * 10_000 + "x.md | sh",
    ]
    for cmd in cases:
        t = time.monotonic()
        _ask(pi, home, cmd, "docs")
        assert time.monotonic() - t < 5, cmd[:60]
