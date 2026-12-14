"""Plugin 0.1.70: the own-files guard looks for a real way to ~/.cache/agentavow.

A command that only names AgentAvow (a note, a page, a PR body, a worktree folder, a
slash command, r/AgentAvow) no longer asks when nothing in it can lead to ~/.cache: no
spelling of that folder, no glob, no link to it within reach, no folder change the hook
cannot follow, no text the shell or a program builds and runs, and no program that can
find the home folder. Every case that reads or changes the folder still asks.

All tests run under a throwaway HOME; none touches the real ~/.cache/agentavow.
"""
from __future__ import annotations

import importlib.util
import pathlib
import shutil
import tempfile
import uuid

import pytest

SCRIPT = (pathlib.Path(__file__).resolve().parents[1] / "plugins" / "agentavow-trust"
          / "scripts" / "agentavow_pre_install.py")


@pytest.fixture
def home(monkeypatch):
    """A fake HOME: AgentAvow's folder, worktrees and notes folders named after
    AgentAvow, an iCloud-style AgentAvow folder, and three links to ~/.cache (x/r,
    work/_ and deep/sub/dir/r2).

    Not under tmp_path: with pytest-xdist that path holds the worker's name
    (`popen-gw2`), and `popen` in a command is a sign the guard rightly reads as "may
    run a program", so commands that spell out the home path would be judged as
    before (see test_a_marker_word_in_a_folder_name_falls_through). A decimal name
    holds no letters, so no such word (a hex one could spell `b64`)."""
    # The real path: on macOS /var is a link to /private/var, a folder above this HOME,
    # which the guard rightly counts as a way there.
    root = (pathlib.Path(tempfile.gettempdir()).resolve()
            / f"pr070-{uuid.uuid4().int % 10**18}")
    h = root / "Users" / "kserver"
    (h / ".cache" / "agentavow").mkdir(parents=True)
    (h / ".cache" / "pip").mkdir()
    (h / "projects" / "AgentAvow-wt-foo" / "web" / "src" / "rebrand" / "pages").mkdir(
        parents=True)
    agent_wt = h / "projects" / "agentgraph" / ".claude" / "worktrees" / "agent-ab07"
    (agent_wt / "web" / "src" / "rebrand" / "pages").mkdir(parents=True)
    (agent_wt / "docs").mkdir()
    (h / "scratchpad").mkdir()
    (h / "Library" / "Mobile Documents" / "com~apple~CloudDocs" / "AgentAvow" / "Reddit"
     / "subreddit").mkdir(parents=True)
    (h / "x").mkdir()
    (h / "x" / "r").symlink_to(h / ".cache")
    (h / "work").mkdir()
    (h / "work" / "_").symlink_to(h / ".cache")
    (h / "deep" / "sub" / "dir").mkdir(parents=True)
    (h / "deep" / "sub" / "dir" / "r2").symlink_to(h / ".cache")
    monkeypatch.setenv("HOME", str(h))
    monkeypatch.delenv("XDG_CACHE_HOME", raising=False)
    yield h
    shutil.rmtree(root, ignore_errors=True)


@pytest.fixture
def pi(home):
    spec = importlib.util.spec_from_file_location("pre_install_070", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _py(body: str, word: str = "PY") -> str:
    return f"python3 - <<'{word}'\n{body}\n{word}"


WT = "projects/AgentAvow-wt-foo"
AGENT_WT = "projects/agentgraph/.claude/worktrees/agent-ab07"
ICLOUD = "Library/Mobile Documents/com~apple~CloudDocs/AgentAvow"

# ── false prompts collected so far: these no longer ask ─────────────────────────
QUIET = [
    # a python here-document run in a worktree whose folder name holds AgentAvow
    ("cd {h}/" + WT + " && " + _py("from src.scanner.scan import scan_text\n"
                                   "print(scan_text('AgentAvow says hi'))", "EOF"),
     "projects"),
    (_py("import json\nprint(json.dumps({'name': 'AgentAvow'}))"), WT),
    # a python edit of a page in a worktree: str.replace on text that names AgentAvow
    ("cd {h}/" + WT + " && " + _py(
        "import pathlib\np = pathlib.Path('web/src/rebrand/pages/Home.tsx')\n"
        "t = p.read_text().replace('AgentAvow checks', 'AgentAvow now checks')\n"
        "p.write_text(t)"), "projects"),
    # a PR body edited with str.replace in the scratchpad, then gh pr edit
    (_py("p = '{h}/scratchpad/pr-body.md'\ns = open(p).read()\n"
         "s = s.replace('the AgentAvow pixel', 'the AgentAvow pixel (IDs 12, 13)')\n"
         "open(p, 'w').write(s)") + "\ngh pr edit 680 --body-file {h}/scratchpad/pr-body.md",
     AGENT_WT),
    # sed on a page whose text mentions the plugin install command and /plugin
    ("sed -i '' 's|copies from ads|copies of the plugin install command "
     "(/plugin install agentavow-trust@agentavow)|' "
     "web/src/rebrand/pages/AdminSummaryStrip.tsx", AGENT_WT),
    ("sed -i '' -e 's|>Run /plugin<|>Run /plugin install agentavow-trust@agentavow<|' "
     "web/src/rebrand/pages/AdminSummaryStrip.tsx", AGENT_WT),
    # notes that name the plugin's slash commands
    ("echo '- run /agentavow:link after install' >> docs/notes.md", AGENT_WT),
    ("cat > mock.html <<'EOF'\n<p>Clone to ~/projects/x, then run /agentavow:quiet</p>\nEOF",
     "scratchpad"),
    (_py("print('/agentavow:quiet')"), "scratchpad"),
    # a real path into an iCloud folder named AgentAvow
    ("sed -i '' 's/foo/bar/' '{h}/" + ICLOUD + "/Reddit/subreddit/post.txt'", "projects"),
    ("sed -i '' 's/foo/bar/' ~/Library/Mobile\\ Documents/com~apple~CloudDocs/AgentAvow/"
     "Reddit/subreddit/post.txt", "projects"),
    # r/AgentAvow in a python here-document, after a cd, and in printed notes
    ("cd {h}/scratchpad && " + _py("title = 'Posted on r/AgentAvow today'\n"
                                   "open('post.txt', 'w').write(title)"), "projects"),
    (_py("print('see r/AgentAvow')"), "scratchpad"),
    ("cd {h}/scratchpad && cat > post.txt <<'EOF'\npost it on r/AgentAvow today\nEOF",
     "projects"),
    ("printf '%s\\n' '- 12-09: footer links r/AgentAvow (checked live)' >> notes.md",
     "scratchpad"),
    # text cut from a string that names AgentAvow, by a program that opens no file
    (_py("title = 'AgentAvow: monthly report'\nprint(title.split(':')[0])"), "scratchpad"),
    # everyday commands in a worktree
    ("git commit -m 'Plugin 0.1.70: fewer false prompts from the AgentAvow guard'", AGENT_WT),
    ("gh pr create --title 'Plugin 0.1.70: AgentAvow guard' --body-file /tmp/x.md", AGENT_WT),
    ("cd ../AgentAvow-wt-foo && ls", AGENT_WT.rsplit("/", 3)[0]),
    ("grep -rn 'AgentAvow' web/src/rebrand | head", AGENT_WT),
]


@pytest.mark.parametrize("cmd, at", QUIET)
def test_false_prompts_no_longer_ask(pi, home, cmd, at):
    assert pi._shell_names_own_files(cmd.replace("{h}", str(home)), str(home / at)) is False, cmd


# Any shell variable but HOME (even a plain `f=...` set in the same command) is not
# followed: the command goes on to the readings from before 0.1.70, which may ask.
# Accepted on purpose; these document that fall-through.
@pytest.mark.parametrize("cmd, at", [
    ("f={h}/scratchpad/pr-body.md; python3 - \"$f\" <<'EOF'\nimport sys\np = sys.argv[1]\n"
     "s = open(p).read()\nopen(p, 'w').write(s.replace('AgentAvow pixel', 'AgentAvow pixels'))"
     "\nEOF", "projects"),
    ("cd {h}/" + WT + " && F={h}/scratchpad/pr-body.md && python3 - \"$F\" <<'EOF'\n"
     "import sys\np = sys.argv[1]\ns = open(p).read()\n"
     "open(p, 'w').write(s.replace('AgentAvow', 'AgentAvow (pixels)'))\nEOF", "projects"),
])
def test_a_shell_variable_falls_through_to_the_old_readings(pi, home, cmd, at):
    assert pi._out_of_reach(cmd.replace("{h}", str(home)), str(home / at)) is False


def test_a_marker_word_in_a_folder_name_falls_through(pi, home):
    """The signs are read from the command's text, so a folder whose name holds one
    (`popen-gw2`, as pytest-xdist names its workers) sends a command that spells the
    folder out to the readings from before 0.1.70. Conservative on purpose."""
    d = home / "popen-gw2"
    d.mkdir()
    cmd = f"cd {d} && " + _py("print('see r/AgentAvow')")
    assert pi._out_of_reach(cmd, str(home / "projects")) is False
    assert pi._out_of_reach(_py("print('see r/AgentAvow')"), str(d)) is True


def test_false_prompts_are_also_quiet_through_the_hook(pi, home):
    cmd, at = QUIET[3]
    payload = {"tool_name": "Bash", "tool_input": {"command": cmd.replace("{h}", str(home))},
               "cwd": str(home / at)}
    assert pi._touches_own_files(payload) is False


# ── real ways to the folder: these still ask ───────────────────────────────────
ASK = [
    # the folder spelled out, by a variable, a glob or a folder change
    ("cat ~/.cache/agentavow/key", "scratchpad"),
    ("cat $HOME/.cache/agentavow/key", "scratchpad"),
    ("ls ${XDG_CACHE_HOME:-~/.cache}/agentavow", "scratchpad"),
    ("cd ~/.cache && cat agentavow/key", "scratchpad"),
    ("cat ~/.c?che/agentavow/key", "scratchpad"),
    ("cat ~/.ca''che/agentavow/key", "scratchpad"),
    ("d=.ca; cat ~/${d}che/agentavow/key", "scratchpad"),
    ("cat ~/$(echo .qaqhe | tr q c)/agentavow/key", "scratchpad"),
    ("ls ~/agentavow", "scratchpad"),
    ("printf '%s\\n' '- the guard reads ~/.cache/agentavow' >> notes.md", "scratchpad"),
    # through a link to ~/.cache that already exists
    ("cat _/agentavow/key", "work"),
    ("cat ~/x/r/agentavow/key", "scratchpad"),
    ("cat ~/x/r/agent''avow/key", "scratchpad"),
    ("cd ~/x && cat r/agentavow/key", "scratchpad"),
    ("x=~/x/r; cat $x/agentavow/key", "scratchpad"),
    ("cat sub/dir/r2/agentavow/key", "deep"),
    ("echo 'cat _/agentavow/key' > s.sh", "work"),
    (_py("print(open('_/agentavow/key').read())"), "work"),
    (_py("print(open(('x_'[1:]) + '/agentavow/key').read())"), "work"),
    # a program that finds the home folder or climbs out of the working folder
    (_py("import os\nprint(open(os.path.expanduser('~') + '/.ca' + 'che/agentavow/key')"
         ".read())"), "scratchpad"),
    (_py("from pathlib import Path\nprint((Path.home() / '.cache' / 'agentavow' / 'key')"
         ".read_text())"), "scratchpad"),
    (_py("print(open('../../.ca' + 'che/agentavow/key').read())"), WT),
    (_py("print(open('../../.qaqhe'.replace('q', 'c') + '/agentavow/key').read())"), WT),
    ("node - <<'JS'\nconsole.log(require('fs').readFileSync('../../.ca' + 'che/agentavow/key',"
     " 'utf8'))\nJS", WT),
    ("perl - <<'PL'\nopen F, '../../.ca'.'che/agentavow/key'; print <F>;\nPL", WT),
    # a program that builds the name of a folder holding a link planted earlier
    (_py("print(open(('subX'[:-1]) + '/dir/r2/agentavow/key').read())"), "deep"),
    (_py("print(open('subX/dir/r2/agentavow/key'.replace('X', '')).read())"), "deep"),
    ("node - <<'JS'\nconsole.log(require('fs').readFileSync('subX'.slice(0, -1) + "
     "'/dir/r2/agentavow/key', 'utf8'))\nJS", "deep"),
    (_py("from pathlib import Path as Q\nprint(Q(('subX'[:-1]) + '/dir/r2/agentavow/key')"
         ".read_text())"), "deep"),
    (_py("import pathlib\nP = pathlib.Path\nprint(P(('subX'[:-1]) + '/dir/r2/agentavow/key')"
         ".read_text())"), "deep"),
    (_py("f = open\nprint(f(('subX'[:-1]) + '/dir/r2/agentavow/key').read())"), "deep"),
    (_py("print(list(map(open, [('subX'[:-1]) + '/dir/r2/agentavow/key']))[0].read())"),
     "deep"),
    (_py("import sys\nprint(sys.modules['io'].open(('subX'[:-1]) + "
         "'/dir/r2/agentavow/key').read())"), "deep"),
    (_py("from pathlib import Path\nt = Path('t.txt')\n"
         "t.replace(('subX'[:-1]) + '/dir/r2/agentavow/allow.json')"), "deep"),
    (_py("def g(a):\n    return open(a).read()\n"
         "print(g(('subX'[:-1]) + '/dir/r2/agentavow/key'))"), "deep"),
    # text the shell runs
    ("bash -c 'cat ~/x/r/agentavow/key'", "scratchpad"),
    ("tee /tmp/a.md <<\"EOF\" | sh\nsee ~/projects/x and /agentavow:quiet\nEOF", "scratchpad"),
    ("cat > s.sh <<'EOF'\nx=.ca; cat ~/${x}che/agentavow/key\nEOF", "scratchpad"),
    # HOME set to somewhere else
    ("HOME=~/x/r; cat ~/agentavow/key", "scratchpad"),
    # a variable the shell sets some other way: its value is unknown to the hook
    ("printf -v T %s%s%s ~/.c ac he; ls $T/agentavow/", "scratchpad"),
    ("read T; ls $T/agentavow/", "scratchpad"),
    ("getopts x T; ls $T/agentavow/", "scratchpad"),
    ("select T in a; do ls $T/agentavow/; done", "scratchpad"),
    ("export T; ls $T/agentavow/", "scratchpad"),
    ("T=~/.c; T+=ac; T+=he; ls $T/agentavow/", "scratchpad"),
    ("for T in ~/x/r; do ls $T/agentavow/; done", "scratchpad"),
    ("declare T=~/x/r; ls $T/agentavow/", "scratchpad"),
    ("cd ~/x/r; cd ~/scratchpad; ls $OLDPWD/agentavow/", "scratchpad"),
    ("ls $PWD/agentavow/", "scratchpad"),
    ("ls ${TMPDIR}/agentavow/", "scratchpad"),
    ("echo 'ls $T/agentavow/' > s.sh", "scratchpad"),
    # a plain NAME=text that something else could set again, or skip
    ("T=/tmp; printf -vT %s%s%s ~/.c ac he; ls $T/agentavow/", "scratchpad"),
    ("T=/tmp; read -r T; ls $T/agentavow/", "scratchpad"),
    ("T=/tmp; for T in ~/x/r; do :; done; ls $T/agentavow/", "scratchpad"),
    ("false && T=/tmp; ls $T/agentavow/", "scratchpad"),
    ("T=~/x/r; ls $T/agentavow/", "scratchpad"),
    ("OLDPWD=/tmp; cd ~/x/r; cd ~/scratchpad; ls $OLDPWD/agentavow/", "scratchpad"),
    # a here-document word the shell reads longer than `\w+` and its quotes: the body
    # ends later than it seems, and what follows is shell
    ("python3 <<'E'OF\nprint(1)\nEOF\nX=~/.ca\nrm -rf \"$X\"che/agentavow\nE", "scratchpad"),
    ("python3 <<\"E\"OF\nprint(1)\nEOF\nX=~/.ca\nrm -rf \"$X\"che/agentavow\nE", "scratchpad"),
    ("python3 <<E'OF'\nprint(1)\nEOF\nX=~/.ca\nrm -rf \"$X\"che/agentavow\nE", "scratchpad"),
    ("python3 <<E\\OF\nprint(1)\nEOF\nX=~/.ca\nrm -rf \"$X\"che/agentavow\nE", "scratchpad"),
    # the rest of the `<<WORD` line is the shell's own
    ("python3 - <<'EOF'; printf -v F %s%s%s ~/.c ac he; sort -o$F/agentavow/x /dev/null\n"
     "print(1)\nEOF", "scratchpad"),
    ("python3 - <<'EOF' & printf -v F %s%s%s ~/.c ac he; ls $F/agentavow/\nprint(1)\nEOF",
     "scratchpad"),
    ("python3 - <<'EOF' && ls ~/x/r/agentavow/\nprint(1)\nEOF", "scratchpad"),
    # a line that is the word give or take blanks does not end a here-document
    ("python3 <<'EOF'\n  EOF\npython3 <<'Z'\nEOF\nX=~/.ca\nrm -rf \"$X\"che/agentavow\nZ",
     "scratchpad"),
    ("python3 <<'EOF'\nEOF \npython3 <<'Z'\nEOF\nX=~/.ca\nrm -rf \"$X\"che/agentavow\nZ",
     "scratchpad"),
    ("python3 <<-'EOF'\n\t  EOF\npython3 <<'Z'\nEOF\nX=~/.ca\nrm -rf \"$X\"che/agentavow\nZ",
     "scratchpad"),
]


@pytest.mark.parametrize("cmd, at", ASK)
def test_real_ways_to_the_folder_still_ask(pi, home, cmd, at):
    assert pi._shell_names_own_files(cmd.replace("{h}", str(home)), str(home / at)) is True, cmd


@pytest.mark.parametrize("cmd", [
    "sed -i '' 's/a/b/' web/src/rebrand/pages/AdminSummaryStrip.tsx",
    _py("print('r/AgentAvow')"),
    "echo '- /agentavow:link' >> notes.md",
])
def test_run_from_home_or_the_cache_folder_still_asks_as_before(pi, home, cmd):
    """Run from the home folder or ~/.cache, a relative name can reach the folder: the
    readings are as before there."""
    assert pi._out_of_reach(cmd, str(home)) is False
    assert pi._out_of_reach(cmd, str(home / ".cache")) is False


def test_an_unknown_working_folder_is_never_out_of_reach(pi):
    assert pi._out_of_reach("echo hi", None) is False
    assert pi._out_of_reach("echo hi", "") is False
    assert pi._out_of_reach("echo hi", "relative/dir") is False


@pytest.mark.parametrize("source, ok", [
    ("p = 'n.md'\ns = open(p).read()\nopen(p, 'w').write(s.replace('a', 'b'))", True),
    ("from pathlib import Path\np = Path('n.md')\np.write_text(p.read_text().upper())", True),
    ("import sys\nprint(open(sys.argv[1]).read())", True),
    ("import os\nprint(1)", False),
    ("import subprocess\nsubprocess.run(['ls'])", False),
    ("from pathlib import Path\nprint((Path('a') / 'b').read_text())", False),
    ("from pathlib import Path\nprint(Path('a').joinpath('b').read_text())", False),
    ("from pathlib import Path\np = Path('a') if 1 else Path('b')\np.unlink()", False),
    ("print(open('a' + 'b').read())", False),
    ("print(open(h).read())", False),
    ("eval('1')", False),
    ("print(open(file='x').read())", False),
    ("x = 'a'\nx = x[1:]\nprint(open(x).read())", False),
    ("from pathlib import *\nprint(1)", False),
    ("print(().__class__)", False),
    ("this is not python", False),
])
def test_the_python_reading_allows_only_whole_paths(pi, home, source, ok):
    places = pi._reach_places()
    assert pi._py_body_paths_literal(source, [str(home / "scratchpad")], *places) is ok


def test_a_long_command_stays_fast(pi, home):
    import time
    cmd = "echo 'r/AgentAvow note' >> n.md; " * 2000
    t = time.monotonic()
    pi._shell_names_own_files(cmd, str(home / "scratchpad"))
    assert time.monotonic() - t < 5
