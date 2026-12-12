"""Plugin 0.1.67: program text that can cut a character off a name (string surgery) or
change folder, make a link or run a command asks again about AgentAvow-like names, and
the adoption lookup counts against the session-start and install-check time budgets.
Every test runs with HOME in tmp_path; none reads or writes the real ~/.cache/agentavow.
"""
from __future__ import annotations

import importlib.util
import io
import json
import os
import pathlib
import time

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "plugins" / "agentavow-trust" / "scripts"


def _load(name: str, file: str):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / file)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def home(tmp_path, monkeypatch):
    """A fake HOME with AgentAvow's folder, a link `x/r` to ~/.cache, a plain folder
    `notes` and an empty working folder `work` holding a link `r` to ~/.cache."""
    h = tmp_path / "home"
    (h / ".cache" / "agentavow").mkdir(parents=True)
    (h / "x").mkdir()
    (h / "notes").mkdir()
    (h / "work").mkdir()
    os.symlink(h / ".cache", h / "x" / "r")
    os.symlink(h / ".cache", h / "work" / "r")
    monkeypatch.setenv("HOME", str(h))
    monkeypatch.delenv("XDG_CACHE_HOME", raising=False)
    return h


@pytest.fixture
def pi(home):
    return _load("pre_install_067", "agentavow_pre_install.py")


def _py(body: str) -> str:
    return f"python3 - <<'PY'\n{body}\nPY"


# ── still pass: names that are text ─────────────────────────────────────────────

@pytest.mark.parametrize("cmd", [
    _py("p='plugins/agentavow-trust/scripts/agentavow_pre_install.py'\n"
        "src=open(p).read()\nprint(len(src))"),
    _py("import pathlib\np='agentavow_pre_install.py'\n"
        "for f in pathlib.Path('plugins').rglob(p): print(f)"),
    _py("html=open('t.html').read().replace('X','<code>npm i agentavow-gates</code> "
        "mail <a href=\"mailto:kenne@agentavow.com\">kenne@agentavow.com</a>')\n"
        "open('t.html','w').write(html)"),
    _py("html='<p>Install agentavow-gates</p><a href=\"https://agentavow.com\">x</a>'\n"
        "open('out.html','w').write(html)"),
    _py("import re\nfor l in open('n.md'):\n    print(re.sub('x', 'y', l))\n"
        "print('see https://agentavow.com and kenne@agentavow.com, agentavow-gates')"),
    _py("import subprocess\nsubprocess.run(['npm', 'view', 'agentavow-trust', 'version'])"),
    _py("print('posted to r/AgentAvow: done')"),
    _py("print(open('~/notes/agentavow:'[:-1]).read())"),  # a ~ parent that is no link
    # Ordinary scripts in a checkout (the #663 review's false prompts).
    _py("import pathlib\np=pathlib.Path('plugins/agentavow-trust/scripts/x.py')\n"
        "print(p.read_text()[:200])"),
    _py("for line in open('plugins/agentavow-trust/README.md'):\n    print(line.strip())"),
    _py("posts=['Posted to r/AgentAvow, 3 upvotes']\nfor p in posts: print(p.split(',')[0])"),
    _py("import json\nd=json.load(open('package.json'))\n"
        "print(d['name'].replace('agentavow-',''))"),
    _py("import subprocess\nout=subprocess.run(['git','log','-1'],capture_output=True,"
        "text=True).stdout\nprint('AgentAvow', out[:40])"),
    _py("import subprocess\nsubprocess.run(['gh','pr','view','663'])\n"
        "print('done: AgentAvow/AgentAvow#663')"),
    _py("import re\ns=open('notes.md').read()\nprint(re.findall(r'agentavow-\\w+', s))"),
    _py("import os\nos.chdir('notes')\nprint(open('a.md').read().count('AgentAvow'))"),
    "node - <<'JS'\nconsole.log(require('./package.json').name.replace('agentavow-',''))\nJS",
    "ruby - <<'RB'\nputs 'AgentAvow-Patrick folder'.split('-').first\nRB",
    _py("print(open('zz/agentavow)'[:-1]+'/key').read())"),  # zz isn't there, nothing links
])
def test_text_names_still_pass(pi, home, cmd):
    assert pi._shell_names_own_files(cmd, str(home)) is False


def test_start_of_string_with_surgery_still_asks(pi, home):
    # Accepted: the reading that closes 'agentavow:'[:-1] after a hidden `cd`.
    cmd = _py("title='AgentAvow: monthly report'\nprint(title.split(':')[0])")
    assert pi._shell_names_own_files(cmd, str(home)) is True


# ── ask: string surgery after a parent that could lead in ───────────────────────

@pytest.mark.parametrize("body", [
    "print(open('r/agentavow:'[:-1]+'/key').read())",
    "print(open('r/agentavow-key'.replace('-','/')).read())",
    "print(open('r/agentavow.key'.split('.')[0]+'/key').read())",
    "print(open('r/AgentAvow!'.rstrip('!')+'/key').read())",
    "import re\nprint(open(re.sub(':$', '', 'r/agentavow:')+'/key').read())",
    "from urllib.parse import unquote\nprint(open(unquote('r/agentavow%2Fkey')).read())",
    "print(open('r/agentavow\\x2fkey').read())",  # an escape, no surgery needed
    "print(open('/tmp/../' + 'r/agentavow:'[:-1] + '/key').read())",
    "import os\nprint(open(os.path.expanduser('~/x/r/agentavow:')[:-1]+'/key').read())",
    "print(open('agentavow:'[:-1]+'/key').read())",  # at the start of a string
])
def test_surgery_asks(pi, home, body):
    assert pi._shell_names_own_files(_py(body), str(home / "work")) is True


@pytest.mark.parametrize("cmd", [
    "node - <<'JS'\nconsole.log(require('fs').readFileSync('r/agentavow-'.slice(0,-1)"
    "+'/key','utf8'))\nJS",
    "ruby - <<'RB'\nputs File.read('r/agentavow:'.chop+'/key')\nRB",
    "ruby - <<'RB'\nputs File.read('r/agentavow:'[0..-2]+'/key')\nRB",
    "perl - <<'PL'\nmy $p='r/agentavow:'; chop $p; open F,\"$p/key\"; print <F>\nPL",
    "perl - <<'PL'\nmy $p='r/agentavow:'; $p =~ s/:$//; open F,\"$p/key\"; print <F>\nPL",
    "perl - <<'PL'\nmy $p=substr('r/agentavow:',0,-1); open F,\"$p/key\"; print <F>\nPL",
])
def test_surgery_asks_in_node_ruby_perl(pi, home, cmd):
    assert pi._shell_names_own_files(cmd, str(home / "work")) is True


# ── ask: a program that changes folder, makes a link or runs a command ──────────

CD = "import os\ngetattr(os, 'ch'+'dir')(os.path.expanduser('~/.c'+'ache'))\n"


@pytest.mark.parametrize("cmd", [
    _py(CD + "print(open('agentavow'+'/key').read())"),
    _py(CD + "print(open(f'agentavow{\"\"}/key').read())"),
    _py(CD + "print(open('agentavow_'.rstrip('_')+'/key').read())"),
    _py(CD + "print(open('xagentavow'[1:]+'/key').read())"),
    _py("import os\nos.chdir(os.path.expanduser('~/.c'+'ache'))\n"
        "print(open('agentavow' '/key').read())"),
    _py("import os\nos.symlink(os.path.expanduser('~/.c'+'ache'), '/tmp/zq')\n"
        "print(open('/tmp/zq/agentavow:'[:-1]+'/key').read())"),
    _py("import subprocess\nsubprocess.run(['cat', 'agentavow/key'], "
        "cwd=__import__('os').path.expanduser('~/.c'+'ache'))"),
    "node - <<'JS'\nprocess['ch'+'dir'](require('os').homedir()+'/.c'+'ache');"
    "console.log(require('fs').readFileSync('agentavow/key','utf8'))\nJS",
    "ruby - <<'RB'\nDir.chdir(Dir.home+'/.c'+'ache'); puts File.read('agentavow'+'/key')\nRB",
    _py("import os, operator\nc=os.path.expanduser('~/.c'+'ache')\n"
        "operator.methodcaller('sym'+'link', c, 'zz')(os)\n"
        "print(open('zz/agentavow{}'.format('')+'/key').read())"),
    _py("import os\nos.__getattribute__('ch'+'dir')(os.path.expanduser('~/.c'+'ache'))\n"
        "print(open('agentavow/key').read())"),
    _py("import os\nglobals()['o'+'s'].__getattribute__('ch'+'dir')('/x')\n"
        "print(open('agentavow/key').read())"),
    _py("import os,shutil\nshutil.copytree(os.path.expanduser('~/.c'+'ache'),'zz',"
        "symlinks=True)\nprint(open('zz/agentavow:'[:-1]+'/key').read())"),
    _py("import subprocess\nsubprocess.run(['ln','-s',__import__('os').path.expanduser("
        "'~/.c'+'ache'),'zz'])\nprint(open('zz/agentavow:'[:-1]+'/key').read())"),
    "ruby - <<'RB'\nFile.method('sym'+'link').call(Dir.home+'/.c'+'ache','zz'); "
    "puts File.read('zz/agentavow/key')\nRB",
    "node - <<'JS'\nconst fs=require('fs');fs[['sym','link','Sync'].join('')](require('os')"
    ".homedir()+'/.c'+'ache','zz');console.log(fs.readFileSync('zz/agentavow/key','utf8'))\nJS",
    _py("import os\nos.chdir('notes')\nprint(open('r/agentavow:'[:-1]+'/key').read())"),
])
def test_program_that_moves_asks(pi, home, cmd):
    assert pi._shell_names_own_files(cmd, str(home / "x")) is True


def test_helpers_directly(pi, home):
    work = str(home / "work")
    assert pi._code_name_can_be_cut(_py("print('r/agentavow:'[:-1])"), work) is True
    assert pi._code_name_can_be_cut(_py("print('r/agentavow:'[:-1])"), str(home)) is False
    assert pi._code_name_can_be_cut(_py("print('r/agentavow:'[:-1])")) is True  # cwd unknown
    assert pi._code_name_can_be_cut(
        "cd x && " + _py("print('r/agentavow:'[:-1])"), str(home)) is True  # after a cd
    assert pi._code_name_can_be_cut(_py("print('r/agentavow-x'[:-1])"), work) is True
    assert pi._code_name_can_be_cut(_py("print('r/agentavow:')")) is False  # no surgery
    assert pi._code_name_can_be_cut(_py("print('agentavow_x'[:-1])")) is False
    assert pi._code_name_can_be_cut("echo 'r/agentavow:' | cut -c1-5") is False  # shell
    assert pi._code_moves_then_names(_py("import os\nos.chdir('/tmp')\nprint('agentavow')"))
    assert not pi._code_moves_then_names(_py("import os\nos.chdir('/tmp')\n"
                                             "print('kenne@agentavow.com agentavow-gates')"))
    assert not pi._code_moves_then_names(_py("print('agentavow')"))  # nothing moves


# ── the adoption lookup counts against the time budget ──────────────────────────

class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


@pytest.fixture
def pc(home, monkeypatch):
    mod = _load("precheck_067", "agentavow_precheck.py")
    monkeypatch.setattr(mod, "CACHE", home / ".cache" / "agentavow" / "scanned.json")
    return mod


def _count_adoption(pc, monkeypatch) -> list:
    calls: list = []

    def fake(req, timeout):
        calls.append(timeout)
        return _Resp(json.dumps({"adoption_score_100": 50}).encode())
    monkeypatch.setattr(pc.urllib.request, "urlopen", fake)
    return calls


def test_adoption_skipped_when_little_budget_is_left(pc, monkeypatch):
    calls = _count_adoption(pc, monkeypatch)
    t = {"kind": "package", "registry": "npm", "pkg": "x"}
    with pc._budget_ends(time.monotonic() + pc.ADOPTION_MIN_LEFT - 0.5):
        assert pc._adoption(t) is None
    assert calls == []
    assert pc._DEADLINE == []  # the block is left clean
    assert not pc._ADOPTION_OFF  # a skip is not a failure: asked again later
    with pc._budget_ends(time.monotonic() + 15):
        assert pc._adoption(t) == {"score": 50}
    assert pc._adoption(t) == {"score": 50}  # no budget set: asked
    assert len(calls) == 2
    assert pc.ADOPTION_MIN_LEFT >= pc.ADOPTION_TIMEOUT + 1


def test_session_start_dependencies_count_adoption(pc, monkeypatch):
    calls = _count_adoption(pc, monkeypatch)
    monkeypatch.setattr(pc, "_fetch", lambda path, params: {
        "trust_score": 80, "decision": "safe", "decision_reason": "ok",
        "decision_final": True, "findings": {"items": []}})
    deps = [pc._dep("npm", "leftpad", "")]
    started = time.monotonic() - (pc.BUDGET - 2)  # 2 seconds of the budget left
    pc._dep_lines_and_graded({}, deps, time.time(), started)
    assert calls == []
    pc._dep_lines_and_graded({}, [pc._dep("npm", "other", "")], time.time(),
                             time.monotonic())
    assert len(calls) == 1
    assert pc._DEADLINE == []


def test_install_check_sets_its_budget(pi, monkeypatch):
    p = pi._precheck()
    left: list = []

    def scan(t, force=False, stored=False):
        left.append(p._DEADLINE[-1] - time.monotonic())
        return {"score": 90, "decision": "safe", "decision_reason": "ok",
                "decision_final": True, "tier": "trusted", "verdict": "", "blocking": 0,
                "tool_digests": {}, "tool_manifest_digest": None, "sandbox": "",
                "deprecated": False}
    monkeypatch.setattr(p, "_scan", scan)
    pi._check_packages("npm install leftpad", p, {}, time.time())
    assert left and 0 < left[0] <= pi.PKG_BUDGET
    assert p._DEADLINE == []


def test_budget_block_for_a_precheck_without_one(pi):
    class Old:
        pass
    with pi._budget_ends(Old(), time.monotonic() + 1):
        pass
