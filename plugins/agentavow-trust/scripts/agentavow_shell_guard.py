"""Shell-command readers for AgentAvow's own-files guard (agentavow_pre_install.py).

Kept in their own file so each hook script stays under the plugin directory's size
limit for one text file. agentavow_pre_install.py loads this file from its own folder
and binds it (:func:`bind`); every helper here reaches the hook's other helpers, and
the ones in this file, through that binding (``H``), so the hook's module stays the
one place a name is looked up (and patched in tests). If this file can't be loaded,
the hook asks about every shell step instead.

- Quoted `<` and `>` given to a known text tool are text, not redirects.
- A notes file handed to a program as its settings (`curl -K n.md`).
- `find` that can walk into AgentAvow's folder.
- Glob words that reach ~/.cache or the folder, on a shared time and folder budget.
- The plain words for what the guard couldn't follow.
"""
from __future__ import annotations

import fnmatch
import functools
import itertools
import json
import os
import pathlib
import re
import select
import shlex
import signal
import time
import warnings

H = None  # the hook module's names, set by bind()

EXPORTS = (
    "_TEXT_TOOLS", "_GH_TEXT", "_only_text_tools", "_quoted_angles_masked",
    "_NOTE_VIEWERS", "_NOTE_READERS", "_sed_only_prints", "_note_fed_as_config",
    "_DOWNLOAD_TO",
    "_find_commands", "_find_regex_matches", "_find_reaches_own_files",
    "_GLOB_MAX_WORDS", "_GLOB_SECONDS", "_GLOB_MAX_DIRS", "_GLOB_BUDGET", "_GLOB_PART",
    "_GlobBudgetError", "_glob_spend", "_parens_balanced", "_glob_words",
    "_glob_part_regex", "_glob_part_matches", "_glob_walk", "_cd_lands_in_own",
    "_glob_reaches_own_files", "_glob_reaches", "_cant_follow",
    "_slug_bases", "_slugs_dropped", "_config_relative", "_config_find", "_config_reached",
    "_DATA_TOOLS", "_data_segments", "_awk_inert", "_awk_reads_only", "_jq_inert", "_grep_patterns",
    "_data_spans", "_target_ok", "_quoted_data_blanked", "_quotes_dropped",
    "_search_starts", "_search_place_hits", "_search_reaches", "_long_option",
    "_search_vars", "_MAX_VARS", "_SHELL_SECONDS", "_SHELL_DEADLINE", "_ShellTimeUp", "_shell_tick",
    "_WATCHDOG_SECONDS", "_WATCHDOG_TIMEOUT", "_watched", "_SEARCH_NAMES",
    "_own_files_verdict",
)


def bind(host) -> None:
    """Read the hook's names through ``host`` (an object whose attributes are the hook
    module's globals)."""
    global H
    H = host


# --------------------------------------------------------------------------- #
# Quoted `<` and `>`
# --------------------------------------------------------------------------- #
# Programs that only show, search or fetch text and never run an argument as code: a
# quoted `<` or `>` given to one of them is a character, not a redirect. Any other
# program might hand its quoted text to a shell, so quotes are trusted only when every
# simple command starts with one of these, written as a bare name.
_TEXT_TOOLS = frozenset({"grep", "egrep", "fgrep", "rg", "echo", "printf", "cat",
                         "head", "tail", "cut", "tr", "uniq", "wc", "jq", "ls", "test",
                         "[", "cd", "curl"})
# `gh` only for these subcommands (a title or body is text): `gh pr create --title ...`.
_GH_TEXT = ({"pr", "issue"}, {"create", "comment", "edit", "view", "list"})


def _only_text_tools(commands: list[list[str]]) -> bool:
    """Whether every simple command (its words, quotes resolved) is a text tool from
    _TEXT_TOOLS or a `gh pr|issue` text subcommand, with no option that runs a program."""
    for words in commands:
        if not words:
            continue
        first = words[0]
        if first == "gh":
            if len(words) < 3 or words[1] not in _GH_TEXT[0] or words[2] not in _GH_TEXT[1]:
                return False
        elif first not in _TEXT_TOOLS:
            return False
        if any(w.startswith("--pre") for w in words[1:]):  # rg --pre runs a program
            return False
        # printf -v / test -v / [ -v take a variable name, whose subscript runs code
        if first in ("printf", "test", "[") and any(w.startswith("-v") for w in words[1:]):
            return False
        # curl -F "k=<file" reads a file: its `<` is not text (`-sF`, `--form` too)
        if first == "curl" and any(re.match(r"-[A-Za-z]*F|--form", w) for w in words[1:]):
            return False
    return True


def _quoted_angles_masked(command: str) -> str:
    """The command with each `<` and `>` that sits inside a properly closed pair of
    quotes turned into `_`, so a search pattern like `grep "a<b>c"` is not read as a
    redirect. The shell never redirects there. Same length, so offsets still line up.
    Left as written whenever the quotes might not be literal text or can't be paired
    for sure: a `$` or backtick anywhere, even in single quotes (a variable, a
    substitution, `$'`, or a subscript some builtins evaluate), a here-document, a `#`
    comment, an unclosed quote, or any simple command that does not start with a known
    text tool (:func:`_only_text_tools`)."""
    if (("<" not in command and ">" not in command) or "<<" in command
            or "`" in command or "$" in command):
        return command
    spans: list[tuple[int, int]] = []
    commands: list[list[str]] = [[]]
    word: list[str] = []
    i, n = 0, len(command)
    while i < n:
        c = command[i]
        if c in "\"'":
            j = i + 1
            while j < n and command[j] != c:
                if c == '"':
                    if command[j] == "$":
                        return command
                    if command[j] == "\\":
                        j += 1
                j += 1
            if j >= n:  # never closed: the shell would read on, so nothing is trusted
                return command
            spans.append((i + 1, j))
            word.append(command[i + 1:j].replace("\\", ""))  # `"gr"ep` is still grep
            i = j + 1
            continue
        if c == "\\":
            word.append(command[i + 1:i + 2])
            i += 2
            continue
        if c == "$":
            return command
        if c == "#" and not word:
            return command
        if c.isspace() or c in ";&|()<>{}":
            if word:
                commands[-1].append("".join(word))
                word = []
            if c in ";&|()\n":
                commands.append([])
            elif c in "{}":  # a group or brace word: not read here
                return command
        else:
            word.append(c)
        i += 1
    if word:
        commands[-1].append("".join(word))
    if not spans or not H._only_text_tools(commands):
        return command
    out = list(command)
    for a, b in spans:
        for k in range(a, b):
            if out[k] in "<>":
                out[k] = "_"
    return "".join(out)


# --------------------------------------------------------------------------- #
# A notes file handed to a program as its settings
# --------------------------------------------------------------------------- #
# Tools that only show, search, list or send a file's text: a notes file given to one of
# them is not read as a script or a configuration.
_NOTE_VIEWERS = {"cat", "head", "tail", "less", "more", "grep", "egrep", "fgrep", "rg",
                 "wc", "sort", "uniq", "diff", "cmp", "ls", "stat", "file", "md5",
                 "md5sum", "shasum", "sha256sum", "git", "gh", "open", "code", "echo",
                 "printf", "touch", "mkdir", "rm", "cut"}
# Tools that read a file given to them as commands or settings, whatever the option.
_NOTE_READERS = {"sqlite3", "sqlite", "ed", "ex", "vim", "vi", "nvim", "view", "patch",
                 "jq", "gpg", "gpg2", "gdb", "lldb", "R", "psql", "mysql", "bc", "dc",
                 "m4", "curl", "wget", "ssh", "scp", "sftp", "sed", "gsed"}


# A sed script that only prints, deletes or quits at line-number addresses (`1,50p`,
# `5q`, `1p;3p`, `=`): nothing in it runs, reads or writes a file.
_SED_PRINT_CMD = r"(?:\d+(?:,\d+)?)?[pdq=]"
_SED_PRINT_SCRIPT = re.compile(rf"^{_SED_PRINT_CMD}(?:;{_SED_PRINT_CMD})*$")
# Options that change nothing but how sed reads and prints (no -i, -f, -z, --file ...).
_SED_PRINT_FLAGS = {"-n", "-E", "-r", "-u", "-s", "-nE", "-En", "-nr", "-rn", "--quiet",
                    "--silent", "--posix", "--regexp-extended", "--unbuffered",
                    "--separate"}


def _sed_only_prints(seg: str) -> bool:
    """Whether one simple command is a sed that only prints lines of its files by line
    number (`sed -n 1,50p notes.md`): its notes file is then data, not a script. Any
    other option, a variable, a substitution or a script with anything else in it is
    not (sed's `e`, `w`, `r`, `s///e` and `-f` stay read as before)."""
    if re.search(r"[$`]", seg):
        return False
    words = H._command_words(seg)
    if not words or words[0].rsplit("/", 1)[-1] not in ("sed", "gsed"):
        return False
    script, i, args = False, 0, words[1:]
    while i < len(args):
        a = args[i]
        if a == "-e":
            if i + 1 >= len(args) or not _SED_PRINT_SCRIPT.match(args[i + 1]):
                return False
            script, i = True, i + 2
            continue
        if a.startswith("-"):
            if a not in _SED_PRINT_FLAGS:
                return False
        elif not script:
            if not _SED_PRINT_SCRIPT.match(a):
                return False
            script = True
        i += 1
    return script


def _note_fed_as_config(seg: str) -> bool:
    """Whether one simple command hands a notes file to a program that may read it as
    commands or settings: on standard input (`ed x < n.txt`), as an option's value
    (`sed -f n.md`, `curl -K n.txt`, `--config=n.txt`, `vim -S n.md`), or anywhere in a
    tool that reads such files (`sqlite3 db '.read n.txt'`). Viewers never count, nor
    a sed that only prints lines by number (`sed -n 1,50p n.md`)."""
    words = H._command_words(seg)
    if not words:
        return False
    name = words[0].rsplit("/", 1)[-1]
    if name in H._NOTE_VIEWERS or H._sed_only_prints(seg):
        return False
    clean = re.sub(r"[\"'\\]", "", seg)
    if any(H._is_note(f) for f in H._STDIN_FROM.findall(clean)):
        return True
    if name in _DOWNLOAD_TO:  # where a download is saved, and its URL, are not settings
        clean = _DOWNLOAD_TO[name].sub(" ", clean)
        words = [words[0]] + _DOWNLOAD_TO[name].sub(" ", " ".join(words[1:])).split()
    if name in H._NOTE_READERS and H._NOTE_END.search(clean):
        return True
    for i, w in enumerate(words[1:], 1):
        if w.startswith("-") and "=" in w and H._is_note(w.split("=", 1)[1]):
            return True
        if H._is_note(w) and words[i - 1].startswith("-"):
            return True
    return False


# `curl -o page.html` / `wget -O page.html`: the file the download is written to, and
# an https:// URL. A notes file there is output, never read as settings (`curl -K n.txt`
# still counts). Each tool's own output option only: curl's `-O` takes no value.
_DOWNLOAD_TO = {
    "curl": re.compile(r"(?<!\S)(?:(?:-o|--output)(?:[ \t]+|=)(?!-)[^\s;&|]+|"
                       r"https?://[^\s;&|]+)"),
    "wget": re.compile(r"(?<!\S)(?:(?:-O|--output-document)(?:[ \t]+|=)(?!-)[^\s;&|]+|"
                       r"https?://[^\s;&|]+)"),
}


# --------------------------------------------------------------------------- #
# find
# --------------------------------------------------------------------------- #
# `find` names files by pattern, not by path: `find ~ -name agentavow -delete` never
# spells the folder. A find counts when it can walk into AgentAvow's folder (a start at
# it, inside it or above it, one this hook can't resolve, or -L), acts on what it finds
# (-delete, -exec and the like, output piped on, used by a substitution or written to a
# file), and its name tests can all match the folder, ~/.cache or a file in the folder.
_FIND_ACTS = re.compile(r"^-(?:delete|exec|execdir|ok|okdir|fprint\w*|fls)$")
_FIND_TESTS = {"-name": ("name", False), "-iname": ("name", True),
               "-path": ("path", False), "-ipath": ("path", True),
               "-wholename": ("path", False), "-iwholename": ("path", True),
               "-regex": ("regex", False), "-iregex": ("regex", True)}
_FIND_EITHER = {"!", "-not", "-o", "-or", ","}
_FIND_LEAD = {"-H", "-L", "-P", "-E", "-X", "-d", "-s", "-x"}
_FIND_LEAD_WORDS = {"sudo", "doas", "env", "command", "builtin", "exec", "nohup", "time",
                    "nice", "timeout", "stdbuf", "xargs"}
_MAX_FIND_CANDIDATES = 256
_FIND_UNREAD = "\x00find"


def _find_commands(command: str) -> list[tuple[str, bool]]:
    """Each simple command in ``command`` and in its substitutions and here-document
    bodies, with whether its output is used (piped on, or inside a substitution)."""
    out: list[tuple[str, bool]] = []
    texts = [(H._bodies_dropped(command), False)]
    if H._heredocs_live(command):
        texts += [(m.group(0)[len(m.group(1)):], False)
                  for m in H._HEREDOC_PARTS.finditer(command)]
    seen = 0
    while texts:
        text, used = texts.pop()
        seen += 1
        if seen > H._MAX_PARTS:
            out.append((_FIND_UNREAD, True))  # too many to read: asked
            break
        segs, subs = H._shell_parts(text)
        for k, seg in enumerate(segs):
            if seg in H._SEPARATORS:
                continue
            nxt = next((s for s in segs[k + 1:] if s.strip()), "")
            out.append((seg, used or nxt == "|"))
        texts += [(sub, True) for sub in subs]
    return out


def _find_regex_matches(pattern: str, path: str, icase: bool) -> bool:
    """A find -regex test on one path, read both as written and with emacs-style
    `\\(`, `\\|`, `\\{` swapped for their plain forms. A pattern Python can't read
    counts as a match."""
    # A pattern that could backtrack for long (a repeated group, many repeats) is never
    # run: it counts as a match, so a slow pattern can't run the hook out of time.
    if (len(pattern) > 200 or re.search(r"\\?\)\s*[*+?{]", pattern)
            or len(re.findall(r"[*+?]|\{\d*,?\d*\}", pattern)) > 3):
        return True
    swapped = re.sub(r"\\([(){}|])|([(){}|])",
                     lambda m: m.group(1) or "\\" + m.group(2), pattern)
    for p in (pattern, swapped):
        try:
            if re.fullmatch(p, path, re.IGNORECASE if icase else 0):
                return True
        except re.error:
            return True
    return False


def _find_reaches_own_files(command: str, cwd: object) -> bool:
    """Whether a `find` in the command can act on AgentAvow's folder or its files (see
    above). Unknown: True."""
    if not re.search(r"(?<![\w.-])g?find(?![\w.-])", command):
        return False
    own = H._own_dir()
    own_real = os.path.realpath(own)
    cache_real = os.path.realpath(own.parent)
    files = list(H._OWN_FILE_NAMES)
    try:
        files += sorted(os.listdir(own_real))[:_MAX_FIND_CANDIDATES]
    except OSError:
        pass
    targets = [cache_real, own_real] + [os.path.join(own_real, f) for f in files]
    bases = None
    for seg, used in H._find_commands(command):
        if seg == _FIND_UNREAD:
            return True
        if "find" not in seg:
            continue
        try:
            words = shlex.split(seg.strip().lstrip("({").rstrip(")}"))
        except ValueError:
            return True
        while words and (re.match(r"^\w+=", words[0]) or words[0] in _FIND_LEAD_WORDS
                         or (words[0].startswith("-") and len(words) > 1)):
            words = words[1:]
        if not words or words[0].rsplit("/", 1)[-1] not in ("find", "gfind"):
            continue
        acts = used or any(_FIND_ACTS.match(w) for w in words) or any(
            not H._norm_path(t).startswith(("&", "/dev/"))
            for t in H._WRITE_TARGET.findall(seg))
        if not acts:
            continue
        k, follow, starts = 1, False, []
        while k < len(words) and (words[k] in _FIND_LEAD or re.match(r"^-O\d*$", words[k])
                                  or words[k] in ("-D", "-f")):
            if words[k] == "-L":
                follow = True
            if words[k] in ("-D", "-f") and k + 1 < len(words):
                if words[k] == "-f":
                    starts.append(words[k + 1])
                k += 1
            k += 1
        while k < len(words) and not words[k].startswith("-") and words[k] not in "(!)":
            starts.append(words[k])
            k += 1
        expr = words[k:]
        follow = follow or "-follow" in expr
        reach: list[tuple[str, str] | None] = []  # (start as written, its real path)
        for s in starts or ["."]:
            if follow or re.search(r"[$`*?\[]", s):
                reach.append(None)
                continue
            p = os.path.expanduser(s)
            places = [p] if os.path.isabs(p) else None
            if places is None:
                if bases is None:
                    bases = H._tracked_bases(command, cwd) or []
                if not bases:
                    reach.append(None)
                    continue
                places = [os.path.join(b, p) for b in bases]
            for place in places:
                real = os.path.realpath(place)
                if (real == own_real or own_real.startswith(real.rstrip(os.sep) + os.sep)
                        or real.startswith(own_real + os.sep)):
                    reach.append((p.rstrip("/") or "/", real))
        if not reach:
            continue
        if any(w in _FIND_EITHER for w in expr):
            return True
        tests = [(_FIND_TESTS[w][0], _FIND_TESTS[w][1], expr[i + 1])
                 for i, w in enumerate(expr) if w in _FIND_TESTS and i + 1 < len(expr)]
        if not tests:
            return True
        if None in reach and any(kind != "name" for kind, _, _ in tests):
            return True
        for target in targets:
            spelled = [target]
            for r in reach:
                if r is None:
                    continue
                start, real = r
                if target == real:
                    spelled.append(start)
                elif target.startswith(real.rstrip(os.sep) + os.sep):
                    rel = os.path.relpath(target, real)
                    spelled.append(("" if start == "/" else start) + "/" + rel)
            ok = True
            for kind, icase, value in tests:
                if kind == "name":
                    name = os.path.basename(target)
                    hit = fnmatch.fnmatchcase(name.lower() if icase else name,
                                              value.lower() if icase else value)
                elif kind == "path":
                    hit = any(fnmatch.fnmatchcase(p.lower() if icase else p,
                                                  value.lower() if icase else value)
                              for p in spelled)
                else:
                    hit = any(H._find_regex_matches(value, p, icase) for p in spelled)
                if not hit:
                    ok = False
                    break
            if ok:
                return True
    return False


# --------------------------------------------------------------------------- #
# Glob words
# --------------------------------------------------------------------------- #
# A word with a glob in it (`~/.c?che/a?entavow/al*`), or a zsh group in it
# (`~/.(cach|x)e/...`, nested or not, `(#i)` flags), names no folder in its text, so
# each part is turned into a pattern, matched against the path of ~/.cache and
# AgentAvow's folder, and matched against the folders that are there now (for links):
# a match at ~/.cache, at AgentAvow's folder or inside it asks. The walk shares one
# budget per command (_GLOB_SECONDS, _GLOB_MAX_DIRS folders read, brace and note
# re-reads included) and asks when it runs out; past _GLOB_MAX_WORDS such words it
# asks too.
_GLOB_MAX_WORDS = 64
_GLOB_SECONDS = 1.0
_GLOB_MAX_DIRS = 4000
_GLOB_BUDGET: list = [None, 0]  # [deadline, folders left] while a command is read
_GLOB_PART = re.compile(r"[*?\[(]")  # a part that is a pattern, not a plain name
_GLOB_MAX_PART_WILD = 8  # `*`, `?` and groups in one part before it is asked about
_GLOB_WORD_END = frozenset(";&|<>{}=,")


class _GlobBudgetError(Exception):
    """The glob walk ran out of time or folders: the command is asked about."""


# One clock for the whole reading of a shell command (0.1.81): past it the command is
# asked about, in the "can't check" wording, well inside the hook's 20 s limit. A
# BaseException, so no reader's own `except Exception` turns it into a pass; only
# _shell_names_own_files catches it, and the clock runs only inside it.
_SHELL_SECONDS = 5.0
_SHELL_DEADLINE: list = [None]


class _ShellTimeUp(BaseException):
    """The reading of one shell command ran out of time: it is asked about."""


def _shell_tick() -> None:
    deadline = _SHELL_DEADLINE[0]
    if deadline is not None and time.monotonic() > deadline:
        raise _ShellTimeUp


# The clock above is only read between steps: one slow regular expression can't be
# stopped by it. So the own-files reading runs in a forked child that the hook waits on
# for at most _WATCHDOG_SECONDS (the hook's own limit is 20 s); past that the child is
# killed and the step is asked about. Only the hook (the parent) ever writes the answer.
_WATCHDOG_SECONDS = 15.0
_WATCHDOG_TIMEOUT = {"timeout": True}


def _watched(fn, arg):
    """``fn(arg)`` (a dict json can carry) run in a forked child, waited on for at most
    _WATCHDOG_SECONDS. _WATCHDOG_TIMEOUT when it ran out of time, None when the child
    broke. Without fork (Windows) it runs here."""
    if not hasattr(os, "fork"):
        return fn(arg)
    try:
        r, w = os.pipe()
        with warnings.catch_warnings():  # a child stuck on a lock is what the wait is for
            warnings.simplefilter("ignore", DeprecationWarning)
            pid = os.fork()
    except OSError:
        return fn(arg)
    if pid == 0:  # the child: work out the answer, hand it over, never return
        code = 0
        try:
            os.close(r)
            view = memoryview(json.dumps(fn(arg)).encode())
            while view:
                view = view[os.write(w, view):]
        except BaseException:
            code = 1
        finally:
            os._exit(code)
    os.close(w)
    chunks: list | None = []
    deadline = time.monotonic() + H._WATCHDOG_SECONDS
    try:
        while True:
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([r], [], [], left)[0]:
                raise TimeoutError
            data = os.read(r, 65536)
            if not data:
                break
            chunks.append(data)
    except (TimeoutError, OSError, ValueError):
        chunks = None
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
    finally:
        os.close(r)
        _reap(pid, chunks is None)
    if chunks is None:
        return _WATCHDOG_TIMEOUT
    try:
        return json.loads(b"".join(chunks))
    except ValueError:
        return None


def _reap(pid: int, killed: bool) -> None:
    """Collect the child. A killed one is waited on for at most half a second (one stuck
    in a hung network folder may never go), so the hook still answers in time."""
    if not killed:
        try:
            os.waitpid(pid, 0)
        except OSError:
            pass
        return
    stop = time.monotonic() + 0.5
    while time.monotonic() < stop:
        try:
            if os.waitpid(pid, os.WNOHANG)[0]:
                return
        except OSError:
            return
        time.sleep(0.01)


def _own_files_verdict(payload: dict) -> dict:
    """Whether the step reads or changes AgentAvow's files, and how to word the question:
    {"touches", "named", "why", "settings"} (run under :func:`_watched`). One clock and
    glob budget for the whole step (every file of a patch). A reading that breaks asks
    whenever the step mentions the name, a cache folder, a glob or a search tool."""
    H._SETTINGS_HIT[0] = H._TIMED_OUT[0] = False
    now = time.monotonic()
    _SHELL_DEADLINE[0] = now + H._SHELL_SECONDS
    _GLOB_BUDGET[0], _GLOB_BUDGET[1] = now + H._GLOB_SECONDS, H._GLOB_MAX_DIRS
    try:
        touches = H._touches_own_files(payload)
    except _ShellTimeUp:
        touches = H._TIMED_OUT[0] = True
    except Exception:
        try:
            text = H._own_files_text(payload)
            touches = H._may_name_own_files(text) or bool(_SEARCH_NAMES.search(text))
        except Exception:
            touches = True
    finally:
        _SHELL_DEADLINE[0] = _GLOB_BUDGET[0] = None
    timed_out = H._TIMED_OUT[0]
    named = settings = bool(touches and H._SETTINGS_HIT[0] and not timed_out)
    if touches and not settings and not timed_out:
        named = True
        if payload.get("tool_name") == "Bash" or payload.get("_agentavow_cwd_unread"):
            try:
                named = H._own_files_named(H._own_files_text(payload), payload.get("cwd"))
            except Exception:
                named = True
    why = "" if named or not touches else H._cant_follow(H._own_files_text(payload))
    return {"touches": bool(touches), "named": bool(named), "why": why,
            "settings": settings}


def _glob_spend(folders: int = 1) -> None:
    """``folders`` folder reads against the command's budget (0: only the clock);
    raises when it is used up."""
    _shell_tick()
    deadline, left = _GLOB_BUDGET
    if deadline is None:
        return
    if left < folders or time.monotonic() > deadline:
        raise _GlobBudgetError
    _GLOB_BUDGET[1] = left - folders


def _parens_balanced(word: str) -> bool:
    depth = 0
    for c in word:
        depth += (c == "(") - (c == ")")
        if depth < 0:
            return False
    return depth == 0


def _glob_words(raw: str) -> list[str]:
    """The words of shell text (quotes already dropped) that are patterns: a glob
    character, or a zsh group (`(a|b)`, `(#i)`, or any group in a path word). A `|`
    inside a group belongs to the word; a space ends it. A subshell's stray `(` or `)`
    at a word's edge is dropped."""
    words, cur, depth = [], [], 0
    for c in raw + " ":
        if c.isspace() or (depth == 0 and c in _GLOB_WORD_END):
            if cur:
                words.append("".join(cur))
            cur, depth = [], 0
            continue
        if c == "(":
            depth += 1
        elif c == ")" and depth:
            depth -= 1
        cur.append(c)
    out = []
    for w in words:
        while w and not H._parens_balanced(w) and (w[0] == "(" or w[-1] == ")"):
            w = w[1:] if w[0] == "(" else w[:-1]
        if not w:
            continue
        if H._GLOB_CHAR.search(w) or (
                "(" in w and (re.search(r"\([^()]*[|#]", w) or "/" in w
                              or w.startswith(("~", ".")))):
            out.append(w)
    return out


@functools.lru_cache(maxsize=512)
def _glob_part_regex(pat: str) -> re.Pattern | None:
    """One path part of a glob as a regular expression, as bash and zsh read it: `*`,
    `?`, `[...]` (`[!x]` and `[^x]`), zsh groups `(a|b)` nested to any depth, and zsh
    flags such as `(#i)` dropped (case is ignored anyway). None when it can't be read
    (an unbalanced group)."""
    out, i, n, depth = [], 0, len(pat), 0
    while i < n:
        c = pat[i]
        if c == "*":
            out.append(".*")
        elif c == "?":
            out.append(".")
        elif c == "[":
            j = i + 1
            if j < n and pat[j] in "!^":
                j += 1
            if j < n and pat[j] == "]":
                j += 1
            while j < n and pat[j] != "]":
                j += 1
            if j >= n:
                out.append(re.escape(c))
            else:
                body = pat[i + 1:j]
                if body[:1] in "!^":
                    body = "^" + body[1:]
                out.append("[" + body.replace("\\", "\\\\").replace("[", "\\[") + "]")
                i = j + 1
                continue
        elif c == "(" and pat.startswith("(#", i):
            j = pat.find(")", i)
            if j < 0:
                return None
            i = j + 1
            continue
        elif c == "(":
            out.append("(?:")
            depth += 1
        elif c == ")" and depth:
            out.append(")")
            depth -= 1
        elif c == "|" and depth:
            out.append("|")
        else:
            out.append(re.escape(c))
        i += 1
    if depth:
        return None
    try:
        return re.compile("".join(out) + r"\Z", re.IGNORECASE | re.DOTALL)
    except re.error:
        return None


def _glob_part_matches(name: str, pat: str) -> bool:
    """One path part against one glob part, as the shell (a leading dot only by a dot),
    ignoring case so no spelling is missed. A part whose group can't be read (code
    such as `open(x`, or a group across `/`) is compared as text without its `(`, `)`
    and `|`."""
    if not _GLOB_PART.search(pat):
        return name.lower() == pat.lower()
    if name.startswith(".") and not pat.startswith((".", "(")):
        return False
    pat = re.sub(r"\*{2,}", "*", pat)
    # A part with many wildcards and groups could take very long to match (one match
    # can't be stopped by the budget clock): it is asked about instead.
    if len(re.findall(r"[*?(]", pat)) > _GLOB_MAX_PART_WILD:
        raise _GlobBudgetError
    rx = H._glob_part_regex(pat)
    if rx is None:
        return name.lower() == re.sub(r"[()|]", "", pat).lower()
    return rx.match(name) is not None


def _glob_walk(parts: list[str]) -> list[str]:
    """The paths an absolute glob (split at `/`) names now, expanded up to its last glob
    part. Each folder read is charged to the budget."""
    last = max((k for k, p in enumerate(parts) if _GLOB_PART.search(p)), default=0)
    paths = ["/"]
    for k in range(1, last + 1):
        p, nxt = parts[k], []
        if not _GLOB_PART.search(p):
            nxt = [os.path.join(d, p) for d in paths]
        else:
            for d in paths:
                H._glob_spend()
                try:
                    with os.scandir(d) as it:
                        nxt += [os.path.join(d, e.name) for e in it
                                if H._glob_part_matches(e.name, p)]
                except OSError:
                    continue
        if k < last and len(nxt) > _GLOB_MAX_DIRS:  # more folders than can be read
            raise _GlobBudgetError
        paths = nxt
    return paths if last else []


def _cd_lands_in_own(command: str, cwd: object) -> bool:
    """Whether a `cd` this hook can follow lands in AgentAvow's folder, inside it, or in
    ~/.cache through a link (`cd lnk && echo x > f`): every relative path after it is
    then in or next to the folder."""
    if not re.search(r"(?<![\w-])(?:cd|pushd)(?![\w-])", str(command)):
        return False
    try:
        tracked = H._tracked_bases(str(command), cwd)
    except Exception:
        tracked = None
    if tracked is None:
        # Not followed in full (a bare name may go through CDPATH, a variable can't be
        # told): each literal target is still tried from the working directory and
        # from the targets before it.
        tracked = [os.path.expanduser(cwd)] if isinstance(cwd, str) and cwd else []
        raw = re.sub(r"[\"'\\]", "", str(command))
        for m in re.finditer(r"(?:^|[;&|(\s])(?:cd|pushd)\s+([^\s;&|()<>]+)", raw):
            target = m.group(1)
            if "$" in target or "`" in target or target.startswith("-"):
                continue
            target = os.path.expanduser(target)
            tracked += [os.path.join(b, target) for b in tracked[:16]]
    own = os.path.realpath(H._own_dir()).lower()
    for b in tracked[:64]:
        real = os.path.realpath(os.path.expanduser(b)).lower()
        if real in (own, os.path.dirname(own)) or real.startswith(own + "/"):
            return True
    return False


def _glob_reaches_own_files(command: str, cwd: object) -> bool:
    """Whether a glob word in the command, expanded as the shell would against the
    folders that are there now, reaches ~/.cache or AgentAvow's folder. A relative word
    is expanded from the working directory and every folder a `cd` leads to; when a
    `cd` can't be followed, from the home folder and ~/.cache too. Asks when the walk
    runs out of its budget."""
    try:
        return H._glob_reaches(command, cwd)
    except _GlobBudgetError:
        return True


def _glob_reaches(command: str, cwd: object) -> bool:
    raw = re.sub(r"[\"'`\\]", "", str(command))
    raw = re.sub(r"\$\{HOME\}|\$HOME\b", "~", raw)
    words = H._glob_words(raw)
    if not words:
        return False
    if len(set(words)) > _GLOB_MAX_WORDS:
        return True
    own = os.path.realpath(H._own_dir()).lower()
    cache = os.path.dirname(own)
    # The folder as spelled and as its real path: a glob part is matched against both.
    own_spellings = list(dict.fromkeys(
        [own, os.path.abspath(str(H._own_dir())).lower()]))
    homes = list(dict.fromkeys(
        os.path.realpath(str(h))
        for h in (H._account_home(), pathlib.Path(os.path.expanduser("~"))) if h))
    bases: list[str] = ([os.path.realpath(os.path.expanduser(cwd))]
                        if isinstance(cwd, str) and cwd else [])
    if re.search(r"(?<![\w-])(?:cd|pushd|chdir)(?![\w-])", raw):
        tracked = None
        try:
            tracked = H._tracked_bases(command, cwd)
        except Exception:
            pass
        own_real = os.path.realpath(H._own_dir())  # as spelled on disk (case kept)
        bases += tracked if tracked else homes + [os.path.dirname(own_real), own_real]
    bases = list(dict.fromkeys(bases))

    def hits(path: str) -> bool:
        real = os.path.realpath(path).lower()
        return real == cache or real == own or real.startswith(own + "/")

    def pattern_hits(parts: list[str]) -> bool:
        """The glob parts, as text, can match ~/.cache, the folder or a path in it."""
        for spelled in own_spellings:
            target = spelled.split("/")
            if len(parts) < len(target) - 1:
                continue
            if all(H._glob_part_matches(t, p)
                   for t, p in zip(target, parts[:len(target)])):
                return True
        return False

    for w in dict.fromkeys(words):
        if len(w) > H._MAX_PATH:
            return True
        if w.startswith("~") and not (w == "~" or w.startswith("~/")):
            user = w[1:].split("/", 1)[0]
            if not re.fullmatch(r"[\w.-]+", user):  # `~$USER`, `~r*`: can't be told
                return True
            w = os.path.expanduser(w)
            if w.startswith("~"):  # no such user: the shell leaves it as written
                continue
        if w.startswith("~"):
            starts = [h + w[1:] for h in homes]
        elif w.startswith("/"):
            starts = [w]
        else:
            starts = [os.path.join(b, w) for b in bases]
        for start in starts:
            parts = os.path.normpath(start).split("/")
            # From AgentAvow's folder itself (a `cd` that can't be followed) every path
            # spells the folder: only what is really there counts (the walk below).
            in_own = os.path.normpath(start).lower().startswith(own + "/")
            if not in_own and pattern_hits(parts):
                return True
            # Expanded up to its last glob part, as the shell would: what is after it is
            # spelled out, and a path already in the folder asks whatever it adds.
            for m in H._glob_walk(parts):
                H._glob_spend(0)
                if hits(m):
                    return True
    return False


# --------------------------------------------------------------------------- #
# Our repo's name after an address (0.1.80)
# --------------------------------------------------------------------------- #
# `github.com/AgentAvow/AgentAvow` names the repo, not a folder, when it is part of an
# address (`https://`, `ssh://git@`, `git@`) or when no `github.com` is there on disk
# from where the command runs. A `github.com` that is there (it may be a link) keeps the
# second name as a path piece, as before.
_SLUG_FULL = re.compile(r"(?:github(?:usercontent)?|gitlab)\.com/+agentavow(?:/+agentavow)?"
                        r"|agentavow/agentavow", re.IGNORECASE)
_SLUG_URL_BEFORE = re.compile(r"(?:^|[^\w+.-])(?:[a-z][a-z0-9+.-]*://(?:[^\s/@]*@)?|git@)"
                              r"(?:[\w-]+\.)*$", re.IGNORECASE)
_SLUG_TOKEN_STOP = frozenset(" \t\n;&|<>()=,[{")
_SLUG_UNREAD = re.compile(r"[$`*?\[{]")
_SLUG_MAX = 32  # repo addresses looked up on disk in one command; past it, the old reading
_SLUG_DIR_TARGET = re.compile(
    r"(?:\b(?:cd|pushd)|(?<![\w-])-[A-Za-z]*C|--(?:directory|chdir|cwd|working-directory))"
    r"(?:[ \t]+|=)([^\s;&|()<>]+)")


def _slug_bases(command: str, cwd: object) -> list[str] | None:
    """The folders a relative word in the command may start from: the working directory,
    each `cd` / `-C` target and, when a `cd` can't be followed in full, the home folder.
    None when a target can't be read (a variable, a glob)."""
    bases = [os.path.expanduser(cwd)] if isinstance(cwd, str) and cwd else []
    if not H._DIR_CHANGE.search(command):
        return bases
    try:
        tracked = H._tracked_bases(command, cwd)
    except Exception:
        tracked = None
    if tracked:
        return bases + tracked
    bases.append(str(H._account_home() or pathlib.Path.home()))
    for m in _SLUG_DIR_TARGET.finditer(re.sub(r"[\"'\\]", "", command)):
        t = m.group(1)
        if _SLUG_UNREAD.search(t) or t == "-":
            return None
        t = os.path.expanduser(t)
        bases += [t] if os.path.isabs(t) else [os.path.join(b, t) for b in bases[:16]]
    return bases[:64]


def _slugs_dropped(text: str, command: str, cwd: object) -> str:
    """``text`` (quotes dropped) with our org and repo cut out where they are an address,
    not a folder (see above)."""
    found = list(itertools.islice(_SLUG_FULL.finditer(text), _SLUG_MAX + 1))
    if not found:
        return text
    if len(found) > _SLUG_MAX:  # too many to look up in time: the reading before 0.1.80
        return H._REPO_SLUG_ANY_CASE.sub("", text)
    known: list = []
    seen: dict = {}

    def there(host: str) -> bool:
        if host not in seen:
            seen[host] = _there(host)
        return seen[host]

    def _there(host: str) -> bool:
        try:
            if _SLUG_UNREAD.search(host) or len(host) > H._MAX_PATH:
                return True
            host = os.path.expanduser(host)
            if os.path.isabs(host):
                return os.path.lexists(host)
            if not known:
                known.append(H._slug_bases(str(command), cwd))
            return known[0] is None or any(
                os.path.lexists(os.path.join(b, host)) for b in known[0][:16])
        except Exception:
            return True

    out, at, tok = [], 0, 0
    for m in found:
        for k in range(at, m.start()):  # one pass: where the word holding it starts
            if text[k] in _SLUG_TOKEN_STOP:
                tok = k + 1
        s, low = m.group(0), m.group(0).lower()
        out.append(text[at:m.start()])
        at = m.end()
        if low.startswith("agentavow/"):
            continue
        before = text[tok:m.start()]
        if _SLUG_URL_BEFORE.search(before[-512:]) or not there(
                before + s[:low.index(".com") + 4]):
            continue
        out.append(H._REPO_SLUG_ANY_CASE.sub("", s))  # the org only: the rest is a path
    out.append(text[at:])
    return "".join(out)


# --------------------------------------------------------------------------- #
# The settings folder, ~/.config/agentavow (0.1.80)
# --------------------------------------------------------------------------- #
# ~/.config holds many apps' settings, so it is read more narrowly than ~/.cache: being
# in it, listing it or using another app's folder never asks.
_CONFIG_LISTS = frozenset({"ls", "cd", "pushd", "popd", "pwd"})
_CONFIG_BULK = frozenset({"rm", "mv", "cp", "ln", "rsync", "ditto", "tar", "zip", "chmod",
                          "chown", "chflags", "shred", "srm", "trash"})
_CONFIG_SEPS = frozenset({";", "&&", "||", "|", "&", "\n"})


def _config_relative(command: str, lists_only: bool) -> bool:
    """Run from ~/.config: a relative word that is the name AgentAvow, or (unless the
    command only lists) a glob that can match it (`agent*`, `*`)."""
    body = re.sub(r"[\"'`\\]", "", H._drop_text_heredocs(command)).lower()
    for m in H._SHELL_WORD.finditer(body):
        word = m.group(0)
        while word.startswith("./"):
            word = word[2:]
        if word[:1] in ("/", "~", "$", "-"):
            continue
        head = word.split("/", 1)[0]
        if head == H._NAME or (not lists_only and head and H._GLOB_CHAR.search(head)
                               and fnmatch.fnmatchcase(H._NAME, head)):
            return True
    return False


def _config_find(seg: str, bases: list[str], parent: str) -> bool:
    """A `find` that starts at ~/.config and picks names by a pattern that can match
    `agentavow` (`-name 'agent*'`, `-iname`, `-path '*avow*'`). From a folder above it a
    find that only lists does not count, as for ~/.cache (one that acts is read by
    :func:`_find_reaches_own_files`)."""
    try:
        words = shlex.split(seg)
    except ValueError:
        return True
    starts, k = [], 1
    while k < len(words) and not words[k].startswith(("-", "(", "!")):
        starts.append(words[k])
        k += 1
    reaches = False
    for s in starts or ["."]:
        s = os.path.expanduser(s)
        for p in ([s] if os.path.isabs(s) else [os.path.join(b, s) for b in bases[:16]]):
            if os.path.realpath(p) == parent:
                reaches = True
    if not reaches:
        return False
    cfg = os.path.join(parent, H._NAME).lower()
    for opt, pat in zip(words[k:], words[k + 1:]):
        pat = pat.lower()
        if opt in ("-name", "-iname") and fnmatch.fnmatchcase(H._NAME, pat):
            return True
        if opt in ("-path", "-ipath", "-wholename", "-iwholename") and any(
                fnmatch.fnmatchcase(p, pat) for p in (cfg, cfg + "/config")):
            return True
    return False


def _config_reached(command: str, cwd: object) -> bool:
    """Whether the command can reach AgentAvow's settings folder (~/.config/agentavow): by
    name (right under .config or $XDG_CONFIG_HOME, brace lists expanded); run inside it;
    from ~/.config (where it runs or after a `cd`) a relative name or glob that can match
    it; a glob that can match it (`~/.config/agent*`, `~/.config/*/config`); a `find`
    over it; or deleting, moving, copying or linking ~/.config or a folder above it. A
    command that only lists (ls, cd, pwd) asks only when it names the folder."""
    command = str(command)
    raw = re.sub(r"[\"'`\\]", "", command).lower()
    expanded = H._braces_expanded_text(raw)
    for t in (raw, expanded if isinstance(expanded, str) else ""):
        if H._CONFIG_DIR.search(t):
            return True
    segs = [s.strip() for s in H._shell_parts(command)[0]]
    segs = [s for s in segs if s and s not in _CONFIG_SEPS]
    firsts = [s.split()[0] for s in segs]
    lists_only = all(f in _CONFIG_LISTS for f in firsts) and not re.search(r"[$`]", command)
    cfg = os.path.realpath(H._config_dir())
    parent = os.path.dirname(cfg)
    bases = H._slug_bases(command, cwd)
    if bases is None:  # a `cd` it can't read: from ~/.config too, if the text names it
        bases = ([os.path.expanduser(cwd)] if isinstance(cwd, str) and cwd else []) + (
            [parent] if re.search(r"config", raw) else [])
    for b in bases[:64]:
        real = os.path.realpath(os.path.expanduser(b))
        if real == cfg or real.startswith(cfg + os.sep):
            return True
        if real == parent and H._config_relative(command, lists_only):
            return True
    # A path spelled with `.` or `..` (`~/.config/nvim/../agentavow`), made plain first.
    low_cfg = cfg.lower()
    plain = re.sub(r"[\"'`\\]", "", command)
    for n, w in enumerate(dict.fromkeys(H._LINK_WORD_SPLIT.split(plain))):
        if n > 256:
            return True
        if H._NAME not in w.lower() or "$" in w or len(w) > H._MAX_PATH:
            continue
        w = os.path.expanduser(w)
        for p in ([w] if os.path.isabs(w) else [os.path.join(b, w) for b in bases[:16]]):
            for q in (os.path.normpath(p), os.path.realpath(p)):
                q = q.lower()
                if q == low_cfg or q.startswith(low_cfg + os.sep):
                    return True
    for seg, first in zip(segs, firsts):
        if first == "sudo" and len(seg.split()) > 1:
            first = seg.split()[1]
        if first == "find" and H._config_find(seg, bases, parent):
            return True
        if first not in _CONFIG_BULK:
            continue
        for w in re.sub(r"[\"'\\]", "", seg).split()[1:]:
            if w.startswith("-") or not w:
                continue
            w = os.path.expanduser(w)
            if not os.path.isabs(w):
                if not bases:
                    continue
                w = os.path.join(bases[0], w)
            real = os.path.realpath(w)
            if os.path.exists(real) and (parent == real or parent.startswith(
                    real.rstrip(os.sep) + os.sep)):
                return True
    if lists_only:
        return False
    H._OWN_AT[0] = H._config_dir()
    try:
        return bool(H._find_reaches_own_files(command, cwd)
                    or H._glob_reaches_own_files(command, cwd))
    finally:
        H._OWN_AT[0] = None


# --------------------------------------------------------------------------- #
# Quoted text that is only printed, searched for or read as data (0.1.81)
# --------------------------------------------------------------------------- #
# The quoted words an echo or printf prints, a grep searches for, and the program of an
# awk or jq that can only read the files it is given, are text: a folder named there is
# not opened. They are blanked (same length) before the command is read, only when every
# simple command is one of the tools below, written as a bare name, with no variable,
# substitution, group, here-document or comment anywhere (single-quoted text aside), and
# only where what the pipeline prints goes to the screen or to a plain notes file
# outside AgentAvow's folders (a note that is run later is read then). Anything else is
# read as before. Quoted runner code (sh -c, python -c, ...) is never blanked.
_DATA_TOOLS = frozenset({"cd", "pushd", "popd", "ls", "mkdir", "touch", "cat", "head",
                         "tail", "wc", "grep", "egrep", "fgrep", "true", "false",
                         "sleep", "pwd", "echo", "printf", ":", "tr", "cut", "uniq",
                         "awk", "gawk", "mawk", "nawk", "jq"})
# The only options these may have (sort and date are left out: they can run a program or
# read files named in their input).
_DATA_SHORT = {"uniq": re.compile(r"-[cdDiuz]+"), "wc": re.compile(r"-[clmwL]+"),
               "tr": re.compile(r"-[cdsCt]+")}
_AWK_NAMES = frozenset({"awk", "gawk", "mawk", "nawk"})
# awk that runs a command, reads or writes a file of its own choosing, or changes its
# list of input files. `>` also stands for a comparison: such a program is not blanked.
_AWK_RUNS = re.compile(r"system|getline|[|>@]|ARGV|ARGC|close|fflush|ENVIRON|PROCINFO|"
                       r"\b(?:include|load)\b")
_JQ_RUNS = re.compile(r"\b(?:import|include|modulemeta|get_search_list)\b")
_JQ_FLAGS = re.compile(r"^-[rcnsejSaCM]+$|^--(?:raw-output|compact-output|null-input|slurp|"
                       r"exit-status|join-output|sort-keys|ascii-output|tab|color-output|"
                       r"monochrome-output|raw-output0|seq|stream)$")
_GREP_FLAGS = re.compile(r"^-[rRnilLcvwxEFGPHhoqsIaZz]+$|^-[ABCm]\d+$|^--(?:color|colour)"
                         r"(?:=\w+)?$|^--(?:include|exclude|exclude-dir)=[^/]*$|^--$")


def _data_segments(command: str) -> list | None:
    """The command's simple commands as (words, targets, operator after it): each word as
    (text, quoted spans), each redirect as (target text, quoted, `>` or `<`). None when
    any part can't be read for sure."""
    out: list = []
    cur: dict = {"words": [], "targets": []}
    st = {"word": [], "spans": [], "quoted": False, "pending": ""}

    def end_word() -> None:
        if st["word"] or st["spans"]:
            text = "".join(st["word"])
            if st["pending"]:
                cur["targets"].append((text, st["quoted"], st["pending"]))
                st["pending"] = ""
            else:
                cur["words"].append((text, list(st["spans"])))
        st["word"], st["spans"], st["quoted"] = [], [], False

    def end_seg(op: str) -> bool:
        nonlocal cur
        end_word()
        if st["pending"]:
            return False
        out.append((cur["words"], cur["targets"], op))
        cur = {"words": [], "targets": []}
        return True

    i, n = 0, len(command)
    while i < n:
        if not i & 1023:
            _shell_tick()
        c = command[i]
        if c in "'\"":
            j = command.find(c, i + 1)
            if j < 0 or (c == '"' and re.search(r"[$`\\]", command[i + 1:j])):
                return None
            st["spans"].append((i + 1, j))
            st["word"].append(command[i + 1:j])
            st["quoted"] = True
            i = j + 1
            continue
        if c == "\\":
            if command[i + 1:i + 2] != "\n":
                st["word"].append(command[i + 1:i + 2])
            i += 2
            continue
        if c in "$`(){}" or (c == "#" and not st["word"] and not st["spans"]):
            return None
        if c in ";\n" or (c == "&" and command[i + 1:i + 2] != ">"):
            op = command[i:i + 2] if command[i:i + 2] == "&&" else c
            if not end_seg(op):
                return None
            i += len(op)
            continue
        if c == "|":
            op = command[i:i + 2] if command[i + 1:i + 2] in ("|", "&") else "|"
            if op == "|&" or not end_seg(op):
                return None
            i += len(op)
            continue
        if c in "<>&":
            if st["word"] and not st["spans"] and "".join(st["word"]).isdigit():
                st["word"] = []  # a file descriptor number: `2>`
            end_word()
            if st["pending"]:
                return None
            j = i + 1
            if c == "&" or command[j:j + 1] in ("<", "(") or command.startswith("<>", i):
                return None
            if c == ">":
                j += command[j:j + 1] in (">", "|")
                if command[j:j + 1] == "&":
                    m = re.match(r"&(\d+|-)", command[j:])
                    if not m:
                        return None
                    cur["targets"].append((m.group(0), False, ">"))
                    i = j + len(m.group(0))
                    continue
                if command[j:j + 1] == "(":
                    return None
            st["pending"] = c
            i = j
            continue
        if c.isspace():
            end_word()
        else:
            st["word"].append(c)
        i += 1
    return out if end_seg("") else None


def _awk_inert(words: list[str]) -> int | None:
    """The index of an awk's program word when the awk can only read the files it is
    given (-F and -v options only, a program with none of _AWK_RUNS); else None."""
    k = 1
    while k < len(words) and words[k].startswith("-") and words[k] != "-":
        w = words[k]
        if w == "--":
            k += 1
            break
        if w in ("-F", "-v"):
            k += 2
        elif w.startswith(("-F", "-v")):
            k += 1
        else:
            return None
    if k >= len(words) or _AWK_RUNS.search(words[k]):
        return None
    return k


def _awk_reads_only(seg: str) -> bool:
    """Whether one simple command is an awk, written as a bare name, that only reads the
    files it is given (:func:`_awk_inert`), with no variable or substitution outside
    single quotes: a notes file given to it is data, not a program."""
    try:
        if re.search(r"[$`]", H._single_quoted_dropped(seg) or "$"):
            return False
        words = shlex.split(seg)
    except ValueError:
        return False
    return bool(words) and words[0] in _AWK_NAMES and _awk_inert(words) is not None


def _jq_inert(words: list[str]) -> int | None:
    """The index of a jq's program word when jq only filters its input (plain output
    options, --arg / --argjson, no module import or file option); else None. Every word
    is read: jq takes options after its program too (`jq '.x' -f f` reads the program
    from a file and the first word becomes an input file)."""
    k, prog = 1, None
    while k < len(words):
        w = words[k]
        if w.startswith("-") and w != "-":
            if w in ("--arg", "--argjson"):
                k += 3
                continue
            if w == "--indent":
                k += 2
                continue
            if not _JQ_FLAGS.match(w):
                return None  # -f, --from-file, -L, --args, --rawfile, ... or unknown
        elif prog is None:
            prog = k
        k += 1
    if prog is None or _JQ_RUNS.search(words[prog]):
        return None
    return prog


def _grep_patterns(words: list[str]) -> list[int] | None:
    """The indexes of a grep's pattern words (after -e, or the first plain word) when it
    has only search and output options (no -f, which reads patterns from a file). grep
    takes options after its first plain word too, and `-e` there makes that word a file:
    so any option after a first plain word taken as the pattern leaves it as written."""
    out, k, ended, took_plain = [], 1, False, False
    while k < len(words):
        w = words[k]
        if not ended and w.startswith("-") and w != "-":
            if took_plain:
                return None
            if w in ("-e", "--regexp"):
                out.append(k + 1)
                k += 2
                continue
            if w == "--":
                ended = True
            elif w in ("-A", "-B", "-C", "-m"):
                k += 1
            elif not _GREP_FLAGS.match(w):
                return None
        elif not out:
            out.append(k)
            took_plain = True
        k += 1
    return [i for i in out if i < len(words)]


def _data_spans(words: list) -> list | None:
    """The quoted spans to blank in one simple command (see above); None when it is not
    one of the tools there, or not in a form that only reads."""
    texts = [t for t, _ in words]
    first = texts[0]
    if words[0][1] or first not in _DATA_TOOLS:
        return None
    keep: list[int] = []
    if first in ("echo", "printf"):
        if first == "printf" and any(t.startswith("-v") for t in texts[1:]):
            return None
        keep = list(range(1, len(words)))
    elif first in ("grep", "egrep", "fgrep"):
        found = _grep_patterns(texts)
        if found is None:
            return None
        keep = found
    elif first in _AWK_NAMES or first == "jq":
        k = _awk_inert(texts) if first in _AWK_NAMES else _jq_inert(texts)
        if k is None:
            return None
        keep = [k]
    else:
        # The rest only read, list or move between folders, with their short options. A
        # long option is refused (getopt takes any prefix of one, and some run programs
        # or read lists of files), and so is anything that writes or runs: uniq's output
        # file, wc's or tr's other options.
        opts = [t for t in texts[1:] if t.startswith("-") and t != "-"]
        if any(t.startswith("--") and t != "--" for t in opts):
            return None
        allowed = _DATA_SHORT.get(first)
        if allowed and any(not allowed.fullmatch(t) for t in opts if t != "--"):
            return None
        if first == "uniq" and len([t for t in texts[1:] if t not in opts]) > 1:
            return None
    return [s for i in keep for s in words[i][1]]


def _target_ok(text: str, quoted: bool, bases: list[str] | None) -> bool:
    """Whether printed text may go to this redirect target: the screen, /dev/null, or a
    plain notes file (no variable, glob or `~user`) that is not in AgentAvow's folders,
    ~/.cache or ~/.config, nor in another app's folder unless in its `memory` folder."""
    if text.startswith("&") or text in H._TERMINAL_TARGETS:
        return True
    if (quoted or re.search(r"[$`*?\[\]{}]", text) or ("~" in text and not (
            text.startswith("~/") and "~" not in text[1:]))):
        return False
    if (not text.lower().endswith(H._NOTE_SUFFIXES)
            or os.path.basename(text).startswith(".") or len(text) > H._MAX_PATH):
        return False
    w = os.path.expanduser(text)
    if os.path.isabs(w):
        places = [w]
    elif bases:
        places = [os.path.join(b, w) for b in bases]
    else:
        return False
    roots = H._protected_roots() + [os.path.realpath(H._config_dir())]
    apps = {".claude", ".codex", ".gemini", ".grok"}
    for p in places:
        for q in (os.path.normpath(p), os.path.realpath(p)):
            for r in roots:
                if q == r or q.startswith(r.rstrip(os.sep) + os.sep):
                    if not (os.path.basename(r) in apps and "/memory/" in q[len(r):]):
                        return False
    return True


def _quoted_data_blanked(command: str, cwd: object, any_target: bool = False) -> str:
    """``command`` with the quoted text that is only data blanked (see above), or as it
    is. With ``any_target`` the place printed text is written to does not matter (for
    the wording of the question only, never to decide whether to ask)."""
    command = str(command)
    if not re.search(r"['\"]", command) or "<<" in command:
        return command
    try:
        segs = H._data_segments(command)
        if not segs:
            return command
        known: list = []
        blank: list = []
        group_spans: list = []
        group_ok = True
        for words, targets, op in segs:
            if words:
                spans = H._data_spans(words)
                if spans is None:
                    return command
                group_spans += spans
            for text, quoted, kind in targets:
                if kind != ">" or any_target:
                    continue
                if not known:
                    known.append(H._tracked_bases(command, cwd))
                if not H._target_ok(text, quoted, known[0]):
                    group_ok = False
            if op != "|":
                if group_ok:
                    blank += group_spans
                group_spans, group_ok = [], True
        if not blank:
            return command
        out = list(command)
        for a, b in blank:
            for k in range(a, b):
                if out[k] != "\n":
                    out[k] = "_"
        return "".join(out)
    except Exception:
        return command


def _quotes_dropped(text: str) -> str:
    """Shell text without single-quoted strings and double-quoted ones that hold no `$`
    or backtick (the shell reads nothing in them), for the wording only."""
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c == "\\":
            out.append(text[i:i + 2])
            i += 2
            continue
        if c in "'\"":
            j = text.find(c, i + 1)
            if j < 0:
                return text
            if c == '"' and re.search(r"[$`]", text[i + 1:j]):
                out.append(text[i:j + 1])
            else:
                out.append("''")
            i = j + 1
            continue
        out.append(c)
        i += 1
    return "".join(out)


# --------------------------------------------------------------------------- #
# A search that walks folders (0.1.81)
# --------------------------------------------------------------------------- #
# `grep -r x ~` reads every file under the home folder, AgentAvow's among them, without
# naming any. A recursive grep (-r, -R, --recursive, -d recurse), and rg, ag, ack and the
# like (recursive by default), count when a folder they start from is AgentAvow's folder
# or its settings folder, is inside one, or is above one (`~`, `~/.cache`, `/Users`, `.`
# from the home folder, a glob that can match such a folder). A start that can't be told
# (a variable, a substitution, `xargs`, a `cd` it can't follow) counts too.
_SEARCH_GREP = frozenset({"grep", "egrep", "fgrep", "ggrep", "zgrep"})
_SEARCH_WALKS = frozenset({"rg", "ag", "ack", "ack-grep", "pt", "sift", "ripgrep", "rga",
                           "ugrep", "ug"})
# GNU grep's long options: True for those that take a value. getopt also takes any
# prefix that names one option only (`--recur`, `--direc=recurse`).
_GREP_LONG = {**dict.fromkeys(
    ("regexp", "file", "after-context", "before-context", "context", "max-count",
     "directories", "devices", "label", "include", "exclude", "exclude-dir", "exclude-from",
     "binary-files", "group-separator"), True), **dict.fromkeys(
    ("recursive", "dereference-recursive", "extended-regexp", "fixed-strings",
     "basic-regexp", "perl-regexp", "ignore-case", "no-ignore-case", "word-regexp",
     "line-regexp", "no-messages", "invert-match", "version", "help", "byte-offset",
     "line-number", "no-line-number", "line-buffered", "with-filename", "no-filename",
     "only-matching", "quiet", "silent", "text", "files-without-match",
     "files-with-matches", "count", "initial-tab", "null", "null-data", "color", "colour",
     "no-group-separator", "unix-byte-offsets"), False)}
# The other tools' long options (ripgrep, ag, ack and the like).
_WALK_LONG = {**dict.fromkeys(
    ("regexp", "file", "glob", "iglob", "type", "type-not", "type-add", "type-clear",
     "max-columns", "threads", "encoding", "pre", "pre-glob", "ignore-file", "replace",
     "sort", "sortr", "colors", "color", "context-separator", "path-separator",
     "max-depth", "depth", "file-search-regex", "ignore", "ignore-dir", "max-filesize",
     "max-count", "after-context", "before-context", "context", "engine", "pager",
     "workers", "width", "ackrc", "type-set", "field-context-separator",
     "field-match-separator"), True), **dict.fromkeys(
    ("hidden", "no-ignore", "no-ignore-vcs", "files", "follow", "line-number",
     "ignore-case", "smart-case", "case-sensitive", "fixed-strings", "count",
     "files-with-matches", "files-without-match", "json", "no-heading", "heading",
     "vimgrep", "word-regexp", "invert-match", "multiline", "unrestricted", "stats",
     "only-matching", "null", "no-messages", "text", "search-zip", "no-filename",
     "with-filename", "column", "trim", "quiet", "passthru", "literal", "nocolor",
     "nogroup", "group", "noheading", "silent", "byte-offset", "no-config", "help",
     "version", "sort-files"), False)}
_GREP_SHORT_VALUE = "efdDABCmX"
_WALK_SHORT_VALUE = "efgtTABCmMjErdGWp"
_WALK_SHORT_FLAGS = "iIlLnNwvcuUFxsSHhqaz0123456789oQ"
_SEARCH_NAMES = re.compile(r"(?<![\w.-])(?:[ez]?grep|fgrep|ugrep|ug|rga?|ag|ack(?:-grep)?|"
                           r"pt|sift|ripgrep|git)(?![\w.-])")


def _recurse_word(value: str) -> bool:
    """GNU grep's `recurse` for -d, or any abbreviation it takes (`rec`, `recu`, ...)."""
    return len(value) >= 3 and "recurse".startswith(value)


def _long_option(opt: str, table: dict) -> str | None:
    """The long option ``opt`` (without `--`) names, as getopt reads it: the option
    itself, or the only one it is a prefix of. None when unknown or ambiguous."""
    if opt in table:
        return opt
    found = [n for n in table if n.startswith(opt)]
    return found[0] if opt and len(found) == 1 else None


def _search_starts(words: list[str], force_walk: bool = False
                   ) -> tuple[bool, list[str]] | None:
    """(whether it walks folders, the folders and files it starts from) for one search
    command's words, its name first. None when it is not a search tool. An option it
    doesn't know might take the next word: then every plain word counts as a start, and
    so does the working folder."""
    name = words[0].rsplit("/", 1)[-1]
    grep = name in _SEARCH_GREP
    if not grep and name not in _SEARCH_WALKS:
        return None
    table = _GREP_LONG if grep else _WALK_LONG
    short_values = _GREP_SHORT_VALUE if grep else _WALK_SHORT_VALUE
    walks = force_walk or not grep
    plain, pattern_given, unknown, k = [], False, False, 1
    while k < len(words):
        w = words[k]
        nxt = words[k + 1] if k + 1 < len(words) else ""
        if w == "--":
            plain += words[k + 1:]
            break
        if re.fullmatch(r"\d*(?:>>?|<|>\||&>|>&)", w):  # a redirect and its target
            k += 2
            continue
        if re.match(r"^\d*[<>]", w):
            k += 1
            continue
        if w.startswith("--"):
            opt, eq, val = w[2:].partition("=")
            full = _long_option(opt, table)
            if full is None:
                unknown = True
                k += 1
                continue
            if full in ("recursive", "dereference-recursive") or (
                    full == "directories" and _recurse_word(val if eq else nxt)):
                walks = True
            pattern_given = pattern_given or full in ("regexp", "file")
            k += 2 if (table[full] and not eq) else 1
            continue
        if w.startswith("-") and len(w) > 1:
            k += 1
            for i, c in enumerate(w[1:], 1):
                if c in short_values:
                    rest = w[i + 1:]
                    if c in "ef":
                        pattern_given = True
                    if grep and c == "d" and _recurse_word(rest or nxt):
                        walks = True
                    if not rest:
                        k += 1  # the value is the next word
                    break
                if grep and c in "rR":
                    walks = True
                elif not grep and c not in _WALK_SHORT_FLAGS:
                    unknown = True
            continue
        plain.append(w)
        k += 1
    if unknown:
        return walks, plain + ["."]
    if grep:
        if not pattern_given and plain:
            plain = plain[1:]  # the first plain word is the pattern
        return walks, plain or ["."]
    if pattern_given:
        return walks, plain or ["."]
    return walks, plain + (["."] if len(plain) <= 1 else [])


def _search_place_hits(place: str, target: str) -> bool:
    """Whether a search starting at ``place`` (absolute, may hold a glob) can walk into
    ``target`` (a real path, lower case): it is the target, inside it, or above it."""
    parts = os.path.normpath(place).split("/")
    g = next((i for i, p in enumerate(parts) if H._GLOB_CHAR.search(p)), None)
    lit = "/".join(parts[:g] if g is not None else parts) or "/"
    real = os.path.realpath(lit).lower().rstrip("/")
    inside = real == target or real.startswith(target + "/")
    if g is None or inside:
        return inside or target.startswith(real + "/")
    rparts = real.split("/")
    tparts = target.split("/")
    if tparts[:len(rparts)] != rparts:
        return False
    try:
        return all(H._glob_part_matches(t, w)
                   for t, w in zip(tparts[len(rparts):], parts[g:]))
    except _GlobBudgetError:
        return True


# Words that set a variable some other way than a plain `NAME=value` statement.
_VAR_SETTERS = re.compile(r"(?:^|[;&|({\s])(?:read|for|select|getopts|declare|typeset|local|"
                          r"mapfile|readarray|eval|source|unset|export\s+-\w|let|\.|"
                          r"printf\s+-\w*v\w*)(?=\s|$)")


_MAX_VARS = 64  # assignments followed in one command; past it no variable is


def _unquoted_uses(command: str) -> set[str] | None:
    """The names used as `$name` / `${name}` outside double quotes (where a value with
    spaces splits into words), in one pass. None when a quote is left open."""
    out: set[str] = set()
    dq, i, n = False, 0, len(command)
    while i < n:
        c = command[i]
        if c == "\\":
            i += 2
            continue
        if c == "'" and not dq:
            j = command.find("'", i + 1)
            if j < 0:
                return None
            i = j + 1
            continue
        if c == '"':
            dq = not dq
        elif c == "$" and not dq:
            m = re.match(r"\$(?:\{(\w+)\}|(\w+))", command[i:i + 260])
            if m:
                out.add(m.group(1) or m.group(2))
        i += 1
    return out


def _search_vars(command: str) -> dict[str, str]:
    """Variables the command itself sets to a plain value in a statement of their own
    (`D=/x; grep -r y "$D"`), before their first use, once, outside a pipe or subshell,
    plus HOME unless the command sets it. Any other variable is unknown, and so is every
    one past _MAX_VARS assignments."""
    if re.search(r"\bIFS\b", command):  # word splitting changed: nothing is followed
        return {}
    if len(re.findall(r"(?<![\w$])[A-Za-z_]\w*\+?=", command)) > _MAX_VARS:
        return {}
    out = {} if H._MAY_SET_HOME.search(command) else {"HOME": os.path.expanduser("~")}
    if _VAR_SETTERS.search(command):
        return out
    unquoted = _unquoted_uses(command)
    if unquoted is None:
        return out
    parts = [s for s in H._shell_parts(H._bodies_dropped(command))[0] if s.strip()]
    vals: dict[str, str] = {}
    bad: set[str] = {"HOME"}
    for k, seg in enumerate(parts):
        _shell_tick()
        if seg in H._SEPARATORS:
            continue
        around = {parts[k - 1] if k else "", parts[k + 1] if k + 1 < len(parts) else ""}
        try:
            words = shlex.split(seg)
        except ValueError:
            words = []
        if words[:1] == ["export"]:
            words = words[1:]
        if (words and "|" not in around and not seg.strip().startswith(("(", "{"))
                and all(re.match(r"^[A-Za-z_]\w*=", w) for w in words)):
            for w in words:
                name, val = w.split("=", 1)
                if name in vals or re.search(r"[$`*?\[\]{}()]", val) or (
                        re.search(r"\s", val) and name in unquoted):
                    bad.add(name)
                vals.setdefault(name, val)
            continue
        bad.update(m.group(1) for m in re.finditer(r"(?<![\w$])([A-Za-z_]\w*)\+?=", seg))
    for name, val in vals.items():
        first_use = re.search(r"\$(?:\{" + name + r"\}|" + name + r"(?!\w))", command)
        if name not in bad and (first_use is None
                                or command.find(name + "=") < first_use.start()):
            out[name] = val
    return out


# Words that run the command after them (their own options and numbers are skipped).
_SEARCH_LEADS = frozenset({"sudo", "doas", "env", "command", "builtin", "exec", "nohup",
                           "time", "nice", "timeout", "stdbuf", "xargs", "watch",
                           "caffeinate", "busybox", "ionice", "chrt", "taskset", "flock",
                           "unbuffer", "gtimeout", "noglob", "then", "do", "else", "!",
                           "script"})
_SEARCH_SHELLS = re.compile(r"(?:ba|z|da|k|mk|fi|c|tc|)sh")
# Each wrapper's options that take a value.
_TIMEOUT_VALUES = frozenset({"-s", "-k", "--signal", "--kill-after"})
_LEAD_VALUES = {
    "sudo": frozenset({"-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-T", "-U", "--user",
                       "--group", "--chdir", "--host", "--prompt", "--role", "--type",
                       "--command-timeout", "--other-user", "--close-from"}),
    "doas": frozenset({"-u", "-C"}),
    "env": frozenset({"-u", "-C", "-S", "-P", "--unset", "--chdir", "--split-string"}),
    "timeout": _TIMEOUT_VALUES, "gtimeout": _TIMEOUT_VALUES,
    "nice": frozenset({"-n", "--adjustment"}),
    "ionice": frozenset({"-c", "-n", "-p", "--class", "--classdata"}),
    "watch": frozenset({"-n", "--interval"}),
    "caffeinate": frozenset({"-t", "-w"}),
    "flock": frozenset({"-w", "-E", "-c", "--timeout", "--conflict-exit-code", "--command"}),
    "script": frozenset({"-c", "-t", "-T", "-I", "-O", "-B", "-E", "-F", "--command",
                         "--timing", "--log-in", "--log-out", "--log-io", "--echo"}),
    "stdbuf": frozenset({"-i", "-o", "-e"}),
    "xargs": frozenset({"-I", "-n", "-P", "-L", "-s", "-d", "-E", "-a"}),
}
# Options that change the folder the command runs in, or hand it a command as text.
_LEAD_CHDIR = {("env", "-C"), ("env", "--chdir"), ("sudo", "-D"), ("sudo", "--chdir")}
_LEAD_CODE = {("env", "-S"), ("env", "--split-string"), ("flock", "-c"),
              ("flock", "--command"), ("script", "-c"), ("script", "--command")}
# Plain words a wrapper takes before the command (a lock file, a log file, a mask).
_LEAD_POSITIONAL = {"flock": 1, "script": 1, "taskset": 1, "chrt": 1}


def _search_unwrapped(words: list[str]) -> tuple[list[str], bool, str | None, bool]:
    """``words`` without the wrappers before the command (`sudo -u root`, `env -C d`,
    `flock /tmp/l`, `script -q /dev/null`, `timeout -s KILL 5`, `VAR=x`), with whether
    xargs was one of them, the command handed over as text (`env -S`, `flock -c`) and
    whether a wrapper changes folder."""
    via_xargs = moved = False
    code: str | None = None
    while words:
        w0 = words[0]
        if re.match(r"^\w+=", w0) or re.fullmatch(r"\d+(?:\.\d+)?[smhd]?|(?:SIG)?[A-Z]+\d*",
                                                   w0):
            words = words[1:]
            continue
        name = w0.rsplit("/", 1)[-1]
        if name not in _SEARCH_LEADS:
            break
        via_xargs = via_xargs or name == "xargs"
        values = _LEAD_VALUES.get(name, frozenset())

        def options(k: int) -> int:
            nonlocal moved, code
            while k < len(words) and words[k].startswith("-") and words[k] != "-":
                w = words[k]
                if w == "--":
                    return k + 1
                opt, eq, val = w.partition("=")
                if not eq and len(w) > 2 and w[1] != "-" and w[:2] in values:
                    opt, eq, val = w[:2], "=", w[2:]  # glued: -uroot
                if opt in values:
                    if not eq:
                        val = words[k + 1] if k + 1 < len(words) else ""
                        k += 1
                    moved = moved or (name, opt) in _LEAD_CHDIR
                    if (name, opt) in _LEAD_CODE:
                        code = val
                k += 1
            return k

        k = options(1)
        k += min(_LEAD_POSITIONAL.get(name, 0), max(len(words) - k - 1, 0))
        k = options(k)
        words = words[k:]
        if code is not None:
            code = " ".join([code] + words)
            words = []
            break
    return words, via_xargs, code, moved


def _search_reaches(command: str, cwd: object, depth: int = 0, force: bool = False) -> str:
    """"own" or "settings" when a search in the command can walk into AgentAvow's
    folder or its settings folder (see above), else ""."""
    command = str(command)
    if not _SEARCH_NAMES.search(command):
        return ""
    if depth > 4:
        return "own"
    force = force or "GREP_OPTIONS" in command  # an old grep reads -r from it
    targets = [("own", os.path.realpath(H._own_dir()).lower()),
               ("settings", os.path.realpath(H._config_dir()).lower())]
    found: set[str] = set()
    known: list = []
    known_vars: list = []

    def inner(code: str) -> str:
        """Code handed to a shell: read the same way; a folder change before it, or a
        relative start in it, can't be followed from here."""
        got = _search_reaches(code, cwd, depth + 1, force)
        if got or not _SEARCH_NAMES.search(code) or not H._DIR_CHANGE.search(command):
            return got
        return "own"

    for seg, _used in H._find_commands(command):
        _shell_tick()
        if seg == _FIND_UNREAD:
            return "own"
        # a subshell's or group's own `(`, `{ ` and `)`, ` }` only: `~/.{a,b}` is a word
        s = re.sub(r"^(?:\(|\{(?=\s))\s*", "", seg.strip())
        s = s.rstrip()  # by hand: a `\s*...$` pattern is slow on long runs of spaces
        if s.endswith(")"):
            s = s.rstrip(")").rstrip()
        elif s.endswith("}") and s[-2:-1] in (" ", "\t", ";"):
            s = s[:-1].rstrip()
        try:
            words = shlex.split(s)
        except ValueError:
            if _SEARCH_NAMES.search(seg):
                return "own"
            continue
        words, via_xargs, code, moved = _search_unwrapped(words)
        if moved and _SEARCH_NAMES.search(" ".join(words) + " " + (code or "")):
            return "own"  # `env -C dir`, `sudo -D dir`: a folder change it can't follow
        if code is not None:
            got = inner(code)
            if got:
                found.add(got)
            continue
        if not words:
            continue
        base = words[0].rsplit("/", 1)[-1]
        if re.search(r"\s", words[0]) or base == "eval":
            # `watch 'grep -r x ~'` (a command as one word), `eval rg key`
            got = inner(" ".join(words[1:] if base == "eval" else words))
            if got:
                found.add(got)
            continue
        if _SEARCH_SHELLS.fullmatch(base):
            k = next((i for i, w in enumerate(words[:-1])
                      if re.fullmatch(r"-[a-z]*c[a-z]*", w)), None)
            rest = [w for w in words[k + 1:] if w != "--"][:1] if k is not None else []
            got = inner(rest[0]) if rest else ""
            if got:
                found.add(got)
            continue
        if base == "git" and "grep" in words:
            at = words.index("grep")
            if "--no-index" not in words[at:]:
                continue
            if any(w in ("-C", "--git-dir", "--work-tree") or w.startswith(
                    ("--git-dir=", "--work-tree=")) for w in words[:at]):
                return "own"
            words = ["rg"] + [w for w in words[at + 1:] if w != "--no-index"]
        read = H._search_starts(words, force)
        if read is None or not read[0]:
            continue
        if via_xargs:  # the folders come from its input
            return "own"
        for start in read[1]:
            if "$" in start:
                if not known_vars:
                    known_vars.append(_search_vars(command))
                start = re.sub(r"\$(?:\{(\w+)\}|(\w+))", lambda m: known_vars[0].get(
                    m.group(1) or m.group(2), "$?"), start)
            if re.search(r"[$`]", start) or (start.startswith("~") and not (
                    start == "~" or start.startswith("~/"))):
                return "own"
            alts = H._brace_expanded(os.path.expanduser(start))
            if alts is None or len(start) > H._MAX_PATH:
                return "own"
            for p in alts:
                _shell_tick()
                if os.path.isabs(p):
                    places = [p]
                else:
                    if not known:
                        known.append(H._tracked_bases(command, cwd))
                    if not known[0]:
                        return "own"
                    places = [os.path.join(b, p) for b in known[0]]
                for place in places:
                    found.update(kind for kind, t in targets
                                 if H._search_place_hits(place, t))
    return "own" if "own" in found else ("settings" if found else "")


# --------------------------------------------------------------------------- #
# What the guard couldn't follow, in plain words
# --------------------------------------------------------------------------- #
# What the guard could not follow, in plain words, for the "can't check" wording. Read in
# this order; the first two found are named.
_INLINE_CODE = (
    (re.compile(r"(?:^|[\s;&|(/])python[\d.]*\s+(?:-\w+\s+)*-c\b|(?:^|[\s;&|(/])python[\d.]*"
                r"\b[^\n|;&]*<<"), "inline Python code"),
    (re.compile(r"(?:^|[\s;&|(/])(?:node|nodejs|deno|bun)\s+(?:-\w+\s+)*(?:-e|-p|--eval)\b"),
     "inline JavaScript code"),
    (re.compile(r"(?:^|[\s;&|(/])perl\s+(?:-\w+\s+)*-[a-zA-Z]*[eE]\b"), "inline Perl code"),
    (re.compile(r"(?:^|[\s;&|(/])ruby\s+(?:-\w+\s+)*-e\b"), "inline Ruby code"),
    (re.compile(r"(?:^|[\s;&|(/])(?:sh|bash|zsh|dash|ksh|fish)\s+(?:-\w+\s+)*-c\b"),
     "a command handed to a shell as text"),
)
_CANT_FOLLOW = (
    (re.compile(r"(?:^|[\s;&|(])eval\b"), "eval"),
    (re.compile(r"\$\(|`"), "command substitution"),
    (re.compile(r"[<>]\("), "process substitution"),
    (re.compile(r"\$(?:\{|[A-Za-z_\d@*#?!-])"), "a variable"),
    (re.compile(r"(?:^|[\s;&|])(?:function\s+\w+|\w[\w-]*\s*\(\s*\))"), "a shell function"),
    (re.compile(r"(?:^|[\s;&|(])find\s"), "a find that may search ~/.cache"),
    (re.compile(r"(?:^|[\s;&|(])(?:(?:[ezgu]?grep|fgrep)\s[^;&|\n]*(?:\s-[A-Za-z]*[rR]|"
                r"--recursive|--dereference-recursive|recurse)|(?:rg|ag|ack|pt|sift)\s)"),
     "a search through folders"),
    (re.compile(r"(?:^|[\s;&|(])(?:cd\s+-(?:\s|$|[;&|])|pushd|popd)"),
     "a folder change it can't follow"),
    (re.compile(r"<<"), "a here-document"),
    (re.compile(r"[<>](?!\()"), "a redirect it can't resolve"),
    (re.compile(r"[*?\[]"), "a wildcard"),
)


def _cant_follow(text: str) -> str:
    """What made the guard unable to follow a command, in plain words ("inline Python
    code", "a variable and command substitution"), or "" when it can't be told. Only
    picks the wording of the question: it never decides whether to ask."""
    try:
        text = str(text)
        if H._nesting_depth(text) > H._MAX_NESTING:
            return "command substitution nested too deep to read"
        # `2>&1` and `> /dev/null` lead nowhere this guard cares about: not named. Nor
        # does quoted text the shell reads nothing in (0.1.81: a `*` or `$` in a quoted
        # pattern or program), or a redirect to a plain path (`> /tmp/out.md`).
        masked = re.sub(r"(?<!\d)\d*[<>]&[\d-]|&?(?<![<>])[<>]+[ \t]*/dev/null\b", " ",
                        H._quotes_dropped(H._quoted_angles_masked(text)))
        masked = re.sub(r"(?<![<>\d])\d*(?:>>?\|?|<(?![<(]))[ \t]*(?:~/|/)?[\w.@%+,:/-]+"
                        r"(?=[\s;&|)]|$)", " ", masked)
        found = [w for p, w in _INLINE_CODE if p.search(text)]
        for p, w in _CANT_FOLLOW:
            if w == "a here-document" and found:
                continue  # the code it feeds is already named
            if p.search(masked) and not (
                    w == "a redirect it can't resolve" and "<<" in masked):
                found.append(w)
        return " and ".join(found[:2])
    except Exception:
        return ""
