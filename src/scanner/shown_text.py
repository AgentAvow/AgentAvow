"""A ``curl … | sh`` the program SHOWS a person and never runs (DNC sample, round 2,
2026-10-19).

The critical "curl/wget piped to shell" rule matches text. Round 2 found it blocking on
install hints that nothing runs: a script's ``--help`` text (``echo "  curl … | bash"``),
an installer's own error message (``fail "… curl … | bash -s -- --quick"``), a project
web page showing its install command, and a JSON catalog of third-party agents whose
``install`` field a CLI only prints. Each is reported **low** with :data:`WHY_SHOWN`,
never dropped. Every helper here answers conservatively: anything it cannot classify
keeps the critical.

* :func:`shell_shown` (shell scripts): every match on the line sits inside ONE quoted
  argument of ``echo`` / ``printf`` / a function of this file whose body only prints
  (``fail() { printf …; exit 1; }``). It stays critical when the line has a command
  substitution or backtick, a pipe after that command, a redirect to a file, a
  continuation, an unbalanced quote, or runs ``eval`` / ``exec`` / ``source`` / a shell
  / ``xargs`` / ``sudo``; when the string is a variable assignment, not an argument;
  when the function runs its arguments (``"$@"``, ``$1``, ``eval``) or is not defined
  in this file (or the file sources another one); when ``echo`` / ``printf`` is
  redefined or the script's stdout is redirected (``exec > >(sh)``); and when the
  function that holds the line has its output piped, captured or ``eval``-ed anywhere
  in the file (followed through every caller, up to ``_MAX_CALLERS`` functions). One
  capture is allowed (audit class 1): ``fail "… like this: $(command_line "$@")"``,
  where ``$(f …)`` sits inside the double-quoted argument of another print command and
  nothing in it pipes or chains ``f``'s output. A mention inside text an earlier line
  opened (a ``python3 -c "…"`` body) or in a one-line ``case`` arm's pattern is not a
  call.
* :func:`html_shown` (``.html`` pages): the line is page text or a plain attribute
  (``<span>``, ``data-copy``, ``title``), outside any ``<script>`` element a browser
  runs and with no ``on…=`` handler / ``javascript:`` URL / ``srcdoc`` on the line.
* :func:`json_data_key` (JSON data): the match is the string value of a
  ``"key": "…"`` pair whose key is not command-shaped (``command``, ``run``,
  ``script``, ``args``, ``…Command`` …), in a file that is not a config some tool runs
  (``package.json``, ``devcontainer.json``, ``tasks.json``, ``settings.json`` hooks,
  MCP configs …). It is lowered only with the whole scanned tree in view, and only when
  :func:`json_key_executed` finds no code that hands that key to an exec sink
  (``package_context``).
"""
from __future__ import annotations

import re
from pathlib import Path

WHY_SHOWN = ("Install command shown to a person (help text, an error message, a web "
             "page, or a data field the code only displays); nothing in the scanned "
             "files runs it. Reported for visibility.")

SHELL_EXTS = frozenset({".sh", ".bash", ".zsh", ".ksh"})
HTML_EXTS = frozenset({".html", ".htm", ".xhtml"})
JSON_EXTS = frozenset({".json", ".jsonl", ".ndjson", ".jsonc", ".json5"})

# ---------------------------------------------------------------------------------
# Shell
# ---------------------------------------------------------------------------------

_OPS = ("&&", "||", "|&", ";;", ";", "|", "&", "(", ")")
_REDIR_RE = re.compile(r"(\d*)(>>|>&|<&|<<<|<<-?|>\||&>>|&>|>|<)")
# Redirections that only route output to the terminal or nowhere.
_REDIR_OK = frozenset({">&2", "1>&2", "2>&1", ">&1", ">/dev/null", "2>/dev/null",
                       "1>/dev/null", ">/dev/stderr", ">/dev/tty", "&>/dev/null",
                       ">>/dev/null", "2>>/dev/null"})
# Command words that run (or may run) their arguments or input.
_RUNNERS = frozenset({
    "eval", "exec", "source", ".", "sh", "bash", "zsh", "dash", "ksh", "fish", "xargs",
    "sudo", "su", "doas", "env", "command", "builtin", "nohup", "timeout", "watch",
    "parallel", "ssh", "python", "python3", "perl", "ruby", "node", "trap",
})
# Words that open / continue a compound command before the real command word.
_LEAD_KW = frozenset({"then", "do", "else", "elif", "if", "while", "until", "!", "{",
                      "time", "}", "fi", "done", "esac"})
_PRINTERS = frozenset({"echo", "printf"})
# Statement heads allowed in a print-only function body.
_PRINT_BODY_OK = frozenset({
    "echo", "printf", "exit", "return", "local", "true", "false", ":", "tput", "[",
    "[[", "test", "shift", "declare", "typeset", "readonly",
})
_ASSIGN_RE = re.compile(r"^[A-Za-z_]\w*(?:\[[^\]]*\])?\+?=")
_FUNC_DEF_RE = re.compile(
    r"^\s*(?:function\s+([A-Za-z_][\w.:-]*)\s*(?:\(\s*\))?|([A-Za-z_][\w.:-]*)\s*\(\s*\))"
    r"\s*(\{)?")
_HEREDOC_RE = re.compile(r"<<-?\s*(['\"]?)([A-Za-z_]\w*)\1")
_SOURCES_RE = re.compile(r"^\s*(?:source|\.)\s+\S", re.M)
_ECHO_REDEFINED_RE = re.compile(
    r"^\s*(?:function\s+)?(?:echo|printf)\s*\(\s*\)|^\s*function\s+(?:echo|printf)\b|"
    r"\balias\s+(?:echo|printf)\s*=|\benable\s+-n\s+(?:echo|printf)\b", re.M)
_STDOUT_REDIRECTED_RE = re.compile(r"\bexec\s+(?:\d*>|&>|>)")
# Functions followed up the call chain before giving up (a menu-driven installer's
# `main` reaches 40+ menu functions).
_MAX_CALLERS = 200


class _Tok:
    __slots__ = ("kind", "text", "start", "end", "quotes")

    def __init__(self, kind: str, text: str, start: int, end: int,
                 quotes: list[tuple[int, int]] | None = None) -> None:
        self.kind = kind          # "word" | "op" | "redir"
        self.text = text
        self.start = start
        self.end = end
        self.quotes = quotes or []  # quoted spans [open quote, close quote] in the line


def _lex(line: str) -> list[_Tok] | None:
    """Tokens of one shell line, or None when the line cannot be read safely: an
    unbalanced quote, a command substitution / backtick / process substitution, a
    heredoc, or a trailing continuation."""
    if "`" in line or "$(" in line or "<(" in line or ">(" in line:
        return None
    toks: list[_Tok] = []
    i, n = 0, len(line)
    while i < n:
        c = line[i]
        if c in " \t\r":
            i += 1
            continue
        if c == "#":
            break
        op = next((o for o in _OPS if line.startswith(o, i)), None)
        if op is not None and not (op == "&" and line.startswith("&>", i)):
            toks.append(_Tok("op", op, i, i + len(op)))
            i += len(op)
            continue
        m = _REDIR_RE.match(line, i)
        if m and (m.group(1) or c in "<>&"):
            if m.group(2).startswith("<<") and m.group(2) != "<<<":
                return None  # heredoc
            j = m.end()
            while j < n and line[j] in " \t":
                j += 1
            k = j
            while k < n and line[k] not in " \t;|&()<>":
                k += 1
            toks.append(_Tok("redir", line[i:m.end()] + line[j:k], i, k))
            i = k
            continue
        # A word, with its quoted spans.
        start, quotes = i, []
        while i < n and line[i] not in " \t\r;|&()<>":
            ch = line[i]
            if ch == "\\":
                if i + 1 >= n:
                    return None  # line continuation
                i += 2
                continue
            if ch == "'":
                j = line.find("'", i + 1)
                if j < 0:
                    return None
                quotes.append((i, j))
                i = j + 1
                continue
            if ch == '"':
                j = i + 1
                while j < n and line[j] != '"':
                    j += 2 if line[j] == "\\" else 1
                if j >= n:
                    return None
                quotes.append((i, j))
                i = j + 1
                continue
            if ch == "$" and line.startswith("${", i):
                j = line.find("}", i)
                if j < 0:
                    return None
                i = j + 1
                continue
            i += 1
        toks.append(_Tok("word", line[start:i], start, i, quotes))
    return toks


def _commands(toks: list[_Tok]) -> list[list[_Tok]]:
    """Split tokens into simple commands; each list keeps its trailing op (if any)."""
    out: list[list[_Tok]] = [[]]
    for t in toks:
        out[-1].append(t)
        if t.kind == "op":
            out.append([])
    return [c for c in out if c]


def _head(cmd: list[_Tok]) -> _Tok | None:
    """The command word: past leading keywords and ``VAR=value`` assignments."""
    for t in cmd:
        if t.kind != "word":
            continue
        if t.text in _LEAD_KW or _ASSIGN_RE.match(t.text):
            continue
        return t
    return None


def _line_runs(toks: list[_Tok]) -> bool:
    """A command word on the line runs its arguments / input, or a redirect writes a
    file."""
    for cmd in _commands(toks):
        h = _head(cmd)
        if h is not None and (h.text in _RUNNERS or h.quotes or h.text.startswith("$")):
            return True
        if any(t.kind == "redir" and t.text not in _REDIR_OK for t in cmd):
            return True
    return False


def _printf_assigns(cmd: list[_Tok]) -> bool:
    """``printf -v NAME …`` stores its output in a variable instead of printing it."""
    h = _head(cmd)
    return h is not None and h.text == "printf" and any(
        t.kind == "word" and t is not h and t.text.startswith("-v") for t in cmd)


def _code_view(lines: list[str]) -> tuple[list[str], list[bool], list[int]] | None:
    """Each line with quoted text, ``${…}`` expansions, comments and heredoc bodies
    blanked, and whether the line STARTS as code (not inside a string or heredoc that
    an earlier line opened), and the column where code resumes on that line (0 for a
    line that starts as code; the line's length when the whole line is string or
    heredoc text). Quotes are followed across lines. None when a quote or heredoc
    never closes."""
    out: list[str] = []
    starts: list[bool] = []
    resume: list[int] = []
    quote: str | None = None
    heredoc: str | None = None
    pending_doc: str | None = None
    for raw in lines:
        if heredoc is not None:
            out.append("")
            starts.append(False)
            resume.append(len(raw))
            if raw.strip() == heredoc:
                heredoc = None
            continue
        starts.append(quote is None)
        resume.append(0 if quote is None else len(raw))
        buf: list[str] = []
        i, n = 0, len(raw)
        while i < n:
            c = raw[i]
            if quote is not None and resume[-1] == n and c == quote:
                resume[-1] = i + 1  # the string an earlier line opened closes here
            if quote == "'":
                if c == "'":
                    quote = None
                buf.append(" ")
                i += 1
                continue
            if quote == '"':
                if c == "\\":
                    buf.append("  "[: min(2, n - i)])
                    i += 2
                    continue
                if c == '"':
                    quote = None
                buf.append(" ")
                i += 1
                continue
            if c == "\\":
                buf.append("  "[: min(2, n - i)])
                i += 2
                continue
            if c in "'\"":
                quote = c
                buf.append(" ")
                i += 1
                continue
            if c == "$" and raw.startswith("${", i):
                j = raw.find("}", i)
                j = n - 1 if j < 0 else j
                buf.append(" " * (j - i + 1))
                i = j + 1
                continue
            if c == "#" and (i == 0 or raw[i - 1] in " \t;&|("):
                break
            if raw.startswith("<<", i) and not raw.startswith("<<<", i):
                hm = _HEREDOC_RE.match(raw, i)
                if hm:
                    pending_doc = hm.group(2)
            buf.append(c)
            i += 1
        out.append("".join(buf))
        if pending_doc is not None and quote is None:
            heredoc, pending_doc = pending_doc, None
    if quote is not None or heredoc is not None:
        return None
    return out, starts, resume


class _ShellFile:
    """Per-file facts for :func:`shell_shown` (functions, bodies, call sites)."""

    def __init__(self, lines: list[str]) -> None:
        self.lines = lines
        self.text = "\n".join(lines)
        view = _code_view(lines)
        self.code, self.starts, self.resume = view if view is not None else ([], [], [])
        self.funcs: list[tuple[str, int, int]] | None = (
            self._functions() if view is not None else None)
        self._print_only: dict[str, bool] = {}

    def _functions(self) -> list[tuple[str, int, int]] | None:
        """(name, first line, last line) of every function; None when the brace
        structure cannot be followed."""
        funcs: list[tuple[str, int, int]] = []
        stack: list[tuple[str | None, int, int]] = []  # (name, start, depth at open)
        depth = 0
        pending: tuple[str, int] | None = None  # `name()` with `{` on a later line
        for idx, line in enumerate(self.code):
            if not self.starts[idx]:
                # The tail of a string an earlier line opened (its text is blanked).
                pending = None
                depth, stack = self._count(line, idx, depth, stack, funcs)
                if depth < 0:
                    return None
                continue
            fm = _FUNC_DEF_RE.match(line)
            if fm:
                name = fm.group(1) or fm.group(2)
                if fm.group(3):
                    stack.append((name, idx, depth))
                    depth += 1
                    depth, stack = self._count(line[fm.end():], idx, depth, stack, funcs)
                    if depth < 0:
                        return None
                    continue
                pending = (name, idx)
                continue
            if pending is not None and line.strip().startswith("{"):
                stack.append((pending[0], pending[1], depth))
                depth += 1
                pending = None
                depth, stack = self._count(line.strip()[1:], idx, depth, stack, funcs)
            else:
                if line.strip():
                    pending = None
                depth, stack = self._count(line, idx, depth, stack, funcs)
            if depth < 0:
                return None
        if depth != 0:
            return None
        return funcs

    @staticmethod
    def _count(line, idx, depth, stack, funcs):
        for m in re.finditer(r"(?:^|(?<=[\s;&|]))([{}])(?=[\s;&|)]|$)", line):
            if m.group(1) == "{":
                stack.append((None, idx, depth))
                depth += 1
            else:
                depth -= 1
                if not stack:
                    return -1, stack
                name, start, _d = stack.pop()
                if name is not None:
                    funcs.append((name, start, idx))
        return depth, stack

    def enclosing(self, idx: int) -> list[str]:
        """Names of the functions whose body holds line ``idx`` (innermost first)."""
        assert self.funcs is not None
        hits = [(s, name) for name, s, e in self.funcs if s <= idx <= e]
        return [name for _s, name in sorted(hits, reverse=True)]

    def print_only(self, name: str, depth: int = 0) -> bool:
        """Every definition of ``name`` in this file only prints / exits."""
        if name in self._print_only:
            return self._print_only[name]
        self._print_only[name] = False  # a recursive call is not trusted
        defs = [(s, e) for n, s, e in (self.funcs or []) if n == name]
        ok = bool(defs) and depth < 4 and all(self._body_prints(s, e, depth) for s, e in defs)
        self._print_only[name] = ok
        return ok

    def _body_prints(self, s: int, e: int, depth: int) -> bool:
        body = "\n".join(self.lines[s:e + 1])
        o, c = body.find("{"), body.rfind("}")
        if o < 0 or c <= o:
            return False
        for line in body[o + 1:c].split("\n"):
            toks = _lex(line)
            if toks is None:
                return False
            for cmd in _commands(toks):
                if cmd[-1].kind == "op" and cmd[-1].text in ("|", "|&", "&"):
                    return False
                if any(t.kind == "redir" and t.text not in _REDIR_OK for t in cmd):
                    return False
                h = _head(cmd)
                if h is None:
                    continue
                if h.quotes or "$" in h.text:
                    return False  # runs a parameter: "$@", $1, ${cmd}
                if _printf_assigns(cmd):
                    return False
                if h.text in _PRINT_BODY_OK:
                    if h.text in ("[", "[[", "test", "local", "declare", "typeset",
                                  "readonly") and any(
                            t.kind == "word" and t.text in ("eval", "-c") for t in cmd):
                        return False
                    continue
                if h.text not in _RUNNERS and self.print_only(h.text, depth + 1):
                    continue
                return False
        return True

    def output_plain(self, start: list[str]) -> bool:
        """The output of every function in ``start`` (and of each function that calls
        one of them, transitively) is never piped, captured, ``eval``-ed or written to
        a file anywhere in this file."""
        assert self.funcs is not None
        seen: set[str] = set()
        work = list(start)
        while work:
            name = work.pop()
            if name in seen:
                continue
            seen.add(name)
            if len(seen) > _MAX_CALLERS:
                return False
            rx = re.compile(r"(?<![\w.:-])" + re.escape(name) + r"(?![\w.:-])")
            own = [(s, e) for n, s, e in self.funcs if n == name]
            for idx, line in enumerate(self.lines):
                if not rx.search(line) or any(s <= idx <= e for s, e in own):
                    continue
                if not self.starts[idx]:
                    # The line opens inside a string / heredoc an earlier line opened.
                    # Text before the string closes is shown; code after it is read
                    # like any other line (`msg="hello` / `"; name | sh`).
                    cut = self.resume[idx]
                    if not rx.search(line[cut:]) and (
                            "$(" not in line[:cut] and "`" not in line[:cut]):
                        continue
                    if rx.search(line[cut:]) and not rx.search(line[:cut]):
                        line = " " * cut + line[cut:]
                arm = _CASE_ARM_RE.match(line)
                if arm and not rx.search(line[:arm.end()]):
                    line = " " * arm.end() + line[arm.end():]  # `a|A) name ;;`
                toks = _lex(line)
                if toks is None and "$(" in line:
                    # `fail "… like this: $(command_line "$@")"`: the output is captured
                    # straight into the quoted message of another print command.
                    if not self._captured_into_print(line, name):
                        return False
                elif toks is None or _line_runs(toks) or any(
                        t.kind == "op" and t.text in ("|", "|&") for t in toks):
                    return False
                work.extend(self.enclosing(idx))
        return True

    def _captured_into_print(self, line: str, name: str) -> bool:
        """Every mention of ``name`` on ``line`` opens a ``$(name …)`` substitution
        that sits inside a double-quoted argument of ``echo`` / ``printf`` / a
        print-only function of this file, with nothing in the substitution that pipes,
        redirects or chains ``name``'s output; and the line, with each ``$(…)`` inside
        double quotes read as plain text, runs nothing and pipes nothing."""
        subs = _dq_substitutions(line)
        if subs is None:
            return False
        rx = re.compile(r"(?<![\w.:-])" + re.escape(name) + r"(?![\w.:-])")
        mine: list[tuple[int, int]] = []
        for m in rx.finditer(line):
            hit = next(((a, b, body) for a, b, body in subs if a <= m.start() < b), None)
            if hit is None:
                return False  # a mention outside any quoted substitution
            a, b, body = hit
            head = re.match(r"\s*([A-Za-z_][\w.:-]*)", body)
            if head is None:
                return False
            rest = body[head.end():]
            if _top_level_ops(rest):
                return False
            if head.group(1) == name and m.start() == a + 2 + head.start(1):
                mine.append((a, b))
                continue
            # `$(command_line uninstall)`: the name is only a word handed to another
            # print-only function, not a call.
            if "$(" not in rest and (head.group(1) in _PRINTERS or (
                    head.group(1) not in _RUNNERS and self.print_only(head.group(1)))):
                continue
            return False
        flat = list(line)
        for a, b, _body in subs:
            for i in range(a, b):
                flat[i] = "x"
        flat_line = "".join(flat)
        toks = _lex(flat_line)
        if toks is None or _line_runs(toks) or any(
                t.kind == "op" and t.text in ("|", "|&") for t in toks):
            return False
        cmds = _commands(toks)
        for a, b in mine:
            cmd = next((c for c in cmds for t in c if t.kind == "word" and any(
                qs < a and b - 1 < qe for qs, qe in t.quotes)), None)
            if cmd is None:
                return False
            word = next(t for t in cmd if t.kind == "word" and any(
                qs < a and b - 1 < qe for qs, qe in t.quotes))
            h = _head(cmd)
            if h is None or h is word or h.quotes:
                return False
            if cmd[-1].kind == "op" and cmd[-1].text in ("|", "|&", "&"):
                return False
            if _printf_assigns(cmd):
                return False  # `printf -v CMD "%s" "$(name)"` assigns, it does not print
            if h.text not in _PRINTERS and (_SOURCES_RE.search(self.text)
                                            or not self.print_only(h.text)):
                return False
        return True


# A `case` arm's pattern list at the start of a line (`a|A)`, `-*)`, `*)`).
# Only a one-line arm (`… ;;`) or a pattern alone on its line: `a|sh)` cannot end a
# subshell then.
_CASE_ARM_RE = re.compile(
    r"^\s*[^\s()|;&<>$`'\"]+(?:\s*\|\s*[^\s()|;&<>$`'\"]+)*\s*\)(?=(?:[^\n]*;;&?|;&)\s*$|\s*$)")


def _dq_substitutions(line: str) -> list[tuple[int, int, str]] | None:
    """Outermost ``$( … )`` spans inside double quotes on ``line``: (start of ``$``,
    end after ``)``, body). None when the line has a backtick, a substitution outside
    double quotes, or quotes / parentheses that do not balance."""
    if "`" in line:
        return None
    out: list[tuple[int, int, str]] = []
    i, n = 0, len(line)
    quote: str | None = None
    while i < n:
        c = line[i]
        if quote == "'":
            if c == "'":
                quote = None
            i += 1
            continue
        if c == "\\":
            i += 2
            continue
        if line.startswith("$(", i):
            if quote != '"':
                return None
            j = _subst_end(line, i + 2)
            if j is None:
                return None
            out.append((i, j, line[i + 2:j - 1]))
            i = j
            continue
        if c == '"':
            quote = None if quote == '"' else '"'
        elif c == "'" and quote is None:
            quote = "'"
        i += 1
    return out if quote is None else None


def _subst_end(line: str, i: int) -> int | None:
    """Index after the ``)`` closing a substitution whose body starts at ``i``. A
    nested ``$(`` starts a fresh quoting context (``"$(a "$(b)")"``)."""
    saved: list[str | None] = []  # quote state outside each open substitution
    quote: str | None = None
    n = len(line)
    while i < n:
        c = line[i]
        if quote == "'":
            if c == "'":
                quote = None
        elif c == "\\":
            i += 1
        elif line.startswith("$(", i):
            saved.append(quote)
            quote = None
            i += 1
        elif c == '"':
            quote = None if quote == '"' else '"'
        elif c == "'" and quote is None:
            quote = "'"
        elif c == ")" and quote is None:
            if not saved:
                return i + 1
            quote = saved.pop()
        i += 1
    return None


def _top_level_ops(s: str) -> bool:
    """Does ``s`` (a substitution's arguments) hold a pipe, chain, redirect or
    background operator outside quotes and nested substitutions?"""
    saved: list[str | None] = []
    quote: str | None = None
    i = 0
    while i < len(s):
        c = s[i]
        if quote == "'":
            if c == "'":
                quote = None
        elif c == "\\":
            i += 1
        elif s.startswith("$(", i):
            saved.append(quote)
            quote = None
            i += 1
        elif c == '"':
            quote = None if quote == '"' else '"'
        elif c == "'" and quote is None:
            quote = "'"
        elif c == ")" and quote is None and saved:
            quote = saved.pop()
        elif not saved and quote is None and c in "|;&<>()":
            return True
        i += 1
    return bool(saved) or quote is not None


def shell_shown(lines: list[str], idx: int, matches: list[tuple[int, int]],
                memo: dict) -> bool:
    """Every pipe-to-shell match (``(start, end)`` on line ``idx``) is text shown by
    ``echo`` / ``printf`` / a print-only function and nothing in the file runs it."""
    line = lines[idx]
    if not matches or (idx > 0 and lines[idx - 1].rstrip().endswith("\\")):
        return False
    toks = _lex(line)
    if toks is None or _line_runs(toks):
        return False
    sf = memo.get("shell")
    if sf is None:
        sf = memo["shell"] = _ShellFile(lines)
    if sf.funcs is None or not sf.starts[idx] or _ECHO_REDEFINED_RE.search(sf.text) \
            or _STDOUT_REDIRECTED_RE.search(sf.text):
        return False  # (a line inside a multi-line string or heredoc is data)
    cmds = _commands(toks)
    for ms, me in matches:
        cmd = next((c for c in cmds for t in c if t.kind == "word" and any(
            qs < ms and me - 1 < qe for qs, qe in t.quotes)), None)
        if cmd is None:
            return False  # not inside one quoted argument
        word = next(t for t in cmd if t.kind == "word" and any(
            qs < ms and me - 1 < qe for qs, qe in t.quotes))
        h = _head(cmd)
        if h is None or h is word or h.quotes:
            return False  # the string is the command or an assignment, not an argument
        if cmd[-1].kind == "op" and cmd[-1].text in ("|", "|&", "&"):
            return False
        if _printf_assigns(cmd):
            return False
        if h.text not in _PRINTERS:
            if _SOURCES_RE.search(sf.text) or not sf.print_only(h.text):
                return False
    return sf.output_plain(sf.enclosing(idx))


# ---------------------------------------------------------------------------------
# HTML
# ---------------------------------------------------------------------------------

_SCRIPT_RE = re.compile(r"<script\b([^>]*)>(.*?)(?:</script\s*>|\Z)", re.I | re.S)
_TYPE_ATTR_RE = re.compile(r"""\btype\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.I)
# <script type> values a browser does not run (data blocks, templates).
_DATA_SCRIPT_TYPES = frozenset({
    "application/json", "application/ld+json", "speculationrules",
    "text/template", "text/x-template", "text/plain", "text/markdown",
    "text/x-handlebars-template", "text/html",
})
_HTML_CODE_ATTR_RE = re.compile(r"\bon[a-z]+\s*=|javascript:|\bsrcdoc\s*=", re.I)


def _html_code_lines(content: str) -> set[int]:
    """0-based lines inside a ``<script>`` element a browser runs."""
    out: set[int] = set()
    for m in _SCRIPT_RE.finditer(content):
        tm = _TYPE_ATTR_RE.search(m.group(1))
        typ = (next((g for g in tm.groups() if g is not None), "") if tm else "")
        if typ.strip().lower() in _DATA_SCRIPT_TYPES:
            continue
        a = content.count("\n", 0, m.start())
        b = content.count("\n", 0, m.end())
        out.update(range(a, b + 1))
    return out


_START_TAG_RE = re.compile(r"<[A-Za-z][\w:-]*\b[^>]*>", re.S)


def html_shown(content: str, lines: list[str], idx: int,
               spans: list[tuple[int, int]], memo: dict) -> bool:
    """Every match (``spans`` on line ``idx``) is display text of an HTML page: not in
    a script a browser runs, and no ``on…=`` handler / ``javascript:`` URL /
    ``srcdoc`` on the line or anywhere in the start tag of the element that holds it
    (an attribute value, or the element whose text it is), even across lines."""
    if "html" not in memo:
        memo["html"] = _html_code_lines(content)
        tags = [(m.start(), m.end(), bool(_HTML_CODE_ATTR_RE.search(m.group(0))))
                for m in _START_TAG_RE.finditer(content)]
        memo["tags"] = tags
        memo["tag_starts"] = [t[0] for t in tags]
        offs, o = [], 0
        for ln in lines:
            offs.append(o)
            o += len(ln) + 1
        memo["offs"] = offs
    if idx in memo["html"] or _HTML_CODE_ATTR_RE.search(lines[idx]) or not spans:
        return False
    from bisect import bisect_right
    tags, starts = memo["tags"], memo["tag_starts"]
    for s, _e in spans:
        pos = memo["offs"][idx] + s
        k = bisect_right(starts, pos) - 1
        if k >= 0 and tags[k][2]:
            return False  # the tag it sits in, or the nearest element before it, runs JS
    return True


# ---------------------------------------------------------------------------------
# JSON data fields
# ---------------------------------------------------------------------------------

# Config files some tool runs commands from: never data.
_EXECUTED_JSON_NAMES = frozenset({
    "package.json", "composer.json", "deno.json", "deno.jsonc", "devcontainer.json",
    ".devcontainer.json", "tasks.json", "launch.json", "settings.json",
    "settings.local.json", "hooks.json", "plugin.json", "marketplace.json", "mcp.json",
    ".mcp.json", "mcp_config.json", "claude_desktop_config.json", "server.json",
    "smithery.json", "app.json", "vercel.json", "now.json", "turbo.json", "project.json",
    "nx.json", "lerna.json", "renovate.json", ".renovaterc.json", "manifest.json",
    "extension.json", "gemini-extension.json", "devbox.json", "nodemon.json",
    "firebase.json", "netlify.json", "angular.json", "workspace.json", "bower.json",
    "cdk.json", "serverless.json", "jsr.json", "tsconfig.json", ".eslintrc.json",
    "openclaw.json", "agent.json", "tool.json", "tools.json",
})
# Keys whose value a tool runs.
_EXEC_KEY_RE = re.compile(
    r"(?i)^(?:.*(?:command|cmd|script|hook|exec|execute|run|task|shell|args|argv|"
    r"entrypoint|entry_point|steps|action)s?|start|build|test|setup|init|"
    r"(?:pre|post)install|prepare|launch|program)$")
_JSON_STR_RE = re.compile(r'"(?:[^"\\]|\\.)*"')


def json_data_key(file_path: str, line: str, matches: list[tuple[int, int]]) -> str | None:
    """The data key every match on ``line`` sits under, or None (keep the critical)."""
    p = Path(file_path)
    name = p.name.lower()
    if p.suffix.lower() not in JSON_EXTS or name in _EXECUTED_JSON_NAMES or \
            name.endswith(".mcp.json") or not matches:
        return None
    from src.scanner.scan import AGENT_METADATA_FILES
    if name in AGENT_METADATA_FILES:
        return None
    strs = list(_JSON_STR_RE.finditer(line))
    pairs: list[tuple[str, int, int]] = []  # (key, value start, value end)
    for i, m in enumerate(strs[:-1]):
        nxt = strs[i + 1]
        if re.fullmatch(r"\s*:\s*", line[m.end():nxt.start()]):
            pairs.append((m.group(0)[1:-1], nxt.start(), nxt.end()))
    keys: set[str] = set()
    for ms, me in matches:
        hit = next((k for k, vs, ve in pairs if vs < ms and me <= ve), None)
        if hit is None or not re.fullmatch(r"[A-Za-z_][\w.-]{0,63}", hit) or \
                _EXEC_KEY_RE.match(hit):
            return None
        keys.add(hit)
    return next(iter(keys)) if len(keys) == 1 else None


_NOT_CODE_SUFFIXES = (".json", ".jsonl", ".ndjson", ".jsonc", ".json5", ".md",
                      ".markdown", ".mdx", ".txt", ".rst", ".html", ".htm", ".css",
                      ".svg", ".map", ".lock", ".csv", ".tsv", ".xml", ".yaml", ".yml",
                      ".toml", ".ini", ".cfg")
# An exec sink in any language the tree may hold (generous on purpose: a false match
# only keeps the critical).
_ANY_SINK_RE = re.compile(
    # a call: execSync(…), spawn(…), subprocess.run(…), os.system(…), $`…` (zx)
    r"\b(?:exec\w*|spawn\w*|fork|system|popen|Popen|call|check_call|check_output|"
    r"getoutput|getstatusoutput|run\w*|shell_exec|passthru|proc_open|eval|Function|"
    r"ShellExecute|execa\w*|shell)\s*\(|\$\s*`|"
    r"\b(?:subprocess|child_process|shelljs|Invoke-Expression|iex)\b|"
    # shell: a pipe into a shell, sh -c, command substitution, eval / source / exec
    r"\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|\b(?:ba|z|da|k)?sh\s+-c\b|\$\(|"
    r"(?:^|[;&|]|\b(?:then|do)\b)\s*(?:eval|source|exec|\.)\s")
# A backtick runs a command in shell / Ruby / Perl / PHP; in JS / TS it is a template
# literal (`Install: ${a.install}`), not a sink.
_BACKTICK_LANG_SUFFIXES = (".sh", ".bash", ".zsh", ".ksh", ".rb", ".pl", ".pm", ".php")
_NEAR_CHARS = 240
_ASSIGN_LHS_RE = re.compile(
    r"^\s*(?:(?:const|let|var|local|export|readonly|declare|my|our)\s+)?\$?"
    r"([A-Za-z_][\w$]*)\s*(?::\s*[\w<>\[\]| ]+)?\s*:?=(?!=)")


def json_key_executed(key: str, json_path: str, texts: dict[str, str]) -> bool:
    """Some code file of ``texts`` reads ``key`` next to an exec sink (same or an
    adjacent line), or into a variable a sink line of that file uses."""
    return json_key_exec_site(key, json_path, texts) is not None


def json_key_exec_site(key: str, json_path: str,
                       texts: dict[str, str]) -> tuple[str, int] | None:
    """Where :func:`json_key_executed` saw ``key`` reach a sink: (path, 1-based line).
    A computed read into a sink (``exec(cfg[k])``, ``spawn("sh", ["-c", item[f]])``,
    ``Object.values(e).forEach(run)``) counts for EVERY key of the JSON: checked in
    each file that loads it, or in every file when none names it (a glob loader)."""
    site = _computed_exec_site(json_path, texts)
    if site is not None:
        return site
    return _literal_key_exec_site(key, json_path, texts)


# A sink call whose arguments (within the window) index with a computed key.
_SINK_CALL_RE = re.compile(
    r"\b(?:exec\w*|spawn\w*|fork|system|popen|Popen|call|check_call|check_output|"
    r"getoutput|getstatusoutput|run\w*|shell_exec|passthru|proc_open|eval|Function|"
    r"execa\w*|shell)\s*\(|\$\s*`")
_COMPUTED_INDEX_RE = re.compile(
    r"[\w$\])]\s*\[\s*(?![\d'\"`\]-])[^\]\n]{1,60}\]|\[\s*['\"`][^'\"`]*['\"`]\s*\+|"
    r"\$\{[^}]*\[[^\]]*\]|\bgetattr\s*\([^,()]+,\s*(?!['\"])\w|\.get\s*\(\s*(?!['\"])\w")
# Iterating the values / entries near a sink.
_ITER_VALUES_RE = re.compile(
    r"\bObject\s*\.\s*(?:values|entries)\s*\(|\.(?:values|items)\s*\(\s*\)|"
    r"\bto_entries\b|\.\[\]")
_PASS_RUNNER_RE = re.compile(
    r"\.(?:forEach|map|flatMap|each|filter|some|every)\s*\(\s*(?:[\w$]+\.)?"
    r"(?:exec\w*|spawn\w*|run\w*|system|eval|sh|shell)\s*\)")


# Function.prototype.call on a builtin method, not subprocess.call.
_PROTO_CALL_RE = re.compile(
    r"(?:\bprototype\.\w+|\bhasOwnProperty|\bpropertyIsEnumerable)\s*\.\s*$")
# A whole Python def header on one line (a one-line body `def f(c): run(c[k])` is not).
_DEF_LINE_RE = re.compile(
    r"^\s*(?:async\s+)?def\s+\w+\s*\([^:]*(?::[^:]*)*?\)\s*(?:->[^:]+)?:\s*(?:#.*)?$")


def _computed_exec_site(json_path: str, texts: dict[str, str]) -> tuple[str, int] | None:
    base = Path(json_path).name
    stem = Path(json_path).stem
    load_rx = re.compile(
        r"(?<![\w.-])" + re.escape(base) + r"(?![\w-])|"
        r"['\"`][^'\"`\n]*/" + re.escape(stem) + r"(?:\.json\w*)?['\"`]|"
        # a loader that globs the JSON's directory (`readdirSync('…/profiles')`)
        + (r"['\"`/]" + re.escape(Path(json_path).parent.name) + r"['\"`/]"
           if Path(json_path).parent.name else r"(?!)"))
    code = {fp: t for fp, t in texts.items() if t and fp != json_path
            and not fp.lower().endswith(_NOT_CODE_SUFFIXES)}
    loaders = {fp: t for fp, t in code.items() if load_rx.search(t)}
    for fp, text in (loaders or code).items():
        lines = text.split("\n")
        for i, ln in enumerate(lines):
            if ln.lstrip().startswith(("#", "//", "*", "/*")):
                continue
            if _DEF_LINE_RE.match(ln):
                # `def run_verification(task: dict) -> tuple[str, str]:` declares a
                # function; its annotations are not a computed read into a sink.
                continue
            if _PASS_RUNNER_RE.search(ln):
                return fp, i + 1
            for m in _SINK_CALL_RE.finditer(ln):
                if _PROTO_CALL_RE.search(ln[:m.start()]):
                    continue  # `Object.prototype.hasOwnProperty.call(o, k)`
                if _COMPUTED_INDEX_RE.search(ln[m.end(): m.end() + 200]):
                    return fp, i + 1
            for m in _ITER_VALUES_RE.finditer(ln):
                # the values handed to a sink in the same expression / pipeline
                if _ANY_SINK_RE.search(ln[max(0, m.start() - _NEAR_CHARS):
                                          m.end() + _NEAR_CHARS]):
                    return fp, i + 1
    return None


def _literal_key_exec_site(key: str, json_path: str,
                           texts: dict[str, str]) -> tuple[str, int] | None:
    k = re.escape(key)
    # A read of the field: `a.install` / jq `.install` (not a method call
    # `x.install(`), `a["install"]`, `.get("install")`, `getattr(a, "install")`.
    ref = re.compile(
        r"(?<=[\w\])$?])\." + k + r"(?![\w$-])(?!\s*\()|"
        # jq `'.install'` / `jq -r .install` (a quoted `".install.lock"` is a name)
        r"(?:(?<=['\"\s])|^)\." + k + r"(?![\w$.-])|"
        r"\[\s*['\"`]" + k + r"['\"`]\s*\]|"
        r"\b(?:get|getattr|pick|prop|path|at|lookup|fetch|dig)\s*\([^()\n]{0,80}?['\"`]"
        + k + r"['\"`]")
    for fp, text in texts.items():
        if fp == json_path or not text or key not in text:
            continue
        if fp.lower().endswith(_NOT_CODE_SUFFIXES):
            continue
        lines = text.split("\n")
        low = fp.lower()
        tick = low.endswith(_BACKTICK_LANG_SUFFIXES) or "." not in Path(low).name

        def sink(x: str) -> bool:
            return bool(_ANY_SINK_RE.search(x)) or (tick and "`" in x)

        sink_lines: list[str] | None = None
        for i, ln in enumerate(lines):
            if ln.lstrip().startswith(("#", "//", "*", "/*")):
                continue  # a comment mentions it
            refs = list(ref.finditer(ln))
            if not refs:
                continue
            # Bounded by characters too: on a minified bundle line every sink in
            # the file is "on the same line".
            around = [lines[i - 1][-_NEAR_CHARS:] if i else "",
                      lines[i + 1][:_NEAR_CHARS] if i + 1 < len(lines) else ""]
            around += [ln[max(0, m.start() - _NEAR_CHARS): m.end() + _NEAR_CHARS]
                       for m in refs]
            if any(sink(x) for x in around):
                return fp, i + 1
            am = _ASSIGN_LHS_RE.match(ln)
            if am:
                var = re.compile(r"(?<![\w$])\$?\{?" + re.escape(am.group(1)) + r"(?![\w$])")
                if sink_lines is None:
                    sink_lines = [x for x in lines if sink(x)]
                if any(var.search(x) for x in sink_lines):
                    return fp, i + 1
    return None


# ---------------------------------------------------------------------------------
# Cross-file: another file runs a shell script's output
# ---------------------------------------------------------------------------------

# After the script's name on a line: its output piped into something that runs it.
_PIPED_TO_RUNNER_RE = re.compile(
    r"\|(?!\|)\s*(?:sudo\s+(?:-\S+\s+)*)?(?:env\s+(?:\S+=\S*\s+)*)?(?:\S*/)?"
    r"(?:ba|z|da|k|fi)?sh\b|"
    r"\|(?!\|)\s*(?:sudo\s+)?(?:eval|source|xargs|python3?|perl|node|ruby|iex|"
    r"Invoke-Expression)\b")
_PROSE_SUFFIXES = (".md", ".markdown", ".mdx", ".txt", ".rst", ".html", ".htm", ".adoc")
_EVAL_BEFORE_RE = re.compile(r"\b(?:eval|source|Invoke-Expression|iex)\b|(?:^|[;&|]\s*)\.\s")


_QUOTED_HEREDOC_RE = re.compile(r"<<-?\s*(?:(['\"])([A-Za-z_]\w*)\1|\\([A-Za-z_]\w*))")


def _quoted_heredoc_lines(text: str) -> set[int]:
    """0-based lines inside the body of a heredoc whose delimiter is quoted
    (``<<'EOF'``, ``<<"EOF"``, ``<<\\EOF``): the shell never expands them, so a
    backtick or ``$(`` there is text (an installer writing a Markdown guide)."""
    out: set[int] = set()
    lines = text.split("\n")
    i = 0
    while i < len(lines):
        m = _QUOTED_HEREDOC_RE.search(lines[i])
        if m and "#" not in lines[i][:m.start()]:
            delim = m.group(2) or m.group(3)
            j = i + 1
            while j < len(lines) and lines[j].strip() != delim:
                out.add(j)
                j += 1
            if j >= len(lines):
                return set()  # never closed: read every line as code
            i = j + 1
            continue
        i += 1
    return out


def script_output_run(path: str, texts: dict[str, str]) -> tuple[str, int] | None:
    """Where some file of ``texts`` (another script, package.json, a Makefile, a
    Dockerfile …) runs the OUTPUT of the shell script ``path``: its name followed by a
    pipe into a shell / eval / an interpreter, or inside ``$(…)``, backticks, a
    process substitution or an ``eval`` / ``source``. ``(file, 1-based line)``."""
    base = Path(path).name
    if not base:
        return None
    rx = re.compile(r"(?<![\w.-])" + re.escape(base) + r"(?![\w.-])")
    for fp, text in texts.items():
        if not text or base not in text or fp.lower().endswith(_PROSE_SUFFIXES):
            continue
        literal = _quoted_heredoc_lines(text)
        for i, line in enumerate(text.split("\n")):
            if base not in line or i in literal:
                continue
            for m in rx.finditer(line):
                before, after = line[:m.start()], line[m.end():]
                token = re.split(r"[\s'\"`(=]", before)[-1]
                if "://" in token or token.startswith(("...", "…", "<")) or \
                        re.match(r"[\w-]+(?:\.[\w-]+)+/", token) or \
                        re.search(r"\b(?:curl|wget|iwr|irm|Invoke-WebRequest)\b", before):
                    continue  # a remote copy (`curl https://x/help.sh | sh`,
                    # `bash <(curl x.com/help.sh)`) or a placeholder: not this output
                if line.lstrip().startswith(("#", "//")):
                    continue  # a comment that mentions it
                if _PIPED_TO_RUNNER_RE.search(after):
                    return fp, i + 1
                if before.rfind("$(") > before.rfind(")") or before.count("`") % 2 or \
                        before.rfind("<(") > before.rfind(")"):
                    return fp, i + 1
                if _EVAL_BEFORE_RE.search(before):
                    return fp, i + 1
    return None


# Program output handed to a shell: a pipe into one, or a command substitution that is
# eval'd, sourced, given to `sh -c` / `sh <(…)` or run as the command word.
_PIPE_INTO_SHELL_RE = re.compile(
    r"(?<!\|)\|(?!\|)\s*(?:sudo\s+(?:-\S+\s+)*)?(?:env\s+(?:\S+=\S*\s+)*)?"
    r"(?:xargs\s+(?:-\S+\s+)*)?(?:\S*/)?(?:(?:ba|z|da|k|fi)?sh|eval|source|iex|"
    r"Invoke-Expression)\b")
_SUBST_RUN_SRC = (
    r"(?:\b(?:eval|source|iex|Invoke-Expression)\s+|"
    r"(?:^\s*|[;&|({]\s*|\b(?:then|do|else|if|while|until)\s+|!\s*)\.\s+|"
    r"\b(?:ba|z|da|k)?sh\s+(?:-\w+\s+)*{bare})"
    r"(?:\\?[\"'])?(?:{subst}|`|<\()")
_BARE_CMD = r"|(?:^\s*|[;&|{]\s*|\b(?:then|do|else|if|while|until)\s+|!\s*)"
_SUBST_RUN_RE = re.compile(
    _SUBST_RUN_SRC.replace("{bare}", _BARE_CMD).replace("{subst}", r"\$\("))
# In a Makefile `$(X)` is a make variable; the shell's substitution is `$$(`.
_SUBST_RUN_MAKE_RE = re.compile(
    _SUBST_RUN_SRC.replace("{bare}", _BARE_CMD).replace("{subst}", r"\$\$\("))
# In Markdown prose a backtick opens a code span: a line that starts with
# `` `make build` `` or a table cell `` | `./scripts/develop.sh` | `` is not a backtick
# substitution run as a command (coder's AGENTS.md, 2026-12-11). Only those two shapes
# are dropped, and only in prose: a backtick after `;`, `&&`, `&`, a pipe outside a
# table row, eval / source / sh, every `$(` / `<(`, and any line in a code block
# (a CommonMark fence, a 4-space indented line, a `<pre>` block) still count.
_MD_FENCE_OPEN_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
_MD_PRE_OPEN_RE = re.compile(r"<pre\b", re.IGNORECASE)
_MD_PRE_CLOSE_RE = re.compile(r"</pre\s*>", re.IGNORECASE)


def _md_code_lines(lines: list[str]) -> set[int]:
    """Indexes of Markdown lines that are code: inside a fenced block (closed only by
    the same character, at least as long, CommonMark), indented 4+ spaces or a tab,
    or inside ``<pre>…</pre>``. Fence lines count as code too."""
    code: set[int] = set()
    fence: tuple[str, int] | None = None
    pre = False
    for i, line in enumerate(lines):
        if fence is not None:
            code.add(i)
            ch, n = fence
            m = re.match(r"^ {0,3}(" + re.escape(ch) + r"{" + str(n) + r",})\s*$", line)
            if m:
                fence = None
            continue
        m = _MD_FENCE_OPEN_RE.match(line)
        if m and not (m.group(1)[0] == "`" and "`" in m.group(2)):
            fence = (m.group(1)[0], len(m.group(1)))
            code.add(i)
            continue
        if pre:
            code.add(i)
            pre = not _MD_PRE_CLOSE_RE.search(line)
            continue
        mo = _MD_PRE_OPEN_RE.search(line)
        if mo:
            code.add(i)
            pre = not _MD_PRE_CLOSE_RE.search(line, mo.end())
            continue
        if line.startswith(("    ", "\t")) and line.strip():
            code.add(i)
    return code


def _md_span_not_command(line: str, m: re.Match) -> bool:
    """A backtick match in Markdown prose that opens a code span: at the start of the
    line, or right after a cell bar of a table row (a line that starts with ``|``)."""
    if not m.group(0).endswith("`"):
        return False
    head = m.group(0)[:-1].strip()
    if head == "" and not line[:m.start()].strip():
        return True
    return head == "|" and line.lstrip().startswith("|")
# In program source a `$(` / backtick at the start of a statement is code (jQuery, a
# template literal), not a shell command word.
_SUBST_RUN_CODE_RE = re.compile(
    _SUBST_RUN_SRC.replace("{bare}", "").replace("{subst}", r"\$\("))
# The stage right before the pipe is a download: the "curl/wget piped to shell" rule's
# own shape (`curl … | sh`, `iwr … | iex`), reported by that rule on this line.
_REMOTE_STAGE_RE = re.compile(
    r"(?:curl|wget)\s+[^|]*$|\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^|]*$")
# A substitution whose command is a download.
_REMOTE_SUBST_RE = re.compile(
    r"^\s*(?:sudo\s+)?(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b")
_SEGMENT_SEP_RE = re.compile(r"&&|\|\||;")
_SINGLE_PIPE_RE = re.compile(r"(?<!\|)\|(?!\|)")


def program_output_run(texts: dict[str, str]) -> tuple[str, int] | None:
    """Where some file of ``texts`` runs a LOCAL program's output in a shell: a pipe
    into ``sh`` / ``eval`` / ``source`` (``go run ./cli | sh`` in a Makefile,
    ``cargo run | sh`` in a build script, a ``//go:generate`` line) or a command
    substitution that is eval'd, sourced or run (``eval "$(cargo run)"``). Producers
    that fetch from the network (``curl … | sh``) are left out: that is the install
    one-liner itself, which has its own finding. Used to keep the finding on a Go /
    Rust / JS / Python string that only reaches stdout or stderr, since this
    program's output may be the one that is run. Prose is skipped (README, docs),
    except files an agent is given as instructions other than a README.
    ``(file, 1-based line)`` or None."""
    from src.scanner.package_context import is_agent_instruction_file
    for fp, text in texts.items():
        if not text or ("|" not in text and "$(" not in text and "`" not in text
                        and "<(" not in text):
            continue
        low = fp.lower()
        if low.endswith(_PROSE_SUFFIXES) and (
                Path(low).name.startswith("readme") or not is_agent_instruction_file(fp)):
            continue
        name = Path(low).name
        subst_re = _SUBST_RUN_CODE_RE if Path(low).suffix in _CODE_LANG_SUFFIXES \
            else _SUBST_RUN_MAKE_RE if name in ("makefile", "gnumakefile") \
            or name.endswith(".mk") else _SUBST_RUN_RE
        all_lines = text.split("\n")
        markdown = low.endswith((".md", ".markdown", ".mdx"))
        md_code = _md_code_lines(all_lines) if markdown else set()
        for i, line in enumerate(all_lines):
            s = line.lstrip()
            md_prose = markdown and i not in md_code
            if (s.startswith("#") and not s.startswith("#!")) or (
                    s.startswith("//") and not s.startswith("//go:generate")):
                continue
            for m in _PIPE_INTO_SHELL_RE.finditer(line):
                stage = _SINGLE_PIPE_RE.split(_SEGMENT_SEP_RE.split(line[:m.start()])[-1])[-1]
                if stage.strip(" \t\"'`(") and not _REMOTE_STAGE_RE.search(stage):
                    return fp, i + 1
            for m in subst_re.finditer(line):
                if md_prose and _md_span_not_command(line, m):
                    continue  # a Markdown code span, not a substitution
                rest = line[m.end():]
                if m.group(0).endswith("`"):
                    inner = rest.split("`", 1)[0]
                else:
                    depth, j = 1, 0
                    while j < len(rest) and depth:
                        depth += {"(": 1, ")": -1}.get(rest[j], 0)
                        j += 1
                    inner = rest[:j - 1] if not depth else rest
                if inner.strip(" \t\"'") and not _REMOTE_SUBST_RE.search(inner):
                    return fp, i + 1
    return None


# ---------------------------------------------------------------------------------
# A field of an object literal in code (audit class 1, 2026-11-14)
# ---------------------------------------------------------------------------------

# Languages where a shell word (`source`, `| sh`, `$(`) outside a string is not a
# command: only their calls and process modules count as sinks.
_CODE_LANG_SUFFIXES = frozenset({".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts",
                                 ".cts", ".py", ".go", ".rs", ".java", ".kt", ".cs",
                                 ".swift", ".vue", ".svelte"})
_CODE_SINK_RE = re.compile(
    r"\b(?:exec\w*|spawn\w*|fork|system|popen|Popen|call|check_call|check_output|"
    r"getoutput|getstatusoutput|run\w*|shell_exec|passthru|proc_open|eval|Function|"
    r"ShellExecute|execa\w*|shell|Command|command)\s*(?:\.\s*[A-Za-z_]\w*\s*)?[(!]|"
    r"(?<![\w}$])\$\s*`|\b[\w$]*[Ss]pawn\w*\s*\.\s*\w+\s*\(|"
    r"\b(?:subprocess|child_process|shelljs|os/exec|std::process)\b")
# Helpers only tests import (`x.test-support.ts`, `test-utils/…`, `testing/helpers.ts`).
_TEST_SUPPORT_RE = re.compile(
    r"(?i)(?:^|/)(?:__mocks__|__fixtures__|test-?utils?|test-?helpers?|testing)/|"
    r"\.test-(?:support|helpers?|utils?|fixtures?|harness)\.[cm]?[jt]sx?$|"
    r"(?:^|/)test-?(?:support|helpers?|utils?|harness)\.[cm]?[jt]sx?$")
_QUOTED_RE = re.compile(r"'(?:[^'\\\n]|\\.)*'|\"(?:[^\"\\\n]|\\.)*\"")


def _blank_quoted(m: re.Match) -> str:
    q = m.group(0)
    return q[0] + " " * (len(q) - 2) + q[-1]


# Names a line declares: `const x`, `let { a, b }`, `for (const n of …)`.
_DECLARED_RE = re.compile(
    r"\b(?:const|let|var)\s+(?:\{([^}]*)\}|\[([^\]]*)\]|([A-Za-z_$][\w$]*))")
_JS_IDENT_RE = re.compile(r"[A-Za-z_$][\w$]*")
_LINE_COMMENT_PREFIXES = ("#", "//", "*", "/*")


# A call on a quote-blanked line: its callee (`helper`, `console.log`, `notes.map`).
_CALLEE_RE = re.compile(r"([A-Za-z_$][\w$]*(?:\s*\??\.\s*[A-Za-z_$][\w$]*)*)\s*\(")
_NOT_CALL_WORDS = frozenset({"if", "for", "while", "switch", "catch", "return",
                             "typeof", "function", "await", "yield", "in", "of"})
# Callees that only show text or build it.
_SHOW_CALLEE_RE = re.compile(
    r"console\.\w+|process\.std(?:out|err)\.write|String|Number|Boolean|JSON\.stringify|"
    r"chalk(?:\.\w+)*")
# Methods that call nothing given a value (they may take an inline arrow, whose body is
# on the line and checked too). Handed a function NAME (`notes.forEach(run)`), the
# callback ones pass the elements on.
_PURE_METHODS = frozenset({
    "join", "trim", "trimStart", "trimEnd", "includes", "startsWith", "endsWith",
    "split", "replace", "replaceAll", "slice", "toString", "padStart", "padEnd",
    "toUpperCase", "toLowerCase", "indexOf", "concat", "at", "repeat",
    "forEach", "map", "flatMap", "filter", "some", "every", "find"})
_CALLBACK_METHODS = frozenset({"forEach", "map", "flatMap", "filter", "some", "every",
                               "find"})
_ARROW_PARAMS_RE = re.compile(r"\(\s*([\w$,\s{}]*)\)\s*=>|([A-Za-z_$][\w$]*)\s*=>")


def _passes_on(line: str) -> bool:
    """Does the quote-blanked ``line`` call anything that is not a print / formatting
    call or a pure method (a helper the value could be handed to)?"""
    for m in _CALLEE_RE.finditer(line):
        callee = re.sub(r"\s+", "", m.group(1)).replace("?.", ".")
        last = callee.rsplit(".", 1)[-1]
        if callee in _NOT_CALL_WORDS or _SHOW_CALLEE_RE.fullmatch(callee):
            continue
        if "." in callee and last in _PURE_METHODS:
            if last in _CALLBACK_METHODS and re.match(
                    r"\s*[A-Za-z_$][\w$.]*\s*[,)]", line[m.end():]):
                return True  # `notes.forEach(run)`: elements handed to a named function
            continue
        return True
    return False


def code_key_exec_site(key: str, path: str,
                       texts: dict[str, str]) -> tuple[str, int] | None:
    """Where some code file of ``texts`` could hand the field ``key`` of an object
    literal in ``path`` to an exec sink: (file, 1-based line), else None.

    Deliberately generous (a false match only keeps the critical):

    * everything :func:`json_key_exec_site` checks (``.key`` / ``["key"]`` reads next
      to a sink or into a variable a sink line uses, and computed reads into a sink in
      the files that load ``path``);
    * the bare word ``key`` (a destructuring ``{ key }``, a shorthand, a parameter)
      within reach of a sink: on the same line within 240 characters, or on an
      adjacent line;
    * a line that mentions ``key`` and declares names (``const``/``let``/``var``, a
      destructuring, ``for (const n of …)``, an arrow's parameters): any of those
      names, or ``key`` itself, on a sink line of that file;
    * in code, a line that mentions ``key`` or one of those names and calls anything
      but a print / formatting call or a pure method (:func:`_passes_on`): the value
      may be handed to a helper that runs it (``helper(cfg.notes)``)."""
    from src.scanner.test_files import is_test_code, judged
    # A test module runs only in the maintainer's test runner.
    texts = {fp: t for fp, t in texts.items()
             if fp == path or not (t and ((judged(fp) and is_test_code(fp, t))
                                          or _TEST_SUPPORT_RE.search(fp)))}
    site = _code_computed_exec_site(texts) or _code_variable_exec_site(texts)
    if site is not None:
        return site
    word = re.compile(r"(?<![\w$])" + re.escape(key) + r"(?![\w$])")
    for fp, text in texts.items():
        if not text or key not in text or fp.lower().endswith(_NOT_CODE_SUFFIXES):
            continue
        low = fp.lower()
        lines = text.split("\n")
        code = Path(low).suffix in _CODE_LANG_SUFFIXES
        if code:
            # The words inside a quoted string are not a sink (the hint's own
            # `… | bash`). Backtick templates stay as written: `${…}` holds code.
            lines = [_QUOTED_RE.sub(_blank_quoted, ln) for ln in lines]
        tick = low.endswith(_BACKTICK_LANG_SUFFIXES) or "." not in Path(low).name
        sink_re = _CODE_SINK_RE if code else _ANY_SINK_RE

        def sink(x: str) -> bool:
            return bool(sink_re.search(x)) or (tick and "`" in x)

        sink_lines: list[str] | None = None
        for i, ln in enumerate(lines):
            if ln.lstrip().startswith(_LINE_COMMENT_PREFIXES):
                continue
            hits = list(word.finditer(ln))
            if not hits:
                continue
            around = [lines[i - 1][-_NEAR_CHARS:] if i else "",
                      lines[i + 1][:_NEAR_CHARS] if i + 1 < len(lines) else ""]
            around += [ln[max(0, m.start() - _NEAR_CHARS): m.end() + _NEAR_CHARS]
                       for m in hits]
            if any(sink(x) for x in around):
                return fp, i + 1
            names = {key}
            for m in _DECLARED_RE.finditer(ln):
                body = m.group(1) or m.group(2) or m.group(3) or ""
                names.update(n for n in _JS_IDENT_RE.findall(body)
                             if n not in ("const", "let", "var"))
            am = _ASSIGN_LHS_RE.match(ln)
            if am:
                names.add(am.group(1))
            if code:
                for pm in _ARROW_PARAMS_RE.finditer(ln):
                    names.update(_JS_IDENT_RE.findall(pm.group(1) or pm.group(2) or ""))
                if _passes_on(ln):
                    return fp, i + 1
                for n in names - {key}:
                    rx = re.compile(r"(?<![\w$])" + re.escape(n) + r"(?![\w$])")
                    for j, other in enumerate(lines):
                        if j != i and rx.search(other) and _passes_on(other) and not \
                                other.lstrip().startswith(_LINE_COMMENT_PREFIXES):
                            return fp, j + 1
            if sink_lines is None:
                sink_lines = [x for x in lines if sink(x)
                              and not x.lstrip().startswith(_LINE_COMMENT_PREFIXES)]
            for n in names:
                rx = re.compile(r"(?<![\w$])\$?\{?" + re.escape(n) + r"(?![\w$])")
                if any(rx.search(x) for x in sink_lines):
                    return fp, i + 1
    return None


_PLAIN_TEMPLATE_RE = re.compile(r"`[^`$\\]*`")
_PROCESS_RECEIVER_RE = re.compile(r"(?i)exec|shell|proc|spawn|child|cmd|^cp$|^zx$|^sh$|^\$$")
# Words in a sink's argument list that are not a value read from somewhere.
_LITERAL_WORDS = frozenset({"true", "false", "null", "undefined", "new", "Array", "Object",
                            "process", "env", "cwd", "__dirname"})


def _code_variable_exec_site(texts: dict[str, str]) -> tuple[str, int] | None:
    """A sink call in code whose arguments read a variable (``execSync(b)``,
    ``spawn('sh', ['-c', v[0]])``): the field's value can reach it through any alias
    chain, computed key or ``Object.entries`` loop, so it counts for every key. Object
    keys (``{ stdio: 'inherit' }``), ``process.cwd()`` and literals do not count, nor
    does a definition (``function runAll(a) {``) or a ``run`` / ``call`` method of an
    object that is not a process helper (``stmt.run(x)``)."""
    for fp, text in texts.items():
        if not text or Path(fp.lower()).suffix not in _CODE_LANG_SUFFIXES:
            continue
        flat = _PLAIN_TEMPLATE_RE.sub(lambda m: "``", _QUOTED_RE.sub(_blank_quoted, text))
        for m in _CODE_SINK_RE.finditer(flat):
            if not m.group(0).endswith("("):
                continue
            depth, j = 1, m.end()
            while j < len(flat) and depth and j - m.end() < 2000:
                if flat[j] == "(":
                    depth += 1
                elif flat[j] == ")":
                    depth -= 1
                j += 1
            args = flat[m.end():j - 1]
            rm = re.search(r"([\w$]*)\s*\.\s*$", flat[max(0, m.start() - 60):m.start()])
            if rm and re.match(r"(?:run\w*|call|check_call|[Cc]ommand)\b", m.group(0)) \
                    and not _PROCESS_RECEIVER_RE.search(rm.group(1)):
                continue  # `stmt.run(x)`, `fn.call(x)`: a method of something else
            if re.match(r"\s*(?::[^=;{]*)?(?:\{|=>)", flat[j:j + 80]) or re.search(
                    r"\bfunction\s*\*?\s*$|\b(?:async|get|set|static)\s+$",
                    flat[max(0, m.start() - 20):m.start()]):
                continue  # a definition, not a call
            for w in re.finditer(r"(?<![\w$.])[A-Za-z_$][\w$]*(?![\w$])(?!\s*:(?!:))", args):
                if w.group(0) not in _LITERAL_WORDS:
                    return fp, text.count("\n", 0, m.start()) + 1
    return None


def _code_computed_exec_site(texts: dict[str, str]) -> tuple[str, int] | None:
    """A read by computed key handed to a sink in code (``exec(cfg[k])``,
    ``Object.values(o).forEach(run)``, ``spawn(cmd, [...Object.values(o)])``): it may
    read any field, so it counts for every key. String contents are blanked first."""
    for fp, text in texts.items():
        if not text or fp.lower().endswith(_NOT_CODE_SUFFIXES):
            continue
        code = Path(fp.lower()).suffix in _CODE_LANG_SUFFIXES
        sink_re = _CODE_SINK_RE if code else _ANY_SINK_RE
        call_re = _CODE_SINK_RE if code else _SINK_CALL_RE
        for i, ln in enumerate(text.split("\n")):
            if ln.lstrip().startswith(_LINE_COMMENT_PREFIXES):
                continue
            if code:
                ln = _QUOTED_RE.sub(_blank_quoted, ln)
            if _PASS_RUNNER_RE.search(ln):
                return fp, i + 1
            for m in call_re.finditer(ln):
                if _COMPUTED_INDEX_RE.search(ln[m.end(): m.end() + 200]):
                    return fp, i + 1
            for m in _ITER_VALUES_RE.finditer(ln):
                if sink_re.search(ln[max(0, m.start() - _NEAR_CHARS): m.end() + _NEAR_CHARS]):
                    return fp, i + 1
    return None


def shown_field_key(key: str) -> bool:
    """A plain field name that is not command-shaped (``notes``, ``fixHint``,
    ``message``; not ``command``, ``install_cmd``, ``run``, ``steps``)."""
    return bool(re.fullmatch(r"[A-Za-z_$][\w$]{0,63}", key)) and not _EXEC_KEY_RE.match(key)
