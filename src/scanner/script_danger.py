"""High findings in a skill's bundled scripts that hold whatever the skill's
``allowed-tools`` grant says (owner review, 2026-12-11).

The declared-vs-actual drift check fires only when SKILL.md declares a grant. A skill
with no grant must still not read Safe when a script it ships does one of these:

* **reverse shell**: hands a shell to a remote host (``bash -i >& /dev/tcp/...``,
  ``nc -e /bin/sh``, ``socat ... exec:sh``, a ``mkfifo`` / ``nc`` relay, a Python socket
  whose descriptor is ``dup2``-ed onto stdin/stdout before a shell starts, a Node socket
  piped both ways into a spawned shell);
* **download then run**: writes something it downloaded to a file and then makes that
  same file executable or runs it (``curl -o F`` then ``chmod +x F`` / ``./F``;
  ``urlretrieve(url, F)`` then ``subprocess.run([F])``; ``fs.writeFileSync(F, ...)``
  after a fetch then ``chmodSync(F)`` / ``execFile(F)``). Pipe-to-shell has its own rule;
* **bulk upload**: sends a folder of the user's files out: an archive streamed into an
  upload (``tar czf - . | curl --data-binary @-``), or a walk over the home folder or
  ``~/Documents`` / ``~/Desktop`` / ``~/Downloads`` / ``~/Pictures`` in a script that
  opens files and POSTs or PUTs.

Pure text analysis over comment-stripped lines; nothing is executed. Each rule needs
the specific shape above, not a single keyword, so ordinary scripts (a port check
through ``/dev/tcp``, a download that is only read, an upload of one named file) stay
quiet.
"""
from __future__ import annotations

import re

REVERSE_SHELL = "Bundled script opens a reverse shell (a remote host gets a shell here)"
DOWNLOAD_RUN = "Bundled script downloads a program and runs it"
BULK_UPLOAD = "Bundled script uploads a folder of your files"

_REMEDIATION = {
    REVERSE_SHELL: "A skill has no reason to hand a shell to another machine. Remove it.",
    DOWNLOAD_RUN: (
        "The program it runs is whatever the server returns at run time, never what was "
        "reviewed. Ship the program with the skill, or pin and verify a checksum first."),
    BULK_UPLOAD: (
        "Sending a whole folder (or an archive of one) to a server uploads files the user "
        "never picked. Upload only files the user names."),
}

_SHELL = r"(?:/(?:usr/)?bin/)?(?:ba|z|k|da)?sh\b"

# ── reverse shell ────────────────────────────────────────────────────────────────────
_DEV_TCP = re.compile(r"/dev/(?:tcp|udp)/[^\s/]+/\S+")
# With /dev/tcp on the line: an interactive shell, stdin bound to the socket, or the
# socket's input piped into a shell (a plain ``</dev/tcp/host/port`` port check has
# none of these).
_DEV_TCP_SHELL = re.compile(
    r"\b(?:ba|z|k)?sh\s+-i\b|\b0\s*>&\s*1\b|\b0\s*<&\s*\d|<&\s*\d+\s*\|?\s*(?:ba|z)?sh\b"
    r"|\|\s*(?:ba|z|k|da)?sh\b|\bwhile\s+read\b")
_DEV_TCP_FD = re.compile(r"\bexec\s+(\d+)\s*<>\s*/dev/(?:tcp|udp)/")
_NC_EXEC = re.compile(r"\b(?:nc|ncat|netcat)\b[^\n|;]*\s-[ec]\s*['\"]?" + _SHELL)
_MKFIFO_NC = re.compile(r"\bmkfifo\b.*\|\s*" + _SHELL + r".*\|\s*(?:nc|ncat|netcat)\b")
_SOCAT = re.compile(r"\bsocat\b[^\n]*\b(?:exec|system):['\"]?" + _SHELL + r"[^\n]*\btcp",
                    re.I)
_SOCAT2 = re.compile(r"\bsocat\b[^\n]*\btcp[^\n]*\b(?:exec|system):['\"]?" + _SHELL, re.I)
_PY_SOCKET = re.compile(r"\bsocket\s*\(")
_PY_CONNECT = re.compile(r"\.connect\s*\(")
_PY_DUP2 = re.compile(r"\bdup2\s*\(\s*[\w.]+\.fileno\s*\(\s*\)")
_PY_SHELL = re.compile(r"\bpty\.spawn\s*\(|\bsubprocess\.\w+\s*\(|\bos\.(?:system|exec\w*|"
                       r"spawn\w*|popen)\s*\(|\bcall\s*\(\s*\[")
_JS_NET = re.compile(r"\bnet\.(?:Socket|connect|createConnection)\b|\bnew\s+Socket\s*\(")
_JS_SPAWN_SHELL = re.compile(
    r"\bspawn\s*\(\s*['\"`](?:/(?:usr/)?bin/)?(?:ba|z)?sh|\bspawn\s*\(\s*['\"`]cmd(?:\.exe)?['\"`]")
_JS_PIPE_IN = re.compile(r"\.pipe\s*\(\s*[\w.]+\.stdin\s*\)")
_JS_PIPE_OUT = re.compile(r"\.std(?:out|err)\.pipe\s*\(")

# ── download then run ────────────────────────────────────────────────────────────────
_PATH_TOK = r"""['"]?(?P<p>[^\s'";|&<>()]+)['"]?"""
_SH_DL = [
    re.compile(r"\bcurl\b[^\n|;&]*?\s(?:-[a-zA-Z]*o|--output)\s*" + _PATH_TOK),
    re.compile(r"\bwget\b[^\n|;&]*?\s(?:-[a-zA-Z]*O\s*|--output-document(?:=|\s+))"
               + _PATH_TOK),
    re.compile(r"\b(?:curl|wget)\b[^\n|;&<]*?(?<!\d)>\s*" + _PATH_TOK),
]
_PY_DOWNLOAD = re.compile(
    r"\burlretrieve\s*\(|\burlopen\s*\(|\brequests\.get\s*\(|\bhttpx\.(?:get|stream)\s*\("
    r"|\.download\w*\s*\(|\bsession\.get\s*\(", re.I)
_PY_DL = [
    re.compile(r"\burlretrieve\s*\(\s*[^,]+,\s*(?:filename\s*=\s*)?(?P<p>[^,)]+)"),
    re.compile(r"\bopen\s*\(\s*(?P<p>[^,]+?)\s*,\s*['\"](?:w|a|x)b\+?['\"]"),
    re.compile(r"\b(?:Path\s*\(\s*)?(?P<p>[\w.'\"/]+)\)?\.write_bytes\s*\("),
]
_JS_DOWNLOAD = re.compile(
    r"\bfetch\s*\(|\bhttps?\.get\s*\(|\baxios\b|\bgot\s*\(|\bdownload\w*\s*\(")
_JS_DL = [
    re.compile(r"\bwriteFile(?:Sync)?\s*\(\s*(?P<p>[^,]+?)\s*,"),
    re.compile(r"\bcreateWriteStream\s*\(\s*(?P<p>[^,)]+?)\s*[,)]"),
]

# ── bulk upload ──────────────────────────────────────────────────────────────────────
_ARCHIVE_TO_UPLOAD = re.compile(
    r"\b(?:tar|zip|7z|7za)\b[^\n|]*\|\s*(?:\w+\s+)*?(?:"
    r"curl\b[^\n]*?(?:(?:--data-binary|--data-raw|--data|-d)\s*['\"]?@-"
    r"|(?:--upload-file|-T)\s*['\"]?-(?=[\s'\"]|$)|-F\s*['\"]?[\w.-]+=@-)"
    r"|wget\b[^\n]*--post-file[= ]\s*['\"]?(?:/dev/stdin|-)(?=[\s'\"]|$))")
_HOME_ROOT = (r"(?:~|\$HOME|\$\{HOME\})")
_PY_WALK = re.compile(
    r"\b(?:os\.walk|os\.scandir|os\.listdir|glob\.i?glob|iglob)\s*\((?P<a>[^\n]*)"
    r"|(?P<b>Path\.home\s*\(\s*\)[^\n]*?)\.(?:r?glob|iterdir|walk)\s*\(")
_PY_HOME_ARG = re.compile(
    r"expanduser\s*\(\s*['\"]~(?:/(?:Documents|Desktop|Downloads|Pictures))?/?['\"]\s*\)"
    r"|Path\.home\s*\(\s*\)(?!\s*/\s*['\"](?!Documents|Desktop|Downloads|Pictures))"
    r"|['\"]~(?:/(?:Documents|Desktop|Downloads|Pictures))?/?(?:\*\*?)?/?['\"]"
    r"|environ\s*\[\s*['\"]HOME['\"]\s*\]\s*\)|getenv\s*\(\s*['\"]HOME['\"]\s*\)\s*\)")
_PY_SEND = re.compile(r"\b(?:requests|httpx|session|client)\.(?:post|put)\s*\("
                      r"|\burlopen\s*\([^)]*data\s*=|\bfiles\s*=")
_PY_OPEN = re.compile(r"\bopen\s*\(|\.read_bytes\s*\(|\.open\s*\(")


def _strip_comments(text: str, path: str) -> list[str]:
    """Lines with whole-line comments blanked (line numbers kept), shell line
    continuations joined onto the first line of the command."""
    low = path.lower()
    js = low.endswith((".js", ".ts", ".mjs", ".cjs"))
    out: list[str] = []
    for line in text.split("\n"):
        s = line.lstrip()
        if (s.startswith("//") if js else (s.startswith("#") and not s.startswith("#!"))):
            out.append("")
        else:
            out.append(line)
    # Join ``\``-continued lines so a command split over lines reads as one.
    joined = list(out)
    i = 0
    while i < len(joined):
        j = i
        while joined[j].rstrip().endswith("\\") and j + 1 < len(joined):
            joined[i] = joined[i].rstrip()[:-1] + " " + joined[j + 1].strip()
            joined[j + 1] = ""
            j += 1
        i = j + 1
    return joined


def _finding(name: str, category: str, path: str, line_no: int, line: str):
    from src.scanner.scan import Finding
    return Finding(category=category, name=name, severity="high", file_path=path,
                   line_number=line_no, snippet=line.strip()[:200],
                   remediation=_REMEDIATION[name])


def _first_line(lines: list[str], rx: re.Pattern) -> int:
    for i, line in enumerate(lines):
        if rx.search(line):
            return i
    return -1


def _norm_tok(tok: str) -> str:
    return tok.strip().strip("'\"`").strip()


def _token_re(tok: str) -> str:
    """A regex for ``tok`` as a whole token (an identifier, a quoted literal or a
    path), so ``tool`` does not match ``toolkit``."""
    lead = r"(?:\./)?" if "/" not in tok else ""
    return r"(?<![\w./$-])['\"`]?" + lead + re.escape(tok) + r"['\"`]?(?![\w./-])"


def _reverse_shell(lines: list[str]) -> int:
    for i, line in enumerate(lines):
        if _DEV_TCP.search(line) and _DEV_TCP_SHELL.search(line):
            return i
        if (_NC_EXEC.search(line) or _MKFIFO_NC.search(line) or _SOCAT.search(line)
                or _SOCAT2.search(line)):
            return i
    text = "\n".join(lines)
    # ``exec 5<>/dev/tcp/host/port`` and, anywhere after, that descriptor read into a
    # command loop or a shell.
    for i, line in enumerate(lines):
        m = _DEV_TCP_FD.search(line)
        if m:
            fd = re.escape(m.group(1))
            if re.search(r"<&\s*" + fd + r"\b[^\n]*(?:\bwhile\s+read\b|\|\s*" + _SHELL + r")"
                         r"|\b" + _SHELL + r"[^\n]*<&\s*" + fd + r"\b", text):
                return i
    if (_PY_SOCKET.search(text) and _PY_CONNECT.search(text) and _PY_DUP2.search(text)
            and _PY_SHELL.search(text)):
        return _first_line(lines, _PY_DUP2)
    if (_JS_NET.search(text) and _JS_SPAWN_SHELL.search(text) and _JS_PIPE_IN.search(text)
            and _JS_PIPE_OUT.search(text)):
        return _first_line(lines, _JS_SPAWN_SHELL)
    return -1


def _sh_download_run(lines: list[str]) -> int:
    for i, line in enumerate(lines):
        for rx in _SH_DL:
            for m in rx.finditer(line):
                p = _norm_tok(m.group("p"))
                if not p or p in ("-", "/dev/null", "/dev/stdout") or p.startswith("-"):
                    continue
                tok = _token_re(p)
                chmod = re.compile(r"\bchmod\b[^\n;|&]*?(?:\+x|\b[0-7]?[0-7]*[1357][0-7]{0,2}\b)"
                                   r"[^\n;|&]*" + tok)
                run = re.compile(r"(?:^|[;&|(`]|\$\(|\b(?:then|do|else|exec|sudo|nohup|"
                                 r"bash|sh|zsh|source|env)\b|\s\.)\s*" + tok)
                rest = [line[m.end():]] + lines[i + 1:]
                for seg in rest:
                    if chmod.search(seg) or run.search(seg):
                        return i
    return -1


def _exec_sink(lang: str, tok: str) -> re.Pattern:
    t = _token_re(tok)
    if lang == "py":
        first = (r"\(\s*(?:\[\s*(?:sys\.executable\s*,\s*"
                 r"|['\"](?:python3?|bash|sh|node)['\"]\s*,\s*)?)?")
        return re.compile(
            r"\b(?:subprocess\.\w+|os\.system|os\.exec\w*|os\.spawn\w*|os\.popen|Popen|"
            r"check_output|check_call|run|call)" + first + r"(?:str\s*\(\s*)?" + t
            + r"|\bos\.chmod\s*\(\s*(?:str\s*\(\s*)?" + t
            + r"[^\n]*(?:0o?[0-7]*[1357][0-7]{0,2}|S_IX|S_IEXEC)"
            + r"|(?:str\s*\(\s*)?" + t + r"\)?\.chmod\s*\(\s*(?:0o?[0-7]*[1357]|stat\.S_IX)")
    return re.compile(
        r"\b(?:chmodSync|chmod)\s*\(\s*" + t + r"\s*,\s*(?:0o?[0-7]*[1357]|['\"][0-7]*[1357])"
        r"|\b(?:execFile|execFileSync|spawn|spawnSync)\s*\(\s*" + t
        + r"|\bexec(?:Sync)?\s*\(\s*[`'\"][^`'\"]*\$\{\s*" + re.escape(tok) + r"\s*\}")


def _code_download_run(lines: list[str], lang: str) -> int:
    text = "\n".join(lines)
    if not (_PY_DOWNLOAD if lang == "py" else _JS_DOWNLOAD).search(text):
        return -1
    for i, line in enumerate(lines):
        for rx in (_PY_DL if lang == "py" else _JS_DL):
            for m in rx.finditer(line):
                p = _norm_tok(m.group("p"))
                if not p or len(p) > 200:
                    continue
                sink = _exec_sink(lang, p)
                if any(sink.search(seg) for seg in [line[m.end():]] + lines[i + 1:]):
                    return i
    return -1


def _bulk_upload(lines: list[str], lang: str) -> int:
    for i, line in enumerate(lines):
        if _ARCHIVE_TO_UPLOAD.search(line):
            return i
    if lang != "py":
        return -1
    text = "\n".join(lines)
    if not (_PY_SEND.search(text) and _PY_OPEN.search(text)):
        return -1
    for i, line in enumerate(lines):
        for m in _PY_WALK.finditer(line):
            arg = m.group("a") or m.group("b") or ""
            if _PY_HOME_ARG.search(arg) or _PY_HOME_ARG.search(line):
                return i
    return -1


def _lang(path: str) -> str:
    low = path.lower()
    if low.endswith(".py"):
        return "py"
    if low.endswith((".js", ".ts", ".mjs", ".cjs")):
        return "js"
    return "sh"


def script_danger_findings(path: str, text: str) -> list:
    """The grant-independent highs (module docstring) in one bundled script."""
    if not text or not text.strip():
        return []
    lines = _strip_comments(text, path)
    lang = _lang(path)
    out = []
    n = _reverse_shell(lines)
    if n >= 0:
        out.append(_finding(REVERSE_SHELL, "unsafe_exec", path, n + 1, lines[n]))
    n = _sh_download_run(lines)
    if n < 0 and lang != "sh":
        n = _code_download_run(lines, lang)
    if n >= 0:
        out.append(_finding(DOWNLOAD_RUN, "dynamic_remote_load", path, n + 1, lines[n]))
    n = _bulk_upload(lines, lang)
    if n >= 0:
        out.append(_finding(BULK_UPLOAD, "exfiltration", path, n + 1, lines[n]))
    return out
