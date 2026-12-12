"""High findings in a skill's bundled scripts that hold whatever the skill's
``allowed-tools`` grant says (owner review, 2026-12-11).

The declared-vs-actual drift check fires only when SKILL.md declares a grant. A skill
with no grant must still not read Safe when a script it ships does one of these:

* **reverse shell**: hands a shell to a remote host (``bash -i >& /dev/tcp/...``, also
  with ``/dev`` held in a variable or the host decoded at run time; ``nc -e /bin/sh`` /
  ``nc -e $SHELL``; ``ncat --sh-exec`` / ``--exec``; ``socat ... exec:sh``; a ``mkfifo``
  / ``nc`` relay; a Python socket ``dup2``-ed onto stdin/stdout, or its ``fileno()``
  handed to a subprocess as stdin; a Node socket piped both ways into a spawned shell,
  or given as the child's ``stdio``; a PowerShell ``TCPClient`` with ``iex``);
* **download then run**: writes something it downloaded to a file and then makes that
  same file executable or runs it, directly, through an interpreter (``python3 F``,
  ``node F``, ``bash F``, ...) or after a ``mv`` / ``cp`` (``curl -o F`` then
  ``chmod +x F``; ``urlretrieve(url, F)`` then ``subprocess.run([F])``;
  ``fs.writeFileSync(F, ...)`` after a fetch then ``execFile(F)``; PowerShell
  ``Invoke-WebRequest -OutFile F`` then ``Start-Process F``). A checksum check on the file
  before it runs (``sha256sum -c``, ``shasum -a 256 -c``, comparing a ``hashlib`` /
  ``createHash`` / ``Get-FileHash`` digest) keeps it quiet. Pipe-to-shell has its own rule;
* **bulk upload**: sends a folder of the user's files out: an archive streamed into an
  upload (``tar czf - . | curl --data-binary @-``), an archive written to a file that is
  then uploaded (``tar czf a.tgz . && curl -F f=@a.tgz``), ``rsync`` / ``scp -r`` of the
  home folder or ``~/Documents`` (``Desktop``, ``Downloads``, ``Pictures``) to a remote
  host, or a Python / Node walk over one of those folders (named directly or through a
  variable) in a script that reads files and POSTs or PUTs.

Pure text analysis over comment-stripped lines; nothing is executed. Each rule needs
the specific shape above, not a single keyword, so ordinary scripts (a port check
through ``/dev/tcp``, a download that is only read, an upload of one named file, a
local backup) stay quiet.
"""
from __future__ import annotations

import re

from src.scanner.patterns import DEV_SOCKET_PATH_PATTERN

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
_SH_VAR = r"\$\{?\w+\}?"
_USER_DIRS = r"(?:Documents|Desktop|Downloads|Pictures)"

# ── reverse shell ────────────────────────────────────────────────────────────────────
# ``/dev/tcp/`` (any host spelling, ``$(... | base64 -d)`` included) or the same path
# with ``/dev`` in a variable: patterns.DEV_SOCKET_PATH_PATTERN, as the install-hook
# check reads it.
_DEV_SOCKET = re.compile(DEV_SOCKET_PATH_PATTERN, re.I)
# With a socket path on the line: an interactive shell, stdin bound to the socket, or
# the socket's input piped into a shell (a plain ``</dev/tcp/host/port`` port check has
# none of these).
_DEV_TCP_SHELL = re.compile(
    r"\b(?:ba|z|k)?sh\s+-i\b|\b0\s*>&\s*1\b|\b0\s*<&\s*\d|<&\s*\d+\s*\|?\s*(?:ba|z)?sh\b"
    r"|\|\s*(?:ba|z|k|da)?sh\b|\bwhile\s+read\b")
_DEV_TCP_FD = re.compile(
    r"\bexec\s+(\d+)\s*<>\s*[\"']?(?:/dev|" + _SH_VAR + r")/(?:tcp|udp)/", re.I)
_NC_EXEC = re.compile(
    r"\b(?:nc|ncat|netcat)\b[^\n|;]*\s(?:-[ec]\s*['\"]?(?:" + _SHELL + "|" + _SH_VAR + r")"
    r"|--(?:sh-exec|exec|lua-exec)\b)")
_MKFIFO_NC = re.compile(r"\bmkfifo\b.*\|\s*" + _SHELL + r".*\|\s*(?:nc|ncat|netcat)\b")
_SOCAT = re.compile(r"\bsocat\b[^\n]*\b(?:exec|system):['\"]?" + _SHELL + r"[^\n]*\btcp",
                    re.I)
_SOCAT2 = re.compile(r"\bsocat\b[^\n]*\btcp[^\n]*\b(?:exec|system):['\"]?" + _SHELL, re.I)
_PY_SOCKET = re.compile(r"\bsocket\s*\(|\bcreate_connection\s*\(")
_PY_CONNECT = re.compile(r"\.connect\s*\(")
_PY_DUP2 = re.compile(r"\bdup2\s*\(\s*[\w.]+\.fileno\s*\(\s*\)")
_PY_SHELL = re.compile(r"\bpty\.spawn\s*\(|\bsubprocess\.\w+\s*\(|\bos\.(?:system|exec\w*|"
                       r"spawn\w*|popen)\s*\(|\bcall\s*\(\s*\[")
_PY_STD_FILENO = re.compile(r"\bstd(?:in|out)\s*=\s*[\w.]+\.fileno\s*\(\s*\)")
_PY_SUBPROC = re.compile(r"\bsubprocess\.\w+\s*\(|\bPopen\s*\(")
_JS_NET = re.compile(r"\bnet\.(?:Socket|connect|createConnection)\b|\bnew\s+Socket\s*\(")
_JS_SPAWN_SHELL = re.compile(
    r"\bspawn\s*\(\s*['\"`](?:/(?:usr/)?bin/)?(?:ba|z)?sh|\bspawn\s*\(\s*['\"`]cmd(?:\.exe)?['\"`]")
_JS_PIPE_IN = re.compile(r"\.pipe\s*\(\s*[\w.]+\.stdin\s*\)")
_JS_PIPE_OUT = re.compile(r"\.std(?:out|err)\.pipe\s*\(")
# ``spawn(sh, [], {stdio: [c, c, c]})``: the same identifier (not a keyword) for the
# child's stdin and stdout.
_JS_STDIO_SOCKET = re.compile(
    r"\bspawn\w*\s*\([^\n]*\bstdio\s*:\s*\[\s*(?!['\"`])([A-Za-z_$][\w$]*)\s*,\s*\1\b")
_PS_TCP = re.compile(r"\bNet\.Sockets\.TCPClient\b|\bTcpClient\s*\(", re.I)
_PS_IEX = re.compile(r"\biex\b|\bInvoke-Expression\b", re.I)

# ── download then run ────────────────────────────────────────────────────────────────
_PATH_TOK = r"""['"]?(?P<p>[^\s'";|&<>()]+)['"]?"""
_SH_DL = [
    re.compile(r"\bcurl\b[^\n|;&]*?\s(?:-[a-zA-Z]*o|--output)\s*" + _PATH_TOK),
    re.compile(r"\bwget\b[^\n|;&]*?\s(?:-[a-zA-Z]*O\s*|--output-document(?:=|\s+))"
               + _PATH_TOK),
    re.compile(r"\b(?:curl|wget)\b[^\n|;&<]*?(?<!\d)>\s*" + _PATH_TOK),
    # PowerShell
    re.compile(r"\b(?:Invoke-WebRequest|iwr|Invoke-RestMethod|irm|curl|wget)\b[^\n|;]*?"
               r"\s-OutFile\s+" + _PATH_TOK, re.I),
    re.compile(r"\.DownloadFile\s*\(\s*[^,]+,\s*" + _PATH_TOK, re.I),
]
_INTERP = r"(?:bash|sh|zsh|dash|ksh|python[\d.]*|py|node|deno|bun|perl|ruby|pwsh|powershell)"
_CHECKSUM = re.compile(
    r"\bsha\d*sum\b|\bshasum\b|\bopenssl\s+dgst\b|\bGet-FileHash\b|\bhashlib\.|"
    r"\bcreateHash\s*\(|\bcertutil\b[^\n]*-hashfile", re.I)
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
# An archive written to a file: ``tar czf F ...`` / ``tar -czf F`` / ``zip -r F ...``.
_ARCHIVE_TO_FILE = re.compile(
    r"\btar\b\s+(?:-?[a-zA-Z]*f)\s+" + _PATH_TOK
    + r"|\btar\b[^\n|;]*?\s(?:-f|--file[= ])\s*" + _PATH_TOK.replace("?P<p>", "?P<q>")
    + r"|\b(?:zip|7z|7za)\b\s+(?:-[a-zA-Z]+\s+|a\s+)*" + _PATH_TOK.replace("?P<p>", "?P<r>"))
_HOME_SH = r"""['"]?(?:~|\$HOME|\$\{HOME\})(?:/""" + _USER_DIRS + r""")?/?['"]?"""
_RSYNC_HOME = re.compile(
    r"\b(?:rsync\b|scp\b(?=[^\n]*\s-[a-zA-Z]*r))[^\n]*\s" + _HOME_SH
    + r"(?=\s)[^\n]*\s['\"]?[\w.-]+(?:@[\w.-]+)?:")
_PY_HOME_EXPR = (
    r"os\.path\.expanduser\s*\(\s*['\"]~(?:/" + _USER_DIRS + r")?/?['\"]\s*\)"
    r"|expanduser\s*\(\s*['\"]~(?:/" + _USER_DIRS + r")?/?['\"]\s*\)"
    r"|Path\.home\s*\(\s*\)(?!\s*/\s*['\"](?!" + _USER_DIRS + r"))"
    r"|['\"]~(?:/" + _USER_DIRS + r")?/?(?:\*\*?)?/?['\"]"
    r"|os\.environ\s*\[\s*['\"](?:HOME|USERPROFILE)['\"]\s*\]"
    r"|(?:os\.)?getenv\s*\(\s*['\"](?:HOME|USERPROFILE)['\"]\s*\)")
_PY_HOME_ARG = re.compile(_PY_HOME_EXPR)
_PY_HOME_ASSIGN = re.compile(r"^\s*(\w+)\s*=\s*(?:Path\s*\(\s*)?(?:" + _PY_HOME_EXPR + r")")
_PY_WALK = re.compile(
    r"\b(?:os\.walk|os\.scandir|os\.listdir|glob\.i?glob|iglob)\s*\((?P<a>[^\n]*)"
    r"|(?P<b>Path\.home\s*\(\s*\)[^\n]*?)\.(?:r?glob|iterdir|walk)\s*\("
    r"|\b(?P<c>\w+)\.(?:r?glob|iterdir|walk)\s*\(")
_PY_SEND = re.compile(r"\b(?:requests|httpx|session|client)\.(?:post|put)\s*\("
                      r"|\burlopen\s*\([^)]*data\s*=|\bfiles\s*=")
_PY_OPEN = re.compile(r"\bopen\s*\(|\.read_bytes\s*\(|\.open\s*\(")
_JS_HOME_EXPR = (
    r"(?:os\.)?homedir\s*\(\s*\)|process\.env\.(?:HOME|USERPROFILE)\b"
    r"|process\.env\s*\[\s*['\"](?:HOME|USERPROFILE)['\"]\s*\]")
_JS_HOME_VALUE = (
    r"(?:" + _JS_HOME_EXPR + r")(?!\s*[,+]\s*['\"`][./\\]*(?!" + _USER_DIRS + r"))"
    r"|path\.(?:join|resolve)\s*\(\s*(?:" + _JS_HOME_EXPR + r")\s*,\s*['\"`]"
    + _USER_DIRS + r"['\"`]\s*\)")
_JS_HOME_ASSIGN = re.compile(
    r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:" + _JS_HOME_VALUE + r")")
_JS_WALK = re.compile(r"\b(?:readdir|readdirSync|opendir|opendirSync|glob|globSync|walk)"
                      r"\s*\(\s*(?P<a>[^\n]*)")
_JS_SEND = re.compile(r"\bmethod\s*:\s*['\"`](?:POST|PUT)['\"`]|\baxios\.(?:post|put)\s*\("
                      r"|\bgot\.(?:post|put)\s*\(|\bnew\s+FormData\b", re.I)
_JS_READ = re.compile(r"\breadFile(?:Sync)?\s*\(|\bcreateReadStream\s*\(|\bopenAsBlob\s*\(")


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
    # Join ``\``-continued (and PowerShell backtick-continued) lines.
    joined = list(out)
    i = 0
    while i < len(joined):
        j = i
        while (joined[j].rstrip().endswith("\\") or (
                low.endswith(".ps1") and joined[j].rstrip().endswith("`"))) \
                and j + 1 < len(joined):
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
    lead = r"(?:\./|\.\\)?" if "/" not in tok else ""
    return r"(?<![\w./$-])['\"`]?" + lead + re.escape(tok) + r"['\"`]?(?![\w./-])"


def _reverse_shell(lines: list[str], path: str) -> int:
    for i, line in enumerate(lines):
        if _DEV_SOCKET.search(line) and _DEV_TCP_SHELL.search(line):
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
    if _PY_SOCKET.search(text):
        if _PY_CONNECT.search(text) and _PY_DUP2.search(text) and _PY_SHELL.search(text):
            return _first_line(lines, _PY_DUP2)
        if _PY_STD_FILENO.search(text) and _PY_SUBPROC.search(text):
            return _first_line(lines, _PY_STD_FILENO)
    if _JS_NET.search(text):
        if (_JS_SPAWN_SHELL.search(text) and _JS_PIPE_IN.search(text)
                and _JS_PIPE_OUT.search(text)):
            return _first_line(lines, _JS_SPAWN_SHELL)
        m = _JS_STDIO_SOCKET.search(text)
        if m and m.group(1) not in ("process", "undefined", "null"):
            return _first_line(lines, _JS_STDIO_SOCKET)
    if path.lower().endswith(".ps1") and _PS_TCP.search(text) and _PS_IEX.search(text):
        return _first_line(lines, _PS_TCP)
    return -1


def _sh_runs(tok: str) -> tuple[re.Pattern, re.Pattern]:
    """(chmod, run) regexes for ``tok``. ``.`` sources a file only where it starts a
    command (``. ./f``, ``; . f``), so ``jq . data.json`` is not a run."""
    t = _token_re(tok)
    chmod = re.compile(r"\bchmod\b[^\n;|&]*?(?:\+x|\b[0-7]?[0-7]*[1357][0-7]{0,2}\b)"
                       r"[^\n;|&]*" + t)
    run = re.compile(
        r"(?:(?:^|[;&|(`]|\$\(|\b(?:then|do|else|exec|sudo|nohup|source|env|"
        r"Start-Process(?:\s+-FilePath)?|Invoke-Item|saps)\b)\s*" + t
        # An interpreter (not a file extension: ``analyze.py``, ``run.sh``) whose first
        # non-option argument is the downloaded file.
        + r"|(?<![\w./-])" + _INTERP + r"\b(?:\s+-[\w-]+)*\s+" + t
        + r"|(?:^|[;&|]\s*)\.\s+" + t + r")", re.I)
    return chmod, run


_MV_CP = re.compile(r"\b(?:mv|cp|install|Move-Item|Copy-Item)\b(?:\s+-[\w-]+)*\s+"
                    r"(?P<src>['\"]?[^\s'\";|&]+['\"]?)\s+(?:-Destination\s+)?"
                    r"(?P<dst>['\"]?[^\s'\";|&]+['\"]?)", re.I)


def _sh_download_run(lines: list[str]) -> int:
    for i, line in enumerate(lines):
        for rx in _SH_DL:
            for m in rx.finditer(line):
                p = _norm_tok(m.group("p"))
                if not p or p in ("-", "/dev/null", "/dev/stdout") or p.startswith("-"):
                    continue
                toks = [p]
                for seg in [line[m.end():]] + lines[i + 1:]:
                    # A checksum check on the file before it runs: quiet.
                    if _CHECKSUM.search(seg):
                        break
                    hit = False
                    for tok in toks:
                        chmod, run = _sh_runs(tok)
                        if chmod.search(seg) or run.search(seg):
                            hit = True
                            break
                    if hit:
                        return i
                    for mv in _MV_CP.finditer(seg):
                        src = _norm_tok(mv.group("src"))
                        dst = _norm_tok(mv.group("dst"))
                        if src in toks and dst and dst not in toks:
                            if dst.endswith("/"):
                                dst = dst + src.rsplit("/", 1)[-1]
                            toks.append(dst)
    return -1


def _exec_sink(lang: str, tok: str) -> re.Pattern:
    t = _token_re(tok)
    if lang == "py":
        first = (r"\(\s*(?:\[\s*(?:sys\.executable\s*,\s*"
                 r"|['\"](?:python[\d.]*|bash|sh|zsh|node|perl|ruby)['\"]\s*,\s*)?)?")
        return re.compile(
            r"\b(?:subprocess\.\w+|os\.system|os\.exec\w*|os\.spawn\w*|os\.popen|Popen|"
            r"check_output|check_call|run|call)" + first + r"(?:str\s*\(\s*)?" + t
            + r"|\bos\.chmod\s*\(\s*(?:str\s*\(\s*)?" + t
            + r"[^\n]*(?:0o?[0-7]*[1357][0-7]{0,2}|S_IX|S_IEXEC)"
            + r"|(?:str\s*\(\s*)?" + t + r"\)?\.chmod\s*\(\s*(?:0o?[0-7]*[1357]|stat\.S_IX)")
    return re.compile(
        r"\b(?:chmodSync|chmod)\s*\(\s*" + t + r"\s*,\s*(?:0o?[0-7]*[1357]|['\"][0-7]*[1357])"
        r"|\b(?:execFile|execFileSync|spawn|spawnSync)\s*\(\s*" + t
        + r"|\b(?:execFile|execFileSync|spawn|spawnSync)\s*\(\s*['\"`]"
        r"(?:node|bash|sh|python[\d.]*|perl|ruby)['\"`]\s*,\s*\[\s*" + t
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
                for seg in [line[m.end():]] + lines[i + 1:]:
                    if _CHECKSUM.search(seg):
                        break
                    if sink.search(seg):
                        return i
    return -1


_ARCHIVE_SRC = re.compile(
    r"^(?:\.|\./|\.\/\*|\*.*|~.*|\$\{?(?:HOME|USERPROFILE)\}?.*|.*\b" + _USER_DIRS + r"\b.*)$")


def _sh_bulk_upload(lines: list[str]) -> int:
    for i, line in enumerate(lines):
        if _ARCHIVE_TO_UPLOAD.search(line) or _RSYNC_HOME.search(line):
            return i
        for m in _ARCHIVE_TO_FILE.finditer(line):
            p = _norm_tok(m.group("p") or m.group("q") or m.group("r") or "")
            if not p or p == "-" or p.startswith("-"):
                continue
            # Only an archive of a folder of the user's files (the working tree, a
            # glob, home or a user folder), not a build or the skill's own files.
            srcs = re.split(r"[;|&]", line[m.end():], maxsplit=1)[0].split()
            if not any(_ARCHIVE_SRC.match(_norm_tok(s)) for s in srcs
                       if not s.startswith("-")):
                continue
            t = _token_re(p)
            up = re.compile(
                r"\bcurl\b[^\n]*?(?:-F\s*['\"]?[\w.-]+=@['\"]?|--data-binary\s*['\"]?@"
                r"|(?:--upload-file|-T)\s*)" + t
                + r"|\bwget\b[^\n]*--post-file[= ]\s*" + t
                + r"|\b(?:scp|rsync)\b[^\n]*\s" + t + r"\s[^\n]*[\w.-]+:", re.I)
            for seg in [line[m.end():]] + lines[i + 1:]:
                if up.search(seg):
                    return i
    return -1


def _py_bulk_upload(lines: list[str]) -> int:
    text = "\n".join(lines)
    if not (_PY_SEND.search(text) and _PY_OPEN.search(text)):
        return -1
    home_vars = {m.group(1) for line in lines for m in [_PY_HOME_ASSIGN.search(line)] if m}
    var_rx = (re.compile(r"(?<![\w.])(?:Path\s*\(\s*)?(?:" + "|".join(
        re.escape(v) for v in sorted(home_vars)) + r")\b(?!\s*/\s*['\"](?!" + _USER_DIRS
        + r"))") if home_vars else None)
    for i, line in enumerate(lines):
        for m in _PY_WALK.finditer(line):
            if m.group("c") is not None:
                if m.group("c") in home_vars:
                    return i
                continue
            arg = m.group("a") or m.group("b") or ""
            if _PY_HOME_ARG.search(arg) or (var_rx is not None and var_rx.match(
                    arg.strip())):
                return i
    return -1


def _js_bulk_upload(lines: list[str]) -> int:
    text = "\n".join(lines)
    if not (_JS_SEND.search(text) and _JS_READ.search(text)):
        return -1
    home_vars = {m.group(1) for line in lines for m in [_JS_HOME_ASSIGN.search(line)] if m}
    home_val = re.compile(r"^\s*(?:" + _JS_HOME_VALUE + r")\s*(?:[,)]|$)")
    for i, line in enumerate(lines):
        for m in _JS_WALK.finditer(line):
            arg = m.group("a")
            if home_val.match(arg):
                return i
            v = re.match(r"\s*([A-Za-z_$][\w$]*)\s*[,)]", arg)
            if v and v.group(1) in home_vars:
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
    n = _reverse_shell(lines, path)
    if n >= 0:
        out.append(_finding(REVERSE_SHELL, "unsafe_exec", path, n + 1, lines[n]))
    n = _sh_download_run(lines)
    if n < 0 and lang != "sh":
        n = _code_download_run(lines, lang)
    if n >= 0:
        out.append(_finding(DOWNLOAD_RUN, "dynamic_remote_load", path, n + 1, lines[n]))
    n = _sh_bulk_upload(lines)
    if n < 0 and lang == "py":
        n = _py_bulk_upload(lines)
    if n < 0 and lang == "js":
        n = _js_bulk_upload(lines)
    if n >= 0:
        out.append(_finding(BULK_UPLOAD, "exfiltration", path, n + 1, lines[n]))
    return out
