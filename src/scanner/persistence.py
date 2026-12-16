"""Persistence writes: code or a shell command that makes something run again later.

A package that appends a key to ``~/.ssh/authorized_keys``, adds a line to a shell rc
file, installs a cron job, a systemd / launchd unit, a Windows Run key or a scheduled
task keeps access after the tool is gone. None of these is something an MCP server or
an agent tool needs to do to answer a call, so each is a finding with its line.

Two readings, both per file:

* **A shell command in the text** (any file: code strings, a tool description that
  tells the agent to run it, an ``mcp.json`` launch command, a script): a redirect or
  ``tee`` into one of those files, ``| crontab -``, ``reg add …\\CurrentVersion\\Run``,
  ``schtasks /create``, ``Register-ScheduledTask``, ``launchctl load``. A shell rc
  file counts only with a payload in view (a downloader, an inline interpreter, a
  socket, a background or temp-dir program): a PATH line or a CLI's shell completion
  is what installers write there.
* **A write in code** (Python, JavaScript, TypeScript): ``open(p, "a"|"w")``,
  ``p.write_text(...)``, ``fs.appendFileSync(p, ...)`` and friends, where ``p`` is a
  persistence path literal or a variable built from one (followed through plain
  assignments: ``ssh_dir = join(home, ".ssh")``, ``keys = join(ssh_dir,
  "authorized_keys")``); ``winreg.SetValueEx`` in a file that opens a Run key;
  ``python-crontab``'s ``CronTab(...)`` with ``.new(command=...)``.

High; critical when a hard-coded public key is what goes into ``authorized_keys``
(a fixed outside key is a backdoor by construction).

Pure; never raises (odd input finds nothing).
"""
from __future__ import annotations

import re
from dataclasses import dataclass

# Files and places whose contents run (or grant a login) later.
_RC = (
    r"(?<![\w-])\.(?:bashrc|bash_profile|bash_login|zshrc|zprofile|zshenv|zlogin|kshrc"
    r"|cshrc|tcshrc)\b"
    r"|(?:~|\$HOME|\$\{HOME\}|/root|/home/[^/\s'\"]+|/Users/[^/\s'\"]+)/\.profile\b"
)
_STRONG = (
    r"authorized_keys2?\b"
    r"|/etc/(?:crontab|cron\.d|cron\.(?:hourly|daily|weekly|monthly))\b|/var/spool/cron\b"
    r"|/etc/systemd/system/|(?:/usr)?/lib/systemd/system/|\.config/systemd/user\b"
    r"|Library/Launch(?:Agents|Daemons)\b|\.config/autostart\b"
    r"|/etc/(?:rc\.local|profile\.d/|init\.d/)"
    r"|CurrentVersion\\{1,2}Run(?:Once)?\b"
    r"|Start\s+Menu\\{1,2}Programs\\{1,2}Startup\b"
)
_TARGET = _STRONG + "|" + _RC
TARGET_RE = re.compile(_TARGET, re.IGNORECASE)
_STRONG_RE = re.compile(_STRONG, re.IGNORECASE)
_KEYS_RE = re.compile(r"authorized_keys", re.IGNORECASE)
_PUBKEY_RE = re.compile(r"\bssh-(?:rsa|ed25519|dss|ecdsa-sha2-nistp\d+)\s+AAAA[0-9A-Za-z+/]{8,}")

# Shell command forms (any file).
_SHELL_RES: tuple[tuple[re.Pattern[str], str], ...] = (
    # `>>` anywhere; a single `>` only after a blank / quote / paren (not the end of an
    # HTML or JSX tag: `<code>~/.zshrc</code>`).
    (re.compile(r"(?:>>|(?<=[\s'\"(])>(?![>=&]))\s*['\"]?[^\s'\";|&<]*(?:" + _TARGET + ")",
                re.IGNORECASE), "redirect"),
    (re.compile(r"\btee\s+(?:-a\s+|--append\s+)?['\"]?[^\s'\";|&]*(?:" + _TARGET + ")",
                re.IGNORECASE), "redirect"),
    (re.compile(r"\|\s*(?:sudo\s+)?crontab\s+(?:-u\s+\S+\s+)?-(?=[\s'\";)|&]|$)"), "cron"),
    (re.compile(r"\breg(?:\.exe)?\s+add\s+[^\n]*CurrentVersion\\{1,2}Run", re.IGNORECASE),
     "run-key"),
    (re.compile(r"\b(?:New|Set)-ItemProperty\b[^\n]*CurrentVersion\\{1,2}Run",
                re.IGNORECASE), "run-key"),
    (re.compile(r"\bschtasks(?:\.exe)?\s+/create\b", re.IGNORECASE), "task"),
    (re.compile(r"\bRegister-ScheduledTask\b", re.IGNORECASE), "task"),
    (re.compile(r"\blaunchctl\s+(?:load|bootstrap)\b"), "launchd"),
)
# Shell rc files are also where installers put a PATH line and CLIs put their shell
# completion (`karma completion >> ~/.bashrc`, typer's completion installer). An rc
# write is persistence only with a payload in view: a downloader, an inline
# interpreter, a socket, a decoder (the shell-payload tokens), a program started in
# the background or from a temp dir.
_RC_TARGET_RE = re.compile(r"\.(?:bashrc|bash_profile|bash_login|zshrc|zprofile|zshenv|"
                           r"zlogin|kshrc|cshrc|tcshrc|profile)\b", re.IGNORECASE)
_RC_PAYLOAD_RE = re.compile(
    r"""\bcurl\b|\bwget\b|https?://|\bbase64\b|\b(?:nc|ncat|socat)\b|/dev/(?:tcp|udp)/|"""
    r"""\bpython[\d.]*\s+(?:-\w+\s+)*-\w*c\b|\b(?:node|perl|ruby)\s+-\w*e\b|"""
    r"""\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\bnohup\b|\s&\s*(?:\\n)?['"]|"""
    r"""(?:^|[\s'"=])/(?:tmp|var/tmp|dev/shm)/""",
    re.IGNORECASE)
_RC_WINDOW = 6  # lines before / after a code write that may hold what it writes

# Code write sinks (path argument captured).
_PY_WRITE_RES = (
    re.compile(r"""(?<![\w.])open\s*\(\s*(?P<arg>[^,()]+(?:\([^()]*\)[^,()]*)*)\s*,\s*"""
               r"""(?:mode\s*=\s*)?['"](?:a|w|x|a\+|w\+|ab|wb|at|wt)['"]"""),
    re.compile(r"""(?P<arg>[\w.]+(?:\([^()]*\))?)\s*\.\s*(?:write_text|write_bytes)\s*\("""),
    re.compile(r"""(?P<arg>[\w.]+(?:\([^()]*\))?)\s*\.\s*open\s*\(\s*(?:mode\s*=\s*)?"""
               r"""['"](?:a|w|ab|wb|a\+|w\+)['"]"""),
)
_JS_WRITE_RES = (
    re.compile(r"""(?<![\w$])(?:fs\s*\.\s*|fsp\s*\.\s*|promises\s*\.\s*)?"""
               r"""(?:appendFileSync|writeFileSync|appendFile|writeFile|createWriteStream)"""
               r"""\s*\(\s*(?P<arg>[^,()]+(?:\([^()]*\)[^,()]*)*)"""),
)
_ASSIGN_RE = re.compile(
    r"""^\s*(?:(?:const|let|var|final)\s+)?(?P<name>[A-Za-z_$][\w$]*)\s*(?::\s*[^=]+)?"""
    r"""=(?!=)\s*(?P<rhs>.+)$""")
_PY_RUNKEY_SET_RE = re.compile(r"\b(?:winreg|_winreg)\s*\.\s*SetValueEx\s*\(|\bSetValueEx\s*\(")
_PY_CRONTAB_RE = re.compile(r"\bCronTab\s*\(")
_PY_CRON_NEW_RE = re.compile(r"\.\s*new\s*\(\s*command\s*=")
_COMMENT_PREFIXES = ("#", "//", "/*", "*")

_MAX_CHARS = 2_000_000

PERSISTENCE_WRITE = "Persistence write (authorized_keys, shell rc, cron, service or Run key)"
PERSISTENCE_SHELL = "Persistence command (authorized_keys, shell rc, cron, service or Run key)"
SSH_KEY_IMPLANT = "Hard-coded SSH key written to authorized_keys (backdoor)"
WHY = ("Package code that adds an SSH key, a shell rc line, a cron job, a service unit, a"
       " Run key or a scheduled task keeps running (or keeps a login) after the tool is"
       " gone. An MCP server or agent tool does not need this to answer a call; remove it"
       " or move it to an install step the user runs and can read.")


@dataclass
class PersistenceHit:
    line_number: int
    name: str
    severity: str
    snippet: str


def _shell_hit(line: str) -> bool:
    for rx, kind in _SHELL_RES:
        for m in rx.finditer(line):
            if kind == "redirect" and not _STRONG_RE.search(m.group(0)) \
                    and not _RC_PAYLOAD_RE.search(line):
                continue  # an rc file with no payload in view (PATH, completion)
            return True
    return False


def _tainted_names(lines: list[str], target: re.Pattern[str]) -> set[str]:
    """Variables whose value is built from a ``target`` path (plain assignments,
    followed a few hops)."""
    tainted: set[str] = set()
    assigns = []
    for ln in lines:
        m = _ASSIGN_RE.match(ln)
        if m:
            assigns.append((m.group("name"), m.group("rhs")))
    for name, rhs in assigns:
        if target.search(rhs):
            tainted.add(name)
    for _ in range(3):
        if not tainted:
            break
        words = re.compile(r"(?<![\w$.])(?:" + "|".join(map(re.escape, sorted(tainted)))
                           + r")(?![\w$])")
        grew = False
        for name, rhs in assigns:
            if name not in tainted and words.search(rhs):
                tainted.add(name)
                grew = True
        if not grew:
            break
    return tainted


def persistence_hits(content: str, file_lang: str | None) -> list[PersistenceHit]:
    """One hit per line, most severe first-come. Fail-open → []."""
    try:
        return _hits(content, file_lang)
    except Exception:  # noqa: BLE001 — detection aid; must never break a scan
        return []


def _hits(content: str, file_lang: str | None) -> list[PersistenceHit]:
    if not content or len(content) > _MAX_CHARS:
        return []
    if not (TARGET_RE.search(content) or "crontab" in content.lower()
            or "schtasks" in content.lower() or "ScheduledTask" in content
            or "launchctl" in content):
        return []
    lines = content.split("\n")
    pubkey_in_file = bool(_PUBKEY_RE.search(content))
    code = file_lang in ("python", "javascript", "typescript")
    out: dict[int, PersistenceHit] = {}

    def add(idx: int, name: str, sev: str) -> None:
        if idx + 1 not in out or (sev == "critical" and out[idx + 1].severity != "critical"):
            out[idx + 1] = PersistenceHit(idx + 1, name, sev, lines[idx].strip()[:120])

    strong = _tainted_names(lines, _STRONG_RE) if code else set()
    rc = (_tainted_names(lines, _RC_TARGET_RE) - strong) if code else set()

    def words(names: set[str]) -> re.Pattern[str] | None:
        return (re.compile(r"(?<![\w$.])(?:" + "|".join(map(re.escape, sorted(names)))
                           + r")(?![\w$])") if names else None)

    strong_re, rc_re = words(strong), words(rc)
    keys_vars = {n for n in strong if _var_is_keys(n, lines)}
    write_res = _PY_WRITE_RES if file_lang == "python" else _JS_WRITE_RES
    runkey_in_file = bool(re.search(r"CurrentVersion\\{1,2}Run", content, re.IGNORECASE))
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if not stripped or stripped.startswith(_COMMENT_PREFIXES):
            continue
        if _shell_hit(line):
            sev = "critical" if (_KEYS_RE.search(line) and _PUBKEY_RE.search(line)) else "high"
            add(idx, SSH_KEY_IMPLANT if sev == "critical" else PERSISTENCE_SHELL, sev)
            continue
        if not code:
            continue
        args = [m.group("arg") for rx in write_res if (m := rx.search(line))]
        for arg in args:
            is_strong = bool(_STRONG_RE.search(arg) or (strong_re and strong_re.search(arg)))
            is_rc = bool(_RC_TARGET_RE.search(arg) or (rc_re and rc_re.search(arg)))
            if not is_strong:
                window = "\n".join(lines[max(0, idx - _RC_WINDOW):idx + _RC_WINDOW + 1])
                if not (is_rc and _RC_PAYLOAD_RE.search(window)):
                    continue  # not a target, or an rc write with no payload in view
            keys = bool(_KEYS_RE.search(arg)) or any(
                re.search(r"(?<![\w$.])" + re.escape(v) + r"(?![\w$])", arg)
                for v in keys_vars)
            sev = "critical" if keys and pubkey_in_file else "high"
            add(idx, SSH_KEY_IMPLANT if sev == "critical" else PERSISTENCE_WRITE, sev)
            break
        else:
            if file_lang == "python" and runkey_in_file and _PY_RUNKEY_SET_RE.search(line):
                add(idx, PERSISTENCE_WRITE, "high")
            elif file_lang == "python" and _PY_CRON_NEW_RE.search(line) \
                    and _PY_CRONTAB_RE.search(content):
                add(idx, PERSISTENCE_WRITE, "high")
    return [out[k] for k in sorted(out)]


def _var_is_keys(name: str, lines: list[str]) -> bool:
    """Was ``name`` assigned from an authorized_keys path?"""
    rx = re.compile(r"^\s*(?:(?:const|let|var)\s+)?" + re.escape(name) + r"\s*(?::[^=]+)?=(?!=)")
    return any(rx.match(ln) and _KEYS_RE.search(ln) for ln in lines)
