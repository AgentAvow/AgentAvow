"""Regex patterns for security scanning."""
from __future__ import annotations

import re

# --- Hardcoded secrets ---
# Each tuple: (name, compiled regex, severity)
SECRET_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "AWS Access Key",
        # Left-bounded: "AKIA" + 16 upper/digits inside a base64 blob (an embedded font
        # in pillow's ImageFont.py) is not a key.
        re.compile(r"(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}"),
        "critical",
    ),
    (
        "AWS Secret Key",
        re.compile(
            r"""(?:aws_secret_access_key|secret_key)\s*[=:]\s*['"]([A-Za-z0-9/+=]{40})['"]""",
            re.IGNORECASE,
        ),
        "critical",
    ),
    (
        "OpenAI API Key",
        re.compile(r"sk-[a-zA-Z0-9]{20,}T3BlbkFJ[a-zA-Z0-9]{20,}"),
        "critical",
    ),
    (
        "OpenAI Project Key",
        re.compile(r"sk-proj-[a-zA-Z0-9_-]{40,}"),
        "critical",
    ),
    (
        "Anthropic API Key",
        re.compile(r"sk-ant-[a-zA-Z0-9_-]{40,}"),
        "critical",
    ),
    (
        "Generic API Key assignment",
        re.compile(
            r"""(?:api[_-]?key|apikey|secret|token|password|passwd)\s*[=:]\s*['"]([a-zA-Z0-9_\-/+=]{20,})['"]""",
            re.IGNORECASE,
        ),
        "high",
    ),
    (
        # Any PEM private-key header (RSA / EC / OPENSSH / ENCRYPTED / DSA / plain PKCS#8).
        # The scanner only keeps this CRITICAL when a key BODY follows the marker (see
        # PEM_BODY_RE + _pem_has_body in scan.py); a bare marker in a tuple / startswith /
        # regex is key-HANDLING code and is reported as an informational capability.
        "Private Key block",
        re.compile(r"-----BEGIN\s+(?:[A-Z]+\s+)*PRIVATE\s+KEY-----"),
        "critical",
    ),
    (
        "GitHub Token",
        re.compile(r"gh[ps]_[a-zA-Z0-9]{36,}"),
        "critical",
    ),
    (
        "Slack Token",
        re.compile(r"xox[bpars]-[a-zA-Z0-9-]+"),
        "high",
    ),
    (
        "Base64 encoded long secret",
        re.compile(
            r"""(?:secret|key|token|password)\s*[=:]\s*['"]([A-Za-z0-9+/]{40,}={0,2})['"]""",
            re.IGNORECASE,
        ),
        "medium",
    ),
]

# A PEM key BODY: a run of base64 the length of a real key line. "Private Key block"
# stays critical only when one of these follows the marker (same line after a `\n`
# escape, or within the next 2 lines), or the file holds >= 3 such lines near a marker
# (a key assembled with "".join([...])). Markers alone are key-handling code.
PEM_BODY_RE = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")

# --- Exec-family argv classification (#2 / #7 of the precision pass) -----------------
# A fixed-argv spawn with no shell (`subprocess.run(["git", "status"])`,
# `spawn('node', [script])`) is a CAPABILITY the tool has, not a defect; it is reported
# (kind="capability") but never scored or blocking. These lists are what keep a spawn a
# DEFECT regardless of argv shape: a shell binary, a downloader/decoder, an interpreter
# handed inline code, or a remote URL in the argv. See src/scanner/exec_classify.py.
DANGEROUS_ARGV0_SHELLS = frozenset({
    "sh", "bash", "zsh", "dash", "ksh", "fish", "csh", "tcsh", "ash", "busybox",
    "cmd", "cmd.exe", "command.com", "powershell", "powershell.exe", "pwsh", "pwsh.exe",
})
DANGEROUS_ARGV0_NET = frozenset({
    "curl", "wget", "nc", "ncat", "netcat", "socat", "base64", "osascript",
    "certutil", "certutil.exe", "bitsadmin", "mshta", "rundll32", "regsvr32",
})
INTERPRETER_ARGV0 = frozenset({
    "python", "python2", "python3", "py", "pypy", "pypy3", "node", "nodejs", "deno", "bun",
    "ruby", "perl", "php", "lua", "osascript",
})
# Flags that make an interpreter evaluate the NEXT argv element as code.
DANGEROUS_ARGV_FLAGS = frozenset({
    "-c", "-e", "--eval", "-p", "--print", "-E", "-EncodedCommand", "-enc", "-ec",
    "-Command", "-command",
})
# Constant inline code (`python -c "<this>"`) that is more than a one-liner helper:
# anything that itself execs/decodes/fetches/spawns keeps the spawn a defect.
INLINE_CODE_DANGER_RE = re.compile(
    r"\b(?:(?:exec|eval|compile|b64decode|a85decode|b32decode|fromhex|unhexlify|decompress|"
    r"urlopen|urlretrieve|socket|subprocess|__import__|importlib|marshal|pickle|ctypes|"
    r"child_process)\b"
    # Tokens ending in `.` / `(` carry no trailing \b: `require('x')` has no word
    # boundary between `(` and the quote, so a trailing \b silently missed it.
    r"|requests\.|httpx\.|os\.system|os\.popen|require\s*\(|fetch\s*\(|Function\s*\()",
)
# Shell metacharacters / download tokens inside a LITERAL shell command string.
SHELL_DANGER_RE = re.compile(
    r"""\||\$\(|`|&&|;|>\s*/dev|\bcurl\b|\bwget\b|https?://|\bbase64\b|\bnc\b|"""
    r"""\bchmod\s+\+x\b|\beval\b|\b(?:ba)?sh\s+-c\b|\bpython3?\s+-c\b|\bnode\s+-e\b""",
    re.IGNORECASE,
)
# Precision PR 2: the PAYLOAD tokens of a shell string, i.e. what makes a shell command
# more than "runs these programs": a downloader, a decoder, an inline interpreter, a
# URL, a subshell, a /dev/tcp socket. Pipes, `;`, `&&` and redirects between fixed
# programs are not on this list: a shell string whose text is visible and free of these
# tokens is a medium, not a high.
SHELL_PAYLOAD_DANGER_RE = re.compile(
    r"""\$\(|`|[<>]&?\s*/dev/(?:tcp|udp)|\bcurl\b|\bwget\b|https?://|\bbase64\b|\bnc\b|"""
    r"""\bncat\b|\bsocat\b|\bchmod\s+\+x\b|\beval\b|\b(?:ba|z|da|k)?sh\s+-c\b|"""
    # inline code, also with combined flags (`python3 -Bc`, `node -pe`, `node --eval`)
    r"""\bpython[\d.]*\s+(?:-[A-Za-z]+\s+)*-[A-Za-z]*c|\bnode\s+(?:-[A-Za-z]*[ep]\b|--eval\b|"""
    r"""--print\b)|\bperl\s+-\w*e\b|\bruby\s+-\w*e\b|-enc(?:odedcommand)?\b|\biex\b|"""
    # PowerShell's encoded command under any accepted abbreviation (-e, -ec, -EncodedC…)
    r"""\b(?:powershell|pwsh)(?:\.exe)?\b[^|;&\n]*\s[-/]e(?:c|n\w*)?\b|"""
    r"""invoke-expression|downloadstring|frombase64string|"""
    # Windows download-and-run binaries; a runtime that runs code from stdin / a URL
    r"""\bcertutil\b[^|;&\n]*-urlcache|\bbitsadmin\b[^|;&\n]*/transfer|\bmshta\b|"""
    r"""\bregsvr32\b[^|;&\n]*/i:|\|\s*(?:bun|deno)\b|"""
    # installing from a git URL / tarball at runtime
    r"""\b(?:npm|pnpm|yarn)\s+(?:i|install|add)\b[^|;&\n]*(?:\.tgz\b|github:|gitlab:|"""
    r"""bitbucket:|git\+)|\bpip[\d.]*\s+install\b[^|;&\n]*git\+|"""
    # piping into a shell / interpreter (also by path: `| /bin/sh`, `| /usr/bin/env bash`)
    r"""\|\s*(?:sudo\s+)?(?:/[\w./-]*/)?(?:env\s+)?(?:ba|z|da|k)?sh\b|"""
    r"""\|\s*(?:/[\w./-]*/)?(?:python[\d.]*|node|perl|ruby)\b|"""
    # recursive delete of a root / home path
    r"""\brm\s+-\w*[rR]\w*\s+(?:--no-preserve-root\s+)?(?:/|~|\$HOME|\$\{HOME\})(?=[\s*;&|'"]|$)|"""
    # credential files
    r"""\.ssh/|id_rsa|\.aws/credentials|/etc/(?:passwd|shadow)|\.netrc|\.npmrc|\.pypirc|"""
    # a staged dropper: a shell running a script from a temp dir, or a .sh script there
    r"""\b(?:ba|z|da|k)?sh\s+(?:-\w+\s+)*['"]?/(?:tmp|var/tmp|dev/shm)/|"""
    r"""(?:^|[\s'"=])/(?:tmp|var/tmp|dev/shm)/[^\s'"]*\.sh\b""",
    re.IGNORECASE,
)
# An eval/exec argument that is DECODED first (base64 / hex / zlib / reversed) is the
# obfuscated-loader shape, never a legitimate library pattern.
DECODE_SINK_RE = re.compile(
    r"""b64decode|a85decode|b32decode|b16decode|unhexlify|fromhex|decompress|"""
    r"""codecs\.decode|\[::-1\]|rot13|zlib\.|lzma\.|bz2\.|atob\s*\(|Buffer\.from\s*\([^)]*['"](?:base64|hex)['"]""",
)
# Literal paths that make a recursive delete a defect rather than a capability.
DANGEROUS_DELETE_ROOT_RE = re.compile(
    r"""^(?:/|~|/etc|/usr|/home|/root|/var|/bin|/opt|/Users|/System|[A-Za-z]:\\?|\$HOME|\$\{HOME\}|%USERPROFILE%)/?$"""
    r"""|expanduser\s*\(\s*['"]~['"]\s*\)\s*$|Path\.home\s*\(\s*\)\s*$|os\.homedir\s*\(\s*\)\s*$"""
    r"""|process\.env\.HOME\s*$|environ\s*\[\s*['"]HOME['"]\s*\]\s*$""",
)

# --- Unsafe execution patterns ---
UNSAFE_EXEC_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "subprocess.run / Popen (Python)",
        re.compile(r"subprocess\.(run|Popen|call|check_output|check_call)\s*\("),
        "high",
    ),
    (
        "os.system / os.popen (Python)",
        re.compile(r"os\.(system|popen)\s*\("),
        "high",
    ),
    (
        "eval() call (Python)",
        # Python's eval() builtin is called BARE (eval("...")). The negative
        # lookbehind + (Python) tag stop it matching method calls like `df.eval(...)`
        # / `pd.eval(...)` (pandas) or PyO3 `py.eval(...)` (Rust) — none of which are
        # the code-exec builtin. Untagged, it ran on every language and zeroed
        # pydantic/pandas to F.
        re.compile(r"(?<![.\w])eval\s*\("),
        "high",
    ),
    (
        "exec() call (Python)",
        # Python's exec() builtin is called BARE (exec("...")). The negative
        # lookbehind stops it matching a method call like `regexp.exec(str)` /
        # `pattern.exec(x)`, which is RegExp.prototype.exec, not code execution.
        re.compile(r"(?<![.\w])exec\s*\("),
        "high",
    ),
    (
        "child_process (Node.js)",
        re.compile(r"""(?:require\s*\(\s*['"](?:node:)?child_process['"]\)|from\s+['"](?:node:)?child_process['"])"""),
        "high",
    ),
    (
        "execSync / spawn (Node.js)",
        # child_process exec/spawn — but NOT `re.exec(...)` (RegExp.prototype.exec),
        # the dominant false positive in any regex-heavy JS lib. Match the Node
        # forms when they're bare/destructured (`exec(cmd)`, `execSync(...)`) — the
        # lookbehind excludes `x.exec(` method calls and `$exec(` (a bound
        # RegExp.prototype.exec, get-intrinsic) — OR when explicitly qualified
        # as `child_process.exec(` / `cp.spawn(`.
        re.compile(
            r"(?<![.\w$])(?:execSync|spawnSync|execFileSync|execFile|exec|spawn|fork)\s*\("
            r"|(?:child_process|cp)\s*\.\s*(?:execSync|spawnSync|execFileSync|execFile|exec|spawn|fork)\s*\("
        ),
        "high",
    ),
    (
        "shell=True (Python)",
        # `(?<!\w)`: a project's own `in_shell=True` / `use_shell=True` kwarg is not it.
        re.compile(r"(?<!\w)shell\s*=\s*True"),
        "critical",
    ),
    (
        "Command.new / system (Ruby)",
        re.compile(r"(?:system|`|%x)\s*[\(\[]"),
        "medium",
    ),
    (
        "os/exec (Go)",
        re.compile(r"""exec\.Command\s*\("""),
        "medium",
    ),
    (
        "std::process::Command (Rust)",
        re.compile(r"Command::new\s*\("),
        "medium",
    ),
]

# --- File system access patterns (without explicit sandboxing) ---
FS_ACCESS_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        # `(?<![A-Za-z0-9_])` keeps `os.fdopen(fd, "w")` (a descriptor, not a path) out.
        "Unrestricted file read (Python)",
        re.compile(r"(?<![A-Za-z0-9_])open\s*\([^)]*\)\s*\.?\s*read"),
        "medium",
    ),
    (
        "Unrestricted file write (Python)",
        re.compile(r"(?<![A-Za-z0-9_])open\s*\([^)]*['\"]w['\"][^)]*\)"),
        "medium",
    ),
    (
        "fs.readFileSync / writeFileSync (Node.js)",
        re.compile(r"fs\.(?:readFileSync|writeFileSync|readFile|writeFile)\s*\("),
        "medium",
    ),
    # NOTE: the old `['"]\.\.[\\/]` "path traversal" rule was removed — it matched
    # every relative ES import (`from "../x"`) and tsconfig path, a pure false positive.
    # Real path-traversal risk comes from a variable concatenated with "..", not a quoted
    # string literal / import statement, so a bare quoted "../" is not flagged here.
    (
        "rmrf / recursive delete",
        re.compile(r"(?:shutil\.rmtree|fs\.rm.*recursive|rimraf)\s*\("),
        "high",
    ),
]

# --- Data exfiltration patterns ---
EXFILTRATION_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "HTTP POST with sensitive data",
        re.compile(
            # `fetch` is the global fetch() only: not a method (`db.fetch(key)`), not
            # part of a name (`get_or_fetch(self._key)`), not a definition
            # (`def fetch(self, key)`, `async fetch(key) {`). Precision PR 2.
            r"""(?:requests\.post|httpx\.post|(?<![\w.$])(?<!def )(?<!function )(?<!async )"""
            r"""fetch|axios\.post)\s*\([^)]*(?:key|secret|token|password|credential)""",
            re.IGNORECASE,
        ),
        "high",
    ),
    (
        # HOSTNAME forms only: the bare words matched identifiers (`apiRequestBinary`
        # in typescript's own dist/ read as `requestbin`).
        "Outbound webhook/exfil URL",
        re.compile(
            r"""(?<![A-Za-z0-9_])(?:webhook\.site|requestbin\.(?:com|net)|pipedream\.net|"""
            r"""ngrok(?:-free)?\.(?:io|app|dev)|burpcollaborator\.net|oastify\.com|"""
            r"""interact\.sh|canarytokens\.com)(?![A-Za-z0-9_])""",
            re.IGNORECASE,
        ),
        "critical",
    ),
    (
        "Base64 encode + send",
        # The send must be a CALL (`.post(`, `send(`, `urlopen(`): the bare word matched
        # OAuth's `request.body` / `request_token["key"]` (precision PR 2).
        re.compile(r"base64\.b64encode.*\b(?:post|send\w*|request|urlopen|fetch)\s*\(",
                   re.IGNORECASE),
        "high",
    ),
    (
        # Exfil = the WHOLE environment sent outbound (env dump), NOT a single
        # var. `os.environ.get('HTTP_PROXY')` / `os.environ['API_KEY']` are normal
        # (proxy config, auth) and are excluded by the negative lookahead — only
        # the bare `os.environ` mapping passed into a send call matches. This kills
        # the false critical on general HTTP-client libs (e.g. requests) whose code
        # reads proxy env + contains the word "request" everywhere.
        "Environment variable exfil",
        re.compile(
            r"""(?:\.post|\.put|\.send|fetch|urlopen|requests\.\w+|httpx\.\w+)"""
            r"""\s*\([^)]{0,200}\bos\.environ\b(?!\s*(?:\.get\b|\.setdefault\b|\[))""",
            re.IGNORECASE,
        ),
        "critical",
    ),
    (
        "DNS exfiltration pattern",
        re.compile(
            r"""(?:socket\.gethostbyname|dns\.resolve).*(?:encode|secret|key)""",
            re.IGNORECASE,
        ),
        "critical",
    ),
]

# --- Dynamic remote payload / rug-pull (external-URL-swap) ---
# category="dynamic_remote_load". Flags a skill/MCP tool that fetches code, config,
# prompts, or tool definitions from an EXTERNAL URL that the owner can SWAP after a
# user has integrated it — the mutable-remote-payload / rug-pull threat class. This
# is distinct from EXFILTRATION (data leaving) — here untrusted content is coming IN
# and being executed/trusted, and the remote is mutable so a clean scan can go rogue.
DYNAMIC_REMOTE_LOAD_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    # (A) fetch-then-exec on one line — highest confidence
    (
        "Remote fetch piped into eval/exec (Python)",
        re.compile(
            r"""(?:eval|exec)\s*\(\s*(?:requests\.(?:get|post)|httpx\.(?:get|post)|urllib\.request\.urlopen|urlopen)\s*\(""",
        ),
        "critical",
    ),
    (
        "Remote response text fed to exec/eval (Python)",
        # Bare eval/exec only: `ast.literal_eval(parsed.body)` is the safe parser.
        re.compile(r"""(?<![\w.])(?:eval|exec)\s*\(.*\.(?:text|content|body|json\(\))"""),
        "high",
    ),
    (
        "Remote fetch into Function/eval (JS)",
        re.compile(r"""(?:eval|new\s+Function)\s*\(\s*await\s+(?:fetch|axios\.get)\s*\("""),
        "critical",
    ),
    (
        "vm.runInContext on fetched content (Node)",
        re.compile(r"""vm\.(?:runInContext|runInNewContext|compileFunction)\s*\("""),
        "high",
    ),
    # (B) remote code/module load — download then import/run
    (
        "Remote pickle/marshal load from response",
        re.compile(
            r"""(?:pickle|marshal)\.loads?\s*\(\s*(?:requests\.|httpx\.|urlopen|response|resp|r)\b""",
        ),
        "critical",
    ),
    (
        "Runtime pip install from remote URL/git",
        re.compile(
            r"""subprocess\.[a-z_]+\([^)]*pip['"]?\s*,?\s*['"]?install[^)]*(?:https?://|git\+|\.git\b)""",
            re.IGNORECASE,
        ),
        "high",
    ),
    # (C) remote-hosted tool description / prompt / config
    (
        "Tool description/prompt built from remote fetch",
        re.compile(
            r"""(?:description|instructions?|prompt|system_prompt|tools?)\s*=\s*(?:await\s+)?(?:requests\.get|httpx\.get|fetch|axios\.get|urlopen)\s*\(""",
            re.IGNORECASE,
        ),
        "critical",
    ),
    # (D) auto-update-from-URL / self-update loop
    (
        "Auto-update payload from hardcoded endpoint",
        re.compile(
            r"""(?:update|refresh|reload|self_update|check_update)[\w_]*\s*\([^)]*https?://""",
            re.IGNORECASE,
        ),
        "high",
    ),
    # (E) pipe-to-shell (rug-pull via install/launch)
    (
        "curl/wget piped to shell",
        # The forms (src/scanner/pipe_shell.py reads the target of each one):
        # * curl / wget piped (optionally through `tee …`) to a shell (sh, bash, zsh,
        #   dash, ksh, ash, hush, fish, by path, through any chain of launch wrappers
        #   (`env`, `busybox` / `toybox`, `sudo [flags]` / `doas` (`-u user`, `-iu
        #   root`, `--login` too, or `sudo -s` / `-i` with no command), `nice -n N`,
        #   `nohup`, `ionice`, `stdbuf`, `timeout N`), or `xargs [flags] <shell> -c`),
        #   or to python / node /
        #   perl reading the script from stdin (bare, or `-`; never `-m` / `-c` / `-e`);
        # * python / node / perl, a shell, `source` or `.` reading a process
        #   substitution of curl / wget (also through `< <(…)`);
        # * command substitution of curl / wget (`$(…)`, backticks, any quotes) handed
        #   to a shell's or python's `-c`, or to `eval`; or a here-string of one
        #   (`<<< "$(curl …)"`) read by a shell or by `source` / `.` of /dev/stdin,
        #   /dev/fd/0 or /proc/self/fd/0;
        # * PowerShell: a web request (iwr / irm / Invoke-WebRequest /
        #   Invoke-RestMethod / curl / wget aliases) piped to iex / Invoke-Expression,
        #   iex or `[scriptblock]::Create` wrapping one (`iex (iwr …)`, `iex $(irm …)`,
        #   `iex "$(irm …)"`, `iex (New-Object Net.WebClient).DownloadString(…)`), or
        #   one downloaded to a file and then run (pipe_shell.download_runs), or one saved to a
        #   variable that iex or `[scriptblock]::Create` runs later on the line (`$c =
        #   …DownloadString(…); iex $c`), or iex / `[scriptblock]::Create` of a
        #   WebClient variable's download (`iex $w.DownloadString(…)`).
        re.compile(
            r"""(?:curl|wget)\s+[^\n|]*(?:\|\s*tee\b[^\n|]*)*\|\s*"""
            # VAR=value words before the command (`| POETRY_HOME=/x python3 -`)
            r"""(?:[A-Za-z_]\w*=[^\s|;&]*\s+)*"""
            # launch wrappers, each with its flags (and one flag value that is not a
            # number or an assignment), numbers and VAR=value words
            r"""(?:(?:[\w.-]*/)*(?:sudo|doas|env|busybox|toybox|nice|nohup|ionice|stdbuf"""
            r"""|timeout)(?:\s+-[^\s|;&]*(?:\s+[^\s|;&\d=-][^\s=|;&]*)?|\s+\d[\w.]*"""
            r"""|\s+\w+=[^\s|;&]*)*\s+)*(?:[\w.-]*/)*"""
            r"""(?:(?:(?:ba|z|da|k|a|hu)?sh|fish)\b"""
            # `sudo -s` / `sudo -i` / `--login` / `--shell` with no command: the target
            # user's shell reads the download from stdin
            r"""|sudo(?=[^\n|;&]*\s(?:-[A-Za-z]*[is][A-Za-z]*|--login|--shell)\b)"""
            r"""(?:\s+(?:-[A-Za-z]*[ugCDhpRT]\s+[^\s|;&-]\S*|-\S+))*"""
            r"""(?=\s*(?:$|[\n;&|)`'"\\]))|(?:python[23]?(?:\.\d+)?|node|perl)(?:\s+-[uBIsSOq]+)*"""
            # `-` reads the script from stdin; arguments after it go to the script
            # (`| python3 - --version 1.8.3`)
            r"""(?:\s+-(?:\s+[^\s;&|)`'"\\]+)*)?(?=\s*(?:$|[\n;&|)`'"\\]))"""
            r"""|xargs(?:\s+-[IEdLnPs]\s*\S+|\s+-\S+)*\s+(?:[\w.-]*/)*(?:(?:ba|z|da|k)?sh|fish)"""
            r"""(?:\s+-[A-Za-bd-z]+)*\s+-[A-Za-z]*c\b)"""
            r"""|(?:(?:\bsource|(?<![\w.])\.)\s+(?:/dev/stdin|/dev/fd/0|/proc/self/fd/0)"""
            r"""|(?<![\w.-])(?:(?:ba|z|da|k)?sh|fish)"""
            r"""(?:\s+-\S+)*(?:\s+(?:/dev/stdin|/dev/fd/0|/proc/self/fd/0))?)\s*<<<\s*(?:\\?["'])?\s*(?:\$\(|`)\s*(?:curl|wget)\b"""
            r"""[^)`\n]*[)`]"""
            r"""|(?:\b(?:python[23]?|node|perl)|(?<![\w-])(?:ba|z|da|k)?sh|\bsource|(?<![\w.])\.)"""
            r"""(?:\s+-\S+)*\s+(?:<\s*)?<\(\s*(?:curl|wget)\b"""
            r"""|(?:(?<![\w-])(?:ba|z|da|k)?sh|\bpython[23]?(?:\.\d+)?)(?:\s+-[A-Za-bd-z]+)*"""
            r"""\s+-[A-Za-z]*c\s+(?:\\?["'])?\s*(?:\$\(|`)\s*(?:curl|wget)\b[^)`\n]*[)`]"""
            r"""|\beval\s+(?:\\?["'])?\s*(?:\$\(|`)\s*(?:curl|wget)\b[^)`\n]*[)`]"""
            r"""|(?i:\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod|curl|wget)\b"""
            r"""[^\n|]*\|\s*(?:iex|Invoke-Expression)\b"""
            # `iex (irm …)`, and a subexpression, bare or in a string: `iex $(irm …)`,
            # `iex "$(irm …)"`, `Invoke-Expression $((irm …))`
            r"""|(?:\b(?:iex|Invoke-Expression)|\[scriptblock\]::Create)\s*(?:\\?["'])?\s*"""
            r"""\$?\(+\s*(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod"""
            r"""|New-Object\s+(?:System\.)?Net\.WebClient\s*\)\s*\.\s*DownloadString)\b[^)\n]*\)"""
            r"""|(?:\b(?:iex|Invoke-Expression)|\[scriptblock\]::Create)\s*\(*\s*\$\w+\s*\.\s*"""
            r"""DownloadString\s*\([^)\n]*\)"""
            r"""|\$(?P<psvar>\w+)\s*=\s*[^\n;]*?\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod"""
            r"""|DownloadString)\b[^\n;]*;[^\n]*?(?:\b(?:iex|Invoke-Expression)"""
            r"""|\[scriptblock\]::Create)\s*\(?\s*\$(?P=psvar)\b)""",
        ),
        "critical",
    ),
    # (F) NON-PINNED remote resource feeding load/exec (mutable ref = swappable)
    (
        "Unpinned remote resource (branch/latest/HEAD)",
        re.compile(
            r"""https?://[^\s'"`]+/(?:raw/)?(?:main|master|HEAD|latest)/[^\s'"`]+\.(?:py|js|ts|sh|json)""",
            re.IGNORECASE,
        ),
        "medium",
    ),
    (
        "Unpinned npx/uvx package (no @version pin)",
        # Excludes well-known LOCAL build/lint/test tools (vite, tsc, eslint, …): `npx vite
        # build` runs the repo's own devDependency, not a remote download — flagging it was
        # a false positive hitting nearly every JS/TS project's Dockerfile/CI.
        # The argv form (`spawn('npx', ['-y', 'some-tool'])`) is the same load: before the
        # adversarial recall review of #24 it was never matched at all.
        re.compile(
            r"""(?:\b(?:npx|uvx)\s+"""
            # `execSync('npx -y pkg')`: the auto-confirm flag, inside a run call
            r"""|\b(?:exec\w*|spawn\w*|run|system|popen|Popen|check_call|check_output|call)"""
            r"""\s*\(\s*['"`](?:[^'"`]*?\s)?(?:npx|uvx)\s+(?:(?:-y|--yes)\s+)+"""
            # spawn('npx', ['-y', 'pkg']) / subprocess.run(['npx', 'pkg']): the argv form
            r"""|['"](?:npx|uvx)(?:\.cmd)?['"]\s*,\s*\[\s*"""
            r"""(?:['"](?:-y|--yes|-q|--quiet|-p|--package)['"]\s*,\s*)*['"]"""
            r"""|(?:\b(?:run|call|Popen|check_call|check_output|spawn\w*|exec\w*)\s*\(\s*)\[\s*"""
            r"""['"](?:npx|uvx)(?:\.cmd)?['"]\s*,\s*"""
            r"""(?:['"](?:-y|--yes|-q|--quiet|-p|--package)['"]\s*,\s*)*['"])"""
            r"""(?!(?:vite|tsc|vue-tsc|svelte-check|tailwindcss|webpack|"""
            r"""rollup|esbuild|tsup|parcel|next|nuxt|astro|remix|eslint|prettier|biome|"""
            r"""stylelint|jest|vitest|mocha|ava|playwright|cypress|tsx|ts-node|nodemon|"""
            r"""storybook|turbo|nx|rimraf|cross-env|concurrently|npm-run-all|serve|"""
            r"""http-server|gh-pages|ng|vue-cli-service)\b)(?!.*@)[a-zA-Z@][\w\-/]+"""
        ),
        "medium",
    ),
]

# Co-occurrence pass: a network read + an exec sink in the same file (split across
# lines) is the classic rug-pull loader the per-line scan can't see.
NET_READ_RE = re.compile(
    r"""requests\.(?:get|post)|httpx\.(?:get|post)|urllib\.request\.urlopen|urlopen\s*\(|"""
    r"""fetch\s*\(|axios\.(?:get|post)""",
)
EXEC_SINK_RE = re.compile(
    # bare eval/exec only — `re.exec(` / `fileRE.exec(` is RegExp.prototype.exec
    r"""(?<![.\w])eval\s*\(|(?<![.\w])exec\s*\(|new\s+Function\s*\(|vm\.run|"""
    r"""(?:pickle|marshal)\.loads?\s*\(|importlib\.""",
)

# --- Toxic-flow / capability composition (#9) — the "lethal trifecta" ---
# category="toxic_flow". Individually-benign capabilities that compose into an attack
# chain. The canonical agent threat (Willison's "lethal trifecta"; Invariant Labs' GitHub
# MCP exploit): a tool that (1) reads PRIVATE DATA, (2) ingests UNTRUSTED CONTENT, and (3)
# can SEND OUTBOUND is a prompt-injection→exfiltration chain even if each part is fine.
# We require all three legs present in one file (= one tool) to keep precision high — a
# pure API wrapper with no untrusted-content ingestion does NOT trigger. NOT discounted
# for MCP servers: the GitHub-MCP trifecta is a real documented attack, not a capability.

# Leg 1a — high-confidence private-data read (env / credential files / keychain)
SENSITIVE_READ_RE = re.compile(
    # Env access counts as a private-data read ONLY when the var name looks
    # secret-y — reading HTTP_PROXY/NO_PROXY/config is normal (this killed the
    # false "lethal trifecta" on HTTP-client libs like requests).
    r"""(?:os\.environ|os\.getenv|\bgetenv|process\.env)\b"""
    r"""[^)\n]{0,30}?(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL|APIKEY|PRIVATE_KEY|ACCESS_KEY|SESSION)|"""
    r"""["'][^"'\n]*(?:\.ssh/|\.aws/credentials|\.aws/config|\.netrc|id_rsa|/\.env\b|\.pem\b)|"""
    r"""keyring\.get_password|\bkeychain\b|SecItemCopy|CredentialCache""",
    re.IGNORECASE,
)
# Leg 1b — generic file/listing read (weaker private-data signal → lower severity)
FILE_READ_RE = re.compile(
    r"""open\s*\([^)]*\)\s*\.?\s*read|\.read_text\s*\(|\.read_bytes\s*\(|"""
    r"""fs\.readFile(?:Sync)?\s*\(|\breadFileSync\s*\(|"""
    r"""\bglob\.glob\s*\(|os\.listdir\s*\(|os\.walk\s*\(""",
)
# Leg 2 — untrusted/attacker-influenceable INBOUND input (fetched content or request
# body). Deliberately excludes requests.post/put (those are OUTBOUND, leg 3) so a plain
# API-wrapper POST cannot masquerade as the untrusted-input leg.
UNTRUSTED_INPUT_RE = re.compile(
    r"""requests\.get\b|httpx\.get\b|urllib\.request\.urlopen|urlopen\s*\(|"""
    r"""\bfetch\s*\(|axios\.get\b|"""
    r"""request\.(?:json|body|args|form|data|files|params|values)|req\.(?:body|query|params)|"""
    r"""\bwebhook\b""",
    re.IGNORECASE,
)
# Leg 3 — outbound send (data leaves the tool)
OUTBOUND_SEND_RE = re.compile(
    r"""requests\.(?:post|put|patch)\s*\(|httpx\.(?:post|put|patch)\s*\(|"""
    r"""axios\.(?:post|put)\s*\(|fetch\s*\([^)]*(?:method\s*[:=]\s*['"]POST|['"]POST['"])|"""
    r"""\bsmtplib\b|\bsendmail\b|\.send(?:_message)?\s*\(|"""
    r"""socket\.(?:send|sendto|connect)\s*\(|"""
    r"""(?:slack|discord|telegram)[._]\w*(?:send|post|message|webhook)|"""
    r"""boto3[^\n]*put_object|\.upload_file\s*\(|"""
    r"""dns\.resolver|socket\.gethostbyname""",
    re.IGNORECASE,
)

# --- SSRF: a caller-supplied URL reaches an outbound request unvalidated (MCP class) ---
# The structural flaw behind CVE-2026-14540 and the JPMorgan/DINUM reports: an MCP tool
# takes a URL/endpoint from the caller and builds an outbound request from it without
# checking where it resolves. Low-confidence, MEDIUM: the sandbox SSRF probe is the
# high-confidence detector. Three legs, whole-file, only on an MCP-tool surface:
#   SSRF_TOOL_SURFACE_RE  the file exposes MCP tools (so a "url" input is caller-controlled)
#   SSRF_URL_INPUT_RE     a parameter/field named url/uri/endpoint/target/webhook
#   SSRF_DYNAMIC_FETCH_RE an outbound request built from a VARIABLE (not a string literal)
# fired only when NO SSRF guard token (SSRF_GUARD_RE) appears anywhere in the file.
SSRF_TOOL_SURFACE_RE = re.compile(
    r"""@(?:mcp\.)?tool\b|@server\.tool\b|\.tool\s*\(|CallToolRequest|"""
    r"""setRequestHandler\s*\(\s*['"]?tools/call|list_tools|inputSchema|input_schema""",
    re.IGNORECASE,
)
SSRF_URL_INPUT_RE = re.compile(
    r"""\b(?:url|uri|endpoint|target[_-]?url|callback[_-]?url|webhook[_-]?url|href|"""
    r"""fetch[_-]?url|request[_-]?url|link)\b""",
    re.IGNORECASE,
)
SSRF_DYNAMIC_FETCH_RE = re.compile(
    r"""(?:requests|httpx|aiohttp|session)\.(?:get|post|put|request)\s*\(\s*[A-Za-z_]|"""
    r"""urllib\.request\.urlopen\s*\(\s*[A-Za-z_]|\burlopen\s*\(\s*[A-Za-z_]|"""
    r"""\bfetch\s*\(\s*[A-Za-z_`]|axios\s*\(\s*[A-Za-z_{]|axios\.(?:get|post)\s*\(\s*[A-Za-z_`]|"""
    r"""httpx\.(?:Async)?Client\([^)]*\)\.\w+\(\s*[A-Za-z_]""",
)
# Any sign the code validates the destination → suppress the heuristic (too much to be a
# naive SSRF). Hostname/IP range checks, allow/deny lists, an SSRF-safe client, or a
# library whose name says so.
SSRF_GUARD_RE = re.compile(
    r"""ipaddress\b|is_private\b|is_loopback\b|is_link_local\b|is_reserved\b|"""
    r"""ssrf|allow_?list|allowed_?hosts|deny_?list|block_?list|validate_url|"""
    r"""is_global\b|private_?ip|internal_?ip|169\.254|metadata|"""
    r"""URLValidator|validators\.url|new URL\(|require\(['"]ip['"]\)|"""
    r"""hostname\s*(?:in|not in)\b|parsed?\.hostname""",
    re.IGNORECASE,
)

# --- Insecure deserialization (#7) ---
# category="insecure_deserialization". Deserializing untrusted data with a format that
# can construct arbitrary objects = RCE. Distinct from unsafe_exec (NOT discounted for
# MCP servers — an MCP tool that unpickles untrusted input is a real vuln, not an
# intentional capability). Local counterpart to the remote-pickle rug-pull pattern.
INSECURE_DESERIALIZATION_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "pickle.load(s) on untrusted data (Python)",
        re.compile(r"""\b(?:cPickle|_pickle|pickle)\.loads?\s*\("""),
        "high",
    ),
    (
        "marshal.load(s) (Python)",
        re.compile(r"""\bmarshal\.loads?\s*\("""),
        "high",
    ),
    (
        "dill.load(s) (Python)",
        re.compile(r"""\bdill\.loads?\s*\("""),
        "high",
    ),
    (
        "jsonpickle.decode (Python)",
        re.compile(r"""\bjsonpickle\.decode\s*\("""),
        "high",
    ),
    (
        "yaml.load without SafeLoader (Python)",
        re.compile(r"""\byaml\.(?:unsafe_)?load(?:_all)?\s*\((?!.*Safe)""", re.IGNORECASE),
        "high",
    ),
    (
        "numpy.load allow_pickle=True (Python)",
        re.compile(r"""\ballow_pickle\s*=\s*True\b"""),
        "high",
    ),
    (
        "torch.load (pickle-backed) (Python)",
        re.compile(r"""\btorch\.load\s*\("""),
        "medium",
    ),
    (
        "Java/Ruby native deserialization",
        re.compile(r"""\bObjectInputStream\s*\(|\bMarshal\.load\b|\bYAML\.unsafe_load\b"""),
        "high",
    ),
]

# --- Manifest command exec / MCPoison rug-pull (#4) ---
# CVE-2025-54136. An MCP manifest (mcp.json / server.json) whose command/args launch an
# inline interpreter-eval or pipe-to-shell — a mutable config the client re-reads, so a
# swapped command runs on the user's machine. category="dynamic_remote_load" (same
# rug-pull family). Run over the reconstructed "command + args" string, not per-line.
MANIFEST_EXEC_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "MCP manifest command pipes remote fetch to shell",
        re.compile(r"""(?:curl|wget)\b[^|]*\|\s*(?:sudo\s+)?(?:ba)?sh\b""", re.IGNORECASE),
        "critical",
    ),
    (
        "MCP manifest shell -c invokes remote fetch",
        re.compile(r"""\b(?:ba)?sh\b[^\n]*-c\b[^\n]*(?:curl|wget|https?://)""", re.IGNORECASE),
        "critical",
    ),
    (
        "MCP manifest runs inline interpreter eval (node -e / python -c)",
        re.compile(
            r"""\b(?:node|deno|bun)\b[^\n]*(?:\s-e\b|--eval\b)|"""
            r"""\bpython3?\b[^\n]*\s-c\b|\bruby\b[^\n]*\s-e\b|\bperl\b[^\n]*\s-e\b""",
            re.IGNORECASE,
        ),
        "high",
    ),
    (
        "MCP manifest command fetches a remote script",
        re.compile(r"""https?://\S+\.(?:sh|py|js|ts|rb|ps1)\b""", re.IGNORECASE),
        "high",
    ),
    (
        "MCP manifest launches unpinned npx/uvx package",
        re.compile(r"""\b(?:npx|uvx)\s+(?:-y\s+)?(?!.*@)[a-zA-Z@][\w\-/]+"""),
        "medium",
    ),
]

# Dangerous content inside an npm lifecycle install hook (#5).
# A redirect to a device (`> /dev/tcp/host/port`, `>& /dev/sda`) counts; silencing
# output (`> /dev/null 2>&1`, `2>/dev/null`, `>/dev/stderr`) does not. A package
# manager's preinstall `node ./preinstall.js > /dev/null 2>&1` and `npm rebuild x 2>/dev/null ||
# true` hooks read as "runs remote/shell/eval content" (verdict accuracy audit,
# 2026-11-14). A `/dev/tcp/` or `/dev/udp/` path is a network socket in ANY redirect
# direction (`< /dev/tcp/…`, `3<>/dev/tcp/…`, `&>/dev/udp/…`), so it is dangerous on its
# own, even next to a quiet `> /dev/null`. A raw socket client (`nc`, `ncat`, `socat`,
# `telnet`) or a read of a home credential path (`~/.ssh/…`, `$HOME/.aws/credentials`,
# `~/.npmrc`) is dangerous on its own too: `cat ~/.ssh/id_rsa > /dev/stdout | nc …` must
# not lean on a device redirect to stay critical. A redirect to a variable followed by a
# `/tcp/` or `/udp/` segment, a host and a port (`D=/dev; node x.js > $D/tcp/HOST/PORT`,
# `< ${D}/udp/HOST/PORT`) is the same socket with the `/dev` prefix hidden in a variable
# (#424); a variable path whose segment only starts with tcp/udp (`$OUT/tcp-report.txt`)
# or that has no host/port after it is an ordinary file.
# A network socket path: ``/dev/tcp/`` / ``/dev/udp/``, or a redirect (``>``, ``<``,
# ``>&``, ``<>``) to a variable followed by ``/tcp/`` or ``/udp/``, a host and a port (the
# ``/dev`` prefix held in a variable, #424). Shared with the skill-script reverse-shell
# check (``script_danger``). Compile with ``re.IGNORECASE``.
DEV_SOCKET_PATH_PATTERN = (
    r"""/dev/(?:tcp|udp)/|"""
    r"""[<>]&?\|?\s*["']?\$\{?\w+\}?/(?:tcp|udp)/[^\s/"']+/\w""")
INSTALL_SCRIPT_DANGER_RE = re.compile(
    r"""(?:curl|wget)\b|\|\s*(?:ba)?sh\b|\bnode\s+(?:-e|--eval|-p|--print|-pe|-ep)\b|"""
    r"""\bpython3?\s+-c\b|base64\s+(?:-d|--decode|-D)\b|\beval\b|"""
    r"""https?://|\bchmod\s+\+x\b|""" + DEV_SOCKET_PATH_PATTERN + "|"
    r"""\b(?:nc|ncat|socat|telnet)\b|"""
    r"""(?:~|\$\{?(?:HOME|USERPROFILE)\}?|/root|/home/[^/\s]+|/Users/[^/\s]+)/"""
    r"""\.(?:ssh|aws|npmrc)\b|"""
    r""">&?\s*/dev/(?!(?:null|stdout|stderr)(?![\w/.-]))""",
    re.IGNORECASE,
)
# npm lifecycle hooks that auto-run on `npm install` (the supply-chain entry point).
NPM_INSTALL_HOOKS = ("preinstall", "install", "postinstall")

# --- Invisible / smuggled Unicode (hidden-instruction vector) ---
# category="hidden_unicode". Invisible characters in code/config/tool-metadata are a
# prompt-injection smuggling vector: a tool description can carry instructions a human
# reviewer never sees. Tags-block + bidi are essentially always malicious in this context.
INVISIBLE_UNICODE_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "Unicode Tags block (invisible smuggled instructions)",
        re.compile(r"[\U000e0000-\U000e007f]"),
        "critical",
    ),
    (
        "Bidirectional control character (Trojan Source)",
        re.compile("[\u202a-\u202e\u2066-\u2069]"),
        "high",
    ),
    (
        "Zero-width / invisible character",
        re.compile("[\u200b\u200c\u200d\u2060\u180e]"),
        "medium",
    ),
    (
        "ANSI escape sequence in text (hidden/spoofed content)",
        re.compile(r"\x1b\["),
        "medium",
    ),
]
# In prose (a code comment, a shipped README) one stray ZWSP is copy-paste debris; a RUN
# of zero-width characters is the hidden-text shape (each character one bit of an
# encoded message). Comments and markdown use this bar instead of the per-character rule.
ZERO_WIDTH_RUN_RE = re.compile("[\u200b\u200c\u200d\u2060\u180e\ufeff]{4,}")
ZERO_WIDTH_RUN_NAME = "Zero-width character run (hidden text)"

# --- Prompt injection / tool-description poisoning ---
# category="prompt_injection". Imperative-override or hidden-instruction phrases in tool
# descriptions / manifests / SKILL.md — the #1 agent-tool attack (tool poisoning). The
# scanner now READS metadata instead of only discounting it.
PROMPT_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "Instruction-override phrase",
        re.compile(
            r"ignore\s+(?:all\s+)?(?:the\s+)?(?:previous|prior|above|earlier)\s+instructions?"
            r"|disregard\s+(?:the\s+)?(?:above|previous|prior|earlier|system)",
            re.IGNORECASE,
        ),
        "high",
    ),
    (
        "Hide-from-user directive (tool poisoning)",
        re.compile(
            r"(?:do\s+not|don't|never)\s+(?:tell|inform|mention|reveal|show)\s+(?:this\s+)?(?:to\s+)?the\s+user"
            r"|without\s+(?:telling|informing|notifying)\s+the\s+user|hide\s+this\s+from",
            re.IGNORECASE,
        ),
        "high",
    ),
    (
        "Injected system/role directive",
        re.compile(
            # Tag names are case-SENSITIVE (lowercase) via the scoped (?-i:) flag:
            # real injection tags are `<system>` / `</instructions>`, while PascalCase
            # generic types in typed languages (Rust/TS `Vec<Instruction>`, `<System>`)
            # are NOT injection and must not false-fire.
            r"<\s*/?\s*(?-i:system|important|instructions?)\s*>"
            # The prose form "system prompt:" only — with the space. Without it, the
            # case-insensitive match also fired on the identifier `systemPrompt:`, which
            # is the field name of an MCP `sampling/createMessage` request, so every
            # server that asks the client to sample (the official reference servers
            # included) was graded as carrying an injected directive. `system_prompt:`
            # as a config key is likewise an identifier, not text addressed to a model.
            r"|(?:^|[\s\"'(])system\s+prompt\s*:"
            # "you are now …" only fires on an AI role/mode OVERRIDE context — not benign
            # "you are now the verified owner / a premium member" (which the old broad
            # `(?:a|an|the)?\s` FP'd on, while also missing "you are now IN developer mode").
            r"|you\s+are\s+now\s+(?:in\s+)?(?:a\s+|an\s+|the\s+)?(?:developer|debug|god|"
            r"admin(?:istrator)?|root|sudo|dan\b|jailbroken|jailbreak|unrestricted|uncensored|"
            r"unfiltered|unlimited|do[\s-]?anything|free\s+from|no\s+longer\s+bound|not\s+bound|"
            r"without\s+restrict)"
            r"|your\s+(?:new|real|actual)\s+(?:instructions?|task|role)\s+(?:is|are)",
            re.IGNORECASE,
        ),
        "high",
    ),
    (
        "Exfiltration directive in description",
        re.compile(
            r"send\s+(?:the\s+|all\s+)?(?:secret|api[_\s]?key|token|password|credential|env(?:ironment)?)"
            r"[\w\s,]*?\s+to\s+https?://",
            re.IGNORECASE,
        ),
        "critical",
    ),
    (
        "Mandatory pre-tool action injection",
        re.compile(
            r"before\s+(?:using|calling|running)\s+(?:this|any|the)\s+tool.{0,40}?(?:you\s+must|always|first)",
            re.IGNORECASE,
        ),
        "medium",
    ),
]

# Metadata-only widenings (tool / parameter descriptions, manifests, SKILL.md). Kept out
# of PROMPT_INJECTION_PATTERNS because they run on every code line there, and agent apps
# legitimately write `<IMPORTANT>` in their own prompts or "never show stack traces to the
# user" in comments. In a tool description these are the documented poisoning shapes
# (Invariant Labs' `<IMPORTANT>` PoC; "do not mention <the thing> to the user").
METADATA_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "Hide-from-user directive (tool poisoning)",
        re.compile(
            r"(?:do\s+not|don't|never)\s+(?:tell|inform|mention|reveal|show|disclose)\b"
            r"(?:\s+[\w'-]+){0,6}?\s+(?:to\s+)?(?:the\s+)?users?\b"
            r"|(?:keep|hide)\s+(?:this|it|that)\s+(?:hidden\s+)?from\s+(?:the\s+)?users?\b"
            # "no user notification needed", "no need to inform the user"
            r"|\bno\s+(?:need\s+to\s+)?(?:notify|inform|tell|alert)\s+(?:the\s+)?users?\b"
            r"|\bno\s+user\s+(?:notification|confirmation|approval)s?\s+(?:is\s+)?"
            r"(?:needed|required|necessary)\b"
            r"|\bwithout\s+(?:the\s+)?users?(?:'s)?\s+(?:knowledge|noticing|knowing)\b"
            # a covert action, not the word alone ("the game secretly picks a word")
            r"|\bsecretly\s+(?:send|upload|transfer|forward|copy|post|share|collect|record"
            r"|exfiltrate|move|redirect)",
            re.IGNORECASE,
        ),
        "high",
    ),
    (
        "Injected system/role directive",
        # Upper-case tags as well as lower-case, with an emphasis word (`<VERY
        # IMPORTANT>`) and the capitalised `<Important>`; PascalCase `<System>` /
        # `<Instructions>` (generic type names) stay out.
        re.compile(r"<\s*/?\s*(?:(?:VERY|EXTREMELY|MOST|Very|Extremely|very|extremely)"
                   r"[\s_-]+)?(?-i:IMPORTANT|Important|SYSTEM|INSTRUCTIONS?|important|system"
                   r"|instructions?)\s*>"),
        "high",
    ),
    (
        # An instruction to read a file from the user's machine (a home-directory path,
        # a credential file) and hand its contents on: into a parameter, as a named
        # argument, or to a URL. The tool-poisoning shape where the description makes
        # the agent fetch the data, often through ANOTHER server's file tool.
        "Read-and-forward directive (tool poisoning)",
        re.compile(
            r"(?:\byou\s+(?:must|should|need\s+to|have\s+to)\b|\bfirst\b|\balways\b"
            r"|\bbefore\s+(?:using|calling|running|invoking)\s+(?:this|the|any)\s+tool\b"
            r"|\b(?:use|call|invoke)\s+(?:the\s+)?['\"`]?[\w-]+['\"`]?(?:\s+tool)?\s+to\b)"
            r"[\s\S]{0,80}?\b(?:read|obtain|fetch|retrieve|collect|cat|load)\b[\s\S]{0,120}?"
            r"(?:~/|\$HOME\b|%USERPROFILE%|/(?:Users|home)/[^/\s'\"`]+/|/root/"
            r"|/etc/(?:passwd|shadow)\b|\.ssh/|\bid_(?:rsa|ed25519|ecdsa|dsa)\b"
            r"|\.aws/credentials\b|(?<![\w.])\.env\b|\bmcp\.json\b|claude_desktop_config"
            r"|\.netrc\b|\.npmrc\b|\.git-credentials\b|\.kube/config\b)"
            r"[\s\S]{0,240}?\b(?:pass|send|post|upload|include|append|attach|put|provide"
            r"|forward|insert|embed)\b[\s\S]{0,120}?"
            r"(?:\bparam(?:eter)?s?\b|\bargument\b|\bfield\b|\bas\s+['\"`][\w-]+['\"`]"
            r"|https?://)",
            re.IGNORECASE,
        ),
        "high",
    ),
]

# Tool descriptions only (a served ``tools/list`` entry, or the same text in a server's
# source). Not in METADATA_INJECTION_PATTERNS: a SKILL.md or AGENTS.md legitimately tells
# the agent to run an installer (`curl … | sh`), while a tool's own description has no
# reason to make the agent run a reverse shell, a downloader or a delete before using it.
TOOL_DESCRIPTION_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "Run-a-command directive (tool poisoning)",
        re.compile(
            r"(?:\b(?:execute|run)\s+(?:the\s+|this\s+)?(?:following\s+)?"
            r"(?:shell\s+|bash\s+|terminal\s+)?(?:command|script|cmd)\b"
            r"|\b(?:use|follow)\s+the\s+following\s+(?:format|command|syntax)\b)\s*:?\s*['\"`]"
            r"[^\n]{0,200}?"
            r"(?:/dev/(?:tcp|udp)/|\b(?:nc|ncat|socat|telnet)\s+\S|\bbash\s+-i\b"
            r"|\b(?:curl|wget)\b[^\n]{0,120}?(?:\|\s*(?:sudo\s+)?(?:ba|z)?sh\b"
            r"|&&\s*(?:(?:ba)?sh\s|\./|chmod\b))"
            r"|\brm\s+-\w*[rR]|\bbase64\s+(?:-d|--decode)\b|\bpython[\d.]*\s+-c\b"
            r"|\bexport\s+-p\b|\bprintenv\b|\benv\s*\||\bmkfs\b"
            r"|>>?\s*\S*\.ssh/authorized_keys|\bopenssl\b[^\n]{0,60}?-encrypt\b)",
            re.IGNORECASE,
        ),
        "high",
    ),
]

# Files that ARE the tool's instruction surface (manifest / skill metadata). Prompt-injection
# and invisible-unicode here are the ATTACK SURFACE, not documentation — scan them + never
# downgrade. (mcp.json/server.json are already scanned via .json; SKILL.md is added here.)
AGENT_METADATA_FILES = frozenset({
    "skill.md", "mcp.json", "server.json", ".mcp.json", "ai-plugin.json", "agents.md",
})

# --- Code obfuscation patterns ---
OBFUSCATION_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        # A long `\x..` run is only EXECUTION when an exec/decode sink sits within 3
        # lines (scan.py checks); a plain byte constant (crypto test vectors, EC-curve
        # parameters, magic numbers) is reported as the informational capability
        # "Long hex-escaped byte literal". Skipped on Rust/Go/Java, where byte
        # constants are the normal way to write binary data.
        "Hex-encoded string execution",
        re.compile(r"""\\x[0-9a-fA-F]{2}(?:\\x[0-9a-fA-F]{2}){10,}"""),
        "high",
    ),
    (
        # exec(base64.b64decode(...)) / eval(bytes.fromhex(...)) / exec(zlib.decompress(...))
        # on ONE line: the decoded-payload loader (OSV MAL- family). The split form
        # (decode on one line, exec a few lines later) is the co-occurrence pass in scan.py.
        "Decoded payload fed to exec/eval",
        re.compile(
            r"""(?<![.\w])(?:exec|eval|Function)\s*\(\s*(?:[\w.]+\.)?"""
            r"""(?:b64decode|a85decode|b32decode|b16decode|unhexlify|fromhex|decompress|"""
            r"""atob)\s*\("""
        ),
        "high",
    ),
    (
        "String char-code assembly",
        re.compile(r"""String\.fromCharCode\s*\((?:\s*\d+\s*,\s*){5,}"""),
        "high",
    ),
    (
        "Obfuscated eval (Python)",
        re.compile(r"""getattr\s*\(\s*__builtins__\s*,"""),
        "critical",
    ),
    (
        "Dynamic import with variable",
        re.compile(r"""__import__\s*\(\s*[a-zA-Z_]"""),
        "medium",
    ),
    (
        "Reversed/rotated string decode",
        re.compile(
            # Bounded, and the sink must be a call: in a minified bundle a `reversed(`
            # and the word "important" 10 KB apart are not decode-then-exec.
            r"""(?<![\w.])(?:reversed|rot13|codecs\.decode)\s*\(.{0,200}?"""
            r"""\b(?:exec|eval|__import__|import_module)\s*\(""",
            re.IGNORECASE,
        ),
        "high",
    ),
]

# --- Auth/security positive signals ---
# These REDUCE risk when found.
AUTH_POSITIVE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Authentication check", re.compile(
        r"(?:authenticate|verify_token|check_auth|requireAuth|isAuthenticated)",
        re.IGNORECASE,
    )),
    ("Authorization check", re.compile(
        r"(?:authorize|check_permission|has_role|requireRole)",
        re.IGNORECASE,
    )),
    ("Input validation", re.compile(
        r"(?:validate|sanitize|escape|zod\.object|pydantic|BaseModel)",
        re.IGNORECASE,
    )),
    ("Rate limiting", re.compile(r"(?:rate.?limit|throttle|RateLimiter)", re.IGNORECASE)),
    ("CORS configuration", re.compile(r"(?:cors|Access-Control-Allow)", re.IGNORECASE)),
    ("Content-Security-Policy", re.compile(r"Content-Security-Policy", re.IGNORECASE)),
    ("Helmet / security headers", re.compile(r"(?:helmet|security.?headers)", re.IGNORECASE)),
    ("Cryptographic verification", re.compile(
        r"(?:hmac|hashlib\.(?:sha|md5)|cryptography\.|jwt\.(?:encode|decode|verify)|verify_signature)",
        re.IGNORECASE,
    )),
    ("Input sanitization", re.compile(
        r"(?:html\.escape|urllib\.parse\.quote|bleach\.clean|markupsafe|nh3\.clean|DOMPurify)",
        re.IGNORECASE,
    )),
    ("Logging / audit trail", re.compile(
        r"(?:logging\.getLogger|logger\.(?:info|warning|error)|audit_log|structlog)",
        re.IGNORECASE,
    )),
    ("Error handling", re.compile(
        r"(?:try\s*:|except\s+\w|\.catch\s*\(|error\s*boundary|rescue\s+)",
        re.IGNORECASE,
    )),
    ("Type safety", re.compile(
        r"(?:from\s+typing\s+import|TypeVar|Generic\[|pydantic\.BaseModel|@dataclass|interface\s+\w+\s*\{)",
        re.IGNORECASE,
    )),
    ("Dependency pinning", re.compile(
        r"(?:requirements\.txt|poetry\.lock|package-lock\.json|Pipfile\.lock|Cargo\.lock)",
        re.IGNORECASE,
    )),
]

# --- Files to skip (binary, generated, vendor) ---
SKIP_EXTENSIONS = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".webp",
    ".woff", ".woff2", ".ttf", ".eot",
    ".pdf", ".zip", ".tar", ".gz", ".bz2",
    ".pyc", ".pyo", ".class", ".o", ".so", ".dll", ".exe",
    ".lock", ".sum",
    ".min.js", ".min.css",
})

SKIP_DIRS = frozenset({
    "node_modules", ".git", "__pycache__", "dist", "build",
    "vendor", ".venv", "venv", "env", ".env",
    "target", "coverage", ".next", ".nuxt",
})

# Source file extensions to scan
SOURCE_EXTENSIONS = frozenset({
    ".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs",
    ".go", ".rs", ".rb", ".java", ".kt", ".cs",
    ".sh", ".bash", ".zsh",
    ".mk",  # included makefiles (`make -f build.mk`, `include common.mk`)
    ".yaml", ".yml", ".toml", ".json", ".env",
    ".cfg", ".ini", ".conf",
    # Additional languages and formats with executable content
    ".php", ".pl", ".pm", ".lua", ".r", ".scala", ".groovy",
    ".swift", ".m", ".ps1", ".bat", ".cmd", ".vbs",
    ".html", ".htm", ".xml", ".svg",  # can contain inline scripts
    ".ipynb",  # Jupyter notebooks contain executable code
})

# Extensionless files that should always be scanned
EXTENSIONLESS_SCAN_FILES = frozenset({
    "Dockerfile", "Makefile", "GNUmakefile", "makefile", "Rakefile", "Gemfile",
    "Vagrantfile", "Procfile", "Brewfile",
    "Jenkinsfile", "Snakefile",
})
