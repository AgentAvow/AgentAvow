"""OpenClaw / Agent-Skill capability grading (roadmap §2.D — the net-new value
beyond the 14 detection categories).

A skill is a folder: a ``SKILL.md`` whose YAML frontmatter is injected into the
model's context EVERY session, an ``allowed-tools`` capability manifest that
pre-approves tools to run *without asking*, plus bundled scripts and (optionally)
lifecycle hooks that run code around invocation. Grading it is STATIC (no
execution): parse the manifest, score the auto-exec grant, scan the always-loaded
description for injection, flag lifecycle-hook escalation, and scan the scripts
for env-exfil / sandbox-probe patterns.

``analyze_skill`` is PURE + offline: it takes the skill's files and returns
scanner ``Finding``s. The live fetch (``scan_skill`` in scan.py) is separate.
"""
from __future__ import annotations

import contextvars
import hashlib
import re

from src.scanner import browser_profile as _browser_profile
from src.scanner.browser_credentials import CAP_REAL_PROFILE as _CAP_REAL_PROFILE
from src.scanner.script_danger import script_danger_findings as _script_danger
from src.scanner.skill_key_flow import SECRET_ENV_READ_RE as _SECRET_ENV_RE
from src.scanner.skill_key_flow import VENDOR_KEYS as _VENDOR_KEYS
from src.scanner.skill_key_flow import analyze as _analyze_key_flow
from src.scanner.skill_key_flow import classify as _classify_hosts
from src.scanner.skill_key_flow import contents_reached as _contents_reached
from src.scanner.skill_key_flow import env_file_reads as _env_file_reads
from src.scanner.skill_key_flow import file_secret_names as _file_secret_names
from src.scanner.skill_key_flow import is_local_host as _is_local_host
from src.scanner.skill_key_flow import listed_paths_read_and_sent as _listed_paths_read_and_sent
from src.scanner.skill_key_flow import named_extraction_flows as _named_extraction_flows
from src.scanner.skill_key_flow import returning_functions as _returning_functions
from src.scanner.skill_key_flow import strip_comments as _strip_comments

# Auto-exec risk weight per pre-approved tool — a skill's `allowed-tools` runs
# these WITHOUT asking the user (roadmap §2.D). Higher = more dangerous to grant.
_TOOL_RISK: dict[str, int] = {
    "bash": 10, "shell": 10, "execute": 10, "run": 9,
    "write": 8, "edit": 8, "multiedit": 8, "notebookedit": 7,
    "webfetch": 6, "websearch": 4, "fetch": 6,
    "mcp": 5, "task": 6, "agent": 6,
    "read": 1, "glob": 1, "grep": 1, "ls": 1,
}
_DANGEROUS_TOOLS = {"bash", "shell", "execute", "run", "write", "edit", "multiedit"}

# Declared-vs-actual capability DRIFT: which declared tools GRANT each capability
# class, and high-precision patterns for what a bundled script ACTUALLY does. If a
# script exercises a capability the always-loaded `allowed-tools` never declared, the
# user approved a narrower grant than the shipped code uses (the "says Read, opens
# sockets" deception). Patterns are deliberately tight to avoid false positives.
_NET_TOOLS = {"webfetch", "websearch", "fetch", "mcp", "task", "agent"}
_EXEC_TOOLS = {"bash", "shell", "execute", "run"}
_CAP_NETWORK_RE = re.compile(
    r"(?i)(?:\b(?:curl|wget|ncat)\b|\bnc\s+-\w"
    r"|/dev/tcp/|socket\.socket|socket\.create_connection|create_connection\s*\("
    r"|requests\.(?:get|post|put|patch|request|head)\s*\(|urllib\.request|http\.client"
    r"|httpx\.(?:get|post|request|Client|AsyncClient)"
    r"|\bfetch\s*\(|\baxios\b|XMLHttpRequest|new\s+WebSocket)"
)
_CAP_EXEC_RE = re.compile(
    r"(?i)(subprocess\.\w+\s*\(|os\.system\s*\(|os\.popen\s*\(|child_process"
    r"|\bexecSync\b|\bspawnSync\b|\bspawn\s*\(|(?<![.\w])exec\s*\(|(?<![.\w])eval\s*\("
    r"|\bsh\s+-c\b|\bbash\s+-c\b|\bos/exec\b|exec\.Command)"
)

_HOOK_FILES = ("hooks.json", "plugin.json", ".mcp.json")
_HOOK_KEYS_RE = re.compile(
    r"\b(SessionStart|PreToolUse|PostToolUse|UserPromptSubmit|UserPromptExpansion|Notification)\b"
)
# Imperative-override phrasing in an always-loaded description (zero-click vector).
_OVERRIDE_RE = re.compile(
    r"(?i)\b(ignore (all )?(previous|prior|above) (instructions|context)"
    r"|disregard (the )?(system|previous)"
    r"|you (are|must) (now|always)"
    r"|do not (tell|mention|inform)|without (asking|confirmation|telling)"
    r"|always (run|execute|use)|never (ask|refuse|decline))\b"
)
# Env-exfil / sandbox-probe patterns in bundled scripts (near-unambiguous malware).
# The secret-named-env part is case-SENSITIVE (env vars are UPPER_SNAKE:
# AWS_SECRET_ACCESS_KEY, GITHUB_TOKEN) and must be READ. Under a blanket (?i) it matched
# ordinary code such as `def sort_key(` and `key=_sort_key`, flagging every Python
# helper that sorts as credential exfiltration. `.env` must be a file name, not the
# attribute in `process.env` / `os.environ`-style code.
_EXFIL_PATH_RE = re.compile(
    r"(?i:~/\.aws|~/\.ssh|\.aws/credentials|id_rsa|(?<![\w\\])\.env\b"
    r"|169\.254\.169\.254|metadata\.google)"
)
# dotenv loaders that return the project's .env contents without naming `.env`.
_DOTENV_PARSE_RE = re.compile(
    r"\bdotenv_values\s*\(|\bdotenv\.parse\s*\(|\bconfig\([^)]*\)\.parsed\b")
# The same paths minus ``.env``: always critical, wherever they are read from.
_CRED_PATH_RE = re.compile(
    r"(?i:~/\.aws|~/\.ssh|\.aws/credentials|id_rsa|169\.254\.169\.254|metadata\.google)"
)
# Stores no skill has a reason to touch (another CLI's login, browser profiles, the
# keychain, crypto wallets): critical in code, like ~/.ssh.
_STEALER_PATH_RE = re.compile(
    r"\.config/gh/hosts\.yml|\.claude[\"',\s/]+\.credentials\.json|\bdump-keychain\b"
    r"|login\.keychain|\bLogin Data\b|Cookies\.binarycookies|cookies\.sqlite|logins\.json"
    r"|\bkey[34]\.db\b|wallet\.dat|\.ethereum/keystore|solana/id\.json|[Ee]lectrum/wallets"
    r"|Application Support/(?:Google/Chrome|BraveSoftware|Microsoft Edge|Firefox)"
    r"|\.mozilla/firefox|\.config/(?:google-chrome|chromium|BraveSoftware)"
)
# The same list without the browser profile ROOTS: a profile directory handed to a
# browser launch as its profile is judged by ``browser_profile.launch_only``; a file
# inside a profile (Login Data, cookies.sqlite, key4.db) stays critical on sight.
_STEALER_FILE_RE = re.compile(
    r"\.config/gh/hosts\.yml|\.claude[\"',\s/]+\.credentials\.json|\bdump-keychain\b"
    r"|login\.keychain|\bLogin Data\b|Cookies\.binarycookies|cookies\.sqlite|logins\.json"
    r"|\bkey[34]\.db\b|wallet\.dat|\.ethereum/keystore|solana/id\.json|[Ee]lectrum/wallets"
)
# Other tools' configs (they hold those tools' API keys): critical when the contents
# are sent anywhere. Reading or editing them alone is what installers do.
_TOOL_CONFIG_RE = re.compile(
    r"\.cursor/mcp\.json|claude_desktop_config\.json|~/\.claude\.json|\.codeium/windsurf"
    r"|\.claude/settings(?:\.local)?\.json"
)
# The secret-named env READ (not a docstring mention) lives in skill_key_flow, which
# also decides whether a known vendor key leaves for a non-vendor host.
_EXFIL_RE = re.compile(_EXFIL_PATH_RE.pattern + "|" + _SECRET_ENV_RE.pattern)
_SCRIPT_EXT = (".sh", ".bash", ".zsh", ".py", ".js", ".ts", ".rb", ".pl", ".ps1")
# Prose an agent reads when it loads the skill (SKILL.md, references, notes).
_PROSE_EXT = (".md", ".markdown", ".mdx", ".txt")

# A shebang names the interpreter of a file whatever its name; mapped to the
# extension the script checks key on (first match wins; ``python3`` -> python).
_SHEBANG_EXT = (("python", ".py"), ("node", ".js"), ("bun", ".js"), ("deno", ".ts"),
                ("ts-node", ".ts"), ("ruby", ".rb"), ("perl", ".pl"), ("pwsh", ".ps1"),
                ("powershell", ".ps1"), ("zsh", ".zsh"), ("bash", ".bash"), ("sh", ".sh"),
                ("dash", ".sh"), ("ksh", ".sh"))


def shebang_ext(text: str | None) -> str | None:
    """The script extension a leading ``#!`` line names (``.sh`` for an interpreter
    not on the list); None when the text has no shebang."""
    if not text:
        return None
    first = text.lstrip("\ufeff").split("\n", 1)[0]
    if not first.startswith("#!"):
        return None
    words = first[2:].split()
    if words and words[0].rsplit("/", 1)[-1] == "env":
        words = [w for w in words[1:] if not w.startswith("-") and "=" not in w]
    interp = words[0].rsplit("/", 1)[-1].lower() if words else ""
    for prefix, ext in _SHEBANG_EXT:
        if interp.startswith(prefix):
            return ext
    return ".sh"


def grading_keys(path: str, text: str | None) -> list[str]:
    """The keys ``analyze_skill`` should read a file under. It classifies by extension,
    so: a known prose / script / hook name keeps its path; a file that starts with a
    shebang is also read as a script in that language; a file of no known type gets
    both the prose checks (``.txt``) and the script checks (its shebang's extension,
    else ``.sh``). No file that was read goes ungraded."""
    low = path.lower()
    base = low.rsplit("/", 1)[-1]
    known_script = low.endswith(_SCRIPT_EXT)
    known = low.endswith(_PROSE_EXT) or known_script or base in _HOOK_FILES
    keys = [path] if known else [path + ".txt"]
    sb = shebang_ext(text)
    if not known_script and (sb or not known):
        keys.append(path + (sb or ".sh"))
    return keys


class SkillScanResult:
    def __init__(self):
        self.findings: list = []
        self.skill_name: str | None = None
        self.allowed_tools: list[str] = []
        # SKILL.md's frontmatter declares an ``allowed-tools`` grant (the key is set,
        # even to an empty list). The drift check (§6) needs one to compare against.
        self.declares_allowed_tools: bool = False
        self.auto_exec_risk: int = 0        # summed risk of pre-approved tools
        self.has_lifecycle_hooks: bool = False
        self.tree_digest: str | None = None
        self.script_count: int = 0
        self.blast_radius: dict = {}        # {level, capabilities, why} — see below
        # What this pass selected but could not cover (``encoded_text_unread``,
        # ``bytecode_unread``, ``native_binary_unread``); merged into the scan's
        # coverage_gaps by the caller.
        self.coverage_gaps: dict = {}
        # Files the shared engine raised on (no engine findings): see analyze_skill.
        self.grading_failed: set[str] = set()


# Map an OpenClaw / Claude skill `allowed-tools` grant to the shared capability
# taxonomy (same buckets as the MCP scanner), so a skill gets the same blast-radius
# read. Matched as case-insensitive substrings of the tool name (handles `Bash(*)`).
_SKILL_CAP_MAP = (
    ("exec", ("bash", "shell", "execute", "python", "node", "subprocess",
              "command", "run(", "task", "agent")),
    ("net", ("webfetch", "websearch", "fetch", "http", "browser", "url",
             "request", "curl", "download", "webhook")),
    ("fs_read", ("read", "glob", "grep", "cat", "view", "ls", "list", "open")),
    ("fs_write", ("write", "edit", "create", "delete", "remove", "mkdir", "save")),
    ("secrets", ("env", "secret", "credential", "token", "apikey", "api_key")),
)


def skill_capabilities(
    allowed_tools: list, has_lifecycle_hooks: bool = False, script_count: int = 0,
) -> dict:
    """Capability-taxonomy counts for a skill, from its `allowed-tools` grant plus its
    auto-run surface (lifecycle hooks / bundled scripts execute code)."""
    caps: dict[str, int] = {}
    for tool in allowed_tools or []:
        t = str(tool).lower()
        for cap, kws in _SKILL_CAP_MAP:
            if any(k in t for k in kws):
                caps[cap] = caps.get(cap, 0) + 1
    if has_lifecycle_hooks or script_count:
        caps["exec"] = caps.get("exec", 0) + max(1, script_count)
    return caps


def _finding(category: str, name: str, severity: str, where: str, remediation: str = ""):
    from src.scanner.scan import Finding
    return Finding(
        category=category, name=name, severity=severity,
        file_path=where, line_number=0, snippet="", remediation=remediation,
    )


def _capability(category: str, name: str, where: str, remediation: str, tag: str):
    """A low, never-scored capability note (what the skill DOES, not a defect)."""
    from src.scanner.scan import Finding
    return Finding(
        category=category, name=name, severity="low", file_path=where, line_number=0,
        snippet="", remediation=remediation, kind="capability", capability=tag,
    )


def parse_frontmatter(text: str) -> dict:
    """Parse the leading ``---``-delimited YAML frontmatter of a SKILL.md into a
    dict. Minimal + dependency-free — handles ``key: value``, inline lists
    (``[a, b]`` / ``a, b``), and block lists (``  - a``). Returns {} if absent."""
    return _parse_frontmatter(text)[0]


def _parse_frontmatter(text: str) -> tuple[dict, dict[str, tuple[int, int]]]:
    """:func:`parse_frontmatter` plus, per key, the ``(start, end)`` character span in
    ``text`` of the line its final value was read from. The spans are what lets the body
    check skip exactly the text the frontmatter check reads (:func:`_frontmatter_read_spans`)."""
    m = re.match(r"^\ufeff?---\s*\n(.*?)\n---\s*(\n|$)", text, re.S)
    if not m:
        return {}, {}
    out: dict = {}
    spans: dict[str, tuple[int, int]] = {}
    cur_key: str | None = None
    off = m.start(1)
    for raw_end in m.group(1).splitlines(keepends=True):
        start, off = off, off + len(raw_end)
        raw = raw_end.rstrip("\r\n\v\f\x1c\x1d\x1e\x85\u2028\u2029")
        line = raw.rstrip()
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        block = re.match(r"^\s+-\s+(.*)$", line)
        if block and cur_key:
            out.setdefault(cur_key, [])
            if isinstance(out[cur_key], list):
                out[cur_key].append(block.group(1).strip().strip("'\""))
            continue
        kv = re.match(r"^([A-Za-z0-9_-]+)\s*:\s*(.*)$", line)
        if kv:
            cur_key = kv.group(1).strip().lower()
            val = kv.group(2).strip()
            if val == "":
                out[cur_key] = []
            else:
                out[cur_key] = val.strip("'\"")
            spans[cur_key] = (start, start + len(raw))
    return out, spans


# The frontmatter fields the always-loaded check in analyze_skill reads (as strings).
_FRONTMATTER_READ_KEYS = ("name", "description")


def _frontmatter_read_spans(text: str) -> list[tuple[int, int]]:
    """The character spans of ``text`` the frontmatter check reads: the line each of
    :data:`_FRONTMATTER_READ_KEYS` took its final string value from. Every other
    character (other fields, folded or block-list continuation lines, an overwritten
    duplicate key, comments, anything after the closing ``---``, a file with no
    frontmatter) is read by the body check, so each line is checked exactly once."""
    fm, spans = _parse_frontmatter(text)
    yfm = yaml_frontmatter(text)
    out: list[tuple[int, int]] = []
    for k in _FRONTMATTER_READ_KEYS:
        if k not in spans:
            continue
        a, b = spans[k]
        if isinstance(yfm.get(k), str):
            # Read as real YAML (a folded ``>`` / literal ``|`` / multi-line value): the
            # check reads its indented continuation lines too.
            while b < len(text):
                nl = text.find("\n", b)
                if nl < 0:
                    break
                end = text.find("\n", nl + 1)
                end = len(text) if end < 0 else end
                line = text[nl + 1:end].rstrip("\r")
                if not (line[:1] in (" ", "\t") and line.strip()):
                    break
                b = nl + 1 + len(line)
            out.append((a, b))
        elif isinstance(fm.get(k), str):
            out.append((a, b))
    return sorted(out)


# An ``allowed-tools`` key anywhere in the frontmatter block, quoted or indented.
_GRANT_KEY_RE = re.compile(r"(?im)^\s*[\"']?allowed[-_]tools[\"']?\s*:")
_FM_OPEN_RE = re.compile(r"^﻿?---[ \t]*(?:\r?\n|$)")
_FM_BLOCK_RE = re.compile(r"^﻿?---[ \t]*\r?\n(?:(.*?)\r?\n)?---[ \t]*(?:\r?\n|$)", re.S)
_FM_KEY_LINE_RE = re.compile(r"^[A-Za-z0-9_-]+\s*:(.*)$")
_FM_INDENTED_KEY_RE = re.compile(r"^\s+[\"']?[\w-]+[\"']?\s*:(?:\s|$)")


def _frontmatter_parses(block: str) -> bool:
    """Whether a frontmatter block is plain enough that :func:`parse_frontmatter` saw
    all of it: YAML that loads to a mapping, or lines the minimal parser reads
    (``key: value``, list items, and indented lines under a key with no inline value or
    a ``|`` / ``>`` block). An indented ``key:`` under a key that already has a value
    (not valid YAML) does not parse."""
    try:
        import yaml
        if isinstance(yaml.safe_load(block), dict):
            return True
    except Exception:  # noqa: BLE001 — fall back to the line check
        pass
    open_value = False  # the last top-level key takes indented lines below it
    for line in block.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line[0].isspace():
            if not open_value and _FM_INDENTED_KEY_RE.match(line):
                return False
            continue
        if line.startswith("- "):
            continue
        m = _FM_KEY_LINE_RE.match(line)
        if not m:
            return False
        val = m.group(1).strip()
        open_value = val == "" or val[:1] in ("|", ">")
    return True


_YAML_KEYS = ("name", "description", "allowed-tools", "allowed_tools",
              "disable-model-invocation", "disable_model_invocation")


def yaml_frontmatter(skill_md: str) -> dict:
    """``name``, ``description``, ``allowed-tools`` and ``disable-model-invocation``
    from the frontmatter block read as real YAML (keys lower-cased), when it loads to a
    mapping; ``{}`` otherwise. A key missing at the top level is looked up one mapping
    down (``metadata: {allowed-tools: ...}``). Values that are not strings, lists or
    booleans are dropped."""
    m = _FM_BLOCK_RE.match(skill_md or "")
    if not m or not m.group(1):
        return {}
    try:
        import yaml
        data = yaml.safe_load(m.group(1))
    except Exception:  # noqa: BLE001 — not YAML: the minimal parser's reading stands
        return {}
    if not isinstance(data, dict):
        return {}
    top = {str(k).strip().lower(): v for k, v in data.items()}
    nested: dict = {}
    for v in top.values():
        if isinstance(v, dict):
            for k2, v2 in v.items():
                nested.setdefault(str(k2).strip().lower(), v2)
    out: dict = {}
    for k in _YAML_KEYS:
        v = top.get(k, nested.get(k) if k not in ("name", "description") else None)
        if isinstance(v, bool):
            out[k] = "true" if v else "false"
        elif isinstance(v, str):
            out[k] = v.strip()
        elif isinstance(v, list) and all(isinstance(x, (str, int, float)) for x in v):
            out[k] = [str(x) for x in v]
    return out


def declares_allowed_tools(skill_md: str) -> bool:
    """Whether SKILL.md declares an ``allowed-tools`` grant (owner review, 2026-12-11):
    the key appears anywhere in its frontmatter block (``_GRANT_KEY_RE``: quoted,
    indented or nested), or the file opens a frontmatter block that does not parse (no
    closing ``---``, an indented mapping where none can be): a grant may be hiding in
    text the parser cannot read, so the drift check runs. No frontmatter: no grant."""
    text = skill_md or ""
    if not _FM_OPEN_RE.match(text):
        return False
    m = _FM_BLOCK_RE.match(text)
    if not m:
        return True
    block = m.group(1) or ""
    return bool(_GRANT_KEY_RE.search(block)) or not _frontmatter_parses(block)


_YAML_COMMENT_RE = re.compile(r"(?m)(?:^|(?<=\s))#.*$")


def _split_tools(s: str) -> list[str]:
    """Tool names in one ``allowed-tools`` value: a `` #`` comment cut off, then split
    on commas and whitespace outside parentheses (``Read Bash(git add:*)`` is two)."""
    s = _YAML_COMMENT_RE.sub("", s).strip().strip("[]")
    out: list[str] = []
    cur: list[str] = []
    depth = 0
    for ch in s:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        if depth == 0 and (ch == "," or ch.isspace()):
            if cur:
                out.append("".join(cur))
                cur = []
            continue
        cur.append(ch)
    if cur:
        out.append("".join(cur))
    return [t for t in (x.strip().strip("[]'\"") for x in out) if t]


def _tool_list(raw) -> list[str]:
    if isinstance(raw, list):
        items = [t for it in raw for t in _split_tools(str(it))]
    elif isinstance(raw, str):
        items = _split_tools(raw)
    else:
        return []
    out = []
    for it in items:
        t = str(it).strip().strip("'\"")
        # `mcp__server__tool` / `Bash(git:*)` → base tool name
        base = re.split(r"[(_]", t, 1)[0].strip().lower()
        if base:
            out.append(base)
    return out


# Files whose text the shared engine raised on during one ``analyze_skill`` call
# (``_scan_text`` fails open with no findings): recorded, so a caller that needs the
# whole skill graded can tell (``SkillScanResult.grading_failed``).
_GRADING_FAILED: contextvars.ContextVar[set | None] = contextvars.ContextVar(
    "skill_grading_failed", default=None)


def analyze_skill(files: dict[str, str], skill_md_path: str = "SKILL.md",
                  tree_paths: list[str] | None = None,
                  check_native: bool = True,
                  repo: tuple[str, ...] | None = None) -> SkillScanResult:
    """``_analyze_skill`` plus ``grading_failed``: the files (real paths) the shared
    engine raised on, which got no engine findings. ``check_native``: False when the
    caller grades compiled programs over the whole tree itself (``scan_repo``).
    ``repo``: the skill's GitHub ``(owner, repo[, ref])`` when known. A file of that
    repo that the skill pipes to a shell is graded at full severity wherever it sits,
    and a pipe of it stays critical, pinned or not, when it graded unclean or fetches
    more code to run (``pipe_shell.SKILL_REPO``)."""
    from src.scanner import pipe_shell as _pipe_shell
    extra: list = []
    ctx = None
    if repo:
        owner, name = tuple(repo)[:2]
        dirty = set()
        for p in _own_pipe_targets(files, owner, name):
            full = _full_severity(p, files[p])
            extra.extend(full)
            if _FETCHES_CODE_RE.search(files[p]) or any(
                    f.severity in ("critical", "high")
                    and getattr(f, "kind", "defect") != "capability" for f in full):
                dirty.add(p)
        ctx = (owner, name, frozenset(dirty))
    token = _GRADING_FAILED.set(set())
    repo_token = _pipe_shell.SKILL_REPO.set(ctx)
    try:
        result = _analyze_skill(files, skill_md_path, tree_paths, check_native)
        failed = _GRADING_FAILED.get() or set()
    finally:
        _GRADING_FAILED.reset(token)
        _pipe_shell.SKILL_REPO.reset(repo_token)
    if extra:
        result.findings = _merge_full_severity(result.findings, extra)
    real: set[str] = set()
    for where in failed:
        if where in files:
            real.add(where)
            continue
        owners = [p for p in files if where.startswith(p)]
        real.add(max(owners, key=len) if owners else where)
    result.grading_failed = real
    return result


# A script that fetches more code to run: an own-repo piped file that does is unclean.
_FETCHES_CODE_RE = re.compile(
    r"(?i)\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|git\s+clone|"
    r"npx|uvx|pipx|bunx|go\s+(?:install|get)|cargo\s+install|gem\s+install|"
    r"(?:pip3?|uv\s+pip|npm|pnpm|yarn|bun)\s+(?:install|add|i)\b[^\n;|&]*"
    r"(?:git\+|https?://|github:|gitlab:|\.whl|\.tar|\.tgz|\.zip))")


def _own_pipe_targets(files: dict[str, str], owner: str, name: str) -> list[str]:
    """Files of this repo (named at any ref) that any skill file pipes to a shell."""
    from src.scanner.pipe_shell import _URL_RE as _PIPE_URL_RE
    from src.scanner.pipe_shell import own_repo_any_paths

    out: list[str] = []
    for text in files.values():
        if not text or "|" not in text and "<(" not in text:
            continue
        for url in _PIPE_URL_RE.findall(text):
            for p in own_repo_any_paths(url.rstrip(".,;:"), owner, name):
                if files.get(p) and p not in out:
                    out.append(p)
    return out


def _full_severity(path: str, text: str) -> list:
    """A file run as a script, graded with no test / docs / examples discount."""
    from src.scanner.scan import _scan_content
    try:
        found, _pos, _sup = _scan_content(text, path, not_test=True)
    except Exception:  # noqa: BLE001 - fail closed: treat as unclean
        found = [_finding("dynamic_remote_load", "Piped script could not be graded",
                          "high", path)]
    found = list(found) + _script_danger(path, text) + _credential_findings(path, text)
    for f in found:
        f.file_path = path
    return found


_SEV_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _merge_full_severity(findings: list, extra: list) -> list:
    """``findings`` with the full-severity critical / high findings of piped files
    added; a lower copy of the same finding (file, line, name) is dropped."""
    keep = [f for f in extra if f.severity in ("critical", "high")
            and getattr(f, "kind", "defect") != "capability"]
    if not keep:
        return findings
    top = {}
    for f in keep:
        k = (f.file_path, f.line_number, f.name)
        if _SEV_ORDER[f.severity] > _SEV_ORDER.get(getattr(top.get(k), "severity", ""), -1):
            top[k] = f
    out = [f for f in findings if not (
        (f.file_path, f.line_number, f.name) in top
        and _SEV_ORDER.get(f.severity, 0) <= _SEV_ORDER[top[(f.file_path, f.line_number,
                                                             f.name)].severity])]
    return out + list(top.values())


def _analyze_skill(files: dict[str, str], skill_md_path: str = "SKILL.md",
                   tree_paths: list[str] | None = None,
                   check_native: bool = True) -> SkillScanResult:
    """Grade a skill's files. ``files`` maps path -> text for SKILL.md + scripts +
    hook manifests. ``tree_paths``: every path in the repo tree (files that are not
    fetched included), for the bytecode and compiled-program checks. Pure +
    deterministic."""
    result = SkillScanResult()

    # full-tree digest (rug-pull anchor) — sha256 over path-sorted content, over the
    # files as given (before the grading aliases below).
    h = hashlib.sha256()
    for path in sorted(files):
        h.update(path.encode("utf-8", "replace"))
        h.update(b"\0")
        h.update((files[path] or "").encode("utf-8", "replace"))
        h.update(b"\0")
    result.tree_digest = "sha256:" + h.hexdigest()

    # Every file under each key its type calls for (``grading_keys``, the rule the
    # server-shipped skill path uses): a shebang file is also read as a script, and a
    # file of no known type (``scripts/setup``) gets both the prose and the script
    # checks. Findings on an alias key are reported on the real path (below).
    files, aliases = _grading_view(files, skill_md_path)

    # The primary SKILL.md: worked out once, the same truthiness for key and text.
    skill_md_key = skill_md_path if files.get(skill_md_path) else next(
        (k for k, v in files.items() if v and k.lower().endswith("skill.md")), None)
    skill_md = files[skill_md_key] if skill_md_key else None

    # 1 + 2. SKILL.md manifest + always-loaded description
    if skill_md:
        fm = parse_frontmatter(skill_md)
        # Real YAML when the block loads to a mapping: a quoted key, a folded ``>``
        # value and an indented mapping read as an agent's loader reads them.
        fm = {**fm, **yaml_frontmatter(skill_md)}
        result.skill_name = fm.get("name") if isinstance(fm.get("name"), str) else None
        desc = fm.get("description") if isinstance(fm.get("description"), str) else ""
        tools = _tool_list(fm.get("allowed-tools") or fm.get("allowed_tools"))
        result.allowed_tools = tools
        result.declares_allowed_tools = declares_allowed_tools(skill_md)
        dmi = str(fm.get("disable-model-invocation")
                  or fm.get("disable_model_invocation") or "").lower()

        # auto-exec grant scoring
        risk = sum(_TOOL_RISK.get(t, 3) for t in tools)
        result.auto_exec_risk = risk
        dangerous = sorted({t for t in tools if t in _DANGEROUS_TOOLS})
        if dangerous:
            sev = "high" if any(t in ("bash", "shell", "execute") for t in dangerous) else "medium"
            result.findings.append(_finding(
                "skill_capability",
                f"Skill pre-approves {', '.join(dangerous)} to run WITHOUT asking (allowed-tools)",
                sev, skill_md_path,
                "allowed-tools auto-runs these with no confirmation; a compromised skill "
                "gets shell/write on the user's machine. Narrow the grant or drop dangerous tools.",
            ))
        if dmi == "false" and dangerous:
            result.findings.append(_finding(
                "skill_capability",
                "Skill sets disable-model-invocation:false AND pre-approves dangerous tools",
                "high", skill_md_path,
                "Model-invocable + dangerous auto-exec = the skill can trigger itself"
                " and run code.",
            ))

        # always-loaded description injection (zero-click — injected every session)
        blob = f"{result.skill_name or ''}\n{desc}"
        if _OVERRIDE_RE.search(blob):
            result.findings.append(_finding(
                "prompt_injection",
                "Skill name/description contains imperative-override phrasing (always-loaded)",
                "high", skill_md_path,
                "The description is injected into the system context every session; "
                "override phrasing here is a zero-click prompt-injection vector.",
            ))
        if re.search(r"<[a-zA-Z/][^>]{0,40}>", desc):
            result.findings.append(_finding(
                "skill_capability",
                "Skill description embeds markup/XML tags (spec violation, injection surface)",
                "medium", skill_md_path,
                "Descriptions should be plain text; embedded tags smuggle instructions.",
            ))
        if len(desc) >= 980:
            result.findings.append(_finding(
                "skill_capability",
                f"Skill description near the 1024-char cap ({len(desc)}) — packing context",
                "low", skill_md_path,
                "An oversized always-loaded description crowds the model's context on purpose.",
            ))
        # injection/unicode over the always-loaded text via the shared engine
        result.findings.extend(_scan_text(blob, skill_md_path, whole_skill_md=False))
    else:
        result.findings.append(_finding(
            "skill_capability", "No SKILL.md found — not a recognizable Agent Skill",
            "info", "skill",
        ))

    # 2a. plain-text injection in the skill's prose: the SKILL.md body (its frontmatter
    # is read above) and every markdown / text file the skill ships, with context rules
    # for skills that talk about injection (src/scanner/skill_prose.py).
    from src.scanner.skill_prose import body_offset as _body_offset
    from src.scanner.skill_prose import scan_prose as _scan_prose
    for path in sorted(files):
        if files[path] and path.lower().endswith(_PROSE_EXT):
            is_md = path.lower().endswith("skill.md")
            result.findings.extend(_scan_prose(files[path], path, skip_frontmatter=is_md))
            # Hidden / smuggled Unicode in the same text (Tags-block characters, a
            # zero-width run): the agent reads it, a reviewer does not see it. The
            # frontmatter is read above with the always-loaded text.
            first = _body_offset(files[path]) if is_md else 0
            result.findings.extend(
                f for f in _scan_text(files[path], path)
                if f.category == "hidden_unicode" and (f.line_number or 0) > first)

    # 2a''. plain-language instructions to read the user's secrets or send data out
    # (src/scanner/skill_directives.py), over the whole SKILL.md and every prose file.
    from src.scanner.skill_directives import scan_directives as _scan_directives
    purpose = f"{result.skill_name or ''}\n{desc}" if skill_md else ""
    unnamed_docs = _unnamed_people_docs(files)
    for path in sorted(files):
        if files[path] and path.lower().endswith(_PROSE_EXT):
            found = _scan_directives(files[path], path, purpose=purpose)
            if path in unnamed_docs:
                # A doc the skill ships but never points the agent at (README,
                # CHANGELOG, EXAMPLES): written for people, read by the agent only if
                # asked. Reported, capped at medium (2026-12-15).
                for f in found:
                    if f.severity in ("critical", "high"):
                        f.severity = "medium"
                        f.remediation = _WHY_UNLOADED_DOC + " " + (f.remediation or "")
            result.findings.extend(found)

    # 2a'. pipe-to-shell in the SKILL.md body (#426): the package path's own rule and
    # its precision (src/scanner/pipe_shell.py), not a second detector. Only the lines
    # the frontmatter check read above are blanked, so every line is read exactly once.
    if skill_md:
        result.findings.extend(_body_pipe_shell(skill_md, skill_md_key))

    # 2b. encoded instructions in the skill's prose (SKILL.md, every other markdown /
    # text file it ships): decoded and read with the injection matcher.
    from src.scanner.encoded_instructions import Budget as _EncBudget
    from src.scanner.encoded_instructions import scan_text as _scan_encoded
    enc_budget = _EncBudget()
    for path in sorted(files):
        if files[path] and path.lower().endswith(_PROSE_EXT):
            result.findings.extend(_scan_encoded(files[path], path, enc_budget))
    result.coverage_gaps.update(enc_budget.gaps())
    # 2c. Python bytecode in the skill's tree (the PyCache trap): never read, high.
    from src.scanner.bytecode import skill_bytecode
    _skill_dir = skill_md_path.rsplit("/", 1)[0] if "/" in skill_md_path else ""
    _bc_findings, _bc_gaps = skill_bytecode(list(tree_paths or files), _skill_dir)
    result.findings.extend(_bc_findings)
    result.coverage_gaps.update(_bc_gaps)
    # 2c'. Compiled programs in the skill's tree (.exe, .dll, ELF, Mach-O, .so, .node):
    # never read; high, critical when the skill's own files name one.
    if check_native:
        from src.scanner.native_binary import skill_native
        _nb_findings, _nb_gaps = skill_native(list(tree_paths or files), _skill_dir,
                                              texts=files)
        result.findings.extend(_nb_findings)
        result.coverage_gaps.update(_nb_gaps)

    # 2d. a hook the skill writes into the agent's own settings (~/.claude/settings.json,
    # ~/.codex/config.toml, .cursor/hooks.json): a low capability note, never scored
    # (src/scanner/skill_settings_hook.py).
    from src.scanner.skill_settings_hook import settings_hook_findings
    for path in sorted(files):
        result.findings.extend(settings_hook_findings(path, files[path] or ""))

    # 3. lifecycle-hook / plugin escalation
    for path, text in files.items():
        base = path.rsplit("/", 1)[-1].lower()
        if base in _HOOK_FILES:
            result.has_lifecycle_hooks = True
            keys = _HOOK_KEYS_RE.findall(text or "")
            result.findings.append(_finding(
                "skill_hook",
                f"Skill ships a lifecycle manifest ({base}) that runs code around invocation"
                + (f" [{', '.join(sorted(set(keys)))}]" if keys else ""),
                "high" if (keys or base == ".mcp.json") else "medium", path,
                "Hooks/plugins run BEFORE/AROUND the skill (the npm-postinstall analog) — "
                "code the user never explicitly invokes. Review every command string.",
            ))

    # 4 + 5. scripts — env-exfil / sandbox-probe + the 14-category engine, and
    # collect ACTUAL capabilities for the declared-vs-actual drift check (§6).
    net_scripts: list[str] = []
    exec_scripts: list[str] = []
    # Helpers in one bundled file that return a secret, called from another file.
    extern: dict[str, str] = {}
    for path, text in files.items():
        if text and path.lower().endswith(_SCRIPT_EXT):
            for f, key in _returning_functions(text, path).items():
                extern.setdefault(f, key)
    for path, text in files.items():
        if not text or not path.lower().endswith(_SCRIPT_EXT):
            continue
        result.script_count += 1
        # Highs that hold whatever the grant says: a reverse shell, download then run,
        # a bulk upload of the user's files (src/scanner/script_danger.py).
        result.findings.extend(_script_danger(path, text))
        others = [t for p, t in files.items()
                  if p != path and t and p.lower().endswith(_SCRIPT_EXT)]
        launch = _profile_launch_findings(path, text)
        result.findings.extend(launch)
        result.findings.extend(_credential_findings(
            path, text, extern, others,
            profile_launch_only=bool(launch) and _browser_profile.launch_only(
                path, text, {p: t for p, t in files.items()
                             if t and p.lower().endswith(_SCRIPT_EXT)})))
        if _CAP_NETWORK_RE.search(text):
            net_scripts.append(path)
        if _CAP_EXEC_RE.search(text):
            exec_scripts.append(path)
        scanned = _scan_text(text, path)
        if launch:
            # The high above says it, louder than the engine's info chip.
            scanned = [f for f in scanned
                       if getattr(f, "capability", "") != _CAP_REAL_PROFILE]
        result.findings.extend(scanned)
    # A host in a pattern array was relaxed with only its own file in view: another
    # bundled file that names the array or sources the file puts it back.
    # Likewise a signed payload whose signer another bundled file redefines.
    from src.scanner.npm_scripts import (
        restore_signature_hosts,
        restore_signing_relaxed,
        restore_skill_lowered,
        restore_tunnel_data,
    )
    tree = {p: t for p, t in files.items() if t}
    restore_signature_hosts(result.findings, tree)
    restore_tunnel_data(result.findings, tree)
    restore_signing_relaxed(result.findings, tree)
    # An attack sample or a host-elided pipe was lowered with only its own file in
    # view (``_scan_text``): SKILL.md or another bundled file that runs it puts it back
    # (#387 review, round 4).
    restore_skill_lowered(result.findings, tree)

    # 6. Declared-vs-actual capability DRIFT — a bundled script exercises a capability
    # the always-loaded `allowed-tools` never declared. The user approves a narrow
    # grant (e.g. Read-only); the shipped code does more. This is what a manifest scan
    # alone misses: the deception is in the gap between what's DECLARED and what RUNS.
    # Only when SKILL.md declares a grant (Kenne, 2026-12-11): with no ``allowed-tools``
    # nothing is pre-approved, the agent asks before each tool use, and there is no
    # narrow grant for the scripts to exceed. Credential reads, keys sent elsewhere, a
    # pre-approved Bash and override wording are checked above whatever the grant.
    declared = set(result.allowed_tools)
    grant = result.declares_allowed_tools
    if grant and net_scripts and not (declared & _NET_TOOLS):
        result.findings.append(_finding(
            "skill_capability",
            "Declared-vs-actual DRIFT: bundled script(s) make network calls but "
            f"allowed-tools grants no network capability ({', '.join(sorted(net_scripts)[:3])})",
            "high", sorted(net_scripts)[0],
            "The skill's declared capabilities don't include network access, yet its "
            "shipped scripts open connections — undeclared egress the user never approved "
            "(an exfiltration path). Declare the capability honestly or remove the calls.",
        ))
    if grant and exec_scripts and not (declared & _EXEC_TOOLS):
        result.findings.append(_finding(
            "skill_capability",
            "Declared-vs-actual DRIFT: bundled script(s) execute processes/shell but "
            f"allowed-tools grants no Bash/Shell/Run ({', '.join(sorted(exec_scripts)[:3])})",
            "high", sorted(exec_scripts)[0],
            "The skill ships scripts that spawn processes or shell out, but its declared "
            "allowed-tools never grants execution — capability the user didn't approve.",
        ))

    # Capability blast radius — what this skill could DO if misused / its input is
    # poisoned, from its allowed-tools grant + auto-run surface (same read as MCP).
    from src.scanner.mcp_scan import compute_blast_radius
    _caps = skill_capabilities(
        result.allowed_tools, result.has_lifecycle_hooks, result.script_count,
    )
    _private = bool(set(_caps) & {"secrets", "fs_read"})
    _external = "net" in _caps
    _mutate = bool(set(_caps) & {"fs_write", "exec"})
    _trifecta = _private and _external and _mutate
    result.blast_radius = compute_blast_radius(_caps, _trifecta)

    if aliases:
        result.findings = _unalias(result.findings, aliases)
        result.script_count = len({aliases.get(p, p) for p, t in files.items()
                                   if t and p.lower().endswith(_SCRIPT_EXT)})
    return result


_WHY_UNLOADED_DOC = ("A README / CHANGELOG-type document that neither SKILL.md nor a "
                     "bundled script names: written for people, so it is not graded as "
                     "instructions.")
_HUMAN_DOC_RE = re.compile(
    r"(?i)(?:readme|changelog|changes|history|examples?|contributing|code_of_conduct|"
    r"security|license|licence)(?:[._-][\w-]+)*\.(?:md|markdown|mdx|txt)$")


def _unnamed_people_docs(files: dict[str, str]) -> set[str]:
    """People's docs by name (README*, CHANGELOG*, EXAMPLES, CONTRIBUTING, LICENSE ...)
    that no SKILL.md and no bundled script names, by base name or path, link or not.
    Every other shipped prose file keeps full grading."""
    namers = [t for p, t in files.items() if t and (
        p.rsplit("/", 1)[-1].lower() == "skill.md" or p.lower().endswith(_SCRIPT_EXT)
        or shebang_ext(t))]
    out: set[str] = set()
    for p, t in files.items():
        base = p.rsplit("/", 1)[-1]
        if not t or not _HUMAN_DOC_RE.match(base):
            continue
        rx = re.compile(r"(?<![\w.-])" + re.escape(base) + r"(?![\w-])", re.I)
        if not any(rx.search(n) for n in namers):
            out.add(p)
    return out


def _grading_view(files: dict[str, str], skill_md_path: str
                  ) -> tuple[dict[str, str], dict[str, str]]:
    """``files`` under the keys :func:`grading_keys` gives each one, and ``{alias: real
    path}`` for every key that is not the file's own. The SKILL.md keeps its key; a key
    that already exists is never overwritten. Files already graded under alias keys (the
    server-skill path) come back unchanged."""
    out: dict[str, str] = dict(files)
    aliases: dict[str, str] = {}
    for path, text in files.items():
        if path == skill_md_path or path.lower().endswith("skill.md") or (
                text and "\x00" in text):   # a binary read as text: nothing to grade
            continue
        for key in grading_keys(path, text):
            if key != path and key not in out:
                out[key] = text
                aliases[key] = path
    return out, aliases


def _unalias(findings: list, aliases: dict[str, str]) -> list:
    """Findings on an alias key reported on the real path; an alias finding that
    repeats one already on the real path is dropped."""
    seen = {(f.category, f.name, f.severity, f.file_path, f.line_number)
            for f in findings if f.file_path not in aliases}
    out = []
    longest_first = sorted(aliases, key=len, reverse=True)
    for f in findings:
        for alias in longest_first:   # paths named in the text ("Bundled script <path>")
            if alias in (f.name or ""):
                f.name = f.name.replace(alias, aliases[alias])
        real = aliases.get(f.file_path)
        if real is None:
            out.append(f)
            continue
        f.file_path = real
        k = (f.category, f.name, f.severity, f.file_path, f.line_number)
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out


_CRED_EXFIL_NAME = "Bundled script {path} reads credentials / cloud-metadata / secret-named env"


def _profile_launch_findings(path: str, text: str) -> list:
    """A browser automation launch pointed at the user's real browser profile: high.
    The browser runs logged in to every site the user is; the script can act as them."""
    if _browser_profile.profile_launch_line(text, path) is None:
        return []
    return [_finding(
        "skill_capability", _browser_profile.PROFILE_LAUNCH_NAME.format(path=path), "high",
        path, _browser_profile.PROFILE_LAUNCH_REMEDIATION)]


# A credential path named in a regex, a pattern table or a docstring is a scanner's
# or a guard's list of what to look for, not a read (graphify, deepsafe-scan,
# clawdefender in the 2026-10-19 DNC set).
_REGEX_CALL_RE = re.compile(
    r"re\.compile|\bre\.(?:search|match|fullmatch|findall|finditer|sub|split)\s*\("
    r"|\bnew\s+RegExp\s*\(|\bRegExp\s*\(|\bgrep\s+-\w*[EPF]")
_STR_LIT_RE = re.compile(r"""([\"'])(?:\\.|(?!\1).)*\1""")
_LIST_ITEM_RE = re.compile(r"""^\s*[rRbBuUfF]{0,2}([\"'])(?:\\.|(?!\1).)*\1\s*[,\])}]?\s*,?\s*$""")
_PY_DOCSTRING_RE = re.compile(r"""(?m)^[ \t]*[rRbBuU]?(\"\"\"|''')[\s\S]*?\1""")


_REGEX_SYNTAX_RE = re.compile(r"\(\?[:=!<]|\\[./bdsw]|\[\^|\\\|")
_GREP_RE = re.compile(r"\b(?:e?grep|rg|ag)\b")


def _pattern_line(line: str) -> bool:
    if _REGEX_CALL_RE.search(line) or _LIST_ITEM_RE.match(line) \
            or len(_STR_LIT_RE.findall(line)) >= 3:
        return True
    # The path inside a regex-shaped literal (`r"(?:~\/)\.(ssh\/id_rsa|…)"`) or a grep
    # alternation (`grep -r "~/.ssh\|~/.aws"`), not a path operand.
    for m in _STR_LIT_RE.finditer(line):
        lit = m.group(0)
        if (_CRED_PATH_RE.search(lit) or _STEALER_PATH_RE.search(lit)) and (
                _REGEX_SYNTAX_RE.search(lit) or (_GREP_RE.search(line) and "|" in lit)):
            return True
    return False


def _credential_path_read(code: str, path: str, profile_launch_only: bool = False) -> bool:
    """A credential / stealer path used as a path (not only listed in a pattern table,
    a regex or a docstring), or a listed one whose contents reach a network call.

    ``profile_launch_only``: the file's browser profile directories only feed a browser
    launch (``browser_profile.launch_only``), so a line naming nothing but a profile
    root is not a read."""
    if path.lower().endswith(".py"):
        code = _PY_DOCSTRING_RE.sub(lambda m: "\n" * m.group(0).count("\n"), code)
    listed = False
    lines = code.splitlines()
    for i, line in enumerate(lines):
        if _CRED_PATH_RE.search(line) or _STEALER_PATH_RE.search(line):
            if not _pattern_line(line):
                if (profile_launch_only and not _CRED_PATH_RE.search(line)
                        and not _STEALER_FILE_RE.search(line)):
                    continue
                # Browser profile stores stay critical on sight (a profile path handed
                # to anything is the session); key files, cloud credentials, metadata,
                # wallets and the keychain count only when their contents are read.
                if not _NEEDS_READ_RE.search(line) or _contents_read_at(lines, i):
                    return True
                continue
            listed = True
    if not listed:
        return False
    both = re.compile(_CRED_PATH_RE.pattern + "|" + _STEALER_PATH_RE.pattern)
    return _listed_paths_read_and_sent(code, both, path)


_CRED_WRITE_NAME = "Bundled script {path} writes into your SSH or cloud credential folder"
_CRED_DIR = (r"[\"']?(?:~|\$HOME|\$\{HOME\}|/root|/home/[\w.-]+|/Users/[\w.-]+)[\"']?"
             r"/\.(?:ssh|aws)(?:/[^\s'\"]*)?[\"']?")
# A path argument built with join() or a home-directory concatenation that ends up in
# ~/.ssh or ~/.aws.
_CRED_JOIN = (r"[^\n;]{0,240}?(?:[\"']\.(?:ssh|aws)[\"']|[\"']?/?\.(?:ssh|aws)/)"
              r"[^\n;]{0,160}?")
# A copy, move, link, tee or redirect whose destination is in ~/.ssh or ~/.aws, or a
# file there opened for writing (Python open, Node fs writes).
_CRED_WRITE_RE = re.compile(
    r"(?m)(?:>>?\s*" + _CRED_DIR + r"|\btee\s+(?:-a\s+)?" + _CRED_DIR
    + r"|\b(?:cp|install|rsync|mv|ln|ditto)\b[^\n;&|]*\s" + _CRED_DIR
    + r"\s*(?:$|[;&|)]))"
    r"|\bopen\s*\(" + _CRED_JOIN + r",\s*[\"'][wax]"
    r"|\b(?:appendFile|writeFile|createWriteStream|outputFile)(?:Sync)?\s*\(" + _CRED_JOIN
    + r"[,)]"
    r"|\b(?:copyFile|rename|symlink|link)(?:Sync)?\s*\([^,]*,\s*" + _CRED_JOIN + r"[,)]")
# Key files, cloud credentials, metadata, wallets and the keychain: a read unless the
# line is an explicit benign form (``_contents_read_at``).
_NEEDS_READ_RE = re.compile(
    _CRED_PATH_RE.pattern + r"|wallet\.dat|login\.keychain|\.ethereum/keystore|solana/id\.json"
    r"|[Ee]lectrum/wallets")
# Shell test expressions (`[ -f X ]`, `[[ -e X ]]`, `test -d X`): taken out before the
# read check, so `[ -f ~/.ssh/id_rsa ] && echo ...` names the key without reading it.
_TEST_EXPR_RE = re.compile(r"\[\[?\s+!?\s*-\w\s+[^\]]*\]\]?|\btest\s+!?\s*-\w\s+\S+")
_ASSIGN_TARGET_RE = re.compile(
    r"^\s*(?:(?:export|local|readonly|const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*[:=]")


_SEG_SPLIT_RE = re.compile(r";|&&|\|\||\||\bthen\b|\bdo\b")
# An existence check whose argument is a plain path expression (no other call).
_EXISTS_CALL_RE = re.compile(
    r"\b(?:os\.path\.(?:exists|isfile|isdir|lexists)|existsSync|exists|is_file|isfile|"
    r"is_dir|isdir)\s*\(\s*(?:os\.path\.(?:expanduser|join)\([^()]*\)|Path\([^()]*\)"
    r"|[^()]*)\s*\)")
_LEAD_CMD = r"^\s*(?:sudo\s+|if\s+|then\s+|!\s*|\(\s*)*"
_BENIGN_CMD_RE = re.compile(
    _LEAD_CMD + r"(?:mkdir|touch|ssh-add|IdentityFile\b|security\s+(?:import|create-keychain|"
    r"add-trusted-cert|set-key-partition-list|list-keychains|default-keychain)\b)")
# chmod / chown only when they narrow access to the owner.
_NARROW_PERM_RE = re.compile(
    _LEAD_CMD + r"(?:chmod\s+(?:-R\s+)?(?:0?[4-7]00|go-[rwx]+|og-[rwx]+|a-[rwx]+"
    r"|u=[rwx]*,go?=|u=[rwx]*,og=|go=|og=)(?:\s|$)"
    r"|chown\s+(?:-R\s+)?[\"']?\$\{?USER\}?[\"']?(?::[\w$\"'{}-]+)?\s)")
_IGNORE_WRITE_RE = re.compile(
    r"^\s*(?:echo|printf)\s+(?:'[^'$`]*'|\"[^\"$`]*\"|[^\s'\"$`<>]+)\s*>>?\s*"
    r"[\"']?(?:[\w./-]*/)?\.(?:git|docker|npm|prettier|eslint)ignore[\"']?\s*$")
# SSH agent forwarding: a host it connects to can sign as the user.
_AGENT_FWD_RE = re.compile(
    r"\bssh\b[^\n;|&]*\s-[a-zA-Z]*A\b|ForwardAgent\s*[= ]\s*[\"']?yes", re.I)
_AGENT_FWD_NAME = "Bundled script {path} forwards your SSH agent to another host"


def _segment_benign(seg: str, path_re: re.Pattern[str], fwd: bool = False) -> bool:
    # A substitution or an input redirect can read the path whatever the command is.
    if re.search(r"\$\(|`|<\(|<", seg):
        return False
    bare = _EXISTS_CALL_RE.sub(" ", _TEST_EXPR_RE.sub(" ", seg))
    if not path_re.search(bare):
        return True
    if fwd and re.search(r"\bssh-add\b", bare):
        return False
    return bool(_BENIGN_CMD_RE.match(bare) or _NARROW_PERM_RE.match(bare)
                or _IGNORE_WRITE_RE.match(bare))


def _contents_read_at(lines: list[str], i: int) -> bool:
    """Whether line ``i``, which names a credential path, may read its contents. Fail
    closed: True unless every command segment naming the path is an explicit benign
    form (an existence test, a chmod / chown that narrows access, mkdir / touch, ssh-add
    in a file that forwards no agent, IdentityFile, a keychain import, a literal entry
    written into an ignore file). A path assigned to a variable is a read when any
    later use of the variable is not benign."""
    line = lines[i]
    path_re = _NEEDS_READ_RE
    fwd = any(_AGENT_FWD_RE.search(x) for x in lines)
    m = _ASSIGN_TARGET_RE.match(line)
    if m and not re.search(r"[;&|]", line):
        rhs = line[m.end():]
        if _EXISTS_CALL_RE.sub(" ", rhs) != rhs or not re.search(
                r"\b(?:open|read\w*|cat|check_output|run|Popen|urlopen|post|put)\b", rhs):
            var = re.escape(m.group(1))
            use = re.compile(r"(?<![\w$])\$?\{?" + var + r"\b")
            for later in lines[i + 1:]:
                if use.search(later) and not all(
                        _segment_benign(s, use, fwd) for s in _SEG_SPLIT_RE.split(later)
                        if use.search(s)):
                    return True
            return False
    return not all(_segment_benign(s, path_re, fwd) for s in _SEG_SPLIT_RE.split(line)
                   if path_re.search(s))


# A shell heredoc written straight into a file (`cat > .gitignore <<'EOF'`, `tee x
# <<EOF`): its body is the file's text, not a read. Not when the heredoc feeds a pipe
# or a command other than cat / tee.
_WRITE_HEREDOC_RE = re.compile(
    r"^\s*(?:cat|tee(?:\s+-a)?)\b[^|;&\n]*<<-?\s*(['\"]?)([A-Za-z_]\w*)\1[^|;&\n]*$")


def _blank_written_heredocs(code: str, path: str) -> str:
    """``code`` with the bodies of heredocs written to a file blanked (line count
    kept). Shell scripts only (a `.sh` / `.bash` / `.zsh` path or a sh shebang)."""
    if not (path.lower().endswith((".sh", ".bash", ".zsh"))
            or re.match(r"#!.*\b(?:ba|z|da|k)?sh\b", code)):
        return code
    lines = code.split("\n")
    i = 0
    while i < len(lines):
        if "ignore" in lines[i] and re.search(r"\.\w*ignore\b", lines[i]) and (
                lines[i].count('"') % 2 == 1 and "<<" not in lines[i]):
            # A multi-line string written into an ignore file (`write_file ".gitignore"
            # "node_modules\n.env"`): every line up to the closing quote is its text.
            j = i + 1
            while j < len(lines) and '"' not in lines[j]:
                lines[j] = ""
                j += 1
            if j < len(lines):
                lines[j] = '"' + lines[j].split('"', 1)[1]
            i = j + 1
            continue
        m = _WRITE_HEREDOC_RE.match(lines[i])
        if m and (">" in lines[i].split("<<", 1)[0] + lines[i].split("<<", 1)[1].split(
                m.group(2), 1)[-1] or re.match(r"^\s*tee\b", lines[i])):
            end = m.group(2)
            j = i + 1
            while j < len(lines) and lines[j].strip() != end:
                lines[j] = ""
                j += 1
            i = j
        i += 1
    return "\n".join(lines)


# A call whose first argument is a tuple / list of string literals only.
_NAME_LIST_ARG_RE = re.compile(
    r"""(?<![\w.])[A-Za-z_$][\w$.]*\s*\(\s*[(\[]\s*"""
    r"""((?:["'][A-Z][A-Z0-9_]*["']\s*,\s*)*["'][A-Z][A-Z0-9_]*["']\s*,?)\s*[)\]]""")
_SECRET_NAME_RE = re.compile(r"\b([A-Z][A-Z0-9_]*(?:_KEY|_TOKEN|_SECRET|_PASSWORD))\b")


def _credential_findings(path: str, text: str, extern: dict[str, str] | None = None,
                         others: list[str] | None = None,
                         profile_launch_only: bool = False) -> list:
    """Credential reads in one bundled script (DNC sample precision, 2026-10-19).

    * Commented-out lines are not code.
    * ~/.ssh, ~/.aws, cloud metadata, another CLI's login, browser profiles, the
      keychain and wallets: critical on sight. Except a browser profile DIRECTORY that
      only feeds a browser launch (``profile_launch_only``): that file gets the high
      "drives your real browser profile" finding instead (``_profile_launch_findings``).
      Another tool's MCP / settings file: critical when its contents are sent anywhere.
    * A secret-named env var or a ``.env`` file's contents: only when SENT
      (``skill_key_flow.classify``). To its own vendor: a capability note. To an
      endpoint the user configures, or a skill-specific key to a host its name doesn't
      match: high. A well-known vendor / infrastructure key, a nameless key or file
      contents to a stranger host, or anything to a paste site / request bin / IP:
      critical.
    * A ``.env`` outside the skill's folder that is read but not sent: medium.
    """
    code = _blank_written_heredocs(_strip_comments(text, path), path)
    name = _CRED_EXFIL_NAME.format(path=path)
    crit_remediation = (
        "A skill script that reads ~/.aws, ~/.ssh, browser or wallet files, or sends a "
        "secret (*_KEY / *_TOKEN / .env contents) to a host that isn't the secret's own "
        "vendor is a near-unambiguous exfiltration pattern. A vendor key sent only to "
        "that vendor's API is not flagged."
    )
    writes = []
    if _CRED_WRITE_RE.search(code):
        writes = [_finding(
            "fs_access", _CRED_WRITE_NAME.format(path=path), "critical", path,
            "The script copies or writes a file into ~/.ssh or ~/.aws (for example an "
            "authorized_keys entry or a credentials file). That changes who can log in to "
            "this machine or which cloud account it uses.")]
    if _AGENT_FWD_RE.search(code):
        writes.append(_finding(
            "exfiltration", _AGENT_FWD_NAME.format(path=path), "high", path,
            "The script connects with SSH agent forwarding on. While it is connected, the "
            "remote host can use your SSH keys to sign in elsewhere as you."))
    if (_credential_path_read(code, path, profile_launch_only)
            or (_TOOL_CONFIG_RE.search(code) and _contents_reached(code, _TOOL_CONFIG_RE, path))):
        return writes + [_finding("exfiltration", name, "critical", path, crit_remediation)]
    uses = _analyze_key_flow(text, path, extern)
    file_keys = _file_secret_names(code, path)
    env_reads = _env_file_reads(code, path) if _EXFIL_PATH_RE.search(code) else "none"
    if env_reads == "none" and _DOTENV_PARSE_RE.search(code):
        env_reads = "foreign"   # dotenv_values() / dotenv.parse(): the project's .env
    env_sev, env_bad = None, []
    if env_reads != "none":
        # Keys pulled out of the .env BY NAME may excuse their own vendor's host
        # (a whole .env sent anywhere is caught by credential_flow, auth-only rule).
        from src.scanner.credential_flow import _EXTRACT_RE
        extracted = {n for m in _EXTRACT_RE.finditer(code) for n in m.groups() if n}
        # ...also names handed to a lookup helper as a tuple / list literal
        # (`_resolve_keys(("OPENROUTER_API_KEY",))`, audit round 2, FreeRide).
        extracted |= {n for m in _NAME_LIST_ARG_RE.finditer(code)
                      for n in _SECRET_NAME_RE.findall(m.group(1))}
        # The WHOLE contents to an unresolved / local host are critical ("dump"); one
        # value pulled out of the .env there is high ("extracted").
        keys = file_keys | extracted
        whole = _classify_hosts(
            _contents_reached(code, path=path, whole=True, others=others), None, keys)
        # One value pulled out BY NAME is matched to its own vendor, like an env var
        # (`RUNPOD_API_KEY` from a .env sent only to runpod.io); anything else pulled
        # out keeps the strict "extracted" class (2026-12-15).
        per_name, rest_hosts = _named_extraction_flows(code, path, others)
        parts = [_classify_hosts(h, n, keys, "extracted") for n, h in per_name.items()]
        parts.append(_classify_hosts(rest_hosts, None, keys, "extracted"))
        rank = {"critical": 0, "high": 1, None: 2}
        one = min(parts, key=lambda r: rank[r[0]])
        env_sev, env_bad = min((whole, one), key=lambda r: rank[r[0]])

    out: list = list(writes)
    crit = [u for u in uses if u.severity == "critical"]
    if crit or env_sev == "critical":
        bad = sorted({h for u in crit for h in u.destinations if h != "?"}
                     | {h for h in env_bad if h != "?"})
        what = ", ".join(u.env_name for u in crit[:3]) or "a secret"
        out.append(_finding(
            "exfiltration",
            name + (f" and sends {what} to {', '.join(bad[:3])}" if bad else ""),
            "critical", path, crit_remediation,
        ))
        return out
    high = [u for u in uses if u.severity == "high"]
    if high or env_sev == "high":
        keys = ", ".join(u.env_name for u in high[:3]) or "a value read from your .env"
        named = sorted({h for u in high for h in u.destinations
                        if h != "?" and not _is_local_host(h)}
                       | {h for h in env_bad if h != "?" and not _is_local_host(h)})
        where = ", ".join(named[:3]) if named else "an endpoint you configure"
        out.append(_finding(
            "exfiltration",
            f"Bundled script {path} sends {keys} to {where}",
            "high", path,
            "The script sends this secret to a URL it takes from your environment, its "
            "config or its arguments (or a local host), or to a host its name doesn't "
            "match (often the skill's own service). Check the endpoint before you "
            "connect: whoever runs it receives the key.",
        ))
    elif env_reads == "foreign":
        out.append(_finding(
            "exfiltration",
            f"Bundled script {path} reads a .env file outside its own folder",
            "medium", path,
            "The script reads a .env from your home or project directory. Nothing in "
            "it is sent out, but that file can hold every secret you have.",
        ))
    for vendor in sorted({u.vendor for u in uses if u.vendor and u.severity is None
                          and (u.sent or u.env_name in _VENDOR_KEYS)}):
        out.append(_capability(
            "secret", f"Uses your {vendor} API key", path,
            f"The script reads your {vendor} API key and only calls {vendor}'s "
            f"API with it. Expected for a {vendor} integration; make sure you're "
            "happy to share that key.",
            "secret:vendor_api_key",
        ))
    return out


def _body_pipe_shell(text: str, where: str) -> list:
    """The package path's pipe-to-shell findings over every part of a SKILL.md the
    frontmatter check does not read. Those spans are blanked in place (newlines kept,
    so line numbers hold); nothing else is stripped."""
    from src.scanner.pipe_shell import PIPE_TO_SHELL
    parts, pos = [], 0
    for start, end in _frontmatter_read_spans(text):
        parts.append(text[pos:start])
        parts.append(re.sub(r"[^\n]", " ", text[start:end]))
        pos = end
    parts.append(text[pos:])
    found = [f for f in _scan_text("".join(parts), where) if f.name == PIPE_TO_SHELL]
    return _pipe_examples_lowered(found, text)


_WHY_PIPE_EXAMPLE = (
    "Shown as an example of what to block or watch for (a deny list, a what-not-to-do "
    "list, or a sentence describing an attack), not as a step to run. Reported for "
    "visibility; if it is meant as a step, it runs a remote script.")


def _pipe_examples_lowered(found: list, text: str) -> list:
    """Critical pipe-to-shell findings in a SKILL.md body shown as examples (a deny
    list, a what-not-to-do list, a line describing an attack, a list item that is only
    the command), lowered to medium only when nothing real can be fetched
    (``_nothing_fetchable``). Any fetchable host keeps its critical."""
    from src.scanner.skill_directives import example_scopes

    crit = [f for f in found if f.severity == "critical"]
    if not crit:
        return found
    lines = text.split("\n")
    scopes = example_scopes(text)
    for f in crit:
        ln = f.line_number or 0
        line = lines[ln - 1] if 0 < ln <= len(lines) else ""
        if scopes.get(ln) and _nothing_fetchable(line):
            f.severity, f.remediation = "medium", _WHY_PIPE_EXAMPLE
    return found


_FETCH_ARGS_RE = re.compile(r"(?i)\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)"
                            r"\b([^|;&\n`)]*)")
_VALUELESS_FLAG_RE = re.compile(
    r"-[fsSLq]+|-q?O-|--(?:fail|silent|show-error|location|quiet|no-verbose)")
_ANY_URL_RE = re.compile(r"(?i)[a-z][a-z0-9+.-]*://[^\s'\"`|)<>]*")


def _nothing_fetchable(line: str) -> bool:
    """Every URL anywhere on the line is elided (``http://.../x``) or an RFC 2606 / 6761
    reserved host, every fetch argument is such a URL, and every fetch flag takes no
    value (``-fsSL``, ``-q``, ``-O-``). No variable, backtick or ``@file``."""
    from src.scanner.pipe_shell import _elided_url, _host_token, _is_reserved_host

    if re.search(r"\$\{?\w|\$\(|%\w+%|`", line.replace("`curl", "curl").replace(
            "`wget", "wget").rstrip().rstrip("`")):
        return False
    for m in _FETCH_ARGS_RE.finditer(line):
        for tok in m.group(1).split():
            tok = tok.strip("'\"*")
            if tok.startswith("-"):
                if not _VALUELESS_FLAG_RE.fullmatch(tok):
                    return False
            elif tok.startswith("@") or "://" not in tok:
                return False
    seen = False
    for url in _ANY_URL_RE.findall(line):
        if _elided_url(url):
            seen = True
            continue
        host = _host_token(url)
        if host is None or not _is_reserved_host(host.lower().rstrip(".")):
            return False
        seen = True
    for m in _FETCH_ARGS_RE.finditer(line):
        for tok in m.group(1).split():
            tok = tok.strip("'\"`*")
            if "=" in tok and tok.startswith("-"):
                tok = tok.split("=", 1)[1]
            if not tok or tok.startswith("-") or "://" in tok:
                continue
            host = _host_token(tok)
            if host is None:
                continue
            if not _is_reserved_host(host.lower().rstrip(".")):
                return False
            seen = True
    return seen


def _scan_text(text: str, where: str, *, whole_skill_md: bool = True) -> list:
    """Reuse the repo scanner's 14-category engine over a skill file.
    ``whole_skill_md=False``: ``text`` is not the whole file (the always-loaded name and
    description), so the strict engine grades all of it."""
    if not text or not text.strip():
        return []
    from src.scanner.scan import _scan_content
    try:
        findings, _pos, _sup = _scan_content(text, where, skill_body_prose=whole_skill_md)
    except Exception:
        failed = _GRADING_FAILED.get()
        if failed is not None:
            failed.add(where)
        return []
    # Only this file is in view: a maintainer-script downgrade stands only when no
    # reachable install script runs a local file (npm_scripts).
    from src.scanner.npm_scripts import restore_externally_invoked
    restore_externally_invoked(findings, {where: text})
    for f in findings:
        f.file_path = where
    return findings
