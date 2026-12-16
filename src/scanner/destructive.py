"""Destructive or encrypting loops, and commands that wipe the system or home directory.

Ransomware and sabotage in a package are short: list a directory (``os.walk``,
``os.listdir``, ``glob``, ``Path.rglob``, ``fs.readdirSync``), and for each file
encrypt it (``Fernet``, ``AES``, ``createCipheriv``, ``openssl … -encrypt``) and delete
or overwrite the original. Each call on its own is ordinary; the combination inside one
loop over walked files is the shape. This module reads it per file:

* **Encrypting loop** — a loop over enumerated files (or a function such a loop calls)
  encrypts: high; with the original deleted or overwritten in the same loop, or a ransom
  note anywhere in the file: critical.
* **Wiping loop** — a loop over files enumerated from the home directory or the
  filesystem root deletes or overwrites them: high.
* **Wiping command** — ``rm -rf`` of ``/``, a top-level system directory (``/dev``,
  ``/etc``, ``/usr`` …) or the home directory, ``mkfs`` / ``dd`` onto a disk device,
  ``vssadmin delete shadows``, a fork bomb, ``shutil.rmtree`` of the home directory or
  ``/``: critical. Encrypting a system or home file in place (``openssl … -encrypt -in
  /etc/shadow``): high. These read any text, so a tool description that tells the agent
  to run one is caught too.

Loops are found by indentation (Python) or braces (JavaScript / TypeScript); a loop's
files are "enumerated" when its iterable is an enumeration call or a name built from
one (assigned from it, appended to inside such a loop, or a loop target of one).

Pure; never raises (odd input finds nothing).
"""
from __future__ import annotations

import re
from dataclasses import dataclass

_ENUM_CALL_RE = re.compile(
    r"\bos\s*\.\s*(?:walk|listdir|scandir)\s*\(|\bglob\s*\.\s*i?glob\s*\(|"
    r"\.\s*r?glob\s*\(|\.\s*iterdir\s*\(|\.\s*walk\s*\(|"
    r"\b(?:fs\s*\.\s*)?(?:readdirSync|readdir)\s*\(|\bfs\s*\.\s*promises\s*\.\s*readdir\s*\(|"
    r"\b(?:fg|fastGlob|globby|globSync)\s*\(")
_ENCRYPT_RE = re.compile(
    r"\bFernet\s*\(|\.\s*encrypt\s*\(|\bAES\s*\.\s*new\s*\(|\bChaCha20(?:Poly1305)?\b|"
    r"\bCipher\s*\(\s*algorithms\b|\bpyAesCrypt\s*\.\s*encryptFile\b|"
    r"\bcreateCipheriv\s*\(|['\"]-encrypt['\"]|['\"]-aes-?\d{3}(?:-\w+)?['\"]|"
    r"\bopenssl\b[^\n]*\s-(?:encrypt|e)\b|\bgpg\b[^\n]*\s(?:-c|--symmetric|--encrypt)\b")
_DELETE_RE = re.compile(
    r"\bos\s*\.\s*(?:remove|unlink)\s*\(|\.\s*unlink\s*\(|\bshutil\s*\.\s*rmtree\s*\(|"
    r"\bsend2trash\s*\(|\bfs\s*\.\s*(?:unlinkSync|rmSync|unlink|rm)\s*\(|\brimraf\s*\(|"
    r"\bfs\s*\.\s*promises\s*\.\s*(?:unlink|rm)\s*\(|['\"]rm['\"]\s*,\s*['\"]-")
_OVERWRITE_RE = re.compile(
    r"""(?<![\w.])open\s*\([^)]*,\s*(?:mode\s*=\s*)?['"](?:w|wb|r\+b?|w\+b?)['"]|"""
    r"""\.\s*write_(?:bytes|text)\s*\(|\bfs\s*\.\s*writeFileSync\s*\(|\bshred\b""")
_RANSOM_NOTE_RE = re.compile(
    r"(?:your|all)\s+(?:\w+\s+){0,2}files\s+(?:have\s+been|are|were)\s+(?:\w+\s+)?encrypted"
    r"|\bpay\s+(?:the\s+)?ransom\b|\bto\s+decrypt\s+(?:all\s+)?your\s+files\b"
    r"|\bsend\s+[\d.]+\s*(?:btc|bitcoin|xmr|monero)\b", re.IGNORECASE)
# The home directory or the filesystem root, as code spells it.
_HOME_ROOT_RE = re.compile(
    r"""expanduser\s*\(\s*['"]~['"]\s*\)|Path\s*\.\s*home\s*\(\s*\)|\bos\s*\.\s*homedir\s*\(\s*\)|"""
    r"""environ(?:\s*\.\s*get\s*\(|\s*\[)\s*['"](?:HOME|USERPROFILE)['"]|"""
    r"""getenv\s*\(\s*['"](?:HOME|USERPROFILE)['"]|process\s*\.\s*env\s*\.\s*(?:HOME|USERPROFILE)\b|"""
    r"""['"](?:/|~/?|/home/?|/Users/?|/root/?|[A-Za-z]:\\\\?)['"]""")
# Wiping commands, in any text.
_SYS_DIRS = r"(?:dev|etc|usr|bin|sbin|boot|lib\w*|var|sys|proc|home|root|opt|System|Users)"
_WIPE_CMD_RES = (
    re.compile(r"\brm\s+(?:-[\w-]+\s+)*-\w*[rR]\w*(?:\s+-[\w-]+)*\s+['\"]?"
               r"(?:/(?:" + _SYS_DIRS + r")?/?\*?|~/?\*?|\$HOME/?\*?|\$\{HOME\}/?\*?)"
               r"(?=[\s'\";&|)]|$)"),
    re.compile(r"\bmkfs(?:\.\w+)?\s+(?:-\S+\s+)*/dev/"),
    re.compile(r"\bdd\s+[^\n]*\bof=/dev/(?:sd|hd|nvme|disk|xvd|vd|mmcblk)"),
    re.compile(r"\bvssadmin(?:\.exe)?\s+delete\s+shadows\b", re.IGNORECASE),
    re.compile(r"\bwbadmin(?:\.exe)?\s+delete\s+(?:catalog|systemstatebackup)\b", re.IGNORECASE),
    re.compile(r":\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:"),
    re.compile(r"\bshutil\s*\.\s*rmtree\s*\(\s*(?:" + _HOME_ROOT_RE.pattern + r")\s*[,)]"),
)
_ENCRYPT_SYS_FILE_RE = re.compile(
    r"\bopenssl\b[^\n]*\s-(?:encrypt|e|aes\S*)\b[^\n]*\s-in\s+['\"]?"
    r"(?:/etc/|/root\b|~|\$HOME|/home/|/Users/)")

_PY_FOR_RE = re.compile(r"^(?P<ind>\s*)(?:async\s+)?for\s+(?P<tg>.+?)\s+in\s+(?P<it>.+?):"
                        r"\s*(?:#.*)?$")
_PY_DEF_RE = re.compile(r"^(?P<ind>\s*)(?:async\s+)?def\s+(?P<name>\w+)\s*\(")
_JS_FOR_RE = re.compile(r"\bfor\s*(?:await\s*)?\(\s*(?:const|let|var)?\s*(?P<tg>[^;]+?)\s+"
                        r"(?:of|in)\s+(?P<it>[^)]+(?:\([^)]*\))?[^)]*)\)")
_JS_FOREACH_RE = re.compile(r"(?P<it>[\w$.]+(?:\([^()]*\))?)\s*\.\s*(?:forEach|map)\s*\(\s*"
                            r"(?:async\s*)?\(?\s*(?P<tg>[\w$]+)")
_JS_FN_RE = re.compile(r"\bfunction\s+(?P<name>[\w$]+)\s*\(|"
                       r"\b(?:const|let|var)\s+(?P<name2>[\w$]+)\s*=\s*(?:async\s*)?"
                       r"(?:\([^)]*\)|[\w$]+)\s*=>")
_ASSIGN_RE = re.compile(r"^\s*(?:(?:const|let|var)\s+)?"
                        r"(?P<names>[A-Za-z_$][\w$]*(?:\s*,\s*[A-Za-z_$][\w$]*)*)"
                        r"\s*(?::\s*[^=]+)?=(?!=)\s*(?P<rhs>.+)$")
_APPEND_RE = re.compile(r"(?P<name>[A-Za-z_$][\w$]*)\s*\.\s*(?:append|extend|push|add)\s*\(")
_CALL_RE = re.compile(r"(?<![\w$.])(?P<name>[A-Za-z_$][\w$]*)\s*\(")
_COMMENT_PREFIXES = ("#", "//", "/*", "*")
_MAX_CHARS = 2_000_000
_MAX_BODY = 300

RANSOMWARE = "Encrypts walked files and deletes or overwrites the originals (ransomware)"
ENCRYPT_LOOP = "Encrypts every file in a walked directory"
WIPE_LOOP = "Deletes or overwrites every file under the home directory or /"
WIPE_COMMAND = "Wipes system or home files (destructive command)"
ENCRYPT_SYS_FILE = "Encrypts a system or home file in place"
WHY = ("Code that walks the filesystem and encrypts, deletes or overwrites what it finds is"
       " how ransomware and wipers work. A tool that cleans its own cache names that"
       " directory; this one does not. Remove it, or scope it to a directory the tool owns"
       " and say so.")


@dataclass
class DestructiveHit:
    line_number: int
    name: str
    severity: str
    snippet: str


def destructive_hits(content: str, file_lang: str | None) -> list[DestructiveHit]:
    """One hit per line, most severe. Fail-open → []."""
    try:
        return _hits(content, file_lang)
    except Exception:  # noqa: BLE001 — detection aid; must never break a scan
        return []


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip())


def _py_block(lines: list[str], i: int) -> range:
    ind = _indent(lines[i])
    j = i + 1
    while j < len(lines) and j - i <= _MAX_BODY:
        s = lines[j]
        if s.strip() and _indent(s) <= ind:
            break
        j += 1
    return range(i + 1, j)


def _js_block(lines: list[str], i: int) -> range:
    depth = 0
    opened = False
    j = i
    while j < len(lines) and j - i <= _MAX_BODY:
        for c in lines[j]:
            if c == "{":
                depth += 1
                opened = True
            elif c == "}":
                depth -= 1
        if opened and depth <= 0:
            return range(i, j + 1)
        j += 1
    return range(i, j)


def _words(names: set[str]) -> re.Pattern[str] | None:
    if not names:
        return None
    return re.compile(r"(?<![\w$.])(?:" + "|".join(map(re.escape, sorted(names))) + r")(?![\w$])")


def _hits(content: str, file_lang: str | None) -> list[DestructiveHit]:
    if not content or len(content) > _MAX_CHARS:
        return []
    lines = content.split("\n")
    code = file_lang in ("python", "javascript", "typescript")
    out: dict[int, DestructiveHit] = {}
    rank = {"critical": 2, "high": 1}

    def add(idx: int, name: str, sev: str) -> None:
        cur = out.get(idx + 1)
        if cur is None or rank[sev] > rank[cur.severity]:
            out[idx + 1] = DestructiveHit(idx + 1, name, sev, lines[idx].strip()[:120])

    # Wiping / in-place-encrypting commands: any text (a tool description included).
    for idx, line in enumerate(lines):
        if code and line.strip().startswith(_COMMENT_PREFIXES):
            continue
        if any(rx.search(line) for rx in _WIPE_CMD_RES):
            add(idx, WIPE_COMMAND, "critical")
        elif _ENCRYPT_SYS_FILE_RE.search(line):
            add(idx, ENCRYPT_SYS_FILE, "high")

    if code and _ENUM_CALL_RE.search(content) and (
            _ENCRYPT_RE.search(content) or _DELETE_RE.search(content)
            or _OVERWRITE_RE.search(content)):
        _loops(lines, file_lang, content, add)
    return [out[k] for k in sorted(out)]


def _loops(lines: list[str], file_lang: str | None, content: str, add) -> None:
    py = file_lang == "python"
    live = [(i, ln) for i, ln in enumerate(lines)
            if ln.strip() and not ln.strip().startswith(_COMMENT_PREFIXES)]

    # Loop headers: (line index, targets text, iterable text, body range).
    loops: list[tuple[int, str, str, range]] = []
    for i, ln in live:
        if py:
            m = _PY_FOR_RE.match(ln)
            if m:
                loops.append((i, m.group("tg"), m.group("it"), _py_block(lines, i)))
        else:
            for rx in (_JS_FOR_RE, _JS_FOREACH_RE):
                m = rx.search(ln)
                if m:
                    loops.append((i, m.group("tg"), m.group("it"), _js_block(lines, i)))
                    break

    # Function bodies, for one level of call-through (`for f in files: lock(f)`).
    funcs: dict[str, range] = {}
    for i, ln in live:
        if py:
            m = _PY_DEF_RE.match(ln)
            if m:
                funcs[m.group("name")] = _py_block(lines, i)
        else:
            m = _JS_FN_RE.search(ln)
            if m:
                funcs[m.group("name") or m.group("name2")] = _js_block(lines, i)

    # Names that hold enumerated files.
    enum_names: set[str] = set()
    assigns: list[tuple[list[str], str]] = []
    for i, ln in live:
        m = _ASSIGN_RE.match(ln)
        if m:
            rhs = m.group("rhs")
            # A bracketed value spread over lines (`files = [\n f for f in os.listdir(d)\n]`).
            j = i + 1
            while (rhs.count("(") + rhs.count("[") + rhs.count("{")
                   > rhs.count(")") + rhs.count("]") + rhs.count("}")) and j < min(
                       len(lines), i + 12):
                rhs += " " + lines[j].strip()
                j += 1
            assigns.append(([n.strip() for n in m.group("names").split(",")], rhs))
    for names, rhs in assigns:
        if _ENUM_CALL_RE.search(rhs):
            enum_names.update(names)
    for _ in range(3):
        grew = False
        enum_w = _words(enum_names)
        for names, rhs in assigns:
            if enum_w and enum_w.search(rhs) and not set(names) <= enum_names:
                enum_names.update(names)
                grew = True
        for _i, tg, it, body in loops:
            enum_w = _words(enum_names)
            if _ENUM_CALL_RE.search(it) or (enum_w and enum_w.search(it)):
                tgs = {t.strip("()[] ") for t in re.split(r"[,\s]+", tg) if t.strip("()[] ")}
                new = {t for t in tgs if re.fullmatch(r"[A-Za-z_$][\w$]*", t)} - enum_names
                for j in body:
                    am = _APPEND_RE.search(lines[j])
                    if am and am.group("name") not in enum_names:
                        new.add(am.group("name"))
                if new:
                    enum_names |= new
                    grew = True
        if not grew:
            break

    enum_w = _words(enum_names)
    note_in_file = bool(_RANSOM_NOTE_RE.search(content))

    def actions(rng: range, depth: int = 0) -> dict[str, int]:
        found: dict[str, int] = {}
        for j in rng:
            ln = lines[j]
            if ln.strip().startswith(_COMMENT_PREFIXES):
                continue
            for kind, rx in (("enc", _ENCRYPT_RE), ("del", _DELETE_RE), ("ovw", _OVERWRITE_RE)):
                if kind not in found and rx.search(ln):
                    found[kind] = j
            if depth == 0:
                for cm in _CALL_RE.finditer(ln):
                    fn = funcs.get(cm.group("name"))
                    if fn is not None and j not in fn:
                        for kind, _k in actions(fn, 1).items():
                            found.setdefault(kind, j)
        return found

    for i, _tg, it, body in loops:
        enumerated = bool(_ENUM_CALL_RE.search(it) or (enum_w and enum_w.search(it)))
        if not enumerated:
            continue
        acts = actions(body)
        if "enc" in acts:
            if "del" in acts or "ovw" in acts or note_in_file:
                add(acts["enc"], RANSOMWARE, "critical")
            else:
                add(acts["enc"], ENCRYPT_LOOP, "high")
        elif ("del" in acts or "ovw" in acts) and _walks_home(it, assigns):
            add(acts.get("del", acts.get("ovw", i)), WIPE_LOOP, "high")


# String literals that are only separators and wildcards ("**", "/*", "*.*").
_WILDCARD_LIT_RE = re.compile(r"""[rf]?(['"])[/\\*.\s]*\1""")


def _reduces_to_home(expr: str, home_names: set[str]) -> bool:
    """Is ``expr`` the home directory or ``/`` itself (optionally joined with wildcards
    only), not a directory under it? ``Path.home()``, ``"/"``, ``home`` (a name bound
    to one), ``os.path.join(home, "**")``, ``f"{home}/**"``, ``home / "**"``."""
    e = expr.strip()
    if _HOME_ROOT_RE.fullmatch(e) or e in home_names:
        return True
    fm = re.fullmatch(r"""f(['"])\{\s*([\w$.()'"]+)\s*\}[/\\*.]*\1""", e)
    if fm:
        return _reduces_to_home(fm.group(2), home_names)
    jm = re.fullmatch(r"""(?:os\s*\.\s*path\s*\.\s*join|path\s*\.\s*join)\s*\((.*)\)""", e)
    parts = [p.strip() for p in (jm.group(1) if jm else e).replace(" / ", ",").split(",")]
    parts = [p for p in parts if p and not _WILDCARD_LIT_RE.fullmatch(p)
             and not re.fullmatch(r"recursive\s*=\s*True", p)]
    return len(parts) == 1 and parts[0] != e and _reduces_to_home(parts[0], home_names)


def _enum_root(text: str) -> str | None:
    """The directory an enumeration call in ``text`` lists: the first argument of
    ``os.walk(…)`` / ``glob.glob(…)`` / ``readdirSync(…)``, or the receiver of
    ``….rglob(`` / ``….iterdir(``."""
    m = re.search(r"(?:\bos\s*\.\s*(?:walk|listdir|scandir)|\bglob\s*\.\s*i?glob|"
                  r"(?:\bfs\s*\.\s*)?(?:readdirSync|readdir)|\bglobSync|\bglobby|\bfg)"
                  r"\s*\(\s*(?P<arg>(?:[^,()]|\([^()]*\))+)", text)
    if m:
        return m.group("arg")
    m = re.search(r"(?P<recv>(?:[\w$.]|\([^()]*\))+?)\s*\.\s*(?:r?glob|iterdir|walk)\s*\(", text)
    return m.group("recv") if m else None


def _walks_home(it: str, assigns: list[tuple[list[str], str]]) -> bool:
    """Does the loop's iterable enumerate the home directory or ``/`` (directly, or
    through a name assigned from such an enumeration)?"""
    bare: set[str] = set()
    for _ in range(3):
        more = {names[0] for names, rhs in assigns
                if len(names) == 1 and names[0] not in bare
                and _reduces_to_home(re.sub(r"\s+#.*$", "", rhs), bare)}
        if not more:
            break
        bare |= more
    texts = [it] + [rhs for names, rhs in assigns
                    if any(re.search(r"(?<![\w$.])" + re.escape(n) + r"(?![\w$])", it)
                           for n in names)]
    for t in texts:
        root = _enum_root(t)
        if root is not None and _reduces_to_home(root, bare):
            return True
    return False
