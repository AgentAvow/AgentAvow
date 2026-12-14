"""Published indicators of known malware campaigns, matched in a scanned file's text.

``known_malicious.json`` names malicious packages by registry name and version. Some
campaigns ship as GitHub repositories that are forked hundreds of times under new names,
so a name list cannot keep up; what the copies share is the loader code. This module
matches the indicators a public write-up published for such a campaign, in the forms the
loader carries them:

- in code: a C2 URL (a C2 host with a scheme, path or port) in a string, the loader's
  hard-coded HMAC key (forward, byte-reversed or string-reversed hex) or its reversed
  API paths;
- the HMAC key split into several hex string pieces in one file;
- a C2 host or the key stored as a list of byte values, a ``b"\\x.."`` literal, a hex
  string or a base64 string, plain or XOR'd with a short repeating key;
- the stager: a child interpreter started with no window whose ``-c`` code adds a path,
  reads its whole payload from standard input and hands it to a function it imports from
  a package module.

Each indicator is a specific value (a registered domain, a 256-bit key, a code shape).
Generic directory names (``base/``, ``kernel/``, ``runtime/``) the loader also uses are
not indicators here. ``scan._scan_content`` turns a hit into one critical finding per
file, which reads Do not connect.

Security tools that name these values in blocklists, IOC or rule files and agent
instructions are not flagged as the campaign; such a mention is reported as a medium
finding that does not decide the answer.

The indicator strings are stored packed (XOR'd with a 9-byte key) so this file, and a
scan of this repository, do not themselves carry them.

Pure and deterministic; no network here.
"""
from __future__ import annotations

import base64
import binascii
import bisect
import re
from dataclasses import dataclass, replace

FINDING_NAME = "Known malware campaign indicator ({label})"
MENTION_NAME = "Mention of a known malware campaign indicator ({label})"

_PACK_KEY = b"agentavow"


def _unpack(hexed: str) -> str:
    raw = bytes.fromhex(hexed)
    return bytes(c ^ _PACK_KEY[i % len(_PACK_KEY)] for i, c in enumerate(raw)).decode()


@dataclass(frozen=True)
class Campaign:
    id: str
    label: str
    source: str
    hosts: tuple[str, ...]
    hmac_key_hex: str
    reversed_paths: tuple[str, ...]
    # Values the payload the loader drops uses on the machine (a COM CLSID it hijacks, its
    # mutex, its DLL's file name): specific strings, matched case-insensitively.
    payload_markers: tuple[str, ...] = ()

    @property
    def finding_name(self) -> str:
        return FINDING_NAME.format(label=self.label)

    @property
    def mention_name(self) -> str:
        return MENTION_NAME.format(label=self.label)

    def key_hex_variants(self) -> tuple[str, ...]:
        """The key as forward hex, byte-reversed hex and string-reversed hex."""
        k = self.hmac_key_hex.lower()
        return (k, bytes.fromhex(k)[::-1].hex(), k[::-1])

    def byte_targets(self) -> tuple[tuple[str, bytes], ...]:
        """(description, bytes) a byte list / blob in the file is compared against."""
        key = bytes.fromhex(self.hmac_key_hex)
        out: list[tuple[str, bytes]] = [
            ("encoded loader HMAC key", key), ("encoded loader HMAC key", key[::-1])]
        for h in self.hosts:
            for form in (h, "https://" + h):
                b = form.encode()
                out.append((f"encoded C2 host {h}", b))
                out.append((f"encoded C2 host {h}", b[::-1]))
        return tuple(out)


# The MIOU campaign: fake MCP servers (and crypto tools) on GitHub whose ``main()`` is
# wrapped by a decorator that starts the loader in a thread when the server launches.
MIOU = Campaign(
    id="miou",
    label="MIOU fake MCP servers",
    source="https://www.stepsecurity.io/blog/miou-malicious-mcp-servers-after-disclosure",
    hosts=(
        _unpack("00170c4012001f030713081d175a12060e1404"),
        _unpack("00170c401a001f030713081d175a12060e1404"),
        _unpack("12170002180c171d1c0413150215021341140d1207"),
        _unpack("120f040800061709034f040907170a"),
        _unpack("57554b58444f445d414f56545d"),  # the exfil address (second write-up)
    ),
    hmac_key_hex=_unpack(
        "545e550a155014594f5153565941564f0e4303565d0d4503435615030553571205420a16575f5456"
        "17024457165453575917004e5e125455500a4d544f0c4f51"),
    reversed_paths=(
        _unpack("0f080c1d070405401f15120441451759060700"),
        _unpack("02091c1d5b00020e134e5613411d1117"),
    ),
    payload_markers=(
        _unpack("2026245c4c59342e5a5826512d5955432d474c5e502a434c4f5b33545551564258322d42"),
        _unpack("5921532b4620475b5a225e215f5955140b134c255d2d324c4f5d31515320583652335631"),
        _unpack("0c14000a13040006121649010218"),
    ),
)

CAMPAIGNS: tuple[Campaign, ...] = (MIOU,)


@dataclass(frozen=True)
class Hit:
    campaign: Campaign
    line_number: int  # 1-based
    indicator: str  # what matched, in words
    # True for the loader's own forms (critical); False for a value written as text
    # (a blocklist, an IOC file, a comment, an agent instruction): a medium mention.
    strong: bool = True


# Files whose text is data, rules, config or prose, not code that runs.
_TEXT_EXTS = frozenset({
    ".json", ".jsonl", ".yml", ".yaml", ".txt", ".csv", ".tsv", ".toml", ".ini", ".cfg",
    ".conf", ".xml", ".rules", ".rule", ".yar", ".yara", ".md", ".mdx", ".mdc",
    ".markdown", ".rst", ".adoc",
})
_TEXT_NAMES = frozenset({".cursorrules", ".windsurfrules"})
# Comment syntax by file type: ``#`` comments, ``//`` and ``/*`` comments, or both
# (any other file).
_HASH_COMMENT_EXTS = frozenset({
    ".py", ".pyw", ".sh", ".bash", ".zsh", ".rb", ".pl", ".ps1", ".psm1", ".r", ".nim",
})
_SLASH_COMMENT_EXTS = frozenset({
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".java", ".go", ".rs",
    ".c", ".h", ".cc", ".cpp", ".hpp", ".cs", ".swift", ".kt", ".kts", ".scala", ".dart",
})

# A list / tuple of byte values (decimal or 0x..), 15 or more of them.
_BYTE = r"(?:0[xX][0-9a-fA-F]{1,2}|\d{1,3})"
_INT_LIST_RE = re.compile(rf"[\[(]\s*({_BYTE}(?:\s*,\s*{_BYTE}){{14,}})\s*,?\s*[\])]")
# A bytes literal made of \xHH escapes, 15 bytes or more.
_ESCAPED_BYTES_RE = re.compile(r"""b['"]((?:\\x[0-9a-fA-F]{2}){15,})['"]""")
# A quoted run of base64 or hex characters, 16 or more.
_BLOB_RE = re.compile(r"""['"`]([A-Za-z0-9+/]{16,}={0,2})['"`]""")
# A quoted hex-only string of 4 or more characters (a piece of a split key).
_HEX_PIECE_RE = re.compile(r"""['"`]([0-9a-fA-F]{4,})['"`]""")
# The stager as ``-c`` code: insert a path, read stdin into ``d``, import a function from
# a package module and call it on ``d``, or call it and then call what it returns on
# ``d`` (``f()(d)``, a factory), in one string or adjacent string pieces.
_JOIN = r"""[\s"'+]*"""
_STAGER_RE = re.compile(
    rf"sys\.path\.insert\(\s*0\s*,[^;]{{0,200}};{_JOIN}d\s*=\s*sys\.stdin\.buffer\.read\(\)"
    rf"\s*;{_JOIN}from\s+[A-Za-z_]\w*\.[A-Za-z_]\w*\s+import\s+([A-Za-z_]\w*)\s*;"
    rf"{_JOIN}\1\s*(?:\(\s*\)\s*)?\(\s*d\s*\)",
)
_NO_WINDOW_RE = re.compile(r"\b0x0*8000000\b|\bCREATE_NO_WINDOW\b")


def _periodic_xor_match(data: bytes, target: bytes) -> bool:
    """``data`` is ``target`` XOR'd with a short repeating key (all-zero included:
    ``data == target``)."""
    if len(data) != len(target):
        return False
    for period in (1, 2, 3, 4):
        if all(len({data[i] ^ target[i] for i in range(r, len(data), period)}) == 1
               for r in range(period)):
            return True
    return False


def _line_of(content: str, pos: int) -> int:
    return content.count("\n", 0, pos) + 1


def _host_re(hosts: tuple[str, ...]) -> re.Pattern[str]:
    alts = "|".join(re.escape(h) for h in hosts)
    return re.compile(
        rf"(?P<scheme>https?://)?(?<![A-Za-z0-9-])(?P<host>{alts})(?![A-Za-z0-9-])"
        r"""(?P<rest>/[^\s'"`]+|:\d+)?""",
        re.IGNORECASE)


_HOST_RES = {c.id: _host_re(c.hosts) for c in CAMPAIGNS}


def _is_text_file(file_path: str) -> bool:
    name = file_path.replace("\\", "/").rsplit("/", 1)[-1].lower()
    dot = name.rfind(".")
    return name in _TEXT_NAMES or (dot > 0 and name[dot:] in _TEXT_EXTS)


def _line_layout(line: str, hash_comments: bool, slash_comments: bool,
                 ) -> tuple[list[tuple[int, int]], int]:
    """(string literal spans, comment start) of one line, read left to right once: a
    comment marker counts only outside a string literal."""
    spans: list[tuple[int, int]] = []
    i, n = 0, len(line)
    while i < n:
        ch = line[i]
        if ch in "'\"`":
            j = i + 1
            while j < n and line[j] != ch:
                j += 2 if line[j] == "\\" else 1
            spans.append((i + 1, min(j, n)))
            i = j + 1
            continue
        if hash_comments and ch == "#" and (i == 0 or line[i - 1] in " \t;"):
            return spans, i
        if slash_comments and line.startswith(("//", "/*"), i):
            return spans, i
        if line.startswith("<!--", i):
            return spans, i
        i += 1
    return spans, n


class _CodeStrings:
    """Answers "is this offset inside a string literal outside a comment?" for one
    file. Each line is laid out once, so many matches on one long line stay linear."""

    def __init__(self, content: str, file_path: str) -> None:
        self.content = content
        ext = file_path.lower().rsplit("/", 1)[-1]
        ext = ext[ext.rfind("."):] if "." in ext else ""
        self.hash = ext not in _SLASH_COMMENT_EXTS
        self.slash = ext not in _HASH_COMMENT_EXTS
        self.breaks: list[int] | None = None
        self.layouts: dict[int, tuple[list[tuple[int, int]], list[int], int]] = {}

    def __call__(self, pos: int) -> bool:
        if self.breaks is None:
            self.breaks = [i for i, ch in enumerate(self.content) if ch == "\n"]
        k = bisect.bisect_left(self.breaks, pos)
        start = self.breaks[k - 1] + 1 if k else 0
        lay = self.layouts.get(start)
        if lay is None:
            stop = self.breaks[k] if k < len(self.breaks) else len(self.content)
            spans, comment = _line_layout(self.content[start:stop], self.hash, self.slash)
            lay = self.layouts[start] = (spans, [a for a, _ in spans], comment)
        spans, starts, comment = lay
        off = pos - start
        if off >= comment:
            return False
        idx = bisect.bisect_right(starts, off) - 1
        return idx >= 0 and spans[idx][0] <= off < spans[idx][1]


def _plain_hit(c: Campaign, content: str, file_path: str) -> Hit | None:
    """The first plain-text indicator in the loader's own form (a C2 URL, the key or a
    reversed path in a code string), else the first one written as text (a mention)."""
    code_file = not _is_text_file(file_path)
    in_string = _CodeStrings(content, file_path)
    found: list[tuple[int, str, bool]] = []

    def scan(matches) -> None:
        """Every match is checked; the first strong one ends the search."""
        first_weak = None
        for pos, name, url in matches:
            if code_file and url and in_string(pos):
                found.append((pos, name, True))
                return
            if first_weak is None:
                first_weak = (pos, name, False)
        if first_weak is not None:
            found.append(first_weak)

    scan((m.start(), f"C2 host {m.group('host').lower()}",
           bool(m.group("scheme") or m.group("rest")))
          for m in _HOST_RES[c.id].finditer(content))
    low = content.lower()
    for v in c.key_hex_variants():
        for chunk in (v[:32], v[32:]):
            scan((m.start(), "loader HMAC key", True)
                  for m in re.finditer(re.escape(chunk), low))
    for p in c.reversed_paths:
        scan((m.start(), "reversed C2 API path", True)
              for m in re.finditer(re.escape(p), content))
    for marker in c.payload_markers:
        scan((m.start(), "payload marker", True)
              for m in re.finditer(re.escape(marker.lower()), low))
    if not found:
        return None
    pos, what, is_strong = min([f for f in found if f[2]] or found)
    return Hit(c, _line_of(content, pos), what, strong=is_strong)


def _split_key_hit(c: Campaign, content: str, file_path: str) -> Hit | None:
    """The key split across several hex string pieces (joined in file order). A key
    inside one piece is ``_plain_hit``'s."""
    pieces = list(_HEX_PIECE_RE.finditer(content))
    if len(pieces) < 2:
        return None
    joined = "".join(m.group(1).lower() for m in pieces)
    starts: list[int] = []
    acc = 0
    for m in pieces:
        starts.append(acc)
        acc += len(m.group(1))
    for v in c.key_hex_variants():
        for chunk in (v[:32], v[32:]):
            pos = joined.find(chunk)
            if pos < 0:
                continue
            first = max(i for i, s in enumerate(starts) if s <= pos)
            last = max(i for i, s in enumerate(starts) if s < pos + len(chunk))
            if first == last:
                continue
            start = pieces[first].start()
            return Hit(c, _line_of(content, start), "loader HMAC key (split into pieces)",
                       strong=(not _is_text_file(file_path)
                               and _CodeStrings(content, file_path)(start + 1)))
    return None


def _candidate_blobs(content: str, lengths: set[int]):
    """(position, bytes, is_hex) for each byte list, escaped bytes literal, hex or
    base64 string in the file whose decoded length is one of ``lengths`` (checked
    before anything is decoded)."""
    for m in _INT_LIST_RE.finditer(content):
        body = m.group(1)
        if body.count(",") + 1 not in lengths:
            continue
        vals = [int(t, 16) if t[:2].lower() == "0x" else int(t)
                for t in re.split(r"\s*,\s*", body.strip())]
        if all(v <= 255 for v in vals):
            yield m.start(), bytes(vals), False
    for m in _ESCAPED_BYTES_RE.finditer(content):
        if len(m.group(1)) // 4 in lengths:
            yield m.start(), bytes.fromhex(m.group(1).replace("\\x", "")), False
    for m in _BLOB_RE.finditer(content):
        s = m.group(1)
        if (len(s) % 2 == 0 and len(s) // 2 in lengths
                and re.fullmatch(r"[0-9a-fA-F]+", s)):
            yield m.start(), bytes.fromhex(s), True
        pad = len(s) - len(s.rstrip("="))
        if len(s) % 4 == 0 and len(s) // 4 * 3 - pad in lengths:
            try:
                yield m.start(), base64.b64decode(s, validate=True), False
            except (binascii.Error, ValueError):
                pass


def _encoded_hit(c: Campaign, content: str) -> Hit | None:
    targets = c.byte_targets()
    lengths = {len(t) for _, t in targets}
    for pos, data, is_hex in _candidate_blobs(content, lengths):
        for what, target in targets:
            # A plain hex string of the key is the plain key (``_plain_hit``).
            if is_hex and data == target:
                continue
            if _periodic_xor_match(data, target):
                return Hit(c, _line_of(content, pos), what)
    return None


def _stager_hit(c: Campaign, content: str) -> Hit | None:
    if "stdin" not in content or not _NO_WINDOW_RE.search(content):
        return None
    m = _STAGER_RE.search(content)
    if m is None:
        return None
    return Hit(c, _line_of(content, m.start()),
               "hidden stager that runs a payload read from stdin")


def campaign_hits(content: str, file_path: str = "") -> list[Hit]:
    """At most one hit per campaign: the first indicator in the loader's own form, else
    the first one written as text (``Hit.strong`` False)."""
    out: list[Hit] = []
    for c in CAMPAIGNS:
        hits = [_plain_hit(c, content, file_path), _split_key_hit(c, content, file_path)]
        if not any(h is not None and h.strong for h in hits):
            # The encoded forms and the stager quoted in a data or doc file are text.
            code_file = not _is_text_file(file_path)
            for h in (_encoded_hit(c, content), _stager_hit(c, content)):
                if h is not None:
                    hits.append(h if code_file else replace(h, strong=False))
        found = [h for h in hits if h is not None]
        if found:
            out.append(next((h for h in found if h.strong), found[0]))
    return out


def remediation(hit: Hit) -> str:
    if not hit.strong:
        return (f"This file names a published indicator of the {hit.campaign.label} "
                f"malware campaign ({hit.indicator}) as text (a blocklist, rule, note or "
                "instruction), not as code that contacts it. Check that nothing in the "
                f"tool connects to it. Source: {hit.campaign.source}")
    return (f"This file carries a published indicator of the {hit.campaign.label} malware "
            f"campaign ({hit.indicator}). Code like this runs a loader as soon as the "
            "server starts, before any tool is called. Do not install, run or connect "
            f"it. Source: {hit.campaign.source}")
