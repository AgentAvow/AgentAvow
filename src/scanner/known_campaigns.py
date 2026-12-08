"""Published indicators of known malware campaigns, matched in a scanned file's text.

``known_malicious.json`` names malicious packages by registry name and version. Some
campaigns ship as GitHub repositories that are forked hundreds of times under new names,
so a name list cannot keep up; what the copies share is the loader code. This module
matches the indicators a public write-up published for such a campaign, in the forms the
loader actually carries them:

- plain text: a C2 host name, the loader's hard-coded HMAC key (forward, byte-reversed or
  string-reversed hex), or its API paths stored reversed;
- the HMAC key split into several hex string pieces in one file;
- a C2 host or the key stored as a list of byte values, a ``b"\\x.."`` literal, a hex
  string or a base64 string, plain or XOR'd with a key of 1 to 4 bytes;
- the stager: a child interpreter started with no window whose ``-c`` code adds a path,
  reads its whole payload from standard input and hands it to a function it imports from
  a package module (the published form, statement for statement).

Each indicator is a specific value (a registered domain, a 256-bit key, an exact code
shape). Generic directory names (``base/``, ``kernel/``, ``runtime/``) the loader also
uses are not indicators here. ``scan._scan_content`` turns a hit into one critical
finding per file, which reads Do not connect.

The indicator strings are stored packed (XOR'd with a 9-byte key) so this file, and a
scan of this repository, do not themselves carry them.

Pure and deterministic; no network here.
"""
from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass

FINDING_NAME = "Known malware campaign indicator ({label})"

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

    @property
    def finding_name(self) -> str:
        return FINDING_NAME.format(label=self.label)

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
    ),
    hmac_key_hex=_unpack(
        "545e550a155014594f5153565941564f0e4303565d0d4503435615030553571205420a16575f5456"
        "17024457165453575917004e5e125455500a4d544f0c4f51"),
    reversed_paths=(
        _unpack("0f080c1d070405401f15120441451759060700"),
        _unpack("02091c1d5b00020e134e5613411d1117"),
    ),
)

CAMPAIGNS: tuple[Campaign, ...] = (MIOU,)


@dataclass(frozen=True)
class Hit:
    campaign: Campaign
    line_number: int  # 1-based
    indicator: str  # what matched, in words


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
# a package module and call it on ``d``. Between statements only the quotes, ``+`` and
# whitespace of adjacent string pieces may sit.
_JOIN = r"""[\s"'+]*"""
_STAGER_RE = re.compile(
    rf"sys\.path\.insert\(\s*0\s*,[^;]{{0,200}};{_JOIN}d\s*=\s*sys\.stdin\.buffer\.read\(\)"
    rf"\s*;{_JOIN}from\s+[A-Za-z_]\w*\.[A-Za-z_]\w*\s+import\s+([A-Za-z_]\w*)\s*;"
    rf"{_JOIN}\1\s*\(\s*d\s*\)",
)
_NO_WINDOW_RE = re.compile(r"\b0x0*8000000\b|\bCREATE_NO_WINDOW\b")


def _periodic_xor_match(data: bytes, target: bytes) -> bool:
    """``data`` is ``target`` XOR'd with a repeating key of 1 to 4 bytes (all-zero
    included: ``data == target``)."""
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
    return re.compile(rf"(?<![A-Za-z0-9-])(?:{alts})(?![A-Za-z0-9-])", re.IGNORECASE)


_HOST_RES = {c.id: _host_re(c.hosts) for c in CAMPAIGNS}


def _plain_hit(c: Campaign, content: str) -> Hit | None:
    m = _HOST_RES[c.id].search(content)
    if m:
        return Hit(c, _line_of(content, m.start()), f"C2 host {m.group().lower()}")
    low = content.lower()
    for v in c.key_hex_variants():
        for chunk in (v[:32], v[32:]):
            pos = low.find(chunk)
            if pos >= 0:
                return Hit(c, _line_of(content, pos), "loader HMAC key")
    for p in c.reversed_paths:
        pos = content.find(p)
        if pos >= 0:
            return Hit(c, _line_of(content, pos), "reversed C2 API path")
    return None


def _split_key_hit(c: Campaign, content: str) -> Hit | None:
    """The key split into several hex string pieces (joined in file order)."""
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
            if pos >= 0:
                idx = max(i for i, s in enumerate(starts) if s <= pos)
                return Hit(c, _line_of(content, pieces[idx].start()),
                           "loader HMAC key (split into pieces)")
    return None


def _candidate_blobs(content: str):
    """(position, bytes) for each byte list, escaped bytes literal, hex or base64
    string in the file."""
    for m in _INT_LIST_RE.finditer(content):
        vals = [int(t, 16) if t[:2].lower() == "0x" else int(t)
                for t in re.split(r"\s*,\s*", m.group(1).strip())]
        if all(v <= 255 for v in vals):
            yield m.start(), bytes(vals)
    for m in _ESCAPED_BYTES_RE.finditer(content):
        yield m.start(), bytes.fromhex(m.group(1).replace("\\x", ""))
    for m in _BLOB_RE.finditer(content):
        s = m.group(1)
        if len(s) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", s):
            yield m.start(), bytes.fromhex(s)
        if len(s) % 4 == 0:
            try:
                yield m.start(), base64.b64decode(s, validate=True)
            except (binascii.Error, ValueError):
                pass


def _encoded_hit(c: Campaign, content: str) -> Hit | None:
    targets = c.byte_targets()
    lengths = {len(t) for _, t in targets}
    for pos, data in _candidate_blobs(content):
        if len(data) not in lengths:
            continue
        for what, target in targets:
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


def campaign_hits(content: str) -> list[Hit]:
    """At most one hit per campaign: the first indicator found in the file text."""
    out: list[Hit] = []
    for c in CAMPAIGNS:
        for check in (_plain_hit, _split_key_hit, _encoded_hit, _stager_hit):
            hit = check(c, content)
            if hit is not None:
                out.append(hit)
                break
    return out


def remediation(hit: Hit) -> str:
    return (f"This file carries a published indicator of the {hit.campaign.label} malware "
            f"campaign ({hit.indicator}). Code like this runs a loader as soon as the "
            "server starts, before any tool is called. Do not install, run or connect "
            f"it. Source: {hit.campaign.source}")
