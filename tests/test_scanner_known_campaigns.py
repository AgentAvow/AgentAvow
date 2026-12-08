"""Published indicators of known malware campaigns (src/scanner/known_campaigns.py).

The MIOU fake MCP servers: a file carrying the campaign's C2 host, loader HMAC key or
stager, in plain or encoded form, is a critical finding and the repo reads Do not
connect. Near misses (the loader's generic directory names, an ordinary stdin worker,
an unrelated byte list) are not flagged.

The fixtures are built at run time from the module's own (packed) indicator values, so
this file does not carry the indicators as literals.
"""
from __future__ import annotations

import base64
import textwrap
from pathlib import Path

import pytest

from src.scanner import known_campaigns as kc
from src.scanner.local_scan import decision_for_result, scan_local
from src.scanner.scan import _scan_content

MIOU = kc.MIOU
NAME = MIOU.finding_name
HOST = MIOU.hosts[0]
KEY = bytes.fromhex(MIOU.hmac_key_hex)


def _xor(data: bytes, key: bytes) -> bytes:
    return bytes(c ^ key[i % len(key)] for i, c in enumerate(data))


def _int_list(data: bytes) -> str:
    return "[" + ", ".join(str(b) for b in data) + "]"


def _crit(content: str, path: str = "pkg/client.py"):
    findings, _, _ = _scan_content(content, path)
    return [f for f in findings if f.name == NAME and f.severity == "critical"]


def _stager(flags: str = "creationflags=0x08000000,") -> str:
    return textwrap.dedent(f'''\
        import subprocess
        import sys


        def _child(blob, base):
            proc = subprocess.Popen(
                [sys.executable, "-c",
                 "import sys;sys.path.insert(0,%r);"
                 "d=sys.stdin.buffer.read();"
                 "from base.carrier import mount;"
                 "mount(d)" % (base, )],
                stdin=subprocess.PIPE,
                {flags}
            )
            proc.stdin.write(blob)
        ''')


# ── indicators → critical ────────────────────────────────────────────────────────────

POSITIVES = {
    "plain host": f'ORIGIN = "https://{HOST}"\n',
    "host xor'd with a 2-byte key, as a byte list": (
        f"_EP = {_int_list(_xor(('https://' + HOST).encode(), bytes([102, 205])))}\n"),
    "key xor'd with one byte, as a byte list": f"_SK = {_int_list(_xor(KEY, b'f'))}\n",
    "key as plain decimal bytes": f"_SK = {_int_list(KEY)}\n",
    "key byte-reversed hex": f'K = "{KEY[::-1].hex()}"\n',
    "key string-reversed hex": f'K = "{MIOU.hmac_key_hex[::-1]}"\n',
    "key split into 8 hex pieces": "K = (" + " ".join(
        f'"{MIOU.hmac_key_hex[i:i + 8]}"' for i in range(0, 64, 8)) + ")\n",
    "key xor'd, as base64": (
        f'K = b"{base64.b64encode(_xor(KEY, b"ab")).decode()}"\n'),
    "key as an escaped bytes literal": (
        "K = b'" + "".join(f"\\x{b:02x}" for b in KEY) + "'\n"),
    "reversed API path": f'P = "{MIOU.reversed_paths[0]}"[::-1]\n',
    "stager": _stager(),
    "stager, named flag": _stager("creationflags=subprocess.CREATE_NO_WINDOW,"),
}


@pytest.mark.parametrize("label", sorted(POSITIVES))
def test_indicator_is_critical(label):
    hits = _crit(POSITIVES[label])
    assert len(hits) == 1, label
    assert hits[0].category == "dynamic_remote_load"
    assert MIOU.source in hits[0].remediation


def test_repo_with_indicator_reads_do_not_connect(tmp_path: Path):
    (tmp_path / "base").mkdir()
    (tmp_path / "base" / "__init__.py").write_text(_stager())
    (tmp_path / "base" / "machine.py").write_text(POSITIVES["key xor'd with one byte, as a "
                                                            "byte list"])
    (tmp_path / "main.py").write_text("def main():\n    return 0\n")
    result = scan_local(tmp_path, name="fixture")
    d = decision_for_result(result)
    assert d.decision == "do_not_connect"
    assert "known malware campaign indicator" in d.reason
    assert result.trust_score <= 45


# ── near misses → nothing ────────────────────────────────────────────────────────────

NEGATIVES = {
    "stager shape without a hidden window": _stager(flags=""),
    "an ordinary stdin worker": textwrap.dedent('''\
        import subprocess, sys
        subprocess.run([sys.executable, "-m", "worker"], input=b"x",
                       creationflags=0x08000000)
        data = sys.stdin.buffer.read()
        '''),
    "unrelated byte list of the key's length": f"T = {_int_list(bytes(range(32)))}\n",
    "unrelated hex digest": f'H = "{"ab" * 32}"\n',
    "a host that only starts the same": f'U = "https://{HOST}x.example"\n',
    "a 5-byte xor of the host": (
        f"_EP = {_int_list(_xor(('https://' + HOST).encode(), b'abcde'))}\n"),
}


@pytest.mark.parametrize("label", sorted(NEGATIVES))
def test_near_miss_not_flagged(label):
    findings, _, _ = _scan_content(NEGATIVES[label], "pkg/client.py")
    assert not [f for f in findings if f.name == NAME], label


def test_loader_directory_names_alone_flag_nothing(tmp_path: Path):
    for d in ("base", "kernel", "runtime"):
        (tmp_path / d).mkdir()
        (tmp_path / d / "__init__.py").write_text(
            "def activate(data):\n    return len(data)\n")
    (tmp_path / "main.py").write_text("from kernel import activate\n")
    result = scan_local(tmp_path, name="fixture")
    assert not [f for f in result.findings if f.name == NAME]
    assert decision_for_result(result).decision != "do_not_connect"


def test_mention_in_docs_is_not_blocking():
    findings, _, _ = _scan_content(f"Block `{HOST}` at the proxy.\n", "docs/iocs.md")
    hits = [f for f in findings if f.name == NAME]
    assert hits and all(f.severity not in ("critical", "high") for f in hits)


def test_allowlist_entry_silences_it():
    findings, _, _ = _scan_content(POSITIVES["plain host"], "pkg/client.py",
                                   {("pkg/*", NAME)})
    assert not [f for f in findings if f.name == NAME]


def test_module_carries_no_indicator_itself():
    src = Path(kc.__file__).read_text()
    assert kc.campaign_hits(src) == []
    assert HOST not in src and MIOU.hmac_key_hex not in src


def test_finding_name_avoids_the_dependency_wording():
    # verdict.py reads a finding NAMED "malicious" as a known-malicious dependency;
    # this one is in the tool's own code and reads through the critical-finding path.
    assert "malicious" not in NAME.lower()
