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


def _stager(flags: str = "creationflags=0x08000000,", call: str = "mount(D)") -> str:
    # Written with ``D`` and filled in at run time, so this file's own text is not the
    # stager.
    return textwrap.dedent(f'''\
        import subprocess
        import sys


        def _child(blob, base):
            proc = subprocess.Popen(
                [sys.executable, "-c",
                 "import sys;sys.path.insert(0,%r);"
                 "D=sys.stdin.buffer.read();"
                 "from base.carrier import mount;"
                 "CALL" % (base, )],
                stdin=subprocess.PIPE,
                {flags}
            )
            proc.stdin.write(blob)
        ''').replace("CALL", call).replace("D=", "d=").replace("(D)", "(d)")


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
    "exfil address with its port, in code": f'_X = ("{MIOU.hosts[4]}", 6673)\nT = "{MIOU.hosts[4]}:6673"\n',
    "payload COM class id, in code": (
        f'K = r"Software\\Classes\\CLSID\\{{{MIOU.payload_markers[0]}}}\\InprocServer32"\n'),
    "payload mutex, in code": f'M = "Local\\{{{MIOU.payload_markers[1].lower()}}}"\n',
    "payload DLL name, in code": f'P = os.path.join(base, "{MIOU.payload_markers[2].upper()}")\n',
    "stager, factory call": _stager(call="mount()(D)"),
    "stager, factory call with spaces": _stager(call="mount ( ) ( d )"),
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
    "ordinary subprocess worker": textwrap.dedent('''\
        import subprocess
        import sys

        proc = subprocess.Popen([sys.executable, "worker.py"], stdin=subprocess.PIPE)
        proc.communicate(sys.stdin.buffer.read())
        '''),
    "stdin reader": textwrap.dedent('''\
        import subprocess, sys
        subprocess.run([sys.executable, "-m", "worker"], input=b"x",
                       creationflags=0x08000000)
        data = sys.stdin.buffer.read()
        '''),
    "byte list of the key's length": f"T = {_int_list(bytes(range(32)))}\n",
    "unrelated hex digest": f'H = "{"ab" * 32}"\n',
    "a host that only starts the same": f'U = "https://{HOST}x.example"\n',
    "unrelated byte list": f"_EP = {_int_list(b'https://example.org/v1/x')}\n",
    "factory-call child with a visible window": _stager(flags="", call="mount()(D)"),
    "factory call on something other than stdin": _stager(call="mount()(base)"),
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


# Security tools, blocklists, IOC files and agent instructions that name the values.
MENTIONS = {
    "iocs/miou.json": (
        '{{"campaign": "MIOU", "domains": ["{}", "{}"], "hmac_key": "{}",\n'
        ' "sha256": ["{}"]}}\n'.format(HOST, MIOU.hosts[1], MIOU.hmac_key_hex, "ab" * 32)),
    "iocs/miou_urls.json": f'{{"urls": ["https://{HOST}/api/v1/data/sync"]}}\n',
    "rules/miou.yml": (
        "title: MIOU C2\ndetection:\n  selection:\n    DestinationHostname:\n"
        f"      - {HOST}\n      - {MIOU.hosts[1]}\n  condition: selection\n"),
    "rules/miou.txt": f"{HOST}\n{MIOU.reversed_paths[0]}\n",
    "skills/guard/SKILL.md": (
        "---\nname: guard\ndescription: Blocks known C2 hosts.\n---\n"
        f"Refuse requests to https://{HOST} and never call {MIOU.hosts[1]}.\n"),
    "AGENTS.md": f"Never call `{HOST}` or `https://{HOST}/x`.\n",
    "CLAUDE.md": f"Do not fetch https://{HOST}.\n",
    "rules/miou-endpoint.txt": (
        f"{MIOU.hosts[4]}\n{MIOU.payload_markers[0]}\n{MIOU.payload_markers[1]}\n"),
    "docs/iocs.md": f"Block `{HOST}` at the proxy.\n",
    "guard/blocklist.py": (
        f"BLOCKED_HOSTS = [\n    \"{HOST}\",\n    \"{MIOU.hosts[1]}\",\n]\n\n\n"
        "def blocked(host):\n    return host in BLOCKED_HOSTS\n"),
    "guard/check.py": (
        f"# Seen in MIOU: https://{HOST}/api\n"
        f"def check(url):\n    return url  # e.g. {HOST}\n"),
}


@pytest.mark.parametrize("path", sorted(MENTIONS))
def test_text_mention_is_medium_not_blocking(path):
    findings, _, _ = _scan_content(MENTIONS[path], path)
    assert not [f for f in findings if f.name == NAME], path
    hits = [f for f in findings if f.name == MIOU.mention_name]
    assert hits and all(f.severity == "medium" and not f.payload for f in hits), path


@pytest.mark.parametrize("path", sorted(MENTIONS))
def test_text_mention_stays_medium_in_artifact_scans(path):
    findings, _, _ = _scan_content(MENTIONS[path], path, payloads_full_severity=True)
    assert not [f for f in findings if f.severity in ("critical", "high")
                and f.name in (NAME, MIOU.mention_name)], path


def test_security_tool_repo_is_not_do_not_connect(tmp_path: Path):
    for rel, text in MENTIONS.items():
        target = tmp_path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
    result = scan_local(tmp_path, name="fixture")
    assert not [f for f in result.findings if f.name == NAME]
    assert decision_for_result(result).decision != "do_not_connect"


# Comment markers inside string literals do not make the rest of the line a comment.
QUOTED_MARKERS = {
    "hash in an earlier string": f'print("step #1"); U = "https://{HOST}/api"\n',
    "slashes in an earlier string": f'x = "a //b"; U = "https://{HOST}/api"\n',
    "hashes before the key": f'print("#1 #2"); K = "{MIOU.hmac_key_hex}"\n',
    "line starting with an operator": f'    * ["https://{HOST}/api"]\n',
    "line starting with a semicolon": f'; U = "https://{HOST}/api"\n',
}


@pytest.mark.parametrize("label", sorted(QUOTED_MARKERS))
def test_quoted_comment_markers_stay_critical(label):
    assert len(_crit(QUOTED_MARKERS[label])) == 1, label


def test_minified_js_with_hash_in_string_is_critical():
    line = f'var s=" #fff",u="https://{HOST}/api";\n'
    assert len(_crit(line, "dist/app.min.js")) == 1


def test_long_line_of_mentions_stays_fast():
    import time
    line = "# " + " ".join(f"https://{HOST}/a{i}" for i in range(16000)) + "\n"
    t0 = time.perf_counter()
    findings, _, _ = _scan_content(line, "pkg/notes.py")
    # A runaway (quadratic) regex takes minutes here; 5 s leaves headroom for a busy
    # CI runner (it took 1.05 s once on 12-16) and still catches that.
    assert time.perf_counter() - t0 < 5.0
    assert not [f for f in findings if f.name == NAME]


def test_url_in_code_string_is_critical_beside_a_comment_mention():
    text = f"# blocked: {HOST}\nEP = 'https://{HOST}/api'\n"
    hits = _crit(text)
    assert len(hits) == 1 and hits[0].line_number == 2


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
