"""The post-quantum verification snippets we publish actually run (ADR 0009).

The Python and JavaScript blocks under "The post-quantum signature" in
web/src/rebrand/docs/verify-attestations.md, and the one-line commands on every report
page (VerifyPanel in web/src/rebrand/components/ScanEvidence.tsx), are run here against
tests/fixtures/pq_scan: a scan response and JWKS signed with test keys by the
production code (see regenerate.py there). Network calls are stubbed; nothing reaches
a server. Each check also runs on a tampered payload and must fail.

The JavaScript blocks need a Node with ML-DSA in node:crypto (24.7 or later) or
@noble/post-quantum in web/node_modules; they are skipped when neither is there. Set
PQ_SNIPPET_NODE to pick a node binary.
"""
from __future__ import annotations

import base64
import json
import os
import re
import shutil
import subprocess
import sys
import types
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature

ROOT = Path(__file__).resolve().parent.parent
DOC = ROOT / "web" / "src" / "rebrand" / "docs" / "verify-attestations.md"
PANEL = ROOT / "web" / "src" / "rebrand" / "components" / "ScanEvidence.tsx"
FIX = ROOT / "tests" / "fixtures" / "pq_scan"
NOBLE = ROOT / "web" / "node_modules" / "@noble" / "post-quantum"

SCAN_URL = "https://agentavow.com/api/v1/public/scan/owner/repo"
JWKS_URL = "https://agentgraph.co/.well-known/jwks.json"


def _scan() -> dict:
    return json.loads((FIX / "scan.json").read_text())


def _jwks() -> dict:
    return json.loads((FIX / "jwks.json").read_text())


def _tampered(scan: dict) -> dict:
    """The same response with one signed field changed (trust score 92 -> 99)."""
    h, p, s = scan["jws"].split(".")
    payload = json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
    payload["scan"]["trustScore"] = 99
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    p2 = base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
    return {**scan, "jws": f"{h}.{p2}.{s}"}


def _section() -> str:
    text = DOC.read_text()
    start = text.index("## The post-quantum signature (`jws_pq`)")
    end = text.index("\n## ", start + 1)
    return text[start:end]


def _blocks(lang: str) -> list[str]:
    return re.findall(rf"```{lang}\n(.*?)```", _section(), re.S)


def _cli(name: str) -> str:
    """The Python one-liner inside a ``const NAME = `python3 -c "..."` `` in the panel."""
    m = re.search(rf'const {name} = `python3 -c "(.*?)"`', PANEL.read_text(), re.S)
    assert m, f"{name} not found in ScanEvidence.tsx"
    return m.group(1)


# ── the doc's Python block ─────────────────────────────────────────────────────


def _run_doc_python(scan: dict, capsys) -> str:
    [code] = _blocks("python")
    responses = {SCAN_URL: scan, JWKS_URL: _jwks()}

    def get(url, *a, **kw):
        return types.SimpleNamespace(json=lambda: responses[url])

    fake = types.ModuleType("httpx")
    fake.get = get
    saved = sys.modules.get("httpx")
    sys.modules["httpx"] = fake
    try:
        exec(compile(code, str(DOC), "exec"), {"__name__": "__doc_snippet__"})
    finally:
        if saved is not None:
            sys.modules["httpx"] = saved
        else:
            sys.modules.pop("httpx", None)
    return capsys.readouterr().out


def test_doc_python_snippet_verifies_the_fixture(capsys):
    out = _run_doc_python(_scan(), capsys)
    assert "ML-DSA-87 signature verified: agentgraph-security-mldsa87-v1" in out


def test_doc_python_snippet_rejects_a_tampered_payload(capsys):
    with pytest.raises(InvalidSignature):
        _run_doc_python(_tampered(_scan()), capsys)


def test_doc_names_the_published_key_and_alg():
    section = _section()
    assert "agentgraph-security-mldsa87-v1" in section
    assert '{"alg":"ML-DSA-87","kid":"agentgraph-security-mldsa87-v1"}' in section
    # the fixture's header is the one the doc quotes
    h = _scan()["jws_pq"].split(".")[0]
    assert base64.urlsafe_b64decode(h + "=" * (-len(h) % 4)).decode() in section


def test_doc_thumbprint_matches_the_key_table():
    """The AKP thumbprint rule the doc states is the one src/signing.py implements."""
    from src.signing import jwk_thumbprint

    pq = next(k for k in _jwks()["keys"] if k["kty"] == "AKP")
    assert jwk_thumbprint(pq) == jwk_thumbprint({k: pq[k] for k in ("alg", "kty", "pub")})


# ── the report page's one-line commands ────────────────────────────────────────


def _run_cli(name: str, scan: dict, tmp_path: Path) -> subprocess.CompletedProcess:
    (tmp_path / "scan.jws").write_text(scan["jws"])
    (tmp_path / "scan.jws_pq").write_text(scan["jws_pq"])
    (tmp_path / "jwks.json").write_text(json.dumps(_jwks()))
    return subprocess.run([sys.executable, "-c", _cli(name)], cwd=tmp_path,
                          capture_output=True, text=True, timeout=60)


@pytest.mark.parametrize("name,expect", [
    ("VERIFY_PY", "verified github:example/repo 92"),
    ("VERIFY_PQ_PY", "ML-DSA-87 verified agentgraph-security-mldsa87-v1"),
])
def test_panel_commands_verify_the_fixture(tmp_path, name, expect):
    r = _run_cli(name, _scan(), tmp_path)
    assert r.returncode == 0, r.stderr
    assert expect in r.stdout


@pytest.mark.parametrize("name", ["VERIFY_PY", "VERIFY_PQ_PY"])
def test_panel_commands_reject_a_tampered_payload(tmp_path, name):
    r = _run_cli(name, _tampered(_scan()), tmp_path)
    assert r.returncode != 0
    assert "InvalidSignature" in r.stderr


# ── the doc's JavaScript blocks ────────────────────────────────────────────────


def _node_with_mldsa() -> str | None:
    for cand in (os.environ.get("PQ_SNIPPET_NODE"), shutil.which("node"), "/opt/homebrew/bin/node"):
        if not cand or not Path(cand).exists():
            continue
        probe = subprocess.run(
            [cand, "-e", "require('node:crypto').generateKeyPairSync('ml-dsa-87')"],
            capture_output=True, timeout=30)
        if probe.returncode == 0:
            return cand
    return None


def _run_node(node: str, program: str, scan: dict, script: Path) -> subprocess.CompletedProcess:
    """Run *program* as an ES module at *script*, with ``fetch`` answering from fixtures.

    Bare imports resolve from the script's own folder, so a program that imports
    @noble/post-quantum has to sit inside web/.
    """
    stub = (
        f"const R = {{ {json.dumps(SCAN_URL)}: {json.dumps(scan)}, "
        f"{json.dumps(JWKS_URL)}: {json.dumps(_jwks())} }};\n"
        "globalThis.fetch = async (u) => ({ json: async () => R[u] });\n"
    )
    lines = program.splitlines()
    imports = "".join(ln + "\n" for ln in lines if ln.startswith("import "))
    body = "".join(ln + "\n" for ln in lines if not ln.startswith("import "))
    script.write_text(imports + stub + body)
    try:
        return subprocess.run([node, str(script)], capture_output=True, text=True, timeout=60)
    finally:
        script.unlink(missing_ok=True)


def _noble_program() -> str:
    """The native block with its last call swapped for the @noble/post-quantum one."""
    native, noble = _blocks("js")
    head = native[: native.index("const ok = verify(")]
    head = head.replace("import { createPublicKey, verify } from 'node:crypto'\n", "")
    tail = native[native.index("if (!ok)"):]
    return head + noble + "\n" + tail  # _run_node hoists the imports


def test_doc_js_snippet_native(tmp_path):
    node = _node_with_mldsa()
    if node is None:
        pytest.skip("no node with ML-DSA in node:crypto (needs 24.7 or later)")
    native = _blocks("js")[0]
    r = _run_node(node, native, _scan(), tmp_path / "native.mjs")
    assert r.returncode == 0, r.stderr
    assert "ML-DSA-87 signature verified: agentgraph-security-mldsa87-v1" in r.stdout
    bad = _run_node(node, native, _tampered(_scan()), tmp_path / "native.mjs")
    assert bad.returncode != 0 and "did not verify" in bad.stderr


def test_doc_js_snippet_noble():
    node = shutil.which("node")
    if node is None or not NOBLE.exists():
        pytest.skip("needs node and @noble/post-quantum in web/node_modules (npm ci in web/)")
    program = _noble_program()
    script = ROOT / "web" / f".pq-snippet-test-{os.getpid()}.mjs"
    r = _run_node(node, program, _scan(), script)
    assert r.returncode == 0, r.stderr
    assert "ML-DSA-87 signature verified: agentgraph-security-mldsa87-v1" in r.stdout
    bad = _run_node(node, program, _tampered(_scan()), script)
    assert bad.returncode != 0 and "did not verify" in bad.stderr
