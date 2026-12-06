"""Unit tests for ``src.scanner.split_payload`` (``split_loader_exec``)."""
from src.scanner.split_payload import detect_split_loader_exec, scan_files

SHIPPED = {"demo", "demo_data"}


def _sev(src: str, path: str = "demo/core.py") -> list[str]:
    return [h["severity"] for h in detect_split_loader_exec(src, path, SHIPPED)]


def test_function_scope_chain_is_high():
    src = ("import base64\nimport demo_data\n\n"
           "def go():\n    exec(base64.b64decode(demo_data.BLOB))\n")
    assert _sev(src) == ["high"]


def test_module_level_chain_is_critical():
    src = "import base64\nimport demo_data\nexec(base64.b64decode(demo_data.BLOB))\n"
    assert _sev(src) == ["critical"]


def test_install_signal_in_file_escalates():
    src = ("import base64\nimport getpass\nimport socket\nimport demo_data\n\n"
           "def go():\n    socket.create_connection(('h', 1)).send(getpass.getuser().encode())\n"
           "    exec(base64.b64decode(demo_data.BLOB))\n")
    assert _sev(src) == ["critical"]


def test_pth_import_line_is_critical():
    src = "import base64, demo_data; exec(base64.b64decode(demo_data.BLOB))\n"
    assert _sev(src, "demo.pth") == ["critical"]


def test_origin_without_qualifier_is_not_flagged():
    # another package's string run with no decoder / data file / loads: not this rule
    assert _sev("import demo_data\n\ndef go():\n    exec(demo_data.SRC, {})\n") == []


def test_decoder_without_origin_is_not_flagged():
    assert _sev("import base64\n\ndef go(x):\n    exec(base64.b64decode(x))\n") == []


def test_dynamic_import_getattr_without_decoder_is_not_flagged():
    src = ("import importlib\n\ndef go(name, fn):\n"
           "    return getattr(importlib.import_module(name), fn)()\n")
    assert _sev(src) == []


def test_resource_data_file_exec_module():
    src = ("import importlib.util\nfrom importlib import resources\n\n"
           "def go():\n    p = resources.files('demo_data').joinpath('x.bin')\n"
           "    spec = importlib.util.spec_from_file_location('x', str(p))\n"
           "    m = importlib.util.module_from_spec(spec)\n"
           "    spec.loader.exec_module(m)\n")
    assert _sev(src) == ["high"]


def test_test_file_importing_package_under_test_is_own():
    src = ("import base64\nimport demo\n\n"
           "def test_x():\n    exec(base64.b64decode(demo.FIXTURE), {})\n")
    assert _sev(src, "tests/test_x.py") == []


def test_unparseable_file_uses_line_fallback():
    src = "def (:\nexec(base64.b64decode(resources.files('y').read_bytes()))\n"
    assert _sev(src) == ["high"]


def test_scan_files_maps_to_findings():
    files = {"demo/__init__.py": "", "demo_data/__init__.py": "",
             "demo/core.py": "import base64\nimport demo_data\n\ndef go():\n"
                             "    exec(base64.b64decode(demo_data.BLOB))\n"}
    out = scan_files(files)
    assert [(f.category, f.severity, f.line_number) for f in out] == [
        ("unsafe_exec", "high", 5)]


# -- fail-open per file (#544 review): one unusual file never stops the artifact scan --

_ATTACK = ("import base64\nimport demo_data\n\ndef go():\n"
           "    exec(base64.b64decode(demo_data.BLOB))\n")
# Nested calls past the taint depth bound (the tokenizer stops parens near 200).
_DEEP = "y = " + "f(" * 150 + "x" + ")" * 150 + "\n"


def _files(**extra: str) -> dict[str, str]:
    return {"demo/__init__.py": "", "demo_data/__init__.py": "",
            "demo/core.py": _ATTACK, **extra}


def test_deeply_nested_file_records_gap_and_sibling_still_flagged():
    gaps: dict = {}
    out = scan_files(_files(**{"demo/deep.py": _DEEP}), gaps=gaps)
    assert [(f.file_path, f.severity) for f in out] == [("demo/core.py", "high")]
    assert gaps == {"scan_errors": 1}


def test_long_left_deep_chain_keeps_taint_without_recursion():
    # 5,000 terms parse fine and would pass Python's recursion limit if followed
    # recursively; the chain is walked in a loop, so the taint still reaches the sink.
    src = ("import base64\nimport demo_data\n\ndef go():\n"
           "    s = demo_data.BLOB" + " + x" * 5000 + "\n"
           "    t = s" + ".a" * 3000 + "\n"
           "    exec(base64.b64decode(s))\n")
    gaps: dict = {}
    assert [h["severity"] for h in
            detect_split_loader_exec(src, "demo/core.py", SHIPPED, gaps=gaps)] == ["high"]
    assert gaps == {}


def test_deeply_nested_call_marks_gap_not_exception():
    src = ("import base64\nimport demo_data\n\ndef go():\n"
           "    s = " + "f(" * 150 + "demo_data.BLOB" + ")" * 150 + "\n"
           "    exec(base64.b64decode(s))\n")
    gaps: dict = {}
    detect_split_loader_exec(src, "demo/core.py", SHIPPED, gaps=gaps)
    assert gaps == {"scan_errors": 1}


def test_moderately_long_chain_keeps_taint():
    src = ("import base64\nimport demo_data\n\ndef go():\n"
           "    s = demo_data.BLOB" + " + x" * 50 + "\n"
           "    exec(base64.b64decode(s))\n")
    gaps: dict = {}
    assert [h["severity"] for h in
            detect_split_loader_exec(src, "demo/core.py", SHIPPED, gaps=gaps)] == ["high"]
    assert gaps == {}


def test_file_that_raises_records_gap_and_sibling_still_flagged(monkeypatch):
    import src.scanner.split_payload as sp

    real = sp.detect_split_loader_exec

    def boom(source, file_path, shipped=None, gaps=None):
        if file_path == "demo/odd.py":
            raise ValueError("unexpected shape")
        return real(source, file_path, shipped, gaps=gaps)

    monkeypatch.setattr(sp, "detect_split_loader_exec", boom)
    gaps: dict = {}
    out = sp.scan_files(_files(**{"demo/odd.py": "x = 1\n"}), gaps=gaps)
    assert [(f.file_path, f.severity) for f in out] == [("demo/core.py", "high")]
    assert gaps == {"scan_errors": 1}


def test_recursion_error_in_one_file_records_gap(monkeypatch):
    import src.scanner.split_payload as sp

    real = sp.detect_split_loader_exec

    def deep(source, file_path, shipped=None, gaps=None):
        if file_path == "demo/odd.py":
            raise RecursionError("maximum recursion depth exceeded")
        return real(source, file_path, shipped, gaps=gaps)

    monkeypatch.setattr(sp, "detect_split_loader_exec", deep)
    gaps: dict = {"scan_errors": 2}
    out = sp.scan_files(_files(**{"demo/odd.py": "x = 1\n"}), gaps=gaps)
    assert [f.file_path for f in out] == ["demo/core.py"]
    assert gaps == {"scan_errors": 3}


def test_artifact_scan_folds_split_loader_gap():
    from src.scanner.artifact_fetch import ArtifactFetchResult, _make_file
    from src.scanner.scan import ScanResult, apply_artifact_scan

    fetched = ArtifactFetchResult(ecosystem="pypi", name="demo", version="1",
                                  kind="sdist", ok=True)
    for p, body in _files(**{"demo/deep.py": _DEEP}).items():
        fetched.files[p] = _make_file(p, body.encode())
    result = ScanResult(repo="pypi:demo", stars=0, description="", framework="")
    apply_artifact_scan(result, "pypi", fetched)
    assert int(result.coverage_gaps.get("scan_errors") or 0) >= 1
    assert any(f.file_path == "demo/core.py" and f.name for f in result.findings
               if f.category == "unsafe_exec")


def test_artifact_scan_answers_for_long_string_concat_wheel():
    # One ~2,500-term `+` chain in a wheel: the scan returns an answer (no
    # RecursionError out of apply_artifact_scan) and the exec is still graded.
    import io
    import zipfile

    from scripts.corpus import run_static_corpus as rsc
    from src.scanner.artifact_fetch import pypi_result_from_archive
    from src.scanner.scan import (
        ScanResult,
        _calculate_category_scores,
        _calculate_trust_score,
        _certified_status,
        apply_artifact_scan,
    )

    core = ("import base64\n\ndef go():\n    s = "
            + " + ".join(f"'a{i}'" for i in range(2500))
            + "\n    exec(base64.b64decode(s))\n")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("demo/__init__.py", "")
        zf.writestr("demo/core.py", core)
    fetched = pypi_result_from_archive("demo", "1.0", "wheel",
                                       "https://x/demo-1.0-py3-none-any.whl",
                                       buf.getvalue(), installed_paths=None)
    result = ScanResult(repo="pypi:demo", stars=0, description="", framework="")
    apply_artifact_scan(result, "pypi", fetched)
    result.trust_score = _calculate_trust_score(result)
    result.category_scores = _calculate_category_scores(result)
    result.certified = _certified_status(result)
    assert rsc.real_decide(result).label == "review"


def test_aliased_decoder_is_followed():
    src = ("from base64 import b64decode as d\nfrom demo_blobs import BLOB\n\n"
           "def f():\n    exec(d(BLOB))\n")
    assert _sev(src) == ["high"]


def test_aliased_module_decoders_are_followed():
    for head, call in (("import codecs as c", "c.decode(BLOB, 'base64')"),
                       ("from codecs import decode", "decode(BLOB, 'hex')"),
                       ("import marshal as m", "m.loads(BLOB)"),
                       ("from zlib import decompress as z", "z(BLOB)")):
        src = f"{head}\nfrom demo_blobs import BLOB\n\ndef f():\n    exec({call})\n"
        assert _sev(src) == ["high"], head


def test_aliased_decoder_without_sink_is_not_flagged():
    src = ("from base64 import b64decode as d\nfrom demo_blobs import BLOB\n\n"
           "def f():\n    return d(BLOB)\n")
    assert _sev(src) == []


def test_helper_return_value_is_followed():
    src = ("import base64\nfrom demo_blobs import BLOB\n\n"
           "def load():\n    return base64.b64decode(BLOB)\n\n"
           "def warm():\n    exec(load())\n")
    assert _sev(src) == ["high"]


def test_helper_return_at_import_time_is_critical():
    src = ("import base64\nfrom demo_blobs import BLOB\n\n"
           "def load():\n    return base64.b64decode(BLOB)\n\nexec(load())\n")
    assert _sev(src) == ["critical"]


def test_helper_summary_is_one_level():
    # inner() is tainted; outer() only calls it, and summaries never consult each other.
    src = ("import base64\nfrom demo_blobs import BLOB\n\n"
           "def inner():\n    return base64.b64decode(BLOB)\n\n"
           "def outer():\n    return inner()\n\n"
           "def warm():\n    exec(outer())\n")
    assert _sev(src) == []


def test_helper_returning_template_is_not_flagged():
    src = ("T = 'x = 1'\n\ndef source():\n    return T.format()\n\n"
           "def build():\n    exec(compile(source(), '<g>', 'exec'), {})\n")
    assert _sev(src) == []


def test_json_data_file_is_a_blob():
    src = ("import base64, pkgutil\n\ndef f():\n"
           "    raw = pkgutil.get_data(__name__, 'cfg.json')\n"
           "    exec(base64.b64decode(raw))\n")
    assert _sev(src) == ["high"]


# -- other-package origin: defined data and files only (#544 review, 12-06) ----------

def test_method_return_on_third_party_object_is_not_an_origin():
    # sock.recv() / client.get() / resp.content: computed at run time, not defined data
    for src in (
        "import base64\nimport demo_net\n\ndef go(a):\n    s = demo_net.connect(a)\n"
        "    exec(base64.b64decode(s.recv(4096)), {})\n",
        "import base64\nimport demo_kv\n\ndef go(k):\n    c = demo_kv.Client()\n"
        "    raw = c.get(k)\n    exec(base64.b64decode(raw), {})\n",
        "import base64\nimport demo_http\n\ndef go(u):\n    r = demo_http.get(u)\n"
        "    exec(base64.b64decode(r.content), {})\n",
    ):
        assert _sev(src, "demo/net.py") == [], src


def test_defined_data_still_an_origin():
    for src in (
        "import base64\nimport demo_data\n\ndef go():\n"
        "    exec(base64.b64decode(getattr(demo_data, 'BLOB')), {})\n",
        "import base64\nfrom demo_data import BLOB\n\ndef go():\n"
        "    exec(base64.b64decode(BLOB.encode()), {})\n",
    ):
        assert _sev(src) == ["high"], src


def test_getattr_with_a_variable_name_is_not_an_origin():
    src = ("import base64\nimport demo_data\n\ndef go(n):\n"
           "    exec(base64.b64decode(getattr(demo_data, n)), {})\n")
    assert _sev(src) == []


def test_other_package_files_still_an_origin():
    for src in (
        "import base64, os\nimport demo_data\n\ndef go():\n"
        "    p = os.path.join(os.path.dirname(demo_data.__file__), 'x.dat')\n"
        "    with open(p, 'rb') as f:\n        exec(base64.b64decode(f.read()), {})\n",
        "import base64, pathlib\nimport demo_data\n\ndef go():\n"
        "    p = pathlib.Path(demo_data.__path__[0]).joinpath('x.bin')\n"
        "    exec(base64.b64decode(p.read_bytes()), {})\n",
    ):
        assert _sev(src) == ["high"], src
