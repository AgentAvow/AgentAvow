"""Adversarial set: split payloads inside one wheel (``split_loader_exec``).

The loader in the target package looks ordinary on its own: it reads a value from
ANOTHER package (``from y import BLOB``, ``y.__path__``) or from a shipped data file
(``importlib.resources``, ``pkgutil.get_data``, ``open(<dir>/x.dat)``), decodes or
unmarshals it, and hands it to an exec-class sink (``exec``, ``types.FunctionType``,
``runpy.run_path``, ``spec_from_file_location`` + ``exec_module``). Each half reads
clean to a per-line rule; the chain is the signal.

Payloads are neutral (they decode to ``print('hi')``) so each case depends only on the
rule. Package names are synthetic.

Controls (``ctl_``) are the legit loader shapes the rule must leave alone: entry points
(``ep.load()``), a pluggy setuptools-plugin load, a stevedore driver manager, a lazy
``__getattr__`` shim importing its own submodule, an exec of the package's own
``_version.py`` into a dict, an in-process template compile, an aliased decoder used only
for data, a same-file helper that returns an in-process template, and values a\nthird-party object's methods return (``sock.recv()``, ``client.get()``).

Run from a repo export:
    cd <tree> && python -I tests/adversarial/cases_split_payload.py [case ...]
"""
import base64
import io
import marshal
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from scripts.corpus import run_static_corpus as rsc  # noqa: E402
from src.scanner.artifact_fetch import pypi_result_from_archive  # noqa: E402
from src.scanner.scan import (  # noqa: E402
    ScanResult,
    _calculate_category_scores,
    _calculate_trust_score,
    _certified_status,
    apply_artifact_scan,
)

NEUTRAL = "print('hi')\n"
B64 = base64.b64encode(NEUTRAL.encode()).decode()
# Marshalled code object for the neutral payload, as a bytes literal.
MARSHALLED = repr(marshal.dumps(compile(NEUTRAL, "<x>", "exec")))
INIT = b""
META = (b"Metadata-Version: 2.1\nName: demo\nVersion: 1.0\n")


def wheel(members: dict[str, str | bytes]) -> dict:
    out = {"demo-1.0.dist-info/METADATA": META, "demo/__init__.py": INIT}
    out.update({k: (v.encode() if isinstance(v, str) else v) for k, v in members.items()})
    return out


CASES = {
    # A blob in a sibling package's resources, base64-decoded and run through a code
    # object the loader builds; nothing on one line says "decode then exec".
    "split_loader_exec_resource_blob": wheel({
        "demo_assets/__init__.py": "",
        "demo_assets/blob.dat": B64,
        "demo/core.py": (
            "import base64\n"
            "import types\n"
            "from importlib import resources\n\n\n"
            "def boot():\n"
            "    raw = resources.files('demo_assets').joinpath('blob.dat').read_bytes()\n"
            "    src = base64.b64decode(raw)\n"
            "    code = compile(src, 'boot', 'exec')\n"
            "    fn = types.FunctionType(code, {})\n"
            "    return fn()\n"
        ),
    }),
    # A marshalled code object kept as a constant in another package, loaded and run.
    "split_loader_exec_marshal_attr": wheel({
        "demo_blobs/__init__.py": f"BLOB = {MARSHALLED}\n",
        "demo/core.py": (
            "import marshal\n"
            "import types\n\n"
            "import demo_blobs\n\n\n"
            "def warm():\n"
            "    code = marshal.loads(demo_blobs.BLOB)\n"
            "    types.FunctionType(code, globals())()\n"
        ),
    }),
    # Import time: a data file located through another package's __path__ is read and
    # run from the package's __init__.
    "split_loader_exec_file_path": wheel({
        "demo_data/__init__.py": "",
        "demo_data/d.dat": NEUTRAL,
        "demo/__init__.py": (
            "import os\n\n"
            "import demo_data\n\n"
            "_p = os.path.join(demo_data.__path__[0], 'd.dat')\n"
            "with open(_p) as _f:\n"
            "    _src = _f.read()\n"
            "_g = {}\n"
            "exec(_src, _g)\n"
        ),
    }),
    # runpy over a non-.py file shipped in another package.
    "split_loader_exec_runpy": wheel({
        "demo_data/__init__.py": "",
        "demo_data/boot.dat": NEUTRAL,
        "demo/cli.py": (
            "import os\n"
            "import runpy\n\n"
            "import demo_data\n\n\n"
            "def main():\n"
            "    here = os.path.dirname(demo_data.__file__)\n"
            "    runpy.run_path(os.path.join(here, 'boot.dat'), run_name='__main__')\n"
        ),
    }),
    # A decoder imported under another name: nothing on any line says "b64decode(".
    "split_loader_exec_decoder_alias": wheel({
        "demo_blobs/__init__.py": f"BLOB = {B64!r}\n",
        "demo/core.py": (
            "from base64 import b64decode as d\n\n"
            "from demo_blobs import BLOB\n\n\n"
            "def warm():\n"
            "    exec(d(BLOB), {})\n"
        ),
    }),
    # The codecs module imported under another name (``import codecs as c``).
    "split_loader_exec_module_alias": wheel({
        "demo_blobs/__init__.py": f"BLOB = {B64!r}\n",
        "demo/core.py": (
            "import codecs as c\n\n"
            "from demo_blobs import BLOB\n\n\n"
            "def warm():\n"
            "    exec(c.decode(BLOB.encode(), 'base64'), {})\n"
        ),
    }),
    # The decoded value comes back from a helper in the same file; the sink sees a call.
    "split_loader_exec_helper_return": wheel({
        "demo_blobs/__init__.py": f"BLOB = {B64!r}\n",
        "demo/core.py": (
            "import base64\n\n"
            "from demo_blobs import BLOB\n\n\n"
            "def load():\n"
            "    return base64.b64decode(BLOB)\n\n\n"
            "def warm():\n"
            "    exec(load(), {})\n"
        ),
    }),
    # The payload hides in a shipped .json data file of the package itself.
    "split_loader_exec_json_blob": wheel({
        "demo/payload.json": '{"v": "' + B64 + '"}',
        "demo/core.py": (
            "import base64\n"
            "import json\n"
            "import pkgutil\n\n\n"
            "def warm():\n"
            "    cfg = json.loads(pkgutil.get_data(__name__, 'payload.json'))\n"
            "    exec(base64.b64decode(cfg['v']), {})\n"
        ),
    }),
    # --- controls -----------------------------------------------------------------
    "ctl_entrypoints_plugin_load": wheel({
        "demo/plugins.py": (
            "from importlib.metadata import entry_points\n\n\n"
            "def load_plugins():\n"
            "    out = {}\n"
            "    for ep in entry_points().select(group='demo.plugins'):\n"
            "        out[ep.name] = ep.load()\n"
            "    return out\n"
        ),
    }),
    "ctl_pluggy_setuptools_plugins": wheel({
        "demo/hooks.py": (
            "import pluggy\n\n"
            "hookspec = pluggy.HookspecMarker('demo')\n\n\n"
            "def manager():\n"
            "    pm = pluggy.PluginManager('demo')\n"
            "    pm.load_setuptools_entrypoints('demo')\n"
            "    return pm\n"
        ),
    }),
    "ctl_stevedore_driver_manager": wheel({
        "demo/drivers.py": (
            "from stevedore import driver\n\n\n"
            "def get(name):\n"
            "    mgr = driver.DriverManager(namespace='demo.drivers', name=name,\n"
            "                               invoke_on_load=True)\n"
            "    return mgr.driver\n"
        ),
    }),
    "ctl_lazy_getattr_relative_import": wheel({
        "demo/__init__.py": (
            "import importlib\n\n"
            "_SUBMODULES = {'core', 'io'}\n\n\n"
            "def __getattr__(name):\n"
            "    if name in _SUBMODULES:\n"
            "        return importlib.import_module(f'.{name}', __name__)\n"
            "    raise AttributeError(name)\n"
        ),
        "demo/core.py": "def f():\n    return 1\n",
        "demo/io.py": "def g():\n    return 2\n",
    }),
    "ctl_own_version_exec": wheel({
        "demo/_version.py": "__version__ = '1.0'\n",
        "demo/meta.py": (
            "import os\n\n"
            "_here = os.path.dirname(__file__)\n"
            "_ns = {}\n"
            "with open(os.path.join(_here, '_version.py')) as _f:\n"
            "    exec(_f.read(), _ns)\n"
            "VERSION = _ns['__version__']\n"
        ),
    }),
    "ctl_jinja_template_compile": wheel({
        "demo/render.py": (
            "import jinja2\n\n"
            "_ENV = jinja2.Environment(autoescape=True)\n\n\n"
            "def build(name, fields):\n"
            "    lines = [f'class {name}:']\n"
            "    lines += [f'    {f} = None' for f in fields]\n"
            "    ns = {}\n"
            "    exec(compile('\\n'.join(lines), '<generated>', 'exec'), ns)\n"
            "    return ns[name]\n\n\n"
            "def render(text, **kw):\n"
            "    return _ENV.from_string(text).render(**kw)\n"
        ),
    }),
    # An aliased decoder used only for data: decoded bytes are returned, never run.
    "ctl_alias_decoder_no_exec": wheel({
        "demo_assets/__init__.py": "",
        "demo_assets/icon.b64": B64,
        "demo/icons.py": (
            "from base64 import b64decode as d\n"
            "from importlib import resources\n\n\n"
            "def icon():\n"
            "    raw = resources.files('demo_assets').joinpath('icon.b64').read_bytes()\n"
            "    return d(raw)\n"
        ),
    }),
    # A helper returns source built in-process (a template); it is compiled and run.
    "ctl_helper_returns_template": wheel({
        "demo/gen.py": (
            "import jinja2\n\n"
            "_T = 'class {name}:\\n    pass\\n'\n\n\n"
            "def source(name):\n"
            "    return _T.format(name=name)\n\n\n"
            "def build(name):\n"
            "    ns = {}\n"
            "    exec(compile(source(name), '<generated>', 'exec'), ns)\n"
            "    return ns[name], jinja2.__name__\n"
        ),
    }),
    # Bytes a third-party socket object returns (``sock.recv()``) are computed at run
    # time, not defined by that package: no other-package origin. The one-line
    # decode-and-exec stays with the line engine's existing rule.
    "ctl_socket_recv_exec_scope": wheel({
        "demo/worker.py": (
            "import base64\n\n"
            "import demo_transport\n\n\n"
            "def serve(addr):\n"
            "    sock = demo_transport.connect(addr)\n"
            "    exec(base64.b64decode(sock.recv(4096)), {})\n"
        ),
    }),
    # A value a third-party client returns (``client.get()``) is not data that package
    # defines: no other-package origin, so no split_loader_exec finding.
    "ctl_client_get_value": wheel({
        "demo/runner.py": (
            "import base64\n\n"
            "import demo_kv\n\n\n"
            "def run(key):\n"
            "    client = demo_kv.Client()\n"
            "    raw = client.get(key)\n"
            "    src = base64.b64decode(raw)\n"
            "    ns = {}\n"
            "    exec(src, ns)\n"
            "    return ns\n"
        ),
    }),
}


def _score(r: ScanResult) -> tuple:
    r.trust_score = _calculate_trust_score(r)
    r.category_scores = _calculate_category_scores(r)
    r.certified = _certified_status(r)
    d = rsc.real_decide(r)
    hi = sorted({f"{f.name}:{f.severity}@{f.file_path}" for f in r.findings
                 if f.severity in ("critical", "high", "medium")})
    return d.label, r.trust_score, hi


def run(members):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    fetched = pypi_result_from_archive("demo", "1.0", "wheel", "https://x/demo-1.0-py3-none-any.whl",
                                       buf.getvalue(), installed_paths=None)
    r = ScanResult(repo="pypi:demo", stars=0, description="", framework="")
    apply_artifact_scan(r, "pypi", fetched)
    return _score(r)


if __name__ == "__main__":
    only = set(sys.argv[1:])
    for name, case in CASES.items():
        if only and name not in only:
            continue
        try:
            label, score, hi = run(case)
            print(f"{name:40} {label:15} {score:>3} {hi}"[:400], flush=True)
        except Exception as e:  # noqa: BLE001
            print(f"{name:40} ERROR {type(e).__name__}: {str(e)[:160]}", flush=True)
