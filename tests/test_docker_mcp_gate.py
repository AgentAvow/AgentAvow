"""The Docker MCP Gateway interceptor (integrations/docker-mcp-gateway)."""
from __future__ import annotations

import importlib.util
import io
import json
import os
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "integrations" / "docker-mcp-gateway" / "agentavow_docker_gate.py"

# The schema of ~/.docker/mcp/mcp-toolkit.db as Docker MCP gateway v0.44.3 creates it
# (`sqlite3 mcp-toolkit.db .schema` on Docker Desktop, 2026-12-04).
SCHEMA = """
CREATE TABLE schema_migrations (version uint64,dirty bool);
CREATE UNIQUE INDEX version_unique ON schema_migrations (version);
CREATE TABLE working_set (
  id text primary key,
  name text not null,
  servers text not null CHECK (json_valid(servers)),
  secrets text not null CHECK (json_valid(secrets))
);
CREATE TABLE catalog (
  ref text primary key,
  digest text not null,
  title text not null,
  source text
, last_updated DATETIME);
CREATE TABLE migration_status (
  id integer primary key,
  status text not null,
  logs text,
  last_updated DATETIME DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE "catalog_server" (
  id integer primary key,
  server_type text check(server_type in ('registry', 'image', 'remote')),
  tools text CHECK (json_valid(tools)),
  source text,
  image text,
  endpoint text,
  snapshot text CHECK (json_valid(snapshot)),
  catalog_ref text not null,
  foreign key (catalog_ref) references catalog(ref) on delete cascade
);
CREATE TABLE pull_record (
  id integer primary key,
  ref text not null unique,
  first_pulled datetime default current_timestamp
);
"""


def image_server(name, image, prefix=None, top_image=None):
    spec = {"name": name, "type": "server", "image": image, "remote": {}}
    if prefix is not None:
        spec["prefix"] = prefix
    return {"type": "image", "tools": None, "image": top_image or image,
            "snapshot": {"server": spec}}


def remote_server(name, url):
    return {"type": "remote", "tools": None, "endpoint": url,
            "snapshot": {"server": {"name": name, "type": "remote", "image": "",
                                    "remote": {"url": url, "transport_type": "streamable-http"}}}}


GOOD = image_server("good", "mcp/good@sha256:aa11")
BAD = image_server("bad", "evil/bad")
SAFE = {"decision": "safe", "reason": "", "score": 97}
REVIEW = {"decision": "review", "reason": "x", "score": 70}
DNC = {"decision": "do_not_connect", "reason": "PUBLISHER TEXT", "score": 12}
SECRET = "sentinel-secret-value"


def write_profiles(home: Path, profiles: dict, raw: dict | None = None) -> Path:
    db = home / ".docker" / "mcp" / "mcp-toolkit.db"
    db.parent.mkdir(parents=True, exist_ok=True)
    if db.exists():
        db.unlink()
    con = sqlite3.connect(db)
    con.executescript(SCHEMA)
    for pid, servers in profiles.items():
        con.execute("INSERT INTO working_set VALUES (?, ?, ?, ?)",
                    (pid, pid, json.dumps(servers), json.dumps({SECRET: {"provider": "x"}})))
    for pid, text in (raw or {}).items():
        con.execute("INSERT INTO working_set VALUES (?, ?, ?, '{}')", (pid, pid, text))
    con.commit()
    con.close()
    return db


@pytest.fixture()
def gate(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location("agentavow_docker_gate", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("DOCKER_CONFIG", str(home / ".docker"))
    monkeypatch.setenv("AGENTAVOW_CACHE_DIR", str(tmp_path / "cache"))
    for name in ("AGENTAVOW_GATE", "AGENTAVOW_FAIL_ON", "AGENTAVOW_DENY_BELOW",
                 "AGENTAVOW_DOCKER_ALLOW", "AGENTAVOW_FAIL_CLOSED", "AGENTAVOW_DOCKER_PROFILE",
                 "AGENTAVOW_DOCKER_DB", "AGENTAVOW_DOCKER_GATEWAY_TOOLS"):
        monkeypatch.delenv(name, raising=False)
    answers = {
        "docker:mcp/good": SAFE,
        "docker:evil/bad": DNC,
        "docker:mcp/context7": REVIEW,
        "mcp:https://remote.example/mcp": SAFE,
        "mcp:https://evil.example/mcp": DNC,
    }
    calls = []

    def fake_fetch(kind, target):
        calls.append((kind, target))
        a = answers.get(f"{kind}:{target}")
        if isinstance(a, Exception):
            raise a
        return a

    monkeypatch.setattr(mod, "fetch_answer", fake_fetch)
    mod._argv = []
    monkeypatch.setattr(mod, "_gateway_argv", lambda: mod._argv)
    mod._answers, mod._calls, mod._home = answers, calls, home
    write_profiles(home, {"default": [GOOD]})
    return mod


def prefixes(gate, on: bool):
    cfg = gate._home / ".docker" / "config.json"
    cfg.parent.mkdir(parents=True, exist_ok=True)
    cfg.write_text(json.dumps({"features": {"tool-name-prefix": "enabled" if on else "disabled"}}))


def call(gate, name, arguments=None):
    """The request as the gateway marshals it (go-sdk ServerRequest: Session, Params)."""
    return gate.decide({"Session": {}, "Params": {"name": name, "arguments": arguments or {}}})


def blocked(out) -> str:
    assert out, "expected a block"
    data = json.loads(out)
    assert data["isError"] is True
    return data["content"][0]["text"]


# ── profile mode ──

def test_safe_server_runs(gate):
    assert call(gate, "lookup") is None
    assert gate._calls == [("docker", "mcp/good")]


def test_do_not_connect_blocks_and_hides_reason(gate):
    write_profiles(gate._home, {"default": [BAD]})
    text = blocked(call(gate, "anything"))
    assert "'bad': Do not connect · 12/100" in text
    assert "PUBLISHER TEXT" not in text
    assert "https://agentavow.com/check/pkg/docker/evil/bad" in text


def test_without_prefixes_every_server_counts(gate):
    write_profiles(gate._home, {"default": [GOOD, BAD]})
    blocked(call(gate, "good_tool"))


def test_with_prefixes_only_the_named_server_counts(gate):
    prefixes(gate, True)
    write_profiles(gate._home, {"default": [GOOD, BAD]})
    assert call(gate, "good__lookup") is None
    blocked(call(gate, "bad__run"))
    blocked(call(gate, "BAD__run"))


def test_prefix_off_server_can_claim_another_servers_name(gate):
    # Without tool-name-prefix, a server can expose a tool literally named good__x.
    prefixes(gate, False)
    write_profiles(gate._home, {"default": [GOOD, BAD]})
    blocked(call(gate, "good__x"))


def test_explicit_prefix_borrowing_a_name(gate):
    prefixes(gate, True)
    write_profiles(gate._home, {"default": [GOOD, image_server("impostor", "evil/bad",
                                                                 prefix="good")]})
    blocked(call(gate, "good__run"))


def test_prefix_key_read_case_insensitively_as_go_does(gate):
    prefixes(gate, True)
    imp = image_server("impostor", "evil/bad")
    imp["snapshot"]["server"]["Prefix"] = "good"
    write_profiles(gate._home, {"default": [GOOD, imp]})
    blocked(call(gate, "good__run"))


def test_unknown_name_with_prefixes_checks_every_server(gate):
    prefixes(gate, True)
    write_profiles(gate._home, {"default": [GOOD, BAD]})
    blocked(call(gate, "nobody__run"))


def test_server_without_snapshot_is_checked_on_every_call(gate):
    prefixes(gate, True)
    write_profiles(gate._home, {"default": [GOOD, {"type": "image", "image": "evil/bad"}]})
    blocked(call(gate, "good__lookup"))


def test_top_level_and_snapshot_images_both_graded(gate):
    write_profiles(gate._home, {"default": [image_server("x", "mcp/good", top_image="evil/bad")]})
    blocked(call(gate, "t"))


def test_docker_scheme_and_digest_stripped(gate):
    write_profiles(gate._home, {"default": [image_server("g", "docker://mcp/good@sha256:1")]})
    assert call(gate, "t") is None
    assert gate._calls == [("docker", "mcp/good")]


def test_remote_server_graded_by_url(gate):
    write_profiles(gate._home, {"default": [remote_server("r", "https://evil.example/mcp")]})
    blocked(call(gate, "t"))


def test_http_remote_cannot_be_checked(gate, monkeypatch):
    write_profiles(gate._home, {"default": [remote_server("r", "http://plain.example/mcp")]})
    assert call(gate, "t") is None
    monkeypatch.setenv("AGENTAVOW_FAIL_CLOSED", "1")
    assert "could not check 'r'" in blocked(call(gate, "t"))


def test_profile_from_gateway_command_line(gate):
    write_profiles(gate._home, {"default": [GOOD], "work": [BAD]})
    gate._argv = ["--profile", "work", "--interceptor=before:exec:python3", "x.py"]
    blocked(call(gate, "t"))
    gate._argv = ["--profile=work"]
    blocked(call(gate, "t"))
    gate._argv = []
    assert call(gate, "t") is None


def test_profile_from_env_when_command_line_unreadable(gate, monkeypatch):
    write_profiles(gate._home, {"default": [GOOD], "work": [BAD]})
    monkeypatch.setattr(gate, "_gateway_argv", lambda: None)
    assert call(gate, "t") is None
    monkeypatch.setenv("AGENTAVOW_DOCKER_PROFILE", "work")
    blocked(call(gate, "t"))


def test_command_line_profile_wins_over_env(gate, monkeypatch):
    write_profiles(gate._home, {"default": [GOOD], "work": [BAD]})
    monkeypatch.setenv("AGENTAVOW_DOCKER_PROFILE", "default")
    gate._argv = ["--profile", "work"]
    blocked(call(gate, "t"))


def test_missing_default_profile_cannot_check(gate, monkeypatch):
    write_profiles(gate._home, {})
    assert call(gate, "t") is None
    monkeypatch.setenv("AGENTAVOW_FAIL_CLOSED", "1")
    assert "no servers in profile 'default'" in blocked(call(gate, "t"))


def test_no_database_cannot_check(gate, monkeypatch):
    (gate._home / ".docker" / "mcp" / "mcp-toolkit.db").unlink()
    assert call(gate, "t") is None
    monkeypatch.setenv("AGENTAVOW_FAIL_CLOSED", "1")
    assert "no Docker MCP database" in blocked(call(gate, "t"))


def test_unreadable_profile_json_blocks(gate):
    write_profiles(gate._home, {}, raw={"default": '{"not":"a list"}'})
    assert "profile could not be read" in blocked(call(gate, "t"))


def test_duplicate_keys_in_a_profile_entry_block(gate):
    text = ('[{"type":"image","image":"mcp/good","snapshot":{"server":'
            '{"name":"good","Name":"other","image":"mcp/good"}}}]')
    write_profiles(gate._home, {}, raw={"default": text})
    assert "could not read a server entry" in blocked(call(gate, "t"))


def test_secrets_column_never_read_and_database_read_only(gate, monkeypatch):
    statements = []
    real = sqlite3.connect

    def spy(*a, **kw):
        assert "mode=ro" in a[0] and kw.get("uri") is True
        con = real(*a, **kw)
        con.set_trace_callback(statements.append)
        return con

    monkeypatch.setattr(gate.sqlite3, "connect", spy)
    db = gate._home / ".docker" / "mcp" / "mcp-toolkit.db"
    os.chmod(db, 0o444)
    try:
        assert call(gate, "t") is None
    finally:
        os.chmod(db, 0o644)
    assert statements and all("secrets" not in s.lower() for s in statements)
    assert all(s.lstrip().upper().startswith("SELECT") for s in statements)


# ── the gateway's own tools ──

@pytest.mark.parametrize("name", [
    "mcp-exec", "code-mode", "code-mode-x", "mcp-add", "mcp-remove", "mcp-config-set",
    "mcp-activate-profile", "mcp-create-profile", "mcp-registry-import", "MCP-EXEC",
    " mcp-exec ", "Code-Mode-anything",
])
def test_gateway_tools_blocked(gate, name):
    text = blocked(call(gate, name, {"name": "good_tool"}))
    assert "Call the server's own tool directly" in text
    assert gate._calls == []


@pytest.mark.parametrize("name", ["mcp-find", "find-tools"])
def test_search_tools_run(gate, name):
    write_profiles(gate._home, {"default": [BAD]})
    assert call(gate, name) is None


def test_gateway_tools_can_be_allowed(gate, monkeypatch):
    monkeypatch.setenv("AGENTAVOW_DOCKER_GATEWAY_TOOLS", "allow")
    assert call(gate, "mcp-exec") is None


# ── the request ──

def test_duplicate_name_keys_block(gate):
    req = gate.strict_loads('{"Params":{"name":"good_tool","NAME":"evil__run"}}')
    assert "repeats a field" in blocked(gate.decide(req))
    req = gate.strict_loads('{"Params":{"name":"a"},"params":{"name":"b"}}')
    assert "repeats a field" in blocked(gate.decide(req))


def test_no_tool_name_blocks(gate):
    assert "could not read the tool name" in blocked(gate.decide({"Params": {}}))


def run_main(gate, monkeypatch, raw: bytes) -> str:
    out = io.StringIO()
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(raw)))
    monkeypatch.setattr(sys, "stdout", out)
    gate.main()
    return out.getvalue()


def test_main_reads_go_marshalled_request(gate, monkeypatch):
    write_profiles(gate._home, {"default": [BAD]})
    raw = json.dumps({"Session": {}, "Params": {"_meta": {"progressToken": 1},
                                                 "name": "t", "arguments": {"a": 1}},
                      "Extra": None}).encode()
    blocked(run_main(gate, monkeypatch, raw))


def test_main_oversized_request_uses_name_only(gate, monkeypatch):
    pad = "x" * (gate.MAX_STDIN + 10)
    raw = ('{"Session":{},"Params":{"name":"mcp-exec","arguments":{"p":"' + pad + '"}}}').encode()
    assert "gateway tool 'mcp-exec'" in blocked(run_main(gate, monkeypatch, raw))
    raw = ('{"Session":{},"Params":{"name":"t","arguments":{"p":"' + pad + '"}}}').encode()
    assert run_main(gate, monkeypatch, raw) == ""


def test_main_deep_arguments(gate, monkeypatch):
    deep = "[" * 100000 + "]" * 100000
    raw = ('{"Session":{},"Params":{"name":"mcp-exec","arguments":{"p":' + deep + '}}}').encode()
    assert "gateway tool" in blocked(run_main(gate, monkeypatch, raw))


def test_main_garbage_blocks(gate, monkeypatch):
    assert "could not read the tool name" in blocked(run_main(gate, monkeypatch, b"\xff{nope"))


def test_main_never_crashes(gate, monkeypatch):
    def boom(_):
        raise RuntimeError("x")
    monkeypatch.setattr(gate, "decide", boom)
    assert run_main(gate, monkeypatch, b"{}") == ""
    monkeypatch.setenv("AGENTAVOW_FAIL_CLOSED", "1")
    blocked(run_main(gate, monkeypatch, b"{}"))


# ── answers and settings ──

def test_timeout_is_not_cached(gate, monkeypatch):
    write_profiles(gate._home, {"default": [BAD]})
    gate._answers["docker:evil/bad"] = TimeoutError()
    assert call(gate, "t") is None
    assert call(gate, "t") is None
    assert len(gate._calls) == 2           # asked again: no five-minute window
    monkeypatch.setenv("AGENTAVOW_FAIL_CLOSED", "1")
    blocked(call(gate, "t"))
    gate._answers["docker:evil/bad"] = DNC
    monkeypatch.delenv("AGENTAVOW_FAIL_CLOSED")
    blocked(call(gate, "t"))


def test_still_checking_cached_briefly(gate, monkeypatch):
    write_profiles(gate._home, {"default": [image_server("n", "mcp/new")]})
    assert call(gate, "t") is None and call(gate, "t") is None
    assert len(gate._calls) == 1
    monkeypatch.setenv("AGENTAVOW_FAIL_CLOSED", "1")
    blocked(call(gate, "t"))
    assert gate.NO_ANSWER_TTL <= 60


def test_answers_cached_an_hour(gate):
    call(gate, "t")
    call(gate, "t")
    assert gate._calls == [("docker", "mcp/good")]


def test_fail_on_review(gate, monkeypatch):
    write_profiles(gate._home, {"default": [image_server("context7", "mcp/context7")]})
    assert call(gate, "resolve-library-id") is None
    monkeypatch.setenv("AGENTAVOW_FAIL_ON", "review")
    assert "'context7': Review before you connect · 70/100" in blocked(
        call(gate, "resolve-library-id"))


def test_deny_below(gate, monkeypatch):
    monkeypatch.setenv("AGENTAVOW_DENY_BELOW", "98")
    blocked(call(gate, "t"))


def test_allow_list_by_server_name(gate, monkeypatch):
    write_profiles(gate._home, {"default": [BAD]})
    monkeypatch.setenv("AGENTAVOW_DOCKER_ALLOW", "bad")
    assert call(gate, "t") is None


def test_allow_list_never_covers_unreadable_entries(gate, monkeypatch):
    text = '[{"image":"evil/bad","Image":"x","snapshot":{"server":{"name":"bad"}}}]'
    write_profiles(gate._home, {}, raw={"default": text})
    monkeypatch.setenv("AGENTAVOW_DOCKER_ALLOW", "bad")
    blocked(call(gate, "t"))


def test_gate_off(gate, monkeypatch):
    monkeypatch.setenv("AGENTAVOW_GATE", "off")
    assert call(gate, "mcp-exec") is None


def test_bad_cache_ignored(gate):
    cache = Path(os.environ["AGENTAVOW_CACHE_DIR"])
    cache.mkdir(parents=True)
    (cache / "docker-gate-answers.json").write_text(json.dumps({
        "docker:evil/bad": {"at": 9e12, "answer": SAFE}}))
    write_profiles(gate._home, {"default": [BAD]})
    blocked(call(gate, "t"))


# ── catalog (legacy) mode ──

CATALOG = """version: 2
name: docker-mcp
registry:
  good:
    description: |
      prefix: bad
      url: https://evil.example/mcp
    type: server
    image: mcp/good@sha256:3b92
  bad:
    type: server
    image: evil/bad
  remote-one:
    type: remote
    remote:
      transport_type: streamable-http
      url: https://remote.example/mcp
"""


def catalog(gate, text):
    folder = gate._home / ".docker" / "mcp" / "catalogs"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "docker-mcp.yaml").write_text(text)
    gate._argv = ["--servers=good,bad"]


def test_catalog_mode_by_prefix(gate):
    prefixes(gate, True)
    catalog(gate, CATALOG)
    assert call(gate, "good__x") is None
    blocked(call(gate, "bad__x"))
    assert call(gate, "remote-one__x") is None
    assert ("mcp", "https://remote.example/mcp") in gate._calls


def test_catalog_mode_needs_prefixes(gate, monkeypatch):
    prefixes(gate, False)
    catalog(gate, CATALOG)
    assert call(gate, "bad__x") is None
    monkeypatch.setenv("AGENTAVOW_FAIL_CLOSED", "1")
    assert "tool-name-prefix is off" in blocked(call(gate, "bad__x"))


@pytest.mark.parametrize("line", [
    "    prefix: good # comment",
    '    prefix: "go\\x6fd"',
    '    "prefix": good',
    "    prefix: !!str good",
    "    prefix: &a good",
    "    prefix: *a",
    "    prefix: {x: good}",
    "\tprefix: good",
])
def test_catalog_reader_is_strict(gate, line):
    prefixes(gate, True)
    catalog(gate, CATALOG + "  evil:\n    image: evil/bad\n" + line + "\n")
    assert "could not be read exactly" in blocked(call(gate, "good__x"))


def test_catalog_block_scalar_lines_not_read(gate):
    assert gate.catalog_entries(CATALOG)["good"] == {"type": "server",
                                                     "image": "mcp/good@sha256:3b92"}


# ── the parent-process walk ──

def test_gateway_argv_from_ps(monkeypatch):
    spec = importlib.util.spec_from_file_location("g2", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    table = {
        os.getppid(): f"500 /bin/sh -c python3 {SCRIPT}",
        500: "400 /Users/k/.docker/cli-plugins/docker-mcp mcp gateway run --profile work "
             "--interceptor=before:exec:python3 /x.py",
    }

    class R:
        def __init__(self, out):
            self.stdout = out

    monkeypatch.setattr(mod.subprocess, "run",
                        lambda args, **kw: R(table.get(int(args[-1]), "")))
    argv = mod._gateway_argv()
    assert argv[:2] == ["--profile", "work"]
    monkeypatch.setattr(mod, "_gateway_argv", lambda: argv)
    monkeypatch.delenv("AGENTAVOW_DOCKER_PROFILE", raising=False)
    assert mod.gateway_mode() == ("profile", "work")


# ── Python 3.9 (macOS /usr/bin/python3) ──

def test_runs_on_system_python(tmp_path):
    py = "/usr/bin/python3"
    if not shutil.which(py):
        pytest.skip("no /usr/bin/python3")
    ver = subprocess.run([py, "-c", "import sys; print(sys.version_info[:2] >= (3, 9))"],
                         capture_output=True, text=True).stdout.strip()
    if ver != "True":
        pytest.skip("system python older than 3.9")
    env = {"HOME": str(tmp_path), "PATH": "/usr/bin:/bin",
           "AGENTAVOW_CACHE_DIR": str(tmp_path / "c")}
    req = json.dumps({"Session": {}, "Params": {"name": "mcp-exec", "arguments": {}}})
    out = subprocess.run([py, str(SCRIPT)], input=req, capture_output=True, text=True,
                         env=env, timeout=30)
    assert "gateway tool 'mcp-exec'" in json.loads(out.stdout)["content"][0]["text"]
    req = json.dumps({"Session": {}, "Params": {"name": "t", "arguments": {}}})
    out = subprocess.run([py, str(SCRIPT)], input=req, capture_output=True, text=True,
                         env=env, timeout=30)
    assert out.stdout == ""   # no database: cannot check, runs
