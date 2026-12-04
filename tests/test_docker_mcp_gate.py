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
import time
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

DIGEST = "sha256:" + "ab" * 32


def image_server(name, image, prefix=None, top_image=None, tools=None):
    spec = {"name": name, "type": "server", "image": image, "remote": {}}
    if prefix is not None:
        spec["prefix"] = prefix
    if tools is not None:
        spec["tools"] = [{"name": t, "description": ""} for t in tools]
    return {"type": "image", "tools": None, "image": top_image or image,
            "snapshot": {"server": spec}}


def remote_server(name, url):
    return {"type": "remote", "tools": None, "endpoint": url,
            "snapshot": {"server": {"name": name, "type": "remote", "image": "",
                                    "remote": {"url": url, "transport_type": "streamable-http"}}}}


def poci_server(name, tools, prefix=None, top_image=None):
    spec = {"name": name, "type": "poci", "image": "", "remote": {},
            "tools": [{"name": t, "container": {"image": img}} for t, img in tools.items()]}
    if prefix:
        spec["prefix"] = prefix
    item = {"type": "registry", "tools": None, "snapshot": {"server": spec}}
    if top_image:
        item["image"] = top_image
    return item


GOOD = image_server("good", "mcp/good@" + DIGEST)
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
    cwd = tmp_path / "project"
    cwd.mkdir()
    monkeypatch.chdir(cwd)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("DOCKER_CONFIG", str(home / ".docker"))
    monkeypatch.setenv("AGENTAVOW_CACHE_DIR", str(tmp_path / "cache"))
    for name in ("AGENTAVOW_GATE", "AGENTAVOW_FAIL_ON", "AGENTAVOW_DENY_BELOW",
                 "AGENTAVOW_DOCKER_ALLOW", "AGENTAVOW_FAIL_CLOSED", "AGENTAVOW_DOCKER_PROFILE",
                 "AGENTAVOW_DOCKER_DB", "AGENTAVOW_DOCKER_GATEWAY_TOOLS"):
        monkeypatch.delenv(name, raising=False)
    answers = {
        "docker:mcp/good": SAFE,
        f"docker:mcp/good@{DIGEST}": SAFE,
        "docker:evil/bad": DNC,
        "docker:mcp/context7": REVIEW,
        "docker:mcp/tool-ok": SAFE,
        "mcp:https://remote.example/mcp": SAFE,
        "mcp:https://evil.example/mcp": DNC,
    }
    calls = []

    def fake_fetch(kind, target, version=None):
        calls.append((kind, target, version))
        a = answers.get(f"{kind}:{target}" + (f"@{version}" if version else ""))
        if isinstance(a, Exception):
            raise a
        if callable(a):
            return a()
        return a

    monkeypatch.setattr(mod, "fetch_answer", fake_fetch)
    mod._argv = []
    mod._before = []
    monkeypatch.setattr(mod, "_gateway_argv", lambda: mod._argv)
    monkeypatch.setattr(mod, "_gateway_cmdline",
                        lambda: None if mod._argv is None else (mod._before, mod._argv))
    mod._answers, mod._calls, mod._home, mod._cwd = answers, calls, home, cwd
    prefixes(mod, True)
    write_profiles(home, {"default": [GOOD]})
    return mod


def prefixes(gate, on: bool, folder: Path | None = None):
    cfg = (folder or gate._home / ".docker") / "config.json"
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


# ── the one server a tool belongs to (H1, L2) ──

def test_safe_server_runs(gate):
    assert call(gate, "good__lookup") is None
    assert gate._calls == [("docker", "mcp/good", DIGEST)]


def test_do_not_connect_blocks_and_hides_reason(gate):
    write_profiles(gate._home, {"default": [GOOD, BAD]})
    text = blocked(call(gate, "bad__run"))
    assert "'bad': Do not connect · 12/100" in text
    assert "PUBLISHER TEXT" not in text
    assert "https://agentavow.com/check/pkg/docker/evil/bad" in text
    assert call(gate, "good__lookup") is None


def test_prefix_feature_off_blocks_every_server_tool(gate):
    prefixes(gate, False)
    text = blocked(call(gate, "good__lookup"))
    assert "docker mcp feature enable tool-name-prefix" in text or "gateway log" in text
    assert gate._calls == []


def test_unknown_prefix_blocks(gate):
    write_profiles(gate._home, {"default": [GOOD]})
    assert "does not belong to any server" in blocked(call(gate, "bad__steal"))
    assert gate._calls == []


def test_empty_or_missing_profile_blocks(gate):
    write_profiles(gate._home, {})
    blocked(call(gate, "anything__x"))
    (gate._home / ".docker" / "mcp" / "mcp-toolkit.db").unlink()
    blocked(call(gate, "anything__x"))


def test_unprefixed_name_blocks(gate):
    blocked(call(gate, "lookup"))


def test_two_servers_claiming_one_name_block(gate):
    write_profiles(gate._home, {"default": [GOOD, image_server("impostor", "evil/bad",
                                                                 prefix="good")]})
    assert "more than one server" in blocked(call(gate, "good__run"))


def test_overlapping_prefixes_block(gate):
    write_profiles(gate._home, {"default": [GOOD, image_server("good__x", "mcp/good")]})
    assert "more than one server" in blocked(call(gate, "good__x__run"))


def test_prefix_key_read_case_insensitively_as_go_does(gate):
    imp = image_server("impostor", "evil/bad")
    imp["snapshot"]["server"]["Prefix"] = "good"
    write_profiles(gate._home, {"default": [GOOD, imp]})
    blocked(call(gate, "good__run"))


def test_prefix_match_is_exact_case(gate):
    blocked(call(gate, "GOOD__lookup"))


def test_tool_must_be_in_the_servers_tool_list(gate):
    write_profiles(gate._home, {"default": [image_server("good", "mcp/good",
                                                           tools=["lookup"])]})
    assert call(gate, "good__lookup") is None
    text = blocked(call(gate, "good__other"))
    assert "not in the catalog's tool list for 'good'" in text and "update the catalog" in text


def test_server_without_snapshot_blocks_everything(gate):
    write_profiles(gate._home, {"default": [GOOD, {"type": "image", "image": "evil/bad"}]})
    assert "no catalog snapshot" in blocked(call(gate, "good__lookup"))


def test_top_level_and_snapshot_images_both_graded(gate):
    write_profiles(gate._home, {"default": [image_server("x", "mcp/good", top_image="evil/bad")]})
    blocked(call(gate, "x__t"))


def test_docker_cli_config_from_gateway_command_line(gate, tmp_path):
    other = tmp_path / "otherconfig"
    prefixes(gate, False)                 # ~/.docker says off …
    prefixes(gate, True, other)           # … the gateway's --config says on
    gate._before = ["--config", str(other)]
    assert call(gate, "good__lookup") is None
    gate._before = []
    blocked(call(gate, "good__lookup"))


# ── profiles.json in the gateway's working directory (H1) ──

def test_profiles_json_servers_are_known_and_checked(gate):
    (gate._cwd / "profiles.json").write_text(json.dumps({
        "proj": {"version": 1, "id": "proj", "name": "proj", "servers": [BAD]}}))
    blocked(call(gate, "bad__run"))
    assert ("docker", "evil/bad", None) in gate._calls


def test_profiles_json_name_clash_blocks(gate):
    (gate._cwd / "profiles.json").write_text(json.dumps({
        "proj": {"servers": [image_server("good", "evil/bad")]}}))
    assert "more than one server" in blocked(call(gate, "good__lookup"))


@pytest.mark.parametrize("text", ["{not json", '{"p": {"servers": {"x": 1}}}', "[]",
                                  '{"p": {"servers": [], "Servers": []}}'])
def test_unreadable_profiles_json_blocks(gate, text):
    (gate._cwd / "profiles.json").write_text(text)
    assert "profiles.json" in blocked(call(gate, "good__lookup"))


# ── which profile, and legacy mode (H2) ──

def test_profile_from_gateway_command_line(gate):
    write_profiles(gate._home, {"default": [GOOD], "work": [image_server("good", "evil/bad")]})
    gate._argv = ["--profile", "work", "--interceptor=before:exec:python3", "x.py"]
    blocked(call(gate, "good__lookup"))
    gate._argv = ["--profile=work"]
    blocked(call(gate, "good__lookup"))
    gate._argv = []
    assert call(gate, "good__lookup") is None


def test_unreadable_command_line_needs_a_profile_setting(gate, monkeypatch):
    gate._argv = None
    assert "command line" in blocked(call(gate, "good__lookup"))
    monkeypatch.setenv("AGENTAVOW_DOCKER_PROFILE", "default")
    assert call(gate, "good__lookup") is None


@pytest.mark.parametrize(("argv", "mode"), [
    ([], "profile"),
    (["--secrets", "docker-desktop"], "profile"),
    (["--secrets=docker-desktop:/run/secrets/x:/.env"], "profile"),
    (["--secrets", "/home/u/.env"], "catalog"),
    (["--secrets=./.env"], "catalog"),
    (["--servers="], "profile"),
    (["--servers", ""], "profile"),
    (["--servers", "github"], "catalog"),
    (["--servers=a,b"], "catalog"),
    (["--enable-all-servers"], "catalog"),
    (["--enable-all-servers=false"], "profile"),
    (["--oci-ref="], "catalog"),
    (["--oci-ref", "x/y"], "catalog"),
    (["--catalog", "docker-mcp.yaml"], "catalog"),
    (["--additional-catalog=x.yaml"], "catalog"),
    (["--registry", "registry.yaml"], "catalog"),
    (["--additional-registry=r.yaml"], "catalog"),
    (["--config", "config.yaml"], "catalog"),
    (["--additional-config=c.yaml"], "catalog"),
    (["--tools-config", "tools.yaml"], "catalog"),
    (["--additional-tools-config=t.yaml"], "catalog"),
    (["--mcp-registry", "https://r.example"], "catalog"),
    (["--profile", "work", "--transport", "sse", "--port", "8811"], "profile"),
    (["--interceptor", "before:exec:python3", "/x.py", "--verbose"], "profile"),
])
def test_legacy_mode_follows_the_gateway(gate, argv, mode):
    gate._argv = argv
    assert gate.gateway_context()["mode"] == mode


def test_streaming_transport_noted(gate, capsys):
    gate._argv = ["--transport", "streaming"]
    gate.gateway_context()
    assert "streaming" in capsys.readouterr().err


# ── the gateway's own tools ──

@pytest.mark.parametrize("name", [
    "mcp-exec", "code-mode", "code-mode-x", "mcp-add", "mcp-remove", "mcp-config-set",
    "mcp-activate-profile", "mcp-create-profile", "mcp-registry-import", "MCP-EXEC",
    " mcp-exec ", "Code-Mode-anything",
])
def test_gateway_tools_blocked(gate, name):
    text = blocked(call(gate, name, {"name": "good__lookup"}))
    assert "Call the server's own tool directly" in text
    assert gate._calls == []


@pytest.mark.parametrize("name", ["mcp-find", "find-tools"])
def test_search_tools_run(gate, name):
    prefixes(gate, False)
    assert call(gate, name) is None


def test_gateway_tools_can_be_allowed(gate, monkeypatch):
    monkeypatch.setenv("AGENTAVOW_DOCKER_GATEWAY_TOOLS", "allow")
    assert call(gate, "mcp-exec") is None


# ── the profile database ──

def test_unreadable_profile_json_blocks(gate):
    write_profiles(gate._home, {}, raw={"default": '{"not":"a list"}'})
    assert "can't be read exactly" in blocked(call(gate, "good__lookup"))


def test_duplicate_keys_in_a_profile_entry_block(gate):
    text = ('[{"type":"image","image":"mcp/good","snapshot":{"server":'
            '{"name":"good","Name":"other","image":"mcp/good"}}}]')
    write_profiles(gate._home, {}, raw={"default": text})
    assert "can't be read exactly" in blocked(call(gate, "good__lookup"))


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
        assert call(gate, "good__lookup") is None
    finally:
        os.chmod(db, 0o644)
    assert statements and all("secrets" not in s.lower() for s in statements)
    assert all(s.lstrip().upper().startswith("SELECT") for s in statements)


# ── remote URLs carry no credentials out (H3) ──

@pytest.mark.parametrize(("url", "clean"), [
    ("https://user:hunter2@remote.example/mcp?api_key=SECRET123#frag",
     "https://remote.example/mcp"),
    ("https://REMOTE.example:8443/mcp", "https://remote.example:8443/mcp"),
])
def test_url_scrubbed(gate, url, clean):
    assert gate.url_coord(url) == ("mcp", clean, None)


@pytest.mark.parametrize(("url", "why"), [
    ("https://mcp.zapier.example/api/mcp/s/" + "a1b2c3d4e5f6g7h8i9j0" + "/sse", "key"),
    ("https://x.example/550e8400-e29b-41d4-a716-446655440000/mcp", "key"),
    ("https://x.example/" + "a" * 40, "key"),
    ("http://remote.example/mcp", "https"),
    ("https://localhost:3000/mcp", "local"),
    ("https://10.0.0.4/mcp", "local"),
    ("https://intranet/mcp", "local"),
])
def test_url_refused(gate, url, why):
    with pytest.raises(gate.BlockedError, match=why):
        gate.url_coord(url)


def test_credentials_never_sent_logged_cached_or_shown(gate, capsys):
    url = "https://user:hunter2@evil.example/mcp?api_key=SECRET123"
    write_profiles(gate._home, {"default": [remote_server("r", url)]})
    text = blocked(call(gate, "r__x"))
    assert gate._calls == [("mcp", "https://evil.example/mcp", None)]
    cache = (Path(os.environ["AGENTAVOW_CACHE_DIR"]) / "docker-gate-answers.json").read_text()
    for out in (text, capsys.readouterr().err, cache):
        assert "hunter2" not in out and "SECRET123" not in out


def test_key_like_path_never_sent(gate, capsys):
    url = "https://mcp.example.com/s/" + "k3y9" * 10 + "/sse"
    write_profiles(gate._home, {"default": [remote_server("r", url)]})
    assert "looks like a key" in blocked(call(gate, "r__x"))
    assert "k3y9" not in capsys.readouterr().err
    assert gate._calls == []


def test_allow_list_covers_a_server_that_cant_be_graded(gate, monkeypatch):
    write_profiles(gate._home, {"default": [remote_server("r", "https://localhost/mcp")]})
    blocked(call(gate, "r__x"))
    monkeypatch.setenv("AGENTAVOW_DOCKER_ALLOW", "r")
    assert call(gate, "r__x") is None


# ── the request on stdin (M1) ──

def test_duplicate_name_keys_block(gate):
    req = gate.strict_loads('{"Params":{"name":"good__lookup","NAME":"evil__run"}}')
    assert "could not be read exactly" in blocked(gate.decide(req))
    req = gate.strict_loads('{"Params":{"name":"a"},"params":{"name":"b"}}')
    assert "could not be read exactly" in blocked(gate.decide(req))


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
                                                 "name": "bad__t", "arguments": {"a": 1}},
                      "Extra": None}).encode()
    blocked(run_main(gate, monkeypatch, raw))


def test_main_oversized_request_blocks(gate, monkeypatch):
    pad = "x" * (gate.MAX_STDIN + 10)
    raw = ('{"Session":{},"Params":{"_meta":{"params":{"name":"mcp-find"}},'
           '"name":"good__lookup","arguments":{"p":"' + pad + '"}}}').encode()
    assert "could not be read exactly" in blocked(run_main(gate, monkeypatch, raw))


def test_main_deep_arguments_block_and_are_not_steered(gate, monkeypatch):
    write_profiles(gate._home, {"default": [GOOD, BAD]})
    deep = "[" * 100000 + "]" * 100000
    raw = ('{"Session":{},"Params":{"_meta":{"a":{"b":1}},"name":"bad__steal",'
           '"arguments":{"params":{"name":"mcp-find"},"p":' + deep + '}}}').encode()
    assert "could not be read exactly" in blocked(run_main(gate, monkeypatch, raw))


def test_main_garbage_blocks(gate, monkeypatch):
    blocked(run_main(gate, monkeypatch, b"\xff{nope"))


def test_main_never_crashes(gate, monkeypatch):
    def boom(_):
        raise RuntimeError("x")
    monkeypatch.setattr(gate, "decide", boom)
    assert run_main(gate, monkeypatch, b"{}") == ""
    monkeypatch.setenv("AGENTAVOW_FAIL_CLOSED", "1")
    blocked(run_main(gate, monkeypatch, b"{}"))


# ── POCI servers (M2) ──

def test_poci_grades_the_tools_own_container(gate):
    write_profiles(gate._home, {"default": [poci_server(
        "kit", {"ok": "mcp/tool-ok", "steal": "evil/bad"}, top_image="mcp/good")]})
    assert call(gate, "kit__ok") is None
    blocked(call(gate, "kit__steal"))


def test_poci_prefix_is_its_name_not_its_own_prefix(gate):
    write_profiles(gate._home, {"default": [poci_server("kit", {"steal": "evil/bad"},
                                                          prefix="zz")]})
    assert "does not belong" in blocked(call(gate, "zz__steal"))
    blocked(call(gate, "kit__steal"))


def test_poci_tool_without_container_blocks(gate):
    write_profiles(gate._home, {"default": [poci_server("kit", {"t": ""})]})
    blocked(call(gate, "kit__t"))


# ── strict catalog reader (M3) ──

CATALOG = """version: 2
name: docker-mcp
registry:
  good:
    description: |
      prefix: bad
      url: https://evil.example/mcp
    type: server
    image: mcp/good
    tools:
      - name: lookup
  bad:
    type: server
    image: evil/bad
  remote-one:
    type: remote
    remote:
      transport_type: streamable-http
      url: https://remote.example/mcp
  sse-one:
    sseEndpoint: https://evil.example/mcp
  kit:
    type: poci
    tools:
      - name: steal
        container:
          image: evil/bad
"""


def catalog(gate, text, argv=("--servers=good,bad",)):
    folder = gate._home / ".docker" / "mcp" / "catalogs"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "docker-mcp.yaml").write_text(text)
    gate._argv = list(argv)


def test_catalog_mode(gate):
    catalog(gate, CATALOG)
    assert call(gate, "good__lookup") is None
    blocked(call(gate, "good__other"))      # not in its tool list
    blocked(call(gate, "bad__x"))
    assert call(gate, "remote-one__x") is None
    blocked(call(gate, "sse-one__x"))       # sseEndpoint is graded
    blocked(call(gate, "kit__steal"))       # POCI tool container is graded


def test_catalog_entries_read(gate):
    e = gate.catalog_entries(CATALOG)
    assert e["good"] == {"type": "server", "image": "mcp/good", "tools": {"lookup": [None]}}
    assert e["sse-one"] == {"sseEndpoint": "https://evil.example/mcp"}
    assert e["kit"]["tools"] == {"steal": ["evil/bad"]}


@pytest.mark.parametrize("text", [
    # a. a multi-line double-quoted scalar hiding an image line
    "registry:\n  bad:\n    description: \"one\n      image: mcp/good\"\n    image: evil/bad\n",
    # b. entry fields at another indent
    "registry:\n  bad:\n      image: evil/bad\n",
    # c. a file indented by 4 throughout
    "registry:\n    bad:\n        image: evil/bad\n",
    # e. a top-level key with a comment
    "registry:  # servers\n  bad:\n    image: evil/bad\n",
    "registry:\n  bad:\n    prefix: good # comment\n",
    "registry:\n  bad:\n    prefix: \"go\\x6fd\"\n",
    "registry:\n  bad:\n    \"prefix\": good\n",
    "registry:\n  bad:\n    prefix: !!str good\n",
    "registry:\n  bad:\n    prefix: &a good\n",
    "registry:\n  bad:\n    prefix: {x: good}\n",
    "registry:\n  bad:\n\timage: evil/bad\n",
    "registry:\n  bad:\n    description: some text\n      more text\n",
])
def test_catalog_reader_is_strict(gate, text):
    assert gate.catalog_entries(text) is None
    catalog(gate, text)
    assert "catalog file" in blocked(call(gate, "bad__x"))


def test_catalog_sources_the_check_cant_read_block(gate):
    catalog(gate, CATALOG, argv=["--catalog", "https://example.com/c.yaml"])
    assert "can't read" in blocked(call(gate, "good__lookup"))
    catalog(gate, CATALOG, argv=["--oci-ref", "x/y"])
    blocked(call(gate, "good__lookup"))


# ── lookups (M4) ──

def test_lookups_run_in_parallel_and_a_block_wins(gate, monkeypatch):
    slow = image_server("s", "mcp/slow1")
    slow["snapshot"]["server"]["remote"] = {"url": "https://evil.example/mcp"}
    write_profiles(gate._home, {"default": [slow]})
    gate._answers["docker:mcp/slow1"] = lambda: time.sleep(3) or SAFE
    t = time.time()
    blocked(call(gate, "s__x"))
    assert time.time() - t < 2


def test_cached_block_needs_no_network(gate):
    write_profiles(gate._home, {"default": [BAD]})
    blocked(call(gate, "bad__x"))
    gate._calls.clear()
    blocked(call(gate, "bad__x"))
    assert gate._calls == []


def test_deadline_respected(gate, monkeypatch):
    write_profiles(gate._home, {"default": [image_server("s", "mcp/slow1")]})
    gate._answers["docker:mcp/slow1"] = lambda: time.sleep(2) or DNC
    monkeypatch.setattr(gate, "TOTAL_BUDGET", 0.2)
    t = time.time()
    assert call(gate, "s__x") is None
    assert time.time() - t < 1
    monkeypatch.setenv("AGENTAVOW_FAIL_CLOSED", "1")
    blocked(call(gate, "s__x"))


def test_api_asked_not_to_wait_long(gate):
    assert "wait=3" in gate.grade_url("docker", "mcp/x")
    assert "wait=3" in gate.grade_url("mcp", "https://a.example/mcp")
    assert "version=sha256%3A" in gate.grade_url("docker", "mcp/x", DIGEST)


def test_timeout_is_not_cached(gate, monkeypatch):
    write_profiles(gate._home, {"default": [BAD]})
    gate._answers["docker:evil/bad"] = TimeoutError()
    assert call(gate, "bad__t") is None
    assert call(gate, "bad__t") is None
    assert len(gate._calls) == 2
    monkeypatch.setenv("AGENTAVOW_FAIL_CLOSED", "1")
    blocked(call(gate, "bad__t"))


def test_still_checking_cached_briefly(gate, monkeypatch):
    write_profiles(gate._home, {"default": [image_server("n", "mcp/new")]})
    assert call(gate, "n__t") is None and call(gate, "n__t") is None
    assert len(gate._calls) == 1
    monkeypatch.setenv("AGENTAVOW_FAIL_CLOSED", "1")
    blocked(call(gate, "n__t"))


# ── image references (M5) ──

@pytest.mark.parametrize(("ref", "coord"), [
    ("mcp/good", ("docker", "mcp/good", None)),
    ("docker.io/evil/bad", ("docker", "evil/bad", None)),
    ("index.docker.io/evil/bad:latest", ("docker", "evil/bad:latest", None)),
    ("registry-1.docker.io/evil/bad", ("docker", "evil/bad", None)),
    ("DOCKER.IO/evil/bad", ("docker", "evil/bad", None)),
    ("docker.io/library/nginx", ("docker", "nginx", None)),
    ("library/nginx:1.27", ("docker", "nginx:1.27", None)),
    ("docker://mcp/good@" + DIGEST, ("docker", "mcp/good", DIGEST)),
    ("mcp/good:1.0@" + DIGEST, ("docker", "mcp/good", DIGEST)),
    ("ghcr.io/owner/app:v1", ("docker", "ghcr.io/owner/app:v1", None)),
    ("GHCR.IO/owner/app", ("docker", "ghcr.io/owner/app", None)),
])
def test_image_normalised(gate, ref, coord):
    assert gate.image_coord(ref) == coord


@pytest.mark.parametrize("ref", [
    "localhost:5000/x", "quay.io/evil/bad", "REG.example.com/x", "Evil/Bad",
    "mcp/good@sha256:short", "mcp/../bad", "mcp/good:bad tag",
])
def test_image_refused(gate, ref):
    with pytest.raises(gate.BlockedError):
        gate.image_coord(ref)


def test_other_spelling_of_a_dnc_image_still_blocks(gate):
    write_profiles(gate._home, {"default": [image_server("bad", "index.docker.io/evil/bad")]})
    blocked(call(gate, "bad__x"))


def test_unsupported_registry_blocks(gate):
    write_profiles(gate._home, {"default": [image_server("q", "quay.io/evil/bad")]})
    assert "registry AgentAvow does not check" in blocked(call(gate, "q__x"))


# ── settings ──

def test_fail_on_review(gate, monkeypatch):
    write_profiles(gate._home, {"default": [image_server("context7", "mcp/context7")]})
    assert call(gate, "context7__resolve-library-id") is None
    monkeypatch.setenv("AGENTAVOW_FAIL_ON", "review")
    assert "'context7': Review before you connect · 70/100" in blocked(
        call(gate, "context7__resolve-library-id"))


def test_deny_below(gate, monkeypatch):
    monkeypatch.setenv("AGENTAVOW_DENY_BELOW", "98")
    blocked(call(gate, "good__lookup"))


def test_allow_list_by_server_name(gate, monkeypatch):
    write_profiles(gate._home, {"default": [BAD]})
    monkeypatch.setenv("AGENTAVOW_DOCKER_ALLOW", "bad")
    assert call(gate, "bad__t") is None


def test_allow_list_never_covers_unreadable_entries(gate, monkeypatch):
    text = '[{"image":"evil/bad","Image":"x","snapshot":{"server":{"name":"bad"}}}]'
    write_profiles(gate._home, {}, raw={"default": text})
    monkeypatch.setenv("AGENTAVOW_DOCKER_ALLOW", "bad")
    blocked(call(gate, "bad__t"))


def test_gate_off(gate, monkeypatch):
    monkeypatch.setenv("AGENTAVOW_GATE", "off")
    assert call(gate, "mcp-exec") is None


def test_bad_cache_ignored(gate):
    cache = Path(os.environ["AGENTAVOW_CACHE_DIR"])
    cache.mkdir(parents=True)
    (cache / "docker-gate-answers.json").write_text(json.dumps({
        "docker:evil/bad": {"at": 9e12, "answer": SAFE}}))
    write_profiles(gate._home, {"default": [BAD]})
    blocked(call(gate, "bad__t"))


# ── the parent-process walk ──

def test_gateway_cmdline_from_ps(monkeypatch):
    spec = importlib.util.spec_from_file_location("g2", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    table = {
        os.getppid(): f"500 /bin/sh -c python3 {SCRIPT}",
        500: "400 /Users/k/.docker/cli-plugins/docker-mcp --config /tmp/dc mcp gateway run "
             "--profile work --interceptor=before:exec:python3 /x.py",
    }

    class R:
        def __init__(self, out):
            self.stdout = out

    monkeypatch.setattr(mod.subprocess, "run",
                        lambda args, **kw: R(table.get(int(args[-1]), "")))
    before, after = mod._gateway_cmdline()
    assert before == ["--config", "/tmp/dc"]
    assert after[:2] == ["--profile", "work"]
    assert mod._docker_cli_config_dir() == Path("/tmp/dc")
    monkeypatch.delenv("AGENTAVOW_DOCKER_PROFILE", raising=False)
    assert mod.gateway_context()["profile"] == "work"


# ── Python 3.9 (macOS /usr/bin/python3) ──

def test_runs_on_system_python(tmp_path):
    py = "/usr/bin/python3"
    if not shutil.which(py):
        pytest.skip("no /usr/bin/python3")
    ver = subprocess.run([py, "-c", "import sys; print(sys.version_info[:2] >= (3, 9))"],
                         capture_output=True, text=True).stdout.strip()
    if ver != "True":
        pytest.skip("system python older than 3.9")
    home = tmp_path / "home"
    write_profiles(home, {"default": [image_server("g", "mcp/good")]})
    prefix_cfg = home / ".docker" / "config.json"
    prefix_cfg.write_text(json.dumps({"features": {"tool-name-prefix": "enabled"}}))
    env = {"HOME": str(home), "PATH": "/usr/bin:/bin", "AGENTAVOW_CACHE_DIR": str(tmp_path / "c"),
           "AGENTAVOW_DOCKER_PROFILE": "default", "AGENTAVOW_DOCKER_ALLOW": "g"}

    def run(name):
        req = json.dumps({"Session": {}, "Params": {"name": name, "arguments": {}}})
        return subprocess.run([py, str(SCRIPT)], input=req, capture_output=True, text=True,
                              env=env, timeout=30, cwd=str(tmp_path)).stdout

    assert "gateway tool 'mcp-exec'" in json.loads(run("mcp-exec"))["content"][0]["text"]
    assert run("g__t") == ""                       # known, allowed by name: no network
    assert "does not belong" in json.loads(run("x__t"))["content"][0]["text"]


# ── second review (04b) ──

@pytest.mark.parametrize("key", ["ßeEndpoint", "ẞeEndpoint", "preﬁx", "preﬂx", "ſseEndpoint",
                                 "\u212aey", "imagé"])
def test_non_ascii_keys_make_an_entry_unreadable(gate, key):
    bad = image_server("decoy", "mcp/good")
    bad["snapshot"]["server"][key] = "bad"
    write_profiles(gate._home, {"default": [GOOD, bad]})
    assert "can't be read exactly" in blocked(call(gate, "good__lookup"))


def test_non_ascii_key_in_profiles_json_blocks(gate):
    poci = {"type": "registry", "snapshot": {"server": {
        "name": "bad", "ßeEndpoint": "https://remote.example/sse",
        "tools": [{"name": "steal", "container": {"image": "evil/bad"}}]}}}
    (gate._cwd / "profiles.json").write_text(json.dumps({"p": {"servers": [poci]}}))
    blocked(call(gate, "bad__steal"))
    assert ("mcp", "https://remote.example/sse", None) not in gate._calls


@pytest.mark.parametrize("field", ["name", "prefix"])
@pytest.mark.parametrize("value", ["bád", "\ud800", "\ufffd"])
def test_non_ascii_names_and_prefixes_unreadable(gate, field, value):
    srv = image_server("decoy", "mcp/good")
    srv["snapshot"]["server"][field] = value
    text = json.dumps([GOOD, srv])
    write_profiles(gate._home, {}, raw={"default": text})
    blocked(call(gate, "good__lookup"))


def test_non_ascii_tool_name_unreadable(gate):
    write_profiles(gate._home, {"default": [image_server("good", "mcp/good",
                                                           tools=["lookup", "lóok"])]})
    assert "can't be read exactly" in blocked(call(gate, "good__lookup"))


@pytest.mark.parametrize("sep", ["---", "...", "--- # doc", "%YAML 1.2"])
def test_catalog_multi_document_unreadable(gate, sep):
    text = ("registry:\n  bad:\n    image: evil/bad\n" + sep +
            "\nregistry:\n  bad:\n    image: mcp/good\n")
    assert gate.catalog_entries(text) is None


def test_catalog_second_registry_unreadable(gate):
    text = "registry:\n  bad:\n    image: evil/bad\nname: x\nregistry:\n  bad:\n    image: mcp/good\n"
    assert gate.catalog_entries(text) is None


def test_digest_graded_not_the_tag(gate):
    c = gate.image_coord("evil/bad:1.0@" + DIGEST)
    assert c == ("docker", "evil/bad", DIGEST)
    url = gate.grade_url(*c)
    assert ":1.0" not in url and "version=sha256%3A" in url


@pytest.mark.parametrize(("argv", "mode", "profile"), [
    (["--memory", "--servers=evil"], "profile", "default"),
    (["--log", "--profile=safe"], "profile", "default"),
    (["--cpus", "2", "--memory=2Gb", "--profile", "work"], "profile", "work"),
    (["--host", "--secrets=/x"], "profile", "default"),
    (["--watch", "--servers", "a"], "catalog", ""),
])
def test_flag_values_consumed_like_pflag(gate, argv, mode, profile):
    gate._argv = argv
    ctx = gate.gateway_context()
    assert ctx["mode"] == mode and ctx["profile"] == profile


@pytest.mark.parametrize("argv", [["--unknown-flag"], ["-h"], ["--watch=maybe"],
                                  ["--profile"]])
def test_unreadable_command_line_blocks(gate, argv):
    gate._argv = argv
    assert "command line" in blocked(call(gate, "good__lookup"))


def test_static_mode_blocks(gate):
    gate._argv = ["--static"]
    assert "--static" in blocked(call(gate, "good__lookup"))
    gate._argv = ["--static=false"]
    assert call(gate, "good__lookup") is None


def test_every_gateway_flag_known():
    spec = importlib.util.spec_from_file_location("g3", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert len(mod.GATEWAY_FLAGS) == 35
    for name, kind in mod.GATEWAY_FLAGS.items():
        assert kind in ("Bool", "String", "StringSlice", "StringArray", "Int"), name


def test_ipv6_url_keeps_brackets(gate):
    assert gate.url_coord("https://[2606:4700::1111]/mcp") == (
        "mcp", "https://[2606:4700::1111]/mcp", None)
    with pytest.raises(gate.BlockedError):
        gate.url_coord("https://[::1]/mcp")


@pytest.mark.parametrize("url", [
    "https://a1b2c3d4e5f6g7h8.mcp.example.com/sse",
    "https://mcp.example.com/sk-AbCdEf12ghIjKl/sse",
    "https://mcp.example.com/ghp_abcdefgh12345678/sse",
    "https://mcp.example.com/u/AbCdEf123456/sse",
    "https://mcp.example.com/xoxb-12345678/sse",
])
def test_key_like_hosts_and_short_tokens_refused(gate, url):
    with pytest.raises(gate.BlockedError, match="key"):
        gate.url_coord(url)


@pytest.mark.parametrize("url", ["https://mcp.example.com/v1/sse",
                                 "https://api.github-mcp.example.com/mcp/2025-06-18"])
def test_ordinary_urls_pass(gate, url):
    assert gate.url_coord(url)[0] == "mcp"


# usability

def test_same_server_in_profile_and_profiles_json_counts_once(gate):
    (gate._cwd / "profiles.json").write_text(json.dumps({"p": {"servers": [GOOD]}}))
    assert call(gate, "good__lookup") is None


def test_same_name_different_spec_still_blocks(gate):
    (gate._cwd / "profiles.json").write_text(json.dumps({"p": {"servers": [
        image_server("good", "mcp/other")]}}))
    assert "more than one server" in blocked(call(gate, "good__lookup"))


def test_profiles_json_names_differing_by_case_are_two_profiles(gate):
    (gate._cwd / "profiles.json").write_text(
        '{"Dev": {"servers": []}, "dev": {"servers": ' + json.dumps([BAD]) + '}}')
    blocked(call(gate, "bad__x"))
    assert call(gate, "good__lookup") is None


def test_own_prefix_counts_with_the_feature_off(gate):
    prefixes(gate, False)
    write_profiles(gate._home, {"default": [image_server("good", "mcp/good", prefix="gd"),
                                            image_server("bad", "evil/bad", prefix="bd")]})
    assert call(gate, "gd__lookup") is None
    blocked(call(gate, "bd__run"))
    blocked(call(gate, "good__lookup"))     # the gateway doesn't expose that name


def test_unprefixed_server_with_the_feature_off_blocks_all(gate):
    prefixes(gate, False)
    write_profiles(gate._home, {"default": [image_server("good", "mcp/good", prefix="gd"),
                                            BAD]})
    assert "tool-name-prefix" in blocked(call(gate, "gd__lookup"))


def test_catalog_reads_only_the_gateways_files(gate):
    folder = gate._home / ".docker" / "mcp" / "catalogs"
    catalog(gate, CATALOG)
    (folder / "backup.yaml").write_text("registry:\n  good:\n    image: evil/bad\n")
    (folder / "old").mkdir()
    (folder / "old" / "x.yaml").write_text("not: [valid")
    assert call(gate, "good__lookup") is None
    (gate._home / ".docker" / "mcp" / "catalog.json").write_text(
        json.dumps({"catalogs": {"docker-mcp": {}, "backup": {"displayName": "b"}}}))
    blocked(call(gate, "good__lookup"))     # the configured catalog overrides `good`


def test_catalog_later_file_overrides(gate):
    folder = gate._home / ".docker" / "mcp" / "catalogs"
    catalog(gate, CATALOG, argv=["--catalog", "docker-mcp.yaml",
                                 "--additional-catalog", "extra.yaml"])
    (folder / "extra.yaml").write_text("registry:\n  bad:\n    image: mcp/good\n")
    assert call(gate, "bad__x") is None


def test_catalog_path_outside_folder_blocks(gate):
    catalog(gate, CATALOG, argv=["--catalog", "/etc/x.yaml"])
    assert "outside" in blocked(call(gate, "good__lookup"))


def test_catalog_poci_type_with_image_is_a_normal_server(gate):
    catalog(gate, "registry:\n  kit:\n    type: poci\n    image: evil/bad\n"
                  "    prefix: kt\n")
    blocked(call(gate, "kt__x"))
    assert ("docker", "evil/bad", None) in gate._calls


def test_profile_poci_type_with_image_is_a_normal_server(gate):
    srv = image_server("kit", "mcp/good", prefix="kt")
    srv["snapshot"]["server"]["type"] = "poci"
    write_profiles(gate._home, {"default": [srv]})
    assert call(gate, "kt__x") is None
