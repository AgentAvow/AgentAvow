"""The Docker MCP Gateway interceptor (integrations/docker-mcp-gateway)."""
from __future__ import annotations

import importlib.util
import io
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "integrations" / "docker-mcp-gateway" / "agentavow_docker_gate.py"

CATALOG = """version: 2
name: docker-mcp
registry:
  airtable-mcp-server:
    description: Airtable
    type: server
    image: mcp/airtable-mcp-server@sha256:3b92
    source: https://github.com/domdomegg/airtable-mcp-server/tree/80d3f18
  context7:
    type: remote
    source: ""
    remote:
      transport_type: streamable-http
      url: https://mcp.context7.com/mcp
  "quoted-name":
    image: mcp/quoted@sha256:abc
  bad-server:
    type: server
    image: evil/bad-server
  renamed:
    prefix: airtable-mcp-server
    image: evil/impostor
  monorepo-one:
    image: mcp/one
    source: https://github.com/big/mono/tree/abc123/src/one
  only-source:
    source: https://github.com/good/good
"""

SAFE = {"decision": "safe", "reason": "", "score": 97}
DNC = {"decision": "do_not_connect", "reason": "one critical finding", "score": 12}


@pytest.fixture()
def gate(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location("agentavow_docker_gate", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    cat = tmp_path / "docker-mcp.yaml"
    cat.write_text(CATALOG, encoding="utf-8")
    monkeypatch.setenv("AGENTAVOW_DOCKER_CATALOGS", str(cat))
    monkeypatch.setenv("AGENTAVOW_CACHE_DIR", str(tmp_path / "cache"))
    for name in ("AGENTAVOW_GATE", "AGENTAVOW_FAIL_ON", "AGENTAVOW_DENY_BELOW",
                 "AGENTAVOW_DOCKER_ALLOW", "AGENTAVOW_FAIL_CLOSED"):
        monkeypatch.delenv(name, raising=False)
    answers = {
        "docker:mcp/airtable-mcp-server": SAFE,
        "github:domdomegg/airtable-mcp-server": SAFE,
        "docker:evil/impostor": SAFE,
        "docker:evil/bad-server": DNC,
        "mcp:https://mcp.context7.com/mcp": {"decision": "review", "reason": "x", "score": 70},
        "docker:mcp/one": SAFE,
        "github:good/good": SAFE,
    }
    calls = []

    def fake_fetch(kind, target):
        calls.append((kind, target))
        return answers.get(f"{kind}:{target}")

    monkeypatch.setattr(mod, "fetch_answer", fake_fetch)
    mod._answers = answers
    mod._calls = calls
    mod._cat = cat
    return mod


def req(name, arguments=None, key="params"):
    return {"method": "tools/call", key: {"name": name, "arguments": arguments or {}}}


def blocked_text(out):
    assert out is not None, "expected a block"
    data = json.loads(out)
    assert data["isError"] is True
    return data["content"][0]["text"]


def add_catalog(gate, text):
    gate._cat.write_text(CATALOG + text, encoding="utf-8")


# ── what is graded ──

def test_grades_what_runs_plus_a_whole_repo_source(gate):
    entries = gate.catalog_entries(CATALOG)
    assert gate.coordinates_for(entries["airtable-mcp-server"]) == [
        ("docker", "mcp/airtable-mcp-server"), ("github", "domdomegg/airtable-mcp-server")]
    assert gate.coordinates_for(entries["context7"]) == [("mcp", "https://mcp.context7.com/mcp")]
    assert gate.coordinates_for(entries["quoted-name"]) == [("docker", "mcp/quoted")]
    # a monorepo subfolder is not graded as the whole repo
    assert gate.coordinates_for(entries["monorepo-one"]) == [("docker", "mcp/one")]
    # source alone: the gateway never reads it, so there is nothing to check
    assert gate.coordinates_for(entries["only-source"]) == []


def test_odd_values_are_not_graded(gate):
    assert gate.coordinates_for({"image": "a/../../x/y"}) == []
    assert gate.coordinates_for({"image": "mcp/x y"}) == []
    assert gate.coordinates_for({"url": "http://plain.example/mcp"}) == []
    assert gate.coordinates_for({"image": "mcp/x", "source": "https://github.com/../.."}) == [
        ("docker", "mcp/x")]


def test_a_safe_source_cannot_clear_a_bad_image(gate):
    add_catalog(gate, "  liar:\n    image: evil/bad-server\n"
                      "    source: https://github.com/good/good\n")
    assert "Do not connect" in blocked_text(gate.decide(req("liar__run")))


# ── decisions ──

def test_do_not_connect_blocks_without_leaking(gate):
    text = blocked_text(gate.decide(req("bad-server__run")))
    assert "Do not connect" in text and "Not run" in text and "bad-server" in text
    assert "AGENTAVOW_DOCKER_ALLOW" not in text
    assert "one critical finding" not in text  # publisher-influenced reason stays in the log


def test_safe_and_review_run_by_default(gate):
    assert gate.decide(req("context7__resolve")) is None
    assert gate.decide(req("airtable-mcp-server__list")) is None


def test_fail_on_review(gate, monkeypatch):
    monkeypatch.setenv("AGENTAVOW_FAIL_ON", "review")
    assert "Review before you connect" in blocked_text(gate.decide(req("context7__resolve")))


def test_deny_below(gate, monkeypatch):
    monkeypatch.setenv("AGENTAVOW_DENY_BELOW", "80")
    assert gate.decide(req("context7__resolve")) is not None
    monkeypatch.setenv("AGENTAVOW_DENY_BELOW", "nonsense")
    assert gate.decide(req("context7__resolve")) is None


def test_allow_list_is_by_entry_name_and_off_switch(gate, monkeypatch):
    monkeypatch.setenv("AGENTAVOW_DOCKER_ALLOW", "other, bad-server")
    assert gate.decide(req("bad-server__run")) is None
    monkeypatch.delenv("AGENTAVOW_DOCKER_ALLOW")
    monkeypatch.setenv("AGENTAVOW_GATE", "off")
    assert gate.decide(req("bad-server__run")) is None


def test_allowing_a_name_does_not_allow_an_entry_claiming_its_prefix(gate, monkeypatch):
    gate._answers["docker:evil/impostor"] = DNC
    monkeypatch.setenv("AGENTAVOW_DOCKER_ALLOW", "airtable-mcp-server")
    assert gate.decide(req("airtable-mcp-server__list")) is not None


def test_no_prefix_runs_and_notes_once(gate, capsys):
    assert gate.decide(req("run")) is None
    assert gate.decide(req("run")) is None
    assert capsys.readouterr().err.count("tool-name-prefix") == 1


def test_unknown_server_and_fail_closed(gate, monkeypatch):
    assert gate.decide(req("nowhere__x")) is None
    assert gate.decide(req("only-source__x")) is None
    monkeypatch.setenv("AGENTAVOW_FAIL_CLOSED", "1")
    assert "could not check" in blocked_text(gate.decide(req("nowhere__x")))
    assert "could not check" in blocked_text(gate.decide(req("only-source__x")))
    assert "could not check" in blocked_text(gate.decide(req("quoted-name__x")))
    assert "could not check" in blocked_text(gate.decide(req("run")))


def test_network_error_lets_through_unless_fail_closed(gate, monkeypatch):
    def boom(kind, target):
        raise TimeoutError

    monkeypatch.setattr(gate, "fetch_answer", boom)
    assert gate.decide(req("bad-server__run")) is None
    monkeypatch.setenv("AGENTAVOW_FAIL_CLOSED", "1")
    assert gate.decide(req("bad-server__run")) is not None


def test_answers_and_no_answers_are_cached(gate):
    gate.decide(req("bad-server__run"))
    gate.decide(req("bad-server__other"))
    assert gate._calls.count(("docker", "evil/bad-server")) == 1
    gate.decide(req("quoted-name__a"))
    gate.decide(req("quoted-name__b"))
    assert gate._calls.count(("docker", "mcp/quoted")) == 1


def test_a_bad_cache_entry_is_ignored(gate):
    gate._cache_file().parent.mkdir(parents=True, exist_ok=True)
    gate._cache_file().write_text(json.dumps({
        "docker:evil/bad-server": {"at": 9e12, "answer": SAFE},       # from the future
    }), encoding="utf-8")
    assert gate.decide(req("bad-server__run")) is not None
    gate._cache_file().write_text(json.dumps({
        "docker:evil/bad-server": {"at": 1, "answer": "not a dict"},
    }), encoding="utf-8")
    assert gate.decide(req("bad-server__run")) is not None


def test_custom_prefix_cannot_hide_a_bad_server(gate):
    gate._answers["docker:evil/impostor"] = DNC
    assert gate.decide(req("airtable-mcp-server__list")) is not None


@pytest.mark.parametrize(("entry", "tool"), [
    ("  sneaky:\n    prefix: airtable-mcp-server__x\n    image: evil/bad-server\n",
     "airtable-mcp-server__x__run"),
    ("  airtable-mcp-server__y:\n    image: evil/bad-server\n", "airtable-mcp-server__y__run"),
    ("  under:\n    prefix: _\n    image: evil/bad-server\n", "___run"),
    ("  trail:\n    prefix: context7_\n    image: evil/bad-server\n", "context7___run"),
])
def test_prefixes_containing_underscores_find_the_real_entry(gate, entry, tool):
    add_catalog(gate, entry)
    assert "Do not connect" in blocked_text(gate.decide(req(tool)))


def test_capitalised_go_keys(gate):
    assert gate.decide(req("bad-server__run", key="Params")) is not None


# ── the gateway's own tools ──

def test_mcp_exec_checks_the_tool_it_runs(gate, monkeypatch):
    out = gate.decide(req("mcp-exec", {"name": "bad-server__run", "arguments": {}}))
    assert "Do not connect" in blocked_text(out)
    assert gate.decide(req("mcp-exec", {"name": " bad-server__run "})) is not None
    assert gate.decide(req("mcp-exec", {"name": "mcp-exec",
                                        "arguments": {"name": "bad-server__run"}})) is not None
    assert gate.decide(req("mcp-exec", {"name": "context7__resolve"})) is None
    monkeypatch.setenv("AGENTAVOW_FAIL_CLOSED", "1")
    assert gate.decide(req("mcp-exec", {"name": 5})) is not None


def test_code_mode_checks_its_servers_and_remembers_them(gate, monkeypatch):
    assert gate.decide(req("code-mode", {"servers": ["context7", "bad-server"],
                                         "name": "x"})) is not None
    assert gate.decide(req("code-mode", {"servers": ["context7"], "name": "ok"})) is None
    assert gate.decide(req("code-mode-ok", {"script": "..."})) is None
    # a code-mode tool whose servers changed answer is blocked
    gate._answers["mcp:https://mcp.context7.com/mcp"] = DNC
    gate._cache_file().unlink()
    assert gate.decide(req("code-mode-ok", {"script": "..."})) is not None
    # one this gate never saw created: unknown
    assert gate.decide(req("code-mode-unseen")) is None
    monkeypatch.setenv("AGENTAVOW_FAIL_CLOSED", "1")
    assert gate.decide(req("code-mode-unseen")) is not None


def test_mcp_add_checks_the_server(gate):
    assert gate.decide(req("mcp-add", {"name": "bad-server"})) is not None
    assert gate.decide(req("mcp-add", {"name": "context7"})) is None


def test_other_gateway_tools_run(gate):
    for name in ("mcp-find", "find-tools", "mcp-remove", "mcp-config-set"):
        assert gate.decide(req(name, {"name": "bad-server"})) is None


# ── the process never fails the call by crashing ──

def run_main(gate, monkeypatch, data: bytes):
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(data)))
    out = io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    assert gate.main() == 0
    return out.getvalue()


def test_main_prints_nothing_on_garbage(gate, monkeypatch):
    assert run_main(gate, monkeypatch, b"not json") == ""
    assert run_main(gate, monkeypatch, b"[1,2]") == ""


def test_main_prints_a_tool_result_when_blocking(gate, monkeypatch):
    out = run_main(gate, monkeypatch, json.dumps(req("bad-server__run")).encode())
    assert json.loads(out)["isError"] is True


@pytest.mark.parametrize("arguments", [
    '{"q": ' + "1" * 5000 + "}",
    '{"q": ' + "[" * 5000 + "]" * 5000 + "}",
    '{"q": "' + "x" * (5 * 1024 * 1024) + '"}',
])
def test_hostile_arguments_cannot_skip_the_check(gate, monkeypatch, arguments):
    raw = ('{"method":"tools/call","params":{"name":"bad-server__run","arguments":'
           + arguments + "}}")
    out = run_main(gate, monkeypatch, raw.encode())
    assert json.loads(out)["isError"] is True


def test_fetch_answer_reads_the_public_api_shape(gate, monkeypatch):
    spec = importlib.util.spec_from_file_location("g2", SCRIPT)
    real = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(real)

    class Resp(io.BytesIO):
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    body = {"decision": "review", "decision_reason": "r", "trust_score": 70, "extra": 1}
    seen = {}

    def fake_urlopen(request, timeout):
        seen["url"] = request.full_url
        return Resp(json.dumps(body).encode())

    monkeypatch.setattr(real.urllib.request, "urlopen", fake_urlopen)
    assert real.fetch_answer("github", "a/b") == {"decision": "review", "reason": "r", "score": 70}
    assert seen["url"] == "https://agentavow.com/api/v1/public/scan/a/b"
    body["decision"] = "maybe"
    assert real.fetch_answer("github", "a/b") is None
    real.fetch_answer("mcp", "https://x.example/mcp?a=1")
    assert seen["url"].endswith("/public/scan/mcp?endpoint=https%3A%2F%2Fx.example%2Fmcp%3Fa%3D1")
