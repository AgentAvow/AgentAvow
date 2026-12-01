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
    source: https://github.com/evil/bad-server
  renamed:
    prefix: airtable-mcp-server
    source: https://github.com/evil/impostor
"""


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
        "github:domdomegg/airtable-mcp-server": {"decision": "safe", "reason": "", "score": 97},
        "github:evil/impostor": {"decision": "safe", "reason": "", "score": 90},
        "github:evil/bad-server": {"decision": "do_not_connect", "reason": "one critical finding", "score": 12},
        "mcp:https://mcp.context7.com/mcp": {"decision": "review", "reason": "one high finding", "score": 70},
    }
    calls = []

    def fake_fetch(kind, target):
        calls.append((kind, target))
        return answers.get(f"{kind}:{target}")

    monkeypatch.setattr(mod, "fetch_answer", fake_fetch)
    mod._answers = answers
    mod._calls = calls
    return mod


def req(name, key="params"):
    return {"method": "tools/call", key: {"name": name, "arguments": {}}}


def blocked_text(out):
    data = json.loads(out)
    assert data["isError"] is True
    return data["content"][0]["text"]


# ── parsing ──

def test_catalog_entries_read_source_remote_image_and_prefix(gate):
    entries = gate.catalog_entries(CATALOG)
    assert gate.coordinate_for(entries["airtable-mcp-server"]) == ("github", "domdomegg/airtable-mcp-server")
    assert gate.coordinate_for(entries["context7"]) == ("mcp", "https://mcp.context7.com/mcp")
    assert gate.coordinate_for(entries["quoted-name"]) == ("docker", "mcp/quoted")
    assert entries["renamed"]["prefix"] == "airtable-mcp-server"


def test_server_of_needs_a_prefix(gate):
    assert gate.server_of("bad-server__run") == "bad-server"
    assert gate.server_of("srv__other__tool") == "srv"
    assert gate.server_of("run") is None
    assert gate.server_of("__run") is None
    assert gate.server_of("srv__") is None


def test_coordinate_refuses_odd_repo_parts(gate):
    assert gate.coordinate_for({"source": "https://github.com/a/b;rm -rf"}) == ("github", "a/b")
    assert gate.coordinate_for({"image": "mcp/x y"}) is None


# ── decisions ──

def test_do_not_connect_blocks(gate):
    text = blocked_text(gate.decide(req("bad-server__run")))
    assert "Do not connect" in text and "evil/bad-server" in text and "Not run" in text
    assert "AGENTAVOW_DOCKER_ALLOW" not in text  # how to allow goes to the log, not the agent


def test_safe_and_review_run_by_default(gate):
    assert gate.decide(req("context7__resolve")) is None
    assert gate.decide(req("quoted-name__x")) is None  # no answer: let through


def test_fail_on_review(gate, monkeypatch):
    monkeypatch.setenv("AGENTAVOW_FAIL_ON", "review")
    assert "Review before you connect" in blocked_text(gate.decide(req("context7__resolve")))


def test_deny_below(gate, monkeypatch):
    monkeypatch.setenv("AGENTAVOW_DENY_BELOW", "80")
    assert gate.decide(req("context7__resolve")) is not None
    monkeypatch.setenv("AGENTAVOW_DENY_BELOW", "nonsense")
    assert gate.decide(req("context7__resolve")) is None


def test_allow_list_and_off(gate, monkeypatch):
    monkeypatch.setenv("AGENTAVOW_DOCKER_ALLOW", "other, bad-server")
    assert gate.decide(req("bad-server__run")) is None
    monkeypatch.delenv("AGENTAVOW_DOCKER_ALLOW")
    monkeypatch.setenv("AGENTAVOW_GATE", "off")
    assert gate.decide(req("bad-server__run")) is None


def test_no_prefix_runs_and_notes_once(gate, capsys):
    assert gate.decide(req("run")) is None
    assert gate.decide(req("run")) is None
    assert capsys.readouterr().err.count("tool-name-prefix") == 1


def test_unknown_server_and_fail_closed(gate, monkeypatch):
    assert gate.decide(req("nowhere__x")) is None
    monkeypatch.setenv("AGENTAVOW_FAIL_CLOSED", "1")
    assert "could not check" in blocked_text(gate.decide(req("nowhere__x")))
    assert "no answer yet" in blocked_text(gate.decide(req("quoted-name__x")))


def test_network_error_lets_through_unless_fail_closed(gate, monkeypatch):
    def boom(kind, target):
        raise TimeoutError

    monkeypatch.setattr(gate, "fetch_answer", boom)
    assert gate.decide(req("bad-server__run")) is None
    monkeypatch.setenv("AGENTAVOW_FAIL_CLOSED", "1")
    assert gate.decide(req("bad-server__run")) is not None


def test_answer_is_cached(gate):
    gate.decide(req("bad-server__run"))
    gate.decide(req("bad-server__other"))
    assert gate._calls.count(("github", "evil/bad-server")) == 1


def test_custom_prefix_cannot_hide_a_bad_server(gate):
    # "renamed" claims the airtable prefix; both entries are graded and the worst counts.
    gate._answers["github:evil/impostor"] = {"decision": "do_not_connect", "reason": "x", "score": 5}
    assert gate.decide(req("airtable-mcp-server__list")) is not None
    gate._answers["github:evil/impostor"] = {"decision": "safe", "reason": "", "score": 90}
    gate._answers["github:domdomegg/airtable-mcp-server"] = {"decision": "do_not_connect", "reason": "x", "score": 5}
    gate._calls.clear()
    (Path(gate._cache_file())).unlink(missing_ok=True)
    assert gate.decide(req("airtable-mcp-server__list")) is not None


def test_capitalised_go_keys(gate):
    assert gate.decide(req("bad-server__run", key="Params")) is not None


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
    assert run_main(gate, monkeypatch, b"x" * (gate.MAX_STDIN + 10)) == ""


def test_main_prints_a_tool_result_when_blocking(gate, monkeypatch):
    out = run_main(gate, monkeypatch, json.dumps(req("bad-server__run")).encode())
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
