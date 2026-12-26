"""What 0.7.0 brought over from the hosted connector at agentavow.com/mcp: MCP servers
by name, the answer in words with both scores, the adoption field and the watch line."""
from __future__ import annotations

import asyncio
import json
import os
import re

import pytest
from agentgraph_trust import server as srv

REVIEW = {"trust_score": 72, "trust_tier": "standard", "decision": "review",
          "decision_reason": "one high finding: undeclared network call",
          "findings": {"total": 1, "critical": 0, "high": 1, "items": [
              {"severity": "high", "name": "Undeclared network call",
               "file_path": "src/index.js:12"}]},
          "jws": "a.b.c"}
SAFE = {"trust_score": 92, "trust_tier": "trusted", "decision": "safe",
        "decision_reason": "nothing found"}
DNC = {"trust_score": 30, "decision": "do_not_connect",
       "decision_reason": "one critical finding: credential theft"}
ADOPTION = {"adoption_score_100": 58, "insufficient_data": False,
            "headline": {"count": 697642963, "unit": "downloads/wk"}}
CATALOG = {"rows": [
    {"name": "Fetchy", "full_name": "acme/fetchy",
     "endpoint_url": "https://mcp.fetchy.dev/mcp", "trust_score": 74},
]}
# How the live catalog names a hosted endpoint: by its URL.
DEEPWIKI_ROW = {"name": "https://mcp.deepwiki.com/mcp",
                "full_name": "https://mcp.deepwiki.com/mcp",
                "endpoint_url": "https://mcp.deepwiki.com/mcp", "trust_score": 74}


class Api:
    """A fake public API: answers by path, records every call."""

    def __init__(self, scan: dict, adoption: dict | None = None,
                 catalog: dict | None = None):
        self.scan, self.adoption, self.catalog = scan, adoption, catalog
        self.calls: list = []

    async def __call__(self, path, params=None):
        self.calls.append((path, params))
        if path == "/public/scan/adoption":
            if self.adoption is None:
                raise RuntimeError("no adoption")
            return self.adoption
        if path == "/public/scan-catalog":
            return self.catalog or {"rows": []}
        return self.scan

    def paths(self) -> list:
        return [p for p, _ in self.calls]


def _call(name: str, args: dict, api: Api, monkeypatch) -> dict:
    monkeypatch.setattr(srv, "_http_get", api)
    msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
           "params": {"name": name, "arguments": args}}
    return asyncio.run(srv._process_message(msg))["result"]


def _text(result: dict) -> str:
    return result["content"][0]["text"]


# ── MCP servers by name ─────────────────────────────────────────────────────────

def test_a_name_is_matched_against_the_catalog_then_scanned(monkeypatch):
    api = Api(SAFE, catalog=CATALOG)
    result = _call("scan_mcp_server", {"endpoint_url": "Fetchy"}, api, monkeypatch)
    assert api.calls[0] == ("/public/scan-catalog", {"surface": "mcp", "q": "Fetchy",
                                                     "limit": 8})
    assert api.calls[1] == ("/public/scan/mcp", {"endpoint": "https://mcp.fetchy.dev/mcp"})
    assert result["structuredContent"]["target"] == "https://mcp.fetchy.dev/mcp"
    assert "isError" not in result
    # Says which server the name was matched to, before the answer.
    first, second = _text(result).splitlines()[:2]
    assert first == ("Matched 'Fetchy' by name to Fetchy (https://mcp.fetchy.dev/mcp) "
                     "in the AgentAvow catalog. If that is not the server you connected, "
                     "pass its URL.")
    assert second.startswith("Safe to connect")
    assert result["structuredContent"]["matched_by_name"] == {
        "query": "Fetchy", "name": "Fetchy", "url": "https://mcp.fetchy.dev/mcp"}


def test_deepwiki_resolves_through_the_reviewed_list_without_the_catalog(monkeypatch):
    api = Api(SAFE, catalog={"rows": []})
    result = _call("scan_mcp_server", {"endpoint_url": "DeepWiki"}, api, monkeypatch)
    assert api.calls == [("/public/scan/mcp", {"endpoint": "https://mcp.deepwiki.com/mcp"})]
    assert "isError" not in result and _text(result).startswith("Safe to connect")
    api = Api(SAFE)
    _call("scan_mcp_server", {"endpoint_url": "Context7 MCP"}, api, monkeypatch)
    assert api.calls == [("/public/scan/mcp", {"endpoint": "https://mcp.context7.com/mcp"})]


def _resolve(name: str, rows: list, monkeypatch) -> tuple:
    monkeypatch.setattr(srv, "_http_get", Api(SAFE, catalog={"rows": rows}))
    return asyncio.run(srv._resolve_mcp_name(name))


def test_a_url_named_row_resolves_by_its_host_label(monkeypatch):
    assert _resolve("DeepWiki", [DEEPWIKI_ROW], monkeypatch) == (
        "https://mcp.deepwiki.com/mcp", [])
    other = {"name": "deepwiki-mirror", "endpoint_url": "https://mirror.example/mcp"}
    assert _resolve("deepwiki", [other, DEEPWIKI_ROW], monkeypatch)[0] == (
        "https://mcp.deepwiki.com/mcp")


def test_two_hosts_with_the_same_label_give_candidates(monkeypatch):
    rows = [DEEPWIKI_ROW, {"name": "https://www.deepwiki.org/mcp",
                           "endpoint_url": "https://www.deepwiki.org/mcp"}]
    url, cands = _resolve("DeepWiki", rows, monkeypatch)
    assert url is None and len(cands) == 2


@pytest.mark.parametrize("endpoint,label", [
    ("https://mcp.deepwiki.com/mcp", "deepwiki"),
    ("https://mcp.context7.com/mcp", "context7"),
    ("https://mcp.vercel.com", "vercel"),
    ("https://api.example.io/v1", "example"),
    ("https://www.foo.co.uk/mcp", ""),            # multi-part suffix
    ("https://deepwiki.vercel.app/mcp", ""),      # free subdomains
    ("https://deepwiki.smithery.ai/mcp", ""),
    ("https://deepwiki.github.io/mcp", ""),
    ("https://deepwiki.acme.workers.dev/mcp", ""),
    ("https://deep-wiki.com/mcp", ""),            # hyphen
    ("https://xn--deepwik-8ya.com/mcp", ""),      # punycode
    ("https://deepwikié.com/mcp", ""),       # IDN, é
    ("https://dееpwiki.com/mcp", ""),   # IDN, Cyrillic е
    ("http://mcp.deepwiki.com/mcp", ""),          # not https
    ("https://10.0.0.4/mcp", ""),
    ("https://localhost/mcp", ""),
    ("not a url", ""),
])
def test_host_label(endpoint, label):
    assert srv._host_label(endpoint) == label


@pytest.mark.parametrize("endpoint", [
    "https://deepwiki.vercel.app/mcp", "https://deepwiki.smithery.ai/mcp",
    "https://deepwiki.github.io/mcp", "https://deepwiki.acme.workers.dev/mcp",
    "https://deep-wiki.com/mcp", "https://xn--deepwik-8ya.com/mcp",
    "https://deepwikié.com/mcp", "https://dееpwiki.com/mcp",
    "https://www.deepwiki.co.uk/mcp",
])
def test_a_steered_host_falls_to_candidates(endpoint, monkeypatch):
    row = {"name": endpoint, "full_name": endpoint, "endpoint_url": endpoint}
    url, cands = _resolve("deepwiki", [row], monkeypatch)
    assert url is None and [c["endpoint_url"] for c in cands] == [endpoint]


@pytest.mark.parametrize("name,endpoint", [
    ("DeepWiki", "https://mcp.deepwiki.com/mcp"),
    ("context7", "https://mcp.context7.com/mcp"),
    ("Vercel", "https://mcp.vercel.com"),
])
def test_real_url_named_rows_still_resolve(name, endpoint, monkeypatch):
    row = {"name": endpoint, "full_name": endpoint, "endpoint_url": endpoint}
    assert _resolve(name, [row], monkeypatch) == (endpoint, [])


def test_a_url_scan_carries_no_name_match(monkeypatch):
    result = _call("scan_mcp_server", {"endpoint_url": "https://mcp.example.com/mcp"},
                   Api(SAFE), monkeypatch)
    assert "matched_by_name" not in result["structuredContent"]
    assert _text(result).startswith("Safe to connect")


@pytest.mark.parametrize("rows,query", [
    # one search hit that only contains the name: a candidate, not a match
    ([{"name": "fetchy-mirror", "endpoint_url": "https://m.example/mcp"}], "mirror"),
    ([{"name": "https://mcp.superfetchy.dev/mcp",
       "endpoint_url": "https://mcp.superfetchy.dev/mcp"}], "fetchy"),
    # full_name must equal the name after its '/', not merely end with it
    ([{"name": "x", "full_name": "acme/super-fetchy",
       "endpoint_url": "https://x.example/mcp"}], "fetchy"),
])
def test_a_partial_match_is_never_scanned(rows, query, monkeypatch):
    api = Api(SAFE, catalog={"rows": rows})
    result = _call("scan_mcp_server", {"endpoint_url": query}, api, monkeypatch)
    assert api.paths() == ["/public/scan-catalog"] and result["isError"] is True
    assert rows[0]["endpoint_url"] in _text(result)


@pytest.mark.parametrize("raw,sent", [
    ("mcp.example.com/mcp?api_key=sk-abcdefghijklmnopqrstuv1234",
     "https://mcp.example.com/mcp"),
    ("mcp:https://host.example.com/mcp?token=abc", "https://host.example.com/mcp"),
    ("mcp.example.com", "https://mcp.example.com"),
    ("user:pw@mcp.example.com/mcp#frag", "https://mcp.example.com/mcp"),
])
def test_a_url_without_https_is_cut_and_never_searched(raw, sent, monkeypatch):
    api = Api(SAFE, catalog=CATALOG)
    _call("scan_mcp_server", {"endpoint_url": raw}, api, monkeypatch)
    assert api.calls == [("/public/scan/mcp", {"endpoint": sent})]


@pytest.mark.parametrize("raw", [
    "wss://host.example/mcp?token=abc",
    "ftp://host.example/mcp?key=abc",
    "vercel/next.js",
    "@scope/pkg",
    "sk-proj-Ab3dEfGhIjKlMnOpQrSt1",
    "notion ghp_abcdefghijkl1234",
    "mcp.example.com/u/123e4567-e89b-12d3-a456-426614174000",
    "https://tools.acme.corp/mcp",
    "https://192.168.1.9/mcp",
    "localhost:8080/mcp",
])
def test_nothing_raw_reaches_the_api(raw, monkeypatch):
    api = Api(SAFE, catalog=CATALOG)
    result = _call("scan_mcp_server", {"endpoint_url": raw}, api, monkeypatch)
    assert api.calls == [], api.calls
    assert result["isError"] is True and "Not sent" in _text(result)


KEY = "ghp_" + "Ab3" * 12


@pytest.mark.parametrize("tool,args", [
    ("scan_package", {"registry": "npm", "name": f"git+https://{KEY}@host.example.com/x"}),
    ("scan_package", {"registry": "npm", "name": "../private-thing"}),
    ("scan_package", {"registry": "npm", "name": "zod", "version": KEY}),
    ("scan_package", {"registry": "docker", "name": "registry.acme.corp/private-thing/app"}),
    ("scan_repo", {"repo": f"https://{KEY}@github.com/private-thing/x"}),
    ("scan_repo", {"repo": f"npm/{KEY}"}),
    ("scan_repo", {"owner": "acme", "repo": "x?token=private-thing"}),
])
def test_only_names_and_versions_reach_the_api(tool, args, monkeypatch):
    api = Api(SAFE)
    result = _call(tool, args, api, monkeypatch)
    assert api.calls == [] and result["isError"] is True
    assert KEY not in _text(result) and "private-thing" not in _text(result)


def test_docker_hubs_own_address_is_dropped(monkeypatch):
    api = Api(SAFE)
    _call("scan_package", {"registry": "docker", "name": "docker.io/library/nginx"},
          api, monkeypatch)
    assert "/public/scan/package/docker/library/nginx" in api.paths()


def test_a_known_vendor_connector_resolves_without_the_catalog(monkeypatch):
    api = Api(SAFE, catalog=CATALOG)
    _call("scan_mcp_server", {"endpoint_url": "Notion MCP"}, api, monkeypatch)
    assert api.paths() == ["/public/scan/mcp"]
    assert api.calls[0][1] == {"endpoint": "https://mcp.notion.com/mcp"}


def test_a_known_connector_with_no_endpoint_is_not_guessed(monkeypatch):
    api = Api(SAFE, catalog=CATALOG)
    result = _call("scan_mcp_server", {"endpoint_url": "Gmail"}, api, monkeypatch)
    assert api.calls == [] and result["isError"] is True
    assert "looks like the Gmail connector" in _text(result)
    assert "neither safe nor unsafe" in _text(result)


def test_an_unclear_name_lists_candidates_and_scans_nothing(monkeypatch):
    rows = {"rows": [
        {"name": "Weather A", "endpoint_url": "https://a.example/mcp", "trust_score": 80},
        {"name": "Weather B", "endpoint_url": "https://b.example/mcp"},
    ]}
    api = Api(SAFE, catalog=rows)
    result = _call("scan_mcp_server", {"endpoint_url": "weather"}, api, monkeypatch)
    assert api.paths() == ["/public/scan-catalog"]
    assert result["isError"] is True
    text = json.loads(_text(result))["error"]
    assert "https://a.example/mcp (AgentAvow 80/100)" in text
    assert "https://b.example/mcp" in text


def test_no_match_asks_for_the_url(monkeypatch):
    api = Api(SAFE)
    result = _call("scan_mcp_server", {"endpoint_url": "nothing like it"}, api, monkeypatch)
    assert api.paths() == ["/public/scan-catalog"] and result["isError"] is True
    assert "https endpoint URL" in _text(result)


def test_an_empty_endpoint_is_an_error(monkeypatch):
    api = Api(SAFE)
    result = _call("scan_mcp_server", {"endpoint_url": "  "}, api, monkeypatch)
    assert api.calls == [] and result["isError"] is True


# ── the answer in words, both scores ────────────────────────────────────────────

def test_the_text_leads_with_the_phrase_and_names_both_scores(monkeypatch):
    api = Api(REVIEW, adoption=ADOPTION)
    result = _call("scan_package", {"registry": "npm", "name": "chalk"}, api, monkeypatch)
    first = _text(result).splitlines()[0]
    assert first.startswith("Review before you connect — one high finding")
    assert "Trust 72/100" in first and "Adoption 58/100 (697.6M downloads/wk)" in first
    assert "Top finding: high: Undeclared network call (src/index.js:12)" in _text(result)
    struct = result["structuredContent"]
    assert struct["adoption"] == {"count": 697642963, "unit": "downloads/wk",
                                  "score_0_100": 58}
    assert json.loads(result["content"][-1]["text"]) == struct
    assert ("/public/scan/adoption", {"surface": "npm", "owner": "npm", "repo": "chalk"}) \
        in api.calls


def test_a_repo_asks_for_github_adoption(monkeypatch):
    api = Api(SAFE, adoption={"adoption_score_100": 55,
                              "headline": {"count": 144072, "unit": "stars"}})
    result = _call("scan_repo", {"repo": "vercel/next.js"}, api, monkeypatch)
    assert ("/public/scan/adoption", {"surface": "github", "owner": "vercel",
                                      "repo": "next.js"}) in api.calls
    assert "Adoption 55/100 (144.1k stars)" in _text(result)


def test_no_adoption_data_still_names_the_adoption_score(monkeypatch):
    result = _call("scan_package", {"registry": "pypi", "name": "x"}, Api(SAFE), monkeypatch)
    assert "Adoption: new (no established public data yet)." in _text(result)
    assert result["structuredContent"]["adoption"] is None
    result = _call("scan_mcp_server", {"endpoint_url": "https://mcp.example.com/mcp"},
                   Api(SAFE), monkeypatch)
    assert "Adoption: no public data for a hosted endpoint." in _text(result)


def test_a_hosted_mcp_server_does_not_ask_for_adoption(monkeypatch):
    api = Api(SAFE, adoption=ADOPTION)
    _call("scan_mcp_server", {"endpoint_url": "https://mcp.example.com/mcp"}, api,
          monkeypatch)
    assert api.paths() == ["/public/scan/mcp"]


def test_a_slow_adoption_lookup_never_holds_up_the_answer(monkeypatch):
    monkeypatch.setattr(srv, "_ADOPTION_TIMEOUT_S", 0.05)

    async def slow(path, params=None):
        if path == "/public/scan/adoption":
            await asyncio.sleep(5)
        return SAFE

    monkeypatch.setattr(srv, "_http_get", slow)
    out = asyncio.run(srv._handle_scan_package({"registry": "npm", "name": "chalk"}))
    assert out["decision"] == "safe" and out["adoption"] is None


def test_a_failed_scan_cancels_the_adoption_lookup(monkeypatch):
    seen: list = []

    async def failing(path, params=None):
        seen.append(path)
        if path == "/public/scan/adoption":
            await asyncio.sleep(5)
            return ADOPTION
        raise RuntimeError("boom")

    monkeypatch.setattr(srv, "_http_get", failing)
    out = asyncio.run(srv._handle_scan_package({"registry": "npm", "name": "chalk"}))
    assert set(out) == {"error"}


_BANNED = re.compile(r"letter grade|reputation|\bblocks?\b|\bblocked\b", re.I)


@pytest.mark.parametrize("body", [REVIEW, SAFE, DNC, {}])
def test_no_banned_words_in_the_answer(body, monkeypatch):
    result = _call("scan_package", {"registry": "npm", "name": "chalk"},
                   Api(body, adoption=ADOPTION), monkeypatch)
    assert not _BANNED.search(_text(result))


def test_no_banned_words_in_the_about_text():
    assert not _BANNED.search(srv._ABOUT)


def test_about_text_uses_the_current_answer_wording():
    """The about text doubles as the initialize instructions: AgentAvow checks a tool
    and the signed result is verified offline, never graded or recomputed."""
    assert not re.search(r"\bgrad(e|es|ed|ing)\b|recomput", srv._ABOUT, re.I)
    assert "verify it offline" in srv._ABOUT


# ── the watch line ──────────────────────────────────────────────────────────────

LEAD = "Get an email if this tool changes or its answer moves: Watch it → "


def test_review_gets_the_watch_line_once_a_day(monkeypatch):
    api = Api(REVIEW)
    first = _text(_call("scan_package", {"registry": "npm", "name": "chalk"}, api,
                        monkeypatch))
    line = first.split("\n\n")[-1]
    assert line == (LEAD + "https://agentavow.com/check/pkg/npm/chalk?watch=1"
                    "&utm_source=pypi-mcp&utm_medium=watch_line&utm_content=pypi-mcp")
    again = _text(_call("scan_package", {"registry": "npm", "name": "chalk"}, api,
                        monkeypatch))
    assert LEAD not in again
    other = _text(_call("scan_package", {"registry": "npm", "name": "other"}, api,
                        monkeypatch))
    assert LEAD in other
    state = json.loads((srv._state_dir() / "watch-shown.json").read_text())
    assert len(state) == 2


def test_the_line_comes_back_the_next_day(tmp_path):
    r = {"decision": "do_not_connect", "target_type": "npm",
         "report_url": "https://agentavow.com/check/pkg/npm/x"}
    assert srv._watch_line_once(r, now=0, folder=tmp_path)
    assert srv._watch_line_once(r, now=3600, folder=tmp_path) is None
    assert srv._watch_line_once(r, now=86400, folder=tmp_path)


def test_an_mcp_report_url_joins_the_tags_with_ampersand(monkeypatch):
    text = _text(_call("scan_mcp_server", {"endpoint_url": "https://mcp.example.com/mcp"},
                       Api(DNC), monkeypatch))
    assert (LEAD + "https://agentavow.com/check/mcp?endpoint=https%3A%2F%2Fmcp.example.com"
            "%2Fmcp&watch=1&utm_source=pypi-mcp") in text


@pytest.mark.parametrize("body", [SAFE, {"trust_score": 90, "decision": "safe"}])
def test_safe_gets_no_watch_line(body, monkeypatch):
    text = _text(_call("scan_package", {"registry": "npm", "name": "chalk"}, Api(body),
                       monkeypatch))
    assert LEAD not in text


def test_a_target_that_cannot_be_watched_gets_no_line(monkeypatch):
    text = _text(_call("scan_package", {"registry": "crates", "name": "serde"}, Api(REVIEW),
                       monkeypatch))
    assert LEAD not in text


def test_the_line_is_text_only(monkeypatch):
    result = _call("scan_package", {"registry": "npm", "name": "chalk"}, Api(REVIEW),
                   monkeypatch)
    assert "watch=1" not in json.dumps(result["structuredContent"])
    assert "watch=1" not in result["content"][-1]["text"]


def test_fails_closed_when_the_state_cannot_be_written(monkeypatch, tmp_path):
    blocker = tmp_path / "not-a-dir"
    blocker.write_text("x")
    monkeypatch.setattr(srv, "_state_dir", lambda: blocker / "agentavow-mcp")
    text = _text(_call("scan_package", {"registry": "npm", "name": "chalk"}, Api(REVIEW),
                       monkeypatch))
    assert LEAD not in text


def test_the_opt_out_turns_it_off(monkeypatch):
    monkeypatch.setenv("AGENTAVOW_NO_WATCH_LINE", "1")
    text = _text(_call("scan_package", {"registry": "npm", "name": "chalk"}, Api(REVIEW),
                       monkeypatch))
    assert LEAD not in text


@pytest.mark.parametrize("client,source", [
    ("claude-code", "claude-code"), ("cursor-vscode", "cursor"),
    ("Visual Studio Code", "vscode"), ("codex-mcp-client", "codex"),
    ("gemini-cli-mcp-client", "gemini"), ("claude-ai", "claude"),
    ("some-new-client", "pypi-mcp"), (None, "pypi-mcp"),
])
def test_utm_source_names_the_client(client, source, monkeypatch):
    init = {"jsonrpc": "2.0", "id": 0, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18",
                       **({"clientInfo": {"name": client}} if client else {})}}
    asyncio.run(srv._process_message(init))
    text = _text(_call("scan_package", {"registry": "npm", "name": "chalk"}, Api(REVIEW),
                       monkeypatch))
    assert f"watch=1&utm_source={source}&utm_medium=watch_line" in text


def test_the_state_dir_is_not_the_plugins(monkeypatch):
    monkeypatch.undo()  # the real function, not the conftest's temp folder
    path = srv._state_dir()
    assert path.name == "agentavow-mcp"
    assert os.path.join(".cache", "agentavow") + os.sep not in str(path) + os.sep
