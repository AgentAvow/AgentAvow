"""Every argument of every tool goes out only in the form that tool takes, and an answer never
repeats the rest. The test walks the tool list and the handlers' own code, so a new tool or a new
argument fails here until it has an example, and until its rule holds. No network."""
from __future__ import annotations

import ast
import inspect
import re
import textwrap
import urllib.parse

import pytest
from agentgraph_trust import server as srv
from test_any_server import ask  # noqa: F401 (a fixture)

UUID = "123e4567-e89b-12d3-a456-426614174000"
KEY = "ghp_0123456789abcdef0123456789abcdef0123"  # made up, as is the password below
PASSWORD = "pw-f00"

# One call per tool that works, and what of it must reach AgentAvow.
CALLS = {
    "scan_repo": ({"owner": "vercel", "repo": "next.js", "force": True}, "vercel/next.js"),
    "scan_package": ({"registry": "npm", "name": "chalk", "version": "5.3.0", "force": True},
                     "npm/chalk"),
    "scan_mcp_server": ({"endpoint_url": "https://mcp.vendor.com/mcp", "force": True},
                        "mcp.vendor.com"),
    "verify_trust": ({"entity_id": UUID, "min_trust": 0.5}, UUID),
    "check_interaction_safety": ({"target_entity_id": UUID, "interaction_type": "trade"}, UUID),
    "lookup_identity": ({"query": "did:web:agentgraph.co:agents:" + UUID}, UUID),
    "get_trust_badge": ({"entity_id": UUID}, UUID),
    "about_agentavow": ({}, ""),
}
# Other words a handler reads for one of its arguments.
OTHER_WORDS = {"scan_package": {"surface": "registry", "ecosystem": "registry"},
               "scan_mcp_server": {"endpoint": "endpoint_url", "url": "endpoint_url"},
               "check_interaction_safety": {"entity_id": "target_entity_id"}}
PASTED = [
    f"https://bob:{PASSWORD}@mcp.vendor.com/mcp", f"https://mcp.vendor.com/mcp?token={PASSWORD}",
    f"https://mcp.vendor.com/mcp#{PASSWORD}", f"mcp.vendor.com/mcp?token={PASSWORD}",
    f"bob:{PASSWORD}@vendor.com", f"bob:{PASSWORD}@vendor.com/a", f"token={PASSWORD}",
    f"did:web:bob:{PASSWORD}@vendor.com", f"did:web:vendor.com?token={PASSWORD}",
    f"https://mcp.vendor.com/{KEY}/mcp", f"mcp.vendor.com/{KEY}/mcp",
    f"git+https://{KEY}@github.com/owner/repo.git", f"{KEY}@github.com/owner/repo",
    KEY, f"Bearer {KEY}", f"npx -y tool --key {KEY}", f"did:web:vendor.com:{KEY}", f"did:key:{KEY}",
    f"owner/{KEY}", f"chalk@{KEY}", f"npm {KEY}"]


def names_read(code: str) -> set[str]:
    """The arguments a handler reads, by its own code. ``args`` may stand there only as
    ``args.get("name")``, ``args["name"]`` and ``_entity_id(args, "name")``: handed to anything
    else, looped over or kept under another name, it could carry what this file never sees."""
    function = ast.parse(textwrap.dedent(code)).body[0]
    assert [a.arg for a in ast.walk(function.args) if isinstance(a, ast.arg)] == ["args"]
    read, seen = set(), 0
    for node in ast.walk(function):
        words = None
        if isinstance(node, ast.Subscript) and is_args(node.value):
            words = [node.slice]
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if is_args(node.func.value) and node.func.attr == "get":
                words = node.args[:1]
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if node.func.id == "_entity_id" and node.args and is_args(node.args[0]):
                words = node.args[1:]
        if words is not None:
            assert words and all(isinstance(w, ast.Constant) and isinstance(w.value, str)
                                 for w in words), "the argument's name isn't written out"
            read |= {w.value for w in words}
            seen += 1
    uses = sum(is_args(node) for node in ast.walk(function))
    assert uses == seen, "args is used in another way than args.get, args[...] and _entity_id"
    return read


def is_args(node) -> bool:
    return isinstance(node, ast.Name) and node.id == "args"


def arguments(tool: str) -> set[str]:
    """What the tool list shows for the tool, and what its handler reads beside that."""
    schema = next(t for t in srv._TOOLS if t["name"] == tool)["inputSchema"]["properties"]
    return set(schema) | names_read(inspect.getsource(srv._HANDLERS[tool]))


@pytest.mark.parametrize("body", [
    "return helper(args)", "return helper(x=args)", "return await _http_get('/x', params=args)",
    "for k, v in args.items(): send(v)", "for k in args: send(args[k])", "return {**args}",
    "a = args; return a.get('x')", "return args.get(word)", "return args.pop('x')",
    "return _entity_id(args, *keys)", "return [args]", "return other(args, 'x')",
    "return (lambda a: a)(args)", "return f'{args}'"])
def test_a_handler_that_hides_an_argument_fails_here(body):
    with pytest.raises(AssertionError):
        names_read(f"async def _handle_new(args):\n    {body}")


def test_the_arguments_reach_only_the_handlers():
    """The one place that takes them from the message, and the one helper that is given them."""
    code = inspect.getsource(srv)
    assert code.count('"arguments"') == 1 and 'handler(params.get("arguments") or {})' in code
    taking = {f.name for f in ast.walk(ast.parse(code))
              if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef))
              and "args" in [a.arg for a in f.args.args]}
    assert taking == {h.__name__ for h in srv._HANDLERS.values()} | {"_entity_id"}


def test_every_tool_and_argument_has_an_example():
    tools = {t["name"] for t in srv._TOOLS}
    assert tools == set(srv._HANDLERS) == set(CALLS)
    for tool in tools:
        assert arguments(tool) == set(CALLS[tool][0]) | set(OTHER_WORDS.get(tool, {})), tool


def test_there_is_nothing_beside_the_tools():
    """No resources and no prompts: with the first of them this file needs rules for it."""
    assert srv._handle_initialize({"id": 1})["result"]["capabilities"] == {"tools": {}}
    code = inspect.getsource(srv._process_message)
    assert set(re.findall(r'method == "([^"]+)"', code)) == {
        "ping", "initialize", "notifications/initialized", "tools/list", "tools/call"}


@pytest.mark.parametrize("tool", sorted(CALLS))
def test_the_form_a_tool_takes_is_sent(ask, tool):  # noqa: F811
    args, sent = CALLS[tool]
    result, asked = ask(tool, args, {"trust_score": 90, "decision": "safe"})
    assert not result.get("isError") and (not args or any(sent in u for u in asked))


@pytest.mark.parametrize("tool, arg", [(t, a) for t in sorted(CALLS) for a in sorted(arguments(t))])
def test_anything_else_is_neither_sent_nor_repeated(ask, tool, arg):  # noqa: F811
    good = {k: v for k, v in CALLS[tool][0].items() if k != OTHER_WORDS.get(tool, {}).get(arg)}
    for pasted in PASTED:
        for text in (pasted, f"  {pasted}\n", [pasted], {"x": pasted}):
            result, asked = ask(tool, {**good, arg: text}, {"trust_score": 90, "decision": "safe"})
            for secret in (KEY, PASSWORD):
                assert secret.lower() not in f"{asked} {result}".lower(), (text, asked)


@pytest.mark.parametrize("tool, arg", [
    ("verify_trust", "entity_id"), ("get_trust_badge", "entity_id"),
    ("check_interaction_safety", "target_entity_id"), ("lookup_identity", "query")])
def test_not_sent_says_so(ask, tool, arg):  # noqa: F811
    for pasted in PASTED:
        result, asked = ask(tool, {**CALLS[tool][0], arg: pasted}, {})
        assert asked == [] and result["isError"] and "Not sent: " in result["content"][0]["text"]


NAMES = [
    "Fetchy", "Weather Bot", "@fetchy", "Bob's tool (beta)", "Über-Agent 2.0", "数据助手",
    "GPT-4o: research & notes", "🦞 ClawBot", "Bob’s tool", "“Quoted”", "Fetchy™", "[BOT] Fetchy",
    "Fetchy [beta]", "Who's there?", "Really?! Yes.", "(What next?)", "50% Bot", "100% / 0% Bot",
    "शोध सहायक", "مساعد الأبحاث", "नमस्ते क्‍ष", "연구 도우미", "ผู้ช่วยวิจัย" * 4, "調査アシスタント" * 5,
    "👩‍💻 Dev", "🏳️‍🌈 Pride Bot", "$$$ Trader", "*~ star ~*", "<agent>", "#1 Bot", "a" * 100,
    "claude-haiku-4-5-20251001-research-agent", "gpt-4.1-mini-2025-04-14-fine-tuned-helper",
    "llama-3-70b-instruct-q4km-2024-11", "ClaudeResearchAssistant2025", "Agent 007 (v1.2.3)"]
KEYS_IN_NAMES = [
    KEY, f"Bot {KEY}", f"🦞 {KEY}", f"“{KEY}”", f"[{KEY}]", f"(token {KEY})", UUID, f"Bot {UUID}",
    "12345678-2024-4111-8111-202411223344", "xoxb-12-34-abcDEF", "sk-proj-abc123def456ghi789jkl0",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl", "AKIAIOSFODNN7EXAMPLE", "a1b2" * 8,
    "a1b2c3d4e5f6g7h8", "abcd12-ef34gh-ij56kl-mn78op", "ABCD-1234-EFGH-5678-IJKL-9012",
    "ab-12-cd-34-ef-56-gh-78-ij-90-kl-12-mn", "%2567hp_Zq9"]


@pytest.mark.parametrize("name", [
    *NAMES, "vercel/next.js", "did:web:example.com", "did:web:example.com%3A8443:a",
    "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
    "did:web:agentgraph.co:entities:" + UUID])
def test_a_name_or_a_did_is_looked_up(ask, name):  # noqa: F811
    result, asked = ask("lookup_identity", {"query": name}, {"entities": []})
    assert not result.get("isError") and len(asked) == 1
    query = dict(urllib.parse.parse_qsl(asked[0].split("?", 1)[1]))
    assert query["uri" if name.startswith("did:") else "q"] == name


@pytest.mark.parametrize("name", NAMES)
def test_a_server_of_any_name_is_searched_for(ask, name):  # noqa: F811
    result, asked = ask("scan_mcp_server", {"endpoint_url": name}, {"rows": []})
    assert "could not match" in result["content"][0]["text"] and len(asked) == 1
    assert dict(urllib.parse.parse_qsl(asked[0].split("?", 1)[1]))["q"] == name


@pytest.mark.parametrize("tool, arg", [("lookup_identity", "query"),
                                       ("scan_mcp_server", "endpoint_url")])
def test_a_key_in_a_name_is_neither_sent_nor_repeated(ask, tool, arg):  # noqa: F811
    for text in [*KEYS_IN_NAMES, "Bot\nx", "Bot x", "Bot ‮ x", "Bot\x1b[0m", "a" * 201,
                 "Bot ?token", "Bot a=b", "Bot\\x", "Bot a@b", "see vendor.com/k", "x //y"]:
        result, asked = ask(tool, {arg: text}, {"entities": [], "rows": []})
        assert result.get("isError") and asked == [] and text not in str(result), (text, asked)


def test_the_tool_list_refuses_no_name():
    """A client that checks the input against the tool list must let every name through."""
    query = next(t for t in srv._TOOLS if t["name"] == "lookup_identity")[
        "inputSchema"]["properties"]["query"]
    assert "pattern" not in query and query["maxLength"] == 200


@pytest.mark.parametrize("version, ok", [
    ("5.3.0", True), ("2.0.0-rc.1+build.5", True), ("1!2.0", True), ("latest", True),
    ("sha256:" + "a1" * 32, True), ("1.2@sha256:" + "a1" * 32, True),
    ("bob:pw-f00@vendor.com", False), ("1.0@x", False), ("sha256:short", False)])
def test_a_version_holds_no_login(version, ok):
    assert srv._version(version) is ok
