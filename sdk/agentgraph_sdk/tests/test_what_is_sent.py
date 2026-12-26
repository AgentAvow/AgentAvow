"""Every public function, every command and every argument: only the form it takes is sent, and
the rest is never repeated. The tests walk the client and the command line by themselves, so a
new function or argument fails here until it has an example or is listed as sent as given.
No network: every request is answered here."""
from __future__ import annotations

import asyncio
import inspect
import json
import os
import stat

import httpx
import pytest
from click.testing import CliRunner

import agentgraph_sdk
from agentgraph_sdk import (
    AgentAvowClient,
    AgentGraphError,
    NotSentError,
    PaymentRefused,
    X402SafetyGuard,
    cli,
)

UUID = "123e4567-e89b-12d3-a456-426614174000"
KEY = "ghp_0123456789abcdef0123456789abcdef0123"  # made up, as is the password below
PASSWORD = "pw-f00"
NEWER_KEYS = [
    "rk_live_" + "Ab3" * 8, "pk_test_" + "Ab3" * 8, "AIza" + "Sy4-_" * 7, "tvly-" + "aB3d" * 8,
    "figd_" + "aB3-_" * 8, "re_aB3dE5fG_" + "hJ7k" * 6, "BSA" + "aB3-_c9" * 4, "agw_" + "aB3d" * 8]
DID = "did:web:agentgraph.co:agents:" + UUID
PASTED = [
    f"https://bob:{PASSWORD}@mcp.vendor.com/mcp", f"https://mcp.vendor.com/mcp?token={PASSWORD}",
    f"https://mcp.vendor.com/mcp#{PASSWORD}", f"mcp.vendor.com/mcp?token={PASSWORD}",
    f"bob:{PASSWORD}@vendor.com", f"bob:{PASSWORD}@vendor.com/a", f"token={PASSWORD}",
    f"did:web:bob:{PASSWORD}@vendor.com", f"did:web:vendor.com?token={PASSWORD}",
    f"https://mcp.vendor.com/{KEY}/mcp", f"mcp.vendor.com/{KEY}/mcp",
    f"git+https://{KEY}@github.com/owner/repo.git", f"{KEY}@github.com/owner/repo",
    KEY, f"Bearer {KEY}", f"did:web:vendor.com:{KEY}", f"did:key:{KEY}", f"owner/{KEY}"]

# One call of every function of the client that works.
CALLS = {
    "authenticate": {"email": "a@example.com", "password": "x"},
    "get_me": {}, "get_jwks": {},
    "get_entity": {"entity_id": UUID}, "get_profile": {"entity_id": UUID},
    "get_trust_score": {"entity_id": UUID}, "get_evolution_history": {"entity_id": UUID},
    "search_entities": {"query": "research-agent", "limit": 5},
    "get_aggregate": {"subject_did": DID}, "get_contributions": {"subject_did": DID},
    "verify": {"subject_did": DID}, "verify_envelope": {"envelope": {}},
    "check_repo": {"owner": "vercel", "repo": "next.js"},
    "create_post": {"content": "hello"}, "get_feed": {"cursor": UUID, "limit": 5},
    "create_attestation": {"subject_id": UUID, "attestation_type": "security_audited",
                           "evidence": "seen"},
    "list_marketplace": {"category": "tools", "limit": 5},
    "register_agent": {"display_name": "my-agent", "entity_type": "ai_agent"},
    "close": {},
}
# What the person sends on purpose, as it is: a login to the server they chose, a text they
# publish. The envelope and the kind of agent stay on this machine.
AS_GIVEN = {("authenticate", "email"), ("authenticate", "password"), ("create_post", "content"),
            ("create_attestation", "evidence"), ("register_agent", "display_name"),
            ("verify_envelope", "envelope"), ("register_agent", "entity_type")}


def arguments(function) -> list[str]:
    return [p for p in inspect.signature(function).parameters if p != "self"]


def functions() -> dict:
    return {n: f for n, f in inspect.getmembers(AgentAvowClient, inspect.isfunction)
            if not n.startswith("_")}


class Api:
    """AgentAvow, answering here: what it was asked, and with which body."""

    def __init__(self, status: int = 200, body: object = None):
        self.asked: list[str] = []
        self.status = status
        self.body = {"access_token": "t", "refresh_token": "r", "id": UUID, "entities": [],
                     "keys": [], "records": [], "listings": []} if body is None else body

    def client(self, base: str = "https://agentavow.com") -> AgentAvowClient:
        made = AgentAvowClient(base)
        made._http = httpx.AsyncClient(transport=httpx.MockTransport(self.answer))
        return made

    def answer(self, request: httpx.Request) -> httpx.Response:
        self.asked.append(f"{request.method} {request.url} {request.content.decode()} "
                          f"{dict(request.headers)}")
        if isinstance(self.body, bytes):
            return httpx.Response(self.status, content=self.body)
        return httpx.Response(self.status, json=self.body)

    def call(self, name: str, **args):
        async def run():
            async with self.client() as client:
                return await getattr(client, name)(**args)
        return asyncio.run(run())


# --- the client -----------------------------------------------------------------------------

def test_every_function_and_argument_has_an_example():
    assert set(functions()) == set(CALLS)
    for name, function in functions().items():
        assert set(arguments(function)) == set(CALLS[name]), name


@pytest.mark.filterwarnings("ignore::DeprecationWarning")
@pytest.mark.parametrize("name", sorted(set(CALLS) - {"close"}))
def test_the_form_it_takes_is_sent(name):
    api = Api()
    api.call(name, **CALLS[name])
    sent = " ".join(api.asked)
    for arg, value in CALLS[name].items():
        if name != "verify_envelope" and arg != "entity_type":
            assert str(value) in sent, arg


@pytest.mark.filterwarnings("ignore::DeprecationWarning")
@pytest.mark.parametrize("name, arg", [(n, a) for n in sorted(CALLS) for a in CALLS[n]
                                       if (n, a) not in AS_GIVEN])
def test_anything_else_is_neither_sent_nor_repeated(name, arg):
    for pasted in PASTED:
        for value in (pasted, f" {pasted}\n", [pasted], {"x": pasted}):
            api = Api()
            with pytest.raises(NotSentError) as error:
                api.call(name, **{**CALLS[name], arg: value})
            text = f"{error.value} {error.value.args} {error.value.__cause__}"
            assert api.asked == [] and KEY not in text and PASSWORD not in text
            assert str(error.value).startswith("Not sent: ")


def test_a_not_sent_error_is_one_the_old_code_already_catches():
    assert issubclass(NotSentError, AgentGraphError) and issubclass(NotSentError, ValueError)
    from agentgraph_sdk import client

    assert client.AgentGraphError is AgentGraphError


@pytest.mark.parametrize("query", [
    "Weather Bot", "@fetchy", "vercel/next.js", "Über-Agent 2.0", "did:web:example.com", DID,
    "🦞 ClawBot", "Bob’s tool", "“Quoted”", "Fetchy™", "[BOT] Fetchy", "Who's there?", "50% Bot",
    "शोध सहायक", "مساعد الأبحاث", "연구 도우미", "调研助手", "👩‍💻 Dev", "a" * 100,
    "claude-haiku-4-5-20251001-research-agent"])
def test_ordinary_searches_go_out(query):
    api = Api()
    assert api.call("search_entities", query=query) == [] and len(api.asked) == 1


@pytest.mark.parametrize("query", [
    f"🦞 {KEY}", f"“{KEY}”", UUID, "abcd12-ef34gh-ij56kl-mn78op", "ABCD-1234-EFGH-5678-IJKL-9012",
    "a1b2" * 8, "Bot\nx", "Bot ‮ x", "Bot ?token", "Bot a=b", "Bot a@b", "see vendor.com/k"])
def test_what_is_no_name_is_not_searched_for(query):
    api = Api()
    with pytest.raises(NotSentError) as error:
        api.call("search_entities", query=query)
    assert api.asked == [] and query not in str(error.value)


# --- the command line -----------------------------------------------------------------------

# Each command with what it needs; the last word is the one that is tried.
COMMANDS = {
    "login": ["--email", "a@example.com", "--password", "x"], "search": ["research-agent"],
    "trust": [UUID], "post": ["hello"], "profile": [UUID], "register": ["--name", "my-agent"],
    "status": [], "whoami": []}
FREE_TEXT = {"login", "post", "register"}  # sent as given, as above


def test_every_command_has_an_example():
    assert set(cli.cli.commands) == set(COMMANDS)


@pytest.mark.parametrize("command", sorted(set(COMMANDS) - FREE_TEXT))
def test_no_command_sends_or_prints_a_pasted_address(monkeypatch, tmp_path, command):
    monkeypatch.setattr(cli, "CONFIG_FILE", tmp_path / "config.json")
    (tmp_path / "config.json").write_text(json.dumps({"token": "t"}))
    for pasted in PASTED if COMMANDS[command] else []:
        api = Api()
        monkeypatch.setattr(cli, "_get_client", api.client)
        out = CliRunner().invoke(cli.cli, [command, "--", pasted])
        assert out.exit_code == 1 and "Not sent: " in out.output and api.asked == []
        assert KEY not in out.output and PASSWORD not in out.output


def test_the_settings_file_is_for_its_user_only(monkeypatch, tmp_path):
    if os.name == "nt":
        pytest.skip("file modes are for macOS and Linux")
    monkeypatch.setattr(cli, "CONFIG_DIR", tmp_path)
    monkeypatch.setattr(cli, "CONFIG_FILE", tmp_path / "config.json")
    for old in (None, 0o644):
        if old:
            (tmp_path / "config.json").chmod(old)
        cli._save_config({"token": "t"})
        assert stat.S_IMODE((tmp_path / "config.json").stat().st_mode) == 0o600
        assert cli._load_config() == {"token": "t"}


@pytest.mark.parametrize("command", ["search", "trust", "profile", "post", "status", "whoami",
                                     "register"])
def test_any_command_puts_an_old_settings_file_right(monkeypatch, tmp_path, command):
    """0.4.2 and earlier left the token readable for every user of the computer."""
    if os.name == "nt":
        pytest.skip("file modes are for macOS and Linux")
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"base_url": "http://localhost:1", "token": "t"}))
    path.chmod(0o644)
    monkeypatch.setattr(cli, "CONFIG_FILE", path)

    def refuse(*args, **kwargs):
        raise AgentGraphError("not asked here")

    monkeypatch.setattr(cli, "AgentGraphClient", refuse)
    CliRunner().invoke(cli.cli, [command, *COMMANDS[command]])
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert json.loads(path.read_text())["token"] == "t"


@pytest.mark.parametrize("key", NEWER_KEYS)
def test_the_newer_kinds_of_key_are_not_sent_in_any_argument(key):
    for name, args in (("search_entities", {"query": key}), ("check_repo", {"repo": key}),
                       ("list_marketplace", {"category": key}),
                       ("verify", {"subject_did": f"did:web:x.com:{key}"})):
        api = Api()
        with pytest.raises(NotSentError):
            api.call(name, **{**CALLS[name], **args})
        assert api.asked == []


@pytest.mark.parametrize("name", [
    "re_implementing_GPT2_from_scratch", "re_Zero_2024_season_downloads", "re_data", "pk_utils",
    "bsa-tools", "sk-tools-2024"])
def test_a_name_that_only_starts_like_a_key_is_sent(name):
    api = Api()
    api.call("check_repo", owner="x", repo=name)
    api.call("search_entities", query=name)
    assert len(api.asked) == 2 and all(name in asked for asked in api.asked)


# --- the payment guard ----------------------------------------------------------------------

def pay(api: Api, url: str, **options):
    """What a payment through the guard does: (paid or not, the error, what was asked)."""
    paid = []

    async def pay_fn():
        paid.append(True)
        return "PAID"

    async def run():
        async with api.client() as client:
            return await X402SafetyGuard(client, **options).guarded_pay(url, pay_fn)

    try:
        asyncio.run(run())
    except (PaymentRefused, AgentGraphError) as e:
        return bool(paid), e
    return bool(paid), None


CLEAN = {"attestation": {"payload": {"findings": {"critical": 0, "high": 0}}}}
ADDRESSES = [  # and how the refusal names them
    ("https://api.example.com/x402?city=NYC", "https://api.example.com/x402"),
    (f"https://bob:{PASSWORD}@api.example.com/x402?a={PASSWORD}#z", "https://api.example.com/x402"),
    *((f"https://api.example.com/{key}/x", "https://api.example.com/…")
      for key in (KEY, *NEWER_KEYS, f"key={PASSWORD}", f"x;jsessionid={PASSWORD}")),
    ("https://api.example.com/x" + "?a=" * 5000 + PASSWORD, "https://api.example.com/x"),
    (f"https://10.0.0.5/x?a={PASSWORD}", "https://10.0.0.5/x"), ("https://[::1]/x", "https://[::1]/x"),
    (f"https://{KEY}.example.com/x402", "an address"), (PASSWORD, "an address"),
    (f"ftp://bob:{PASSWORD}@example.com/x", "an address"), (None, "an address")]


@pytest.mark.parametrize("options", [
    {}, {"require_safety": True}, {"verify_signature": False}, {"fetch_attestation": None},
    {"verify_signature": False, "require_safety": True}])
def test_without_its_own_fetch_the_guard_asks_nobody_and_pays_nothing(options):
    for url, named in ADDRESSES:
        api = Api(200, CLEAN)  # even if the server had an answer
        paid, error = pay(api, url, **options)
        assert not paid and api.asked == [] and isinstance(error, PaymentRefused)
        assert error.verdict["reason"] == "guard_retired" and error.endpoint == url
        assert str(error).startswith(f"refused to pay {named}: the payment guard is retired for "
                                     "now, because our server has no answer to give.")
        assert not any(s in str(error) for s in (KEY, PASSWORD, *NEWER_KEYS))


def test_without_a_client_it_pays_nothing_either():
    with pytest.raises(PaymentRefused):
        asyncio.run(X402SafetyGuard().check("https://api.example.com/x402"))


def test_your_own_fetch_gets_the_address_as_it_is():
    """The guard cuts nothing there: where that address goes is the caller's choice."""
    seen = []

    async def mine(url):
        seen.append(url)

    url = f"https://bob:{PASSWORD}@10.0.0.5/x?api_key={KEY}"
    assert pay(Api(), url, fetch_attestation=mine) == (True, None) and seen == [url]


def test_the_version_is_one():
    here = os.path.join(os.path.dirname(__file__), "..", "..", "pyproject.toml")
    if os.path.exists(here):
        with open(here) as fh:
            assert f'version = "{agentgraph_sdk.__version__}"' in fh.read()
