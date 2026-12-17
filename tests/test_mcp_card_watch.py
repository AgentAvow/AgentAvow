"""The result card's "Watch for changes" button (card v14, same URI).

Beside "View full report" on Review before you connect and Do not connect answers for a
watchable tool. It opens the report page with ?watch=1 through the same ui/open-link
request as the report button. On ChatGPT it shows only when the server switch is on
and the card has no other action. v13 (the approved ChatGPT card) never has it. The card
script runs in node against a stub DOM, as in tests/test_mcp_result_phrases.py.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import pathlib
import shutil
import subprocess

import pytest

from src.bridges import mcp_app_view as view
from src.bridges import mcp_streamable as ms
from src.config import settings
from tests import mcp_wire as wire

# trust-card-v14 as main served it before the button. The ChatGPT caller keeps getting
# exactly these bytes while CONNECTOR_WATCH_LINE_CHATGPT is off. Re-pinned 2026-12-15
# (was 87a0f78d...) for the "verifiable offline" wording, and 2026-12-16 (was
# 9adf8f67...) for the adoption rule (no level word on thin data or Do not connect,
# src/adoption_display.py); the owner Rescans after deploy.
MAIN_V14 = (pathlib.Path(__file__).parent / "fixtures" / "mcp_trust_card_v14_main.html"
            ).read_text(encoding="utf-8")
MAIN_V14_SHA256 = "c5236141c1886d794781cdeb5fd548b444821d18f078e4df4bc05f1f93ae04f0"
# v14 with the button: Claude and Codex, and ChatGPT with the setting on. Those bytes
# move only on purpose (was e85e11df... / f98e560f... before the wording change, then
# 75627709... / ef266dc9... before the 2026-12-16 adoption rule).
MAIN_V14_BUTTON_SHA256 = "7db72d635240aa8f067cdf4200e8bb4de3d9ddaf3736dbff1af1fb888ad80a51"
MAIN_V14_BUTTON_CHATGPT_SHA256 = (
    "e69bafaf91ba8361763f968e9fab683680702d3a84b0fb75855128142970401d")

# argv: [structuredContent, {"openai": bool, "host": str|null}]. Renders through
# window.openai.toolOutput (ChatGPT) or the ui/notifications/tool-result message
# (Claude), answers ui/initialize with hostInfo, clicks each visible button, and prints
# what the card showed and every ui/open-link it asked for.
_HARNESS = r"""
const html = require("fs").readFileSync(0, "utf8");
const src = html.match(/<script>([\s\S]*)<\/script>/)[1];
const sc = JSON.parse(process.argv[1]);
const opt = JSON.parse(process.argv[2]);
const els = {}, sent = [];
function el(id){ return els[id] || (els[id] = {id, style:{}, innerHTML:"", textContent:"",
  className:"", scrollHeight:100, handlers:{},
  addEventListener(t, f){ this.handlers[t] = f; }}); }
const document = { getElementById: el, body:{scrollWidth:400},
  documentElement:{dataset:{}} };
const winHandlers = {};
const parent = { postMessage(m){ sent.push(m); } };
const window = { parent, addEventListener(t, f){ winHandlers[t] = f; } };
if (opt.openai) window.openai = { toolOutput: sc };
const navigator = {};
new Function("window","document","navigator","setTimeout", src)(
  window, document, navigator, function(){});
if (!opt.openai) winHandlers.message({ source: parent, data: { jsonrpc:"2.0",
  method:"ui/notifications/tool-result", params:{ structuredContent: sc } } });
const init = sent.find(m => m.method === "ui/initialize");
winHandlers.message({ source: parent, data: { jsonrpc:"2.0", id: init.id,
  result: { hostInfo: opt.host ? { name: opt.host } : undefined } } });
setTimeout(() => {
  const opened = [];
  for (const id of ["watch", "report"]) {
    if (el(id).style.display === "inline-block" && el(id).handlers.click) {
      const n = sent.length; el(id).handlers.click();
      for (const m of sent.slice(n)) if (m.method === "ui/open-link") opened.push([id, m.params.url]);
    }
  }
  console.log(JSON.stringify({ watch: el("watch").style.display || "",
    report: el("report").style.display || "", cta: el("cta").style.display || "", opened }));
}, 0);
"""

REPORT = "https://agentavow.com/check/pkg/npm/evil-pkg"
_BASE = {"target": "evil-pkg", "target_type": "npm", "trust_score": 12, "tier": "blocked",
         "critical": 1, "high": 0, "subscores": {}, "top_findings": [], "adoption": None,
         "verdict": "needs_review", "verdict_reason": "blocking_findings",
         "decision": "do_not_connect", "decision_reason": "a known-malicious package",
         "report_url": REPORT, "signed": True}
DNC = _BASE
REVIEW = {**_BASE, "trust_score": 60, "decision": "review", "critical": 0, "high": 1,
          "decision_reason": "a high finding to read first"}
SAFE = {**_BASE, "trust_score": 90, "verdict": "safe", "verdict_reason": "clean",
        "decision": "safe", "critical": 0, "decision_reason": "no blocking findings"}
# A Review with no blocking findings keeps the install "Copy" button on the card.
REVIEW_WITH_INSTALL = {**_BASE, "trust_score": 74, "verdict_reason": "low_signals",
                       "decision": "review", "critical": 0,
                       "decision_reason": "below the bar on non-finding signals",
                       "install": "npm install evil-pkg"}


def _render(sc: dict, *, openai: bool = False, host: str | None = None,
            watch_on_chatgpt: bool = False, version: int = 14,
            watch_client: str = "claude") -> dict:
    if shutil.which("node") is None:
        pytest.skip("node not installed")
    html = view.trust_card_html(True, card_version=version, watch_on_chatgpt=watch_on_chatgpt,
                                watch_client=watch_client)
    proc = subprocess.run(["node", "-e", _HARNESS, json.dumps(sc),
                           json.dumps({"openai": openai, "host": host})],
                          input=html, capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout)


def _watch_url(out: dict) -> str | None:
    return next((u for b, u in out["opened"] if b == "watch"), None)


@pytest.mark.parametrize("sc", [REVIEW, DNC])
def test_claude_gets_the_button_on_review_and_do_not_connect(sc):
    out = _render(sc, host="claude-ai")
    assert out["watch"] == "inline-block" and out["report"] == "inline-block"
    assert _watch_url(out) == REPORT + "?watch=1&utm_source=claude&utm_medium=card_watch"
    # The report button is unchanged and uses the same ui/open-link request.
    assert ["report", REPORT] in out["opened"]


@pytest.mark.parametrize("client,host", [("cursor", "Cursor"), ("vscode", "Visual Studio Code")])
@pytest.mark.parametrize("sc", [REVIEW, DNC])
def test_cursor_and_vscode_tag_their_own_utm_source(sc, client, host):
    out = _render(sc, host=host, watch_client=client)
    assert out["watch"] == "inline-block"
    assert _watch_url(out) == REPORT + f"?watch=1&utm_source={client}&utm_medium=card_watch"
    assert _render(SAFE, host=host, watch_client=client)["watch"] == "none"


def test_watch_client_is_a_fixed_label():
    with pytest.raises(ValueError):
        view.trust_card_html(True, watch_client='x";alert(1);"')


def test_no_button_on_safe():
    out = _render(SAFE, host="claude-ai")
    assert out["watch"] == "none" and _watch_url(out) is None


def test_no_button_for_a_tool_that_cannot_be_watched():
    out = _render({**DNC, "target_type": "crates",
                   "report_url": "https://agentavow.com/check/pkg/crates/x"})
    assert out["watch"] == "none"


def test_no_button_without_a_report_url_or_a_non_https_one():
    assert _render({**DNC, "report_url": None})["watch"] == "none"
    assert _render({**DNC, "report_url": "javascript:alert(1)"})["watch"] == "none"


def test_url_joins_an_existing_query_and_keeps_a_fragment():
    mcp = "https://agentavow.com/check/mcp?endpoint=https%3A%2F%2Fmcp.example.com%2Fmcp"
    out = _render({**DNC, "target_type": "mcp", "report_url": mcp})
    assert _watch_url(out) == mcp + "&watch=1&utm_source=claude&utm_medium=card_watch"
    out = _render({**DNC, "report_url": REPORT + "#findings"})
    assert _watch_url(out) == (REPORT + "?watch=1&utm_source=claude&utm_medium=card_watch"
                               "#findings")


def test_report_url_is_never_written_as_html():
    evil = 'https://agentavow.com/check/x"><img src=x onerror=alert(1)>'
    html = view.trust_card_html(True)
    assert "watchUrl" in html and "innerHTML=watch" not in html
    out = _render({**DNC, "report_url": evil})
    assert _watch_url(out).startswith(evil)  # passed as data to the host, not markup


@pytest.mark.parametrize("sc", [REVIEW, DNC])
def test_chatgpt_off_by_default(sc):
    assert _render(sc, openai=True)["watch"] == "none"
    assert _render(sc, host="ChatGPT")["watch"] == "none"


@pytest.mark.parametrize("sc", [REVIEW, DNC])
def test_chatgpt_when_switched_on(sc):
    out = _render(sc, openai=True, watch_on_chatgpt=True)
    assert out["watch"] == "inline-block"
    assert _watch_url(out) == REPORT + "?watch=1&utm_source=chatgpt&utm_medium=card_watch"
    # A host that names OpenAI without window.openai counts as ChatGPT too.
    out = _render(sc, host="openai-chatgpt", watch_on_chatgpt=True)
    assert "utm_source=chatgpt" in _watch_url(out)


def test_chatgpt_keeps_two_actions_at_most():
    """OpenAI's inline-card cap: one primary and one secondary action. Beside the
    install Copy button, the watch button stays off on ChatGPT (and on on Claude)."""
    out = _render(REVIEW_WITH_INSTALL, openai=True, watch_on_chatgpt=True)
    assert out["cta"] == "flex" and out["watch"] == "none"
    out = _render(REVIEW_WITH_INSTALL, host="claude-ai")
    assert out["cta"] == "flex" and out["watch"] == "inline-block"


def test_v13_has_no_button():
    html = view.trust_card_html(True, card_version=13, watch_on_chatgpt=True)
    assert 'id="watch"' not in html and "card_watch" not in html
    assert "__WATCH" not in html
    assert "__WATCH" not in view.trust_card_html(True)


def test_button_copy():
    html = view.trust_card_html(True)
    assert ">Watch for changes</button>" in html
    btn = html.index('id="watch"')
    assert btn < html.index('id="report"')  # secondary, beside the primary report button
    assert 'class="ghost"' in html[btn - 40:btn + 40]
    low = html.lower()
    for banned in ("letter grade", "reputation", "free trial", "upgrade", "sign up"):
        assert banned not in low


def _served(uri: str, surface: str) -> str:
    async def go():
        ms._SURFACE.set(surface)
        return (await ms._read_resource(uri))[0].content
    return asyncio.run(go())


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def test_fixture_is_main_v14_before_the_button():
    assert _sha(MAIN_V14) == MAIN_V14_SHA256
    assert view.trust_card_html(True, watch=False) == MAIN_V14


def test_chatgpt_gets_main_v14_bytes_while_the_setting_is_off(monkeypatch):
    """Decided on the server by the caller's surface, not by the card's host detection:
    the published app's card bytes do not change until the owner turns the setting on."""
    monkeypatch.setattr(settings, "connector_watch_line_chatgpt", False)
    v14 = _served(ms._CARD_URI, "chatgpt")
    assert _sha(v14) == MAIN_V14_SHA256 and 'id="watch"' not in v14


@pytest.mark.parametrize("surface", ["claude", "claude-code", "codex"])
def test_claude_and_codex_get_the_button(monkeypatch, surface):
    monkeypatch.setattr(settings, "connector_watch_line_chatgpt", False)
    v14 = _served(ms._CARD_URI, surface)
    assert v14 == view.trust_card_html(ms.HEADLINE_FOLLOWS_DECISION)
    assert 'id="watch"' in v14 and "WATCH_ON_CHATGPT=false" in v14
    assert _sha(v14) == MAIN_V14_BUTTON_SHA256  # the same bytes as before Cursor/VS Code


@pytest.mark.parametrize("on", [False, True])
@pytest.mark.parametrize("surface", ["cursor", "vscode"])
def test_cursor_and_vscode_get_the_button(monkeypatch, on, surface):
    """Both render MCP Apps cards (Cursor 2.6, VS Code 1.109). Their button tags
    utm_source with their own name; the ChatGPT setting does not touch them."""
    monkeypatch.setattr(settings, "connector_watch_line_chatgpt", on)
    v14 = _served(ms._CARD_URI, surface)
    assert v14 == view.trust_card_html(ms.HEADLINE_FOLLOWS_DECISION, watch_on_chatgpt=on,
                                       watch_client=surface)
    assert 'id="watch"' in v14 and f'"chatgpt":"{surface}"' in v14


@pytest.mark.parametrize("on", [False, True])
@pytest.mark.parametrize("surface", ["other", "gemini", "grok", ""])
def test_unidentified_callers_get_main_v14_bytes(monkeypatch, on, surface):
    """Only callers positively identified as a host that renders the card (Claude,
    Codex, Cursor, VS Code, or ChatGPT with the setting on) get the button. Gemini CLI
    and Grok Build are terminals with no card; unknown callers get nothing new."""
    monkeypatch.setattr(settings, "connector_watch_line_chatgpt", on)
    assert _sha(_served(ms._CARD_URI, surface)) == MAIN_V14_SHA256


def test_chatgpt_gets_the_button_once_switched_on(monkeypatch):
    monkeypatch.setattr(settings, "connector_watch_line_chatgpt", True)
    v14 = _served(ms._CARD_URI, "chatgpt")
    assert v14 == view.trust_card_html(ms.HEADLINE_FOLLOWS_DECISION, watch_on_chatgpt=True)
    assert 'id="watch"' in v14 and "WATCH_ON_CHATGPT=true" in v14
    assert _sha(v14) == MAIN_V14_BUTTON_CHATGPT_SHA256


@pytest.mark.parametrize("on", [False, True])
@pytest.mark.parametrize("surface", ["chatgpt", "claude", "cursor", "vscode", "grok"])
def test_v13_never_changes(monkeypatch, on, surface):
    monkeypatch.setattr(settings, "connector_watch_line_chatgpt", on)
    assert "card_watch" not in _served(ms._CARD_URI_V13, surface)


@pytest.mark.asyncio
@pytest.mark.parametrize("on", [False, True])
@pytest.mark.parametrize("ua,has", [
    (wire.UA_CHATGPT, False), ("OpenAI-Probe/1.0", False),
    ("python-httpx/0.27", False), ("Mozilla/5.0 (compatible; SomeBot/2.1)", False), ("", False),
    ("node", False), ("grok-cli/1.0.9", False), ("gemini-cli/0.20.0", False),
    (wire.UA_CLAUDE, True), (wire.UA_CLAUDE_CODE, True),
    ("codex_cli_rs/0.63.0 (Mac OS 15.1.0; arm64)", True),
    ("Visual Studio Code/1.107.1", True), ("Cursor/2.4.28 (darwin arm64)", True)])
async def test_over_the_wire(monkeypatch, on, ua, has):
    monkeypatch.setattr(settings, "connector_watch_line_chatgpt", on)
    r = await wire.post("resources/read", {"uri": ms._CARD_URI}, ua=ua)
    text = json.loads(r.content)["result"]["contents"][0]["text"]
    # OpenAI-Probe is classed automated, so it lands in "other": never the button.
    chatgpt = ua == wire.UA_CHATGPT
    want = has or (chatgpt and on)
    assert ('id="watch"' in text) is want
    if not want:
        assert _sha(text) == MAIN_V14_SHA256
