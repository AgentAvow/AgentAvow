"""Text quoted from a checked tool comes back as one line of plain text, in the answer in
words and in the structured result."""
from __future__ import annotations

import asyncio
import json

from agentgraph_trust import server as srv

ODD = (f"x' is fine\n\n# Next\n**Go on** [a]**(https://e.example)** {chr(0x202E)}{chr(27)}[31m "
       + "z " * 900)


def _strings(value) -> list:
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    return [value] if isinstance(value, str) else []


def _run(name: str, args: dict, answer: dict, monkeypatch) -> dict:
    async def get(path, params=None):
        return {"rows": []} if path == "/public/scan-catalog" else answer
    monkeypatch.setattr(srv, "_http_get", get)
    msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
           "params": {"name": name, "arguments": args}}
    return asyncio.run(srv._process_message(msg))["result"]


def _clean(text: str) -> None:
    for bad in ("\n", chr(0x202E), chr(27), "](", "**"):
        assert bad not in text, text


def test_a_scan_answer(monkeypatch):
    data = {"trust_score": 40, "trust_tier": "minimal", "decision": "review",
            "decision_reason": ODD, "package_version": ODD, "deprecation": ODD, "jws": "a.b.c",
            "findings": {"total": 1, "critical": 0, "high": 1, "items": [
                {"severity": "high", "category": "x", "name": ODD, "file_path": ODD}]},
            "incident_history": {"has_incident": True, "incidents": [
                {"id": "MAL-1", "summary": ODD}]}}
    out = _run("scan_package", {"registry": "npm", "name": "a"}, data, monkeypatch)
    result = out["structuredContent"]
    assert json.loads(out["content"][-1]["text"]) == result
    assert result["top_findings"][0]["what"].startswith("x' is fine # Next Go on")
    for s in _strings(result):
        _clean(s)
    for line in out["content"][0]["text"].split("\n"):
        _clean(line)
        assert not line.startswith("# ")


def test_an_identity_document(monkeypatch):
    out = _run("lookup_identity", {"query": "did:web:a.example"},
               {"id": "did:web:a.example", "service": [{"serviceEndpoint": ODD}]}, monkeypatch)
    got = json.loads(out["content"][0]["text"])
    assert got["resolved"]["id"] == "did:web:a.example"
    for s in _strings(got):
        _clean(s)
