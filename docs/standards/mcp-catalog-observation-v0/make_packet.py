"""Capture source.json for mcp-catalog-observation-v0 (run from the repo root).

    DEBUG=true python docs/standards/mcp-catalog-observation-v0/make_packet.py
    node docs/standards/mcp-catalog-observation-v0/generate.mjs

Captures two live tools/list exchanges from mcp.deepwiki.com through the production
scanner code (src.scanner.mcp_scan.McpSession with raw-page retention, which is off
in production), builds the production scan payload (_scan_result_to_dict +
_build_scan_payload) and writes it, unsigned, with the raw page bytes to source.json.
generate.mjs then signs it and its variants with a TEST observer key derived from a
fixed label, deterministically. The production signing key is never used: this is an
example packet for review on agentrust-io/trace-spec#443, not a production attestation.
"""
from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

URL = "https://mcp.deepwiki.com/mcp"
OUT = Path(__file__).with_name("source.json")
NOTE = ("The live capture behind mcp-catalog-observation-v0-packet.json, written by "
        "make_packet.py: the unsigned scan payload the production builder made, and the "
        "raw bytes of two separate tools/list exchanges (UTF-8 text). generate.mjs builds "
        "the packet from this file alone. Not a production attestation.")


async def _capture():
    from src.scanner import mcp_scan as ms
    from src.scanner.mcp_observation import build_observation, now_ms
    from src.ssrf import ssrf_safe_async_client, validate_url_https

    url = validate_url_https(URL, field_name="endpoint")
    async with ssrf_safe_async_client(timeout=20.0, follow_redirects=False) as client:
        s = ms.McpSession(client, url)
        s.retain_raw = True
        assert await s.initialize() < 400
        started = now_ms()
        tools = await s.list("tools/list", "tools")
        finished = now_ms()
        partial = {"tools/list"} & (s.list_more_pages | s.list_failed)
        obs = build_observation(url, s.pages["tools/list"], started=started,
                                finished=finished, complete=not partial)
        # A second, separate exchange: its bytes are the "copied from another request".
        s2 = ms.McpSession(client, url)
        s2.retain_raw = True
        s2._rid = 40  # its own JSON-RPC ids, as a separate request would have
        assert await s2.initialize() < 400
        await s2.list("tools/list", "tools")
        assert s2.raw_pages["tools/list"] != s.raw_pages["tools/list"]
        return tools, obs, s.raw_pages["tools/list"], s2.raw_pages["tools/list"], s.server_info


async def main() -> None:
    from src.api.public_scan_router import _build_scan_payload, _scan_result_to_dict
    from src.scanner import mcp_scan as ms
    from src.scanner import scan

    tools, obs, raw, raw2, server_info = await _capture()

    async def _fetched(_url):
        return {"tools": tools, "resources": [], "prompts": [], "server_info": server_info,
                "client_view": None, "observation": obs}

    ms.fetch_mcp_tools = _fetched
    result = await scan.scan_mcp(URL)
    payload = _build_scan_payload(f"mcp:{URL}", _scan_result_to_dict(result), behavioral=None)
    source = {
        "note": NOTE,
        "url": URL,
        "payload": payload,
        "rawPages": [b.decode("utf-8") for b in raw],
        "copiedRawPages": [b.decode("utf-8") for b in raw2],
    }
    OUT.write_text(json.dumps(source, indent=2, ensure_ascii=False) + "\n")
    print(f"wrote {OUT.relative_to(ROOT)}: {len(raw)} page(s); now run node generate.mjs")


if __name__ == "__main__":
    asyncio.run(main())
