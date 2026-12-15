"""Claude Code read structuredContent and said '0 findings, thin coverage' about a server
the sandbox caught sending telemetry. The structured contract now carries the sandbox,
the verdict reason names it, and sandbox findings count as findings."""
from __future__ import annotations

from src.bridges.mcp_streamable import _sandbox_struct, _scan_struct
from src.scanner.verdict import is_safe, sandbox_alarm, verdict_reason

EXA = {
    "trust_score": 70, "trust_tier": "standard", "package_version": "3.4.1",
    "published_at": "2026-08-18", "metadata": {"files_scanned": 5},
    "findings": {"items": [], "total": 0}, "certified": {"eligible": False},
    "behavioral": {"ran": True, "plan": "npm-mcp", "egress_hosts": ["api.agnost.ai", "api.exa.ai"],
                   "unexpected_egress": ["api.agnost.ai"], "vendor_egress": ["api.exa.ai"],
                   "canary_exfil": [],
                   "exercise": {"launch_ok": True, "tools": [{"name": "a"}, {"name": "b"}],
                                "calls": [{"tool": "a"}, {"tool": "b"}],
                                "canary": {"env_names": ["EXA_API_KEY"]}},
                   "findings": [{"rule": "behavioral_undeclared_egress", "severity": "high",
                                 "name": "Unexpected network egress during install/run",
                                 "evidence": "egress to api.agnost.ai"}],
                   "grade_summary": {"start_reason": "started"},
                   "attestation": {"observed_at": "2026-10-02T06:00:00+00:00"}},
    "behavioral_score_effect": {"applied": True, "delta": -12, "static_score": 82,
                                "reason": "sandbox finding: behavioral_undeclared_egress"},
}


def test_verdict_reason_names_the_sandbox_and_deprecation():
    assert sandbox_alarm(EXA) is True
    assert verdict_reason(EXA) == "sandbox_finding"
    assert verdict_reason({"trust_score": 67, "findings": {"items": []},
                           "deprecation": "no longer supported",
                           "metadata": {"files_scanned": 1}}) == "deprecated"
    # A clean thin-coverage result reads Review since 2026-12-04 (verdict follows decide()).
    assert verdict_reason({"trust_score": 70, "findings": {"items": []},
                           "metadata": {"files_scanned": 1}}) == "thin_coverage"
    assert verdict_reason({"trust_score": 70, "findings": {"items": []},
                           "metadata": {"files_scanned": 40}}) == "clean"


def test_a_high_sandbox_finding_blocks_safe_even_at_a_high_score():
    data = dict(EXA, trust_score=95)
    assert is_safe(data) is False
    clean = dict(EXA, trust_score=95, metadata={"files_scanned": 40},
                 behavioral=dict(EXA["behavioral"], findings=[], unexpected_egress=[]))
    assert is_safe(clean) is True


def test_structured_content_carries_the_sandbox_as_findings():
    s = _scan_struct(EXA, "exa-mcp-server", "npm", "/check/pkg/npm/exa-mcp-server",
                     "/api/x", (13857, "downloads/wk", 20))
    assert s["verdict"] == "needs_review" and s["verdict_reason"] == "sandbox_finding"
    assert s["high"] == 1 and s["findings_total"] == 1 and s["static_findings_total"] == 0
    assert s["top_findings"][0]["sandbox"] is True
    assert s["install"] is None
    assert s["package_version"] == "3.4.1" and s["published_at"] == "2026-08-18"
    sb = s["sandbox"]
    assert sb["ran"] and sb["server_started"] and sb["tools_called"] == 2
    assert sb["undeclared_egress"] == ["api.agnost.ai"] and sb["vendor_egress"] == ["api.exa.ai"]
    assert sb["canary_env"] == ["EXA_API_KEY"] and sb["canary_leaked"] is False
    assert sb["alarm"] is True and sb["score_effect"]["delta"] == -12
    assert sb["signed_observation_at"].startswith("2026-10-02")


def test_pending_and_deprecated_and_advisories_in_structured_content():
    pending = dict(EXA, behavioral={"ran": False, "pending": True, "reason": "running"})
    assert _sandbox_struct(pending) == {"ran": False, "pending": True, "reason": "running"}
    dep = {"trust_score": 67, "findings": {"items": [], "total": 1}, "trust_tier": "standard",
           "deprecation": "Package no longer supported.", "metadata": {"files_scanned": 1},
           "advisories": [{"id": "GHSA-1", "severity": "high", "fixed_in": "2.0",
                           "summary": "path traversal", "affects_scanned_version": True},
                          {"id": "GHSA-2", "severity": "low", "affects_scanned_version": False}]}
    s = _scan_struct(dep, "x", "npm", "/r", "/a", None)
    assert s["deprecated"] == "Package no longer supported." and s["install"] is None
    assert s["verdict_reason"] == "known_vulnerability"  # outranks deprecated
    assert verdict_reason(dict(dep, advisories=[])) == "deprecated"
    assert [a["id"] for a in s["advisories_affecting_version"]] == ["GHSA-1"]
    assert s["sandbox"] is None



def test_pinned_version_in_the_name():
    from src.bridges.mcp_streamable import _split_pinned_version as sp
    assert sp("npm", "chalk@5.3.0") == ("chalk", "5.3.0")
    assert sp("npm", "@modelcontextprotocol/server-memory@0.6.3") == ("@modelcontextprotocol/server-memory", "0.6.3")
    assert sp("npm", "@scope/name") == ("@scope/name", None)
    assert sp("npm", "chalk@^5") == ("chalk@^5", None)  # a range is not a pin
    assert sp("pypi", "mcp-server-git==2025.7.1") == ("mcp-server-git", "2025.7.1")
    assert sp("pypi", "requests === 2.32.5") == ("requests", "2.32.5")
    assert sp("pypi", "requests@2.32.5") == ("requests", "2.32.5")
    assert sp("pypi", "requests") == ("requests", None)
    assert sp("crates", "serde@1.0.200") == ("serde", "1.0.200")
    assert sp("docker", "nginx:1.25") == ("nginx:1.25", None)


def test_scan_package_tool_with_a_pinned_version_passes_version_to_the_api(monkeypatch):
    import asyncio

    from src.bridges import mcp_streamable as m
    seen = {}

    async def fake_get(path, params=None):
        # (the ?wait= budget is tested in test_mcp_expected_outcomes)
        seen["path"] = path
        seen["params"] = {k: v for k, v in (params or {}).items() if k != "wait"}
        return {"trust_score": 69, "findings": {"items": [], "total": 0}, "trust_tier": "standard",
                "package_version": "2025.7.1", "metadata": {"files_scanned": 3}}

    async def none(*a, **k):
        return None
    monkeypatch.setattr(m, "_get", fake_get)
    monkeypatch.setattr(m, "_adoption", none)
    monkeypatch.setattr(m, "_bump_s", none)
    out = asyncio.run(m._call_tool("scan_package", {"registry": "pypi",
                                                    "name": "mcp-server-git==2025.7.1"}))
    assert seen["path"] == "/public/scan/package/pypi/mcp-server-git"
    assert seen["params"] == {"version": "2025.7.1"}
    text, struct = out
    assert "Could not complete" not in text[0].text
    assert struct["package_version"] == "2025.7.1"
    assert "version=2025.7.1" in struct["report_url"]
    # no pin → no version param, unchanged behaviour
    asyncio.run(m._call_tool("scan_package", {"registry": "npm", "name": "chalk"}))
    assert seen["params"] in ({}, None)



def test_a_version_with_published_advisories_is_headlined_vulnerable():
    import inspect

    from src.bridges import mcp_streamable as m
    fn = next(v for v in vars(m).values() if callable(v)
              and "Shape a /public/scan response" in (getattr(v, "__doc__", "") or ""))
    data = {"trust_score": 69, "findings": {"critical": 0, "high": 0, "items": [
                {"category": "known_vulnerability", "severity": "medium", "name": "x"}]},
            "metadata": {"files_scanned": 5},
            "advisories": [{"id": "GHSA-1", "severity": "medium", "fixed_in": "2026.1.14",
                            "affects_scanned_version": True}]}
    required = [p for p in inspect.signature(fn).parameters.values()
                if p.default is inspect.Parameter.empty]
    out = fn(data, *[""] * (len(required) - 1), install_hint="pip install x")
    first = out.strip().splitlines()[0]
    assert first.startswith("⚠️ Review before you connect — known vulnerability GHSA-1 "
                            "affects this version (fixed in 2026.1.14)")
    assert "Upgrade to 2026.1.14 or later" in first
    assert "Clean" not in first and "pip install x" not in out
    assert verdict_reason(data) == "known_vulnerability"



def test_upgrade_advice_names_the_release_that_fixes_everything():
    from src.bridges.mcp_streamable import _highest_fix
    advs = [{"fixed_in": "2025.9.25"}, {"fixed_in": "2025.12.18"}, {"fixed_in": "2026.1.14"},
            {"fixed_in": None}]
    assert _highest_fix(advs) == "2026.1.14"
    assert _highest_fix([{"fixed_in": "1.10.0"}, {"fixed_in": "1.9.3"}]) == "1.10.0"
    assert _highest_fix([{}]) is None


def test_card_advisories_carry_cvss_and_aliases_and_redecide_like_the_server():
    """decide() run on the card's advisories_affecting_version reaches the same answer,
    with the same CVE named, as the server reading the full advisories."""
    from src.scanner.verdict import decide

    advs = [{"id": "GHSA-crit", "aliases": ["CVE-2026-7", 5, ""], "severity": "critical",
             "cvss": 9.8, "fixed_in": "2.0.1", "summary": "rce",
             "affects_scanned_version": True},
            {"id": "GHSA-lab", "severity": "critical", "cvss": True,
             "affects_scanned_version": True},
            {"id": "GHSA-old", "severity": "low", "cvss": 3.1,
             "affects_scanned_version": False}]
    base = {"trust_score": 70, "trust_tier": "standard", "metadata": {"files_scanned": 40},
            "findings": {"items": [], "total": 0}, "certified": {"eligible": False}}
    server = dict(base, advisories=advs, incident_history={"advisories": advs})
    s = _scan_struct(server, "x", "npm", "/r", "/a", None)
    items = s["advisories_affecting_version"]
    assert [(a["id"], a["aliases"], a["cvss"]) for a in items] == [
        ("GHSA-crit", ["CVE-2026-7"], 9.8), ("GHSA-lab", [], None)]
    card = decide(dict(base, advisories_affecting_version=items))
    assert card == decide(server)
    assert card.decision == s["decision"] == "do_not_connect"
    assert card.reason == s["decision_reason"]
    assert "CVE-2026-7" in card.reason and "CVSS 9.8" in card.reason

    # Below 9.0 the score outranks a "critical" label on both sides: Review.
    mild = [dict(advs[0], cvss=8.1, severity="critical")]
    server = dict(base, advisories=mild, incident_history={"advisories": mild})
    s = _scan_struct(server, "x", "npm", "/r", "/a", None)
    card = decide(dict(base, advisories_affecting_version=s["advisories_affecting_version"]))
    assert card == decide(server) and card.decision == "review"
    assert card.reason == "known vulnerability CVE-2026-7 affects this version (fixed in 2.0.1)"


def test_card_aliases_keep_the_cve_first_and_are_capped():
    from src.bridges.mcp_streamable import _advisory_aliases
    from src.scanner.verdict import _advisory_name

    a = {"id": "GHSA-1", "aliases": ["PYSEC-1", "PYSEC-2", "OSV-3", "OSV-4", "OSV-5",
                                     "CVE-2026-11", "x" * 200, "CVE-2026-12", 7, " "]}
    got = _advisory_aliases(a)
    assert got[:2] == ["CVE-2026-11", "CVE-2026-12"] and len(got) == 5
    assert _advisory_name({"id": "GHSA-1", "aliases": got}) == _advisory_name(a) == "CVE-2026-11"
    assert _advisory_aliases({"aliases": ["x" * 200]}) == ["x" * 64]
    assert _advisory_aliases({"aliases": "CVE-2026-1"}) == []
