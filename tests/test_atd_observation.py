"""The ATD safety observation: at most 16 risk codes, worst first; no letter grade; no
"recomputable" claim the signed verdict can't back yet."""
from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MODULES = [_load("atd_hydrator"), _load("atd_safety_observation")]


def _scan(items):
    return {
        "trust_score": 40, "trust_tier": "minimal", "decision": "do_not_connect",
        "grade": "D", "repo": "acme/x", "jws": "a.b.c", "key_id": "k",
        "findings": {"items": items, "total": len(items), "critical": 1, "high": 0},
    }


def _all_codes_items(mod):
    cats = sorted(mod._CATEGORY_TO_RISK)
    items = [{"category": c, "severity": "low"} for c in cats]
    items.append({"category": "something_unmapped", "severity": "critical"})  # SAFETY_OTHER
    items.append({"category": "fs_access", "severity": "critical"})
    return items


@pytest.mark.parametrize("mod", MODULES, ids=lambda m: m.__name__)
def test_risk_codes_capped_at_16_worst_first(mod):
    obs = mod.to_observation(_scan(_all_codes_items(mod)))
    codes = obs["container"]["riskCodes"]
    assert len(codes) == 16
    assert len(set(codes)) == 16
    assert codes[0] == "SAFETY_FS_ACCESS"  # the only mapped code with a critical finding
    assert "SAFETY_OTHER" not in codes      # sorts last, so the cap drops it first


@pytest.mark.parametrize("mod", MODULES, ids=lambda m: m.__name__)
def test_few_codes_kept_and_other_last(mod):
    items = [{"category": "x_unknown", "severity": "critical"},
             {"category": "secret", "severity": "medium"},
             {"category": "unsafe_exec", "severity": "high"}]
    codes = mod.to_observation(_scan(items))["container"]["riskCodes"]
    assert codes == ["SAFETY_UNSAFE_EXEC", "SAFETY_SECRET_EXPOSURE", "SAFETY_OTHER"]


@pytest.mark.parametrize("mod", MODULES, ids=lambda m: m.__name__)
def test_no_letter_grade_and_no_recompute_claim(mod):
    obs = mod.to_observation(_scan([{"category": "secret", "severity": "high"}]))
    text = obs["container"]["explanation"]
    assert "grade" not in text.lower()
    assert "Do not connect" in text
    ev = obs["provenance"]["evidence"]
    assert ev["recomputable"] is False
    assert ev["verifiable_offline"] is True


@pytest.mark.parametrize("mod", MODULES, ids=lambda m: m.__name__)
def test_evidence_url_points_at_the_signed_scan(mod):
    # ATD keeps only provenance.aimId and provenance.evidenceUrl, so the link to our
    # signed result has to be evidenceUrl.
    obs = mod.to_observation(_scan([{"category": "secret", "severity": "high"}]))
    assert obs["provenance"]["evidenceUrl"] == "https://agentavow.com/api/v1/public/scan/acme/x"
    weird = dict(_scan([]), repo="a b/c?d")
    assert mod.to_observation(weird)["provenance"]["evidenceUrl"].endswith("/a%20b/c%3Fd")


@pytest.mark.parametrize("mod", MODULES, ids=lambda m: m.__name__)
def test_raw_scanner_keys_map_and_odd_items_are_skipped(mod):
    items = [{"category": "secrets", "severity": "high"},
             {"category": "code_execution", "severity": "critical"},
             None, "x", {"category": ["list"], "severity": "low"}]
    codes = mod.to_observation(_scan(items))["container"]["riskCodes"]
    assert codes == ["SAFETY_UNSAFE_EXEC", "SAFETY_SECRET_EXPOSURE", "SAFETY_OTHER"]


@pytest.mark.parametrize("mod", MODULES, ids=lambda m: m.__name__)
def test_explanation_says_when_the_list_is_capped(mod):
    text = mod.to_observation(_scan(_all_codes_items(mod)))["container"]["explanation"]
    assert "17 risk categories (16 listed)" in text


@pytest.mark.parametrize("mod", MODULES, ids=lambda m: m.__name__)
def test_no_evidence_url_for_a_missing_or_odd_subject(mod):
    for repo in (None, "", "../../x", "a//b", "https://evil.example/x"):
        obs = mod.to_observation(dict(_scan([]), repo=repo, target=None))
        assert "evidenceUrl" not in obs["provenance"], repo
