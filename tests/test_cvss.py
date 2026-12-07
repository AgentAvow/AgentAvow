"""CVSS v3.x base scores worked out from vectors match the scores NVD lists, and the
advisory list shows them without letting them move a decision."""
from __future__ import annotations

import pytest

from src.scanner.cvss import advisory_cvss_label, roundup, v3_base_score
from src.scanner.incident_history import summarize_advisories
from src.scanner.verdict import advisory_is_critical


@pytest.mark.parametrize("vector,score", [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),   # e.g. CVE-2021-44228 base
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),  # CVE-2021-44228 (NVD)
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),   # the stored-XSS classic
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 9.9),
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9),
    ("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", 7.2),
    ("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.6),
    ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    # Temporal / environmental metrics are allowed and do not change the base score.
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O/RC:C", 9.8),
])
def test_base_score_matches_nvd(vector, score):
    assert v3_base_score(vector) == score


def test_no_impact_scores_zero():
    assert v3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N") == 0.0
    assert v3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:N") == 0.0


@pytest.mark.parametrize("vector", [
    "", "garbage", None, 9.8,
    "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",                     # no CVSS: prefix
    "CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P",
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",                # A missing
    "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",            # bad value
    "CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",       # repeated
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/ZZ:1",       # unknown metric
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:",
])
def test_malformed_vector_is_none(vector):
    assert v3_base_score(vector) is None


def test_roundup_ignores_float_noise():
    assert roundup(4.000000001) == 4.0
    assert roundup(4.02) == 4.1
    assert roundup(10.0) == 10.0


def _rec(sev_label=None, severity=None, rid="GHSA-aaaa-bbbb-cccc", aliases=()):
    rec = {"id": rid, "aliases": list(aliases), "summary": "flaw",
           "affected": [{"ranges": [{"type": "SEMVER", "events": [
               {"introduced": "0"}, {"fixed": "2.0.0"}]}]}]}
    if sev_label:
        rec["database_specific"] = {"severity": sev_label}
    if severity is not None:
        rec["severity"] = severity
    return rec


V3 = {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
V4 = {"type": "CVSS_V4",
      "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}


def test_summary_keeps_the_vector_and_works_out_the_score():
    (a,) = summarize_advisories([_rec("HIGH", [V4, V3])], "npm", "1.0.0")
    assert a["cvss_vector"] == V3["score"]  # v3 first: it is the one we can score
    assert a["cvss_calculated"] == 9.8
    assert a["cvss"] is None  # no stated number: the decision input is unchanged


def test_v4_only_keeps_the_vector_and_no_number():
    (a,) = summarize_advisories([_rec("HIGH", [V4])], "npm", "1.0.0")
    assert a["cvss_vector"] == V4["score"]
    assert a["cvss_calculated"] is None and a["cvss"] is None


def test_no_vector_leaves_both_none():
    (a,) = summarize_advisories([_rec("HIGH")], "npm", "1.0.0")
    assert a["cvss_vector"] is None and a["cvss_calculated"] is None


def test_alias_group_takes_the_v3_vector_from_any_copy():
    ghsa = _rec("HIGH", [V4], aliases=["PYSEC-2026-9"])
    pysec = _rec(None, [V3], rid="PYSEC-2026-9", aliases=["GHSA-aaaa-bbbb-cccc"])
    (a,) = summarize_advisories([ghsa, pysec], "npm", "1.0.0")
    assert a["cvss_vector"] == V3["score"] and a["cvss_calculated"] == 9.8


def test_calculated_score_never_makes_an_advisory_critical():
    # A "high" GHSA whose vector works out to 9.8 still reads Review, not Do not
    # connect: the decision reads only the stated / GitHub score (Kenne, 2026-11-18).
    (a,) = summarize_advisories([_rec("HIGH", [V3])], "npm", "1.0.0")
    assert advisory_is_critical(a) is False


def test_label_prefers_the_stated_score_then_the_calculated_one():
    assert advisory_cvss_label({"cvss": 7.25, "cvss_calculated": 9.8}) == "CVSS 7.3"
    assert advisory_cvss_label({"cvss": None, "cvss_calculated": 9.8}) == "CVSS 9.8"
    assert advisory_cvss_label({"cvss_calculated": 0.0}) == ""
    assert advisory_cvss_label({"cvss": True}) == ""
    assert advisory_cvss_label({}) == ""
