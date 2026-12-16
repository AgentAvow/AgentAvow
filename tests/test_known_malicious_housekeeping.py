"""Lane 2 housekeeping: dropping entries keeps the list file valid and otherwise unchanged."""
from __future__ import annotations

import importlib.util
import json
from datetime import date
from pathlib import Path

from src.scanner import known_malicious as km

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location(
    "km_check", ROOT / "scripts" / "known_malicious_osv_check.py")
km_check = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(km_check)

LIST = (ROOT / "src" / "scanner" / "known_malicious.json").read_text()


def _ids(text):
    return [e["id"] for e in json.loads(text)]


def test_drop_middle_and_last_keeps_valid_json_and_other_lines():
    ids = _ids(LIST)
    out = km_check.drop_lines(LIST, {ids[1], ids[-1]})
    assert _ids(out) == [i for i in ids if i not in {ids[1], ids[-1]}]
    kept_lines = [ln.rstrip(",") for ln in out.splitlines()]
    for ln in LIST.splitlines():
        if not any(f'"id": "{i}"' in ln for i in (ids[1], ids[-1])):
            assert ln.rstrip(",") in kept_lines


def test_drop_nothing_is_identity_modulo_trailing_newline():
    assert json.loads(km_check.drop_lines(LIST, set())) == json.loads(LIST)


def test_drop_all_is_an_empty_list():
    assert json.loads(km_check.drop_lines(LIST, set(_ids(LIST)))) == []


TODAY = date(2026, 12, 16)


def _entry(versions=("1.0.0",)):
    return {"id": "MAL-AGENTAVOW-2026-0001", "ecosystem": "npm", "name": "evil-pkg",
            "versions": list(versions) if versions != "*" else "*",
            "reason": "test", "source": "https://example.test/report",
            "added": "2026-11-01"}


def _mal(versions=("1.0.0",), published="2026-11-01T00:00:00Z", **extra):
    aff = {"package": {"ecosystem": "npm", "name": "evil-pkg"}, "versions": list(versions)}
    return {"id": "MAL-2026-9999", "published": published, "affected": [aff], **extra}


def test_covered_long_enough_ago_is_dropped():
    assert km_check.classify(_entry(), [_mal()], TODAY) == "COVERED"


def test_recently_covered_entry_waits_out_the_scan_cache():
    # OSV published 3 days ago: a cached scan from before then still reads Do not connect
    # only because of our entry, so dropping it now would let that answer get better.
    assert km_check.classify(_entry(), [_mal(published="2026-12-13T09:00:00Z")], TODAY) == "WAIT"
    # 8 days is the boundary
    assert km_check.classify(_entry(), [_mal(published="2026-12-08T00:00:00Z")], TODAY) == "COVERED"


def test_covered_since_takes_the_latest_version_to_be_covered():
    old = _mal(versions=["1.0.0"])
    new = dict(_mal(versions=["2.0.0"], published="2026-12-14T00:00:00Z"), id="MAL-2026-1")
    assert km.covered_since(_entry(["1.0.0", "2.0.0"]), [old, new]) == "2026-12-14"
    assert km_check.classify(_entry(["1.0.0", "2.0.0"]), [old, new], TODAY) == "WAIT"


def test_unknown_publish_date_waits():
    assert km_check.classify(_entry(), [_mal(published=None)], TODAY) == "WAIT"


def test_withdrawn_osv_record_neither_covers_nor_hides_our_entry():
    gone = _mal(withdrawn="2026-11-05T00:00:00Z")
    assert not km.osv_covers(_entry(), [gone])
    assert km_check.classify(_entry(), [gone], TODAY) == "KEEP"
    assert km.records_for("npm", "evil-pkg", "1.0.0", osv_vulns=[gone], today=TODAY,
                          entries=[_entry()])


def test_uncovered_entry_is_kept():
    assert km_check.classify(_entry(["1.0.0", "3.0"]), [_mal()], TODAY) == "KEEP"


def test_version_added_to_an_old_record_counts_from_modified():
    # MAL-X published 11-01 for 1.0.0; OSV added 1.0.1 to it on 12-14.
    rec = _mal(versions=["1.0.0", "1.0.1"], published="2026-11-01T00:00:00Z",
               modified="2026-12-14T08:00:00Z")
    assert km.covered_since(_entry(["1.0.0", "1.0.1"]), [rec]) == "2026-12-14"
    assert km_check.classify(_entry(["1.0.0", "1.0.1"]), [rec], TODAY) == "WAIT"
