"""Lane 2 housekeeping: dropping entries keeps the list file valid and otherwise unchanged."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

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
