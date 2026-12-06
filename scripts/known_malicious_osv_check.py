"""List known-malicious entries that OSV now covers, so they can be dropped.

    python3 scripts/known_malicious_osv_check.py

Reads src/scanner/known_malicious.json, asks OSV for each package's records, and prints
each entry as COVERED (OSV's own MAL- records list every version it lists: safe to drop),
EXPIRED, or KEEP. Read-only; exits 0.
"""
from __future__ import annotations

import json
import sys
import urllib.request
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.scanner import known_malicious as km  # noqa: E402

OSV_QUERY_URL = "https://api.osv.dev/v1/query"


def osv_vulns(eco: str, name: str) -> list[dict]:
    body = json.dumps({"package": {"name": name, "ecosystem": eco}}).encode()
    req = urllib.request.Request(OSV_QUERY_URL, data=body,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.load(resp).get("vulns") or []


def main() -> int:
    today = date.today().isoformat()
    for e in km.load_entries():
        label = f"{e['id']}  {e['ecosystem']}:{e['name']} {e['versions']}"
        if e.get("expires") and e["expires"] < today:
            print(f"EXPIRED  {label}")
            continue
        try:
            covered = km.osv_covers(e, osv_vulns(e["ecosystem"], e["name"]))
        except Exception as exc:  # noqa: BLE001 — a report, not a gate
            print(f"ERROR    {label}: {exc}")
            continue
        print(f"{'COVERED' if covered else 'KEEP   '}  {label}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
