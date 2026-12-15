"""List known-malicious entries that OSV now covers, so they can be dropped.

    python3 scripts/known_malicious_osv_check.py           # report only
    python3 scripts/known_malicious_osv_check.py --write   # also drop COVERED/EXPIRED

Reads src/scanner/known_malicious.json, asks OSV for each package's records, and prints
each entry as COVERED (OSV's own MAL- records list every version it lists: safe to drop),
EXPIRED, or KEEP. Exits 0. With ``--write`` it removes the COVERED and EXPIRED entries'
lines from the file, keeping every other line as it was (one entry per line), so the
daily housekeeping workflow (.github/workflows/known-malicious-housekeeping.yml) can
open a data-only PR. An OSV error keeps the entry.
"""
from __future__ import annotations

import argparse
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


def drop_lines(text: str, ids: set[str]) -> str:
    """The list file with the lines of entries ``ids`` removed; other lines unchanged.
    Re-places the trailing comma so the JSON stays valid."""
    kept = [ln for ln in text.splitlines()
            if not any(f'"id": "{i}"' in ln for i in ids)]
    body = [ln.rstrip().rstrip(",") if ln.lstrip().startswith("{") else ln for ln in kept]
    entry_idx = [k for k, ln in enumerate(body) if ln.lstrip().startswith("{")]
    for k in entry_idx[:-1]:
        body[k] += ","
    out = "\n".join(body) + "\n"
    json.loads(out)  # never write a broken list
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true",
                    help="remove COVERED and EXPIRED entries from the list file")
    args = ap.parse_args(argv)
    today = date.today().isoformat()
    drop: set[str] = set()
    for e in km.load_entries():
        label = f"{e['id']}  {e['ecosystem']}:{e['name']} {e['versions']}"
        if e.get("expires") and e["expires"] < today:
            print(f"EXPIRED  {label}")
            drop.add(e["id"])
            continue
        try:
            covered = km.osv_covers(e, osv_vulns(e["ecosystem"], e["name"]))
        except Exception as exc:  # noqa: BLE001 — a report, not a gate
            print(f"ERROR    {label}: {exc}")
            continue
        print(f"{'COVERED' if covered else 'KEEP   '}  {label}")
        if covered:
            drop.add(e["id"])
    if args.write and drop:
        path = Path(km.__file__).with_name("known_malicious.json")
        path.write_text(drop_lines(path.read_text(), drop))
        print(f"Removed {len(drop)}: {', '.join(sorted(drop))}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
