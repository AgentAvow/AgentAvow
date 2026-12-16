"""List known-malicious entries that OSV now covers, so they can be dropped.

    python3 scripts/known_malicious_osv_check.py           # report only
    python3 scripts/known_malicious_osv_check.py --write   # also drop COVERED/EXPIRED

Reads src/scanner/known_malicious.json, asks OSV for each package's records, and prints
each entry as COVERED (OSV's own MAL- records list every version it lists, and have for
longer than the scan cache lives: safe to drop), WAIT (covered, but too recently),
EXPIRED, or KEEP. Exits 0.

Why WAIT: the list is applied when answers are read, so a cached or stored scan that ran
before OSV published its record shows Do not connect only because of our entry. Dropping
the entry would let that answer get better without a re-scan, which the design forbids
(nothing moves to better on its own). Waiting out the 7-day scan cache covers cached
answers. Stored rows (community_scans) are moved by ``redecide_known_malicious.py
--apply``, which must run on the host BEFORE the housekeeping PR merges, while the
entries are still on the list; the PR body says so. With ``--write`` it removes the COVERED and EXPIRED entries'
lines from the file, keeping every other line as it was (one entry per line), so the
daily housekeeping workflow (.github/workflows/known-malicious-housekeeping.yml) can
open a data-only PR. An OSV error keeps the entry.
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from datetime import date, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.scanner import known_malicious as km  # noqa: E402

OSV_QUERY_URL = "https://api.osv.dev/v1/query"
# Longer than the 7-day scan cache (public_scan_router._STALE_CACHE_TTL), plus a day.
SETTLE_DAYS = 8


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


def classify(entry: dict, vulns: list[dict], today: date) -> str:
    """COVERED, WAIT or KEEP for an unexpired entry, given OSV's records for it."""
    since = km.covered_since(entry, vulns)
    if since is None:
        return "WAIT" if km.osv_covers(entry, vulns) else "KEEP"
    return "COVERED" if since <= (today - timedelta(days=SETTLE_DAYS)).isoformat() else "WAIT"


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
            verdict = classify(e, osv_vulns(e["ecosystem"], e["name"]), date.today())
        except Exception as exc:  # noqa: BLE001 — a report, not a gate
            print(f"ERROR    {label}: {exc}")
            continue
        print(f"{verdict:<7}  {label}")
        if verdict == "COVERED":
            drop.add(e["id"])
    if args.write and drop:
        path = Path(km.__file__).with_name("known_malicious.json")
        path.write_text(drop_lines(path.read_text(), drop))
        print(f"Removed {len(drop)}: {', '.join(sorted(drop))}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
