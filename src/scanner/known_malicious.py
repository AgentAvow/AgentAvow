"""Our own short list of known-malicious packages, read like an OSV ``MAL-`` record.

OSV's ``MAL-`` records (the OpenSSF malicious-packages dataset) are how a package reads
Do not connect for being malware. A public report can name a malicious package days
before OSV lists it. This list closes that gap: each entry becomes an OSV-shaped
``MAL-AGENTAVOW-…`` record, merged into the OSV answers the scanner already reads, so a
match takes exactly the path an OSV ``MAL-`` record takes (an automatic critical for a
dependency, ``current_version_affected`` for the package itself).

Rules:
- Entries live in ``known_malicious.json`` beside this file, each with its public source.
- An entry past its ``expires`` date is ignored.
- An entry OSV already covers (an OSV ``MAL-`` record for the same package that lists
  the same version) is not added again. ``osv_covers`` finds them so they can be dropped.
- Pure and deterministic given the file and the date; no network here.
"""
from __future__ import annotations

import json
import logging
import re
from datetime import date
from functools import lru_cache
from pathlib import Path

logger = logging.getLogger(__name__)

LIST_PATH = Path(__file__).with_name("known_malicious.json")
ID_PREFIX = "MAL-AGENTAVOW-"
SOURCE_LABEL = "AgentAvow known-malicious list"

# OSV ecosystem ids, and our surface ids that map to them.
_ECOSYSTEMS = {"PyPI": "PyPI", "pypi": "PyPI", "npm": "npm",
               "crates.io": "crates.io", "crates": "crates.io"}
_ID_RE = re.compile(r"^\d{4}-\d{4}$")
# An exact version: no spaces, no range operators, no wildcard.
_VERSION_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.+\-_]*$")
_NAME_RE = re.compile(r"^(@[a-z0-9][\w.\-~]*/)?[A-Za-z0-9][\w.\-~]*$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_REQUIRED = ("id", "ecosystem", "name", "versions", "source", "added", "reason")
_ALLOWED = set(_REQUIRED) | {"expires"}


def canonical_ecosystem(eco: str | None) -> str | None:
    return _ECOSYSTEMS.get(str(eco or "").strip())


def normalize_name(eco: str, name: str) -> str:
    """The registry's own name rule: PyPI per PEP 503 (case-insensitive, runs of ``-_.``
    are one ``-``), crates.io case-insensitive with ``-`` and ``_`` the same, npm
    lower-cased (npm has refused new mixed-case names since 2017)."""
    n = str(name or "").strip().lower()
    if eco == "PyPI":
        return re.sub(r"[-_.]+", "-", n)
    if eco == "crates.io":
        return n.replace("_", "-")
    return n


def validate(entries: object) -> list[dict]:
    """Check the list's shape; raise ValueError naming the first bad entry."""
    if not isinstance(entries, list):
        raise ValueError("known_malicious.json: top level must be a list")
    seen: set[str] = set()
    for i, e in enumerate(entries):
        where = f"known_malicious.json entry {i}"
        if not isinstance(e, dict):
            raise ValueError(f"{where}: must be an object")
        missing = [k for k in _REQUIRED if k not in e]
        if missing:
            raise ValueError(f"{where}: missing {', '.join(missing)}")
        extra = sorted(set(e) - _ALLOWED)
        if extra:
            raise ValueError(f"{where}: unknown field {', '.join(extra)}")
        if not _ID_RE.match(str(e["id"])) or e["id"] in seen:
            raise ValueError(f"{where}: id must be YYYY-NNNN and unique")
        seen.add(e["id"])
        if canonical_ecosystem(e["ecosystem"]) != e["ecosystem"]:
            raise ValueError(f"{where}: ecosystem must be one of PyPI, npm, crates.io")
        if not isinstance(e["name"], str) or not e["name"].strip():
            raise ValueError(f"{where}: name must be a non-empty string")
        if not _NAME_RE.match(str(e["name"])):
            raise ValueError(f"{where}: name has characters no registry allows")
        v = e["versions"]
        if v != "*" and not (isinstance(v, list) and v
                             and all(isinstance(x, str) and _VERSION_RE.match(x) for x in v)):
            raise ValueError(f"{where}: versions must be \"*\" or a list of exact versions "
                             "(no spaces, ranges or \"*\" inside the list)")
        if not str(e["source"]).startswith("https://"):
            raise ValueError(f"{where}: source must be an https URL")
        for k in ("added", "expires"):
            if k in e and not _DATE_RE.match(str(e[k])):
                raise ValueError(f"{where}: {k} must be YYYY-MM-DD")
        if "expires" in e and str(e["expires"]) < str(e["added"]):
            raise ValueError(f"{where}: expires is before added")
        if not isinstance(e["reason"], str) or not e["reason"].strip():
            raise ValueError(f"{where}: reason must be a non-empty string")
    return entries  # type: ignore[return-value]


@lru_cache(maxsize=1)
def _load(path: str = str(LIST_PATH)) -> tuple:
    with open(path, encoding="utf-8") as f:
        return tuple(validate(json.load(f)))


@lru_cache(maxsize=1)
def _load_safe() -> tuple:
    """The list, or () when the file is missing or malformed: logged once, never raised,
    so a bad list can never switch off OSV's own MAL- answers. CI keeps the file honest
    (tests/test_known_malicious.py loads it strictly)."""
    try:
        return _load()
    except Exception:  # noqa: BLE001 — the list must never break a scan
        logger.error("known_malicious.json could not be loaded; the list is off",
                     exc_info=True)
        return ()


def load_entries() -> list[dict]:
    return list(_load_safe())


def _active(entry: dict, today: date | None) -> bool:
    exp = entry.get("expires")
    return not exp or (today or date.today()).isoformat() <= exp


def to_osv_record(entry: dict) -> dict:
    """The entry as an OSV ``MAL-`` record: one affected package, its listed versions (or
    every version for ``"*"``)."""
    affected: dict = {"package": {"ecosystem": entry["ecosystem"], "name": entry["name"]}}
    if entry["versions"] == "*":
        affected["ranges"] = [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]
    else:
        affected["versions"] = list(entry["versions"])
    return {
        "id": ID_PREFIX + entry["id"],
        "summary": f"Malicious code in {entry['name']} ({SOURCE_LABEL}): {entry['reason']}",
        "published": f"{entry['added']}T00:00:00Z",
        "affected": [affected],
        "references": [{"type": "REPORT", "url": entry["source"]}],
        "database_specific": {"source": SOURCE_LABEL},
    }


def same_version(eco: str, a: str, b: str) -> bool:
    """Two version strings name one release. PyPI compares by PEP 440 (``1.0`` is
    ``1.0.0``, ``1.0RC1`` is ``1.0rc1``); other registries compare exactly."""
    a, b = str(a).strip(), str(b).strip()
    if a == b:
        return True
    if eco != "PyPI":
        return False
    try:
        from packaging.version import InvalidVersion, Version
    except ImportError:  # pragma: no cover — packaging is a runtime dependency
        return False
    try:
        return Version(a) == Version(b)
    except InvalidVersion:
        return False


def _entry_lists(entry: dict, version: str | None) -> bool:
    if version is None:
        return True
    return entry["versions"] == "*" or any(
        same_version(entry["ecosystem"], str(version), v) for v in entry["versions"])


def _real_mal(vuln: dict) -> bool:
    """OSV's own malicious-package record (``MAL-``, not one of ours). A withdrawn record
    counts for nothing: it must neither hide our entry nor let housekeeping drop it."""
    if vuln.get("withdrawn"):
        return False
    ids = [str(vuln.get("id", ""))] + [str(a) for a in (vuln.get("aliases") or [])]
    return any(i.upper().startswith("MAL-") and not i.upper().startswith(ID_PREFIX)
               for i in ids)


def _osv_lists(vuln: dict, eco: str, name: str, version: str) -> bool:
    """An OSV record that names this package (exact ecosystem and name) and lists
    ``version``, or covers every version with an open ``introduced: 0`` range."""
    want = normalize_name(eco, name)
    for aff in vuln.get("affected") or []:
        pkg = aff.get("package") if isinstance(aff, dict) else None
        if not isinstance(pkg, dict):
            continue
        if str(pkg.get("ecosystem", "")).split(":", 1)[0] != eco:
            continue
        if normalize_name(eco, str(pkg.get("name", ""))) != want:
            continue
        if str(version) in [str(v) for v in (aff.get("versions") or [])]:
            return True
        for rng in aff.get("ranges") or []:
            evs = (rng or {}).get("events") or []
            if evs and all("introduced" in e for e in evs) and any(
                    e.get("introduced") == "0" for e in evs):
                return True
    return False


def osv_covers(entry: dict, osv_vulns: list[dict]) -> bool:
    """True when OSV's own ``MAL-`` records already cover every version the entry lists
    (for ``"*"``: an open-ended OSV ``MAL-`` record for the package). Such an entry can be
    dropped."""
    mals = [v for v in osv_vulns or [] if isinstance(v, dict) and _real_mal(v)]
    if not mals:
        return False
    eco, name = entry["ecosystem"], entry["name"]
    if entry["versions"] == "*":
        return any(_osv_lists(v, eco, name, "\0every") for v in mals)
    return all(any(_osv_lists(v, eco, name, ver) for v in mals) for ver in entry["versions"])


def covered_since(entry: dict, osv_vulns: list[dict]) -> str | None:
    """When OSV's ``MAL-`` records came to cover the whole entry: for each version the
    entry lists, the earliest date (YYYY-MM-DD) of a record that lists it, taking each
    record's later of ``published`` and ``modified``; then the latest of those. None when
    OSV doesn't cover the entry or no covering record has a date (unknown counts as too
    recent)."""
    if not osv_covers(entry, osv_vulns):
        return None
    mals = [v for v in osv_vulns or [] if isinstance(v, dict) and _real_mal(v)]
    eco, name = entry["ecosystem"], entry["name"]
    wanted = ["\0every"] if entry["versions"] == "*" else list(entry["versions"])
    latest = ""
    for ver in wanted:
        # The later of published and modified: OSV often adds a version to an existing
        # MAL- record later, which moves ``modified`` but not ``published`` (Kenne, #711).
        dates = [max(str(v.get("published") or "")[:10], str(v.get("modified") or "")[:10])
                 for v in mals if _osv_lists(v, eco, name, ver)]
        known = [d for d in dates if d]
        if not known:
            return None
        latest = max(latest, min(known))
    return latest or None


def records_for(eco: str | None, name: str, version: str | None = None, *,
                osv_vulns: list[dict] | None = None, today: date | None = None,
                entries: list[dict] | None = None) -> list[dict]:
    """OSV-shaped ``MAL-AGENTAVOW-…`` records for this package: active entries whose name
    matches (and, with ``version``, that list it), minus any version OSV's own ``MAL-``
    records already list for it."""
    eco = canonical_ecosystem(eco)
    if not eco or not name:
        return []
    want = normalize_name(eco, name)
    mals = [v for v in osv_vulns or [] if isinstance(v, dict) and _real_mal(v)]
    out = []
    for e in (entries if entries is not None else load_entries()):
        if e["ecosystem"] != eco or normalize_name(eco, e["name"]) != want:
            continue
        if not _active(e, today) or not _entry_lists(e, version):
            continue
        if version is not None and any(_osv_lists(v, eco, e["name"], version) for v in mals):
            continue  # OSV already lists this version as malicious
        if version is None and osv_covers(e, mals):
            continue
        out.append(to_osv_record(e))
    return out


class PartialVulns(list):
    """Our list's records alone, returned when OSV couldn't be read: ``osv_failed`` keeps
    that failure visible (a coverage gap) and keeps the answer out of any cache."""

    osv_failed = True


def merge_package_vulns(eco: str | None, name: str, osv_vulns: list[dict] | None, *,
                        today: date | None = None,
                        entries: list[dict] | None = None) -> list[dict] | None:
    """OSV's records for a package plus our list's records for it. ``osv_vulns`` None
    (OSV unreachable) stays None unless the list names the package: a listed package is
    still known-malicious when OSV can't be read."""
    ours = records_for(eco, name, osv_vulns=osv_vulns, today=today, entries=entries)
    if osv_vulns is None:
        return PartialVulns(ours) if ours else None
    return list(osv_vulns) + ours


def inject_batch(deps: list, batch: list[dict], details: dict[str, dict], *,
                 today: date | None = None,
                 entries: list[dict] | None = None) -> tuple[list[dict], dict[str, dict]]:
    """Add our records to an OSV ``querybatch`` answer (index-aligned with ``deps``) and
    their bodies to ``details``. A dependency whose OSV answer already holds a real
    ``MAL-`` id gets nothing added."""
    batch = list(batch) + [{}] * max(0, len(deps) - len(batch))
    details = dict(details)
    for i, dep in enumerate(deps):
        res = batch[i] if isinstance(batch[i], dict) else {}
        have = [v for v in res.get("vulns") or []]
        have_ids = [str(v.get("id", "")) if isinstance(v, dict) else str(v) for v in have]
        if any(_real_mal(details.get(h) or {"id": h}) for h in have_ids):
            continue
        ver = getattr(dep, "version", None) or None
        recs = records_for(getattr(dep, "ecosystem", None), getattr(dep, "name", ""),
                           ver, today=today, entries=entries)
        if ver is None:  # an unpinned dependency matches only an every-version entry
            recs = [r for r in recs if "ranges" in r["affected"][0]]
        if not recs:
            continue
        add = [{"id": r["id"]} for r in recs if r["id"] not in have_ids]
        if add:
            batch[i] = {**res, "vulns": have + add}
            for r in recs:
                details[r["id"]] = r
    return batch, details


def is_ours(vuln_id: str) -> bool:
    return str(vuln_id or "").upper().startswith(ID_PREFIX)


# ── stored results ───────────────────────────────────────────────────────────────────
# A scan applies the list when it runs. A result stored before an entry was added (the
# Redis scan cache, a community_scans row) would keep its old answer until a re-scan, and
# a package the registry has since removed may never be re-scanned. These helpers apply
# the list when a stored result is read, so every surface that serves the answer (the
# scan API, verdict.json, badge, card, Browse and the tool page) reads Do not connect for
# a listed version. ``scripts/redecide_known_malicious.py`` moves the stored rows too.

# Our surface ids for the ecosystems the list covers.
PACKAGE_SURFACES = ("pypi", "npm", "crates")


def is_listed_name(surface: str | None, name: str | None, *,
                   today: date | None = None, entries: list[dict] | None = None) -> bool:
    """True when an active entry names this package, whatever version it lists. Cheap:
    used to decide whether a stored row's version is worth looking up."""
    eco = canonical_ecosystem(surface)
    if not eco or not name:
        return False
    want = normalize_name(eco, name)
    return any(e["ecosystem"] == eco and normalize_name(eco, e["name"]) == want
               and _active(e, today)
               for e in (entries if entries is not None else load_entries()))


def listed_records(surface: str | None, name: str | None, version: str | None, *,
                   today: date | None = None,
                   entries: list[dict] | None = None) -> list[dict]:
    """Our records for this exact version (or an every-version entry). An unknown
    version never matches a version-specific entry."""
    if not name or (surface or "").lower() not in PACKAGE_SURFACES:
        return []
    recs = records_for(surface, name, version or None, today=today, entries=entries)
    if not version:
        recs = [r for r in recs if "ranges" in r["affected"][0]]
    return recs


def listed_name_keys(today: date | None = None,
                     entries: list[dict] | None = None) -> dict[str, set[str]]:
    """{our surface: normalised names} of the active entries, for a SQL filter."""
    surf = {"PyPI": "pypi", "npm": "npm", "crates.io": "crates"}
    out: dict[str, set[str]] = {}
    for e in (entries if entries is not None else load_entries()):
        if _active(e, today):
            out.setdefault(surf[e["ecosystem"]], set()).add(
                normalize_name(e["ecosystem"], e["name"]))
    return out


def stored_version(data: dict) -> str | None:
    """The exact version a stored package result was scanned at."""
    v = data.get("package_version")
    if not v:
        art = data.get("artifact_scan")
        v = art.get("version") if isinstance(art, dict) else None
    return str(v) if v else None


def apply_to_result(data: object, surface: str | None, name: str | None, *,
                    today: date | None = None, entries: list[dict] | None = None) -> object:
    """A stored package scan result with the list applied: when its scanned version is
    listed, a COPY whose ``incident_history`` marks this version known-malicious, as a
    fresh scan would (``decide()`` then reads Do not connect, naming the list's record).
    Anything else is returned unchanged (the same object). Never raises."""
    try:
        if not isinstance(data, dict) or not is_listed_name(surface, name, today=today,
                                                            entries=entries):
            return data
        recs = listed_records(surface, name, stored_version(data), today=today,
                              entries=entries)
        if not recs:
            return data
        inc = dict(data.get("incident_history") or {}) \
            if isinstance(data.get("incident_history"), dict) else {}
        have = [i for i in (inc.get("incidents") or []) if isinstance(i, dict)]
        ids = {str(i.get("id")) for i in have}
        if inc.get("current_version_affected") is True and all(r["id"] in ids for r in recs):
            return data
        new = [{"id": r["id"], "summary": r["summary"][:200], "published": r["published"],
                "aliases": [], "current_version_affected": True,
                "source": r["references"][0]["url"]}
               for r in recs if r["id"] not in ids]
        incidents = (new + have)[:10]
        inc.update(checked=inc.get("checked", True), has_incident=True,
                   current_version_affected=True, incidents=incidents,
                   count=len(incidents))
        return {**data, "incident_history": inc}
    except Exception:  # noqa: BLE001 — a stored result is served as it is
        logger.debug("known-malicious read-time check failed for %s:%s", surface, name,
                     exc_info=True)
        return data


def listed_answer(surface: str | None, name: str | None, version: str | None, *,
                  today: date | None = None,
                  entries: list[dict] | None = None) -> tuple[str, str] | None:
    """(decision, reason) for a stored answer whose package version is listed: Do not
    connect with the reason a fresh scan gives (``decide()``). None when not listed or
    the version is unknown (unless the entry covers every version)."""
    if not listed_records(surface, name, version, today=today, entries=entries):
        return None
    from src.scanner.verdict import decide

    d = decide({"incident_history": {"current_version_affected": True}})
    return d.decision, d.reason
