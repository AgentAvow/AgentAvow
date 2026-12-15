"""Phase 1 — real supply-chain scoring (OSV + deps.dev + OpenSSF Scorecard).

Replaces/augments the scanner's ~20-package regex ``_VULN_DEPS`` list with a real
vulnerability database. The pipeline (all free / no-auth):

  parsed lockfiles  ── §``lockfiles.parse_all`` ──►  flat {ecosystem,name,version}
        │
        ├─ POST api.osv.dev/v1/querybatch ──► vuln IDs per dep (incl. transitive)
        ├─ GET  api.osv.dev/v1/vulns/{id} ──► hydrate severity (CVSS / GHSA)
        ├─ (opt) api.deps.dev/v3 ──► license / dependents / scorecard enrichment
        └─ (opt) api.scorecard.dev ──► OpenSSF Scorecard aggregate (precomputed)

A ``MAL-`` (OpenSSF known-malicious) match is an **automatic critical** distinct
from CVE severity — active malware, not merely "vulnerable".

Design rules that matter:
  * **Fail-open, always.** Any network/parse error returns ``ok=False`` and the
    caller keeps the legacy regex behaviour. A supply-chain lookup must NEVER
    break a scan (roadmap §5 Phase 1, and CLAUDE.md "never break a scan").
  * **Recomputable.** Every external DB records its snapshot date into
    ``db_snapshots`` so the subscore is offline-recomputable (§1.3 / Phase 0).
  * **Pure reducers** (``summarize_osv``, ``*_ratio``) are network-free and unit
    tested directly; the async ``analyze_supply_chain`` orchestrates I/O.

Findings are emitted as plain dicts (category/name/severity/…) so this module has
no import dependency on ``scan.py`` (which imports us) — ``scan.py`` maps them to
``Finding`` objects.
"""
from __future__ import annotations

import logging
import re
import time
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone

import httpx

from src.scanner.lockfiles import Dep

logger = logging.getLogger(__name__)

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{vuln_id}"
# CISA Known Exploited Vulnerabilities catalog (public JSON, no auth).
KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
_KEV_TTL_S = 6 * 3600
_kev_cache: tuple[float, frozenset[str]] | None = None
# A failed fetch is remembered this long, so with cisa.gov down and nothing cached
# each scan doesn't wait out the full HTTP timeout again (a negative cache).
_KEV_FAIL_TTL_S = 5 * 60
_kev_failed_at: float | None = None
DEPSDEV_VERSION_URL = (
    "https://api.deps.dev/v3/systems/{system}/packages/{name}/versions/{version}"
)
DEPSDEV_DEPS_URL = (
    "https://api.deps.dev/v3/systems/{system}/packages/{name}/versions/{version}"
    ":dependencies"
)
SCORECARD_URL = "https://api.scorecard.dev/projects/github.com/{owner}/{repo}"

# deps.dev "system" ids differ from OSV ecosystem ids.
_DEPSDEV_SYSTEM = {
    "npm": "npm",
    "PyPI": "pypi",
    "crates.io": "cargo",
    "Go": "go",
}

_SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "none": 0}

# Cap the OSV batch so a giant lockfile can't fan out into thousands of hydrate
# calls. Direct+transitive deps beyond this are still counted for coverage.
_MAX_BATCH = 1000
_MAX_HYDRATE = 200
_HTTP_TIMEOUT = 12.0


@dataclass
class SupplyChainResult:
    """Outcome of the supply-chain pipeline for one target."""

    ok: bool = False  # True only when OSV was actually queried successfully
    findings: list[dict] = field(default_factory=list)  # scanner-Finding dicts
    deps_total: int = 0  # production deps actually queried (dev excluded)
    deps_dev_excluded: int = 0  # dev-only deps skipped (never shipped to consumers)
    ecosystems: list[str] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=dict)  # severity -> count
    malicious: list[str] = field(default_factory=list)  # MAL- advisory ids
    db_snapshots: dict[str, str] = field(default_factory=dict)
    scorecard: dict | None = None
    depsdev: dict | None = None
    github_depth: dict = field(default_factory=dict)
    # Dev-only deps with an advisory on CISA's Known Exploited Vulnerabilities list
    # (ADR 0011): shown, never graded. Scanner-Finding dicts, severity "info".
    dev_toolchain_kev: list[dict] = field(default_factory=list)
    # Every parsed dep, prod and dev, as "eco|name|version|dev" (capped): the
    # vulnerability watch's index (#689). Not graded.
    dependencies: list[str] = field(default_factory=list)
    error: str | None = None

    @property
    def critical_count(self) -> int:
        return self.counts.get("critical", 0)

    @property
    def high_count(self) -> int:
        return self.counts.get("high", 0)


# ---------------------------------------------------------------------------
# Severity mapping (pure)
# ---------------------------------------------------------------------------

_CVSS_RE = re.compile(r"CVSS:3\.[01]/")


def _cvss_score(vector_or_num: str) -> float | None:
    """Best-effort numeric CVSS base score from an OSV ``severity`` entry.

    OSV severity entries carry either a CVSS vector string or a numeric score.
    We only need the coarse band, so a vector we can't fully parse falls back to
    ``None`` and the ``database_specific.severity`` label is used instead.
    """
    if not vector_or_num:
        return None
    s = vector_or_num.strip()
    try:
        return float(s)
    except ValueError:
        pass
    # Extremely small CVSS base-score estimator from the vector's key metrics —
    # enough to pick a band without a full CVSS library.
    if not _CVSS_RE.search(s):
        return None
    metrics = dict(
        part.split(":", 1) for part in s.split("/")[1:] if ":" in part
    )
    # Impact-weighted heuristic: any High impact + Network/Low-complexity ⇒ crit/high.
    impacts = [metrics.get(k, "N") for k in ("C", "I", "A")]
    high_impacts = sum(1 for v in impacts if v == "H")
    av_network = metrics.get("AV") == "N"
    low_complexity = metrics.get("AC") == "L"
    if high_impacts >= 2 and av_network and low_complexity:
        return 9.0
    if high_impacts >= 1 and av_network:
        return 7.5
    if high_impacts >= 1:
        return 5.5
    return 3.5


def _band_from_score(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


def severity_for_vuln(vuln: dict) -> str:
    """Map one hydrated OSV vuln record to a scanner severity band.

    ``MAL-`` advisories are forced to **critical** (known-malicious, not merely
    vulnerable). Otherwise prefer a CVSS band, then a database_specific label.
    """
    vid = str(vuln.get("id", ""))
    if vid.upper().startswith("MAL-"):
        return "critical"
    aliases = vuln.get("aliases") or []
    if any(str(a).upper().startswith("MAL-") for a in aliases):
        return "critical"

    best: float | None = None
    for sev in vuln.get("severity") or []:
        if not isinstance(sev, dict):
            continue
        score = _cvss_score(str(sev.get("score", "")))
        if score is not None and (best is None or score > best):
            best = score
    if best is not None:
        return _band_from_score(best)

    # Fallback: GHSA-style label under database_specific.
    label = ""
    dbs = vuln.get("database_specific")
    if isinstance(dbs, dict):
        label = str(dbs.get("severity", "")).lower()
    if label in ("critical",):
        return "critical"
    if label in ("high",):
        return "high"
    if label in ("moderate", "medium"):
        return "medium"
    if label in ("low",):
        return "low"
    # Unknown severity — treat as medium so it still dents the grade but doesn't
    # masquerade as critical.
    return "medium"


def is_malicious(vuln: dict) -> bool:
    vid = str(vuln.get("id", "")).upper()
    if vid.startswith("MAL-"):
        return True
    return any(str(a).upper().startswith("MAL-") for a in (vuln.get("aliases") or []))


# ---------------------------------------------------------------------------
# Reducer: OSV batch + hydrated details -> findings + counts (pure)
# ---------------------------------------------------------------------------


# Ecosystems whose versions we can compare: PEP 440 (PyPI) and plain semver (npm,
# crates). An OS package (Debian, Alpine) or a Go pseudo-version is never second-guessed.
_RANGE_READABLE_ECOSYSTEMS = frozenset({"npm", "PyPI", "crates.io"})
_SEMVER_RE = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z.-]+)?$")


class _UnreadableError(Exception):
    """Something in the advisory or the pinned version cannot be compared."""


def _version_key(eco: str, v: object):
    """A comparable key for ``v``, or ``_UnreadableError``. PyPI: PEP 440 (``1.0`` equals
    ``1.0.0``). npm / crates: exactly MAJOR.MINOR.PATCH with an optional pre-release
    and build; four parts, an ``npm:`` alias, a range or a tag are unreadable (never
    truncated)."""
    s = str(v or "").strip()
    if not s:
        raise _UnreadableError(v)
    if eco == "PyPI":
        from packaging.version import InvalidVersion, Version
        try:
            return Version(s)
        except InvalidVersion as exc:
            raise _UnreadableError(v) from exc
    m = _SEMVER_RE.match(s)
    if not m:
        raise _UnreadableError(v)
    pre = m.group(4) or ""
    pre_key = tuple((0, int(p), "") if p.isdigit() else (1, 0, p)
                    for p in pre.split(".")) if pre else ()
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))), 0 if pre else 1, pre_key


def _range_covers(rng: object, eco: str, cur) -> bool:
    """Whether one OSV range covers ``cur``; ``_UnreadableError`` for a range type other
    than SEMVER / ECOSYSTEM, a ``limit`` event, or any event version we cannot read."""
    if not isinstance(rng, dict) or str(rng.get("type") or "").upper() not in (
            "SEMVER", "ECOSYSTEM"):
        raise _UnreadableError(rng)
    events = rng.get("events")
    if not isinstance(events, list) or not events:
        raise _UnreadableError(rng)
    parsed = []
    for ev in events:
        if not isinstance(ev, dict) or len(ev) != 1:
            raise _UnreadableError(ev)
        (kind, val), = ev.items()
        if kind == "introduced" and str(val) == "0":
            parsed.append((0, None, kind))
            continue
        if kind not in ("introduced", "fixed", "last_affected"):
            raise _UnreadableError(ev)
        parsed.append((1, _version_key(eco, val), kind))
    try:
        parsed.sort(key=lambda p: (p[0],) if p[1] is None else (p[0], p[1]))
    except TypeError as exc:
        raise _UnreadableError(rng) from exc
    affected = False
    for _rank, key, kind in parsed:
        if kind == "introduced":
            if key is None or cur >= key:
                affected = True
        elif kind == "fixed":
            if cur >= key:
                affected = False
        elif cur > key:  # last_affected
            affected = False
    return affected


def pinned_version_is_fixed(detail: dict, dep: Dep) -> bool:
    """True only when the hydrated advisory says, beyond doubt, that the pinned version
    is not affected: every entry for this package (and every entry without a package
    name) is readable, each ``versions`` list and each range, and the version is in
    none of them. Anything unreadable (a GIT range, an unparseable version, a 4-part or
    aliased npm version, an id-only record that failed to hydrate, another ecosystem)
    keeps OSV's match: an advisory is never dropped on a guess."""
    if dep.ecosystem not in _RANGE_READABLE_ECOSYSTEMS or not dep.version:
        return False
    if not isinstance(detail, dict) or not isinstance(detail.get("affected"), list):
        return False
    from src.scanner.incident_history import _affected_entries

    try:
        cur = _version_key(dep.ecosystem, dep.version)
        entries = _affected_entries(detail, dep.ecosystem, dep.name)
        if not entries:
            return False
        for aff in entries:
            versions = aff.get("versions") or []
            ranges = aff.get("ranges") or []
            if not isinstance(versions, list) or not isinstance(ranges, list):
                return False
            if not versions and not ranges:
                return False  # an entry that lists nothing: cannot be read
            for v in versions:
                if _version_key(dep.ecosystem, v) == cur:
                    return False
            for rng in ranges:
                if _range_covers(rng, dep.ecosystem, cur):
                    return False
        return True
    except _UnreadableError:
        return False
    except Exception:  # noqa: BLE001 — a malformed record keeps OSV's answer
        return False


def summarize_osv(
    deps: list[Dep],
    batch_results: list[dict],
    vuln_details: dict[str, dict],
    *,
    lockfile_path: str = "lockfile",
) -> tuple[list[dict], dict[str, int], list[str]]:
    """Reduce OSV batch + hydrated vuln records into scanner-finding dicts.

    ``batch_results`` is the OSV ``querybatch`` ``results`` array, index-aligned
    with ``deps``. ``vuln_details`` maps ``vuln_id`` -> hydrated ``/v1/vulns/{id}``
    record. Returns ``(findings, counts, malicious_ids)``.

    Pure and deterministic — the unit tests drive this with canned JSON so no
    network is involved, and a verifier can replay it from pinned inputs.
    """
    findings: list[dict] = []
    counts: dict[str, int] = {}
    malicious: list[str] = []
    seen: set[tuple[str, str]] = set()  # (dep-key, vuln-id) de-dupe

    for idx, res in enumerate(batch_results):
        if idx >= len(deps) or not isinstance(res, dict):
            continue
        dep = deps[idx]
        for v in res.get("vulns") or []:
            vid = str(v.get("id", "")) if isinstance(v, dict) else str(v)
            if not vid:
                continue
            dep_key = f"{dep.ecosystem}:{dep.name}@{dep.version}"
            if (dep_key, vid) in seen:
                continue
            seen.add((dep_key, vid))

            detail = vuln_details.get(vid, {"id": vid})
            mal = is_malicious(detail)
            if not mal and pinned_version_is_fixed(detail, dep):
                continue  # the pinned version already has the fix: not affected
            severity = severity_for_vuln(detail)
            if mal:
                malicious.append(vid)
                severity = "critical"
            counts[severity] = counts.get(severity, 0) + 1

            summary = detail.get("summary") or detail.get("details") or ""
            summary = str(summary)[:160]
            kind = "Known-malicious package" if mal else "Vulnerable dependency"
            name = f"{kind}: {dep.name}@{dep.version} ({vid})"
            remediation = (
                "Remove this package immediately — it is flagged as malicious "
                + ("(AgentAvow known-malicious list)."
                   if vid.upper().startswith("MAL-AGENTAVOW-")
                   else "(OpenSSF MAL advisory).")
                if mal
                else f"Upgrade {dep.name} out of the {vid} affected range."
            )
            findings.append({
                "category": "dependency",
                "name": name,
                "severity": severity,
                "file_path": lockfile_path,
                "line_number": 1,
                "snippet": summary,
                "remediation": remediation,
                # Reachability: a CVE in a directly-declared prod dep weighs more than
                # one buried transitively. Unknown-directness deps default direct=True.
                "reachability": "direct" if getattr(dep, "direct", True) else "transitive",
            })
    return findings, counts, malicious


# Cap on the per-scan dependency index, so a giant monorepo lockfile can't bloat a row.
MAX_INDEXED_DEPS = 2000


def dependency_keys(deps: list[Dep]) -> list[str]:
    """``eco|name|version|dev`` per unique dep, sorted, capped at ``MAX_INDEXED_DEPS``.
    A dep listed as both prod and dev reads prod."""
    best: dict[tuple[str, str, str], bool] = {}
    for d in deps:
        if not (d.ecosystem and d.name and d.version):
            continue
        k = (d.ecosystem, d.name, d.version)
        best[k] = best.get(k, True) and bool(d.dev)
    return [f"{e}|{n}|{v}|{int(dev)}" for (e, n, v), dev in sorted(best.items())
            ][:MAX_INDEXED_DEPS]


def _cve_ids(detail: dict) -> set[str]:
    """Every CVE id an OSV record goes by: its own id and its aliases."""
    ids = {str(detail.get("id", ""))}
    ids.update(str(a) for a in (detail.get("aliases") or []) if a)
    return {i.upper() for i in ids if i.upper().startswith("CVE-")}


def dev_toolchain_kev_findings(
    dev_deps: list[Dep],
    batch_results: list[dict],
    vuln_details: dict[str, dict],
    kev_ids: frozenset[str] | set[str],
    *,
    lockfile_path: str = "lockfile",
) -> list[dict]:
    """Dev-only deps carrying a CVE on CISA's KEV list, as never-graded findings.

    A dev dependency never reaches consumers of the published package, so it must not
    move the trust grade (see ``analyze_supply_chain``). But anyone who clones the repo
    and runs its dev tooling installs it, and a KEV entry means the bug is being
    exploited now (e.g. Vite CVE-2026-140097 against exposed dev servers). So it is
    shown: severity ``info`` and ``installed=False``, which the scorer and the verdict
    both ignore (ADR 0011). Pure and deterministic, like ``summarize_osv``.
    """
    out: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for idx, res in enumerate(batch_results):
        if idx >= len(dev_deps) or not isinstance(res, dict):
            continue
        dep = dev_deps[idx]
        for v in res.get("vulns") or []:
            vid = str(v.get("id", "")) if isinstance(v, dict) else str(v)
            if not vid:
                continue
            detail = vuln_details.get(vid, {"id": vid})
            hits = sorted(_cve_ids(detail) & set(kev_ids))
            if not hits or pinned_version_is_fixed(detail, dep):
                continue
            key = (f"{dep.ecosystem}:{dep.name}@{dep.version}", hits[0])
            if key in seen:
                continue
            seen.add(key)
            out.append({
                "category": "dependency",
                "name": (f"Known-exploited vulnerability in the dev toolchain: "
                         f"{dep.name}@{dep.version} ({hits[0]})"),
                "severity": "info",
                "file_path": lockfile_path,
                "line_number": 1,
                "snippet": str(detail.get("summary") or detail.get("details") or "")[:160],
                "remediation": (
                    f"Upgrade {dep.name} before running this repo's dev tooling: "
                    f"{hits[0]} is on CISA's Known Exploited Vulnerabilities list. "
                    "Not part of the published package, so the trust score is unchanged."
                ),
                "installed": False,
            })
    return out


async def fetch_kev_ids(client: httpx.AsyncClient) -> frozenset[str] | None:
    """CVE ids on CISA's KEV catalog, cached for a few hours. None when unreachable.

    A failure is remembered for ``_KEV_FAIL_TTL_S``: until then the last good catalog
    (or None) comes back at once instead of another fetch."""
    global _kev_cache, _kev_failed_at
    now = time.monotonic()
    if _kev_cache and now - _kev_cache[0] < _KEV_TTL_S:
        return _kev_cache[1]
    if _kev_failed_at is not None and now - _kev_failed_at < _KEV_FAIL_TTL_S:
        return _kev_cache[1] if _kev_cache else None
    try:
        resp = await client.get(KEV_URL, timeout=_HTTP_TIMEOUT)
        resp.raise_for_status()
        ids = frozenset(
            str(v.get("cveID", "")).upper()
            for v in (resp.json().get("vulnerabilities") or [])
            if isinstance(v, dict) and v.get("cveID")
        )
    except (httpx.HTTPError, ValueError, AttributeError):
        _kev_failed_at = now
        return _kev_cache[1] if _kev_cache else None
    _kev_cache = (now, ids)
    _kev_failed_at = None
    return ids


def known_list_findings(deps: list[Dep]) -> tuple[list[dict], dict[str, int], list[str]]:
    """Findings from our own known-malicious list alone, with no OSV answer and no
    network (``known_malicious``). Used when the OSV lookup failed."""
    from src.scanner import known_malicious

    batch, details = known_malicious.inject_batch(deps, [{} for _ in deps], {})
    return summarize_osv(deps, batch, details)


# ---------------------------------------------------------------------------
# GitHub-depth signals — cheap, from data we already fetch (pure)
# ---------------------------------------------------------------------------

_USES_RE = re.compile(r"^\s*-?\s*uses:\s*['\"]?([^'\"\s]+)", re.MULTILINE)
_SHA40_RE = re.compile(r"^[0-9a-f]{40}$")


def hash_pinned_actions_ratio(workflow_texts: list[str]) -> dict:
    """Ratio of ``uses:`` GitHub Actions pinned to a full 40-hex SHA vs a tag.

    The tj-actions/`v3`-mutable-tag vector: a floating tag can be repointed at
    malicious code post-review. Pinned-to-SHA is the hardened posture. Local
    (``./…``) and docker refs are ignored.
    """
    total = 0
    pinned = 0
    for text in workflow_texts:
        if not text:
            continue
        for ref in _USES_RE.findall(text):
            if ref.startswith(("./", "../", "docker://")):
                continue
            total += 1
            after_at = ref.rsplit("@", 1)
            if len(after_at) == 2 and _SHA40_RE.match(after_at[1]):
                pinned += 1
    ratio = round(pinned / total, 4) if total else None
    return {"pinned": pinned, "total": total, "ratio": ratio}


def signed_commit_ratio(commits: list[dict]) -> dict:
    """Ratio of recent commits with a verified GPG/SSH signature.

    ``commits`` is the GitHub ``/commits`` API array; each element's
    ``commit.verification.verified`` is a hard-to-fake behavioural signal.
    """
    total = 0
    verified = 0
    for c in commits or []:
        if not isinstance(c, dict):
            continue
        commit = c.get("commit") or {}
        ver = commit.get("verification") if isinstance(commit, dict) else None
        if not isinstance(ver, dict):
            continue
        total += 1
        if ver.get("verified") is True:
            verified += 1
    ratio = round(verified / total, 4) if total else None
    return {"verified": verified, "total": total, "ratio": ratio}


def repo_staleness(repo_meta: dict) -> dict:
    """Archived/disabled flags + push staleness in days from repo metadata."""
    out: dict = {
        "archived": bool(repo_meta.get("archived")),
        "disabled": bool(repo_meta.get("disabled")),
        "stale_days": None,
    }
    pushed = repo_meta.get("pushed_at")
    if isinstance(pushed, str):
        try:
            dt = datetime.fromisoformat(pushed.replace("Z", "+00:00"))
            out["stale_days"] = (datetime.now(timezone.utc) - dt).days
        except ValueError:
            pass
    return out


def github_depth_findings(depth: dict) -> list[dict]:
    """Turn the cheap GitHub-depth signals into a few low/medium findings.

    Deliberately conservative severities — these are config/behavioural hygiene,
    not vulnerabilities, and the anti-gaming rule (§2.G) weights them lightly.
    """
    findings: list[dict] = []
    actions = depth.get("hash_pinned_actions") or {}
    if actions.get("total", 0) >= 3 and (actions.get("ratio") or 0) < 0.5:
        findings.append({
            "category": "dependency",
            "name": (
                f"Unpinned GitHub Actions ({actions['pinned']}/{actions['total']} "
                "pinned to SHA)"
            ),
            "severity": "low",
            "file_path": ".github/workflows",
            "line_number": 1,
            "snippet": "",
            "remediation": (
                "Pin third-party Actions to a full commit SHA — a mutable tag can "
                "be repointed at malicious code (tj-actions vector)."
            ),
        })
    stale = depth.get("staleness") or {}
    if stale.get("archived"):
        findings.append({
            "category": "dependency",
            "name": "Repository is archived (unmaintained)",
            "severity": "medium",
            "file_path": "",
            "line_number": 1,
            "snippet": "",
            "remediation": "Archived repos receive no security fixes — prefer a maintained fork.",
        })
    return findings


# ---------------------------------------------------------------------------
# Async I/O layer
# ---------------------------------------------------------------------------


async def _osv_querybatch(
    deps: list[Dep], client: httpx.AsyncClient,
) -> list[dict]:
    payload = {"queries": [d.as_osv_query() for d in deps[:_MAX_BATCH]]}
    resp = await client.post(OSV_BATCH_URL, json=payload, timeout=_HTTP_TIMEOUT)
    resp.raise_for_status()
    return resp.json().get("results", []) or []


async def _osv_hydrate(
    vuln_ids: list[str], client: httpx.AsyncClient,
) -> dict[str, dict]:
    details: dict[str, dict] = {}
    for vid in vuln_ids[:_MAX_HYDRATE]:
        try:
            resp = await client.get(
                OSV_VULN_URL.format(vuln_id=vid), timeout=_HTTP_TIMEOUT,
            )
            if resp.status_code == 200:
                details[vid] = resp.json()
        except (httpx.HTTPError, ValueError):
            continue  # a single hydrate miss just falls back to id-only severity
    return details


async def _fetch_scorecard(
    owner: str, repo: str, client: httpx.AsyncClient,
) -> dict | None:
    """OpenSSF Scorecard aggregate (precomputed). 404 ⇒ omit (fall back gracefully)."""
    try:
        resp = await client.get(
            SCORECARD_URL.format(owner=owner, repo=repo), timeout=_HTTP_TIMEOUT,
        )
        if resp.status_code == 200:
            data = resp.json()
            return {
                "score": data.get("score"),
                "date": data.get("date"),
                "checks": {
                    c.get("name"): c.get("score")
                    for c in (data.get("checks") or [])
                    if isinstance(c, dict)
                },
            }
    except (httpx.HTTPError, ValueError):
        return None
    return None


async def fetch_depsdev_default_version(
    ecosystem: str, name: str, client: httpx.AsyncClient,
) -> str | None:
    """The default (latest stable) version of a package per deps.dev, so the graph can
    be queried by exact coordinate. ``None`` fail-open."""
    system = _DEPSDEV_SYSTEM.get(ecosystem)
    if not system or not name:
        return None
    try:
        resp = await client.get(
            f"https://api.deps.dev/v3/systems/{system}/packages/{name}",
            timeout=_HTTP_TIMEOUT,
        )
        if resp.status_code != 200:
            return None
        for v in (resp.json().get("versions") or []):
            if v.get("isDefault"):
                return (v.get("versionKey") or {}).get("version")
    except (httpx.HTTPError, ValueError):
        return None
    return None


async def fetch_depsdev_indirect_keys(
    ecosystem: str, name: str, version: str, client: httpx.AsyncClient,
) -> set[str] | None:
    """The resolved dependency graph's INDIRECT (transitive) nodes for a root package,
    as a set of lowercased ``name@version`` keys, via deps.dev. ``None`` when deps.dev
    has no graph for the coordinate (unknown ecosystem, 404, or error) — fail-open, so
    the caller keeps its lockfile-derived directness.

    This is the cross-ecosystem source of REACHABILITY: a lockfile like ``Cargo.lock``
    or ``poetry.lock`` lists every transitive dep but not which are transitive, so
    without this a buried CVE weighs the same as a directly-declared one."""
    system = _DEPSDEV_SYSTEM.get(ecosystem)
    if not system or not name or not version:
        return None
    try:
        resp = await client.get(
            DEPSDEV_DEPS_URL.format(system=system, name=name, version=version),
            timeout=_HTTP_TIMEOUT,
        )
        if resp.status_code != 200:
            return None
        data = resp.json()
    except (httpx.HTTPError, ValueError):
        return None
    indirect: set[str] = set()
    for node in (data.get("nodes") or []):
        if node.get("relation") == "INDIRECT":
            vk = node.get("versionKey") or {}
            n, v = vk.get("name"), vk.get("version")
            if n and v:
                indirect.add(f"{n.lower()}@{v}")
    return indirect


async def _fetch_depsdev(
    dep: Dep, client: httpx.AsyncClient,
) -> dict | None:
    system = _DEPSDEV_SYSTEM.get(dep.ecosystem)
    if not system:
        return None
    try:
        resp = await client.get(
            DEPSDEV_VERSION_URL.format(
                system=system, name=dep.name, version=dep.version,
            ),
            timeout=_HTTP_TIMEOUT,
        )
        if resp.status_code == 200:
            data = resp.json()
            return {
                "package": f"{dep.ecosystem}:{dep.name}@{dep.version}",
                "licenses": data.get("licenses"),
                "advisoryKeys": data.get("advisoryKeys"),
            }
    except (httpx.HTTPError, ValueError):
        return None
    return None


async def analyze_supply_chain(
    lockfiles: dict[str, str],
    *,
    owner: str = "",
    repo: str = "",
    workflow_texts: list[str] | None = None,
    repo_meta: dict | None = None,
    commits: list[dict] | None = None,
    root_coord: tuple[str, str, str] | None = None,
    use_depsdev: bool = True,
    use_scorecard: bool = True,
    client: httpx.AsyncClient | None = None,
    private_importers: dict[str, set[str]] | None = None,
) -> SupplyChainResult:
    """Run the full supply-chain pipeline. **Fail-open** on any error.

    Returns a :class:`SupplyChainResult`; ``ok`` is True only when OSV was
    actually queried. On any exception the caller keeps the legacy regex path.
    ``db_snapshots`` pins every DB date consulted for offline recompute.
    """
    from src.scanner.lockfiles import parse_all

    result = SupplyChainResult()

    # Cheap, network-free GitHub-depth signals first — always safe to compute.
    depth: dict = {}
    try:
        if workflow_texts:
            depth["hash_pinned_actions"] = hash_pinned_actions_ratio(workflow_texts)
        if repo_meta:
            depth["staleness"] = repo_staleness(repo_meta)
        if commits:
            depth["signed_commits"] = signed_commit_ratio(commits)
        if depth:
            result.github_depth = depth
            result.findings.extend(github_depth_findings(depth))
    except Exception:
        logger.debug("github-depth signal computation failed", exc_info=True)

    # Dev-only dependencies are never installed by consumers of the PUBLISHED
    # package, so a vuln in one must not lower the trust grade (this is what
    # tanked zero-runtime-dep libraries like lodash to F on their dev/test deps).
    # Grade production dependencies only.
    # A monorepo's private workspace members (a docs site, examples) are never
    # published: what only they pull in is graded like a dev dependency.
    all_deps = parse_all(lockfiles, private_importers)
    deps = [d for d in all_deps if not d.dev]
    result.dependencies = dependency_keys(all_deps)
    result.deps_total = len(deps)
    result.deps_dev_excluded = len(all_deps) - len(deps)
    result.ecosystems = sorted({d.ecosystem for d in deps})
    if not deps:
        # No parseable lockfile — nothing for OSV to do, but depth signals stand.
        result.ok = bool(depth)
        return result

    owns_client = client is None
    if owns_client:
        client = httpx.AsyncClient(headers={"User-Agent": "AgentAvow-Scanner"})
    try:
        # REACHABILITY (cross-ecosystem): a lockfile like Cargo.lock/poetry.lock lists
        # every transitive dep but not which are transitive. deps.dev's resolved graph
        # for the root package tells us, so a buried CVE gets the transitive ×0.5 weight
        # instead of counting like a directly-declared one. npm already gets this from
        # package-lock nesting; this covers cargo/pypi/go. Fail-open.
        if use_depsdev and root_coord and _DEPSDEV_SYSTEM.get(root_coord[0]):
            r_eco, r_name, r_ver = root_coord
            if not r_ver:  # a repo scan has no pinned version → use the default
                r_ver = await fetch_depsdev_default_version(r_eco, r_name, client)
            indirect = (
                await fetch_depsdev_indirect_keys(r_eco, r_name, r_ver, client)
                if r_ver else None
            )
            if indirect:
                marked = 0
                # Dep is a frozen dataclass — rebuild the entry via replace() rather
                # than mutating in place (which raised FrozenInstanceError and made the
                # whole OSV pass fail-open to regex on every scan with transitive deps).
                deps = list(deps)
                for i, d in enumerate(deps):
                    if getattr(d, "direct", True) and f"{d.name.lower()}@{d.version}" in indirect:
                        deps[i] = replace(d, direct=False)
                        marked += 1
                if marked:
                    result.db_snapshots["depsdev_graph"] = f"{r_eco}:{r_name}@{r_ver}"
                    logger.debug("deps.dev reachability: %d/%d deps marked transitive for %s",
                                 marked, len(deps), r_name)

        batch = await _osv_querybatch(deps, client)
        # Collect unique vuln ids to hydrate.
        vuln_ids: list[str] = []
        seen_ids: set[str] = set()
        for res in batch:
            if not isinstance(res, dict):
                continue
            for v in res.get("vulns") or []:
                vid = str(v.get("id", "")) if isinstance(v, dict) else str(v)
                if vid and vid not in seen_ids:
                    seen_ids.add(vid)
                    vuln_ids.append(vid)

        details = await _osv_hydrate(vuln_ids, client) if vuln_ids else {}
        # Our own known-malicious list, read like OSV MAL- records (known_malicious).
        from src.scanner import known_malicious
        batch, details = known_malicious.inject_batch(deps, batch, details)
        findings, counts, malicious = summarize_osv(deps, batch, details)
        result.findings.extend(findings)
        result.counts = counts
        result.malicious = malicious
        result.ok = True
        result.db_snapshots["osv"] = datetime.now(timezone.utc).strftime("%Y-%m-%d")

        # Dev-only deps: never graded, but a KEV-listed CVE is shown (ADR 0011).
        # Fail-open: any error here leaves the graded result untouched.
        dev_deps = [d for d in all_deps if d.dev][:_MAX_BATCH]
        if dev_deps:
            try:
                kev = await fetch_kev_ids(client)
                if kev:
                    dev_batch = await _osv_querybatch(dev_deps, client)
                    dev_ids = sorted({
                        str(v.get("id", "")) if isinstance(v, dict) else str(v)
                        for r in dev_batch if isinstance(r, dict)
                        for v in (r.get("vulns") or [])
                    } - {""})
                    dev_details = await _osv_hydrate(dev_ids, client) if dev_ids else {}
                    result.dev_toolchain_kev = dev_toolchain_kev_findings(
                        dev_deps, dev_batch, dev_details, kev,
                    )
                    result.db_snapshots["kev"] = datetime.now(
                        timezone.utc,
                    ).strftime("%Y-%m-%d")
            except Exception:  # noqa: BLE001 — never let the shown-only pass fail the scan
                logger.debug("dev-toolchain KEV pass failed", exc_info=True)

        # Optional enrichment — never gates ok/failure.
        if use_scorecard and owner and repo:
            sc = await _fetch_scorecard(owner, repo, client)
            if sc:
                result.scorecard = sc
                if sc.get("date"):
                    result.db_snapshots["scorecard"] = str(sc["date"])[:10]
        if use_depsdev and deps:
            enrich: list[dict] = []
            for dep in deps[:25]:  # cap enrichment fan-out
                d = await _fetch_depsdev(dep, client)
                if d:
                    enrich.append(d)
            if enrich:
                result.depsdev = {"versions": enrich}
                result.db_snapshots["deps.dev"] = datetime.now(
                    timezone.utc,
                ).strftime("%Y-%m-%d")
    except Exception as exc:  # noqa: BLE001 — fail-open is the whole point
        result.ok = False
        result.error = str(exc)
        logger.warning(
            "Supply-chain OSV pipeline failed for %s/%s (fail-open to regex): %s",
            owner, repo, exc,
        )
        # Our known-malicious list is local data: it still applies with OSV down. The
        # failure itself stays disclosed (ok False, error set).
        if not result.malicious:
            lf, lc, lm = known_list_findings(deps)
            if lm:
                result.findings.extend(lf)
                for k, v in lc.items():
                    result.counts[k] = result.counts.get(k, 0) + v
                result.malicious = lm
    finally:
        if owns_client and client is not None:
            await client.aclose()

    return result
