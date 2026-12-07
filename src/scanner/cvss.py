"""CVSS v3.0 / v3.1 base score from a vector string, per the FIRST specification
(https://www.first.org/cvss/v3.1/specification-document, section 7 and Appendix A).

Pure functions, no dependency. Only the eight base metrics are scored; temporal and
environmental metrics in the vector are accepted and ignored, because the base score is
what publishers (NVD, GitHub) list. Both 3.0 and 3.1 vectors use the 3.1 ``Roundup``:
it is the same rounding with the floating-point error fixed, so 3.0 vectors score as
their publishers list them.
"""
from __future__ import annotations

import math

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
_SCOPE = {"U", "C"}

_BASE = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
# Temporal and environmental metrics: allowed in a vector, not part of the base score.
_OPTIONAL = {"E", "RL", "RC", "CR", "IR", "AR", "MAV", "MAC", "MPR", "MUI", "MS",
             "MC", "MI", "MA"}


def roundup(x: float) -> float:
    """CVSS v3.1 Roundup (Appendix A): the smallest one-decimal number >= ``x``,
    computed on integers so 4.000000001 style float noise never rounds up a tenth."""
    n = int(round(x * 100000))
    if n % 10000 == 0:
        return n / 100000.0
    return (math.floor(n / 10000) + 1) / 10.0


def parse_v3_vector(vector: str) -> dict[str, str] | None:
    """The base metrics of a ``CVSS:3.0/...`` or ``CVSS:3.1/...`` vector, or None when it
    is not one: wrong prefix, a base metric missing, repeated or out of range, or a
    metric name the spec does not define."""
    if not isinstance(vector, str):
        return None
    parts = vector.strip().split("/")
    if len(parts) < 2 or parts[0] not in ("CVSS:3.0", "CVSS:3.1"):
        return None
    seen: dict[str, str] = {}
    for p in parts[1:]:
        key, sep, val = p.partition(":")
        if not sep or not val or key in seen:
            return None
        if key not in _BASE and key not in _OPTIONAL:
            return None
        seen[key] = val
    base = {k: seen.get(k) for k in _BASE}
    if any(v is None for v in base.values()):
        return None
    if (base["AV"] not in _AV or base["AC"] not in _AC or base["PR"] not in _PR_UNCHANGED
            or base["UI"] not in _UI or base["S"] not in _SCOPE
            or any(base[k] not in _CIA for k in ("C", "I", "A"))):
        return None
    return base  # type: ignore[return-value]


def v3_base_score(vector: str) -> float | None:
    """The CVSS v3.x base score (0.0-10.0) of ``vector``, or None when it is not a valid
    v3.0/v3.1 vector. 0.0 when the vector names no impact (C, I and A all None)."""
    m = parse_v3_vector(vector)
    if m is None:
        return None
    changed = m["S"] == "C"
    iss = 1 - (1 - _CIA[m["C"]]) * (1 - _CIA[m["I"]]) * (1 - _CIA[m["A"]])
    if changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    pr = (_PR_CHANGED if changed else _PR_UNCHANGED)[m["PR"]]
    exploitability = 8.22 * _AV[m["AV"]] * _AC[m["AC"]] * pr * _UI[m["UI"]]
    if impact <= 0:
        return 0.0
    if changed:
        return roundup(min(1.08 * (impact + exploitability), 10))
    return roundup(min(impact + exploitability, 10))


def _score(v: object) -> float | None:
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not 0 < v <= 10:
        return None
    return float(v)


def advisory_display_cvss(a: dict) -> float | None:
    """The CVSS score to show for an advisory entry: the stated or GitHub-enriched
    ``cvss`` when there is one, else ``cvss_calculated`` (worked out from its v3
    vector). None for 0.0 too: a no-impact vector says nothing worth showing."""
    if not isinstance(a, dict):
        return None
    stated = _score(a.get("cvss"))
    return stated if stated is not None else _score(a.get("cvss_calculated"))


def advisory_cvss_label(a: dict) -> str:
    """``CVSS 9.8`` for an advisory entry, or "" when it has no score to show. Rounds
    half up to one decimal, as ``verdict.known_vulnerability_phrase`` does."""
    c = advisory_display_cvss(a)
    return "" if c is None else f"CVSS {math.floor(c * 10 + 0.5) / 10:.1f}"
