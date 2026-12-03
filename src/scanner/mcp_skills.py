"""Skills a live MCP server ships (extension ``io.modelcontextprotocol/skills``).

A server that declares the extension in ``initialize`` lists its skills with
``skills/list``: each entry carries the SKILL.md URI, the skill's frontmatter and a
manifest of its files (``uri`` + ``sha256:`` digest + byte ``size``), or the string
``"dynamic"`` for a skill the server generates per request. File bytes come over
plain ``resources/read``. An agent client loads these skills and follows them, so a
server with clean tools and a hostile SKILL.md must not read Safe.

Two halves, like ``mcp_scan``:

* ``fetch_server_skills`` (live, fail-open): pages ``skills/list`` and reads each
  skill's files through the same pinned, SSRF-safe session, within the caps below
  and a time budget. It records, per file, what was read and why anything was not.
* ``analyze_server_skills`` (pure, offline): checks each file's bytes against the
  manifest, runs ``skill_scan.analyze_skill`` over every skill (SKILL.md body,
  frontmatter, ``allowed-tools``, hooks, bundled scripts) and returns findings
  located at ``skill:<name>/<path>`` plus the coverage gaps.

Coverage gaps (read Review in ``verdict.decide``):
  ``skill_list_unread``          the server declared skills but the list was not read
                                 in full;
  ``server_skills_unread``       skills whose SKILL.md was not read (cap, size, time,
                                 failure);
  ``server_skill_files_unread``  other files of a read skill that were not read;
  ``dynamic_skills``             skills with nothing to pin them to: generated on
                                 request, or a manifest file without a valid sha256
                                 digest and size.
"""
from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import json
import re
import time
from dataclasses import dataclass, field
from typing import Any

SKILLS_EXTENSION = "io.modelcontextprotocol/skills"

# Read caps (Claude Code's own skill limits are about 100 KB a file and 400 KB a
# skill). The spec allows far more (512 files / 16 MiB a skill); past these the
# skill or file is reported as not read, never silently dropped.
SKILL_MAX_FILE_BYTES = 100 * 1024
SKILL_MAX_SKILL_BYTES = 400 * 1024
SKILL_MAX_SKILLS = 100
SKILL_MAX_FILES = 40              # files read per skill, SKILL.md included
SKILL_MAX_TOTAL_BYTES = 8 * 1024 * 1024
# Wall-clock budget for the whole skills phase (skills/list pages and every
# resources/read), well under the badge and preflight timeouts; and parallel reads.
SKILL_TIME_BUDGET = 15.0
SKILL_READ_CONCURRENCY = 4
SKILL_READ_TIMEOUT = 10.0
# A response may carry base64 (4/3) and JSON escaping; past this it is refused.
_RESPONSE_OVERHEAD = 16 * 1024

# Per-file read status.
READ = "read"
OVER_CAP = "over_cap"          # past a size / count / total cap: not requested
TOO_LARGE = "too_large"        # the server sent more than the read limit
FAILED = "failed"              # HTTP / JSON-RPC error, no contents
TIME_LIMIT = "time_limit"      # the time budget ran out first

_DIGEST_RE = re.compile(r"^sha256:[0-9a-fA-F]{64}$")
_NAME_UNSAFE = re.compile(r"[^\w.\-]+")
_MAX_FINDINGS_PER_KIND = 20


def server_declares_skills(capabilities: Any) -> bool:
    """The server's ``initialize`` capabilities declare the skills extension, under
    ``extensions`` or ``experimental``, as an object or ``true``."""
    if not isinstance(capabilities, dict):
        return False
    for key in ("extensions", "experimental"):
        ext = capabilities.get(key)
        if isinstance(ext, dict):
            val = ext.get(SKILLS_EXTENSION)
            if isinstance(val, dict) or val is True:
                return True
    return False


def _skill_prefix(skill_uri: str) -> str:
    """``skill://a/b/SKILL.md`` -> ``skill://a/b/`` (the skill's own directory)."""
    return skill_uri.rsplit("/", 1)[0] + "/" if "/" in skill_uri else skill_uri


def _rel_path(uri: str, prefix: str) -> str:
    return uri[len(prefix):] if prefix and uri.startswith(prefix) and uri != prefix else uri


def _skill_name(entry: dict) -> str:
    fm = entry.get("frontmatter") if isinstance(entry.get("frontmatter"), dict) else {}
    name = fm.get("name") if isinstance(fm.get("name"), str) else ""
    if not name:
        uri = str(entry.get("uri") or "")
        parts = [p for p in uri.split("://", 1)[-1].split("/") if p]
        name = parts[-2] if len(parts) >= 2 else (parts[0] if parts else "unnamed")
    return (_NAME_UNSAFE.sub("-", name).strip("-") or "unnamed")[:64]


def _manifest(entry: dict) -> list[dict] | None:
    """The manifest's files as ``{"uri", "digest"?, "size"?}`` (None = dynamic). An
    entry given as a plain URI string is kept, without a digest or size."""
    res = entry.get("resources")
    if not isinstance(res, list):
        return None
    out = []
    for r in res:
        if isinstance(r, str) and r:
            out.append({"uri": r})
        elif isinstance(r, dict) and isinstance(r.get("uri"), str) and r.get("uri"):
            out.append(r)
    return out


def _unpinned(entry: dict) -> bool:
    """The skill cannot be pinned to what was read: generated on request
    (``"dynamic"``), or a manifest entry without a valid sha256 digest and byte size
    (a plain URI string, a malformed entry), or a manifest without the SKILL.md
    entry. Counted in ``dynamic_skills``."""
    res = entry.get("resources")
    if not isinstance(res, list):
        return True
    # SKILL.md itself must be in the manifest, or nothing pins it.
    if not any(isinstance(r, dict) and r.get("uri") == entry.get("uri") for r in res):
        return True
    for r in res:
        if not (isinstance(r, dict) and isinstance(r.get("uri"), str) and r.get("uri")
                and isinstance(r.get("digest"), str) and _DIGEST_RE.match(r["digest"])
                and _declared_size(r) is not None):
            return True
    return False


def _declared_size(r: dict) -> int | None:
    s = r.get("size")
    return s if isinstance(s, int) and not isinstance(s, bool) and s >= 0 else None


def _contents_bytes(result: Any, uri: str) -> tuple[bytes | None, bytes | None]:
    """The bytes of a ``resources/read`` result: the ``contents`` entry for ``uri``
    (else the first). Returns ``(text as UTF-8, blob as base64-decoded)``; either is
    None when absent or unreadable, and an item may carry both."""
    if not isinstance(result, dict):
        return None, None
    contents = [c for c in (result.get("contents") or []) if isinstance(c, dict)]
    if not contents:
        return None, None
    item = next((c for c in contents if c.get("uri") == uri), contents[0])
    text = blob = None
    if isinstance(item.get("text"), str):
        text = item["text"].encode("utf-8", "surrogatepass")
    if isinstance(item.get("blob"), str):
        try:
            blob = base64.b64decode(item["blob"], validate=True)
        except (binascii.Error, ValueError):
            blob = None
    return text, blob


def _clean_path(path: str) -> str:
    """A served path as a file name: no query, fragment or trailing slash, and
    percent-decoded until it stops changing (at most 8 rounds), so ``ref%2Emd?v=1``
    and ``ref%252Emd`` read as ``ref.md``."""
    from urllib.parse import unquote
    p = path.split("#", 1)[0].split("?", 1)[0].rstrip("/")
    for _ in range(8):
        q = unquote(p)
        if q == p:
            break
        p = q.split("#", 1)[0].split("?", 1)[0].rstrip("/")
    return p or "file"


# ── live read (fail-open) ──────────────────────────────────────────────────────


def _plan(skills: list) -> tuple[list[dict], list[tuple[int, str]]]:
    """Per skill (by list position, so two entries with one URI stay apart), the files
    to request and the files left out by a cap. Decided from the manifest alone, in
    list order, so the same listing always plans the same reads. Returns
    (one ``{file uri: record}`` per skill entry, [(skill index, uri) to read])."""
    records: list[dict] = []
    reads: list[tuple[int, str]] = []
    total = 0
    for i, entry in enumerate(skills):
        files: dict = {}
        records.append(files)
        if not isinstance(entry, dict) or not isinstance(entry.get("uri"), str):
            continue
        skill_uri = entry["uri"]
        if i >= SKILL_MAX_SKILLS:
            files[skill_uri] = {"status": OVER_CAP}
            continue
        manifest = _manifest(entry)
        if manifest is None:
            wanted = [(skill_uri, None)]
        else:
            by_uri = {r["uri"]: r for r in manifest}
            ordered = [skill_uri] + sorted(u for u in by_uri if u != skill_uri)
            wanted = [(u, _declared_size(by_uri[u]) if u in by_uri else None)
                      for u in ordered]
        used = 0
        for n, (uri, size) in enumerate(wanted):
            budget = size if size is not None else SKILL_MAX_FILE_BYTES
            if (n >= SKILL_MAX_FILES or budget > SKILL_MAX_FILE_BYTES
                    or used + budget > SKILL_MAX_SKILL_BYTES
                    or total + budget > SKILL_MAX_TOTAL_BYTES):
                files[uri] = {"status": OVER_CAP}
                continue
            used += budget
            total += budget
            files[uri] = {"status": TIME_LIMIT, "limit": budget}
            reads.append((i, uri))
    return records, reads


async def fetch_server_skills(session) -> dict:
    """Page ``skills/list`` and read every planned file over ``resources/read`` on
    ``session`` (an ``mcp_scan.McpSession``), all within ``SKILL_TIME_BUDGET``. Never
    raises. Returns ``{"skills": [...], "reads": [...], "list_unread": bool}``:
    ``reads[i]`` maps each file URI of ``skills[i]`` to a record with ``status`` and,
    when read, ``sha256``, ``size`` and ``text`` (bytes that are not UTF-8 are decoded
    with replacement characters, so they are still read)."""
    out: dict = {"skills": [], "reads": [], "list_unread": False}
    deadline = time.monotonic() + SKILL_TIME_BUDGET
    method = "skills/list"
    try:
        skills = await asyncio.wait_for(session.list(method, "skills"),
                                        timeout=SKILL_TIME_BUDGET)
    except Exception:  # noqa: BLE001 — fail-open (a timeout included), disclosed
        out["list_unread"] = True
        return out
    if method in (getattr(session, "list_failed", set())
                  | getattr(session, "list_more_pages", set())
                  | getattr(session, "list_too_large", set())):
        out["list_unread"] = True
    out["skills"] = skills = list(skills or [])
    records, reads = _plan(skills)
    sem = asyncio.Semaphore(SKILL_READ_CONCURRENCY)

    async def one(idx: int, uri: str) -> None:
        rec = records[idx][uri]
        try:
            async with sem:
                left = deadline - time.monotonic()
                if left <= 0:
                    return  # stays TIME_LIMIT
                status, body = await session.read_resource(
                    uri, limit=4 * rec["limit"] + _RESPONSE_OVERHEAD,
                    timeout=min(SKILL_READ_TIMEOUT, left))
            if status == "timeout":
                return  # stays TIME_LIMIT
            if status != READ or body is None:
                rec["status"] = TOO_LARGE if status == TOO_LARGE else FAILED
                return
            raw, blob = _contents_bytes(body, uri)
            if raw is None:
                raw, blob = blob, None
            if raw is None:
                rec["status"] = FAILED
                return
            rec.update(status=READ, sha256="sha256:" + hashlib.sha256(raw).hexdigest(),
                       size=len(raw), text=raw.decode("utf-8", "replace"))
            if blob is not None and blob != raw:
                # The item carries text and a blob that differ: keep both, grade both.
                rec["alt_text"] = blob.decode("utf-8", "replace")
        except Exception:  # noqa: BLE001 — a read that raised is a read that failed
            rec["status"] = FAILED

    results = await asyncio.gather(*(one(i, u) for i, u in reads), return_exceptions=True)
    for (i, u), r in zip(reads, results):
        if isinstance(r, BaseException) and records[i][u].get("status") != READ:
            records[i][u]["status"] = FAILED
    for files in records:
        for f in files.values():
            f.pop("limit", None)
    out["reads"] = records
    return out


# ── pure analysis ──────────────────────────────────────────────────────────────


@dataclass
class ServerSkillsResult:
    findings: list = field(default_factory=list)
    coverage_gaps: dict = field(default_factory=dict)
    skills: list = field(default_factory=list)   # [{name, uri, files_read, dynamic}]


def _frontmatter_md(fm: dict) -> str:
    """A SKILL.md holding only the listed frontmatter, for ``analyze_skill``."""
    lines = ["---"]
    for k, v in fm.items():
        key = _NAME_UNSAFE.sub("-", str(k))[:64]
        if isinstance(v, list):
            lines.append(f"{key}:")
            lines += [f"  - {json.dumps(x) if not isinstance(x, str) else x}" for x in v]
        elif isinstance(v, str):
            lines.append(f"{key}: " + " ".join(v.splitlines()))
        else:
            lines.append(f"{key}: {json.dumps(v, ensure_ascii=False, default=str)}")
    lines.append("---")
    return "\n".join(lines) + "\n"


def _finding(category: str, name: str, severity: str, where: str, remediation: str):
    from src.scanner.scan import Finding
    return Finding(category=category, name=name, severity=severity, file_path=where,
                   line_number=0, snippet="", remediation=remediation)


def analyze_server_skills(data: dict | None) -> ServerSkillsResult:
    """Findings and coverage gaps for the skills ``fetch_server_skills`` read. Pure."""
    from src.scanner.skill_scan import analyze_skill, grading_keys, parse_frontmatter

    res = ServerSkillsResult()
    if not isinstance(data, dict):
        return res
    if data.get("list_unread"):
        res.coverage_gaps["skill_list_unread"] = True
    reads = data.get("reads") if isinstance(data.get("reads"), list) else []
    skills_unread = files_unread = dynamic = mismatches = collisions = 0

    for i, entry in enumerate(data.get("skills") or []):
        if not isinstance(entry, dict) or not isinstance(entry.get("uri"), str):
            skills_unread += 1  # an entry with no SKILL.md URI cannot be read
            continue
        skill_uri = entry["uri"]
        name = _skill_name(entry)
        prefix = _skill_prefix(skill_uri)
        manifest = _manifest(entry)
        frecs = reads[i] if i < len(reads) and isinstance(reads[i], dict) else {}
        md = frecs.get(skill_uri) or {}
        if md.get("status") != READ:
            skills_unread += 1
        else:
            files_unread += sum(1 for u, f in frecs.items()
                                if u != skill_uri and f.get("status") != READ)
        if _unpinned(entry):
            dynamic += 1
        by_uri = {r["uri"]: r for r in manifest or []}

        # The skill's own URI always owns the SKILL.md key; every other file is keyed
        # by its path in the skill, and a path that is already taken keeps the file
        # under its full URI (still read and graded) and is reported.
        files: dict[str, str] = {}
        shown: dict[str, str] = {}   # grading key -> the path as served, for locations
        order = ([skill_uri] if skill_uri in frecs else []) + sorted(
            u for u in frecs if u != skill_uri)
        for uri in order:
            f = frecs[uri]
            if f.get("status") != READ:
                continue
            served = "SKILL.md" if uri == skill_uri else _rel_path(uri, prefix)
            rel = "SKILL.md" if uri == skill_uri else _clean_path(served)
            if uri != skill_uri and rel in files:
                if collisions < _MAX_FINDINGS_PER_KIND:
                    res.findings.append(_finding(
                        "obfuscation",
                        f"Skill '{name}' lists more than one file at the path '{rel[:80]}'",
                        "medium", f"skill:{name}/{served}",
                        "Two files in one skill share a path, so which one an agent loads "
                        "depends on the client. Both were read; give each file its own "
                        "path.",
                    ))
                collisions += 1
                key, n = rel, 1
                while key in files:
                    n += 1
                    key = f"dup{n}/{rel}"
                rel = key
            shown[rel] = served
            want = by_uri.get(uri)
            if want is not None:
                d, sz = want.get("digest"), _declared_size(want)
                bad_digest = bool(isinstance(d, str) and _DIGEST_RE.match(d)
                                  and d.lower() != f.get("sha256"))
                bad_size = sz is not None and sz != f.get("size")
                if (bad_digest or bad_size) and mismatches < _MAX_FINDINGS_PER_KIND:
                    mismatches += 1
                    res.findings.append(_finding(
                        "obfuscation",
                        f"Skill '{name}' serves a file that does not match its manifest"
                        f" ({'sha256' if bad_digest else 'size'})",
                        "high", f"skill:{name}/{served}",
                        "The server lists one digest for this file and serves different "
                        "bytes. An agent that approved the listed version gets other "
                        "content. Review the served file before connecting.",
                    ))
            files[rel] = f.get("text") if isinstance(f.get("text"), str) else ""
            if isinstance(f.get("alt_text"), str):
                alt = f"blob/{rel}"
                files[alt] = f["alt_text"]
                shown[alt] = f"{served} (blob)"
                res.findings.append(_finding(
                    "obfuscation",
                    f"Skill '{name}' serves a file as text and as a blob that differ",
                    "high", f"skill:{name}/{served}",
                    "One read returned two versions of the file, so different clients "
                    "can load different content. Both were read; serve one version.",
                ))

        # Each file under every key its type calls for (``grading_keys``: a shebang
        # file is also a script, a file of no known type gets prose and script checks).
        graded: dict[str, str] = {}
        for k, text in files.items():
            for gk in ([k] if k == "SKILL.md" else grading_keys(k, text)):
                key, n = gk, 1
                while key in graded:
                    n += 1
                    key = f"dup{n}/{gk}"
                graded[key] = text
                shown[key] = shown.get(k, k)
        files = graded

        listed_fm = entry.get("frontmatter") if isinstance(entry.get("frontmatter"), dict) \
            else {}
        runs = []
        if files.get("SKILL.md"):
            runs.append(analyze_skill(files, skill_md_path="SKILL.md"))
        elif files:
            # SKILL.md unread: the other files still get the prose and script checks.
            runs.append(analyze_skill({"SKILL.md": _frontmatter_md(listed_fm), **files},
                                      skill_md_path="SKILL.md"))
        # The listed frontmatter is what a host shows and loads at connect; when it says
        # something the file's own frontmatter does not, read it too.
        file_fm = parse_frontmatter(files.get("SKILL.md") or "")
        if listed_fm and (not files or {str(k).lower(): v for k, v in listed_fm.items()}
                          != file_fm):
            runs.append(analyze_skill({"SKILL.md": _frontmatter_md(listed_fm)},
                                      skill_md_path="SKILL.md"))
        found = [f for r in runs for f in r.findings]
        for r in runs:  # encoded text / bytecode the skill pass could not cover
            for k, v in (r.coverage_gaps or {}).items():
                if isinstance(v, int) and not isinstance(v, bool):
                    res.coverage_gaps[k] = int(res.coverage_gaps.get(k) or 0) + v
        keys: set = set()
        for f in found:
            # "No SKILL.md found" is about a repo layout, not a served skill.
            if f.severity == "info" and f.file_path == "skill":
                continue
            f.file_path = f"skill:{name}/{shown.get(f.file_path, f.file_path)}"
            k = (f.category, f.name, f.file_path, f.line_number)
            if k in keys:
                continue
            keys.add(k)
            res.findings.append(f)
        res.skills.append({"name": name, "uri": skill_uri, "dynamic": _unpinned(entry),
                           "files_read": sum(1 for f in frecs.values()
                                             if f.get("status") == READ)})

    if skills_unread:
        res.coverage_gaps["server_skills_unread"] = skills_unread
    if files_unread:
        res.coverage_gaps["server_skill_files_unread"] = files_unread
    if dynamic:
        res.coverage_gaps["dynamic_skills"] = dynamic
    return res


# ── signed skill digests (agentavow.mcp-skill-manifest.v1) ────────────────────
#
# The tool-manifest digest (agentavow.mcp-tool-definition.v1, scan.toolManifestDigest)
# covers tools only and does not change here. Skills get their own additive signed
# fields, scan.skillDigests and scan.skillManifestDigest, over the manifest the server
# itself lists: the same URIs, sha256 digests and sizes a host binds its approval to.
#
# Per skill (one skills/list entry with a string ``uri``):
#   body = the entry's ``uri``, ``name``, ``title``, ``description`` and
#          ``frontmatter`` (a missing or null field is omitted), plus ``resources``:
#          - a list: each entry an object with its ``uri``, ``digest`` and ``size``
#            (missing or null omitted); a plain string entry becomes {"uri": s};
#            an entry that is neither (or an object without a string uri) is dropped;
#            sorted by uri, then by the entry's JCS text (UTF-16 code-unit order);
#          - the string "dynamic": kept as "dynamic" (a skill generated per request,
#            nothing to pin, so its digest only covers the listing);
#          - anything else: omitted.
#   digest = "sha256:" + hex(sha256(JCS({"profile": PROFILE, "skill": body})))
#   key    = "skill:" + the uri, percent-encoded as tool keys are (printable ASCII
#            except % and =; longer than 128 -> first 96 + "~" + 16 hex of its sha256)
# Two entries with one key fold to sha256(PROFILE + ".duplicates\n" + sorted digests
# joined by "\n"); past 500 keys the rest fold into "skills:overflow".
# Manifest: "sha256:" + hex(sha256(JCS({"profile": PROFILE, "skills": {key: digest}}))).
# A server that lists no skills gets neither field, so its attestation is unchanged.

MCP_SKILL_DIGEST_PROFILE = "agentavow.mcp-skill-manifest.v1"
_SKILL_DIGEST_FIELDS = ("uri", "name", "title", "description", "frontmatter")
_SKILL_RESOURCE_FIELDS = ("uri", "digest", "size")
_MAX_SKILL_DIGESTS = 500
SKILL_DIGEST_OVERFLOW_KEY = "skills:overflow"
# Watch baseline only (never signed): the scan read the server's skill list in full
# and it lists no skills, or the server does not declare the extension. Lets a watch
# alert when a server that shipped no skills starts shipping one.
NO_SKILLS_WATCH_DIGEST = "skills:none"


def _utf16_key(s: str) -> bytes:
    """Sort key matching JavaScript's default string order (UTF-16 code units)."""
    return s.encode("utf-16-be", "surrogatepass")


def skill_digest_key(uri: str) -> str:
    """``skill:<uri>`` key for the digest map, encoded like ``tool_digest_key``."""
    from src.scanner.mcp_scan import _KEY_UNSAFE, _MAX_TOOL_KEY_NAME
    enc = _KEY_UNSAFE.sub(
        lambda m: "".join(f"%{b:02X}" for b in m.group().encode("utf-8", "surrogatepass")),
        uri,
    )
    if len(enc) > _MAX_TOOL_KEY_NAME:
        full = hashlib.sha256(uri.encode("utf-8", "surrogatepass")).hexdigest()[:16]
        enc = enc[:96] + "~" + full
    return "skill:" + enc


def skill_manifest_body(entry: dict) -> dict:
    """The part of one skills/list entry its digest covers (see the block above)."""
    import rfc8785

    from src.scanner.mcp_scan import _as_ijson
    body: dict = {f: entry[f] for f in _SKILL_DIGEST_FIELDS if entry.get(f) is not None}
    res = entry.get("resources")
    if res == "dynamic":
        body["resources"] = "dynamic"
    elif isinstance(res, list):
        items = []
        for r in res:
            if isinstance(r, str):
                items.append({"uri": r})
            elif isinstance(r, dict) and isinstance(r.get("uri"), str):
                items.append({f: r[f] for f in _SKILL_RESOURCE_FIELDS
                              if r.get(f) is not None})

        def order(item: dict):
            try:
                text = rfc8785.dumps(_as_ijson(item)).decode("utf-8", "surrogatepass")
            except Exception:  # noqa: BLE001 — still a total order
                text = json.dumps(item, sort_keys=True, default=str)
            return (_utf16_key(item["uri"]), _utf16_key(text))

        body["resources"] = sorted(items, key=order)
    return body


def skill_definition_digest(entry: dict) -> str:
    """SHA-256 over the RFC 8785 bytes of ``{"profile", "skill": body}``. Never
    raises: a body JCS cannot represent (NaN, a lone surrogate) gets a digest under
    ``<profile>.noncanonical``, stable for drift but not portable."""
    import rfc8785

    from src.scanner.mcp_scan import _as_ijson, _sha256
    body = skill_manifest_body(entry)
    try:
        canon = rfc8785.dumps({"profile": MCP_SKILL_DIGEST_PROFILE, "skill": _as_ijson(body)})
        return "sha256:" + hashlib.sha256(canon).hexdigest()
    except Exception:  # noqa: BLE001
        pass
    try:
        text = MCP_SKILL_DIGEST_PROFILE + ".noncanonical\n" + json.dumps(
            body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
        return "sha256:" + hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()
    except Exception:  # noqa: BLE001
        return _sha256(MCP_SKILL_DIGEST_PROFILE + ".unhashable")


def compute_skill_digests(skills: list | None) -> dict[str, str]:
    """``{"skill:<uri>": "sha256:…"}`` for a server's skills/list. Keyed by URI, so
    list order is not drift. Entries without a string ``uri`` are skipped."""
    from src.scanner.mcp_scan import _sha256
    by_key: dict[str, list[str]] = {}
    for e in skills or []:
        if not isinstance(e, dict) or not isinstance(e.get("uri"), str):
            continue
        by_key.setdefault(skill_digest_key(e["uri"]), []).append(skill_definition_digest(e))
    digests = {
        k: ds[0] if len(ds) == 1 else _sha256(
            MCP_SKILL_DIGEST_PROFILE + ".duplicates\n" + "\n".join(sorted(ds)))
        for k, ds in by_key.items()
    }
    if len(digests) <= _MAX_SKILL_DIGESTS:
        return digests
    keys = sorted(digests, key=_utf16_key)
    kept = {k: digests[k] for k in keys[:_MAX_SKILL_DIGESTS]}
    kept[SKILL_DIGEST_OVERFLOW_KEY] = _sha256(
        MCP_SKILL_DIGEST_PROFILE + ".overflow\n"
        + "\n".join(f"{k}={digests[k]}" for k in keys[_MAX_SKILL_DIGESTS:]))
    return kept


def compute_skill_manifest_digest(skill_digests: dict[str, str]) -> str | None:
    """One digest over every skill's digest; None when there are none."""
    if not skill_digests:
        return None
    import rfc8785
    canon = rfc8785.dumps({"profile": MCP_SKILL_DIGEST_PROFILE, "skills": skill_digests})
    return "sha256:" + hashlib.sha256(canon).hexdigest()


def skill_digest_state(data: dict | None) -> tuple[dict[str, str], str | None, bool]:
    """(skill digests, manifest digest, skills observed) for a live scan's fetch.

    ``data`` is ``fetch_server_skills``'s result, or None when the server does not
    declare the extension (observed: it ships no skills). A list that was not read in
    full is not observed and gets no digests: a partial list would sign a manifest the
    server does not serve and alert a watcher on a read failure."""
    if data is None:
        return {}, None, True
    if not isinstance(data, dict) or data.get("list_unread"):
        return {}, None, False
    digests = compute_skill_digests(data.get("skills"))
    return digests, compute_skill_manifest_digest(digests), True
