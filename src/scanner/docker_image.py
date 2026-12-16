"""Container image checks that need the network, run after the layer walk.

``scan_package`` calls :func:`apply_docker_image_extras` for ``docker`` coordinates,
after the static engine has graded the image's own files and before scoring:

* **CVE check** — the installed-package inventory from
  :mod:`src.scanner.docker_layers` (dpkg / apk OS packages by their distro *source*
  package, plus Python and npm packages) goes to OSV ``querybatch``. Only advisories
  with a released fix are reported: "rebuild on an updated base image" is something
  the image author can act on, while a distro CVE with no fix anywhere is not. They are
  ``dependency`` findings, so like every dependency advisory they never decide the
  answer and their score cost is the bounded, saturating dependency penalty (OS
  packages weigh as transitive). A known-malicious (OpenSSF MAL) package is the
  exception, exactly as for repos.
* **Provenance** — cosign signatures (``sha256-<digest>.sig``, keyless Fulcio
  certificate), cosign attestations (``.att``, DSSE in-toto) and OCI referrers carrying
  a Sigstore bundle, all looked up by the image's digest and verified offline with the
  same gates as npm/PyPI provenance (trusted CI issuer, identity bound to the image's
  declared source repo, signed digest equals the image's digest). Unsigned images read
  "none published", which is N/A, never a penalty.
* **Image summary** — ``artifact_scan["image"]``: what was actually read (layers, app
  files, packages, distro) for the Check page's scan-depth line.

Fail-open throughout: any network or parse error leaves that part out and says so; an
image scan never fails because OSV or a registry hiccuped.
"""
from __future__ import annotations

import asyncio
import json
import logging
import posixpath
import re
import shlex
import time
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone

import httpx

from src.scanner.docker_layers import ImagePackage, os_label, osv_ecosystem
from src.scanner.lockfiles import Dep
from src.scanner.supply_chain import OSV_BATCH_URL, OSV_VULN_URL, is_malicious, summarize_osv

logger = logging.getLogger(__name__)

_HTTP_TIMEOUT = 12.0
_OSV_BATCH = 1000            # OSV querybatch limit per request
_MAX_HYDRATE = 600           # vuln records fetched for fix + severity
_HYDRATE_CONCURRENCY = 16
_VULN_TIME_BUDGET = 12.0     # seconds for the whole CVE check (hard cap, see below)
_PROV_TIME_BUDGET = 8.0      # seconds for the signature lookups

_SIG_ANNOTATION = "dev.cosignproject.cosign/signature"
_CERT_ANNOTATION = "dev.sigstore.cosign/certificate"
_BUNDLE_ANNOTATION = "dev.sigstore.cosign/bundle"
_DSSE_MEDIA = "application/vnd.dsse.envelope.v1+json"
_SIMPLESIGN_MEDIA = "application/vnd.dev.cosign.simplesigning.v1+json"
# Fulcio certificate extensions (github.com/sigstore/fulcio/blob/main/docs/oid-info.md)
_OID_SOURCE_REPO_URI = "1.3.6.1.4.1.57264.1.12"
_OID_SOURCE_REPO_DIGEST = "1.3.6.1.4.1.57264.1.13"
_OID_GITHUB_WORKFLOW_SHA = "1.3.6.1.4.1.57264.1.3"

COSIGN_VERIFY_METHOD = (
    "cosign keyless signature: ECDSA/RSA/Ed25519 over the signed payload against the "
    "Fulcio leaf certificate (cryptography, offline); trusted-CI issuer + source-repo "
    "identity gate; signed image digest must equal the scanned image's digest. "
    "NOT anchored to Fulcio TUF trust-root; Rekor inclusion NOT proven offline."
)


# ---------------------------------------------------------------------------------------
# CVE check
# ---------------------------------------------------------------------------------------
def image_deps(packages: list[ImagePackage], os_release: dict) -> tuple[list[Dep], str | None]:
    """OSV query entries for the inventory, deduplicated. OS packages are queried by
    their distro source package (one source builds many binary packages) and marked
    transitive; language packages keep full weight. Returns ``(deps, os_ecosystem)``;
    OS packages are left out when the distro isn't one OSV indexes."""
    os_eco = osv_ecosystem(os_release)
    deps: list[Dep] = []
    seen: set = set()
    for p in packages:
        if p.kind == "os":
            if not os_eco:
                continue
            key = (os_eco, p.source or p.name, p.source_version or p.version)
            dep = Dep(ecosystem=os_eco, name=key[1], version=key[2], direct=False)
        elif p.ecosystem in ("PyPI", "npm"):
            key = (p.ecosystem, p.name.lower() if p.ecosystem == "PyPI" else p.name,
                   p.version)
            dep = Dep(ecosystem=p.ecosystem, name=p.name, version=p.version)
        else:
            continue
        if key in seen:
            continue
        seen.add(key)
        deps.append(dep)
    return deps, os_eco


def has_released_fix(vuln: dict, dep: Dep) -> bool:
    """True when the advisory names a fixed version for this package in this ecosystem
    (a ``fixed`` event in one of its ranges). Known-malicious records always count."""
    if is_malicious(vuln):
        return True
    for aff in vuln.get("affected") or []:
        if not isinstance(aff, dict):
            continue
        pkg = aff.get("package") or {}
        if str(pkg.get("ecosystem") or "") != dep.ecosystem:
            continue
        if str(pkg.get("name") or "").lower() != dep.name.lower():
            continue
        for rng in aff.get("ranges") or []:
            for ev in (rng or {}).get("events") or []:
                if isinstance(ev, dict) and ev.get("fixed"):
                    return True
    return False


def fixed_version(vuln: dict, dep: Dep) -> str | None:
    """The first fixed version listed for this package (for the remediation line)."""
    for aff in vuln.get("affected") or []:
        pkg = (aff or {}).get("package") or {}
        if str(pkg.get("ecosystem") or "") != dep.ecosystem \
                or str(pkg.get("name") or "").lower() != dep.name.lower():
            continue
        for rng in aff.get("ranges") or []:
            for ev in (rng or {}).get("events") or []:
                if isinstance(ev, dict) and ev.get("fixed"):
                    return str(ev["fixed"])
    return None


def reduce_image_vulns(
    deps: list[Dep], batch: list[dict], details: dict[str, dict], *, label: str,
) -> tuple[list[dict], dict]:
    """Pure: OSV batch results + hydrated records → (finding dicts, summary). Keeps only
    advisories with a released fix (and MAL records); an advisory whose record couldn't
    be fetched is counted as unchecked, never reported as a finding."""
    filtered: list[dict] = []
    total_ids: set = set()
    fixable_ids: set = set()
    unchecked: set = set()
    fixed_for: dict = {}
    for idx, res in enumerate(batch):
        if idx >= len(deps) or not isinstance(res, dict):
            filtered.append({})
            continue
        dep = deps[idx]
        keep = []
        for v in res.get("vulns") or []:
            vid = str(v.get("id", "")) if isinstance(v, dict) else str(v)
            if not vid:
                continue
            total_ids.add(vid)
            detail = details.get(vid)
            if detail is None:
                unchecked.add(vid)
                continue
            if has_released_fix(detail, dep):
                fixable_ids.add(vid)
                keep.append({"id": vid})
                fixed_for[(dep.name, dep.version, vid)] = fixed_version(detail, dep)
        filtered.append({"vulns": keep})
    findings, counts, malicious = summarize_osv(deps, filtered, details, lockfile_path=label)
    for f in findings:
        if f["name"].startswith("Known-malicious"):
            continue
        # "Vulnerable dependency: <name>@<version> (<id>)" → name the fixed release.
        try:
            coord, vid = f["name"].split(": ", 1)[1].rsplit(" (", 1)
            name, version = coord.rsplit("@", 1)
            fixed = fixed_for.get((name, version, vid.rstrip(")")))
        except ValueError:
            fixed = None
        if fixed:
            f["remediation"] = (
                f"Fixed in {name} {fixed}. Rebuild on an updated base image "
                "(or upgrade the package) to pick it up."
            )
    summary = {
        "ok": True,
        "vulns_total": len(total_ids),
        "fixable": len(fixable_ids),
        "unfixed": len(total_ids - fixable_ids - unchecked),
        "unchecked": len(unchecked),
        "counts": counts,
        "malicious": malicious,
    }
    return findings, summary


async def _hydrate(ids: list[str], client: httpx.AsyncClient, deadline: float) -> dict:
    sem = asyncio.Semaphore(_HYDRATE_CONCURRENCY)
    out: dict[str, dict] = {}

    async def one(vid: str) -> None:
        async with sem:
            if time.monotonic() > deadline:
                return
            try:
                r = await client.get(OSV_VULN_URL.format(vuln_id=vid), timeout=_HTTP_TIMEOUT)
                if r.status_code == 200:
                    out[vid] = r.json()
            except (httpx.HTTPError, ValueError):
                return

    await asyncio.gather(*(one(v) for v in ids[:_MAX_HYDRATE]))
    return out


async def check_image_vulnerabilities(
    packages: list[ImagePackage], os_release: dict, *, client: httpx.AsyncClient,
    time_budget: float = _VULN_TIME_BUDGET,
) -> tuple[list[dict], dict]:
    """OSV check of the image's packages. Fail-open: returns ``([], {"ok": False, …})``
    on any error."""
    deps, os_eco = image_deps(packages, os_release)
    by_eco = Counter(p.ecosystem for p in packages)
    base = {
        "os": os_label(os_release),
        "osv_ecosystem": os_eco,
        "packages_found": {k: v for k, v in sorted(by_eco.items())},
        "packages_checked": len(deps),
    }
    if any(p.kind == "os" for p in packages) and not os_eco:
        base["note"] = "this distro isn't in the vulnerability database; OS packages not checked"
    if not deps:
        return [], {**base, "ok": False, "error": "no checkable packages found"}
    deadline = time.monotonic() + time_budget
    try:
        batch: list[dict] = []
        for i in range(0, len(deps), _OSV_BATCH):
            chunk = deps[i:i + _OSV_BATCH]
            r = await client.post(
                OSV_BATCH_URL, json={"queries": [d.as_osv_query() for d in chunk]},
                timeout=_HTTP_TIMEOUT,
            )
            r.raise_for_status()
            res = r.json().get("results") or []
            batch.extend(res + [{}] * (len(chunk) - len(res)))
        ids: list[str] = []
        seen: set = set()
        for res in batch:
            for v in (res or {}).get("vulns") or []:
                vid = str(v.get("id", "")) if isinstance(v, dict) else str(v)
                if vid and vid not in seen:
                    seen.add(vid)
                    ids.append(vid)
        details = await _hydrate(ids, client, deadline) if ids else {}
        # Our own known-malicious list, read like OSV MAL- records (known_malicious).
        from src.scanner import known_malicious
        batch, details = known_malicious.inject_batch(deps, batch, details)
        label = f"image packages ({base['os']})" if base["os"] else "image packages"
        findings, summary = reduce_image_vulns(deps, batch, details, label=label)
        summary.update(base)
        summary["db_snapshots"] = {"osv": datetime.now(timezone.utc).strftime("%Y-%m-%d")}
        return findings, summary
    except Exception as exc:  # noqa: BLE001 — fail-open
        logger.warning("image OSV check failed (fail-open): %s", exc)
        return [], {**base, "ok": False, "error": "vulnerability lookup failed"}


def known_list_image_findings(packages: list[ImagePackage],
                              os_release: dict) -> tuple[list[dict], dict]:
    """The image's packages checked against our own known-malicious list only, with no
    OSV answer and no network. Used when the OSV check failed or timed out."""
    from src.scanner import known_malicious

    deps, _ = image_deps(packages, os_release)
    if not deps:
        return [], {"malicious": [], "counts": {}}
    batch, details = known_malicious.inject_batch(deps, [{} for _ in deps], {})
    findings, summary = reduce_image_vulns(deps, batch, details, label="image packages")
    return findings, {"malicious": summary["malicious"], "counts": summary["counts"]}


# ---------------------------------------------------------------------------------------
# Provenance (cosign signatures / attestations / OCI referrers)
# ---------------------------------------------------------------------------------------
def _pem_to_der(pem: str) -> bytes | None:
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives.serialization import Encoding

        cert = x509.load_pem_x509_certificate(pem.encode("utf-8"))
        return cert.public_bytes(Encoding.DER)
    except Exception:  # noqa: BLE001
        return None


def cert_source(cert_der: bytes) -> dict:
    """The source repo and commit a Fulcio certificate binds (GitHub Actions flow), or
    {} when the extensions are absent."""
    from src.scanner.provenance import _decode_der_string, normalize_repo

    out: dict = {}
    try:
        from cryptography import x509

        cert = x509.load_der_x509_certificate(cert_der)
    except Exception:  # noqa: BLE001
        return out
    for oid, key in ((_OID_SOURCE_REPO_URI, "repo"), (_OID_SOURCE_REPO_DIGEST, "commit"),
                     (_OID_GITHUB_WORKFLOW_SHA, "commit")):
        if key in out:
            continue
        try:
            ext = cert.extensions.get_extension_for_oid(x509.ObjectIdentifier(oid))
            raw = getattr(ext.value, "value", None)
            val = _decode_der_string(raw) if isinstance(raw, bytes) else None
        except Exception:  # noqa: BLE001
            val = None
        if val:
            out[key] = normalize_repo(val) if key == "repo" else val
    return out


def verify_raw_signature(cert_der: bytes, payload: bytes, signature: bytes) -> bool:
    """Verify a plain (non-DSSE) signature over ``payload`` — cosign's simple-signing
    format — against the leaf certificate's key. False on any mismatch or error."""
    try:
        from cryptography import x509
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding

        key = x509.load_der_x509_certificate(cert_der).public_key()
    except Exception:  # noqa: BLE001
        return False
    try:
        if isinstance(key, ec.EllipticCurvePublicKey):
            algo = hashes.SHA384() if key.curve.key_size >= 384 else hashes.SHA256()
            key.verify(signature, payload, ec.ECDSA(algo))
        elif isinstance(key, ed25519.Ed25519PublicKey):
            key.verify(signature, payload)
        else:
            key.verify(signature, payload, padding.PKCS1v15(), hashes.SHA256())
        return True
    except InvalidSignature:
        return False
    except Exception:  # noqa: BLE001
        return False


def verify_simple_signing(
    payload: bytes, signature: bytes, cert_der: bytes, *, coordinate: str,
    image_digests: tuple[str, ...], claimed_repo: str | None,
):
    """Pure: verify one cosign simple-signing signature into a ``ProvenanceResult``.

    ``verified`` requires all of: the signature checks against the certificate, the
    issuer is a trusted CI, the certificate's identity binds to the claimed source repo
    (when the image declares one), and the payload's signed digest is this image's."""
    from src.scanner.provenance import (
        HOSTED_CI_ISSUERS,
        TRUSTED_CI_ISSUERS,
        ProvenanceResult,
        extract_cert_identity,
        normalize_repo,
    )

    res = ProvenanceResult(surface="docker", coordinate=coordinate,
                           claimed_repo=normalize_repo(claimed_repo),
                           method=COSIGN_VERIFY_METHOD)
    res.present = True
    res.predicate_type = "cosign container image signature"
    res.notes.append("trust-root NOT anchored to Fulcio TUF; Rekor inclusion NOT proven offline")
    try:
        doc = json.loads(payload.decode("utf-8"))
        signed = (((doc.get("critical") or {}).get("image") or {})
                  .get("docker-manifest-digest"))
    except Exception:  # noqa: BLE001
        signed = None
    res.subject_digest = signed
    res.subject_matches = bool(signed) and signed in image_digests
    res.verification_level = "structural"
    identity = extract_cert_identity(cert_der)
    res.identity = identity
    src = cert_source(cert_der)
    issuer, san = identity.get("issuer"), identity.get("san")
    res.binding = {k: v for k, v in {"repo": src.get("repo"), "commit": src.get("commit"),
                                     "builder": san}.items() if v}
    res.builder_hosted = issuer in HOSTED_CI_ISSUERS if issuer else None
    if res.claimed_repo and src.get("repo"):
        res.source_matches_claim = src["repo"] == res.claimed_repo
    res.signature_valid = verify_raw_signature(cert_der, payload, signature)
    if not res.signature_valid:
        res.notes.append("signature did NOT verify against the certificate")
        return res
    res.verification_level = "signature"
    if issuer not in TRUSTED_CI_ISSUERS:
        res.notes.append(f"OIDC issuer not in trusted-CI set ({issuer!r})")
        res.source_matches_claim = False
        return res
    if res.claimed_repo:
        bound = src.get("repo") == res.claimed_repo or (
            bool(san) and "/".join(res.claimed_repo.split("/")[-2:]) in san)
        if not bound:
            res.notes.append("certificate identity does not bind to the image's source repo")
            res.source_matches_claim = False
            return res
    if not res.subject_matches:
        res.notes.append("signed digest is not this image's digest")
        return res
    res.verified = True
    res.certified_eligible = bool(res.builder_hosted
                                  and res.source_matches_claim in (True, None))
    return res


async def _registry_json(url: str, client: httpx.AsyncClient, token: str | None,
                         accept: str, verify_digest: str | None = None) -> dict | None:
    from src.scanner.artifact_fetch import _docker_get

    raw = await _docker_get(url, client, token=token, accept=accept,
                            verify_digest=verify_digest, max_bytes=2 * 1024 * 1024)
    if raw is None:
        return None
    try:
        doc = json.loads(raw)
    except ValueError:
        return None
    return doc if isinstance(doc, dict) else None


async def _blob(url: str, client: httpx.AsyncClient, token: str | None,
                digest: str) -> bytes | None:
    from src.scanner.artifact_fetch import _docker_get

    return await _docker_get(url, client, token=token, verify_digest=digest,
                             max_bytes=4 * 1024 * 1024)


_MANIFEST_ACCEPT = "application/vnd.oci.image.manifest.v1+json"


async def _attestation_material(reg: str, repo: str, digest: str, client, token) -> list:
    """DSSE in-toto envelopes from a cosign ``.att`` tag (cert in the layer annotation)
    and Sigstore bundles from OCI referrers, as provenance ``material`` items."""
    from src.scanner.provenance import INTOTO_PAYLOAD_TYPE, _b64d, parse_npm_attestations

    material: list = []
    hexd = digest.split(":", 1)[1]
    man = await _registry_json(f"{reg}/v2/{repo}/manifests/sha256-{hexd}.att", client, token,
                               _MANIFEST_ACCEPT)
    for layer in (man or {}).get("layers") or []:
        if not isinstance(layer, dict) or layer.get("mediaType") != _DSSE_MEDIA:
            continue
        ann = layer.get("annotations") or {}
        cert_der = _pem_to_der(ann.get(_CERT_ANNOTATION) or "")
        raw = await _blob(f"{reg}/v2/{repo}/blobs/{layer.get('digest')}", client, token,
                          str(layer.get("digest")))
        try:
            env = json.loads(raw or b"{}")
            payload = _b64d(env.get("payload", ""))
            sigs = env.get("signatures") or []
            sig = _b64d(sigs[0]["sig"]) if sigs and sigs[0].get("sig") else b""
            statement = json.loads(payload.decode("utf-8"))
        except Exception:  # noqa: BLE001
            continue
        material.append({
            "predicate_type": statement.get("predicateType"),
            "payload_type": env.get("payloadType") or INTOTO_PAYLOAD_TYPE,
            "payload": payload, "statement": statement, "signature": sig,
            "cert_der": cert_der, "rekor_index": None,
        })
    idx = await _registry_json(f"{reg}/v2/{repo}/referrers/{digest}", client, token,
                               "application/vnd.oci.image.index.v1+json")
    for desc in ((idx or {}).get("manifests") or [])[:10]:
        if not isinstance(desc, dict) or "sigstore.bundle" not in str(
                desc.get("artifactType") or ""):
            continue
        m = await _registry_json(f"{reg}/v2/{repo}/manifests/{desc.get('digest')}", client,
                                 token, _MANIFEST_ACCEPT, verify_digest=desc.get("digest"))
        for layer in ((m or {}).get("layers") or [])[:2]:
            raw = await _blob(f"{reg}/v2/{repo}/blobs/{layer.get('digest')}", client, token,
                              str(layer.get("digest")))
            try:
                bundle = json.loads(raw or b"{}")
            except ValueError:
                continue
            material.extend(parse_npm_attestations({"attestations": [{"bundle": bundle}]}))
    return material


async def _simple_signature(reg: str, repo: str, digest: str, client, token):
    """(payload, signature, cert_der) from a cosign ``.sig`` tag, or None."""
    from src.scanner.provenance import _b64d

    hexd = digest.split(":", 1)[1]
    man = await _registry_json(f"{reg}/v2/{repo}/manifests/sha256-{hexd}.sig", client, token,
                               _MANIFEST_ACCEPT)
    for layer in (man or {}).get("layers") or []:
        if not isinstance(layer, dict) or layer.get("mediaType") != _SIMPLESIGN_MEDIA:
            continue
        ann = layer.get("annotations") or {}
        cert_der = _pem_to_der(ann.get(_CERT_ANNOTATION) or "")
        sig_b64 = ann.get(_SIG_ANNOTATION)
        if not cert_der or not sig_b64:
            continue  # key-based (non-keyless) signature: no identity to check
        payload = await _blob(f"{reg}/v2/{repo}/blobs/{layer.get('digest')}", client, token,
                              str(layer.get("digest")))
        if payload is None:
            continue
        try:
            return payload, _b64d(sig_b64), cert_der
        except Exception:  # noqa: BLE001
            continue
    return None


async def analyze_image_provenance(image: dict, *, display: str, client: httpx.AsyncClient):
    """Look up and verify the image's signatures/attestations. Fail-open: returns a
    "not present" result on any error."""
    from src.scanner.artifact_fetch import (
        DOCKER_AUTH,
        DOCKER_REGISTRY,
        GHCR_AUTH,
        GHCR_REGISTRY,
        _docker_token,
    )
    from src.scanner.provenance import ProvenanceResult, normalize_repo, verify_material

    index_digest = image.get("index_digest") or ""
    platform_digest = image.get("platform_digest") or index_digest
    claimed = image.get("source_label")
    coordinate = f"{display}@{index_digest}"
    fallback = ProvenanceResult(surface="docker", coordinate=coordinate,
                                claimed_repo=normalize_repo(claimed),
                                method=COSIGN_VERIFY_METHOD)
    if image.get("has_build_attestation"):
        fallback.notes.append(
            "unsigned BuildKit build attestation present; it isn't signed, so it can't be "
            "verified")
    if not index_digest.startswith("sha256:"):
        return fallback
    ghcr = image.get("registry") == "ghcr"
    reg = GHCR_REGISTRY if ghcr else DOCKER_REGISTRY
    repo = image.get("repo") or ""
    digests = tuple(dict.fromkeys([index_digest, platform_digest]))
    try:
        token = await _docker_token(GHCR_AUTH if ghcr else DOCKER_AUTH, repo, client)
        for dg in digests:
            material = await _attestation_material(reg, repo, dg, client, token)
            if material:
                res = verify_material(material, surface="docker", coordinate=coordinate,
                                      claimed_repo=claimed, artifact_digest=dg,
                                      scan_depth="artifact")
                res.method = res.method or COSIGN_VERIFY_METHOD
                return res
        for dg in digests:
            sig = await _simple_signature(reg, repo, dg, client, token)
            if sig:
                payload, signature, cert_der = sig
                return verify_simple_signing(payload, signature, cert_der,
                                             coordinate=coordinate, image_digests=digests,
                                             claimed_repo=claimed)
    except Exception as exc:  # noqa: BLE001 — fail-open
        fallback.error = str(exc)[:200]
        logger.warning("image provenance lookup failed for %s: %s", display, exc)
    return fallback


# ---------------------------------------------------------------------------------------
# Orchestration (called from scan_package)
# ---------------------------------------------------------------------------------------
# ---------------------------------------------------------------------------------------
# The image's own server package
# ---------------------------------------------------------------------------------------
# The package the image RUNS is the server itself, not a dependency of it: a published
# advisory on it reads like an npm / PyPI package's own advisory (Review, or Do not
# connect at CVSS 9.0+), where the inventory's OSV check above only ever adds
# dependency-class findings. It is found from what the image contains and runs (the
# OCI config's Entrypoint + Cmd, the app's package.json / pyproject.toml, the installed
# inventory). Rules:
#
# * A launcher, package manager, runtime or framework is never the server (``_DENY``):
#   ``npm start``, ``uvicorn app:app`` or ``fastmcp run x.py`` must not put npm's,
#   uvicorn's or fastmcp's advisories on the server. Flags that take a value are
#   skipped with their value. ``fastmcp run x.py`` / ``python x.py`` resolve to the
#   script's own package when it has one, else nothing.
# * Origin decides how a version is read. A **registry** release (npm: installed under
#   node_modules with registry-download evidence; PyPI: a dist-info with no
#   direct_url.json, or one naming a files.pythonhosted.org archive) is read by version,
#   exactly like a package scan. A **source** build (the app's own package.json /
#   pyproject, or a dist-info installed from a local directory or VCS) is NOT read by
#   version, since a source tree's version field need not match any release: see the
#   date rule in ``scan._apply_image_own_package_advisories``. Private packages and
#   placeholder versions (``0.0.0*``, ``*-development``) are never looked up.
# * Exactly one package, or none. Anything ambiguous resolves to nothing, which leaves
#   the scan as it was.

_DENY = frozenset({
    "npm", "npx", "node", "nodejs", "pnpm", "pnpx", "yarn", "corepack", "bun", "bunx",
    "deno", "python", "python3", "pip", "pip3", "pipx", "uv", "uvx", "poetry", "pdm",
    "hatch", "fastmcp", "mcp", "uvicorn", "gunicorn", "hypercorn", "granian", "daphne",
    "supergateway", "mcp-proxy", "mcpo", "tini", "dumb-init", "sh", "bash", "ash",
    "dash", "zsh", "env", "exec", "su-exec", "gosu", "tsx", "ts-node", "nodemon", "pm2",
})
_NODE_BINS = frozenset({"node", "nodejs"})
_PY_BINS_RE = re.compile(r"^python(?:\d+(?:\.\d+)?)?$")
_SHELLS = frozenset({"sh", "bash", "ash", "dash", "zsh"})
_ENTRY_WRAPPERS = frozenset({"docker-entrypoint.sh", "tini", "dumb-init", "--", "env"})
_SHELL_META_RE = re.compile(r"[|;&<>`$()\n]")
_PLACEHOLDER_VER_RE = re.compile(r"^0\.0\.0(?:$|[-+.])|development|semantically-released",
                                 re.IGNORECASE)
_SEMVER_EXACT_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$")
_GH_SLUG_RE = re.compile(
    r"github\.com[/:]([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?(?:[/#?]|$)", re.IGNORECASE)
_NODE_VALUE_FLAGS = frozenset({"-r", "--require", "--import", "--loader",
                               "--experimental-loader", "--env-file", "-C", "--conditions",
                               "--input-type", "--title", "--stack-size"})
_PY_VALUE_FLAGS = frozenset({"-W", "-X", "--check-hash-based-pycs"})
_UV_RUN_VALUE_FLAGS = frozenset({"--with", "--with-editable", "--with-requirements",
                                 "--directory", "--project", "--from", "--python", "-p",
                                 "--env-file", "--extra", "--group", "--package", "--index",
                                 "--default-index", "--index-url", "--extra-index-url",
                                 "-w", "--only-group", "--no-group"})
_UVX_VALUE_FLAGS = frozenset({"--from", "--with", "--with-editable", "--with-requirements",
                              "--python", "-p", "--index", "--index-url",
                              "--extra-index-url", "--default-index", "--env-file"})
_NPX_VALUE_FLAGS = frozenset({"-p", "--package", "-c", "--call", "--registry",
                              "--userconfig", "--cache"})
_WRAPPER_VALUE_FLAGS = frozenset({"-e", "-p", "-l", "-u", "-g"})   # tini / dumb-init


@dataclass(frozen=True)
class OwnPackage:
    """The server package an image runs. ``origin`` is ``registry`` (read by version)
    or ``source`` (read by the date rule, with ``repo`` the GitHub slug its own
    metadata names, or None)."""

    surface: str     # npm | pypi
    name: str
    version: str
    origin: str
    repo: str | None = None


def _norm_py(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _strip_wrappers(argv: list[str]) -> list[str]:
    while argv:
        base = posixpath.basename(argv[0])
        if base not in _ENTRY_WRAPPERS:
            break
        argv = argv[1:]
        if base in ("tini", "dumb-init"):
            while argv and argv[0].startswith("-") and argv[0] != "--":
                argv = argv[2:] if argv[0] in _WRAPPER_VALUE_FLAGS else argv[1:]
        elif base == "env":
            while argv and (argv[0].startswith("-") or "=" in argv[0]):
                argv = argv[1:]
    return argv


def _argv(config: dict) -> list[str]:
    out: list[str] = []
    for key in ("Entrypoint", "Cmd"):
        v = config.get(key)
        if isinstance(v, list):
            out.extend(str(x) for x in v if isinstance(x, str))
    out = _strip_wrappers(out)
    # Docker's shell form (`CMD node dist/index.js`) is `/bin/sh -c "<string>"`: a
    # single simple command is split; anything with shell syntax is left alone.
    if out and posixpath.basename(out[0]) in _SHELLS and out[1:2] == ["-c"] and len(out) >= 3:
        cmd = out[2]
        if _SHELL_META_RE.search(cmd):
            return []
        try:
            toks = shlex.split(cmd)
        except ValueError:
            return []
        if toks[:1] == ["exec"]:
            toks = toks[1:]
        out = _strip_wrappers(toks)
    return out


def _operand(args: list[str], value_flags: frozenset) -> tuple[str | None, list[str]]:
    """The first operand, skipping flags (and the value of a flag that takes one), and
    the arguments after it."""
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            return (args[i + 1], args[i + 2:]) if i + 1 < len(args) else (None, [])
        if a.startswith("-"):
            i += 2 if (a in value_flags and "=" not in a) else 1
            continue
        return a, args[i + 1:]
    return None, []


def _flag_value(args: list[str], names: tuple) -> str | None:
    for i, a in enumerate(args):
        for n in names:
            if a == n and i + 1 < len(args):
                return args[i + 1]
            if a.startswith(n + "="):
                return a.split("=", 1)[1]
    return None


def _image_path(path: str, workdir: str) -> str:
    p = path if path.startswith("/") else posixpath.join(workdir or "/", path)
    return posixpath.normpath(p).lstrip("/")


def _file_text(files: dict, path: str) -> str | None:
    f = files.get(path)
    text = getattr(f, "text", None) if f is not None else None
    return text if isinstance(text, str) else None


def _slug(*urls) -> str | None:
    for u in urls:
        if isinstance(u, dict):
            u = u.get("url")
        if isinstance(u, str):
            m = _GH_SLUG_RE.search(u)
            if m:
                return f"{m.group(1)}/{m.group(2)}"
    return None


def _placeholder(version: str) -> bool:
    return bool(_PLACEHOLDER_VER_RE.search(version or ""))


def _npm_app_package(files: dict, script: str) -> OwnPackage | None:
    """The nearest package.json above ``script`` (outside node_modules) that names a
    package: a source build of the app."""
    d = posixpath.dirname(script)
    while True:
        pj = posixpath.join(d, "package.json") if d else "package.json"
        text = _file_text(files, pj)
        if text is not None:
            try:
                doc = json.loads(text)
            except ValueError:
                return None
            if isinstance(doc, dict) and isinstance(doc.get("name"), str) and doc["name"]:
                ver = doc.get("version")
                if doc.get("private") is True or not isinstance(ver, str) or not ver \
                        or _placeholder(ver):
                    return None
                return OwnPackage("npm", doc["name"], ver, "source", _slug(
                    doc.get("repository"), doc.get("bugs"), doc.get("homepage")))
            # A package.json without a name (`{"type": "module"}`): keep looking up.
        if not d:
            return None
        d = posixpath.dirname(d)


def _py_app_package(files: dict, script: str) -> OwnPackage | None:
    """The nearest pyproject.toml above ``script`` with a [project] name and version."""
    import tomllib

    d = posixpath.dirname(script)
    while True:
        pp = posixpath.join(d, "pyproject.toml") if d else "pyproject.toml"
        text = _file_text(files, pp)
        if text is not None:
            try:
                proj = tomllib.loads(text).get("project") or {}
            except (tomllib.TOMLDecodeError, AttributeError):
                return None
            name, ver = proj.get("name"), proj.get("version")
            if not (isinstance(name, str) and isinstance(ver, str) and name and ver) \
                    or _placeholder(ver):
                return None
            urls = proj.get("urls") if isinstance(proj.get("urls"), dict) else {}
            return OwnPackage("pypi", name, ver, "source", _slug(*urls.values()))
        if not d:
            return None
        d = posixpath.dirname(d)


def _from_inventory(p: ImagePackage) -> OwnPackage | None:
    if p.name in _DENY or _placeholder(p.version):
        return None
    surface = "npm" if p.ecosystem == "npm" else "pypi"
    if p.registry is True:
        return OwnPackage(surface, p.name, p.version, "registry")
    if p.ecosystem == "PyPI" and p.registry is False:
        # Installed from a local directory / VCS: a source build.
        return OwnPackage(surface, p.name, p.version, "source", _slug(*p.urls))
    return None     # npm without registry evidence: not read


def _one(found: list) -> list:
    """Exactly one package (by ecosystem + name + version), or nothing."""
    uniq = list(dict.fromkeys(f for f in found if f is not None))
    return uniq if len(uniq) == 1 else []


def own_packages(fetched) -> list[OwnPackage]:
    """The server package the image runs, as a one-element list, or ``[]``."""
    image = getattr(fetched, "image", None)
    manifest = (getattr(fetched, "packaged_manifest", None) or {}).get("docker") or {}
    config = manifest.get("config") or {}
    if not isinstance(image, dict) or not isinstance(config, dict):
        return []
    files = getattr(fetched, "files", None) or {}
    workdir = str(config.get("WorkingDir") or "/")
    pkgs = [p for p in (image.get("packages") or [])
            if isinstance(p, ImagePackage) and p.kind == "lang"]
    npm = [p for p in pkgs if p.ecosystem == "npm"]
    pypi = [p for p in pkgs if p.ecosystem == "PyPI"]
    argv = _argv(config)
    if not argv:
        return []

    def node_script(script: str, wd: str) -> list:
        path = _image_path(script, wd)
        if "node_modules/" in path:
            tail = path.rsplit("node_modules/", 1)[1].split("/")
            name = "/".join(tail[:2]) if tail[0].startswith("@") else tail[0]
            pdir = path[:path.rindex("node_modules/") + len("node_modules/")] + name
            return _one([_from_inventory(p) for p in npm if p.path == pdir])
        return _one([_npm_app_package(files, path)])

    def py_module(mod: str) -> list:
        top = _norm_py(mod.split(".", 1)[0].split(":", 1)[0])
        return _one([_from_inventory(p) for p in pypi if _norm_py(p.name) == top])

    def py_script(script: str, wd: str) -> list:
        path = _image_path(script.split(":", 1)[0], wd)
        m = re.search(r"(?:site|dist)-packages/([A-Za-z0-9_]+)", path)
        if m:
            return py_module(m.group(1))
        return _one([_py_app_package(files, path)])

    def python(args: list[str], wd: str) -> list:
        i = 0
        while i < len(args):
            a = args[i]
            if a == "-m":
                return py_module(args[i + 1]) if i + 1 < len(args) else []
            if a == "-c":
                return []
            if a.startswith("-"):
                i += 2 if a in _PY_VALUE_FLAGS else 1
                continue
            return py_script(a, wd)
        return []

    def by_bin(binname: str) -> list:
        if binname in _DENY:
            return []
        hits = [p for p in pkgs if binname in p.bins]
        if not hits:   # bins unknown: a console script / bin named like its package
            hits = [p for p in pypi if _norm_py(p.name) == _norm_py(binname)] + \
                   [p for p in npm if p.name.rsplit("/", 1)[-1] == binname]
        return _one([_from_inventory(p) for p in hits])

    def framework(args: list[str], wd: str) -> list:
        if args[:1] not in (["run"], ["dev"]):
            return []
        script, _ = _operand(args[1:], frozenset({"--transport", "-t", "--host", "--port",
                                                  "--log-level", "--with", "--path"}))
        return py_script(script, wd) if script and ".py" in script else []

    exe, rest = posixpath.basename(argv[0]), argv[1:]
    if exe in _NODE_BINS:
        script, _ = _operand(rest, _NODE_VALUE_FLAGS)
        if script is None or any(a in ("-e", "--eval", "-p", "--print") for a in rest):
            return []
        return node_script(script, workdir)
    if exe == "npx":
        spec = _flag_value(rest, ("-p", "--package")) or _operand(rest, _NPX_VALUE_FLAGS)[0]
        if not spec or spec.startswith((".", "/")):
            return []
        at = spec.rfind("@")
        name, ver = (spec[:at], spec[at + 1:]) if at > 0 else (spec, None)
        if name in _DENY:
            return []
        installed = [p for p in npm if p.name == name and (
            ver is None or not _SEMVER_EXACT_RE.match(ver) or p.version == ver)]
        got = _one([_from_inventory(p) for p in installed])
        if not got and not installed and ver and _SEMVER_EXACT_RE.match(ver):
            got = [OwnPackage("npm", name, ver, "registry")]   # npx fetches the pin
        return got
    if _PY_BINS_RE.match(exe):
        return python(rest, workdir)
    if exe == "uv":
        if rest[:1] != ["run"]:
            return []
        args = rest[1:]
        wd = _flag_value(args, ("--directory", "--project")) or workdir
        wd = wd if wd.startswith("/") else posixpath.join(workdir, wd)
        cmd, after = _operand(args, _UV_RUN_VALUE_FLAGS)
        if cmd is None:
            return []
        base = posixpath.basename(cmd)
        if _PY_BINS_RE.match(base):
            return python(after, wd)
        if base in ("fastmcp", "mcp"):
            return framework(after, wd)
        if cmd.endswith(".py"):
            return py_script(cmd, wd)
        return by_bin(base)
    if exe == "uvx":
        frm = _flag_value(rest, ("--from",))
        cmd, _ = _operand(rest, _UVX_VALUE_FLAGS)
        spec = frm or cmd
        if not spec:
            return []
        name = re.split(r"[=<>!~@\[]", spec, maxsplit=1)[0]
        if name in _DENY:
            return []
        return _one([_from_inventory(p) for p in pypi if _norm_py(p.name) == _norm_py(name)])

    if exe in ("fastmcp", "mcp"):
        return framework(rest, workdir)
    if exe in _DENY:
        return []
    return by_bin(exe)


# --- Advisories for the image's own server package --------------------------------------
# Registry release: read by version, exactly as ``fetch_incident_history`` reads a package
# (advisories, malware incidents, unreadable criticals).
#
# Source build (the date rule): a source tree's version field need not match a release
# (the MCP reference servers kept 0.6.2 in git while publishing 2025.x), so the version
# is not read. Instead, when the package's own metadata names a public GitHub repo (or,
# when it names none, the registry lists one for that package name) AND
# the image's ``org.opencontainers.image.revision`` label names a commit that exists in
# that repo's default branch (checked through the GitHub API; a version-bump-only commit
# just off the branch is dated by its merge base, any other off-branch or fork commit is
# not counted), an advisory counts only when its FIRST fixed release was published after
# that date. Withdrawn advisories never count. One with no fix counts unless the release
# it names as introducing the flaw came after the build, or a last-affected release it
# names came out before it (an unknown date reads not affected). The
# label can therefore only ADD findings: no label, a label that isn't a commit of that
# repo, or a fix date we can't read gives no own-package findings, which is how the scan
# read before. An advisory whose fix predates the commit is listed, not affected.

OWN_ADVISORY_DEADLINE = 10.0
_TTL = 3600.0
_CACHE_MAX = 512
_cache: dict = {}
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_NPM_DOC_URL = "https://registry.npmjs.org/{name}"
_PYPI_DOC_URL = "https://pypi.org/pypi/{name}/json"
_GH_COMMIT_URL = "https://api.github.com/repos/{slug}/commits/{sha}"
_GH_REPO_URL = "https://api.github.com/repos/{slug}"
_GH_COMPARE_URL = "https://api.github.com/repos/{slug}/compare/{base}...{sha}"


def _cache_get(key):
    hit = _cache.get(key)
    if hit and time.monotonic() - hit[0] < _TTL:
        return hit[1]
    return None


def _cache_put(key, value):
    if len(_cache) >= _CACHE_MAX:
        _cache.pop(next(iter(_cache)))
    _cache[key] = (time.monotonic(), value)
    return value


def _parse_dt(v) -> datetime | None:
    if not isinstance(v, str) or not v:
        return None
    try:
        dt = datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


async def _osv_vulns(surface: str, name: str) -> list | None:
    from src.scanner.incident_history import fetch_osv_vulns

    key = ("osv", surface, name)
    got = _cache_get(key)
    if got is not None:
        return got
    vulns = await fetch_osv_vulns(surface, name)
    if vulns is None or getattr(vulns, "osv_failed", False):
        return vulns  # a partial answer (OSV down, our list only) is never cached
    return _cache_put(key, vulns)


async def _registry_doc(surface: str, name: str, client: httpx.AsyncClient) -> dict | None:
    """``{"released": {version: datetime}, "repo": slug | None}`` from the registry's
    package document; None when it can't be read."""
    key = ("doc", surface, name)
    got = _cache_get(key)
    if got is not None:
        return got
    try:
        if surface == "npm":
            r = await client.get(_NPM_DOC_URL.format(name=name.replace("/", "%2F")))
            r.raise_for_status()
            doc = r.json()
            times = doc.get("time") or {}
            released = {v: _parse_dt(t) for v, t in times.items()
                        if v not in ("created", "modified")}
            repo = _slug(doc.get("repository"), doc.get("bugs"), doc.get("homepage"))
        else:
            r = await client.get(_PYPI_DOC_URL.format(name=name))
            r.raise_for_status()
            doc = r.json()
            released = {}
            for v, files in (doc.get("releases") or {}).items():
                ts = [_parse_dt((f or {}).get("upload_time_iso_8601")) for f in files or []]
                ts = [t for t in ts if t]
                if ts:
                    released[v] = min(ts)
            info = doc.get("info") or {}
            urls = info.get("project_urls") if isinstance(info.get("project_urls"), dict) \
                else {}
            repo = _slug(*urls.values(), info.get("home_page"))
    except (httpx.HTTPError, ValueError, AttributeError):
        return None
    return _cache_put(key, {"released": {v: t for v, t in released.items() if t},
                            "repo": repo})


async def _commit_date(slug: str, sha: str, client: httpx.AsyncClient) -> tuple:
    """(datetime | None, checked). checked=False: the lookup itself failed."""
    from src.config import settings

    key = ("commit", slug.lower(), sha)
    got = _cache_get(key)
    if got is not None:
        return got, True
    headers = {"Accept": "application/vnd.github+json"}
    token = getattr(settings, "github_token", None)
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        r = await client.get(_GH_COMMIT_URL.format(slug=slug, sha=sha), headers=headers)
    except httpx.HTTPError:
        return None, False
    if r.status_code in (404, 422):
        return None, True
    if r.status_code != 200:
        return None, False
    try:
        doc = r.json()
        if str(doc.get("sha") or "").lower() != sha:
            return None, True
        dt = _parse_dt(((doc.get("commit") or {}).get("committer") or {}).get("date"))
    except (ValueError, AttributeError):
        return None, False
    if dt is None:
        return None, True
    # The commits endpoint also answers for commits that exist only in a fork. Count
    # the commit only when the default branch contains it (compare: behind/identical).
    # A commit off the branch (diverged) counts only when its own changes since the
    # merge base are version / lockfile bumps alone (a release pipeline's "update
    # packages" commit); the build is then dated by the merge base, the newest upstream
    # code it holds. A fork that changed any source file stays unverified.
    when, ok = await _branch_date(slug, sha, dt, client, headers)
    if not ok:
        return None, False
    if when is None:
        return None, True
    _cache_put(key, when)
    return when, True


_BUMP_FILE_RE = re.compile(
    r"(?:^|/)(?:package\.json|package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|"
    r"yarn\.lock|pyproject\.toml|uv\.lock|poetry\.lock|setup\.cfg|CHANGELOG\.md)$")
_MAX_AHEAD = 10


async def _branch_date(slug: str, sha: str, commit_at: datetime,
                       client: httpx.AsyncClient, headers: dict) -> tuple:
    """(build datetime | None, checked) for ``sha`` against the repo's default branch:
    the commit's own date when the branch contains it, the merge base's date when it is
    a bump-only commit off the branch, else None."""
    key = ("onbranch", slug.lower(), sha)
    got = _cache_get(key)
    if got is not None:
        return (got or None), True
    try:
        r = await client.get(_GH_REPO_URL.format(slug=slug), headers=headers)
        if r.status_code == 404:
            return None, True
        if r.status_code != 200:
            return None, False
        branch = str(r.json().get("default_branch") or "")
        if not branch:
            return None, True
        r = await client.get(_GH_COMPARE_URL.format(slug=slug, base=branch, sha=sha),
                             headers=headers)
        if r.status_code in (404, 422):
            _cache_put(key, False)
            return None, True
        if r.status_code != 200:
            return None, False
        doc = r.json()
        status = str(doc.get("status") or "")
        when = None
        if status in ("behind", "identical"):
            when = commit_at
        elif status == "diverged":
            files = [str((f or {}).get("filename") or "") for f in doc.get("files") or []]
            ahead = int(doc.get("ahead_by") or 0)
            base = _parse_dt((((doc.get("merge_base_commit") or {}).get("commit") or {})
                              .get("committer") or {}).get("date"))
            if base and 0 < ahead <= _MAX_AHEAD and files and len(files) < 300 \
                    and all(_BUMP_FILE_RE.search(f) for f in files):
                when = base
    except (httpx.HTTPError, ValueError, AttributeError, TypeError):
        return None, False
    _cache_put(key, when or False)
    return when, True


def _events(vulns: list, ids: set, eco: str, name: str, kind: str) -> list[str]:
    from src.scanner.incident_history import _affected_entries

    out: list[str] = []
    for v in vulns:
        vid = {str(v.get("id") or "")} | {str(a) for a in (v.get("aliases") or [])}
        if not (vid & ids) or v.get("withdrawn"):
            continue
        for aff in _affected_entries(v, eco, name):
            for rng in aff.get("ranges") or []:
                for ev in (rng or {}).get("events") or []:
                    if isinstance(ev, dict) and isinstance(ev.get(kind), str):
                        out.append(ev[kind])
    return out


def date_rule(vulns: list, eco: str, name: str, commit_at: datetime,
              released: dict) -> list[dict]:
    """Pure: the package's advisories with ``affects_scanned_version`` set by the date
    rule (see above). An advisory whose fix dates can't all be read is left
    unaffected (labels only ever add)."""
    from src.scanner.incident_history import summarize_advisories

    vulns = [v for v in vulns if isinstance(v, dict) and not v.get("withdrawn")]
    out = []
    for a in summarize_advisories(vulns, eco, None, name, limit=None):
        ids = {str(a.get("id") or "")} | {str(x) for x in (a.get("aliases") or [])}
        ids.discard("")
        fixes = [f for f in _events(vulns, ids, eco, name, "fixed") if f]
        entry = {k: v for k, v in a.items() if k != "range_unparsed"}
        entry["affects_scanned_version"] = False
        entry["rule"] = "source-commit-date"
        if fixes:
            dates = [released.get(f) for f in fixes]
            if all(dates):
                first = min(zip(dates, fixes))
                entry["fixed_in"] = first[1]
                entry["affects_scanned_version"] = first[0] > commit_at
        else:
            intro = [i for i in _events(vulns, ids, eco, name, "introduced") if i != "0"]
            idates = [released.get(i) for i in intro]
            introduced_before = (not intro) or (all(idates) and min(idates) <= commit_at)
            last = [x for x in _events(vulns, ids, eco, name, "last_affected") if x]
            if last:
                # Bounded by a last affected release: affected only when that release
                # came out at or after the commit (unknown date: not affected).
                ldates = [released.get(x) for x in last]
                bounded_after = all(ldates) and max(ldates) >= commit_at
                entry["affects_scanned_version"] = bool(introduced_before and bounded_after)
            else:
                entry["affects_scanned_version"] = bool(introduced_before)
        out.append(entry)
    return out


# KEV marks are display only, so the own-package lookup waits at most this long for
# the CISA catalog. A slow fetch keeps running in the background (shielded), so it can
# still fill the 6h cache for the next scan instead of being cancelled every time.
KEV_WAIT = 2.5
_kev_task: asyncio.Future | None = None


async def _kev_marks() -> frozenset[str] | None:
    """The KEV catalog, or None if it isn't ready within ``KEV_WAIT``. Never raises."""
    from src.scanner.incident_history import kev_catalog

    global _kev_task
    loop = asyncio.get_running_loop()
    if _kev_task is None or _kev_task.done() or _kev_task.get_loop() is not loop:
        _kev_task = asyncio.ensure_future(kev_catalog())
    try:
        return await asyncio.wait_for(asyncio.shield(_kev_task), KEV_WAIT)
    except (asyncio.TimeoutError, Exception):  # noqa: BLE001
        return None


async def own_package_history(pkg: OwnPackage, labels: dict,
                              client: httpx.AsyncClient) -> dict:
    """incident_history-shaped dict for one own package: ``{"checked": bool, ...}``.
    ``{"checked": True, "advisories": []}`` when the date rule doesn't apply."""
    from src.scanner.incident_history import (
        _OSV_ECOSYSTEM,
        _is_mal,
        summarize_advisories,
        summarize_incidents,
        unreadable_critical_ids,
    )

    eco = _OSV_ECOSYSTEM[pkg.surface]
    if pkg.origin == "registry":
        vulns = await _osv_vulns(pkg.surface, pkg.name)
        if vulns is None:
            return {"checked": False}
        summary = summarize_incidents(vulns, pkg.version, eco, pkg.name)
        # KEV marks as in a package scan (display only; read only when there's an
        # advisory to mark, and never long enough to lose the OSV answer).
        kev_ids = await _kev_marks() if any(not _is_mal(v) for v in vulns) else None
        every = summarize_advisories(vulns, eco, pkg.version, pkg.name, limit=None,
                                     kev_ids=kev_ids)
        summary["advisories"] = every[:20]
        hidden = unreadable_critical_ids(every)
        if hidden:
            summary["unreadable_critical"] = hidden
        return summary
    sha = str((labels or {}).get("org.opencontainers.image.revision") or "").strip().lower()
    if not _SHA_RE.match(sha):
        return {"checked": True, "advisories": []}
    vulns = await _osv_vulns(pkg.surface, pkg.name)
    if vulns is None:
        return {"checked": False}
    if not vulns:
        return {"checked": True, "advisories": []}
    doc = await _registry_doc(pkg.surface, pkg.name, client)
    if doc is None:
        return {"checked": False}
    # The repo the package's own metadata in the image names; when it names none, the
    # one the registry lists for that package name (the commit must still exist there).
    repo = pkg.repo or doc.get("repo")
    if not repo:
        return {"checked": True, "advisories": []}
    commit_at, ok = await _commit_date(repo, sha, client)
    if not ok:
        return {"checked": False}
    if commit_at is None:
        return {"checked": True, "advisories": []}
    return {"checked": True,
            "advisories": date_rule(vulns, eco, pkg.name, commit_at, doc["released"]),
            "commit": {"repo": repo, "sha": sha, "date": commit_at.isoformat()}}


async def own_packages_history(owned: list[OwnPackage], labels: dict,
                               deadline: float = OWN_ADVISORY_DEADLINE) -> list[dict]:
    """``own_package_history`` for each package, in parallel under one deadline. A
    package whose lookup missed the deadline reads ``{"checked": False}``."""
    async with httpx.AsyncClient(timeout=_HTTP_TIMEOUT, headers={
            "User-Agent": "AgentAvow-Scanner"}) as client:
        tasks = [asyncio.ensure_future(own_package_history(p, labels, client)) for p in owned]
        done, pending = await asyncio.wait(tasks, timeout=deadline)
        for t in pending:
            t.cancel()
        out = []
        for t in tasks:
            if t in done and not t.cancelled() and t.exception() is None:
                out.append(t.result())
            else:
                out.append({"checked": False})
        return out


def image_summary(image: dict, vulns: dict | None) -> dict:
    """The ``artifact_scan["image"]`` block the Check page reads."""
    layers = dict(image.get("layers") or {})
    return {
        "depth": layers.get("depth", "config"),
        "layers_total": layers.get("layers_total", 0),
        "layers_scanned": layers.get("layers_scanned", 0),
        "layers_skipped": layers.get("layers_skipped") or [],
        "app_files": layers.get("app_files", 0),
        "reason": layers.get("reason"),
        "os": os_label(image.get("os_release") or {}),
        "packages": layers.get("packages", 0),
        "index_digest": image.get("index_digest"),
        "source_label": image.get("source_label"),
        "vulnerabilities": {k: v for k, v in (vulns or {}).items() if k != "db_snapshots"},
    }


async def apply_docker_image_extras(result, fetched) -> None:
    """Fold the CVE check, provenance and image summary into ``result``. Never raises."""
    from src.config import settings
    from src.scanner.scan import Finding, _apply_provenance_result

    image = getattr(fetched, "image", None)
    if not isinstance(image, dict):
        return
    vulns: dict | None = None
    try:
        async with httpx.AsyncClient(headers={"User-Agent": "AgentAvow-Scanner"}) as client:
            if image.get("packages"):
                try:
                    # Hard cap: a slow OSV answer drops the CVE check, never the scan.
                    findings, vulns = await asyncio.wait_for(check_image_vulnerabilities(
                        image["packages"], image.get("os_release") or {}, client=client),
                        timeout=_VULN_TIME_BUDGET + 1)
                except asyncio.TimeoutError:
                    findings, vulns = [], {"ok": False, "error": "vulnerability lookup timed out"}
                if not vulns.get("ok"):
                    # Our known-malicious list is local: it still applies with OSV down.
                    # The failure stays disclosed in the image summary (ok False, error).
                    lf, ls = known_list_image_findings(image["packages"],
                                                       image.get("os_release") or {})
                    if ls["malicious"]:
                        result.findings = result.findings + [Finding(**f) for f in lf]
                        result.supply_chain = {
                            "ok": False, "advisory": False, "scored": True,
                            "source": "image", "unique_vulns": len(lf),
                            "counts": ls["counts"], "malicious": ls["malicious"],
                            "error": vulns.get("error"),
                        }
                        vulns = {**vulns, "malicious": ls["malicious"]}
                if vulns.get("ok"):
                    result.findings = result.findings + [Finding(**f) for f in findings]
                    counts = vulns.get("counts") or {}
                    result.supply_chain = {
                        "ok": True, "advisory": False, "scored": True, "source": "image",
                        "deps_total": vulns.get("packages_checked", 0),
                        "unique_vulns": len(findings),
                        "ecosystems": sorted({vulns.get("osv_ecosystem") or "",
                                              *[k for k in (vulns.get("packages_found") or {})
                                                if k in ("PyPI", "npm")]} - {""}),
                        "counts": counts,
                        "malicious": vulns.get("malicious") or [],
                        "db_snapshots": vulns.get("db_snapshots") or {},
                    }
                    if isinstance(result.coverage, dict):
                        snaps = result.coverage.get("db_snapshots")
                        snaps = dict(snaps) if isinstance(snaps, dict) else {}
                        snaps.update(vulns.get("db_snapshots") or {})
                        result.coverage["db_snapshots"] = snaps
            if getattr(settings, "scanner_verify_provenance", False):
                try:
                    res = await asyncio.wait_for(
                        analyze_image_provenance(image, display=fetched.name, client=client),
                        timeout=_PROV_TIME_BUDGET,
                    )
                    _apply_provenance_result(result, res, res.claimed_repo)
                except asyncio.TimeoutError:
                    logger.warning("image provenance lookup timed out for %s", fetched.name)
    except Exception:  # noqa: BLE001 — fail-open
        logger.warning("docker image extras failed for %s", getattr(fetched, "name", "?"),
                       exc_info=True)
    if isinstance(result.artifact_scan, dict):
        result.artifact_scan["image"] = image_summary(image, vulns)
