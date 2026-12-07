"""Generate the ML-DSA-65 post-quantum signing key and write it into a secrets file.

ADR 0009. The key signs the optional ``jws_pq`` on scan attestations. It is never
printed: the script appends ``PQ_SIGNING_KEY_MLDSA65=<base64 seed>`` straight to the
env file you name, and prints only the public JWK and its RFC 7638 thumbprint.

It refuses to run if the file already holds a ``PQ_SIGNING_KEY_MLDSA65``: replacing a
published key is a rotation (new kid, revocation entry), not a re-run. A symlinked
file is written through to its target; a dangling link is refused. It refuses to run
as root unless ``--force``, since a root-owned secrets file breaks docker compose.

Run it on the prod host from the repo checkout. The backend image has the right
``cryptography`` (>= 48), so the one command is::

    docker run --rm --entrypoint python --user "$(id -u):$(id -g)" -v "$PWD:/w" -w /w \\
        agentavow-backend:latest scripts/gen_pq_signing_key.py --env-file .env.secrets

(``--entrypoint python`` skips the image entrypoint, which would run migrations.)

(or ``python3 scripts/gen_pq_signing_key.py --env-file .env.secrets`` where the host
Python has ``cryptography`` >= 48).

Then, separately:
  1. Update the Parameter Store copy of .env.secrets (/agentavow/prod/env.secrets).
  2. Set ``PQ_SIGNING_ENABLED=true`` in .env.production and recreate the backend.
     Until then nothing changes: the key alone publishes and signs nothing.

Depends only on ``cryptography`` so it runs without the app's settings.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

ENV_NAME = "PQ_SIGNING_KEY_MLDSA65"
KID = "agentgraph-security-mldsa65-v1"  # must equal src.signing.PQ_KID
ALG = "ML-DSA-65"
_EXISTING = re.compile(rf"^\s*(export\s+)?{ENV_NAME}\s*=\s*\S", re.MULTILINE)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def public_jwk(key: MLDSA65PrivateKey) -> dict:
    """RFC 9964 AKP public JWK, same members as src.signing.pq_jwk_for."""
    return {
        "kty": "AKP",
        "alg": ALG,
        "pub": _b64url(key.public_key().public_bytes_raw()),
        "kid": KID,
        "use": "sig",
    }


def thumbprint(jwk: dict) -> str:
    """RFC 7638 thumbprint over the AKP required members (alg, kty, pub)."""
    members = {k: jwk[k] for k in ("alg", "kty", "pub")}
    canon = json.dumps(members, sort_keys=True, separators=(",", ":")).encode()
    return _b64url(hashlib.sha256(canon).digest())


class RefusedError(Exception):
    """The script will not write: the message says why. Exit code 2."""


def real_target(env_file: Path) -> Path:
    """The file to write: *env_file*, or the file a symlink points at.

    A dangling link is refused. Writing next to it would replace the link with a
    file holding only the new key, and the next deploy would lose every secret
    (in docker, a link can point outside the mounted directory).
    """
    if env_file.is_symlink():
        try:
            return env_file.resolve(strict=True)
        except (FileNotFoundError, RuntimeError):
            raise RefusedError(
                f"{env_file} is a symlink whose target does not exist here; "
                "run the script where the target is reachable, or pass the target path"
            ) from None
    return env_file


def write_key(env_file: Path) -> dict:
    """Generate a key, append it to *env_file* atomically, return the public JWK.

    A symlink is followed and its target is written; the link stays. Raises
    ``RefusedError`` if the file already sets the key or is a dangling link. A
    new file is created with mode 0600; an existing file keeps its mode, and its
    owner where the process may set it.
    """
    target = real_target(env_file)
    exists = target.exists()
    text = target.read_text(encoding="utf-8") if exists else ""
    if _EXISTING.search(text):
        raise RefusedError(f"{env_file} already sets {ENV_NAME}; refusing to replace it")
    st = target.stat() if exists else None

    key = MLDSA65PrivateKey.generate()
    seed_b64 = base64.b64encode(key.private_bytes_raw()).decode("ascii")
    if text and not text.endswith("\n"):
        text += "\n"
    text += (
        "# Post-quantum (ML-DSA-65) attestation key, ADR 0009."
        " Written by scripts/gen_pq_signing_key.py.\n"
        f"{ENV_NAME}={seed_b64}\n"
    )

    # Next to the real target, so os.replace stays on one filesystem.
    fd, tmp = tempfile.mkstemp(dir=target.parent, prefix=".pqkey-", text=True)
    try:
        os.fchmod(fd, (st.st_mode & 0o777) if st else 0o600)
        if st is not None:
            try:
                os.fchown(fd, st.st_uid, st.st_gid)
            except PermissionError:
                pass  # not root and not the owner: the file ends up ours, mode kept
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, target)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    return public_jwk(key)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--env-file", required=True, type=Path,
                    help="secrets env file to append the key to (e.g. .env.secrets)")
    ap.add_argument("--force", action="store_true",
                    help="run as root anyway (the file keeps its owner where possible)")
    args = ap.parse_args(argv)

    if hasattr(os, "geteuid") and os.geteuid() == 0 and not args.force:
        print("error: running as root. A new file would be root-owned and unreadable by "
              "docker compose. Run as the deploy user (the docker command in --help passes "
              "--user), or pass --force.", file=sys.stderr)
        return 2
    try:
        jwk = write_key(args.env_file)
    except RefusedError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    target = real_target(args.env_file)
    mode = target.stat().st_mode & 0o777
    shown = args.env_file if target == args.env_file else f"{args.env_file} -> {target}"
    print(f"Wrote {ENV_NAME} to {shown} (mode {mode:o}). The key is not shown.")
    if mode & 0o077:
        print(f"warning: {target} is readable by group or others; consider chmod 600",
              file=sys.stderr)
    print()
    print(f"Public JWK (kid {KID}), published in /.well-known/jwks.json once enabled:")
    print(json.dumps(jwk, indent=2))
    print(f"RFC 7638 thumbprint: {thumbprint(jwk)}")
    print()
    print("Next: update the Parameter Store copy of this file, then set "
          "PQ_SIGNING_ENABLED=true and recreate the backend.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
