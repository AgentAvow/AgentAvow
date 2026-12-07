"""Generate the ML-DSA-65 post-quantum signing key and write it into a secrets file.

ADR 0009. The key signs the optional ``jws_pq`` on scan attestations. It is never
printed: the script appends ``PQ_SIGNING_KEY_MLDSA65=<base64 seed>`` straight to the
env file you name, and prints only the public JWK and its RFC 7638 thumbprint.

It refuses to run if the file already holds a ``PQ_SIGNING_KEY_MLDSA65``: replacing a
published key is a rotation (new kid, revocation entry), not a re-run.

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


def write_key(env_file: Path) -> dict:
    """Generate a key, append it to *env_file* atomically, return the public JWK.

    Raises ``FileExistsError`` if the file already sets the key. A new file is
    created with mode 0600; an existing file keeps its mode.
    """
    text = env_file.read_text(encoding="utf-8") if env_file.exists() else ""
    if _EXISTING.search(text):
        raise FileExistsError(f"{env_file} already sets {ENV_NAME}; refusing to replace it")
    mode = (env_file.stat().st_mode & 0o777) if env_file.exists() else 0o600

    key = MLDSA65PrivateKey.generate()
    seed_b64 = base64.b64encode(key.private_bytes_raw()).decode("ascii")
    if text and not text.endswith("\n"):
        text += "\n"
    text += (
        "# Post-quantum (ML-DSA-65) attestation key, ADR 0009."
        " Written by scripts/gen_pq_signing_key.py.\n"
        f"{ENV_NAME}={seed_b64}\n"
    )

    fd, tmp = tempfile.mkstemp(dir=env_file.parent, prefix=".pqkey-", text=True)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, env_file)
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
    args = ap.parse_args(argv)

    try:
        jwk = write_key(args.env_file)
    except FileExistsError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    mode = args.env_file.stat().st_mode & 0o777
    print(f"Wrote {ENV_NAME} to {args.env_file} (mode {mode:o}). The key is not shown.")
    if mode & 0o077:
        print(f"warning: {args.env_file} is readable by group or others; consider chmod 600",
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
