"""Resend's delivery webhook: delivered, bounced, complained and failed events.

``POST /api/v1/email/resend/webhook``. Resend signs each delivery the Svix way: headers
``svix-id``, ``svix-timestamp`` and ``svix-signature`` ("v1,<base64>" entries, space
separated), over ``"{id}.{timestamp}.{body}"`` with HMAC-SHA256 and the secret from
Resend's webhook settings (``settings.resend_webhook_secret``, "whsec_<base64 key>").
A delivery is accepted only with a valid signature and a timestamp within 5 minutes.
A retried delivery (same svix-id) is counted once. Events are stored by
src/email_events.py: no body, no address (a keyed hash and the domain).

Off (404) until the secret is set.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import logging
import time

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from src.config import settings
from src.database import get_db
from src.email_events import record_provider_event

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/email", tags=["email"])

TOLERANCE_SECONDS = 300
MAX_BODY_BYTES = 256 * 1024


def _secret_key(secret: str) -> bytes | None:
    raw = secret.strip()
    if raw.startswith("whsec_"):
        raw = raw[len("whsec_"):]
    try:
        return base64.b64decode(raw, validate=True)
    except (binascii.Error, ValueError):
        return None


def verify_svix_signature(secret: str, msg_id: str, timestamp: str, signature_header: str,
                          body: bytes, *, now: float | None = None) -> bool:
    """True when one of the header's v1 signatures matches (constant-time compare) and
    the timestamp is within ``TOLERANCE_SECONDS``."""
    key = _secret_key(secret)
    if not key or not msg_id or not timestamp or not signature_header:
        return False
    try:
        ts = int(timestamp)
    except ValueError:
        return False
    if abs((now if now is not None else time.time()) - ts) > TOLERANCE_SECONDS:
        return False
    signed = msg_id.encode() + b"." + timestamp.encode() + b"." + body
    expected = base64.b64encode(hmac.new(key, signed, hashlib.sha256).digest())
    for part in signature_header.split():
        version, _, sig = part.partition(",")
        if version == "v1" and hmac.compare_digest(sig.encode(), expected):
            return True
    return False


@router.post("/resend/webhook",
             responses={401: {"description": "Bad or missing signature"},
                        404: {"description": "Not set up (no RESEND_WEBHOOK_SECRET)"},
                        413: {"description": "Body too large"}})
async def resend_webhook(request: Request, db: AsyncSession = Depends(get_db)) -> dict:
    """Record one Resend event (delivered / delayed / bounced / complained / failed)."""
    secret = settings.resend_webhook_secret
    if not secret:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found")
    body = await request.body()
    if len(body) > MAX_BODY_BYTES:
        raise HTTPException(status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                            detail="Too large")
    msg_id = request.headers.get("svix-id", "")
    if not verify_svix_signature(secret, msg_id, request.headers.get("svix-timestamp", ""),
                                 request.headers.get("svix-signature", ""), body):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,
                            detail="Invalid signature")
    try:
        payload = json.loads(body)
    except ValueError:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Not JSON")
    if not isinstance(payload, dict):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Not an event")
    recorded = await record_provider_event(db, payload, msg_id)
    await db.commit()
    return {"recorded": recorded}
