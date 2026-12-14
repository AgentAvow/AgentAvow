"""The IndexNow key file (src/indexnow.py).

nginx serves ``https://agentavow.com/<32 hex>.txt`` from the web build when the file is
there (the deploy ping's key, web/public) and otherwise proxies it here. This answers
with the key as plain text when the name is ``settings.indexnow_key`` + ``.txt``, and a
404 for every other name, or for every name when no key is set.
"""
from __future__ import annotations

import hmac

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import PlainTextResponse

from src.api.rate_limit import rate_limit_reads
from src.config import settings

router = APIRouter(prefix="/indexnow", tags=["indexnow"])


@router.get("/{name}", include_in_schema=False, dependencies=[Depends(rate_limit_reads)])
async def indexnow_key_file(name: str) -> PlainTextResponse:
    key = settings.indexnow_key
    if not key or not hmac.compare_digest(name.encode(), f"{key}.txt".encode()):
        raise HTTPException(status_code=404, detail="Not found")
    return PlainTextResponse(key, headers={"Cache-Control": "public, max-age=3600"})
