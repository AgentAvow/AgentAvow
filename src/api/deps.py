from __future__ import annotations

import uuid
from dataclasses import dataclass

from fastapi import Depends, Header, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from src.api.auth_service import decode_token, get_entity_by_id
from src.database import get_db
from src.models import Entity

bearer_scheme = HTTPBearer(auto_error=False)

# How this request's caller signed in, kept on the Entity instance for this request.
# get_current_entity writes it on every call (True for X-API-Key, False for a session
# token), so an instance reused across requests in one DB session never keeps a stale
# value. Admin power needs False: see has_admin_power.
_VIA_API_KEY = "_agentavow_via_api_key"

ORG_KEY_REFUSED = (
    "An organization API key works only on its own organization's read endpoints "
    "(GET /api/v1/organizations/{org_id}/...)."
)


def _mark_auth(entity: Entity, *, via_api_key: bool) -> None:
    setattr(entity, _VIA_API_KEY, via_api_key)


def signed_in_with_api_key(entity: Entity) -> bool:
    """True when get_current_entity authenticated this caller with an X-API-Key."""
    return bool(getattr(entity, _VIA_API_KEY, False))


def has_admin_power(entity: Entity) -> bool:
    """Admin power for this request: a full admin signed in with a session token.

    A personal API key never carries admin power, even an admin's own key: with a key
    the admin acts as an ordinary account (scans, watches). Use this for every inline
    "admins may also..." check instead of reading ``entity.is_admin`` directly
    (tests/test_admin_session_only.py fails the build on a direct read)."""
    return bool(entity.is_admin) and not signed_in_with_api_key(entity)


async def get_current_entity(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    x_api_key: str | None = Header(None),
    db: AsyncSession = Depends(get_db),
) -> Entity:
    """Authenticate via Bearer JWT or X-API-Key header.

    An organization API key is refused here (403): it is not a person's credential.
    Only the org router's read endpoints accept one, through ``get_org_reader``."""
    # Try API key first
    if x_api_key is not None:
        from src.api.agent_service import resolve_api_key

        resolved = await resolve_api_key(db, x_api_key)
        if resolved is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid API key",
            )
        api_key, entity = resolved
        if api_key.organization_id is not None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN, detail=ORG_KEY_REFUSED,
            )
        _mark_auth(entity, via_api_key=True)
        return entity

    # Fall back to Bearer JWT
    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
            headers={"WWW-Authenticate": "Bearer"},
        )

    payload = decode_token(credentials.credentials)
    if payload is None or payload.get("kind") != "access":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Check token blacklist (for logout)
    jti = payload.get("jti")
    if jti:
        from src.api.auth_service import is_token_blacklisted

        if await is_token_blacklisted(db, jti):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Token has been revoked",
                headers={"WWW-Authenticate": "Bearer"},
            )

    # Parse entity ID from token (once)
    try:
        entity_id = uuid.UUID(payload["sub"])
    except (ValueError, KeyError):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token payload",
        )

    entity = await get_entity_by_id(db, entity_id)
    if entity is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found or inactive",
        )

    # Every session ended since this token was issued: Postgres is the record
    # (entity.token_version, see account_matching.end_all_sessions); the Redis mark only
    # covers sessions ended before t41.
    from src.api.auth_service import legacy_invalidated, token_version_matches

    if not token_version_matches(payload, entity) or await legacy_invalidated(
        entity_id, payload,
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session has ended",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Auto-reactivate if suspension has expired
    from src.api.auth_service import lift_expired_suspension

    await lift_expired_suspension(db, entity)

    if not entity.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found or inactive",
        )

    _mark_auth(entity, via_api_key=False)
    return entity


@dataclass(frozen=True)
class OrgCaller:
    """Who is calling an organization's read endpoint: a person (``entity``, signed in
    or with a personal key; the route checks membership) or that organization's own
    API key (``entity`` is None). An org key is a read-only service principal for its
    organization: it never acts as the account that created it."""

    entity: Entity | None
    org_key_id: uuid.UUID | None = None

    @property
    def is_org_key(self) -> bool:
        return self.org_key_id is not None


async def get_org_caller(
    org_id: uuid.UUID,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    x_api_key: str | None = Header(None),
    db: AsyncSession = Depends(get_db),
) -> OrgCaller:
    """For GET /organizations/{org_id}/... only. Accepts an org key issued for this
    ``org_id`` (403 for another org's key), else authenticates like
    get_current_entity."""
    if x_api_key is not None:
        from src.api.agent_service import resolve_api_key

        resolved = await resolve_api_key(db, x_api_key)
        if resolved is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid API key",
            )
        api_key, entity = resolved
        if api_key.organization_id is None:
            _mark_auth(entity, via_api_key=True)
            return OrgCaller(entity=entity)
        if api_key.organization_id != org_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN, detail=ORG_KEY_REFUSED,
            )
        return OrgCaller(entity=None, org_key_id=api_key.id)
    return OrgCaller(entity=await get_current_entity(credentials, None, db))


SESSION_NEEDED = "Do this while signed in on the site, not with an API key."


async def get_session_entity(
    x_api_key: str | None = Header(None),
    current_entity: Entity = Depends(get_current_entity),
) -> Entity:
    """The signed-in person (Bearer JWT), for routes that change an organization: its
    keys, SSO settings, members and fleet. Any X-API-Key caller gets 403, a personal
    key included, even with a session token alongside it."""
    if x_api_key is not None:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=SESSION_NEEDED)
    return current_entity


async def get_session_claims(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    x_api_key: str | None = Header(None),
    current: Entity = Depends(get_current_entity),
) -> dict:
    """The claims of the browser session making this request, for sensitive account
    actions (changing the email, deleting or deactivating the account). An API key is
    refused (403): a leaked key must not be able to do these. The bearer token must be
    the one get_current_entity authenticated: its ``sub`` must be ``current.id``."""
    if x_api_key is not None:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail="Do this while signed in on the site.")
    payload = decode_token(credentials.credentials) if credentials else None
    if not payload or str(payload.get("sub")) != str(current.id):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,
                            detail="Not authenticated",
                            headers={"WWW-Authenticate": "Bearer"})
    return payload


def require_recent_sign_in(claims: dict, detail: str) -> None:
    """403 with ``X-Reauth-Required: true`` unless the session's real sign-in (the
    token's ``auth_time``) is within ``settings.sensitive_action_reauth_minutes``. The
    site then sends the person through sign-in and back."""
    from src.api.auth_service import signed_in_recently
    from src.config import settings

    if not signed_in_recently(claims, settings.sensitive_action_reauth_minutes):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=detail,
                            headers={"X-Reauth-Required": "true"})


def require_scope(scope: str):
    """Dependency that checks API key scopes.

    If the request was authenticated via API key, verifies the key
    has the required scope. JWT-authenticated requests pass through.
    """

    async def _check_scope(
        x_api_key: str | None = Header(None),
        db: AsyncSession = Depends(get_db),
    ) -> None:
        if x_api_key is None:
            return  # JWT auth — scopes not applicable
        import hashlib

        from sqlalchemy import select as sa_select

        from src.models import APIKey

        key_hash = hashlib.sha256(x_api_key.encode()).hexdigest()
        api_key = await db.scalar(
            sa_select(APIKey).where(
                APIKey.key_hash == key_hash, APIKey.is_active.is_(True),
            )
        )
        if api_key is None:
            return  # Will be rejected by get_current_entity
        if api_key.scopes and scope not in api_key.scopes:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"API key missing required scope: {scope}",
            )

    return Depends(_check_scope)


ADMIN_NEEDS_SESSION = "Admin controls need a dashboard sign-in, not an API key."

# Admin routes a machine client may call with a scoped API key. None today: the
# dashboard signs in with a session token (web/src/lib/api.ts sends Bearer only) and no
# script or SDK calls an admin route. Adding one needs a scoped key and an entry here.
ADMIN_API_KEY_EXCEPTIONS: tuple[str, ...] = ()


def _refuse_api_key_admin(entity: Entity) -> None:
    if signed_in_with_api_key(entity):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail=ADMIN_NEEDS_SESSION,
        )


def require_admin(entity: Entity) -> None:
    """Raise 403 unless entity is a full admin signed in with a session token.

    Every admin route is session-only: an X-API-Key caller is refused even when the
    key belongs to an admin (org keys never reach here; get_current_entity refuses
    them)."""
    _refuse_api_key_admin(entity)
    if not entity.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin access required",
        )


async def require_admin_session(
    x_api_key: str | None = Header(None),
    current_entity: Entity = Depends(get_current_entity),
) -> Entity:
    """A full admin signed in on the dashboard (Bearer JWT), as a dependency. Refuses
    any X-API-Key caller with 403, an admin's own key or an org key included."""
    if x_api_key is not None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail=ADMIN_NEEDS_SESSION,
        )
    require_admin(current_entity)
    return current_entity


def require_admin_or_viewer(entity: Entity) -> bool:
    """Allow a full admin or a read-only admin viewer; raise 403 for anyone else.

    Returns ``True`` when the caller is a viewer only (not a full admin): the endpoint
    must then pass its response through ``src.api.redaction.redact_for_viewer`` so
    emails, IPs and names tied to them never reach a viewer.

    Use this ONLY on read-only GET endpoints that serve metrics. Anything that changes
    state, posts, replies, toggles or manages users keeps ``require_admin``
    (tests/test_admin_viewer.py fails the build if a non-GET route uses this, or a GET
    route that is not on its reviewed list).

    Session-only like ``require_admin``: an X-API-Key caller gets 403.
    """
    _refuse_api_key_admin(entity)
    if entity.is_admin:
        return False
    if getattr(entity, "is_admin_viewer", False):
        return True
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Admin access required",
    )


async def require_not_quarantined(
    current_entity: Entity = Depends(get_current_entity),
) -> Entity:
    """Reject request if entity is quarantined."""
    if getattr(current_entity, "is_quarantined", False):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Your account is quarantined. Contact support for details.",
        )
    return current_entity


async def require_not_frozen():
    """Reject write operations if propagation freeze is active."""
    from src.safety.propagation import is_propagation_frozen

    if await is_propagation_frozen():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Platform safety pause in effect. Please try again later.",
        )


async def get_optional_entity(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    x_api_key: str | None = Header(None),
    db: AsyncSession = Depends(get_db),
) -> Entity | None:
    if credentials is None and x_api_key is None:
        return None
    try:
        return await get_current_entity(credentials, x_api_key, db)
    except HTTPException:
        return None


# Alias with consistent naming (matches get_current_entity)
get_optional_current_entity = get_optional_entity
