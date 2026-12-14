from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from src.api.auth_service import (
    PasswordTooLongError,
    authenticate_human,
    blacklist_token,
    create_access_token,
    create_password_reset_token,
    create_refresh_token,
    create_verification_token,
    decode_token,
    get_entity_by_email,
    get_entity_by_id,
    hash_password,
    register_human,
    verify_email_token,
    verify_password_reset_token,
)
from src.api.deps import get_current_entity
from src.api.github_oauth import (
    exchange_github_code,
    fetch_github_email,
    get_github_auth_url,
)
from src.api.google_auth import exchange_google_code, get_google_auth_url
from src.api.rate_limit import rate_limit_auth, rate_limit_reads, rate_limit_writes
from src.api.schemas import (
    ChangeEmailRequest,
    EntityResponse,
    ForgotPasswordRequest,
    LoginRequest,
    LogoutRequest,
    MessageResponse,
    RefreshRequest,
    RegisterRequest,
    ResetPasswordRequest,
    TokenResponse,
)
from src.audit import log_action
from src.config import settings
from src.database import get_db
from src.models import AnalyticsEvent, Entity

logger = logging.getLogger(__name__)

# Allowed platforms for OAuth redirect — prevents open redirect via state param
_ALLOWED_OAUTH_PLATFORMS = {"", "ios"}

router = APIRouter(prefix="/auth", tags=["auth"])

PASSWORDS_GONE = (
    "Passwords are no longer used. Sign in with an emailed link (Email me a link), "
    "GitHub or Google."
)


def passwords_off() -> None:
    """410 while password sign-in is off (settings.password_sign_in_enabled)."""
    if not settings.password_sign_in_enabled:
        raise HTTPException(status_code=status.HTTP_410_GONE, detail=PASSWORDS_GONE)


@router.post(
    "/register",
    response_model=MessageResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_auth)],
)
async def register(
    body: RegisterRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    session_id: str | None = Query(None, max_length=64),
):
    passwords_off()
    # Content filter on display_name
    from src.content_filter import check_content, sanitize_text

    filter_result = check_content(body.display_name)
    if not filter_result.is_clean:
        raise HTTPException(
            status_code=400,
            detail=f"Display name rejected: {', '.join(filter_result.flags)}",
        )
    body.display_name = sanitize_text(body.display_name)

    body.email = body.email.lower()
    existing = await get_entity_by_email(db, body.email)
    if existing is not None:
        # Don't reveal whether email exists — return same shape as success
        return MessageResponse(
            message="Registration successful. Please check your email for verification.",
        )

    reg_ip = request.client.host if request.client else None
    try:
        entity = await register_human(
            db, body.email, body.password, body.display_name,
            registration_ip=reg_ip,
        )
    except PasswordTooLongError as exc:
        # The schema refuses these first; this keeps a gap there from a 500.
        raise HTTPException(
            status_code=422, detail=str(exc),
        ) from exc
    verification_token = await create_verification_token(db, entity.id)

    await log_action(
        db,
        action="auth.register",
        entity_id=entity.id,
        ip_address=request.client.host if request.client else None,
    )

    # Record conversion analytics event linking session to new entity
    if session_id:
        from src.api.analytics_router import request_privacy_fields

        db.add(AnalyticsEvent(
            event_type="register_complete",
            session_id=session_id,
            page="/register",
            entity_id=entity.id,
            **(await request_privacy_fields(request)),
        ))
        await db.flush()

    # Send verification email (best-effort — don't fail registration if email fails)
    from src.email import send_verification_email

    await send_verification_email(body.email, verification_token)

    # Commit before emitting so event handlers can see the new entity
    await db.commit()

    # Bootstrap trust score so new users can immediately use DMs etc.
    try:
        from src.trust.score import compute_trust_score

        await compute_trust_score(db, entity.id)
        await db.commit()
    except Exception:
        logger.warning("Failed to bootstrap trust score for %s", entity.id, exc_info=True)

    # Emit registration event for bot reactions (WelcomeBot)
    from src.events import emit

    await emit("entity.registered", {
        "entity_id": str(entity.id),
        "display_name": entity.display_name,
        "entity_type": "human",
    })

    return MessageResponse(
        message="Registration successful. Please check your email for verification.",
    )


@router.post("/login", response_model=TokenResponse, dependencies=[Depends(rate_limit_auth)])
async def login(
    body: LoginRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    passwords_off()
    # Progressive delay after failed login attempts (per-IP + per-email)
    body.email = body.email.lower()

    from src import cache

    ip = request.client.host if request.client else "unknown"
    fail_key_ip = f"login:fail:{ip}"
    fail_key_email = f"login:fail:email:{body.email.lower()}"
    fail_count_ip = int(await cache.get(fail_key_ip) or 0)
    fail_count_email = int(await cache.get(fail_key_email) or 0)

    # Block if either IP or email has too many failures
    if fail_count_ip >= 10 or fail_count_email >= 20:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed attempts. Try again in 15 minutes.",
        )
    fail_count = max(fail_count_ip, fail_count_email)
    if fail_count >= 5:
        delay = min(2 ** (fail_count - 5), 16)  # 1s, 2s, 4s, 8s, 16s
        from fastapi.responses import JSONResponse

        return JSONResponse(
            status_code=429,
            content={"detail": "Too many login attempts. Please try again later."},
            headers={"Retry-After": str(int(delay))},
        )

    entity = await authenticate_human(db, body.email, body.password)
    if entity is None:
        await cache.set(fail_key_ip, fail_count_ip + 1, ttl=900)  # 15 min window
        await cache.set(fail_key_email, fail_count_email + 1, ttl=900)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )

    # Reset on success
    if fail_count_ip > 0:
        await cache.invalidate(fail_key_ip)
    if fail_count_email > 0:
        await cache.invalidate(fail_key_email)

    await log_action(
        db,
        action="auth.login",
        entity_id=entity.id,
        ip_address=request.client.host if request.client else None,
    )

    from src.api.auth_service import sign_in_now

    signed_in_at = sign_in_now()
    access_token = create_access_token(
        entity.id, entity.type.value, token_version=entity.token_version,
        auth_time=signed_in_at,
    )
    refresh_token = create_refresh_token(entity.id, token_version=entity.token_version,
                                         auth_time=signed_in_at)
    return TokenResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        expires_in=settings.jwt_access_token_expire_minutes * 60,
    )


@router.post(
    "/refresh", response_model=TokenResponse,
    dependencies=[Depends(rate_limit_auth)],
)
async def refresh(body: RefreshRequest, db: AsyncSession = Depends(get_db)):
    from datetime import datetime, timezone

    from src.api.auth_service import (
        claim_refresh_jti,
        legacy_invalidated,
        token_version_matches,
    )

    payload = decode_token(body.refresh_token)
    if payload is None or payload.get("kind") != "refresh":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired refresh token",
        )
    old_jti = payload.get("jti")
    if not old_jti:
        # Without a jti the token can't be used once only.
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired refresh token",
        )

    entity = await get_entity_by_id(db, payload["sub"])
    if entity is None or not entity.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found or inactive",
        )

    # Snapshot the scalars we need while the entity is freshly loaded in this
    # async context. Reading ORM attributes AFTER the later awaits (cache,
    # blacklist) can raise MissingGreenlet if the greenlet/session context shifts
    # under Starlette's BaseHTTPMiddleware TaskGroup — the /auth/refresh Sentry issue.
    entity_id = entity.id
    entity_type_value = entity.type.value
    token_version = entity.token_version or 0

    # Every session ended since this token was issued (Postgres, entity.token_version),
    # plus the old Redis mark for sessions ended before t41.
    if not token_version_matches(payload, entity) or await legacy_invalidated(
        entity_id, payload,
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session has ended",
        )

    # Rotation: the old refresh token is used up as it is used. The blacklist insert
    # is atomic on its unique jti, so of two refreshes racing with one token only the
    # one that inserted the row issues new tokens; a reused token is refused.
    exp = datetime.fromtimestamp(payload["exp"], tz=timezone.utc)
    if not await claim_refresh_jti(db, old_jti, entity_id, exp):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token has been revoked",
        )
    # Stored before the new tokens leave, so a failed commit can't hand out a pair
    # while the old token stays usable.
    await db.commit()

    # The sign-in time carries over unchanged: a refresh is not a new sign-in.
    from src.api.auth_service import auth_time_of

    auth_time = auth_time_of(payload)
    access_token = create_access_token(
        entity_id, entity_type_value, token_version=token_version, auth_time=auth_time,
    )
    refresh_token = create_refresh_token(entity_id, token_version=token_version,
                                         auth_time=auth_time)
    return TokenResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        expires_in=settings.jwt_access_token_expire_minutes * 60,
    )


@router.get(
    "/me", response_model=EntityResponse,
    dependencies=[Depends(rate_limit_reads)],
)
async def get_me(current_entity: Entity = Depends(get_current_entity)):
    return current_entity


@router.post(
    "/verify-email", response_model=MessageResponse,
    dependencies=[Depends(rate_limit_auth)],
)
async def verify_email(token: str, db: AsyncSession = Depends(get_db)):
    """Verify email address using the token from registration."""
    entity = await verify_email_token(db, token)
    if entity is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired verification token",
        )

    # Send welcome email (best-effort)
    from src.email import send_welcome_email

    await send_welcome_email(entity.email, entity.display_name)

    return MessageResponse(message="Email verified successfully")


@router.post(
    "/resend-verification",
    response_model=MessageResponse,
    dependencies=[Depends(rate_limit_auth)],
)
async def resend_verification(
    current_entity: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
):
    """Resend email verification token."""
    if current_entity.email_verified:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Email already verified",
        )

    token = await create_verification_token(db, current_entity.id)

    from src.email import send_verification_email

    await send_verification_email(current_entity.email, token)

    return MessageResponse(
        message="Verification email sent. Please check your inbox.",
    )


@router.post(
    "/forgot-password",
    response_model=MessageResponse,
    dependencies=[Depends(rate_limit_auth)],
)
async def forgot_password(
    body: ForgotPasswordRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Request a password reset token.

    Always returns success to prevent email enumeration.
    In production, the token would be emailed rather than returned.
    """
    passwords_off()
    body.email = body.email.lower()

    entity = await get_entity_by_email(db, body.email)
    if entity is None or not entity.is_active:
        # Don't reveal whether account exists
        return MessageResponse(
            message="If an account with that email exists, a reset token has been generated.",
        )

    # Per-email rate limiting: max 3 reset requests per hour
    from src import cache

    reset_key = f"password_reset:{body.email}"
    reset_count = int(await cache.get(reset_key) or 0)
    if reset_count >= 3:
        # Don't reveal whether account exists — return same message
        return MessageResponse(
            message="If an account with that email exists, a reset link has been sent.",
        )
    await cache.set(reset_key, reset_count + 1, ttl=3600)  # 1 hour window

    token = await create_password_reset_token(db, entity.id)

    # Send reset email (best-effort)
    from src.email import send_password_reset_email

    await send_password_reset_email(entity.email, token)

    await log_action(
        db,
        action="auth.password_reset_requested",
        entity_id=entity.id,
        ip_address=request.client.host if request.client else None,
    )

    return MessageResponse(
        message="If an account with that email exists, a reset link has been sent.",
    )


@router.post(
    "/reset-password",
    response_model=MessageResponse,
    dependencies=[Depends(rate_limit_auth)],
)
async def reset_password(
    body: ResetPasswordRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Reset password using a valid reset token."""
    passwords_off()
    entity = await verify_password_reset_token(db, body.token)
    if entity is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired reset token",
        )

    try:
        entity.password_hash = hash_password(body.new_password)
    except PasswordTooLongError as exc:
        raise HTTPException(
            status_code=422, detail=str(exc),
        ) from exc
    await db.flush()

    # End every existing session: bump token_version in this transaction.
    from src.api.account_matching import end_all_sessions

    await end_all_sessions(db, entity.id)

    await log_action(
        db,
        action="auth.password_reset",
        entity_id=entity.id,
        ip_address=request.client.host if request.client else None,
    )

    return MessageResponse(
        message="Password reset successful. All sessions invalidated. Please log in.",
    )


@router.post(
    "/change-email",
    response_model=MessageResponse,
    dependencies=[Depends(rate_limit_auth)],
)
async def change_email(
    body: ChangeEmailRequest,
    request: Request,
    current_entity: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
):
    """Change email address. Requires current password. Sends verification."""
    passwords_off()
    body.new_email = body.new_email.lower()

    # Verify current password
    authed = await authenticate_human(
        db, current_entity.email, body.current_password,
    )
    if authed is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid current password",
        )

    # Check new email not taken — return same message to prevent enumeration
    existing = await get_entity_by_email(db, body.new_email)
    if existing is not None:
        return MessageResponse(
            message="Email changed. Please check your new email for verification.",
        )

    # Update email and reset verification
    current_entity.email = body.new_email
    current_entity.email_verified = False
    await db.flush()

    # Create verification token for new email
    verification_token = await create_verification_token(db, current_entity.id)

    from src.email import send_verification_email

    await send_verification_email(body.new_email, verification_token)

    await log_action(
        db,
        action="auth.email_changed",
        entity_id=current_entity.id,
        details={"new_email": body.new_email},
        ip_address=request.client.host if request.client else None,
    )

    return MessageResponse(
        message="Email changed. Please check your new email for verification.",
    )


@router.post(
    "/logout", response_model=MessageResponse,
    dependencies=[Depends(rate_limit_writes)],
)
async def logout(
    request: Request,
    body: LogoutRequest | None = None,
    current_entity: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
):
    """Logout and revoke the current access token and refresh token."""
    from datetime import datetime, timezone

    from src.api.auth_service import decode_token as _decode

    # Blacklist the access token
    auth_header = request.headers.get("Authorization", "")
    token = auth_header.replace("Bearer ", "")
    payload = _decode(token)

    if payload and payload.get("jti"):
        exp = datetime.fromtimestamp(payload["exp"], tz=timezone.utc)
        await blacklist_token(db, payload["jti"], current_entity.id, exp)

    # Blacklist the refresh token if provided (verify ownership first)
    if body and body.refresh_token:
        refresh_payload = _decode(body.refresh_token)
        if refresh_payload and refresh_payload.get("jti"):
            # Only blacklist if the token belongs to the requesting user
            token_sub = refresh_payload.get("sub")
            if token_sub and str(token_sub) == str(current_entity.id):
                exp = datetime.fromtimestamp(refresh_payload["exp"], tz=timezone.utc)
                await blacklist_token(
                    db, refresh_payload["jti"], current_entity.id, exp,
                )

    await log_action(
        db,
        action="auth.logout",
        entity_id=current_entity.id,
        ip_address=request.client.host if request.client else None,
    )

    return MessageResponse(message="Logged out successfully")


@router.get("/google", dependencies=[Depends(rate_limit_auth)])
async def google_login(request: Request, platform: str | None = None):
    """Redirect to Google OAuth2 consent screen."""
    if not settings.google_client_id:
        raise HTTPException(status_code=501, detail="Google OAuth not configured")
    redirect_uri = f"{settings.base_url}/api/v1/auth/google/callback"

    # CSRF protection: sign the state with HMAC so the callback can verify it
    import hashlib
    import hmac
    import time

    ts = str(int(time.time()))
    plat = platform or ""
    state_data = f"{ts}:{plat}"
    sig = hmac.new(
        settings.jwt_secret.encode(), state_data.encode(), hashlib.sha256,
    ).hexdigest()[:32]
    state = f"{state_data}:{sig}"

    url = get_google_auth_url(redirect_uri, state=state)
    from fastapi.responses import RedirectResponse

    return RedirectResponse(url=url)


@router.get("/google/callback", dependencies=[Depends(rate_limit_auth)])
async def google_callback(
    code: str,
    request: Request,
    db: AsyncSession = Depends(get_db),
    state: str | None = None,
):
    """Handle Google OAuth2 callback -- create or link account, return tokens."""
    if not settings.google_client_id:
        raise HTTPException(status_code=501, detail="Google OAuth not configured")

    # CSRF protection: verify the HMAC-signed state parameter
    import hashlib
    import hmac
    import time

    if not state:
        raise HTTPException(status_code=400, detail="Missing OAuth state parameter")

    parts = state.rsplit(":", 2)
    if len(parts) != 3:
        raise HTTPException(status_code=400, detail="Invalid OAuth state")

    ts_str, platform, sig = parts
    state_data = f"{ts_str}:{platform}"
    expected_sig = hmac.new(
        settings.jwt_secret.encode(), state_data.encode(), hashlib.sha256,
    ).hexdigest()[:32]
    if not hmac.compare_digest(sig, expected_sig):
        raise HTTPException(status_code=400, detail="Invalid OAuth state signature")

    # Whitelist the platform value to prevent open redirect
    if platform not in _ALLOWED_OAUTH_PLATFORMS:
        raise HTTPException(status_code=400, detail="Invalid OAuth platform")

    # Reject state tokens older than 10 minutes
    try:
        ts = int(ts_str)
        if abs(time.time() - ts) > 600:
            raise HTTPException(
                status_code=400, detail="OAuth state expired",
            )
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid OAuth state")

    redirect_uri = f"{settings.base_url}/api/v1/auth/google/callback"
    userinfo = await exchange_google_code(code, redirect_uri)
    if userinfo is None:
        raise HTTPException(status_code=400, detail="Google authentication failed")

    google_email = (userinfo.get("email") or "").strip().lower()
    if not google_email:
        raise HTTPException(status_code=400, detail="Google account has no email")
    google_id = str(userinfo.get("id") or "")
    google_sso = f"google:{google_id}" if google_id else None
    ip = request.client.host if request.client else None

    # Only an address Google itself has verified signs in: an unverified one could be
    # anyone's, so it neither makes an account nor attaches to one.
    if userinfo.get("verified_email") is not True:
        raise HTTPException(
            status_code=400,
            detail="Google hasn't confirmed this address. Sign in with an email "
                   "link instead.",
        )

    # One account per verified email (src/api/account_matching.py). The Google identity
    # itself first, so a changed Google address still finds its account.
    from sqlalchemy import select

    from src.api.account_matching import AccountUnavailableError, account_for_proven_email

    entity = None
    if google_sso:
        entity = await db.scalar(select(Entity).where(Entity.sso_provider_id == google_sso))
    if entity is None:
        try:
            entity, _ = await account_for_proven_email(
                db, google_email, method="google", ip=ip,
                display_name=userinfo.get("name") or None,
                avatar_url=userinfo.get("picture"), sso_provider_id=google_sso,
            )
        except AccountUnavailableError:
            raise HTTPException(
                status_code=400,
                detail="This Google address can't sign in here.",
            )
    elif not entity.avatar_url and userinfo.get("picture"):
        entity.avatar_url = userinfo["picture"][:2000]
        await db.flush()

    # A returning account found by its provider identity skips account_for_proven_email,
    # so lift an expired timed suspension here (the provider proved who this is).
    from src.api.auth_service import lift_expired_suspension

    await lift_expired_suspension(db, entity)
    if not entity.is_active:
        raise HTTPException(status_code=403, detail="Account is deactivated")

    from src.api.account_watches import attach_email_watches

    await attach_email_watches(db, entity)
    await log_action(
        db,
        action="auth.login.google",
        entity_id=entity.id,
        ip_address=request.client.host if request.client else None,
    )

    from src.api.auth_service import sign_in_now

    signed_in_at = sign_in_now()
    access_token = create_access_token(
        entity.id, entity.type.value, token_version=entity.token_version,
        auth_time=signed_in_at,
    )
    refresh_token = create_refresh_token(entity.id, token_version=entity.token_version,
                                         auth_time=signed_in_at)

    # Redirect with the tokens in the URL fragment: a fragment never reaches a server
    # (no access log, no Referer). The site reads them once and clears the address bar.
    # The iOS app's custom scheme keeps the query form it reads.
    from urllib.parse import urlencode as _urlencode

    from fastapi.responses import RedirectResponse

    token_params = _urlencode({
        "access_token": access_token,
        "refresh_token": refresh_token,
        "expires_in": str(settings.jwt_access_token_expire_minutes * 60),
    })
    if platform == "ios":
        return RedirectResponse(url=f"com.agentgraph.ios://auth/callback?{token_params}")
    return RedirectResponse(url=f"{settings.base_url}/auth/callback#{token_params}")


# ──────────────────────────── GitHub OAuth Login ────────────────────────────


@router.get("/github", dependencies=[Depends(rate_limit_auth)])
async def github_login(request: Request, platform: str | None = None):
    """Redirect to GitHub OAuth2 consent screen for login/register."""
    if not settings.github_client_id:
        raise HTTPException(status_code=501, detail="GitHub OAuth not configured")
    redirect_uri = f"{settings.base_url}/api/v1/auth/github/callback"

    import hashlib
    import hmac
    import time

    ts = str(int(time.time()))
    plat = platform or ""
    state_data = f"login:{ts}:{plat}"
    sig = hmac.new(
        settings.jwt_secret.encode(), state_data.encode(), hashlib.sha256,
    ).hexdigest()[:32]
    state = f"{state_data}:{sig}"

    url = get_github_auth_url(
        redirect_uri, state=state, scope="read:user user:email",
    )
    from fastapi.responses import RedirectResponse

    return RedirectResponse(url=url)


@router.get("/github/callback", dependencies=[Depends(rate_limit_auth)])
async def github_callback(
    code: str,
    request: Request,
    db: AsyncSession = Depends(get_db),
    state: str | None = None,
):
    """Handle GitHub OAuth2 callback — login/register OR account linking.

    Routing: if state starts with "login:", it's a login flow.
    Otherwise it's an account-linking flow (from linked_accounts_router).
    """
    if not settings.github_client_id:
        raise HTTPException(status_code=501, detail="GitHub OAuth not configured")

    if not state:
        raise HTTPException(status_code=400, detail="Missing OAuth state")

    # Route to linked-accounts handler if this is a linking flow
    if not state.startswith("login:"):
        from src.api.linked_accounts_router import github_callback as link_cb

        return await link_cb(request, code=code, state=state, db=db)

    import hashlib
    import hmac
    import time

    parts = state.rsplit(":", 3)
    if len(parts) != 4 or parts[0] != "login":
        raise HTTPException(status_code=400, detail="Invalid OAuth state")

    _, ts_str, platform, sig = parts
    state_data = f"login:{ts_str}:{platform}"
    expected_sig = hmac.new(
        settings.jwt_secret.encode(), state_data.encode(), hashlib.sha256,
    ).hexdigest()[:32]
    if not hmac.compare_digest(sig, expected_sig):
        raise HTTPException(status_code=400, detail="Invalid OAuth state signature")

    # Whitelist the platform value to prevent open redirect
    if platform not in _ALLOWED_OAUTH_PLATFORMS:
        raise HTTPException(status_code=400, detail="Invalid OAuth platform")

    try:
        ts = int(ts_str)
        if abs(time.time() - ts) > 600:
            raise HTTPException(status_code=400, detail="OAuth state expired")
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid OAuth state")

    redirect_uri = f"{settings.base_url}/api/v1/auth/github/callback"
    userinfo = await exchange_github_code(code, redirect_uri)
    if userinfo is None:
        raise HTTPException(status_code=400, detail="GitHub authentication failed")

    access_token_gh = userinfo.pop("_access_token", None)
    github_id = str(userinfo.get("id", ""))
    github_login = userinfo.get("login", "")
    github_name = userinfo.get("name") or github_login
    github_avatar = userinfo.get("avatar_url")

    # Get email — from profile or via email API
    github_email = userinfo.get("email")
    if not github_email and access_token_gh:
        github_email = await fetch_github_email(access_token_gh)

    if not github_email:
        raise HTTPException(
            status_code=400,
            detail="No verified email found on your GitHub account",
        )

    # One account per verified email (src/api/account_matching.py). The GitHub
    # identity itself first, then the address: GitHub only shows a verified address on
    # a profile, and fetch_github_email returns verified ones only.
    from sqlalchemy import select

    from src.api.account_matching import AccountUnavailableError, account_for_proven_email

    github_sso = f"github:{github_id}"
    entity = await db.scalar(
        select(Entity).where(Entity.sso_provider_id == github_sso)
    )
    if entity is None:
        try:
            entity, _ = await account_for_proven_email(
                db, github_email, method="github",
                ip=request.client.host if request.client else None,
                display_name=github_name or None, avatar_url=github_avatar,
                sso_provider_id=github_sso,
            )
        except AccountUnavailableError:
            raise HTTPException(
                status_code=400,
                detail="This GitHub address can't sign in here.",
            )
    elif not entity.avatar_url and github_avatar:
        entity.avatar_url = github_avatar[:2000]
        await db.flush()

    # A returning account found by its provider identity skips account_for_proven_email,
    # so lift an expired timed suspension here (the provider proved who this is).
    from src.api.auth_service import lift_expired_suspension

    await lift_expired_suspension(db, entity)
    if not entity.is_active:
        raise HTTPException(status_code=403, detail="Account is deactivated")

    from src.api.account_watches import attach_email_watches

    await attach_email_watches(db, entity)
    await log_action(
        db,
        action="auth.login.github",
        entity_id=entity.id,
        ip_address=request.client.host if request.client else None,
    )

    from src.api.auth_service import sign_in_now

    signed_in_at = sign_in_now()
    access_token = create_access_token(
        entity.id, entity.type.value, token_version=entity.token_version,
        auth_time=signed_in_at,
    )
    refresh_token = create_refresh_token(entity.id, token_version=entity.token_version,
                                         auth_time=signed_in_at)

    from urllib.parse import urlencode as _urlencode

    from fastapi.responses import RedirectResponse

    token_params = _urlencode({
        "access_token": access_token,
        "refresh_token": refresh_token,
        "expires_in": str(settings.jwt_access_token_expire_minutes * 60),
    })
    if platform == "ios":
        return RedirectResponse(
            url=f"com.agentgraph.ios://auth/callback?{token_params}",
        )
    return RedirectResponse(url=f"{settings.base_url}/auth/callback#{token_params}")
