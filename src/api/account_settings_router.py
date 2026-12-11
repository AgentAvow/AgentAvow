"""Email settings and deleting the account (the account area's Watches and Settings).

* ``GET /api/v1/account/email-settings``: whether the monthly digest is on (it is for
  every account unless turned off).
* ``PATCH /api/v1/account/email-settings`` {digest}: the digest switch.
* ``POST /api/v1/account/delete`` {confirm: true}: deletes the account (needs a recent
  sign-in). Its watches,
  alert webhook, linked accounts, API keys and digest setting go, and so do its ways in:
  the email address, the GitHub or Google link and any password. Every session ends. One
  "your account was deleted" email goes to the address, then nothing. The row stays,
  anonymized and deactivated, because public records (claims, reviews, audit entries)
  point at it; the address is free to start a new account.
"""
from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from src.api.deps import get_current_entity, get_token_claims
from src.api.rate_limit import rate_limit_reads, rate_limit_writes
from src.audit import log_action
from src.database import get_db
from src.models import Entity, EntityType

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/account", tags=["account"])


class EmailSettings(BaseModel):
    # The monthly digest of unsafe tools (on by default for every account).
    digest: bool
    # Sending to the account's address is paused after repeated bounces (or a spam
    # complaint): no alerts or digest until it's turned back on.
    sending_paused: bool = False


class EmailSettingsUpdate(BaseModel):
    digest: bool | None = None
    # true: send to the address again (after fixing the mailbox).
    resume_sending: bool | None = None


class DeleteAccountRequest(BaseModel):
    # Must be true: the confirm step in the UI.
    confirm: bool = False


def _human(entity: Entity) -> None:
    if entity.type != EntityType.HUMAN:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail="Only people's accounts have email settings")


@router.get("/email-settings", response_model=EmailSettings,
            dependencies=[Depends(rate_limit_reads)])
async def get_email_settings(
    current: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
) -> EmailSettings:
    from src.email_events import paused_in

    _human(current)
    return EmailSettings(digest=not bool(current.digest_opt_out),
                         sending_paused=await paused_in(db, current.email))


@router.patch("/email-settings", response_model=EmailSettings,
              dependencies=[Depends(rate_limit_writes)])
async def update_email_settings(
    body: EmailSettingsUpdate,
    request: Request,
    current: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
) -> EmailSettings:
    from src.email_events import clear_pause, paused_in

    _human(current)
    ip = request.client.host if request.client else None
    if body.digest is not None:
        current.digest_opt_out = not body.digest
        await log_action(db, action="account.digest_" + ("on" if body.digest else "off"),
                         entity_id=current.id, ip_address=ip)
    if body.resume_sending:
        await clear_pause(db, current.email)
        await log_action(db, action="account.email_sending_resumed", entity_id=current.id,
                         ip_address=ip)
    digest = not bool(current.digest_opt_out)
    paused = await paused_in(db, current.email)
    await db.commit()
    return EmailSettings(digest=digest, sending_paused=paused)


def render_account_deleted_email() -> tuple[str, str]:
    from src.config import settings
    from src.email import _load_template, postal_address_line

    html = _load_template(
        "account_deleted.html",
        _raw={"postal_line": postal_address_line()},
        app_url=settings.base_url.rstrip("/") + "/",
        fallback="Your AgentAvow account was deleted.",
    )
    return "Your AgentAvow account was deleted", html


@router.post("/delete", dependencies=[Depends(rate_limit_writes)],
             responses={400: {"description": "confirm was not true"},
                        403: {"description": "The sign-in is too old (header "
                                             "X-Reauth-Required: true)"}})
async def delete_account(
    body: DeleteAccountRequest,
    request: Request,
    claims: dict = Depends(get_token_claims),
    current: Entity = Depends(get_current_entity),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Delete the signed-in account (see the module docstring for what goes). Needs a
    sign-in no older than ``email_change_recent_sign_in_minutes`` (a token's
    ``auth_time``): a stolen session alone can't delete the account. An API key can't
    either (it has no sign-in time)."""
    from src.api.auth_service import signed_in_recently
    from src.config import settings

    _human(current)
    if not signed_in_recently(claims, settings.email_change_recent_sign_in_minutes):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail="For your security, sign in again to delete your "
                                   "account.",
                            headers={"X-Reauth-Required": "true"})
    if not body.confirm:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                            detail="Confirm to delete your account")
    from src.api.deactivation import cascade_deactivate
    from src.models import AlertWebhook, EmailWatch, LinkedAccount, ToolWatch

    ip = request.client.host if request.client else None
    entity_id = current.id
    email = (current.email or "").strip().lower()

    await db.execute(delete(ToolWatch).where(ToolWatch.watcher_id == entity_id))
    if email:
        ids = (await db.execute(select(EmailWatch.id).where(EmailWatch.email == email))
               ).scalars().all()
        if ids:
            await db.execute(delete(ToolWatch).where(ToolWatch.email_watch_id.in_(ids)))
            await db.execute(delete(EmailWatch).where(EmailWatch.id.in_(ids)))
    await db.execute(delete(AlertWebhook).where(AlertWebhook.entity_id == entity_id))
    await db.execute(delete(LinkedAccount).where(LinkedAccount.entity_id == entity_id))

    current.email = None
    current.email_verified = False
    current.password_hash = None
    current.sso_provider_id = None
    current.display_name = "Deleted account"
    current.avatar_url = None
    current.bio_markdown = ""
    current.registration_ip = None
    current.digest_opt_out = True
    current.is_active = False
    await db.flush()
    # Ends every session too (bumps token_version).
    await cascade_deactivate(db, entity_id, performed_by=entity_id, ip_address=ip)
    await log_action(db, action="account.deleted", entity_id=entity_id,
                     resource_type="entity", resource_id=entity_id, ip_address=ip)
    await db.commit()

    if email:
        from src.email import send_email

        subject, html = render_account_deleted_email()
        try:
            await send_email(email, subject, html, private=True, kind="account")
        except Exception:
            logger.warning("account-deleted email failed", exc_info=False)
    return {"message": "Account deleted"}
