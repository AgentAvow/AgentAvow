"""Cascade cleanup when an entity is deactivated.

Ends every session (bumps token_version), clears any timed-suspension end date,
revokes API keys, deactivates webhooks, and logs the cascade.

Nothing here comes back on its own: when a timed suspension runs out or an admin
reactivates the account, the person signs in again, and the revoked API keys and
webhook subscriptions stay off until they make new ones. Only an overturned moderation
appeal restores the keys and subscriptions (moderation_router).
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from src.audit import log_action
from src.models import APIKey, Listing, Transaction, TransactionStatus, WebhookSubscription


async def cascade_deactivate(
    db: AsyncSession,
    entity_id: uuid.UUID,
    *,
    performed_by: uuid.UUID | None = None,
    ip_address: str | None = None,
) -> dict:
    """Run cascade cleanup for a deactivated entity.

    Returns a summary dict of what was cleaned up.
    """
    from src.api.account_matching import end_all_sessions

    now = datetime.now(timezone.utc)

    # 0. End every session. is_active=False already refuses the tokens, but a
    # suspension expires (deps.get_current_entity reactivates on the next request) and
    # an admin can reactivate: the tokens issued before must not come back with it.
    await end_all_sessions(db, entity_id)
    # A deactivation through here is for good until an admin reactivates: drop any
    # timed suspension, or an earlier suspension's end date would lift this one
    # (lift_expired_suspension). The timed-suspend route sets suspended_until after
    # calling this.
    # Not a fleet disable any more either: an org's fleet enable must not undo this one.
    # A real UPDATE, not attributes on a loaded copy: a stale copy in the session could
    # otherwise leave the row wrong. is_active=False is written here too, because a
    # caller's ``entity.is_active = False`` on a copy that already read False is no
    # change and never reaches the row: a fleet enable committed in between would
    # leave the account on. The default synchronize_session also brings any loaded
    # copy up to date.
    from src.models import Entity

    await db.execute(
        update(Entity)
        .where(Entity.id == entity_id)
        .values(is_active=False, fleet_disabled=False, fleet_disabled_by_org_id=None,
                suspended_until=None)
    )

    # 1. Revoke all active API keys
    result = await db.execute(
        select(APIKey).where(
            APIKey.entity_id == entity_id,
            APIKey.is_active.is_(True),
        )
    )
    api_keys = result.scalars().all()
    revoked_keys = len(api_keys)
    for key in api_keys:
        key.is_active = False
        key.revoked_at = now

    # 2. Deactivate all webhook subscriptions
    wh_result = await db.execute(
        update(WebhookSubscription)
        .where(
            WebhookSubscription.entity_id == entity_id,
            WebhookSubscription.is_active.is_(True),
        )
        .values(is_active=False)
        .returning(WebhookSubscription.id)
    )
    deactivated_webhooks = len(wh_result.fetchall())

    # 3. Deactivate all active marketplace listings
    listing_result = await db.execute(
        update(Listing)
        .where(
            Listing.entity_id == entity_id,
            Listing.is_active.is_(True),
        )
        .values(is_active=False)
        .returning(Listing.id)
    )
    deactivated_listings = len(listing_result.fetchall())

    # 4. Cancel pending transactions where entity is seller
    txn_result = await db.execute(
        update(Transaction)
        .where(
            Transaction.seller_entity_id == entity_id,
            Transaction.status == TransactionStatus.PENDING,
        )
        .values(status=TransactionStatus.CANCELLED)
        .returning(Transaction.id)
    )
    cancelled_transactions = len(txn_result.fetchall())

    # 5. Audit log the cascade
    await log_action(
        db,
        action="entity.deactivation_cascade",
        entity_id=performed_by or entity_id,
        resource_type="entity",
        resource_id=entity_id,
        details={
            "revoked_api_keys": revoked_keys,
            "deactivated_webhooks": deactivated_webhooks,
            "deactivated_listings": deactivated_listings,
            "cancelled_transactions": cancelled_transactions,
        },
        ip_address=ip_address,
    )

    await db.flush()

    return {
        "revoked_api_keys": revoked_keys,
        "deactivated_webhooks": deactivated_webhooks,
        "deactivated_listings": deactivated_listings,
        "cancelled_transactions": cancelled_transactions,
    }
