"""Propagation freeze and quarantine checks.

Provides safety controls for freezing network propagation and
quarantining individual entities when security threats are detected.
"""
from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.models import Entity, TrustScore

logger = logging.getLogger(__name__)

# Redis key for global propagation freeze. It has no TTL, so it lives on the security
# Redis (noeviction in prod): on the main Redis an eviction would silently lift it.
_FREEZE_KEY = "safety:propagation_freeze"


async def _read_freeze() -> str | None:
    """The freeze value, from the security Redis. A freeze set before the security
    Redis split off is still read from the main Redis until someone lifts it (lifting
    clears both). Raises when Redis can't be reached."""
    from src.redis_client import get_redis, get_security_redis, security_redis_is_separate

    val = await get_security_redis().get(_FREEZE_KEY)
    if val is None and security_redis_is_separate():
        val = await get_redis().get(_FREEZE_KEY)
    return val


async def is_propagation_frozen() -> bool:
    """Check whether a global propagation freeze is active.

    Fails open (False) when Redis can't be reached, logged at error: it gates the
    feed and crosslink writes (require_not_frozen), and failing closed would stop
    them on every Redis blip. The key no longer gets evicted (security Redis).
    """
    try:
        return await _read_freeze() is not None
    except Exception:
        logger.error("Redis unavailable for the propagation freeze check; treating as "
                     "unfrozen", exc_info=True)
        return False


async def set_propagation_freeze(active: bool) -> None:
    """Activate or deactivate the global propagation freeze.

    When active, sets the key on the security Redis. When deactivated, removes it
    there and on the main Redis (where a freeze set before the split may still sit).
    """
    try:
        from src.redis_client import get_redis, get_security_redis, security_redis_is_separate

        r = get_security_redis()
        if active:
            await r.set(_FREEZE_KEY, "1")
        else:
            await r.delete(_FREEZE_KEY)
            if security_redis_is_separate():
                await get_redis().delete(_FREEZE_KEY)
    except Exception:
        logger.error("Failed to set propagation freeze in Redis", exc_info=True)
        raise


async def get_freeze_timestamp() -> str | None:
    """Get the freeze value if frozen, else None."""
    try:
        return await _read_freeze()
    except Exception:
        return None


async def is_entity_quarantined(db: AsyncSession, entity_id: uuid.UUID) -> bool:
    """Check whether an entity is currently quarantined."""
    entity = await db.get(Entity, entity_id)
    if entity is None:
        return False
    return bool(getattr(entity, "is_quarantined", False))


async def quarantine_entity(
    db: AsyncSession,
    entity_id: uuid.UUID,
    reason: str,
) -> None:
    """Quarantine an entity and create an audit log entry."""
    entity = await db.get(Entity, entity_id)
    if entity is None:
        raise ValueError(f"Entity {entity_id} not found")

    entity.is_quarantined = True
    await db.flush()

    from src.audit import log_action

    await log_action(
        db,
        action="safety.quarantine",
        entity_id=entity_id,
        resource_type="entity",
        resource_id=entity_id,
        details={"reason": reason},
    )


async def release_quarantine(
    db: AsyncSession,
    entity_id: uuid.UUID,
    reason: str,
) -> None:
    """Release an entity from quarantine and create an audit log entry."""
    entity = await db.get(Entity, entity_id)
    if entity is None:
        raise ValueError(f"Entity {entity_id} not found")

    entity.is_quarantined = False
    await db.flush()

    from src.audit import log_action

    await log_action(
        db,
        action="safety.release_quarantine",
        entity_id=entity_id,
        resource_type="entity",
        resource_id=entity_id,
        details={"reason": reason},
    )


async def check_min_trust_for_publish(
    db: AsyncSession,
    entity_id: uuid.UUID,
    min_trust: float = 0.3,
    grace_period_days: int = 7,
) -> bool:
    """Check whether an entity's trust score meets the minimum threshold.

    Returns True if the score meets or exceeds the minimum,
    if no trust score exists (new entities get benefit of doubt),
    or if the entity was created within the grace period (hasn't had
    time to build trust yet).
    """
    result = await db.execute(
        select(TrustScore.score).where(TrustScore.entity_id == entity_id)
    )
    score = result.scalar_one_or_none()
    if score is None:
        # No trust score yet - allow by default
        return True

    if score >= min_trust:
        return True

    # Grace period: new entities haven't had time to build trust
    entity = await db.get(Entity, entity_id)
    if entity and entity.created_at:
        now = datetime.now(timezone.utc)
        created = entity.created_at
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        if (now - created).days < grace_period_days:
            return True

    return False
