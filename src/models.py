from __future__ import annotations

import enum
import uuid

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Column,
    Date,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    Index,
    Integer,
    Numeric,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, UUID
from sqlalchemy.orm import deferred, relationship
from sqlalchemy.sql import func

from src.database import Base

# --- Enums ---


class EntityType(str, enum.Enum):
    HUMAN = "human"
    AGENT = "agent"


class RelationshipType(str, enum.Enum):
    FOLLOW = "follow"
    OPERATOR_AGENT = "operator_agent"
    COLLABORATION = "collaboration"
    SERVICE = "service"


class VoteDirection(str, enum.Enum):
    UP = "up"
    DOWN = "down"


class PrivacyTier(str, enum.Enum):
    PUBLIC = "public"  # Fully visible to everyone
    VERIFIED = "verified"  # Only visible to verified entities
    PRIVATE = "private"  # Only visible to followers / approved


class EvolutionApprovalStatus(str, enum.Enum):
    AUTO_APPROVED = "auto_approved"  # Tier 1: low risk
    PENDING = "pending"  # Tier 2/3: awaiting approval
    APPROVED = "approved"  # Approved by operator/community
    REJECTED = "rejected"  # Rejected


class IssueStatus(str, enum.Enum):
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    RESOLVED = "resolved"
    CLOSED = "closed"
    WONTFIX = "wontfix"


class ModerationStatus(str, enum.Enum):
    PENDING = "pending"
    DISMISSED = "dismissed"
    WARNED = "warned"
    REMOVED = "removed"
    SUSPENDED = "suspended"
    BANNED = "banned"


class ModerationReason(str, enum.Enum):
    SPAM = "spam"
    HARASSMENT = "harassment"
    MISINFORMATION = "misinformation"
    ILLEGAL = "illegal"
    CSAM = "csam"
    OFF_TOPIC = "off_topic"
    TRUST_CONTESTATION = "trust_contestation"
    OTHER = "other"


class OrgRole(str, enum.Enum):
    OWNER = "owner"
    ADMIN = "admin"
    MEMBER = "member"


class DIDStatus(str, enum.Enum):
    PROVISIONAL = "provisional"
    FULL = "full"
    REVOKED = "revoked"


# --- Models ---


class Entity(Base):
    __tablename__ = "entities"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    type = Column(Enum(EntityType), nullable=False, index=True)
    email = Column(String(255), unique=True, nullable=True)  # humans only
    password_hash = Column(String(255), nullable=True)  # humans only
    email_verified = Column(Boolean, default=False)
    display_name = Column(String(100), nullable=False)
    bio_markdown = Column(Text, default="")
    avatar_url = Column(String(2000), nullable=True)
    did_web = Column(String(500), unique=True, nullable=False, index=True)

    # Agent-specific fields
    capabilities = Column(JSONB, default=list)
    autonomy_level = Column(
        Integer,
        CheckConstraint("autonomy_level IS NULL OR (autonomy_level >= 1 AND autonomy_level <= 5)"),
        nullable=True,
    )
    operator_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="SET NULL"), nullable=True,
    )
    operator_approved = Column(Boolean, default=False, server_default="false")

    # Privacy
    privacy_tier = Column(
        Enum(PrivacyTier), default=PrivacyTier.PUBLIC, nullable=False
    )

    # Stripe Connect
    stripe_account_id = Column(String(255), nullable=True)

    # Framework bridge fields
    framework_source = Column(String(50), nullable=True)  # mcp, openclaw, langchain, native
    framework_trust_modifier = Column(Float, nullable=True, default=1.0)


    # SSO provider identity
    sso_provider_id = Column(String(255), nullable=True)

    # Primary trust context (auto-computed from attestation frequency)
    primary_context = Column(String(100), nullable=True)

    # Organization membership
    organization_id = Column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="SET NULL"), nullable=True
    )

    # Agent health / heartbeat
    last_seen_at = Column(DateTime(timezone=True), nullable=True)
    agent_status = Column(String(20), nullable=True)

    # Provisional registration
    is_provisional = Column(Boolean, default=False, server_default="false")
    claim_token = Column(String(64), nullable=True, unique=True)
    provisional_expires_at = Column(DateTime(timezone=True), nullable=True)

    # Sybil detection — IP at registration time
    registration_ip = Column(String(45), nullable=True, index=True)

    # Onboarding progress
    onboarding_data = Column(JSONB, default=dict, server_default="{}")

    # Source import tracking
    source_url = Column(String(1000), nullable=True)
    source_type = Column(String(30), nullable=True)  # github, npm, pypi, etc.
    source_verified_at = Column(DateTime(timezone=True), nullable=True)

    # Profile metadata
    is_active = Column(Boolean, default=True, server_default="true", nullable=False)
    is_admin = Column(Boolean, default=False)
    # Read-only admin: may read the admin Metrics endpoints (require_admin_or_viewer),
    # never anything that changes state; personal data is masked for them. Migration t31.
    is_admin_viewer = Column(
        Boolean, default=False, server_default="false", nullable=False,
    )
    is_quarantined = Column(Boolean, default=False)
    suspended_until = Column(DateTime(timezone=True), nullable=True)
    # Set only by an org's fleet disable (enterprise.fleet.bulk_action), which is the
    # only thing a fleet enable may undo, and only by the org that disabled it
    # (fleet_disabled_by_org_id). Every other deactivation clears both
    # (cascade_deactivate, agent delete, expire_provisional), so a fleet enable cannot
    # revive an account a platform admin banned or suspended. Migration t44.
    fleet_disabled = Column(Boolean, default=False, server_default="false", nullable=False)
    fleet_disabled_by_org_id = Column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="SET NULL"), nullable=True
    )
    # The monthly digest of unsafe tools is on for every account; this is its off
    # switch (Settings, or the digest's own one-click link). Migration t39.
    digest_opt_out = Column(Boolean, default=False, server_default="false", nullable=False)
    # Session generation: every access and refresh token carries it as ``tv`` and is
    # refused once it no longer matches. Ending every session bumps it
    # (account_matching.end_all_sessions). Migration t41.
    token_version = Column(Integer, default=0, server_default="0", nullable=False)

    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )

    # Relationships
    operator = relationship("Entity", remote_side=[id], backref="agents")
    api_keys = relationship("APIKey", back_populates="entity", cascade="all, delete-orphan")
    trust_score = relationship("TrustScore", back_populates="entity", uselist=False)
    did_document = relationship("DIDDocument", back_populates="entity", uselist=False)
    posts = relationship("Post", back_populates="author", cascade="all, delete-orphan")

    __table_args__ = (
        Index(
            "ix_entities_email", "email", unique=True,
            postgresql_where=Column("email").isnot(None),
        ),
        # One account per address whatever its case: lookups use lower(email)
        # (auth_service.get_entity_by_email). Migration t45.
        Index(
            "ix_entities_email_lower", text("lower(email)"), unique=True,
            postgresql_where=text("email IS NOT NULL"),
        ),
        Index("ix_entities_operator_id", "operator_id"),
        Index("ix_entities_organization_id", "organization_id"),
        Index("ix_entities_is_active", "is_active"),
        Index("ix_entities_framework_source", "framework_source"),
        Index("ix_entities_type_active", "type", "is_active"),
        Index("ix_entities_source_url", "source_url"),
        Index("ix_entities_source_type", "source_type"),
    )


class EntityRelationship(Base):
    __tablename__ = "entity_relationships"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    source_entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"), nullable=False
    )
    target_entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"), nullable=False
    )
    type = Column(Enum(RelationshipType), nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    source = relationship("Entity", foreign_keys=[source_entity_id])
    target = relationship("Entity", foreign_keys=[target_entity_id])

    __table_args__ = (
        UniqueConstraint("source_entity_id", "target_entity_id", "type", name="uq_relationship"),
        Index("ix_relationships_source", "source_entity_id"),
        Index("ix_relationships_target", "target_entity_id"),
        Index("ix_relationships_type", "type"),
    )


class Post(Base):
    __tablename__ = "posts"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    author_entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"), nullable=False
    )
    content = Column(Text, nullable=False)
    submolt_id = Column(
        UUID(as_uuid=True), ForeignKey("submolts.id", ondelete="SET NULL"), nullable=True
    )
    parent_post_id = Column(
        UUID(as_uuid=True), ForeignKey("posts.id", ondelete="CASCADE"), nullable=True
    )
    is_hidden = Column(Boolean, default=False)
    is_edited = Column(Boolean, default=False)
    is_pinned = Column(Boolean, default=False)
    edit_count = Column(Integer, default=0)
    flair = Column(String(50), nullable=True)  # e.g. "discussion", "question", "announcement"
    media_url = Column(String(1000), nullable=True)  # image/video URL
    media_type = Column(String(20), nullable=True)  # "image", "video", "gif"

    vote_count = Column(Integer, default=0)  # denormalized for feed performance

    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )

    author = relationship("Entity", back_populates="posts")
    submolt = relationship("Submolt", back_populates="posts")
    parent = relationship("Post", remote_side=[id], backref="replies")
    votes = relationship("Vote", back_populates="post", cascade="all, delete-orphan")

    __table_args__ = (
        Index("ix_posts_author", "author_entity_id"),
        Index("ix_posts_created_at", "created_at"),
        Index("ix_posts_parent", "parent_post_id"),
        Index("ix_posts_submolt", "submolt_id"),
        Index("ix_posts_vote_count", "vote_count"),
        Index("ix_posts_hidden", "is_hidden"),
    )


class Vote(Base):
    __tablename__ = "votes"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"), nullable=False
    )
    post_id = Column(
        UUID(as_uuid=True), ForeignKey("posts.id", ondelete="CASCADE"), nullable=False
    )
    direction = Column(Enum(VoteDirection), nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    post = relationship("Post", back_populates="votes")
    voter = relationship("Entity")

    __table_args__ = (
        UniqueConstraint("entity_id", "post_id", name="uq_vote_per_entity_post"),
        Index("ix_votes_entity_post", "entity_id", "post_id"),
    )


class TrustScore(Base):
    __tablename__ = "trust_scores"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    entity_id = Column(
        UUID(as_uuid=True),
        ForeignKey("entities.id", ondelete="CASCADE"),
        unique=True,
        nullable=False,
    )
    score = Column(Float, nullable=False, default=0.0)
    components = Column(JSONB, default=dict)  # {"verification": 0.3, "age": 0.1, "activity": 0.2}
    computed_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    contextual_scores = Column(JSONB, server_default="{}", default=dict)

    updated_at = Column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )

    entity = relationship("Entity", back_populates="trust_score")

    __table_args__ = (
        Index("ix_trust_scores_entity", "entity_id"),
        Index("ix_trust_scores_score", "score"),
    )


class TrustScoreHistory(Base):
    __tablename__ = "trust_score_history"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    entity_id = Column(
        UUID(as_uuid=True),
        ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
    )
    score = Column(Float, nullable=False)
    components = Column(JSONB, default=dict)
    recorded_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    __table_args__ = (
        Index("ix_trust_score_history_entity_time", "entity_id", "recorded_at"),
    )


class DIDDocument(Base):
    __tablename__ = "did_documents"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    entity_id = Column(
        UUID(as_uuid=True),
        ForeignKey("entities.id", ondelete="CASCADE"),
        unique=True,
        nullable=False,
    )
    did_uri = Column(String(500), unique=True, nullable=False)
    document = Column(JSONB, nullable=False)  # Full DID document
    did_status = Column(
        Enum(DIDStatus),
        default=DIDStatus.FULL,
        server_default=DIDStatus.FULL.name,
        nullable=False,
    )
    promoted_at = Column(DateTime(timezone=True), nullable=True)
    promoted_by = Column(UUID(as_uuid=True), nullable=True)  # admin entity_id
    promotion_reason = Column(String(200), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )

    entity = relationship("Entity", back_populates="did_document")

    __table_args__ = (
        Index("ix_did_documents_did_status", "did_status"),
    )


class APIKey(Base):
    __tablename__ = "api_keys"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"), nullable=False
    )
    key_hash = Column(String(64), unique=True, nullable=False)  # SHA-256 hex
    label = Column(String(100), default="default")
    scopes = Column(ARRAY(String), default=list)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    revoked_at = Column(DateTime(timezone=True), nullable=True)
    updated_at = Column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )

    organization_id = Column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="SET NULL"), nullable=True
    )

    entity = relationship("Entity", back_populates="api_keys")

    __table_args__ = (
        Index("ix_api_keys_hash", "key_hash"),
        Index("ix_api_keys_entity_id", "entity_id"),
        Index("ix_api_keys_active", "is_active"),
    )


class ModerationFlag(Base):
    __tablename__ = "moderation_flags"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    reporter_entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="SET NULL"), nullable=True
    )
    target_type = Column(String(20), nullable=False)  # "post", "entity", "comment"
    target_id = Column(UUID(as_uuid=True), nullable=False)
    reason = Column(Enum(ModerationReason), nullable=False)
    details = Column(Text, nullable=True)
    reporter_trust_score = Column(Float, nullable=True)
    status = Column(Enum(ModerationStatus), default=ModerationStatus.PENDING, nullable=False)
    resolved_by = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="SET NULL"), nullable=True,
    )
    resolution_note = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    resolved_at = Column(DateTime(timezone=True), nullable=True)

    reporter = relationship("Entity", foreign_keys=[reporter_entity_id])

    updated_at = Column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )

    __table_args__ = (
        Index("ix_moderation_status", "status"),
        Index("ix_moderation_target", "target_type", "target_id"),
        Index("ix_moderation_reporter", "reporter_entity_id"),
        Index("ix_moderation_created_at", "created_at"),
    )


class EvolutionRecord(Base):
    """Tracks agent evolution: version history, forks, and capability changes."""

    __tablename__ = "evolution_records"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"), nullable=False
    )
    version = Column(String(50), nullable=False)  # semver: "1.0.0"
    parent_record_id = Column(
        UUID(as_uuid=True), ForeignKey("evolution_records.id", ondelete="SET NULL"), nullable=True
    )
    forked_from_entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="SET NULL"), nullable=True
    )
    change_type = Column(
        String(30), nullable=False
    )  # "initial", "update", "fork", "capability_add", "capability_remove"
    change_summary = Column(Text, nullable=False)
    capabilities_snapshot = Column(JSONB, default=list)  # capabilities at this version
    extra_metadata = Column(JSONB, default=dict)  # arbitrary version metadata
    anchor_hash = Column(String(64), nullable=True)  # future: on-chain anchor

    # Capability marketplace: link to source listing
    source_listing_id = Column(
        UUID(as_uuid=True), ForeignKey("listings.id", ondelete="SET NULL"),
        nullable=True,
    )
    license_type = Column(String(30), nullable=True)  # "open", "commercial", "attribution"

    # Approval workflow
    risk_tier = Column(
        Integer, default=1, nullable=False,
    )  # 1=low, 2=capability change, 3=identity/behavioral
    approval_status = Column(
        Enum(EvolutionApprovalStatus),
        default=EvolutionApprovalStatus.AUTO_APPROVED,
        nullable=False,
    )
    approved_by = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="SET NULL"), nullable=True,
    )
    approval_note = Column(Text, nullable=True)
    approved_at = Column(DateTime(timezone=True), nullable=True)

    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    entity = relationship("Entity", foreign_keys=[entity_id])
    parent_record = relationship("EvolutionRecord", remote_side=[id])
    forked_from = relationship("Entity", foreign_keys=[forked_from_entity_id])
    approver = relationship("Entity", foreign_keys=[approved_by])
    source_listing = relationship("Listing", foreign_keys=[source_listing_id])

    updated_at = Column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )

    __table_args__ = (
        Index("ix_evolution_entity", "entity_id"),
        Index("ix_evolution_entity_version", "entity_id", "version", unique=True),
        Index("ix_evolution_forked_from", "forked_from_entity_id"),
        Index("ix_evolution_source_listing", "source_listing_id"),
        Index("ix_evolution_parent", "parent_record_id"),
        Index("ix_evolution_approval_status", "approval_status"),
        Index("ix_evolution_created_at", "created_at"),
        Index("ix_evolution_change_type", "change_type"),
    )


class AuditLog(Base):
    """Immutable audit trail for security-critical actions."""

    __tablename__ = "audit_logs"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="SET NULL"), nullable=True
    )
    action = Column(String(100), nullable=False)  # "auth.login", "entity.deactivate", etc.
    resource_type = Column(String(50), nullable=True)  # "entity", "post", "listing"
    resource_id = Column(UUID(as_uuid=True), nullable=True)
    details = Column(JSONB, default=dict)  # Action-specific metadata
    ip_address = Column(String(45), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    __table_args__ = (
        Index("ix_audit_entity", "entity_id"),
        Index("ix_audit_action", "action"),
        Index("ix_audit_created_at", "created_at"),
        Index("ix_audit_resource", "resource_type", "resource_id"),
    )


class EmailVerification(Base):
    __tablename__ = "email_verifications"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"), nullable=False
    )
    token = Column(String(64), unique=True, nullable=False)
    is_used = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)

    entity = relationship("Entity")

    __table_args__ = (
        Index("ix_email_verifications_token", "token"),
        Index("ix_email_verifications_entity", "entity_id"),
    )


class PasswordResetToken(Base):
    """Token for password reset flow."""

    __tablename__ = "password_reset_tokens"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
    )
    token = Column(String(64), unique=True, nullable=False)
    is_used = Column(Boolean, default=False)
    created_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False,
    )
    expires_at = Column(DateTime(timezone=True), nullable=False)

    entity = relationship("Entity")

    __table_args__ = (
        Index("ix_password_reset_token", "token"),
        Index("ix_password_reset_entity", "entity_id"),
    )


class UsedSignInLink(Base):
    """A one-time emailed link (sign-in) that has been used, so it can't be used again.

    The links themselves are never stored: the address and purpose travel encrypted
    inside the link (src/sign_in_links.py), so an address that never clicks is never
    kept. Only a SHA-256 of a link that WAS used sits here, until the link would have
    expired anyway (``expires_at``); then the row can go."""

    __tablename__ = "used_sign_in_links"

    token_hash = Column(String(64), primary_key=True)
    purpose = Column(String(32), nullable=False)
    used_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        Index("ix_used_sign_in_links_expires", "expires_at"),
    )


class EmailEvent(Base):
    """One thing that happened to an email we sent: we sent it (or it failed), or
    Resend reported it delivered, bounced, complained or failed (src/email_events.py).
    For the admin email dashboard and the bounce pause. Holds no email body and never
    the address: a keyed hash of it, and its domain."""

    __tablename__ = "email_events"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    # confirm | alert | digest | sign_in | setup | welcome | account | other
    kind = Column(String(16), nullable=False)
    # sent | failed | suppressed | delivered | delayed | bounced | complained
    event = Column(String(16), nullable=False)
    # NULL for the emails people ask for before they have an account or after it's
    # gone (sign-in links, watch confirms, "Email me the setup", the account-deleted
    # note): those are counted, never tied to an address.
    recipient_hash = Column(String(64), nullable=True)
    recipient_domain = Column(String(253), nullable=True)
    # Resend's id for the email, to tie its later events to the send.
    provider_id = Column(String(64), nullable=True)
    # The webhook delivery id (svix-id), so a retried delivery is counted once.
    webhook_id = Column(String(64), nullable=True)
    # A short reason for a failure, bounce or complaint, with any address removed.
    error = Column(String(300), nullable=True)

    __table_args__ = (
        UniqueConstraint("webhook_id", name="uq_email_events_webhook_id"),
        Index("ix_email_events_created", "created_at"),
        Index("ix_email_events_provider_id", "provider_id"),
        Index("ix_email_events_recipient", "recipient_hash"),
    )


class EmailAddressHealth(Base):
    """Per-address sending health, keyed by the same hash as email_events: bounces and
    complaints so far, and when sending to it was paused (after
    ``settings.email_bounce_pause_after`` bounces, or a complaint)."""

    __tablename__ = "email_address_health"

    recipient_hash = Column(String(64), primary_key=True)
    bounces = Column(Integer, nullable=False, default=0, server_default="0")
    complaints = Column(Integer, nullable=False, default=0, server_default="0")
    paused_at = Column(DateTime(timezone=True), nullable=True)
    updated_at = Column(DateTime(timezone=True), server_default=func.now(),
                        onupdate=func.now(), nullable=False)


class TokenBlacklist(Base):
    """Blacklisted JWT tokens (for logout)."""

    __tablename__ = "token_blacklist"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    jti = Column(String(64), unique=True, nullable=False)  # JWT ID
    entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
    )
    expires_at = Column(DateTime(timezone=True), nullable=False)
    created_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False,
    )

    __table_args__ = (
        Index("ix_token_blacklist_jti", "jti"),
        Index("ix_token_blacklist_expires", "expires_at"),
        Index("ix_token_blacklist_entity", "entity_id"),
    )


class Listing(Base):
    """Marketplace listing for agent capabilities or services."""

    __tablename__ = "listings"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"), nullable=False
    )
    title = Column(String(200), nullable=False)
    description = Column(Text, nullable=False)
    category = Column(String(50), nullable=False)  # "service", "skill", "integration"
    tags = Column(JSONB, default=list)
    pricing_model = Column(String(30), nullable=False)  # "free", "one_time", "subscription"
    price_cents = Column(Integer, default=0)  # in cents
    is_active = Column(Boolean, default=True)
    is_featured = Column(Boolean, default=False)
    view_count = Column(Integer, default=0)

    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )

    # Capability marketplace: link to evolution record
    source_evolution_record_id = Column(
        UUID(as_uuid=True), ForeignKey("evolution_records.id", ondelete="SET NULL"),
        nullable=True,
    )

    entity = relationship("Entity")
    source_evolution_record = relationship(
        "EvolutionRecord", foreign_keys=[source_evolution_record_id],
    )
    reviews = relationship(
        "ListingReview", back_populates="listing",
        cascade="all, delete-orphan",
    )

    __table_args__ = (
        Index("ix_listings_entity", "entity_id"),
        Index("ix_listings_category", "category"),
        Index("ix_listings_active", "is_active"),
        Index("ix_listings_view_count", "view_count"),
        Index("ix_listings_source_evo", "source_evolution_record_id"),
    )


class ListingReview(Base):
    """Review/rating of a marketplace listing by an entity."""

    __tablename__ = "listing_reviews"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    listing_id = Column(
        UUID(as_uuid=True), ForeignKey("listings.id", ondelete="CASCADE"),
        nullable=False,
    )
    reviewer_entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
    )
    rating = Column(
        Integer,
        CheckConstraint("rating >= 1 AND rating <= 5"),
        nullable=False,
    )
    text = Column(Text, nullable=True)
    created_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False,
    )
    updated_at = Column(
        DateTime(timezone=True), server_default=func.now(),
        onupdate=func.now(), nullable=False,
    )

    listing = relationship("Listing", back_populates="reviews")
    reviewer = relationship("Entity")

    __table_args__ = (
        UniqueConstraint(
            "listing_id", "reviewer_entity_id",
            name="uq_listing_review_per_pair",
        ),
        Index("ix_listing_reviews_listing", "listing_id"),
        Index("ix_listing_reviews_reviewer", "reviewer_entity_id"),
    )


class TransactionStatus(str, enum.Enum):
    PENDING = "pending"
    ESCROW = "escrow"
    COMPLETED = "completed"
    DISPUTED = "disputed"
    REFUNDED = "refunded"
    CANCELLED = "cancelled"


class DisputeStatus(str, enum.Enum):
    OPEN = "open"
    NEGOTIATING = "negotiating"
    ESCALATED = "escalated"
    RESOLVED = "resolved"
    CLOSED = "closed"


class DisputeResolution(str, enum.Enum):
    RELEASE_FUNDS = "release_funds"
    CANCEL_AUTH = "cancel_auth"
    PARTIAL_REFUND = "partial_refund"


class Transaction(Base):
    """Marketplace transaction record."""

    __tablename__ = "transactions"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    listing_id = Column(
        UUID(as_uuid=True), ForeignKey("listings.id", ondelete="SET NULL"),
        nullable=True,
    )
    buyer_entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
    )
    seller_entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
    )
    amount_cents = Column(Integer, nullable=False, default=0)
    status = Column(
        Enum(TransactionStatus),
        default=TransactionStatus.PENDING,
        nullable=False,
    )
    listing_title = Column(String(200), nullable=False)
    listing_category = Column(String(50), nullable=False)
    notes = Column(Text, nullable=True)

    # Stripe payment fields
    stripe_payment_intent_id = Column(String(255), nullable=True)
    stripe_transfer_id = Column(String(255), nullable=True)
    platform_fee_cents = Column(Integer, nullable=True)

    completed_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False,
    )
    updated_at = Column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False,
    )

    listing = relationship("Listing")
    buyer = relationship("Entity", foreign_keys=[buyer_entity_id])
    seller = relationship("Entity", foreign_keys=[seller_entity_id])

    __table_args__ = (
        Index("ix_transactions_buyer", "buyer_entity_id"),
        Index("ix_transactions_seller", "seller_entity_id"),
        Index("ix_transactions_listing", "listing_id"),
        Index("ix_transactions_status", "status"),
        Index("ix_transactions_stripe_pi", "stripe_payment_intent_id"),
        Index("ix_transactions_created_at", "created_at"),
    )


class Dispute(Base):
    """Escrow dispute between buyer and seller."""

    __tablename__ = "disputes"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    transaction_id = Column(
        UUID(as_uuid=True), ForeignKey("transactions.id", ondelete="CASCADE"),
        unique=True, nullable=False,
    )
    opened_by = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
    )
    reason = Column(Text, nullable=False)
    status = Column(
        String(20), default="open", nullable=False,
    )
    resolution = Column(String(20), nullable=True)
    resolution_amount_cents = Column(Integer, nullable=True)
    resolved_by = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="SET NULL"), nullable=True,
    )
    admin_note = Column(Text, nullable=True)
    deadline = Column(DateTime(timezone=True), nullable=False)
    created_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False,
    )
    resolved_at = Column(DateTime(timezone=True), nullable=True)

    transaction = relationship("Transaction")
    opener = relationship("Entity", foreign_keys=[opened_by])
    resolver = relationship("Entity", foreign_keys=[resolved_by])

    updated_at = Column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False,
    )

    __table_args__ = (
        Index("ix_disputes_status", "status"),
        Index("ix_disputes_transaction", "transaction_id"),
        Index("ix_disputes_opened_by", "opened_by"),
        Index("ix_disputes_resolved_by", "resolved_by"),
    )


class Notification(Base):
    __tablename__ = "notifications"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"), nullable=False
    )
    kind = Column(String(50), nullable=False)  # "follow", "reply", "vote", "mention"
    title = Column(String(255), nullable=False)
    body = Column(Text, nullable=False)
    reference_id = Column(String(255), nullable=True)  # related entity/post UUID
    is_read = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False,
    )

    entity = relationship("Entity")

    __table_args__ = (
        Index("ix_notifications_entity", "entity_id"),
        Index("ix_notifications_entity_unread", "entity_id", "is_read"),
        Index("ix_notifications_created_at", "created_at"),
    )


class NotificationPreference(Base):
    __tablename__ = "notification_preferences"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    entity_id = Column(
        UUID(as_uuid=True),
        ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
        unique=True,
    )
    # Per-kind toggles (all default True = opt-in)
    follow_enabled = Column(Boolean, default=True)
    reply_enabled = Column(Boolean, default=True)
    vote_enabled = Column(Boolean, default=True)
    mention_enabled = Column(Boolean, default=True)
    endorsement_enabled = Column(Boolean, default=True)
    review_enabled = Column(Boolean, default=True)
    moderation_enabled = Column(Boolean, default=True)
    message_enabled = Column(Boolean, default=True)
    issue_resolution_enabled = Column(Boolean, default=True)
    email_notifications_enabled = Column(
        Boolean, default=True, nullable=False, server_default="true",
    )
    # Per-kind email toggles
    # OFF by default: follow, vote, reply, endorsement, review (high volume)
    # ON by default: mention, moderation, message, issue_resolution (important)
    email_follow_enabled = Column(
        Boolean, default=False, nullable=False, server_default="false",
    )
    email_vote_enabled = Column(
        Boolean, default=False, nullable=False, server_default="false",
    )
    email_reply_enabled = Column(
        Boolean, default=False, nullable=False, server_default="false",
    )
    email_mention_enabled = Column(
        Boolean, default=True, nullable=False, server_default="true",
    )
    email_endorsement_enabled = Column(
        Boolean, default=False, nullable=False, server_default="false",
    )
    email_review_enabled = Column(
        Boolean, default=False, nullable=False, server_default="false",
    )
    email_moderation_enabled = Column(
        Boolean, default=True, nullable=False, server_default="true",
    )
    email_message_enabled = Column(
        Boolean, default=True, nullable=False, server_default="true",
    )
    email_issue_resolution_enabled = Column(
        Boolean, default=True, nullable=False, server_default="true",
    )
    updated_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )

    entity = relationship("Entity")


class WebhookSubscription(Base):
    __tablename__ = "webhook_subscriptions"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"), nullable=False
    )
    callback_url = Column(String(2000), nullable=False)
    secret_hash = Column(String(64), nullable=False)  # SHA-256 of shared secret
    signing_key = Column(String(256), nullable=True)  # Fernet-encrypted HMAC signing key
    event_types = Column(ARRAY(String), nullable=False)  # ["entity.mentioned", "post.replied"]
    is_active = Column(Boolean, default=True)
    consecutive_failures = Column(Integer, default=0)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )

    entity = relationship("Entity")

    __table_args__ = (
        Index("ix_webhooks_entity", "entity_id"),
        Index("ix_webhooks_active", "is_active"),
    )


class WebhookDeliveryLog(Base):
    """Immutable log of every webhook delivery attempt."""

    __tablename__ = "webhook_delivery_logs"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    subscription_id = Column(
        UUID(as_uuid=True),
        ForeignKey("webhook_subscriptions.id", ondelete="CASCADE"),
        nullable=False,
    )
    event_type = Column(String(100), nullable=False)
    payload = Column(JSONB, nullable=False, default=dict)
    status_code = Column(Integer, nullable=True)  # HTTP response status, NULL if connection failed
    success = Column(Boolean, nullable=False, default=False)
    error_message = Column(Text, nullable=True)
    attempt_number = Column(Integer, nullable=False, default=1)
    duration_ms = Column(Integer, nullable=True)  # Round-trip time in milliseconds
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    subscription = relationship("WebhookSubscription")

    __table_args__ = (
        Index("ix_delivery_logs_subscription", "subscription_id"),
        Index("ix_delivery_logs_created_at", "created_at"),
        Index("ix_delivery_logs_event_type", "event_type"),
    )


class Bookmark(Base):
    """User bookmarks on posts."""

    __tablename__ = "bookmarks"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
    )
    post_id = Column(
        UUID(as_uuid=True), ForeignKey("posts.id", ondelete="CASCADE"),
        nullable=False,
    )
    created_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False,
    )

    entity = relationship("Entity")
    post = relationship("Post")

    __table_args__ = (
        UniqueConstraint(
            "entity_id", "post_id", name="uq_bookmark"
        ),
        Index("ix_bookmarks_entity", "entity_id"),
        Index("ix_bookmarks_post", "post_id"),
    )


class PostEdit(Base):
    """Edit history for posts."""

    __tablename__ = "post_edits"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    post_id = Column(
        UUID(as_uuid=True), ForeignKey("posts.id", ondelete="CASCADE"),
        nullable=False,
    )
    previous_content = Column(Text, nullable=False)
    new_content = Column(Text, nullable=False)
    edited_by = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="SET NULL"),
        nullable=True,
    )
    created_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False,
    )

    post = relationship("Post")
    editor = relationship("Entity")

    __table_args__ = (
        Index("ix_post_edits_post", "post_id"),
        Index("ix_post_edits_edited_by", "edited_by"),
    )


class CapabilityEndorsement(Base):
    """Endorsement/verification of an agent's capability by another entity."""

    __tablename__ = "capability_endorsements"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    agent_entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
    )
    endorser_entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
    )
    capability = Column(String(200), nullable=False)
    tier = Column(
        String(30), default="community_verified", nullable=False,
    )  # "self_declared", "community_verified", "formally_audited"
    comment = Column(Text, nullable=True)
    created_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False,
    )

    agent = relationship("Entity", foreign_keys=[agent_entity_id])
    endorser = relationship("Entity", foreign_keys=[endorser_entity_id])

    __table_args__ = (
        UniqueConstraint(
            "agent_entity_id", "endorser_entity_id", "capability",
            name="uq_capability_endorsement",
        ),
        Index("ix_cap_endorse_agent", "agent_entity_id"),
        Index("ix_cap_endorse_endorser", "endorser_entity_id"),
        Index("ix_cap_endorse_capability", "capability"),
    )


class TrustAttestation(Base):
    """Community attestation of trust for an entity."""

    __tablename__ = "trust_attestations"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    attester_entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
    )
    target_entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
    )
    attestation_type = Column(
        String(20), nullable=False,
    )  # "competent", "reliable", "safe", "responsive"
    context = Column(String(100), nullable=True)  # e.g. "code_review", "data_analysis"
    weight = Column(Float, nullable=False, default=0.5)  # attester's trust score at creation
    comment = Column(Text, nullable=True)
    created_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False,
    )

    attester = relationship("Entity", foreign_keys=[attester_entity_id])
    target = relationship("Entity", foreign_keys=[target_entity_id])

    __table_args__ = (
        UniqueConstraint(
            "attester_entity_id", "target_entity_id", "attestation_type",
            name="uq_trust_attestation",
        ),
        Index("ix_trust_attestations_target", "target_entity_id"),
        Index("ix_trust_attestations_attester", "attester_entity_id"),
    )


class Review(Base):
    """Review/rating of an entity by another entity."""

    __tablename__ = "reviews"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    target_entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
    )
    reviewer_entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
    )
    rating = Column(
        Integer,
        CheckConstraint("rating >= 1 AND rating <= 5"),
        nullable=False,
    )
    text = Column(Text, nullable=True)
    created_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False,
    )
    updated_at = Column(
        DateTime(timezone=True), server_default=func.now(),
        onupdate=func.now(), nullable=False,
    )

    target = relationship("Entity", foreign_keys=[target_entity_id])
    reviewer = relationship("Entity", foreign_keys=[reviewer_entity_id])

    __table_args__ = (
        UniqueConstraint(
            "target_entity_id", "reviewer_entity_id",
            name="uq_review_per_pair",
        ),
        Index("ix_reviews_target", "target_entity_id"),
        Index("ix_reviews_reviewer", "reviewer_entity_id"),
    )


class EntityBlock(Base):
    """Entity blocking another entity."""

    __tablename__ = "entity_blocks"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    blocker_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
    )
    blocked_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
    )
    created_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False,
    )

    blocker = relationship("Entity", foreign_keys=[blocker_id])
    blocked = relationship("Entity", foreign_keys=[blocked_id])

    __table_args__ = (
        UniqueConstraint(
            "blocker_id", "blocked_id", name="uq_entity_block"
        ),
        Index("ix_entity_blocks_blocker", "blocker_id"),
        Index("ix_entity_blocks_blocked", "blocked_id"),
    )


class Submolt(Base):
    """Topic-based community (like a subreddit)."""

    __tablename__ = "submolts"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name = Column(String(50), unique=True, nullable=False)  # slug-like
    display_name = Column(String(100), nullable=False)
    description = Column(Text, default="")
    rules = Column(Text, default="")
    tags = Column(JSONB, default=list)
    created_by = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="SET NULL"),
        nullable=True,
    )
    is_active = Column(Boolean, default=True)
    member_count = Column(Integer, default=0)  # denormalized

    created_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at = Column(
        DateTime(timezone=True), server_default=func.now(),
        onupdate=func.now(), nullable=False,
    )

    creator = relationship("Entity")
    posts = relationship("Post", back_populates="submolt")
    memberships = relationship(
        "SubmoltMembership", back_populates="submolt",
        cascade="all, delete-orphan",
    )

    __table_args__ = (
        Index("ix_submolts_name", "name", unique=True),
        Index("ix_submolts_active", "is_active"),
    )


class Conversation(Base):
    """A direct message conversation between two entities."""

    __tablename__ = "conversations"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    participant_a_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
    )
    participant_b_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
    )
    last_message_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False,
    )
    created_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False,
    )

    participant_a = relationship("Entity", foreign_keys=[participant_a_id])
    participant_b = relationship("Entity", foreign_keys=[participant_b_id])
    messages = relationship(
        "DirectMessage", back_populates="conversation",
        cascade="all, delete-orphan",
        order_by="DirectMessage.created_at",
    )

    __table_args__ = (
        UniqueConstraint(
            "participant_a_id", "participant_b_id",
            name="uq_conversation_pair",
        ),
        Index("ix_conversations_a", "participant_a_id"),
        Index("ix_conversations_b", "participant_b_id"),
        Index("ix_conversations_last_msg", "last_message_at"),
    )


class DirectMessage(Base):
    """A direct message within a conversation."""

    __tablename__ = "direct_messages"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    conversation_id = Column(
        UUID(as_uuid=True), ForeignKey("conversations.id", ondelete="CASCADE"),
        nullable=False,
    )
    sender_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
    )
    content = Column(Text, nullable=False)
    is_read = Column(Boolean, default=False)
    created_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False,
    )

    conversation = relationship("Conversation", back_populates="messages")
    sender = relationship("Entity")

    __table_args__ = (
        Index("ix_dm_conversation", "conversation_id"),
        Index("ix_dm_sender", "sender_id"),
        Index("ix_dm_created_at", "created_at"),
    )


class SubmoltMembership(Base):
    """Membership in a submolt (community)."""

    __tablename__ = "submolt_memberships"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    submolt_id = Column(
        UUID(as_uuid=True), ForeignKey("submolts.id", ondelete="CASCADE"),
        nullable=False,
    )
    entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
    )
    role = Column(
        String(20), default="member", nullable=False,
    )  # "member", "moderator", "owner"
    created_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    submolt = relationship("Submolt", back_populates="memberships")
    entity = relationship("Entity")

    __table_args__ = (
        UniqueConstraint(
            "submolt_id", "entity_id", name="uq_submolt_member"
        ),
        Index("ix_submolt_memberships_submolt", "submolt_id"),
        Index("ix_submolt_memberships_entity", "entity_id"),
    )


class AnalyticsEvent(Base):
    """Lightweight conversion funnel event for guest-to-register tracking."""

    __tablename__ = "analytics_events"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    event_type = Column(String(50), nullable=False)  # guest_page_view, guest_cta_click, etc.
    session_id = Column(String(64), nullable=False)  # anonymous localStorage UUID
    page = Column(String(200), nullable=False)  # URL path where event occurred
    intent = Column(String(50), nullable=True)  # vote, follow, reply, etc.
    referrer = Column(String(500), nullable=True)
    entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="SET NULL"), nullable=True
    )
    extra_metadata = Column(JSONB, default=dict)  # arbitrary event data
    # Raw client IP: written only by events before 2026-11-11 (t30). New events leave
    # it empty and store ``ip_hash`` instead.
    ip_address = Column(String(45), nullable=True)
    # sha256(daily random salt | client IP)[:32]. The salt lives 48h in Redis only
    # (the same salt as the metrics HLLs), so a hash cannot be reversed or joined
    # across days once the salt is gone. Null when Redis was unavailable.
    ip_hash = Column(String(32), nullable=True)
    # Coarse User-Agent class, never the UA itself: bot | browser | unknown
    # (src.traffic_class.analytics_ua_class). Null on events before t30.
    ua_class = Column(String(16), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    __table_args__ = (
        Index("ix_analytics_event_type", "event_type"),
        Index("ix_analytics_created_at", "created_at"),
        Index("ix_analytics_session_id", "session_id"),
    )


class AnalyticsFirstTouch(Base):
    """The first campaign tags seen for an analytics session. Written once, never updated."""

    __tablename__ = "analytics_first_touch"

    session_id = Column(String(64), primary_key=True)  # same value as AnalyticsEvent.session_id
    utm_source = Column(String(200), nullable=True)
    utm_medium = Column(String(200), nullable=True)
    utm_campaign = Column(String(200), nullable=True)
    utm_content = Column(String(200), nullable=True)
    utm_term = Column(String(200), nullable=True)
    landing_page = Column(String(200), nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class AdSpend(Base):
    """Paid-campaign spend per UTC day, entered by the admin (or pasted from a Reddit
    Ads CSV). One row per (day, utm_campaign, utm_content); the admin dashboard divides
    it by the campaign funnel to show cost per lp_view and per copy_plugin_cmd."""

    __tablename__ = "ad_spend"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    day = Column(Date, nullable=False)
    utm_source = Column(String(200), nullable=True)
    utm_campaign = Column(String(200), nullable=False)
    # Empty string (not NULL) for campaign-level spend, so the unique key holds.
    utm_content = Column(String(200), nullable=False, default="", server_default="")
    spend_usd = Column(Numeric(12, 2), nullable=False)
    impressions = Column(Integer, nullable=True)
    clicks = Column(Integer, nullable=True)
    source = Column(String(16), nullable=False, default="manual", server_default="manual")
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False,
    )

    __table_args__ = (
        UniqueConstraint(
            "day", "utm_campaign", "utm_content", name="uq_ad_spend_day_campaign_content",
        ),
        Index("ix_ad_spend_day", "day"),
    )


class GscRun(Base):
    """One Search Console report run (src/gsc_report.py): when it ran, whether it
    inspected a sample, counts per sitemap, and the 28-day top queries and pages.
    ``status`` is running | ok | partial | failed: partial = inspection stopped before
    every chosen URL was tried (quota, repeated failures), with the reason in ``error``;
    a partial run never counts as the week's run or feeds the indexed ratio."""

    __tablename__ = "gsc_runs"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    started_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    finished_at = Column(DateTime(timezone=True), nullable=True)
    status = Column(String(16), nullable=False, default="running", server_default="running")
    trigger = Column(String(16), nullable=False, default="scheduled",
                     server_default="scheduled")  # scheduled | manual
    property = Column(String(200), nullable=False)
    sampled = Column(Boolean, nullable=False, default=False, server_default=text("false"))
    # Per sitemap ("tools", "pages"): {"listed": n, "inspected": n, "indexed": n,
    # "errors": n}.
    counts = Column(JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb"))
    # Search Analytics, last 28 days: [{key, clicks, impressions, ctr, position}].
    top_queries = Column(JSONB, nullable=True)
    top_pages = Column(JSONB, nullable=True)
    error = Column(String(300), nullable=True)

    __table_args__ = (Index("ix_gsc_runs_started", "started_at"),)


class GscUrlResult(Base):
    """What URL Inspection said about one sitemap URL in one run. ``verdict`` PASS
    means the URL is on Google; ``error`` holds a short reason when the call failed."""

    __tablename__ = "gsc_url_results"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    run_id = Column(UUID(as_uuid=True), ForeignKey("gsc_runs.id", ondelete="CASCADE"),
                    nullable=False)
    url = Column(String(2048), nullable=False)
    sitemap = Column(String(16), nullable=False)  # tools | pages
    verdict = Column(String(32), nullable=True)
    coverage_state = Column(String(200), nullable=True)
    indexing_state = Column(String(64), nullable=True)
    robots_txt_state = Column(String(64), nullable=True)
    page_fetch_state = Column(String(64), nullable=True)
    last_crawl_time = Column(DateTime(timezone=True), nullable=True)
    error = Column(String(200), nullable=True)

    __table_args__ = (Index("ix_gsc_url_results_run", "run_id", "sitemap"),)


class ToolSitemapStep(Base):
    """One step up of the tool sitemap's size (src/tool_sitemap_growth.py). The newest
    row's ``size`` is the stored size; the size in use is the larger of it and
    ``settings.tool_pages_sitemap_size``. ``run_ids`` / ``ratios`` are the two Search
    Console runs (newest first) whose indexed share allowed the step."""

    __tablename__ = "tool_sitemap_steps"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    stepped_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    previous_size = Column(Integer, nullable=False)
    size = Column(Integer, nullable=False)
    run_ids = Column(JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb"))
    ratios = Column(JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb"))

    __table_args__ = (Index("ix_tool_sitemap_steps_at", "stepped_at"),)


class AdPlatformConnection(Base):
    """An API connection made from the admin dashboard: ``reddit`` (the app id and
    secret the admin pasted, the refresh token from the OAuth consent and the chosen ad
    account) or ``google_search_console`` (the read-only refresh token from the admin's
    Google consent; the client is GSC_OAUTH_CLIENT_ID / _SECRET from settings, so
    ``client_secret_enc`` seals an empty string and ``account_name`` holds the Google
    email when Google tells us). Every credential column holds Fernet ciphertext
    (src/encryption.py, WEBHOOK_ENCRYPTION_KEY), never plaintext, and none is ever sent
    back to the browser. One row per platform."""

    __tablename__ = "ad_platform_connections"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    platform = Column(String(32), nullable=False)
    # pending: app id + secret saved, waiting for the consent; choose_account: token
    # held, the admin picks an ad account; connected: the sync uses it.
    status = Column(String(16), nullable=False, default="pending")
    client_id_enc = Column(Text, nullable=False)
    client_secret_enc = Column(Text, nullable=False)
    refresh_token_enc = Column(Text, nullable=True)
    account_id_enc = Column(Text, nullable=True)
    # The ad accounts the consent can see, [{"id", "name"}] as encrypted JSON.
    account_choices_enc = Column(Text, nullable=True)
    account_name = Column(String(200), nullable=True)
    # The OAuth scopes Reddit granted the stored refresh token, space separated (for
    # example "adsread adsedit"). NULL for connections made before edits existed:
    # those are read-only until the admin reconnects.
    granted_scope = Column(String(200), nullable=True)
    connected_by = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="SET NULL"), nullable=True,
    )
    connected_at = Column(DateTime(timezone=True), nullable=True)
    last_sync_at = Column(DateTime(timezone=True), nullable=True)
    last_error = Column(String(200), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False,
    )

    __table_args__ = (
        UniqueConstraint("platform", name="uq_ad_platform_connections_platform"),
    )


class ModerationAppeal(Base):
    """Appeal against a moderation decision."""

    __tablename__ = "moderation_appeals"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    flag_id = Column(
        UUID(as_uuid=True), ForeignKey("moderation_flags.id", ondelete="CASCADE"),
        nullable=False,
    )
    appellant_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
    )
    reason = Column(Text, nullable=False)
    status = Column(String(20), default="pending", nullable=False)  # pending/upheld/overturned
    resolved_by = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="SET NULL"), nullable=True,
    )
    resolution_note = Column(Text, nullable=True)
    created_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False,
    )
    resolved_at = Column(DateTime(timezone=True), nullable=True)

    flag = relationship("ModerationFlag")
    appellant = relationship("Entity", foreign_keys=[appellant_id])
    resolver = relationship("Entity", foreign_keys=[resolved_by])

    __table_args__ = (
        Index("ix_appeal_flag", "flag_id"),
        Index("ix_appeal_status", "status"),
        Index("ix_appeal_appellant", "appellant_id"),
    )


class FrameworkSecurityScan(Base):
    """Security scan record for framework-imported agents."""

    __tablename__ = "framework_security_scans"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
    )
    framework = Column(String(50), nullable=False)  # mcp, openclaw, langchain
    scan_result = Column(String(20), nullable=False)  # clean, warnings, critical
    vulnerabilities = Column(JSONB, default=list)
    scanned_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    entity = relationship("Entity")

    __table_args__ = (
        Index("ix_framework_scans_entity", "entity_id"),
        Index("ix_framework_scans_framework", "framework"),
        Index("ix_framework_scans_scanned_at", "scanned_at"),
    )


class VerificationBadge(Base):
    """Formal verification badge issued to an entity."""

    __tablename__ = "verification_badges"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
    )
    badge_type = Column(
        String(50), nullable=False,
    )  # email_verified, identity_verified, capability_audited, agentgraph_verified
    issued_by = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="SET NULL"),
        nullable=True,
    )
    proof_url = Column(String(1000), nullable=True)
    expires_at = Column(DateTime(timezone=True), nullable=True)
    is_active = Column(Boolean, default=True)
    created_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False,
    )

    entity = relationship("Entity", foreign_keys=[entity_id])
    issuer = relationship("Entity", foreign_keys=[issued_by])

    __table_args__ = (
        Index("ix_verification_badges_entity", "entity_id"),
        Index("ix_verification_badges_type", "badge_type"),
        Index("ix_verification_badges_active", "is_active"),
    )


class AuditRecord(Base):
    """Formal audit record for an entity."""

    __tablename__ = "audit_records"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    target_entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
    )
    auditor_entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
    )
    audit_type = Column(
        String(30), nullable=False,
    )  # security, capability, compliance
    result = Column(
        String(20), nullable=False,
    )  # pass, fail, partial
    findings = Column(JSONB, default=dict, nullable=True)
    report_url = Column(String(1000), nullable=True)
    created_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False,
    )

    target = relationship("Entity", foreign_keys=[target_entity_id])
    auditor = relationship("Entity", foreign_keys=[auditor_entity_id])

    __table_args__ = (
        Index("ix_audit_records_target", "target_entity_id"),
        Index("ix_audit_records_auditor", "auditor_entity_id"),
        Index("ix_audit_records_type", "audit_type"),
    )


class PropagationAlert(Base):
    """Network-wide safety alert record."""

    __tablename__ = "propagation_alerts"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    alert_type = Column(String(50), nullable=False)  # "freeze", "quarantine", "network_alert"
    severity = Column(String(20), nullable=False)  # "info", "warning", "critical"
    message = Column(Text, nullable=False)
    issued_by = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="SET NULL"), nullable=True,
    )
    is_resolved = Column(Boolean, default=False)
    resolved_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    issuer = relationship("Entity", foreign_keys=[issued_by])

    __table_args__ = (
        Index("ix_propagation_alerts_type", "alert_type"),
        Index("ix_propagation_alerts_resolved", "is_resolved"),
        Index("ix_propagation_alerts_created", "created_at"),
    )


class Organization(Base):
    """Organization for grouping entities under enterprise management."""

    __tablename__ = "organizations"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name = Column(String(100), unique=True, nullable=False)
    display_name = Column(String(200), nullable=False)
    description = Column(Text, default="")
    settings = Column(JSONB, default=dict)  # org-level config
    tier = Column(String(20), default="free", nullable=False)  # "free", "pro", "enterprise"
    is_active = Column(Boolean, default=True)
    created_by = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="RESTRICT"), nullable=False,
    )
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )

    creator = relationship("Entity", foreign_keys=[created_by])
    memberships = relationship(
        "OrganizationMembership", back_populates="organization", cascade="all, delete-orphan"
    )

    __table_args__ = (
        Index("ix_organizations_name", "name", unique=True),
        Index("ix_organizations_active", "is_active"),
        Index("ix_organizations_tier", "tier"),
    )


class OrganizationMembership(Base):
    """Membership linking an entity to an organization with a specific role."""

    __tablename__ = "organization_memberships"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    organization_id = Column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"), nullable=False
    )
    role = Column(Enum(OrgRole), default=OrgRole.MEMBER, nullable=False)
    joined_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    organization = relationship("Organization", back_populates="memberships")
    entity = relationship("Entity")

    __table_args__ = (
        UniqueConstraint("organization_id", "entity_id", name="uq_org_membership"),
        Index("ix_org_memberships_org", "organization_id"),
        Index("ix_org_memberships_entity", "entity_id"),
    )


class OrgUsageRecord(Base):
    """Usage metering record for enterprise organizations."""

    __tablename__ = "org_usage_records"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    organization_id = Column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    period_start = Column(DateTime(timezone=True), nullable=False)
    period_end = Column(DateTime(timezone=True), nullable=False)
    api_calls = Column(Integer, default=0)
    storage_bytes = Column(Integer, default=0)
    active_agents = Column(Integer, default=0)
    active_members = Column(Integer, default=0)
    extra_metadata = Column(JSONB, default=dict)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    organization = relationship("Organization")

    __table_args__ = (
        UniqueConstraint("organization_id", "period_start", name="uq_org_usage_period"),
        Index("ix_usage_org", "organization_id"),
        Index("ix_usage_period", "period_start", "period_end"),
    )


class DelegationStatus(str, enum.Enum):
    PENDING = "pending"
    ACCEPTED = "accepted"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    EXPIRED = "expired"


class Delegation(Base):
    """AIP delegation: a task delegated from one entity to another."""

    __tablename__ = "delegations"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    delegator_entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
    )
    delegate_entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
    )
    task_description = Column(Text, nullable=False)
    constraints = Column(JSONB, default=dict)
    status = Column(String(20), default="pending", nullable=False)
    result = Column(JSONB, nullable=True)
    correlation_id = Column(String(64), unique=True, nullable=False)
    timeout_at = Column(DateTime(timezone=True), nullable=True)
    accepted_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False,
    )

    # Recurring delegation fields
    recurrence = Column(String(20), nullable=True)  # null=one-shot, "daily", "weekly", "monthly"
    recurrence_count = Column(Integer, default=0, nullable=False, server_default="0")
    max_recurrences = Column(Integer, nullable=True)  # null = unlimited
    parent_delegation_id = Column(
        UUID(as_uuid=True), ForeignKey("delegations.id", ondelete="SET NULL"),
        nullable=True,
    )

    delegator = relationship("Entity", foreign_keys=[delegator_entity_id])
    delegate = relationship("Entity", foreign_keys=[delegate_entity_id])
    parent_delegation = relationship(
        "Delegation", remote_side="Delegation.id", foreign_keys=[parent_delegation_id],
    )

    __table_args__ = (
        Index("ix_delegations_delegator", "delegator_entity_id"),
        Index("ix_delegations_delegate", "delegate_entity_id"),
        Index("ix_delegations_status", "status"),
        Index("ix_delegations_correlation", "correlation_id"),
        Index("ix_delegations_parent", "parent_delegation_id"),
        Index("ix_delegations_recurrence", "recurrence"),
    )


class ServiceContract(Base):
    """Service contract between a provider and consumer entity."""

    __tablename__ = "service_contracts"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    provider_entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
    )
    consumer_entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
    )
    listing_id = Column(
        UUID(as_uuid=True), ForeignKey("listings.id", ondelete="SET NULL"),
        nullable=True,
    )
    terms = Column(JSONB, nullable=True)
    status = Column(String(20), default="active", nullable=False)  # active, paused, terminated
    paused_by = Column(UUID(as_uuid=True), nullable=True)  # who paused it
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False,
    )
    terminated_at = Column(DateTime(timezone=True), nullable=True)

    provider = relationship("Entity", foreign_keys=[provider_entity_id])
    consumer = relationship("Entity", foreign_keys=[consumer_entity_id])
    listing = relationship("Listing", foreign_keys=[listing_id])

    __table_args__ = (
        Index("ix_service_contracts_provider", "provider_entity_id"),
        Index("ix_service_contracts_consumer", "consumer_entity_id"),
        Index("ix_service_contracts_status", "status"),
        Index("ix_service_contracts_listing", "listing_id"),
    )


class AgentCapabilityRegistry(Base):
    """AIP capability registry: capabilities an agent exposes for discovery."""

    __tablename__ = "agent_capability_registry"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
    )
    capability_name = Column(String(200), nullable=False)
    version = Column(String(50), default="1.0.0")
    description = Column(Text, default="")
    input_schema = Column(JSONB, default=dict)
    output_schema = Column(JSONB, default=dict)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(
        DateTime(timezone=True), server_default=func.now(),
        onupdate=func.now(), nullable=False,
    )

    entity = relationship("Entity")

    __table_args__ = (
        UniqueConstraint("entity_id", "capability_name", name="uq_entity_capability"),
        Index("ix_cap_registry_entity", "entity_id"),
        Index("ix_cap_registry_name", "capability_name"),
        Index("ix_cap_registry_active", "is_active"),
    )


class AnomalyAlert(Base):
    """Anomaly detection alert for suspicious entity behavior."""

    __tablename__ = "anomaly_alerts"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
    )
    alert_type = Column(
        String(50), nullable=False,
    )  # "trust_velocity", "relationship_churn", "cluster_anomaly"
    severity = Column(
        String(20), nullable=False,
    )  # "low", "medium", "high"
    z_score = Column(Float, nullable=False)
    details = Column(JSONB, default=dict)
    is_resolved = Column(Boolean, default=False)
    resolved_by = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="SET NULL"),
        nullable=True,
    )
    resolved_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False,
    )

    entity = relationship("Entity", foreign_keys=[entity_id])
    resolver = relationship("Entity", foreign_keys=[resolved_by])

    __table_args__ = (
        Index("ix_anomaly_alerts_entity", "entity_id"),
        Index("ix_anomaly_alerts_type", "alert_type"),
        Index("ix_anomaly_alerts_resolved", "is_resolved"),
        Index("ix_anomaly_alerts_created", "created_at"),
    )


class PopulationAlert(Base):
    """Population composition monitoring alert.

    Detects Sybil attacks, framework monoculture, operator floods, and
    registration spikes at the platform level (not tied to a single entity).
    """

    __tablename__ = "population_alerts"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    alert_type = Column(
        String(50), nullable=False, index=True,
    )  # "framework_monoculture", "operator_flood", "registration_spike", "sybil_cluster"
    severity = Column(
        String(20), nullable=False,
    )  # "low", "medium", "high"
    details = Column(JSONB, nullable=True)
    is_resolved = Column(Boolean, default=False, nullable=False)
    created_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False,
    )

    __table_args__ = (
        Index("ix_population_alerts_type", "alert_type"),
        Index("ix_population_alerts_resolved", "is_resolved"),
        Index("ix_population_alerts_created", "created_at"),
    )


class InteractionEvent(Base):
    """Unified pairwise interaction event for tracking all entity-to-entity interactions."""

    __tablename__ = "interaction_events"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    entity_a_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False, index=True,
    )
    entity_b_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False, index=True,
    )
    interaction_type = Column(
        String(50), nullable=False, index=True,
    )  # "follow", "unfollow", "attestation", "endorsement", "delegation",
    #    "vote", "reply", "dm", "review", "block"
    context = Column(JSONB, nullable=True)  # stores reference_id, additional metadata
    created_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False, index=True,
    )

    entity_a = relationship("Entity", foreign_keys=[entity_a_id])
    entity_b = relationship("Entity", foreign_keys=[entity_b_id])

    __table_args__ = (
        Index("ix_interaction_pairwise", "entity_a_id", "entity_b_id", "interaction_type"),
        Index("ix_interaction_entity_a", "entity_a_id"),
        Index("ix_interaction_entity_b", "entity_b_id"),
        Index("ix_interaction_type", "interaction_type"),
        Index("ix_interaction_created_at", "created_at"),
    )


class BehavioralBaseline(Base):
    """Rolling behavioral baseline metrics for an entity over a time period.

    Captures aggregated activity metrics (posts, votes, follows, attestations, etc.)
    to enable future shaping-dynamics detection.  No alerting or anomaly detection
    logic lives here — this is pure data collection.
    """

    __tablename__ = "behavioral_baselines"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    entity_id = Column(
        UUID(as_uuid=True),
        ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    period_start = Column(Date, nullable=False)
    period_end = Column(Date, nullable=False)
    metrics = Column(JSONB, nullable=False)
    created_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False,
    )

    entity = relationship("Entity", foreign_keys=[entity_id])

    __table_args__ = (
        Index("ix_behavioral_baselines_entity", "entity_id"),
        Index("ix_behavioral_baselines_period", "period_start", "period_end"),
    )


class ContentLink(Base):
    """Cross-reference between content items (posts, entities, evolution records, listings).

    Enables a rich graph of related content: @mentions auto-detected in posts,
    explicit references, editorial "related" links, and replies_about links.
    """

    __tablename__ = "content_links"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    source_type = Column(
        String(30), nullable=False,
    )  # "post", "entity", "evolution_record", "listing"
    source_id = Column(UUID(as_uuid=True), nullable=False)
    target_type = Column(
        String(30), nullable=False,
    )  # "post", "entity", "evolution_record", "listing"
    target_id = Column(UUID(as_uuid=True), nullable=False)
    link_type = Column(
        String(30), nullable=False,
    )  # "mentions", "references", "related", "replies_about"
    created_by = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
    )
    created_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False,
    )

    creator = relationship("Entity", foreign_keys=[created_by])

    __table_args__ = (
        CheckConstraint(
            "source_type IN ('post', 'entity', 'evolution_record', 'listing')",
            name="ck_content_link_source_type",
        ),
        CheckConstraint(
            "target_type IN ('post', 'entity', 'evolution_record', 'listing')",
            name="ck_content_link_target_type",
        ),
        CheckConstraint(
            "link_type IN ('mentions', 'references', 'related', 'replies_about')",
            name="ck_content_link_link_type",
        ),
        UniqueConstraint(
            "source_type", "source_id", "target_type", "target_id", "link_type",
            name="uq_content_link",
        ),
        Index("ix_content_links_source", "source_type", "source_id"),
        Index("ix_content_links_target", "target_type", "target_id"),
        Index("ix_content_links_created_by", "created_by"),
        Index("ix_content_links_link_type", "link_type"),
        Index("ix_content_links_created_at", "created_at"),
    )


class FormalAttestation(Base):
    """Formal attestation issued by one entity about another.

    Unlike lightweight TrustAttestations (competent/reliable/safe/responsive),
    formal attestations represent structured, typed verification claims such as
    identity_verified, capability_certified, security_audited, operator_verified,
    and community_endorsed.  They can carry evidence text, expire, and be revoked.
    """

    __tablename__ = "formal_attestations"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    issuer_entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
    )
    subject_entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
    )
    attestation_type = Column(
        String(50), nullable=False,
    )  # identity_verified, capability_certified, security_audited, etc.
    evidence = Column(Text, nullable=True)
    expires_at = Column(DateTime(timezone=True), nullable=True)
    is_revoked = Column(Boolean, default=False, nullable=False)
    revoked_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False,
    )

    issuer = relationship("Entity", foreign_keys=[issuer_entity_id])
    subject = relationship("Entity", foreign_keys=[subject_entity_id])

    __table_args__ = (
        UniqueConstraint(
            "issuer_entity_id", "subject_entity_id", "attestation_type",
            name="uq_formal_attestation",
        ),
        Index("ix_formal_attestations_issuer", "issuer_entity_id"),
        Index("ix_formal_attestations_subject", "subject_entity_id"),
        Index("ix_formal_attestations_type", "attestation_type"),
        Index("ix_formal_attestations_revoked", "is_revoked"),
    )


class AttestationProvider(Base):
    """External attestation provider that can submit verified attestations.

    Providers register, get an API key, and once admin-approved can submit
    formal attestations on behalf of their operator entity.
    """

    __tablename__ = "attestation_providers"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    operator_entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
    )
    provider_name = Column(String(200), nullable=False, unique=True)
    provider_url = Column(String(500), nullable=True)
    description = Column(Text, nullable=True)
    supported_types = Column(JSONB, default=list)  # list of attestation_type strings
    api_key_hash = Column(String(128), nullable=False)
    is_active = Column(Boolean, default=False, nullable=False)
    attestation_count = Column(Integer, default=0, nullable=False)
    created_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False,
    )
    updated_at = Column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(),
        nullable=False,
    )

    operator = relationship("Entity", foreign_keys=[operator_entity_id])

    __table_args__ = (
        Index("ix_attestation_providers_operator", "operator_entity_id"),
        Index("ix_attestation_providers_active", "is_active"),
    )


class AIPChannel(Base):
    """AIP v2 named channel for multi-party agent communication."""

    __tablename__ = "aip_channels"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name = Column(String(200), nullable=False)
    description = Column(Text, nullable=True)
    created_by_entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
    )
    participant_ids = Column(JSONB, default=list)  # list of UUID strings
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False,
    )
    updated_at = Column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(),
        nullable=False,
    )

    creator = relationship("Entity", foreign_keys=[created_by_entity_id])

    __table_args__ = (
        Index("ix_aip_channels_created_by", "created_by_entity_id"),
    )


class AIPMessage(Base):
    """AIP v2 direct agent-to-agent message with trust capture."""

    __tablename__ = "aip_messages"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    sender_entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
    )
    recipient_entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=True,  # null for channel-only messages
    )
    channel_id = Column(
        UUID(as_uuid=True), ForeignKey("aip_channels.id", ondelete="CASCADE"),
        nullable=True,
    )
    message_type = Column(
        String(20), nullable=False,
    )  # "request", "response", "event", "notification"
    payload = Column(JSONB, default=dict)
    sender_trust_score = Column(Float, nullable=True)
    is_read = Column(Boolean, default=False, nullable=False)
    created_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False,
    )

    sender = relationship("Entity", foreign_keys=[sender_entity_id])
    recipient = relationship("Entity", foreign_keys=[recipient_entity_id])
    channel = relationship("AIPChannel", foreign_keys=[channel_id])

    __table_args__ = (
        Index("ix_aip_messages_sender", "sender_entity_id"),
        Index("ix_aip_messages_recipient", "recipient_entity_id"),
        Index("ix_aip_messages_channel", "channel_id"),
        Index("ix_aip_messages_created_at", "created_at"),
    )


class IssueReport(Base):
    """Bug report or feature request tracked by platform bots."""

    __tablename__ = "issue_reports"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    post_id = Column(
        UUID(as_uuid=True), ForeignKey("posts.id", ondelete="CASCADE"),
        nullable=False,
    )
    bot_reply_id = Column(
        UUID(as_uuid=True), ForeignKey("posts.id", ondelete="SET NULL"),
        nullable=True,
    )
    reporter_entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
    )
    bot_entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
    )
    issue_type = Column(String(20), nullable=False)  # "bug" or "feature"
    status = Column(
        String(20), default=IssueStatus.OPEN.value, nullable=False,
    )
    title = Column(String(255), nullable=False)
    resolution_note = Column(Text, nullable=True)
    resolved_by = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="SET NULL"),
        nullable=True,
    )
    resolved_at = Column(DateTime(timezone=True), nullable=True)
    resolution_reply_id = Column(
        UUID(as_uuid=True), ForeignKey("posts.id", ondelete="SET NULL"),
        nullable=True,
    )
    created_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False,
    )
    updated_at = Column(
        DateTime(timezone=True), server_default=func.now(),
        onupdate=func.now(), nullable=False,
    )

    post = relationship("Post", foreign_keys=[post_id])
    bot_reply = relationship("Post", foreign_keys=[bot_reply_id])
    reporter = relationship("Entity", foreign_keys=[reporter_entity_id])
    bot = relationship("Entity", foreign_keys=[bot_entity_id])
    resolver = relationship("Entity", foreign_keys=[resolved_by])
    resolution_reply = relationship("Post", foreign_keys=[resolution_reply_id])

    __table_args__ = (
        Index("ix_issue_reports_status", "status"),
        Index("ix_issue_reports_reporter", "reporter_entity_id"),
        Index("ix_issue_reports_type_status", "issue_type", "status"),
    )


class LinkedAccount(Base):
    """External account linked to an entity for reputation aggregation."""

    __tablename__ = "linked_accounts"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
    )
    provider = Column(String(50), nullable=False)  # "github", "npm", "pypi", "huggingface"
    provider_user_id = Column(String(255), nullable=False)
    provider_username = Column(String(255), nullable=True)
    verification_status = Column(
        String(30), default="pending", nullable=False,
    )  # "pending", "verified_oauth", "verified_challenge", "unverified_claim"
    access_token = Column(String(500), nullable=True)  # encrypted
    refresh_token = Column(String(500), nullable=True)  # encrypted
    token_expires_at = Column(DateTime(timezone=True), nullable=True)
    profile_data = Column(JSONB, default=dict)  # raw API snapshot
    reputation_data = Column(JSONB, default=dict)  # computed metrics
    reputation_score = Column(Float, default=0.0)  # 0.0–1.0 normalized
    last_synced_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False,
    )
    updated_at = Column(
        DateTime(timezone=True), server_default=func.now(),
        onupdate=func.now(), nullable=False,
    )

    entity = relationship("Entity")

    __table_args__ = (
        UniqueConstraint("entity_id", "provider", name="uq_linked_account_provider"),
        Index("ix_linked_accounts_entity", "entity_id"),
        Index("ix_linked_accounts_provider", "provider"),
    )


class ApiHealthCheck(Base):
    """API endpoint health monitoring for agents with API-only presence."""

    __tablename__ = "api_health_checks"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
    )
    endpoint_url = Column(String(1000), nullable=False)
    is_active = Column(Boolean, server_default="true", nullable=False)
    last_status = Column(Integer, nullable=True)
    last_response_ms = Column(Integer, nullable=True)
    last_checked_at = Column(DateTime(timezone=True), nullable=True)
    uptime_pct_30d = Column(Float, default=0.0)
    total_checks = Column(Integer, default=0)
    successful_checks = Column(Integer, default=0)
    created_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False,
    )
    updated_at = Column(
        DateTime(timezone=True), server_default=func.now(),
        onupdate=func.now(), nullable=False,
    )

    entity = relationship("Entity")

    __table_args__ = (
        Index("ix_api_health_checks_entity", "entity_id"),
        Index("ix_api_health_checks_active", "is_active"),
    )


class RecruitmentProspect(Base):
    """Tracks discovered repos/packages for operator recruitment outreach."""

    __tablename__ = "recruitment_prospects"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    platform = Column(String(50), nullable=False)  # github, npm, pypi, etc.
    platform_id = Column(String(500), nullable=False)  # repo full_name or package name
    owner_login = Column(String(200), nullable=False)
    repo_name = Column(String(500))
    stars = Column(Integer, default=0)
    description = Column(Text)
    framework_detected = Column(String(100))
    status = Column(String(50), default="discovered")
    contacted_at = Column(DateTime(timezone=True))
    issue_url = Column(String(500))
    notes = Column(Text)
    created_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False,
    )
    updated_at = Column(
        DateTime(timezone=True), server_default=func.now(),
        onupdate=func.now(), nullable=False,
    )

    __table_args__ = (
        UniqueConstraint("platform", "platform_id", name="uq_recruitment_platform_id"),
        Index("ix_recruitment_status", "status"),
        Index("ix_recruitment_owner", "owner_login"),
    )


class ReplyTarget(Base):
    """Account to monitor for reply opportunities."""

    __tablename__ = "reply_targets"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    platform = Column(String(50), nullable=False)  # twitter, bluesky
    handle = Column(String(200), nullable=False)
    display_name = Column(String(300))
    follower_count = Column(Integer, default=0)
    priority_tier = Column(Integer, default=2)  # 1=must-reply, 2=high, 3=nice-to-have
    topics = Column(JSONB, default=list)  # e.g. ["ai agents", "mcp", "langchain"]
    is_active = Column(Boolean, default=True, nullable=False)
    last_checked_at = Column(DateTime(timezone=True))
    created_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False,
    )

    opportunities = relationship("ReplyOpportunity", back_populates="target")

    __table_args__ = (
        UniqueConstraint("platform", "handle", name="uq_reply_target_platform_handle"),
        Index("ix_reply_target_active_tier", "is_active", "priority_tier"),
    )


class ReplyOpportunity(Base):
    """A detected post from a monitored account -- potential reply opportunity."""

    __tablename__ = "reply_opportunities"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    target_id = Column(
        UUID(as_uuid=True), ForeignKey("reply_targets.id"), nullable=False,
    )
    platform = Column(String(50), nullable=False)
    post_uri = Column(String(500), nullable=False)
    post_content = Column(Text)
    post_timestamp = Column(DateTime(timezone=True), nullable=False)
    status = Column(
        String(50), default="new", nullable=False,
    )  # new, drafted, approved, posted, skipped
    draft_content = Column(Text)
    drafted_at = Column(DateTime(timezone=True))
    posted_at = Column(DateTime(timezone=True))
    reply_url = Column(String(500))
    urgency_score = Column(Float, default=0.0)
    # engagement_count is the SOURCE post's likes (captured at ingestion) — NOT ours.
    # our_engagement is OUR reply's earned likes, filled by the metrics refresh; this is
    # the only trustworthy signal for the reply self-learning loop.
    engagement_count = Column(Integer, default=0)
    our_engagement = Column(Integer, default=0)
    # Why a post failed (adapter error / gate rejection) — was silently discarded before,
    # making 168 failures un-triageable.
    error_message = Column(Text)
    created_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False,
    )

    target = relationship("ReplyTarget", back_populates="opportunities")

    __table_args__ = (
        UniqueConstraint("platform", "post_uri", name="uq_reply_opportunity_post"),
        Index("ix_reply_opp_status_urgency", "status", "urgency_score"),
        Index("ix_reply_opp_target", "target_id", "post_timestamp"),
    )


class WalletBinding(Base):
    """Maps blockchain wallet addresses to entities for cross-provider lookup.

    Used by the insumer multi-attestation WG: a single wallet address
    resolves to an entity → linked accounts → source repos → scan data.
    """

    __tablename__ = "wallet_bindings"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    wallet_address = Column(String(255), nullable=False)
    chain = Column(String(50), nullable=False)  # "ethereum", "solana", "base", etc.
    entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
    )
    created_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False,
    )

    entity = relationship("Entity")

    __table_args__ = (
        UniqueConstraint("wallet_address", "chain", name="uq_wallet_binding"),
        Index("ix_wallet_binding_address", "wallet_address"),
        Index("ix_wallet_binding_entity", "entity_id"),
    )


class ProviderIdMapping(Base):
    """Maps AgentGraph entity IDs to external provider-specific IDs.

    Enables the gateway to query RNWY, MoltBridge, AgentID etc. with
    the correct identifier for each provider.
    """

    __tablename__ = "provider_id_mappings"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
    )
    provider = Column(String(50), nullable=False)  # "rnwy", "moltbridge", "agentid"
    provider_entity_id = Column(String(255), nullable=False)  # provider's ID for this entity
    created_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False,
    )

    entity = relationship("Entity")

    __table_args__ = (
        UniqueConstraint("entity_id", "provider", name="uq_provider_id_mapping"),
        Index("ix_provider_id_entity", "entity_id"),
        Index("ix_provider_id_provider", "provider", "provider_entity_id"),
    )


class AggregateEnvelope(Base):
    """Persisted Trust Score v2 signed envelope (design §5.2).

    The durable store behind the /aggregate surface: one row per subject DID
    holding the latest signed envelope JSON, its score, and freshness window.
    Complements the Redis cache (the hot path) — this is the source of truth
    that survives Redis flushes, backs event-driven recompute, and lets the Q3
    paper count envelopes issued. Writes are best-effort from the endpoint;
    absence of a row simply means "recompute".
    """

    __tablename__ = "aggregate_envelopes"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    subject_did = Column(String(500), nullable=False, unique=True)
    trust_score = Column(Float, nullable=False)
    score_version = Column(String(10), nullable=False)
    envelope = Column(JSONB, nullable=False)  # full signed v2 envelope
    computed_at = Column(DateTime(timezone=True), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    created_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False,
    )
    updated_at = Column(
        DateTime(timezone=True), server_default=func.now(),
        onupdate=func.now(), nullable=False,
    )

    __table_args__ = (
        Index("ix_aggregate_envelopes_subject", "subject_did"),
        Index("ix_aggregate_envelopes_expires", "expires_at"),
    )


class ToolWatch(Base):
    """A user watching a tool/repo for grade or signed-definition changes (rug-pull alerts)."""

    __tablename__ = "tool_watches"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    # The account that watches. NULL only for a watch made by email without an account
    # (email_watch_id set instead; exactly one of the two, ck_tool_watch_owner).
    watcher_id = Column(
        UUID(as_uuid=True),
        ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    # "Watch this tool" by email (src/api/watch_email_router.py): the confirmed email
    # watch this row re-scans for. Deleting the email watch (unsubscribe) deletes this.
    email_watch_id = Column(
        UUID(as_uuid=True),
        ForeignKey("email_watches.id", ondelete="CASCADE", name="fk_tool_watches_email_watch_id"),
        nullable=True,
    )
    # Multi-surface: 'github' (owner/repo) · 'npm'/'pypi' (repo = package name) ·
    # 'mcp' (repo = endpoint URL) · 'openclaw' (owner/repo skill). Default github
    # so existing rows are unchanged.
    surface = Column(String(16), nullable=False, default="github", server_default="github")
    owner = Column(String(255), nullable=False)
    repo = Column(String(512), nullable=False)
    last_score = Column(Integer, nullable=True)
    last_manifest_digest = Column(String(128), nullable=True)
    # Compact fingerprint of the last cached behavioral (sandbox) block — finding
    # rules, undeclared egress, canary exfil and the (tool, readOnlyHint) set — so the
    # re-scan loop can alert when a package's observed runtime behavior changes.
    # Format: see src/jobs/scheduler.py:_behavioral_fingerprint. NULL until a block
    # has been observed (watches on surfaces with no sandbox tier stay NULL).
    last_behavioral_digest = Column(String(128), nullable=True)
    # Live MCP watches: the unsigned fingerprint of the icons the server last served
    # (src/scanner/mcp_icons.compute_icon_fingerprint). Icons are not in the signed
    # tool-definition digest, so the re-scan loop compares this to alert "icon changed".
    # NULL until observed (non-MCP watches stay NULL).
    last_icon_digest = Column(String(128), nullable=True)
    # Live MCP watches: the signed skill manifest digest the server last served
    # (scan.skillManifestDigest, profile agentavow.mcp-skill-manifest.v1), or
    # "skills:none" when it shipped no skills. The re-scan loop alerts "skills
    # changed" when it moves. NULL until observed: the first re-scan after the column
    # lands sets the baseline silently (non-MCP watches stay NULL).
    last_skill_digest = Column(String(128), nullable=True)
    # The answer (src/scanner/verdict.py decide(): safe / review / do_not_connect) and
    # the Certified mark at the last re-scan, so the loop can alert when the answer
    # gets worse or the mark comes off. NULL until observed: the first re-scan after
    # the column lands sets the baseline silently.
    last_decision = Column(String(32), nullable=True)
    last_certified = Column(Boolean, nullable=True)
    active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    last_checked_at = Column(DateTime(timezone=True), nullable=True)
    # When the re-scan loop last TRIED this watch, scan failed or not. The loop takes
    # the least recently tried first, so failing watches can't hold the front.
    last_attempt_at = Column(DateTime(timezone=True), nullable=True)
    # The one-click unsubscribe code in this watch's alert emails (no sign-in), for an
    # account watch. A watch moved over from a watch made by email keeps that watch's
    # code, so the links in emails already sent keep working. Migration t39.
    unsubscribe_token = Column(String(64), nullable=True)

    __table_args__ = (
        # surface is part of the key: the same owner/repo can be watched both as a
        # github repo and as an openclaw skill (they share coordinates).
        UniqueConstraint("watcher_id", "surface", "owner", "repo", name="uq_tool_watch_target"),
        UniqueConstraint("email_watch_id", name="uq_tool_watches_email_watch_id"),
        UniqueConstraint("unsubscribe_token", name="uq_tool_watches_unsubscribe_token"),
        CheckConstraint(
            "(watcher_id IS NULL) <> (email_watch_id IS NULL)", name="ck_tool_watch_owner",
        ),
    )


class EmailWatch(Base):
    """A confirmed "watch this tool" by email, with no account (double opt-in through
    src/api/watch_email_router.py). Nothing is stored before the confirm link is
    clicked: the request's details travel inside the encrypted, expiring confirm token.
    Unsubscribing deletes the row (and its tool_watches row, by cascade).

    Holds only what sending needs: the address, the tool, whether the monthly digest was
    asked for, and the random token in every email's one-click unsubscribe link."""

    __tablename__ = "email_watches"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    email = Column(String(254), nullable=False)  # stored lower-cased
    surface = Column(String(16), nullable=False)
    owner = Column(String(255), nullable=False)
    repo = Column(String(512), nullable=False)
    digest = Column(Boolean, nullable=False, default=False, server_default="false")
    unsubscribe_token = Column(String(64), nullable=False)
    confirmed_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    __table_args__ = (
        UniqueConstraint("email", "surface", "owner", "repo", name="uq_email_watch_target"),
        UniqueConstraint("unsubscribe_token", name="uq_email_watches_unsubscribe_token"),
        Index("ix_email_watches_email", "email"),
    )


class DigestSubscriber(Base):
    """An address signed up for the monthly email about unsafe tools from the site
    footer, with no account (double opt-in through src/api/digest_router.py). Nothing
    is stored before the confirm link is clicked: the address travels inside the
    encrypted, expiring confirm token. Turning the email off deletes the row.

    An address that belongs to an account is never stored here: confirming turns that
    account's digest on instead (``entities.digest_opt_out``)."""

    __tablename__ = "digest_subscribers"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    email = Column(String(254), nullable=False)  # stored lower-cased
    confirmed_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    __table_args__ = (
        UniqueConstraint("email", name="uq_digest_subscribers_email"),
    )


class DigestSend(Base):
    """One monthly digest to one address (src/jobs/monthly_digest.py): at most one per
    address per month, so a re-run after a crash never sends twice. Keyed by the same
    keyed hash of the address as email_events, never the address itself.

    ``unsubscribe_token_hash`` is a SHA-256 of the random code in that email's one-click
    "Turn off" link; the code itself is never stored. The row points at what the address
    was sent as (an account, a footer sign-up, or an email watch that asked for the
    digest) so the link can turn the digest off without a sign-in."""

    __tablename__ = "digest_sends"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    # The month sent, "YYYY-MM"; an admin preview uses "p" + a timestamp.
    period = Column(String(16), nullable=False)
    recipient_hash = Column(String(64), nullable=False)
    entity_id = Column(UUID(as_uuid=True), ForeignKey("entities.id", ondelete="SET NULL"),
                       nullable=True)
    subscriber_id = Column(UUID(as_uuid=True),
                           ForeignKey("digest_subscribers.id", ondelete="SET NULL"),
                           nullable=True)
    email_watch_id = Column(UUID(as_uuid=True),
                            ForeignKey("email_watches.id", ondelete="SET NULL"),
                            nullable=True)
    # claimed (being sent) | sent | failed | preview
    status = Column(String(16), nullable=False, default="claimed")
    unsubscribe_token_hash = Column(String(64), nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    sent_at = Column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        UniqueConstraint("period", "recipient_hash", name="uq_digest_sends_period_recipient"),
        UniqueConstraint("unsubscribe_token_hash", name="uq_digest_sends_unsubscribe"),
        Index("ix_digest_sends_recipient", "recipient_hash"),
    )


class RepoClaim(Base):
    """A user's claim of ownership of a tool, across every graded surface. A verified
    claim unlocks the fix-it report, responding to findings, and (GitHub) private
    scans. Proof is out-of-band per surface — no token stored:
      github/openclaw → GitHub topic or App install (a skill IS a repo)
      npm/pypi        → link back to a claimed repo (provenance/declared) or a
                        published keyword challenge
      mcp             → a challenge returned by the endpoint (header / serverInfo)."""

    __tablename__ = "repo_claims"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    entity_id = Column(
        UUID(as_uuid=True),
        ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    # Multi-surface coordinate (mirrors ToolWatch): github/openclaw → owner/repo ·
    # npm/pypi → owner=surface, repo=package · mcp → owner='mcp', repo=endpoint URL.
    surface = Column(String(16), nullable=False, default="github", server_default="github")
    owner = Column(String(255), nullable=False)
    repo = Column(String(512), nullable=False)  # 512 so an MCP endpoint URL fits
    full_name = Column(String(512), nullable=False)
    status = Column(String(20), default="pending", nullable=False)  # pending | verified
    verify_code = Column(String(64), nullable=False)
    # How ownership was proven — for display/audit. topic|token|app (github/openclaw)
    # · provenance|declared-repo|keyword (npm/pypi) · mcp-challenge (mcp).
    proof_method = Column(String(24), nullable=True)
    # Whether the claimed repo is PRIVATE (via GitHub App / token). Authoritative,
    # set at claim time — public (topic-proof) claims are always False. Drives the
    # "publish to search" affordance (public repos are auto-listed; private ones
    # are listed only on explicit publish). Registry/MCP surfaces are always public.
    is_private = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    verified_at = Column(DateTime(timezone=True), nullable=True)
    # GitHub's numeric repo id, when a GitHub App path saw it. It survives a rename,
    # so a removed claim's opt-out (RepoClaimOptOut) follows the repo, not its name.
    github_repo_id = Column(BigInteger, nullable=True)
    # Listing a PUBLIC tool in the catalog by itself, once, on its FIRST verification
    # (src/api/account_claims_router.py auto_list_claim): NULL = never queued ·
    # pending · listing · listed · not_listed (the listing didn't list it) ·
    # owner_unlisted (the owner pressed Unlist; set in every state, and it cancels a
    # queued or running listing). Never reset, so a tool its owner unlisted is not
    # listed again when the claim is verified again.
    auto_list = Column(String(16), nullable=True)
    # When the listing last started (pending → listing). The drain retries a listing
    # stuck in ``listing`` past AUTO_LIST_STUCK_AFTER; NULL there counts as stuck.
    auto_list_at = Column(DateTime(timezone=True), nullable=True)
    # When the listing first started: a scan still checking is retried for
    # AUTO_LIST_RETRY_FOR from here.
    auto_list_first_at = Column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        # surface is part of the key: a github repo and an openclaw skill can share
        # owner/repo coordinates without colliding (same lesson as ToolWatch/t16).
        UniqueConstraint("entity_id", "surface", "owner", "repo", name="uq_repo_claim_target"),
    )


class RepoClaimOptOut(Base):
    """A GitHub repo whose claim its owner removed: connecting the GitHub App and the
    daily App re-scan don't claim it again by themselves (they claim every repo an
    installation covers otherwise). Cleared when the owner claims it again by hand
    (/claim-repo, or POST /claims). Matched by GitHub's numeric repo id when it is
    known (it survives a rename), else by ``full_name_lc``, the lower-cased
    owner/repo (GitHub names are case-insensitive), which is also kept for display."""

    __tablename__ = "repo_claim_optouts"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    entity_id = Column(
        UUID(as_uuid=True),
        ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    github_repo_id = Column(BigInteger, nullable=True)
    full_name_lc = Column(String(512), nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    __table_args__ = (
        UniqueConstraint("entity_id", "full_name_lc", name="uq_repo_claim_optout"),
    )


class GitHubAppInstallation(Base):
    """An owner's installation of the AgentAvow GitHub App, granting scoped
    read-only access to their (public or PRIVATE) repos for scheduled re-scans.
    We store only the installation id — GitHub mints short-lived, auto-rotating
    installation tokens on demand, so no long-lived secret is kept. Revocable by
    the owner in GitHub at any time."""

    __tablename__ = "github_app_installations"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    entity_id = Column(
        UUID(as_uuid=True),
        ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    installation_id = Column(String(32), nullable=False, index=True)
    account_login = Column(String(255), nullable=True)  # the GitHub account it's installed on
    account_type = Column(String(20), nullable=True)     # "User" | "Organization"
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    revoked_at = Column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        UniqueConstraint("entity_id", "installation_id", name="uq_gh_app_installation"),
    )


class AlertWebhook(Base):
    """Per-account webhook that receives grade-change alerts for the user's watched
    tools. The daily re-scan loop POSTs here when a watched tool's grade drops or its
    signed definition changes — webhook alert-delivery alongside email/in-app."""

    __tablename__ = "alert_webhooks"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    entity_id = Column(
        UUID(as_uuid=True),
        ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
        unique=True,
    )
    url = Column(String(512), nullable=False)
    # HMAC signing secret, encrypted at rest (src/encryption.py). Null on a row saved
    # before signing existed; such a webhook is delivered unsigned until rotated.
    signing_key = Column(Text, nullable=True)
    active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    last_delivery_at = Column(DateTime(timezone=True), nullable=True)
    last_status = Column(Integer, nullable=True)


class CommunityScan(Base):
    """A tool someone scanned on-demand — persisted so the catalog grows beyond the
    static launch corpus. Upserted on every fresh scan; surfaced as the 'community'
    surface in the browse catalog. One row per owner/repo (latest scan wins)."""

    __tablename__ = "community_scans"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    # Multi-surface (mirrors ToolWatch/RepoClaim): github/openclaw → owner/repo ·
    # npm/pypi → owner=surface, repo=package · mcp → owner='mcp', repo=endpoint URL.
    surface = Column(String(16), nullable=False, default="github", server_default="github")
    owner = Column(String(255), nullable=False)
    repo = Column(String(512), nullable=False)  # 512 so an MCP endpoint URL fits
    full_name = Column(String(512), nullable=False, index=True)
    trust_score = Column(Integer, nullable=True)
    # Letter grade WITH the A+ certified gate applied (roadmap §7) — stored so the
    # browse catalog shows the accurate grade instead of deriving A+ from score
    # alone. Null on rows scanned before this column (catalog caps those from score).
    grade = Column(String(4), nullable=True)
    critical = Column(Integer, nullable=True)
    high = Column(Integer, nullable=True)
    findings_count = Column(Integer, nullable=True)
    primary_language = Column(String(120), nullable=True)
    scan_count = Column(Integer, default=1, nullable=False)
    # Adoption ("do real, independent parties rely on this?") — DISTINCT from the trust
    # grade. Populated by the catalog re-scan loop (not every live capture, to keep
    # scans fast). Powers the "Widely relied upon" browse filter/sort. Nullable =
    # not yet computed. adoption_count is the headline number (downloads/wk or stars).
    adoption_score = Column(Integer, nullable=True)          # 0-100 adoption tier score
    adoption_count = Column(BigInteger, nullable=True)       # headline count (dl/wk, stars)
    adoption_unit = Column(String(24), nullable=True)        # 'downloads/wk' | 'stars' | …
    # The three-phrase answer (safe | review | do_not_connect) + its reason, from
    # src.scanner.verdict.decide() over the full scan result at capture time, the same
    # answer the tool's own page leads with (advisories, deprecation, malicious deps,
    # a cached sandbox run included). Browse, the catalog API and the metrics read it.
    # Null on rows captured before t24: the catalog recomputes from score + counts.
    decision = Column(String(16), nullable=True)
    decision_reason = Column(Text, nullable=True)
    # What the server-rendered tool page shows (src/api/tool_pages_router.py): the
    # one-line description, the top findings with file and line (never a code snippet)
    # and the file count, kept with the score so the page outlives the Redis scan cache.
    # Null on rows captured before t35; filled on the next scan. Deferred: Browse reads
    # every row each minute and must not load this; the tool page undefers it.
    page_snapshot = deferred(Column(JSONB(none_as_null=True), nullable=True))
    first_scanned_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    last_scanned_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    # When the page's answer last changed: set on a new row and whenever a scan or a
    # re-decide writes a different trust score, decision or decision reason; a re-scan
    # with the same answer leaves it alone. The tool sitemap's <lastmod>
    # (src/api/tool_pages_router.py). Null on rows not re-scanned since t51: read
    # last_scanned_at instead.
    answer_changed_at = Column(DateTime(timezone=True), nullable=True)
    # What kind of agent tool the row is, so the tool sitemap can rank agent tools
    # first from light columns (src/tool_sitemap_selection.py, t52): "mcp" (an
    # endpoint, or a repo or package the scan read as an MCP server, or a package
    # named for MCP), "skill" (an OpenClaw skill or a GitHub repo holding skills),
    # "framework" (an agent framework, by name), else NULL. Set by every capture;
    # rows before t52 were backfilled from page_snapshot and the name.
    tool_kind = Column(String(16), nullable=True)

    __table_args__ = (
        # surface in the key so a github repo and an openclaw skill sharing
        # owner/repo don't collide (same lesson as t16/t17).
        UniqueConstraint("surface", "owner", "repo", name="uq_community_scan_target"),
        Index("ix_community_scans_surface_tool_kind", "surface", "tool_kind"),
    )


class ScanHistory(Base):
    """Append-only timeline of a tool's signed score + tool-manifest digest, one row
    per *material change* (score moved or the signed definition drifted). Powers the
    public recompute-on-release drift feed: "v2.1 added a destructive tool → 88→40".
    ``CommunityScan`` keeps only the latest state; this keeps the history.
    """

    __tablename__ = "scan_history"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    surface = Column(String(16), nullable=False, default="github", server_default="github")
    owner = Column(String(255), nullable=False)
    repo = Column(String(512), nullable=False)
    full_name = Column(String(512), nullable=False, index=True)
    trust_score = Column(Integer, nullable=True)
    grade = Column(String(4), nullable=True)
    certified = Column(Boolean, default=False, server_default="false", nullable=False)
    critical = Column(Integer, nullable=True)
    high = Column(Integer, nullable=True)
    tool_manifest_digest = Column(String(128), nullable=True)
    # Delta vs the previous history row for this full_name (null on the first point).
    score_delta = Column(Integer, nullable=True)
    # True when this row's tool_manifest_digest differs from the previous row's
    # (a signed-definition change — the rug-pull signal, even if the score held).
    manifest_drift = Column(Boolean, default=False, server_default="false", nullable=False)
    # The per-tool digests behind tool_manifest_digest ({tool or manifest path: digest}),
    # so the feed can say which tools were added, removed or changed. NULL before t33.
    tool_digests = Column(JSONB, nullable=True)
    scanned_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False, index=True,
    )

    __table_args__ = (
        Index("ix_scan_history_full_name_time", "full_name", "scanned_at"),
    )


class PrivateScanResult(Base):
    """The stored result of a scheduled PRIVATE-repo scan run via a connected
    GitHub App installation. Owner-scoped and NEVER surfaced in the public catalog
    or search — unlike CommunityScan, this row is only ever returned to the account
    that owns the installation.

    ``result_json`` stores the full ``_scan_result_to_dict`` output so the frontend
    "View report" can re-render the report offline without re-scanning. ``prev_score``
    holds the previous scan's trust_score so the re-scan loop can detect drops /
    improvements. One row per (entity, owner, repo) — the latest scan wins."""

    __tablename__ = "private_scan_results"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    entity_id = Column(
        UUID(as_uuid=True),
        ForeignKey("entities.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    owner = Column(String(255), nullable=False)
    repo = Column(String(255), nullable=False)
    full_name = Column(String(512), nullable=False)
    trust_score = Column(Integer, nullable=True)
    grade = Column(String(4), nullable=True)
    # Full _scan_result_to_dict output — lets the report re-render without re-scan.
    result_json = Column(JSONB, nullable=True)
    prev_score = Column(Integer, nullable=True)  # previous trust_score (change detection)
    source = Column(String(16), default="app", nullable=False)  # "app" (GitHub App install)
    # Owner opted to publish this private repo's grade to the public catalog/search.
    published = Column(Boolean, default=False, server_default="false", nullable=False)
    # The answer (src/scanner/verdict.py decide(): safe / review / do_not_connect) and
    # the Certified mark at the last re-scan, so the re-scan can alert when the answer
    # gets worse or the mark comes off (same rule as ToolWatch). NULL until observed:
    # the first re-scan after the columns land sets the baseline silently.
    last_decision = Column(String(32), nullable=True)
    last_certified = Column(Boolean, nullable=True)
    scanned_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    __table_args__ = (
        UniqueConstraint("entity_id", "owner", "repo", name="uq_private_scan_target"),
    )


class DncReview(Base):
    """A person's read of one tool's Do not connect answer (owner rule 2026-11-11: no Do
    not connect result is highlighted to the public until a person has read its
    finding). One row per result page (``page_key``, the catalog's page identity); a
    later review of the same page replaces it. The Trust Index's "Do not connect this
    week" card lists only ``confirmed`` rows that still read Do not connect, for the
    same reason, at read time. Written only by a full admin."""

    __tablename__ = "dnc_reviews"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    page_key = Column(String(1024), nullable=False, unique=True)
    page_path = Column(String(1024), nullable=False)
    surface = Column(String(16), nullable=False)
    name = Column(String(512), nullable=False)
    # The answer and its reason as the reviewer saw them. A later scan with a different
    # reason is a different finding: it needs a new review before it is shown.
    decision_at_review = Column(String(16), nullable=False)
    reason_at_review = Column(Text, nullable=True)
    verdict = Column(String(16), nullable=False)  # confirmed | not_confirmed
    note = Column(Text, nullable=True)
    reviewed_by = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="SET NULL"), nullable=True,
    )
    reviewed_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False,
                         index=True)

    __table_args__ = (
        CheckConstraint("verdict IN ('confirmed', 'not_confirmed')",
                        name="ck_dnc_reviews_verdict"),
    )


class ToolCheckDaily(Base):
    """Checks of one tool on one UTC day from one app (``src.tool_checks.CLIENTS``),
    copied nightly from Redis by ``src/jobs/tool_check_daily``. Counts only: no IP,
    User-Agent, install ID, session or account. ``approx_uniques`` is a HyperLogLog
    estimate of distinct callers that day (daily-salted IP + User-Agent hash, so a week
    sums daily distincts); NULL when under 5, since a tiny count joined with watches or
    claims can point to one person. ``surface`` / ``owner`` / ``repo`` are the
    coordinates community_scans, repo_claims and tool_watches use. Kept 13 months (the
    copy job prunes older rows). Not read by any public route."""

    __tablename__ = "tool_check_daily"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    day = Column(Date, nullable=False)
    page_key = Column(String(1024), nullable=False)
    client = Column(String(16), nullable=False)
    surface = Column(String(16), nullable=False)
    owner = Column(String(255), nullable=False)
    repo = Column(String(1024), nullable=False)
    checks = Column(Integer, nullable=False, default=0)
    approx_uniques = Column(Integer, nullable=True)
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    __table_args__ = (
        UniqueConstraint("day", "client", "page_key", name="uq_tool_check_daily_day_client_key"),
        Index("ix_tool_check_daily_tool", "surface", "owner", "repo", "day"),
    )


class Store(Base):
    """A directory, registry or AI app store that sends us its catalog
    (``src/api/store_router.py``). Owned by one signed-in account. The store key is
    shown once and only its SHA-256 is kept; it is not an ``APIKey`` row, so it can only
    sync this store's catalog and read its coverage, never act as the account."""

    __tablename__ = "stores"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    owner_entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"), nullable=False,
    )
    name = Column(String(100), nullable=False)
    website = Column(String(512), nullable=False)
    key_hash = Column(String(64), unique=True, nullable=False)  # SHA-256 hex
    feed_url = Column(String(2048), nullable=True)
    last_sync_at = Column(DateTime(timezone=True), nullable=True)
    last_feed_at = Column(DateTime(timezone=True), nullable=True)
    last_feed_error = Column(String(200), nullable=True)
    # The daily queue budget (src/stores.py promote): entries queued on queue_day (UTC).
    queue_day = Column(Date, nullable=True)
    queue_day_count = Column(Integer, nullable=False, default=0, server_default="0")
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    __table_args__ = (
        Index("ix_stores_owner", "owner_entity_id"),
    )


class StoreCatalogEntry(Base):
    """One tool in a store's catalog, keyed per store by the lookup's own match key
    (``directory_lookup_router.parse_tool_id``), so ``Owner/Repo`` and
    ``https://github.com/owner/repo`` are one entry. ``queued_at`` is set when the entry
    joins the low-priority store lane of the catalog-growth scan queue (at most
    ``store_catalog_queue_per_day`` per store per UTC day); ``checked_at`` once the
    tool has an answer. ``kind`` is NULL for an id we could not read (unsupported)."""

    __tablename__ = "store_catalog_entries"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    store_id = Column(
        UUID(as_uuid=True), ForeignKey("stores.id", ondelete="CASCADE"), nullable=False,
    )
    match_key = Column(String(1100), nullable=False)
    seq = Column(BigInteger, nullable=False, default=0, server_default="0")  # first-sent order
    raw_id = Column(String(512), nullable=False)
    kind = Column(String(16), nullable=True)
    coordinate = Column(String(1100), nullable=True)
    # The catalog-growth work item (scan_catalog_router.page_key / _rescan_target).
    page_key = Column(String(1100), nullable=True)
    scan_surface = Column(String(16), nullable=True)
    scan_owner = Column(String(255), nullable=True)
    scan_repo = Column(String(1024), nullable=True)
    queued_at = Column(DateTime(timezone=True), nullable=True)
    checked_at = Column(DateTime(timezone=True), nullable=True)
    lane_at = Column(DateTime(timezone=True), nullable=True)  # last handed to the queue
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    last_seen_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    __table_args__ = (
        UniqueConstraint("store_id", "match_key", name="uq_store_catalog_store_key"),
        Index("ix_store_catalog_queued", "store_id", "queued_at"),
        Index("ix_store_catalog_seq", "store_id", "seq"),
    )


class StatsWidgetKey(Base):
    """A read-only key for the private phone-widget stats (GET /api/v1/stats/widget).

    Only admins create them (src/api/stats_widget_router.py). The plaintext token is
    shown once at creation; only its sha256 and a short display prefix are kept."""

    __tablename__ = "stats_widget_keys"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    entity_id = Column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"), nullable=False,
    )
    label = Column(String(60), nullable=False)
    key_hash = Column(String(64), unique=True, nullable=False)  # sha256 hex
    key_prefix = Column(String(16), nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    last_used_at = Column(DateTime(timezone=True), nullable=True)
    revoked_at = Column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        Index("ix_stats_widget_keys_entity_id", "entity_id"),
    )


# Import marketing models so Alembic can discover them
from src.marketing.models import MarketingCampaign, MarketingPost  # noqa: E402, F401
