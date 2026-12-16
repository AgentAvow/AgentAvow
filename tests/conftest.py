from __future__ import annotations

import os

from tests.service_guards import (
    MAX_WORKERS,
    TEST_REDIS_DB,
    flushable_redis_db,
    run_token,
    worker_database_url,
    worker_redis_url,
)

_DEFAULT_DB_URL = "postgresql+asyncpg://localhost:5432/agentgraph_test"


def _admin(url: str):
    """Open an asyncpg connection to the maintenance db of ``url``'s server."""
    import asyncpg
    from sqlalchemy.engine import make_url

    u = make_url(url)
    return asyncpg.connect(user=u.username, password=u.password,
                           host=u.host or "localhost", port=u.port or 5432,
                           database="postgres")


async def _recreate_worker_db(base_url: str, worker_url: str) -> None:
    """Copy the migrated base to the worker's database (dropping any leftover)."""
    import asyncio

    import asyncpg
    from sqlalchemy.engine import make_url

    base, worker = make_url(base_url).database, make_url(worker_url).database

    conn = await _admin(base_url)
    try:
        await conn.execute(f'DROP DATABASE IF EXISTS "{worker}" WITH (FORCE)')
        for attempt in range(20):
            try:
                await conn.execute(f'CREATE DATABASE "{worker}" TEMPLATE "{base}"')
                return
            except asyncpg.ObjectInUseError:  # another worker is copying it
                await asyncio.sleep(0.1 * (attempt + 1))
        raise RuntimeError(f"could not create {worker} from {base}")
    finally:
        await conn.close()


# Set before anything imports src.config. The session flushes this Redis db, so
# it must be the dedicated test db (see tests/service_guards.py). Under pytest -n,
# each worker gets its own database, copied from the base test database and
# dropped at the end, and its own Redis db. The copy's name carries the run's
# xdist testrunuid, so two parallel runs from one base keep to their own copies.
# The copy itself is made lazily by _clean_db_once, and only when the run selects
# integration tests, so `make test-unit` never connects to Postgres.
os.environ.setdefault("REDIS_URL", f"redis://localhost:6379/{TEST_REDIS_DB}")
_WORKER = os.environ.get("PYTEST_XDIST_WORKER")
_BASE_DB_URL = os.environ.get("DATABASE_URL", _DEFAULT_DB_URL)
if _WORKER:
    _RUN = run_token(os.environ.get("PYTEST_XDIST_TESTRUNUID") or os.urandom(4).hex())
    os.environ["DATABASE_URL"] = worker_database_url(_BASE_DB_URL, _WORKER, _RUN)
    os.environ["REDIS_URL"] = worker_redis_url(os.environ["REDIS_URL"], _WORKER)
flushable_redis_db(os.environ["REDIS_URL"], _WORKER)

import pytest  # noqa: E402
import pytest_asyncio  # noqa: E402
from pwdlib import PasswordHash  # noqa: E402
from pwdlib.hashers.bcrypt import BcryptHasher  # noqa: E402
from sqlalchemy import text  # noqa: E402
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine  # noqa: E402

from src.api import auth_service  # noqa: E402

# bcrypt cost 4 for the suite only: register and login dominate its runtime, and a
# hash of any cost still verifies. Production code keeps its fixed cost.
auth_service._pwd_hasher = PasswordHash((BcryptHasher(rounds=4),))

# Password sign-in is off in the product (settings.password_sign_in_enabled, migration
# t38), but many tests still make their accounts through /auth/register and /auth/login.
# Keep those routes on for the suite; tests/test_passwords_off.py checks the real default.
from src.config import settings as _settings  # noqa: E402

_settings.password_sign_in_enabled = True
# Email records (src/email_events.py) write through the app's global engine on every
# send_email; across the suite's many event loops that leaks connections. Off for the
# suite; tests/test_email_health.py turns it on over the test session.
_settings.email_events_enabled = False

DB_URL = os.environ.get("DATABASE_URL", _DEFAULT_DB_URL)
_worker_db_created = False


# --- unit vs integration (#412) ---------------------------------------------
# A test is `integration` when it needs Postgres or Redis. The marker is applied
# here, not in test files: a test is integration when its fixtures include one of
# _SERVICE_FIXTURES, or when its module or node id is listed in tests/integration_modules.txt
# (tests that reach the services another way, e.g. the app's own session). Run
# the rest with `make test-unit` (pytest -m "not integration"), no services needed.
_SERVICE_FIXTURES = frozenset({"db"})
_INTEGRATION_MODULES_FILE = os.path.join(os.path.dirname(__file__), "integration_modules.txt")


def _integration_modules() -> frozenset[str]:
    with open(_INTEGRATION_MODULES_FILE) as fh:
        lines = (line.split("#", 1)[0].strip() for line in fh)
        return frozenset(line for line in lines if line)


def _is_integration(item, modules: frozenset[str]) -> bool:
    if item.get_closest_marker("integration"):
        return True
    if _SERVICE_FIXTURES.intersection(getattr(item, "fixturenames", ())):
        return True
    rel = os.path.relpath(str(item.path), os.path.dirname(os.path.dirname(__file__)))
    return rel.replace(os.sep, "/") in modules or item.nodeid in modules


# tryfirst: the marker must be on the items before `-m` deselects them.
@pytest.hookimpl(tryfirst=True)
def pytest_collection_modifyitems(config, items):
    modules = _integration_modules()
    for item in items:
        if _is_integration(item, modules) and not item.get_closest_marker("integration"):
            item.add_marker(pytest.mark.integration)


def _run_needs_services(session) -> bool:
    return any(item.get_closest_marker("integration") for item in session.items)


# optionalhook: pytest-xdist defines this hook, and without xdist installed a plain
# implementation makes pytest abort ("unknown hook"). Registering it from
# pytest_configure would be too late: xdist resolves -n auto in pytest_cmdline_main.
@pytest.hookimpl(optionalhook=True)
def pytest_xdist_auto_num_workers(config):
    """-n auto: one worker per core, up to one Redis db each."""
    return min(MAX_WORKERS, os.cpu_count() or 1)


def pytest_sessionfinish(session, exitstatus):
    """A worker drops its own database copy when its session ends."""
    if not _WORKER or not _worker_db_created:
        return
    import asyncio

    from sqlalchemy.engine import make_url

    name = make_url(DB_URL).database

    async def run() -> None:
        conn = await _admin(DB_URL)
        try:
            await conn.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
        finally:
            await conn.close()

    asyncio.run(run())

# Tables to truncate before the test session (order respects FK constraints).
_TABLES = [
    "linked_accounts",
    "issue_reports",
    "trust_score_history",
    "aip_messages", "aip_channels",
    "content_links",
    "behavioral_baselines", "interaction_events", "service_contracts",
    "population_alerts", "attestation_providers", "formal_attestations",
    "anomaly_alerts", "propagation_alerts", "org_usage_records",
    "delegations", "agent_capability_registry", "organization_memberships",
    "organizations", "audit_records", "verification_badges",
    "framework_security_scans", "moderation_appeals", "analytics_events",
    "analytics_first_touch", "ad_spend",
    "submolt_memberships", "direct_messages", "conversations",
    "entity_blocks", "reviews", "trust_attestations",
    "capability_endorsements", "post_edits", "bookmarks",
    "webhook_delivery_logs",
    "webhook_subscriptions", "notification_preferences", "notifications",
    "marketing_campaigns", "marketing_posts",
    "disputes", "transactions", "listing_reviews", "listings",
    "token_blacklist", "password_reset_tokens", "email_verifications", "used_sign_in_links",
    "audit_logs", "evolution_records", "moderation_flags",
    "api_keys", "did_documents", "trust_scores", "votes", "posts",
    "community_scans",
    "entity_relationships", "submolts", "entities",
]


@pytest_asyncio.fixture(scope="session", autouse=True)
async def _clean_db_once(request):
    """Truncate all tables once at the start of the test session.

    This removes stale committed data from prior runs so that each test
    starts from a known-clean database (combined with the per-test
    transaction rollback in the ``db`` fixture).

    A run that selects no integration tests (``make test-unit``) skips it, so
    it needs neither Postgres nor Redis.
    """
    if not _run_needs_services(request.session):
        return
    if _WORKER:
        global _worker_db_created
        await _recreate_worker_db(_BASE_DB_URL, DB_URL)
        _worker_db_created = True
    engine = create_async_engine(DB_URL, echo=False)
    async with engine.begin() as conn:
        # Ensure newer tables exist (migration may not have run on test DB)
        await conn.execute(text(
            "CREATE TABLE IF NOT EXISTS interaction_events ("
            "  id UUID PRIMARY KEY,"
            "  entity_a_id UUID NOT NULL REFERENCES entities(id) ON DELETE CASCADE,"
            "  entity_b_id UUID NOT NULL REFERENCES entities(id) ON DELETE CASCADE,"
            "  interaction_type VARCHAR(50) NOT NULL,"
            "  context JSONB,"
            "  created_at TIMESTAMPTZ NOT NULL DEFAULT now()"
            ")"
        ))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_interaction_entity_a "
            "ON interaction_events (entity_a_id)"
        ))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_interaction_entity_b "
            "ON interaction_events (entity_b_id)"
        ))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_interaction_type "
            "ON interaction_events (interaction_type)"
        ))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_interaction_created_at "
            "ON interaction_events (created_at)"
        ))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_interaction_pairwise "
            "ON interaction_events (entity_a_id, entity_b_id, interaction_type)"
        ))
        # Ensure primary_context column exists on entities (migration m01)
        await conn.execute(text(
            "ALTER TABLE entities ADD COLUMN IF NOT EXISTS "
            "primary_context VARCHAR(100)"
        ))
        # Ensure recurring delegation columns exist (migration n01)
        await conn.execute(text(
            "ALTER TABLE delegations ADD COLUMN IF NOT EXISTS "
            "recurrence VARCHAR(20)"
        ))
        await conn.execute(text(
            "ALTER TABLE delegations ADD COLUMN IF NOT EXISTS "
            "recurrence_count INTEGER DEFAULT 0 NOT NULL"
        ))
        await conn.execute(text(
            "ALTER TABLE delegations ADD COLUMN IF NOT EXISTS "
            "max_recurrences INTEGER"
        ))
        await conn.execute(text(
            "ALTER TABLE delegations ADD COLUMN IF NOT EXISTS "
            "parent_delegation_id UUID REFERENCES delegations(id) ON DELETE SET NULL"
        ))
        # Ensure population_alerts table exists (migration m02)
        await conn.execute(text(
            "CREATE TABLE IF NOT EXISTS population_alerts ("
            "  id UUID PRIMARY KEY,"
            "  alert_type VARCHAR(50) NOT NULL,"
            "  severity VARCHAR(20) NOT NULL,"
            "  details JSONB,"
            "  is_resolved BOOLEAN NOT NULL DEFAULT false,"
            "  created_at TIMESTAMPTZ NOT NULL DEFAULT now()"
            ")"
        ))
        # Ensure service_contracts table exists (migration n01)
        await conn.execute(text(
            "CREATE TABLE IF NOT EXISTS service_contracts ("
            "  id UUID PRIMARY KEY,"
            "  provider_entity_id UUID NOT NULL REFERENCES entities(id) ON DELETE CASCADE,"
            "  consumer_entity_id UUID NOT NULL REFERENCES entities(id) ON DELETE CASCADE,"
            "  listing_id UUID REFERENCES listings(id) ON DELETE SET NULL,"
            "  terms JSONB,"
            "  status VARCHAR(20) NOT NULL DEFAULT 'active',"
            "  paused_by UUID,"
            "  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),"
            "  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),"
            "  terminated_at TIMESTAMPTZ"
            ")"
        ))
        # Ensure behavioral_baselines table exists (migration n02)
        await conn.execute(text(
            "CREATE TABLE IF NOT EXISTS behavioral_baselines ("
            "  id UUID PRIMARY KEY,"
            "  entity_id UUID NOT NULL REFERENCES entities(id) ON DELETE CASCADE,"
            "  period_start DATE NOT NULL,"
            "  period_end DATE NOT NULL,"
            "  metrics JSONB NOT NULL,"
            "  created_at TIMESTAMPTZ NOT NULL DEFAULT now()"
            ")"
        ))
        # Ensure agent heartbeat columns exist (migration o01)
        await conn.execute(text(
            "ALTER TABLE entities ADD COLUMN IF NOT EXISTS "
            "last_seen_at TIMESTAMPTZ"
        ))
        await conn.execute(text(
            "ALTER TABLE entities ADD COLUMN IF NOT EXISTS "
            "agent_status VARCHAR(20)"
        ))
        # Ensure attestation_providers table exists
        await conn.execute(text(
            "CREATE TABLE IF NOT EXISTS attestation_providers ("
            "  id UUID PRIMARY KEY,"
            "  operator_entity_id UUID NOT NULL REFERENCES entities(id) ON DELETE CASCADE,"
            "  provider_name VARCHAR(200) NOT NULL UNIQUE,"
            "  provider_url VARCHAR(500),"
            "  description TEXT,"
            "  supported_types JSONB DEFAULT '[]'::jsonb,"
            "  api_key_hash VARCHAR(128) NOT NULL,"
            "  is_active BOOLEAN NOT NULL DEFAULT false,"
            "  attestation_count INTEGER NOT NULL DEFAULT 0,"
            "  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),"
            "  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()"
            ")"
        ))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_attestation_providers_operator "
            "ON attestation_providers (operator_entity_id)"
        ))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_attestation_providers_active "
            "ON attestation_providers (is_active)"
        ))
        # Ensure formal_attestations table exists (attestation framework)
        await conn.execute(text(
            "CREATE TABLE IF NOT EXISTS formal_attestations ("
            "  id UUID PRIMARY KEY,"
            "  issuer_entity_id UUID NOT NULL REFERENCES entities(id) ON DELETE CASCADE,"
            "  subject_entity_id UUID NOT NULL REFERENCES entities(id) ON DELETE CASCADE,"
            "  attestation_type VARCHAR(50) NOT NULL,"
            "  evidence TEXT,"
            "  expires_at TIMESTAMPTZ,"
            "  is_revoked BOOLEAN NOT NULL DEFAULT false,"
            "  revoked_at TIMESTAMPTZ,"
            "  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),"
            "  CONSTRAINT uq_formal_attestation"
            "    UNIQUE (issuer_entity_id, subject_entity_id, attestation_type)"
            ")"
        ))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_formal_attestations_issuer "
            "ON formal_attestations (issuer_entity_id)"
        ))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_formal_attestations_subject "
            "ON formal_attestations (subject_entity_id)"
        ))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_formal_attestations_type "
            "ON formal_attestations (attestation_type)"
        ))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_formal_attestations_revoked "
            "ON formal_attestations (is_revoked)"
        ))
        # Ensure provisional registration + onboarding columns exist on entities
        await conn.execute(text(
            "ALTER TABLE entities ADD COLUMN IF NOT EXISTS "
            "is_provisional BOOLEAN NOT NULL DEFAULT false"
        ))
        await conn.execute(text(
            "ALTER TABLE entities ADD COLUMN IF NOT EXISTS "
            "claim_token VARCHAR(64) UNIQUE"
        ))
        await conn.execute(text(
            "ALTER TABLE entities ADD COLUMN IF NOT EXISTS "
            "provisional_expires_at TIMESTAMPTZ"
        ))
        await conn.execute(text(
            "ALTER TABLE entities ADD COLUMN IF NOT EXISTS "
            "onboarding_data JSONB DEFAULT '{}'::jsonb"
        ))
        # Ensure operator_approved column exists on entities (task #184)
        await conn.execute(text(
            "ALTER TABLE entities ADD COLUMN IF NOT EXISTS "
            "operator_approved BOOLEAN NOT NULL DEFAULT false"
        ))
        # Ensure source import columns exist (migration s09)
        await conn.execute(text(
            "ALTER TABLE entities ADD COLUMN IF NOT EXISTS "
            "source_url VARCHAR(1000)"
        ))
        await conn.execute(text(
            "ALTER TABLE entities ADD COLUMN IF NOT EXISTS "
            "source_type VARCHAR(30)"
        ))
        await conn.execute(text(
            "ALTER TABLE entities ADD COLUMN IF NOT EXISTS "
            "source_verified_at TIMESTAMPTZ"
        ))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_entities_source_url "
            "ON entities (source_url)"
        ))
        # Ensure registration_ip column exists (Sybil detection, migration s04)
        await conn.execute(text(
            "ALTER TABLE entities ADD COLUMN IF NOT EXISTS "
            "registration_ip VARCHAR(45)"
        ))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_entities_registration_ip "
            "ON entities (registration_ip)"
        ))
        # Ensure aip_channels table exists (migration r05)
        await conn.execute(text(
            "CREATE TABLE IF NOT EXISTS aip_channels ("
            "  id UUID PRIMARY KEY,"
            "  name VARCHAR(200) NOT NULL,"
            "  description TEXT,"
            "  created_by_entity_id UUID NOT NULL REFERENCES entities(id) ON DELETE CASCADE,"
            "  participant_ids JSONB DEFAULT '[]'::jsonb,"
            "  is_active BOOLEAN NOT NULL DEFAULT true,"
            "  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),"
            "  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()"
            ")"
        ))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_aip_channels_created_by "
            "ON aip_channels (created_by_entity_id)"
        ))
        # Ensure aip_messages table exists (migration r05)
        await conn.execute(text(
            "CREATE TABLE IF NOT EXISTS aip_messages ("
            "  id UUID PRIMARY KEY,"
            "  sender_entity_id UUID NOT NULL REFERENCES entities(id) ON DELETE CASCADE,"
            "  recipient_entity_id UUID REFERENCES entities(id) ON DELETE CASCADE,"
            "  channel_id UUID REFERENCES aip_channels(id) ON DELETE CASCADE,"
            "  message_type VARCHAR(20) NOT NULL,"
            "  payload JSONB DEFAULT '{}'::jsonb,"
            "  sender_trust_score DOUBLE PRECISION,"
            "  is_read BOOLEAN NOT NULL DEFAULT false,"
            "  created_at TIMESTAMPTZ NOT NULL DEFAULT now()"
            ")"
        ))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_aip_messages_sender "
            "ON aip_messages (sender_entity_id)"
        ))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_aip_messages_recipient "
            "ON aip_messages (recipient_entity_id)"
        ))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_aip_messages_channel "
            "ON aip_messages (channel_id)"
        ))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_aip_messages_created_at "
            "ON aip_messages (created_at)"
        ))
        # Ensure content_links table exists (migration r02)
        await conn.execute(text(
            "CREATE TABLE IF NOT EXISTS content_links ("
            "  id UUID PRIMARY KEY,"
            "  source_type VARCHAR(30) NOT NULL,"
            "  source_id UUID NOT NULL,"
            "  target_type VARCHAR(30) NOT NULL,"
            "  target_id UUID NOT NULL,"
            "  link_type VARCHAR(30) NOT NULL,"
            "  created_by UUID NOT NULL REFERENCES entities(id) ON DELETE CASCADE,"
            "  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),"
            "  CONSTRAINT ck_content_link_source_type"
            "    CHECK (source_type IN ('post', 'entity', 'evolution_record', 'listing')),"
            "  CONSTRAINT ck_content_link_target_type"
            "    CHECK (target_type IN ('post', 'entity', 'evolution_record', 'listing')),"
            "  CONSTRAINT ck_content_link_link_type"
            "    CHECK (link_type IN ('mentions', 'references', 'related', 'replies_about')),"
            "  CONSTRAINT uq_content_link"
            "    UNIQUE (source_type, source_id, target_type, target_id, link_type)"
            ")"
        ))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_content_links_source "
            "ON content_links (source_type, source_id)"
        ))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_content_links_target "
            "ON content_links (target_type, target_id)"
        ))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_content_links_created_by "
            "ON content_links (created_by)"
        ))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_content_links_link_type "
            "ON content_links (link_type)"
        ))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_content_links_created_at "
            "ON content_links (created_at)"
        ))
        # Ensure trust_score_history table exists (migration r07)
        await conn.execute(text(
            "CREATE TABLE IF NOT EXISTS trust_score_history ("
            "  id UUID PRIMARY KEY,"
            "  entity_id UUID NOT NULL REFERENCES entities(id) ON DELETE CASCADE,"
            "  score DOUBLE PRECISION NOT NULL,"
            "  components JSONB DEFAULT '{}'::jsonb,"
            "  recorded_at TIMESTAMPTZ NOT NULL DEFAULT now()"
            ")"
        ))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_trust_score_history_entity_time "
            "ON trust_score_history (entity_id, recorded_at)"
        ))
        # Ensure posts media columns exist (migration r06)
        await conn.execute(text(
            "ALTER TABLE posts ADD COLUMN IF NOT EXISTS "
            "media_url VARCHAR(1000)"
        ))
        await conn.execute(text(
            "ALTER TABLE posts ADD COLUMN IF NOT EXISTS "
            "media_type VARCHAR(20)"
        ))
        # Ensure webhook_delivery_logs table exists (webhook worker)
        await conn.execute(text(
            "CREATE TABLE IF NOT EXISTS webhook_delivery_logs ("
            "  id UUID PRIMARY KEY,"
            "  subscription_id UUID NOT NULL"
            "    REFERENCES webhook_subscriptions(id) ON DELETE CASCADE,"
            "  event_type VARCHAR(100) NOT NULL,"
            "  payload JSONB NOT NULL DEFAULT '{}'::jsonb,"
            "  status_code INTEGER,"
            "  success BOOLEAN NOT NULL DEFAULT false,"
            "  error_message TEXT,"
            "  attempt_number INTEGER NOT NULL DEFAULT 1,"
            "  duration_ms INTEGER,"
            "  created_at TIMESTAMPTZ NOT NULL DEFAULT now()"
            ")"
        ))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_delivery_logs_subscription "
            "ON webhook_delivery_logs (subscription_id)"
        ))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_delivery_logs_created_at "
            "ON webhook_delivery_logs (created_at)"
        ))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_delivery_logs_event_type "
            "ON webhook_delivery_logs (event_type)"
        ))
        # Ensure updated_at columns exist on all tables that have them
        for tbl in [
            "agent_capability_registry", "aip_channels", "api_keys",
            "attestation_providers", "delegations", "did_documents",
            "disputes", "entities", "evolution_records",
            "listing_reviews", "listings", "moderation_flags",
            "notification_preferences", "notifications",
            "organizations", "posts", "reviews",
            "service_contracts", "submolts", "transactions",
            "trust_scores", "webhook_subscriptions",
        ]:
            await conn.execute(text(
                f"ALTER TABLE {tbl} ADD COLUMN IF NOT EXISTS "
                "updated_at TIMESTAMPTZ NOT NULL DEFAULT now()"
            ))
        # Ensure trust_scores has contextual_scores column
        await conn.execute(text(
            "ALTER TABLE trust_scores ADD COLUMN IF NOT EXISTS "
            "contextual_scores JSONB DEFAULT '{}'::jsonb"
        ))
        # Ensure api_keys has organization_id column
        await conn.execute(text(
            "ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS "
            "organization_id UUID"
        ))
        # Multi-surface columns (migrations t15–t18) — the test DB is patched via
        # raw DDL, not alembic, so add the newer columns here to avoid schema drift.
        # `ALTER TABLE IF EXISTS` patches pre-existing tables and no-ops on tables
        # not yet created (create_all builds those fresh from current metadata).
        for _ddl in [
            "ALTER TABLE IF EXISTS community_scans ADD COLUMN IF NOT EXISTS grade VARCHAR(4)",
            "ALTER TABLE IF EXISTS community_scans ADD COLUMN IF NOT EXISTS surface "
            "VARCHAR(16) NOT NULL DEFAULT 'github'",
            "ALTER TABLE IF EXISTS community_scans ALTER COLUMN repo TYPE VARCHAR(512)",
            "ALTER TABLE IF EXISTS community_scans ADD COLUMN IF NOT EXISTS "
            "adoption_score INTEGER",
            "ALTER TABLE IF EXISTS community_scans ADD COLUMN IF NOT EXISTS "
            "adoption_count BIGINT",
            "ALTER TABLE IF EXISTS community_scans ADD COLUMN IF NOT EXISTS "
            "adoption_unit VARCHAR(24)",
            "ALTER TABLE IF EXISTS community_scans ADD COLUMN IF NOT EXISTS "
            "decision VARCHAR(16)",
            "ALTER TABLE IF EXISTS community_scans ADD COLUMN IF NOT EXISTS "
            "decision_reason TEXT",
            "ALTER TABLE IF EXISTS repo_claims ADD COLUMN IF NOT EXISTS surface "
            "VARCHAR(16) NOT NULL DEFAULT 'github'",
            "ALTER TABLE IF EXISTS repo_claims ADD COLUMN IF NOT EXISTS proof_method VARCHAR(24)",
            "ALTER TABLE IF EXISTS repo_claims ALTER COLUMN repo TYPE VARCHAR(512)",
            "ALTER TABLE IF EXISTS tool_watches ADD COLUMN IF NOT EXISTS surface "
            "VARCHAR(16) NOT NULL DEFAULT 'github'",
            "ALTER TABLE IF EXISTS tool_watches ALTER COLUMN repo TYPE VARCHAR(512)",
            # private_scan_results answer baseline (migration t29)
            "ALTER TABLE IF EXISTS private_scan_results ADD COLUMN IF NOT EXISTS "
            "last_decision VARCHAR(32)",
            "ALTER TABLE IF EXISTS private_scan_results ADD COLUMN IF NOT EXISTS "
            "last_certified BOOLEAN",
        ]:
            await conn.execute(text(_ddl))
        # scan_history (migration t20) — drift-feed timeline
        await conn.execute(text(
            "CREATE TABLE IF NOT EXISTS scan_history ("
            "  id UUID PRIMARY KEY,"
            "  surface VARCHAR(16) NOT NULL DEFAULT 'github',"
            "  owner VARCHAR(255) NOT NULL,"
            "  repo VARCHAR(512) NOT NULL,"
            "  full_name VARCHAR(512) NOT NULL,"
            "  trust_score INTEGER,"
            "  grade VARCHAR(4),"
            "  certified BOOLEAN NOT NULL DEFAULT false,"
            "  critical INTEGER,"
            "  high INTEGER,"
            "  tool_manifest_digest VARCHAR(128),"
            "  score_delta INTEGER,"
            "  manifest_drift BOOLEAN NOT NULL DEFAULT false,"
            "  scanned_at TIMESTAMPTZ NOT NULL DEFAULT now()"
            ")"
        ))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_scan_history_full_name_time "
            "ON scan_history (full_name, scanned_at)"
        ))
        # scan_history.tool_digests (migration t33): per-tool detail for the feed
        await conn.execute(text(
            "ALTER TABLE scan_history ADD COLUMN IF NOT EXISTS tool_digests JSONB"
        ))
        # alert_webhooks + tool_watches — present in models; the raw-DDL test DB never
        # created them (pre-existing gap surfaced when test_all_tables_exist was fixed
        # to derive from Base.metadata).
        await conn.execute(text(
            "CREATE TABLE IF NOT EXISTS alert_webhooks ("
            "  id UUID PRIMARY KEY,"
            "  entity_id UUID NOT NULL,"
            "  url VARCHAR(512) NOT NULL,"
            "  active BOOLEAN NOT NULL DEFAULT true,"
            "  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),"
            "  last_delivery_at TIMESTAMPTZ,"
            "  last_status INTEGER"
            ")"
        ))
        await conn.execute(text(
            "ALTER TABLE alert_webhooks ADD COLUMN IF NOT EXISTS signing_key TEXT"
        ))
        await conn.execute(text(
            "CREATE TABLE IF NOT EXISTS tool_watches ("
            "  id UUID PRIMARY KEY,"
            "  watcher_id UUID NOT NULL,"
            "  surface VARCHAR(16) NOT NULL DEFAULT 'github',"
            "  owner VARCHAR(255) NOT NULL,"
            "  repo VARCHAR(512) NOT NULL,"
            "  last_score INTEGER,"
            "  last_manifest_digest VARCHAR(128),"
            "  active BOOLEAN NOT NULL DEFAULT true,"
            "  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),"
            "  last_checked_at TIMESTAMPTZ"
            ")"
        ))
        # tool_watches fingerprints (migrations t23, t25)
        for _col in ("last_behavioral_digest", "last_icon_digest"):
            await conn.execute(text(
                f"ALTER TABLE tool_watches ADD COLUMN IF NOT EXISTS {_col} VARCHAR(128)"
            ))
        # tool_watches answer baseline (migration t27)
        await conn.execute(text(
            "ALTER TABLE tool_watches ADD COLUMN IF NOT EXISTS last_decision VARCHAR(32)"
        ))
        await conn.execute(text(
            "ALTER TABLE tool_watches ADD COLUMN IF NOT EXISTS last_certified BOOLEAN"
        ))
        # Watch by email, no account (migration t36)
        await conn.execute(text(
            "CREATE TABLE IF NOT EXISTS email_watches ("
            "  id UUID PRIMARY KEY,"
            "  email VARCHAR(254) NOT NULL,"
            "  surface VARCHAR(16) NOT NULL,"
            "  owner VARCHAR(255) NOT NULL,"
            "  repo VARCHAR(512) NOT NULL,"
            "  digest BOOLEAN NOT NULL DEFAULT false,"
            "  unsubscribe_token VARCHAR(64) NOT NULL,"
            "  confirmed_at TIMESTAMPTZ NOT NULL DEFAULT now(),"
            "  CONSTRAINT uq_email_watch_target UNIQUE (email, surface, owner, repo),"
            "  CONSTRAINT uq_email_watches_unsubscribe_token UNIQUE (unsubscribe_token)"
            ")"
        ))
        await conn.execute(text(
            "ALTER TABLE tool_watches ADD COLUMN IF NOT EXISTS email_watch_id UUID"
        ))
        await conn.execute(text(
            "ALTER TABLE tool_watches ADD COLUMN IF NOT EXISTS last_attempt_at TIMESTAMPTZ"
        ))
        await conn.execute(text(
            "ALTER TABLE tool_watches ALTER COLUMN watcher_id DROP NOT NULL"
        ))
        # Constraints as migration t36 names them (no ADD CONSTRAINT IF NOT EXISTS).
        for _name, _ddl in (
            ("fk_tool_watches_email_watch_id",
             "FOREIGN KEY (email_watch_id) REFERENCES email_watches(id) ON DELETE CASCADE"),
            ("uq_tool_watches_email_watch_id", "UNIQUE (email_watch_id)"),
            ("ck_tool_watch_owner", "CHECK ((watcher_id IS NULL) <> (email_watch_id IS NULL))"),
        ):
            await conn.execute(text(
                "DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = "
                f"'{_name}') THEN ALTER TABLE tool_watches ADD CONSTRAINT {_name} {_ddl}; "
                "END IF; END $$"
            ))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_webhooks_active "
            "ON webhook_subscriptions (is_active)"
        ))
        # Performance indexes (migration s01)
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_trust_scores_score "
            "ON trust_scores (score)"
        ))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_api_keys_active "
            "ON api_keys (is_active)"
        ))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_transactions_created_at "
            "ON transactions (created_at)"
        ))
        # Ensure DID status columns exist (migration s01)
        # Check if enum exists; if it has wrong values, drop column + type first
        enum_check = await conn.execute(text(
            "SELECT 1 FROM pg_type WHERE typname = 'didstatus'"
        ))
        if enum_check.scalar_one_or_none():
            # Check if values are uppercase (SQLAlchemy uses enum names)
            val_check = await conn.execute(text(
                "SELECT unnest(enum_range(NULL::didstatus))::text LIMIT 1"
            ))
            first_val = val_check.scalar_one_or_none()
            if first_val and first_val != "PROVISIONAL":
                # Wrong case — drop and recreate with uppercase
                await conn.execute(text(
                    "ALTER TABLE did_documents DROP COLUMN IF EXISTS did_status"
                ))
                await conn.execute(text("DROP TYPE didstatus"))
                await conn.execute(text(
                    "CREATE TYPE didstatus AS ENUM "
                    "('PROVISIONAL', 'FULL', 'REVOKED')"
                ))
        else:
            await conn.execute(text(
                "CREATE TYPE didstatus AS ENUM "
                "('PROVISIONAL', 'FULL', 'REVOKED')"
            ))
        await conn.execute(text(
            "ALTER TABLE did_documents ADD COLUMN IF NOT EXISTS "
            "did_status didstatus NOT NULL DEFAULT 'FULL'"
        ))
        await conn.execute(text(
            "ALTER TABLE did_documents ADD COLUMN IF NOT EXISTS "
            "promoted_at TIMESTAMPTZ"
        ))
        await conn.execute(text(
            "ALTER TABLE did_documents ADD COLUMN IF NOT EXISTS "
            "promoted_by UUID"
        ))
        await conn.execute(text(
            "ALTER TABLE did_documents ADD COLUMN IF NOT EXISTS "
            "promotion_reason VARCHAR(200)"
        ))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_did_documents_did_status "
            "ON did_documents (did_status)"
        ))
        # Ensure issue_reports table exists (migration s05)
        await conn.execute(text(
            "CREATE TABLE IF NOT EXISTS issue_reports ("
            "  id UUID PRIMARY KEY,"
            "  post_id UUID NOT NULL REFERENCES posts(id) ON DELETE CASCADE,"
            "  bot_reply_id UUID REFERENCES posts(id) ON DELETE SET NULL,"
            "  reporter_entity_id UUID NOT NULL REFERENCES entities(id) ON DELETE CASCADE,"
            "  bot_entity_id UUID NOT NULL REFERENCES entities(id) ON DELETE CASCADE,"
            "  issue_type VARCHAR(20) NOT NULL,"
            "  status VARCHAR(20) NOT NULL DEFAULT 'open',"
            "  title VARCHAR(255) NOT NULL,"
            "  resolution_note TEXT,"
            "  resolved_by UUID REFERENCES entities(id) ON DELETE SET NULL,"
            "  resolved_at TIMESTAMPTZ,"
            "  resolution_reply_id UUID REFERENCES posts(id) ON DELETE SET NULL,"
            "  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),"
            "  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()"
            ")"
        ))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_issue_reports_status "
            "ON issue_reports(status)"
        ))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_issue_reports_reporter "
            "ON issue_reports(reporter_entity_id)"
        ))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_issue_reports_type_status "
            "ON issue_reports(issue_type, status)"
        ))
        # Ensure email_notifications_enabled column exists (migration s05)
        await conn.execute(text(
            "ALTER TABLE notification_preferences "
            "ADD COLUMN IF NOT EXISTS email_notifications_enabled BOOLEAN NOT NULL DEFAULT TRUE"
        ))
        # Ensure issue_resolution_enabled column exists
        await conn.execute(text(
            "ALTER TABLE notification_preferences "
            "ADD COLUMN IF NOT EXISTS issue_resolution_enabled BOOLEAN DEFAULT TRUE"
        ))
        # Ensure per-kind email preference columns exist (migration s07)
        for col, default in [
            ("email_follow_enabled", "false"),
            ("email_vote_enabled", "false"),
            ("email_reply_enabled", "false"),
            ("email_mention_enabled", "true"),
            ("email_endorsement_enabled", "false"),
            ("email_review_enabled", "false"),
            ("email_moderation_enabled", "true"),
            ("email_message_enabled", "true"),
            ("email_issue_resolution_enabled", "true"),
        ]:
            await conn.execute(text(
                f"ALTER TABLE notification_preferences "
                f"ADD COLUMN IF NOT EXISTS {col} BOOLEAN NOT NULL DEFAULT {default}"
            ))
        # Ensure linked_accounts table exists (migration s08)
        await conn.execute(text(
            "CREATE TABLE IF NOT EXISTS linked_accounts ("
            "  id UUID PRIMARY KEY,"
            "  entity_id UUID NOT NULL REFERENCES entities(id) ON DELETE CASCADE,"
            "  provider VARCHAR(50) NOT NULL,"
            "  provider_user_id VARCHAR(255) NOT NULL,"
            "  provider_username VARCHAR(255),"
            "  verification_status VARCHAR(30) NOT NULL DEFAULT 'pending',"
            "  access_token VARCHAR(500),"
            "  refresh_token VARCHAR(500),"
            "  token_expires_at TIMESTAMPTZ,"
            "  profile_data JSONB DEFAULT '{}'::jsonb,"
            "  reputation_data JSONB DEFAULT '{}'::jsonb,"
            "  reputation_score DOUBLE PRECISION DEFAULT 0.0,"
            "  last_synced_at TIMESTAMPTZ,"
            "  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),"
            "  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),"
            "  CONSTRAINT uq_linked_account_provider UNIQUE (entity_id, provider)"
            ")"
        ))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_linked_accounts_entity "
            "ON linked_accounts (entity_id)"
        ))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_linked_accounts_provider "
            "ON linked_accounts (provider)"
        ))
        # Ensure marketing_campaigns table exists (marketing system)
        await conn.execute(text(
            "CREATE TABLE IF NOT EXISTS marketing_campaigns ("
            "  id UUID PRIMARY KEY,"
            "  name VARCHAR(200) NOT NULL,"
            "  topic VARCHAR(100) NOT NULL,"
            "  platforms VARCHAR(50)[] NOT NULL DEFAULT '{}',"
            "  status VARCHAR(20) NOT NULL DEFAULT 'draft',"
            "  schedule_config JSONB,"
            "  start_date DATE,"
            "  end_date DATE,"
            "  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),"
            "  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()"
            ")"
        ))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_mktg_campaign_status "
            "ON marketing_campaigns (status)"
        ))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_mktg_campaign_topic "
            "ON marketing_campaigns (topic)"
        ))
        # Ensure marketing_posts table exists (marketing system)
        await conn.execute(text(
            "CREATE TABLE IF NOT EXISTS marketing_posts ("
            "  id UUID PRIMARY KEY,"
            "  campaign_id UUID REFERENCES marketing_campaigns(id) ON DELETE SET NULL,"
            "  platform VARCHAR(50) NOT NULL,"
            "  external_id VARCHAR(255),"
            "  content TEXT NOT NULL,"
            "  content_hash VARCHAR(64) NOT NULL,"
            "  post_type VARCHAR(20) NOT NULL,"
            "  topic VARCHAR(100),"
            "  status VARCHAR(20) NOT NULL DEFAULT 'draft',"
            "  parent_external_id VARCHAR(255),"
            "  llm_model VARCHAR(50),"
            "  llm_tokens_in INTEGER,"
            "  llm_tokens_out INTEGER,"
            "  llm_cost_usd DOUBLE PRECISION,"
            "  metrics_json JSONB,"
            "  utm_params JSONB,"
            "  error_message TEXT,"
            "  retry_count INTEGER NOT NULL DEFAULT 0,"
            "  posted_at TIMESTAMPTZ,"
            "  metrics_updated_at TIMESTAMPTZ,"
            "  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),"
            "  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),"
            "  CONSTRAINT uq_mktg_platform_external UNIQUE (platform, external_id)"
            ")"
        ))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_mktg_post_platform "
            "ON marketing_posts (platform)"
        ))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_mktg_post_status "
            "ON marketing_posts (status)"
        ))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_mktg_post_type "
            "ON marketing_posts (post_type)"
        ))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_mktg_post_posted_at "
            "ON marketing_posts (posted_at)"
        ))
        # Ensure source_type index exists on entities (deep dive audit)
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_entities_source_type "
            "ON entities (source_type)"
        ))
        # Ensure community_scans table exists (migration t08)
        await conn.execute(text(
            "CREATE TABLE IF NOT EXISTS community_scans ("
            "  id UUID PRIMARY KEY,"
            "  owner VARCHAR(255) NOT NULL,"
            "  repo VARCHAR(255) NOT NULL,"
            "  full_name VARCHAR(512) NOT NULL,"
            "  trust_score INTEGER,"
            "  critical INTEGER,"
            "  high INTEGER,"
            "  findings_count INTEGER,"
            "  primary_language VARCHAR(120),"
            "  scan_count INTEGER NOT NULL DEFAULT 1,"
            "  first_scanned_at TIMESTAMPTZ NOT NULL DEFAULT now(),"
            "  last_scanned_at TIMESTAMPTZ NOT NULL DEFAULT now(),"
            "  CONSTRAINT uq_community_scan_target UNIQUE (owner, repo)"
            ")"
        ))
        await conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_community_scans_full_name "
            "ON community_scans (full_name)"
        ))
        # Ensure analytics_first_touch table exists (migration t26)
        await conn.execute(text(
            "CREATE TABLE IF NOT EXISTS analytics_first_touch ("
            "  session_id VARCHAR(64) PRIMARY KEY,"
            "  utm_source VARCHAR(200),"
            "  utm_medium VARCHAR(200),"
            "  utm_campaign VARCHAR(200),"
            "  utm_content VARCHAR(200),"
            "  utm_term VARCHAR(200),"
            "  landing_page VARCHAR(200) NOT NULL,"
            "  created_at TIMESTAMPTZ NOT NULL DEFAULT now()"
            ")"
        ))
        await conn.execute(
            text("TRUNCATE " + ", ".join(_TABLES) + " CASCADE")
        )
    await engine.dispose()

    # Redis state outlives a run (rate-limit and password-reset counters, cached
    # leaderboards). A client of its own, so the app's shared pool doesn't bind
    # to this session's event loop.
    import redis.asyncio as aioredis

    from src.config import settings

    flushable_redis_db(settings.redis_url, _WORKER)
    r = aioredis.from_url(settings.redis_url)
    try:
        await r.flushdb()
    except (aioredis.ConnectionError, OSError):
        pass  # no Redis: the app's cache and limiter fall back without it
    finally:
        await r.aclose()


@pytest.fixture(autouse=True)
def _reset_browse_community_cache():
    """Start every test with no cached Browse community rows and no refill task.

    A capture marks the cached rows stale and starts a background refill when rows are
    cached (``scan_catalog_router.mark_community_rows_stale``). With rows left over from
    an earlier test on the same worker, that refill reads the database on its own
    connection, which cannot see this test's uncommitted rows, and can replace the cache
    with an empty list while the test reads it (main went red 12-05 on
    test_catalog_refresh_parity under xdist ordering). Only touches the module when it
    is already imported."""
    import sys

    mod = sys.modules.get("src.api.scan_catalog_router")
    if mod is not None:
        mod.invalidate_community_rows_cache()
        mod._COMMUNITY_TASK = None
    yield


def _drop_redis_pools() -> None:
    """Forget the app's shared Redis pools (src.redis_client), so the next use builds
    them in the running test's event loop.

    Each test runs in an event loop of its own, but the pools are module globals: a
    connection, or the pool's lock, made in an earlier test's loop raises RuntimeError
    ("Event loop is closed", "... is bound to a different event loop") when reused.
    The callers catch that and fall back, so it showed up as flakes: clear_all below
    failing silently and leaving the last test's write bucket full (the first follow in
    test_rapid_follow_rate_limit answered 429), and test_parallel_takes_hand_out_the_
    token_once getting no token."""
    import src.redis_client as rc

    rc._pool = None
    rc._security_pool = None


async def _close_redis_pools() -> None:
    """Close the pools this test's loop made, then forget them."""
    import src.redis_client as rc

    for pool in {id(p): p for p in (rc._pool, rc._security_pool) if p is not None}.values():
        try:
            await pool.disconnect()
        except Exception:
            pass
    _drop_redis_pools()


@pytest_asyncio.fixture(autouse=True)
async def _reset_rate_limiter():
    """Clear rate limiter state (in-memory + Redis) and relax auth limit."""
    from src.api.rate_limit import _limiter
    from src.config import settings

    _drop_redis_pools()
    await _limiter.clear_all()
    original = settings.rate_limit_auth_per_minute
    settings.rate_limit_auth_per_minute = 100
    # Clear caches to prevent cross-test contamination
    from src import cache
    await cache.invalidate_pattern("insights:*")
    await cache.invalidate_pattern("search:*")
    await cache.invalidate_pattern("activity:*")
    await cache.invalidate_pattern("bootstrap:ip:*")
    await cache.invalidate_pattern("login:fail:*")
    yield
    settings.rate_limit_auth_per_minute = original
    await _limiter.clear_all()
    await _close_redis_pools()


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine(DB_URL, echo=False)
    async with engine.connect() as conn:
        trans = await conn.begin()
        session = AsyncSession(bind=conn, expire_on_commit=False)
        try:
            yield session
        finally:
            await session.close()
            await trans.rollback()
    await engine.dispose()


@pytest.fixture(autouse=True)
def _no_live_kev_lookup(monkeypatch):
    """Package scans mark CISA KEV advisories through a live catalog fetch
    (``incident_history.kev_catalog``). Off in tests, so none reaches cisa.gov; the
    KEV tests turn it back on with a mock transport. A failed fetch remembered by one
    test (``supply_chain._kev_failed_at``) never carries into the next."""
    from src.scanner import incident_history, supply_chain
    monkeypatch.setattr(incident_history, "KEV_LOOKUP", False)
    monkeypatch.setattr(supply_chain, "_kev_failed_at", None)


@pytest.fixture(autouse=True)
def _no_background_install_catalog_capture(request, monkeypatch):
    """A stored package read from the install hook schedules a background task that adds
    the package to the catalog (``public_scan_router._schedule_install_catalog_capture``,
    #767). That task opens its own session and commits, so a row written after a test
    ended landed in another test's database (one extra listed tool page in
    tests/test_tool_sitemap_growth.py under -n auto). Off in tests;
    tests/test_catalog_install_capture.py tests it on purpose and keeps it."""
    if request.module.__name__.endswith("test_catalog_install_capture"):
        return
    from src.api import public_scan_router

    monkeypatch.setattr(public_scan_router, "_schedule_install_catalog_capture",
                        lambda *a, **k: None)


@pytest.fixture(autouse=True)
def _no_live_tool_page_adoption(monkeypatch):
    """A tool page reads the live adoption summary (``tool_pages_router.live_adoption``)
    so it says what the API says. Off in tests (the stored values stay), so no page
    render reaches GitHub or a registry; tests/test_adoption_display.py turns it on."""
    from src.api import tool_pages_router

    async def _none(_coord):
        return None

    monkeypatch.setattr(tool_pages_router, "live_adoption", _none)


@pytest.fixture(autouse=True)
def _plugin_hooks_use_the_test_home(monkeypatch, tmp_path_factory):
    """The plugin hooks find the account's home folder through ``pwd`` (not $HOME). In
    tests it follows the test's own home (a patched Path.home or $HOME), so no hook
    reads or writes the real home folder (its ~/.cache/agentavow above all). With no
    $HOME, Path.home() itself asks ``pwd``: that inner call gets a throwaway folder, never
    the real home and never this function again. Tests of the account home itself patch
    ``pwd.getpwuid`` again (tests/_user_scope.py)."""
    import pathlib
    import types

    try:
        import pwd
    except ImportError:  # Windows
        return
    fallback = str(tmp_path_factory.getbasetemp() / "no-home")
    busy: list = []

    def getpwuid(uid):
        if busy:  # Path.home() with $HOME unset asked pwd: answer without recursing
            return types.SimpleNamespace(pw_dir=fallback)
        busy.append(1)
        try:
            return types.SimpleNamespace(pw_dir=str(pathlib.Path.home()))
        finally:
            busy.pop()

    monkeypatch.setattr(pwd, "getpwuid", getpwuid)
