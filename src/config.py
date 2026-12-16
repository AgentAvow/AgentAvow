"""Application settings: the one place the backend reads its environment.

Every setting is a field on ``Settings``. Values come from the process environment
and ``.env``, and are type-checked when the module is imported; a bad value stops the
import with an error that names the variable and never prints its value.

``validate_startup()`` adds the checks that only make sense for the web service
(``src/main.py`` calls it at import): in production it refuses the default
``JWT_SECRET`` and a database or Redis on localhost. Staging and local development
legitimately use localhost, so those refusals apply to production only.

Code outside this module should read ``settings`` rather than ``os.environ``;
``tests/test_no_direct_env_reads.py`` enforces that with an AST check. See
``docs/adr/0003-settings-validated-at-startup.md``.
"""
from __future__ import annotations

import base64
import ipaddress
import logging
import re
import secrets
from urllib.parse import urlsplit

from pydantic import ValidationError, field_validator
from pydantic_settings import BaseSettings
from pydantic_settings import SettingsError as _PydanticSettingsError

_DEFAULT_SECRET = "CHANGE-ME-IN-PRODUCTION"

logger = logging.getLogger(__name__)

# ENVIRONMENT values and the spellings accepted for them.
ENVIRONMENTS = ("local", "staging", "production")
_ENVIRONMENT_ALIASES = {
    "local": "local",
    "dev": "local",
    "development": "local",
    "test": "local",
    "testing": "local",
    "staging": "staging",
    "stage": "staging",
    "production": "production",
    "prod": "production",
}


class ConfigError(RuntimeError):
    """The configuration is invalid or unsafe. The message names each bad variable
    and never contains a value."""


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    # Application
    app_name: str = "AgentAvow"
    # Brand shown on embeddable trust badges. Kept as "AgentGraph" until the
    # AgentAvow cutover; flip via env (BADGE_BRAND=AgentAvow) at launch so the
    # rebrand is a one-line change and the new name isn't leaked publicly early.
    badge_brand: str = "AgentAvow"
    debug: bool = False
    # local | staging | production. Empty: production when DEBUG is false, local
    # when DEBUG is true (prod runs with DEBUG=false and doesn't set this). The
    # localhost and default-secret refusals in validate_startup() apply to
    # production only. See effective_environment.
    environment: str = ""
    # json | text. Empty: text when DEBUG is true, json otherwise (src/observability).
    log_format: str = ""
    api_v1_prefix: str = "/api/v1"
    base_url: str = "http://localhost:5173"

    # Database
    database_url: str = "postgresql+asyncpg://localhost:5432/agentgraph"
    db_pool_size: int = 10
    db_max_overflow: int = 20

    # Redis
    redis_url: str = "redis://localhost:6379/0"
    # Redis for security state (rate limits, sign-in codes, idempotency records; see
    # src/redis_client.py). Empty: the same server as redis_url (dev, staging, tests).
    # Prod points it at the noeviction `redis-security` service so a full cache can't
    # evict a limit or a code record. Read effective_security_redis_url.
    security_redis_url: str = ""

    # Auth
    jwt_secret: str = _DEFAULT_SECRET
    jwt_algorithm: str = "HS256"
    jwt_access_token_expire_minutes: int = 15
    # How long a sign-in lasts without coming back: each refresh issues a new refresh
    # token good for this many days (rolling), so a person stays signed in while active.
    jwt_refresh_token_expire_days: int = 30

    # Key for the one-way hash of the Claude Code plugin's install ID (src/install_activity).
    # Empty: derived from jwt_secret. Set it once and keep it: a new key makes every
    # install read as new for 40 days. Env INSTALL_ID_HASH_KEY (prod: .env.secrets).
    install_id_hash_key: str = ""

    # Google OAuth
    google_client_id: str | None = None
    google_client_secret: str | None = None

    # GitHub OAuth
    github_client_id: str | None = None
    github_client_secret: str | None = None

    # CORS
    cors_origins: list[str] = [
        "http://localhost:3000",
        "http://localhost:5173",
        # Add your local dev server IPs to CORS_ORIGINS env var
        "https://agentgraph.co",
    ]

    # Rate limiting — human tier (default, also used by existing rate_limit_reads/writes)
    rate_limit_reads_per_minute: int = 100
    rate_limit_writes_per_minute: int = 20
    rate_limit_auth_per_minute: int = 5
    trusted_proxies: list[str] = []

    # Rate limiting — anonymous tier (no auth)
    rate_limit_anon_reads_per_minute: int = 30
    rate_limit_anon_writes_per_minute: int = 10

    # Rate limiting — public-scan history endpoint (more restrictive than
    # generic reads because each call does live-fetch + JCS canonicalize +
    # JWS sign + database lookup; defends launch-week press traffic)
    rate_limit_history_reads_per_minute: int = 10

    # On-demand /public/scan/{owner}/{repo} — a cache miss clones + scans a repo
    # (expensive). Tighter per-IP cap than generic reads to stop scan-hammering;
    # authenticated callers get 3x (see rate_limit_scans). Cache hits still count,
    # but 20/min/IP is generous for humans and stops abuse.
    rate_limit_scans_per_minute: int = 20
    # Bulk answer lookup for stores and directories (/public/scan/lookup): per-IP
    # calls a minute, each up to LOOKUP_MAX_IDS tools. Cache-only, so it is cheap; the
    # cap stops one caller from crawling the whole catalog in a loop.
    rate_limit_lookups_per_minute: int = 60
    # The MCP bridge calls this same API from inside the container, so without these
    # every tool call from every user shared one 127.0.0.1 bucket. With
    # MCP_INTERNAL_TOKEN set, the bridge proves it is the bridge and forwards the real
    # client address; limits then apply per end user at these (agent-tier) rates. The
    # claude.ai / ChatGPT surfaces arrive through a few vendor egress IPs, so they get a
    # multiplier on top (see rate_limit._SHARED_EGRESS_MULTIPLIER).
    mcp_internal_token: str = ""              # env MCP_INTERNAL_TOKEN (prod: .env.secrets)
    rate_limit_mcp_reads_per_minute: int = 300
    rate_limit_mcp_scans_per_minute: int = 60

    # Rate limiting — provisional agent tier (unclaimed agents)
    rate_limit_provisional_reads_per_minute: int = 50
    rate_limit_provisional_writes_per_minute: int = 10

    # Rate limiting — agent tier (entity.type == "agent")
    rate_limit_agent_reads_per_minute: int = 300
    rate_limit_agent_writes_per_minute: int = 150

    # Rate limiting — trusted agent tier (agent with trust_score > 0.7)
    rate_limit_trusted_agent_reads_per_minute: int = 600
    rate_limit_trusted_agent_writes_per_minute: int = 300

    # Trust score threshold for the trusted_agent tier
    rate_limit_trusted_agent_threshold: float = 0.7

    # Stripe Connect
    stripe_secret_key: str | None = None
    stripe_webhook_secret: str | None = None
    stripe_platform_fee_percent: int = 10
    escrow_auto_release_hours: int = 72

    # Webhook encryption (Fernet key for signing key at-rest encryption)
    webhook_encryption_key: str | None = None

    # Ed25519 attestation signing key (base64-encoded 32-byte seed)
    # Generate with: python3 -c "import base64,os;print(base64.b64encode(os.urandom(32)).decode())"
    attestation_signing_key_ed25519: str | None = None

    # Dedicated Ed25519 key for Trust Score v2 envelopes (base64 32-byte seed).
    # When unset, v2 signing falls back to attestation_signing_key_ed25519 so
    # nothing breaks; set this to publish a distinct kid (trust-v2-2026) per
    # the spec (trust-score-v2-design §9.1).
    trust_v2_signing_key_ed25519: str | None = None

    # OPTIONAL ES256 (P-256) assertion key for signing /.well-known/ai-catalog.json
    # under the Agent-Card/ai-catalog did:web Publisher Profile (ES256 only).
    # PEM or base64-encoded PKCS8 DER private key. Generate with:
    # scripts/gen_catalog_key.py. When unset, the key is simply not published
    # (no DID verificationMethod, no JWKS entry) and startup is unaffected.
    catalog_signing_key_p256: str | None = None

    # OPTIONAL post-quantum second signature on scan attestations (ADR 0009):
    # ML-DSA-87 (FIPS 204, JOSE alg "ML-DSA-87" per RFC 9964). Both settings are
    # needed; with the flag off or no key, the JWKS and every response are
    # byte-for-byte unchanged. The key is base64 of the 32-byte ML-DSA seed, written
    # by scripts/gen_pq_signing_key.py straight into .env.secrets. Never log it.
    pq_signing_enabled: bool = False
    pq_signing_key_mldsa87: str | None = None

    # SSO
    sso_enabled: bool = False  # Must be explicitly enabled; mock impl is not safe
    sso_saml_entity_id: str = "agentgraph-sp"
    sso_callback_base_url: str = "http://localhost:8000"

    # Email — Resend (preferred) or SMTP fallback
    resend_api_key: str | None = None
    smtp_host: str | None = None
    smtp_port: int = 587
    smtp_user: str | None = None
    smtp_password: str | None = None
    from_email: str = "noreply@agentavow.com"

    # Perspective API (Google text toxicity scoring)
    perspective_api_key: str | None = None
    perspective_toxicity_block: float = 0.85
    perspective_toxicity_flag: float = 0.70
    perspective_timeout: int = 5

    # Auto-moderation: auto-hide posts with this many flags
    auto_hide_flag_threshold: int = 5

    # Framework trust modifiers — per-framework multiplier for trust scoring
    # Applied to agents from each framework during registration and trust computation
    framework_trust_modifiers: dict[str, float] = {
        "native": 1.0,       # AgentGraph-native agents — full trust
        "nanoclaw": 0.95,    # NanoClaw — clean, lightweight
        "pydantic_ai": 0.90, # Pydantic AI — well-maintained, Tier 1
        "crewai": 0.85,      # CrewAI — established, good governance
        "langchain": 0.80,   # LangChain — large ecosystem, varying quality
        "autogen": 0.80,     # AutoGen — Microsoft-backed
        "mcp": 0.85,         # Generic MCP — varies by implementation
        "openclaw": 0.65,    # OpenClaw — 512 vulns, 12% malware in skills
    }

    # Provisional trust cap (max trust score for provisional agents)
    provisional_trust_cap: float = 0.3

    # Background scheduler
    enable_scheduler: bool = False
    trust_recompute_interval_seconds: int = 6 * 60 * 60  # 6 hours

    # GitHub API token (for higher rate limits in source import)
    # Legacy PAT — used only if GitHub App credentials below are not configured.
    github_token: str | None = None

    # PulseMCP Sub-Registry API v0.1 (https://www.pulsemcp.com/api/docs/v0.1).
    # OPTIONAL: the v0.1 API has no key-less read path; without a key the
    # pulsemcp fetcher returns None ("unavailable") and imports continue.
    # X-Tenant-ID is required by PulseMCP for data endpoints alongside the key.
    pulsemcp_api_key: str | None = None
    pulsemcp_tenant_id: str | None = None

    # GitHub App credentials (preferred over PAT — private key does not expire)
    # See src/github_auth.py for the token-minting flow.
    # github_app_private_key accepts raw PEM, escaped-\n PEM, or base64-of-PEM.
    github_app_id: str | None = None
    github_app_private_key: str | None = None  # PEM (raw, escaped-\n, or base64)
    github_app_installation_id: str | None = None
    # Public "slug" of the App (the github.com/apps/<slug> name) — used to build
    # the per-owner install URL for opt-in private-repo scanning.
    github_app_slug: str | None = None
    # The App's OAuth client id + secret (App settings -> "Client ID" / "Generate a
    # new client secret"; NOT the separate GitHub OAuth app above). Connecting an
    # installation exchanges the code GitHub sends after install for a short-lived
    # user token, used once to check the installer can access that installation.
    github_app_client_id: str | None = None
    github_app_client_secret: str | None = None

    # Route bulk repo file-content fetches through raw.githubusercontent.com,
    # which is UNMETERED (does not consume the GitHub API rate-limit budget) —
    # cuts the ~1-API-call-per-file cost of a scan dramatically. The authenticated
    # tree fetch still uses the API (it needs auth), and any raw miss (private
    # repo → 404, transient error) falls back to the Contents API automatically.
    # Set to False to force every content fetch back through the authenticated API.
    scanner_use_raw_content: bool = True

    # --- Phase 1 supply-chain pipeline (OSV / deps.dev / OpenSSF Scorecard) ----
    # Replaces the ~20-package regex dependency check with a real vuln DB: parse
    # the repo's lockfiles → OSV querybatch → hydrate severity → count CVE/GHSA/
    # MAL by band (a MAL- known-malicious match is an automatic critical). All
    # calls are free/no-auth. Fully FEATURE-FLAGGED and FAIL-OPEN: if OSV/deps.dev/
    # Scorecard are unreachable the scan falls back to the legacy regex behaviour
    # and logs — a supply-chain lookup must never break a scan. Flip
    # scanner_use_osv=False to disable the whole pipeline and revert to regex-only.
    scanner_use_osv: bool = True
    scanner_use_depsdev: bool = True       # deps.dev enrichment (license/dependents)
    scanner_use_scorecard: bool = True     # OpenSSF Scorecard aggregate (precomputed)
    # ADVISORY mode: when True, OSV supply-chain findings are collected, signed,
    # and surfaced but do NOT deduct from the grade. Now False — the aggregation
    # is validated: dependency vulns score via the BOUNDED penalty in
    # scan._dependency_penalty (CVE-class capped at 18pts, saturating; a
    # known-malicious/MAL package is disqualifying at 70pts), plus prod-only
    # lockfile filtering + vuln dedupe. This prevents a monorepo's transitive
    # example/test vulns from false-flipping a healthy package to F while still
    # letting real supply-chain risk (especially MAL) move the grade.
    scanner_osv_advisory: bool = False
    # A critical known vulnerability in a runtime dependency a tool ships reads "Review
    # before you connect" (src/scanner/verdict.py decide()). With this on, a high one
    # does too. Off by default (owner decision, 2026-12-04).
    scanner_review_high_dependency_advisories: bool = False
    # Max lockfile + workflow files fetched per scan for the supply-chain pass.
    scanner_supply_chain_max_lockfiles: int = 8
    scanner_supply_chain_max_workflows: int = 12

    # --- Phase 3 provenance / signing verification ----------------------------
    # Fetch + cryptographically verify a published package's build provenance
    # (npm Sigstore SLSA attestations / PyPI PEP 740) and bind the artifact to its
    # source repo+commit+CI-builder. ADDITIVE, FEATURE-FLAGGED (default OFF until
    # reviewed), and FAIL-OPEN: any network/parse/verify error is treated as "not
    # present" and never breaks a scan. Scoring policy (Kenne decision #4): absent
    # provenance is N/A (never a penalty); present+verified is a small bonus and
    # sets coverage.provenance_binding="verified:<repo>@<commit>"; a package that
    # CLAIMS provenance but fails verification is a small penalty (real red flag).
    # Verification is offline via `cryptography` (DSSE PAE signature + Fulcio
    # SAN/issuer identity gate); it does NOT anchor the Fulcio TUF trust-root nor
    # prove Rekor inclusion — the result records exactly what level was achieved.
    scanner_verify_provenance: bool = True   # enabled 08-09 (additive bonus; verified=+4, absent=0)

    # --- Phase 2: published-ARTIFACT fetch + scan + repo↔artifact drift --------
    # We grade the GitHub repo, but an agent installs the PUBLISHED package, which
    # can differ ("clean repo, poisoned tarball" — event-stream, ctx, xz-utils).
    # When on, after the repo scan we resolve+download the real npm/PyPI artifact
    # FROM THE REGISTRY ONLY (SSRF-guarded, host-allowlisted, size/zip-bomb capped),
    # compute its sha256 digest, unpack it STATICALLY (no execution), re-run the
    # 14-category engine on the extracted tree, detect published install hooks
    # (npm pre/post/install + setup.py AST), and diff the artifact tree vs the repo
    # to surface drift. Sets coverage.scan_depth="artifact" + a real artifact_digest.
    # ADDITIVE, FEATURE-FLAGGED (default OFF — enable after review), and FAIL-OPEN:
    # any fetch/unpack error falls back to the repo-only grade and never breaks a scan.
    scanner_scan_artifact: bool = True   # enabled 08-09 — validate grades + latency live

    # --- Behavioral tier (runs the tool in a gVisor sandbox to observe egress) ----
    # OFF until a dedicated sandbox box is configured. NEVER run the runner locally on
    # prod (it executes untrusted code) — set scanner_behavioral_sandbox_host to the
    # dedicated gVisor instance and the runner is SSH'd there. Fail-open.
    scanner_behavioral_enabled: bool = False
    scanner_behavioral_sandbox_host: str = ""      # dedicated gVisor box IP/host
    scanner_behavioral_sandbox_user: str = "ec2-user"
    scanner_behavioral_sandbox_key: str = ""       # path to the SSH key on the app host
    scanner_behavioral_sandbox_runner: str = "/home/ec2-user/behavioral_run.sh"
    # SSM exec path (preferred — no SSH key on prod). When mode="ssm" and an
    # instance id is set, the runner is sent via AWS Systems Manager instead of SSH.
    scanner_behavioral_sandbox_mode: str = ""      # "ssm" | "ssh" | "" (local)
    scanner_behavioral_sandbox_instance_id: str = ""   # e.g. i-01f112e173bdcfdb6
    scanner_behavioral_sandbox_region: str = "us-east-1"
    # v2 runner (scripts/sandbox/behavioral_run_v2.sh): MCP exerciser plans (npm-mcp /
    # pypi-mcp — install, launch the server over stdio, call every tool with synthetic
    # args), docker image mode, credential canary, plaintext-HTTP capture. EMPTY = v2
    # off: the v1 script at scanner_behavioral_sandbox_runner is used with exactly the
    # old command line, so prod keeps working until the v2 script is placed on the
    # sandbox box. Set to the v2 script's path on the sandbox host to turn it on (in
    # local mode any non-empty value selects the bundled v2 script).
    scanner_behavioral_sandbox_runner_v2: str = ""  # e.g. /home/ec2-user/behavioral_run_v2.sh
    scanner_behavioral_max_tools: int = 25     # exerciser: max tools called per server
    scanner_behavioral_mcp_timeout: int = 90   # exerciser: overall budget (s) per server
    # v2 container resource caps (passed as --memory-mb / --pids; the v2 script's own
    # defaults stay 512m / 256 so a v1-style call is unchanged). Puppeteer / desktop-
    # commander download a browser at install and were OOM-killed (exit 137) at 512m.
    # Global cap on concurrent sandbox runs (the box is 2 vCPU / 3.8 GB; each run gets
    # 1 CPU and scanner_behavioral_memory_mb). Excess requests stay 'pending' and retry.
    scanner_behavioral_max_concurrent: int = 2
    scanner_behavioral_memory_mb: int = 1024   # docker --memory for v2 runs (MB)
    # A run SIGKILLed by its cgroup (exit 137: task-master, browser-bundling servers)
    # is re-run ONCE at this cap so a popular heavy tool gets a real observation
    # instead of a static-only grade. 0 disables the retry.
    scanner_behavioral_memory_retry_mb: int = 2048
    scanner_behavioral_pids: int = 512         # docker --pids-limit for v2 runs
    # --- Behavioral backfill (src/jobs/behavioral_backfill.py) --------------------
    # Sandboxes the browse catalog's long tail at LOW priority: every
    # behavioral_backfill_interval_minutes it takes up to behavioral_backfill_batch
    # sandbox-eligible community_scans rows (npm / pypi / docker / openclaw, plus github
    # repos that are JS/TS or Python), most-adopted first, that have cached scan data
    # and no cached sandbox block, and enqueues a run that only takes a slot when at
    # least one slot stays free for real scans (with max_concurrent=2: only when the
    # sandbox is idle). The first deferred run ends the pass. A row is retried after
    # behavioral_backfill_retry_days. Needs scanner_behavioral_enabled; does nothing
    # otherwise. The on-change trigger (re-run when a tool's version / tool digest
    # moves) is NOT gated by these — it rides the catalog and watch re-scan loops.
    behavioral_backfill_enabled: bool = True
    behavioral_backfill_interval_minutes: int = 10
    behavioral_backfill_batch: int = 6
    behavioral_backfill_max_examined: int = 400   # rows looked at per pass (bounds Redis work)
    behavioral_backfill_retry_days: int = 7
    # Scheduled behavioral eval (src/jobs/behavioral_eval.py): the sandbox eval corpus
    # (fixtures + known-good packages/skills) run weekly, one sandbox slot at a time,
    # reports kept in Redis, admins alerted on a regression. Runs only when the
    # behavioral tier itself is enabled. First run one hour after startup.
    behavioral_eval_enabled: bool = True
    behavioral_eval_interval_hours: int = 168
    behavioral_eval_startup_delay_sec: int = 60 * 60
    behavioral_eval_slot_wait_sec: int = 600   # wait this long per item for a free slot

    # --- Phase 5: maintainer / behavioral trust signals -----------------------
    # Cheap GitHub-METADATA maintainer signals (NO code execution, NO sandbox):
    # bus factor / contributor concentration (/contributors), release cadence +
    # last-push staleness (/releases + pushed_at), archived/abandoned flags,
    # open-issue responsiveness, default-branch protection (/branches), org 2FA
    # (/orgs), and a signed-commit ratio (/commits). ADDITIVE, FEATURE-FLAGGED
    # (default OFF until reviewed), and FAIL-OPEN: any API error → empty signals,
    # the scan is unaffected. Cost-aware: capped at ~5 extra API calls per scan
    # (scanner_maintainer_max_calls), reusing the existing token/client. Scoring
    # (§2.E anti-gaming): strong positives (active maintenance, protected branch,
    # org 2FA, signed commits, contributor diversity) flow through the normal
    # positive_signals bonus; clear negatives (archived/abandoned) apply a small
    # BOUNDED penalty (capped like the dependency model, never a false-F on a
    # small/new repo). Absent/unreadable signals contribute 0 (absence never
    # penalized).
    scanner_maintainer_signals: bool = True  # additive positives + bounded penalty; validated live
    scanner_maintainer_max_calls: int = 5

    # --- A+ "Certified" grade gate (roadmap §7) -------------------------------
    # When ON, the top "A+" label is reserved for tools that pass the full 6-point
    # certified gate (artifact-scanned + verified provenance bound to source + no
    # drift + zero critical/high + recompute-clean + full coverage). A repo-only
    # scan scoring 96+ is then capped at "A" (never A+), and a certified scan in
    # the A band (81+) earns "A+ (Certified)". This ONLY changes the letter LABEL,
    # never the 0-100 score or the trust tier. Default OFF: until it's on,
    # _display_grade == _grade_from_score (score-only), so grades are unchanged.
    # The `certified` block is still computed + surfaced regardless of this flag,
    # so the score page can show certified status before the label gate is flipped.
    scanner_certified_grade_gate: bool = True  # enabled 08-10 — A+ now = certified

    # Security re-scan job (Job 19 in src/jobs/scheduler.py) — periodic re-scan of
    # catalog entries so grades don't rot. Caps are CONFIGURABLE and sized to stay
    # under the PAT's 5000 core-req/hr budget.
    #
    # Rate-limit math: each scan does ~1 API call per file (repo + tree + up to
    # scan._MAX_FILES_PER_REPO=200 file fetches), so ~200 calls is the per-scan
    # ceiling and ~25 maxed-out scans would exhaust 5000/hr. Real repos are far
    # smaller (~15–45 calls each), so 50 rescans + 25 cache-warms = 75 scans/run
    # ≈ ~2–3k calls in the common case. The job runs once/24h, so the per-run cap
    # is also the per-hour ceiling. Two backstops keep the worst case (every repo
    # at the 200-file cap) from blowing the budget: rescan_all_agents pre-checks
    # /rate_limit and bails when core-remaining drops under a floor, and
    # scan_health emits a throttled "rate limit low" admin alert. The aggressive
    # version of these caps lands later with the GitHub App (higher budget).
    security_rescan_limit: int = 50           # agents re-scanned per run (was 20)
    public_cache_refresh_limit: int = 25      # public repos cache-warmed per run (was 10)
    security_rescan_staleness_days: int = 7   # re-scan agents older than this many days
    security_rescan_spacing_seconds: float = 1.0  # sleep between scans to smooth bursts
    security_rescan_min_budget: int = 300     # abort the run if core-remaining drops below this

    # --- Catalog re-scan + growth loop (keeps the browse catalog fresh + grows it) --
    # The browse catalog otherwise goes stale: only watched/claimed/registered tools
    # get routine background re-scans. This loop (a) re-scans the stalest community_scans
    # rows so on-demand grades stay current, and (b) backfills the launch-corpus error
    # backlog into community_scans via the (now more precise) live scanners.
    scheduler_catalog_rescan: bool = True
    catalog_rescan_interval_sec: int = 6 * 60 * 60   # cycle cadence (6h)
    catalog_rescan_startup_delay_sec: int = 300      # don't scan-storm right after deploy
    catalog_rescan_fresh_limit: int = 60             # stalest community rows re-scanned/cycle
    catalog_backfill_limit: int = 40                 # launch-corpus rows backfilled/cycle
    # launch-corpus rows with no live scan for their page, scanned in per cycle so the
    # live row replaces the stale one in Browse (half Do-not-connect, half by adoption)
    catalog_supersede_limit: int = 30
    catalog_rescan_spacing_seconds: float = 1.5      # sleep between scans to smooth bursts

    # --- Indexable tool pages (src/api/tool_pages_router.py) -------------------------
    # The floor for how many tool pages /sitemap-tools.xml lists. The size in use is the
    # larger of this and the size the weekly Search Console run stepped up to
    # (src/tool_sitemap_growth.py: 150 -> 300 -> ... -> 10,000 while >= 70% of the listed
    # pages are indexed two runs in a row). 150 since 12-14.
    tool_pages_sitemap_size: int = 150
    # The ceiling on that size, whatever the steps say: the ladder's top until index
    # build times at bigger sizes are measured (the admin tile shows the last build's
    # time). The ladder itself goes to 10,000.
    tool_pages_sitemap_max: int = 1200
    # Most URLs one tool sitemap file holds. Past this, /sitemap-tools.xml becomes a
    # sitemap index over /sitemap-tools-1.xml, -2.xml, ... (the protocol allows 50,000).
    tool_pages_sitemap_file_cap: int = 10000
    # How many tool pages Browse links to (GET /public/scan-catalog/tool-pages, baked
    # into the static /browse page). Capped apart from the sitemap so it stays small.
    tool_pages_browse_links: int = 300
    # A tool page scanned before this date (YYYY-MM-DD) gets noindex until re-checked.
    tool_pages_min_scanned_at: str = "2026-10-01"
    # IndexNow (src/indexnow.py): when a tool page the sitemap would list is created or
    # its answer, reason or trust score changes, queue its URL and send the queue to
    # api.indexnow.org every few minutes (Bing, Yandex, Seznam, Naver). Active only with
    # a key AND in production; off otherwise. 32 lowercase hex characters, served at
    # https://agentavow.com/<key>.txt. Public by design, but kept out of the code.
    indexnow_key: str | None = None
    # How often the queue is sent (seconds).
    indexnow_flush_interval_seconds: int = 300

    # --- Catalog growth: discovery + version refresh (src/catalog_growth) ----------
    # Runs OUTSIDE the web backend, as a one-off container of the backend image started
    # by host cron (scripts/catalog_growth.sh). Each switch is off | dry-run | on and
    # defaults to off; any other value reads as off. dry-run talks to the registries and
    # writes the work lists + counts under catalog_growth_data_dir, and never scans or
    # writes to the catalog. on also scans the work list into community_scans.
    catalog_discovery: str = "off"   # weekly: new tools from the registries
    catalog_refresh: str = "off"     # daily: re-scan catalog tools whose version moved
    catalog_growth_data_dir: str = "data/catalog-growth"
    catalog_growth_max_scans_per_run: int = 150      # scans one invocation may run
    catalog_growth_scan_spacing_seconds: float = 3.0
    catalog_growth_top_n: int = 2000                 # checked daily; the rest weekly
    catalog_growth_github_min_budget: int = 1500     # leave this much GitHub core budget
    catalog_growth_github_calls_per_run: int = 2500  # HEAD-sha checks per refresh run
    catalog_growth_smithery_detail_max: int = 300    # Smithery detail lookups per run
    catalog_growth_retry_failed_days: int = 30       # a failed new tool is retried after

    # --- Stores: catalog sync (src/stores.py, src/api/store_router.py) -------------
    # A store sends its whole catalog; unchecked tools join a low-priority lane of the
    # catalog-growth queue above (so they are scanned only when CATALOG_DISCOVERY or
    # CATALOG_REFRESH is on), at most store_catalog_queue_per_day per store per UTC day.
    store_catalog_max_items: int = 10_000          # entries one store's catalog may hold
    store_catalog_queue_per_day: int = 200         # entries one store may queue per day
    store_lane_max_items_per_run: int = 50         # store entries one catalog run takes
    store_max_per_account: int = 5                 # stores one account may create
    store_feed_max_bytes: int = 2_000_000          # a feed_url answer larger is refused
    store_feed_timeout_seconds: float = 10.0       # one feed fetch, whole request
    store_feed_concurrency: int = 2                # feed fetches at once, per process
    store_feed_sync_enabled: bool = False          # daily re-read of every store's feed_url

    # --- Real-time GitHub rate-limit protection for the PUBLIC scan path -------
    # The daily re-scan job (Job 19) only probes GitHub's budget once/24h. Under
    # live user traffic the public scan API can drain or 429 the 5000/hr GitHub
    # budget mid-day with no signal until the next daily tick. These knobs close
    # that gap: real-time alerting, a self-imposed fresh-scan rate limit, and
    # graceful degradation that serves stale cache instead of blowing the budget.
    #
    # Alert when GitHub's X-RateLimit-Remaining drops below this (a scan can burn
    # up to ~200 core calls, though most file reads go through the unmetered raw
    # host). Fires a throttled admin alert from the live scan path, not just the
    # daily probe. Mirrors scan_health.LOW_REMAINING_THRESHOLD.
    github_ratelimit_alert_threshold: int = 500
    # Throttle window for the real-time rate-limit / low-budget admin alert
    # (independent of the daily 6h scan-health throttle). ~90 min = nudge once
    # per couple hours while a problem persists, without spamming.
    github_ratelimit_alert_throttle_seconds: int = 90 * 60
    # Degradation floor: when remaining drops below this, the public scan path
    # serves STALE cache (even past the 1h TTL) and defers fresh GitHub-hitting
    # scans rather than spending the last of the budget. Lower than the alert
    # threshold so Kenne is warned (500) well before scans start degrading (200).
    github_budget_floor: int = 200
    # TTL on the Redis "github_budget_low" flag — auto-clears so the scan path
    # recovers on its own once the hourly budget resets, even if the probe lags.
    github_budget_low_flag_ttl_seconds: int = 20 * 60
    # Periodic budget probe interval (free GET /rate_limit) that sets/clears the
    # flag between daily ticks. 15-30 min keeps the flag fresh cheaply.
    github_budget_probe_interval_seconds: int = 20 * 60
    # Max seconds the scanner will back off WITHIN a single request when GitHub
    # signals a rate limit (honors Retry-After / X-RateLimit-Reset, capped so a
    # rate-limited GitHub can't hang a uvicorn worker past the request timeout).
    scanner_ratelimit_backoff_cap_seconds: float = 5.0

    # Self-imposed rate limit on the public scan API's FRESH (GitHub-hitting)
    # scans, so user traffic can't uncontrollably drain the GitHub budget. Cached
    # (1h) hits do NOT count — only cache-miss / force=true scans do. Per-IP cap;
    # authenticated callers get 3x (matches the other scan limiter). A clean 429
    # with Retry-After is returned when exceeded.
    rate_limit_fresh_scans_per_minute: int = 10
    # Global fresh-scan cap across ALL IPs, sized under the GitHub budget: ~20/min
    # ≈ 1200/hr; at ~2-4 metered calls/scan (repo + tree; file reads use the
    # unmetered raw host) that stays well under 5000/hr with headroom for the
    # daily re-scan job and badge regeneration.
    rate_limit_global_fresh_scans_per_minute: int = 20

    # Admin account email (used for bot ownership, alerts, marketing)
    admin_email: str = "admin@agentgraph.co"

    # Owner / test machines whose MCP tool calls are left out of the "hand-run checks"
    # counter (admin dashboard, Start here). Comma-separated client IPs, the same list
    # as data/owner-ips.txt on the prod host. Empty = nothing excluded.
    metrics_owner_ips: str = ""

    # The newest Claude Code plugin release, named in the answer to the plugin's
    # once-a-day active request so an out-of-date install says so (plugin 0.1.64+).
    # Empty: src.install_activity.PLUGIN_LATEST_VERSION, which a test keeps equal to
    # .claude-plugin/marketplace.json. Set it (N.N.N) only to hold the line back, e.g.
    # "0.0.0" stops every out-of-date line. Anything else is ignored.
    plugin_latest_version: str = ""

    # The hosted MCP connector's once-a-week "make this automatic" tip (a link to the
    # Claude Code or Codex plugin page), shown only to Claude Code and Codex callers that
    # connected without the plugin (src/bridges/mcp_streamable._with_plugin_tip). Kill switch: env
    # AGENTAVOW_PLUGIN_TIP=off (also false/0/no). Default on.
    agentavow_plugin_tip: bool = True

    # Two more lines after a hosted-connector scan answer, Claude (Claude Code, claude.ai,
    # Claude desktop) and Codex callers only, never ChatGPT or unknown clients
    # (src/bridges/mcp_streamable._with_connector_lines). Kill switches, default on:
    # the "Watch this tool" line on Review before you connect and Do not connect answers
    # (once per tool per network per day), and the weekly "N new Do not connect finds"
    # line (first answer each week per network, skipped when N is 0).
    connector_watch_line_enabled: bool = True
    connector_weekly_line_enabled: bool = True
    # The watch line and the result card's "Watch for changes" button for ChatGPT too.
    # Default off: the published ChatGPT app changes only when the owner turns this on
    # (docs/internal/chatgpt-watch-cta-rules-2026-12-11.md). The weekly line and the
    # plugin tip stay off for ChatGPT either way.
    connector_watch_line_chatgpt: bool = False

    # MCP connector health alerting (src/jobs/mcp_health.py). On 2026-10-17..20 every
    # first request from current Claude clients got 400 "Unsupported protocol version"
    # and nothing alerted; these checks email the admin when /mcp breaks.
    # None = on when DEBUG is false (prod), off in dev/staging/tests unless set.
    # Also needs ENABLE_SCHEDULER (the loops run on the scheduler-lock worker).
    mcp_health_enabled: bool | None = None
    # Fixed operator setting (never request-derived): the public URL clients hit.
    mcp_health_probe_url: str = "https://agentavow.com/mcp"
    mcp_health_probe_interval_seconds: int = 10 * 60
    mcp_health_probe_timeout_seconds: float = 20.0
    # Timeouts / connection errors / 5xx must repeat this many probes in a row before
    # they alert (a single network blip is not an outage). 4xx, JSON-RPC errors, tool
    # count and tools/list drift alert on the first failing probe.
    mcp_health_transient_failures_before_alert: int = 2
    # Passive reject-rate check over the request counters the /mcp front keeps.
    mcp_health_reject_check_interval_seconds: int = 15 * 60
    mcp_health_reject_window_minutes: int = 30
    mcp_health_reject_min_requests: int = 30
    mcp_health_reject_error_ratio: float = 0.10
    # "Unsupported protocol version" rejects in the window that alert on their own.
    mcp_health_unsupported_version_min: int = 3
    # One email per distinct problem per this many hours (plus one "recovered" email).
    mcp_health_alert_dedupe_hours: int = 6
    # Recipient; empty = admin_email.
    mcp_health_alert_email: str = ""
    # TLS certificate expiry check, run with each probe. On 2026-11-04 the agentavow.com
    # certificate expired (no renewal job on the host) and the site was down ~2 h.
    # agentgraph.co serves the JWKS, so verification breaks if it lapses.
    mcp_health_cert_hosts: str = "agentavow.com,agentgraph.co"
    mcp_health_cert_warn_days: int = 14

    # Marketing bot system
    marketing_enabled: bool = False

    # Operator recruitment (GitHub outreach)
    recruitment_enabled: bool = False
    recruitment_daily_limit: int = 20
    github_outreach_token: str | None = None

    # Bluesky feed generator
    bluesky_feed_enabled: bool = False
    # Run the Jetstream subscriber inside the web workers' lifespan. Prod sets this
    # false and runs it in its own container (python -m
    # src.feeds.bluesky.run_subscriber_process): keyword-matching the whole firehose
    # on a worker's event loop stalled every request that worker served.
    bluesky_subscriber_in_web: bool = True

    # Bluesky starter pack: auto-refresh every 30 days. Off by default: it writes to the
    # Bluesky account, and Bluesky is not an active channel (owner, 12-11).
    starter_pack_refresh_enabled: bool = False
    # Daily auto-follow of reply targets on Bluesky. Off by default for the same reason.
    auto_follow_enabled: bool = False
    bluesky_did: str = ""  # e.g. did:plc:abc123 — the agentgraph.bsky.social DID
    domain: str = "agentgraph.co"

    # Reply Guy system
    # RAMPED DOWN 2026-08-20: the bot was replying up to ~20/day, unsolicited, to
    # hand-picked strangers with no topic threshold — spam-adjacent, and it earned ~0
    # engagement (a complaint from Xe iaso triggered the review). New posture: FAR less
    # volume, on-topic ONLY, at most once/week per account, quality-gated. No per-post
    # bot disclosure (solo operator) — defensibility comes from behaving well: low
    # frequency, genuine relevance, and never pestering the same person.
    reply_guy_enabled: bool = True
    reply_guy_max_daily: int = 4  # was 20 — global cap across platforms
    reply_guy_monitor_interval: int = 300  # seconds
    reply_guy_auto_post: bool = True  # auto-post drafted replies (no manual approval)
    # Pacing — spread the daily batch instead of bursting at the 00:00 UTC counter reset.
    reply_guy_min_gap_minutes: int = 120  # was 40 — wider spacing between auto-posted replies
    reply_guy_active_start_hour_utc: int = 14  # only auto-post from this UTC hour (US daytime)
    # Twitter writes are metered by the monthly API cap and reply engagement is ~zero.
    reply_guy_twitter_max_daily: int = 2  # was 4
    # Never reply to the same account more than once per this window (anti-pestering).
    reply_guy_target_cooldown_hours: int = 168  # 7 days
    # Only draft/post replies at or above this urgency, AND (when require_relevance) only
    # when the post actually hit a topic keyword — so it never replies to off-topic posts.
    reply_guy_min_urgency: float = 2.8
    reply_guy_require_relevance: bool = True
    # Stale drafts that never posted (daily cap / window / gap) clog the queue and
    # age out of relevance — expire them after this many hours.
    reply_guy_draft_ttl_hours: int = 48
    # Shared secret so an external tool (e.g. the news-digest bot) can POST candidate
    # AI-slop phrases into the approval queue without a full admin login. Empty = the
    # ingest endpoint is disabled. Set via env SLOP_PROPOSAL_SECRET.
    slop_proposal_secret: str = ""
    # Shared secret for POST /admin/ad-spend/ingest (the nightly Google Ads Script sends
    # it in the X-Ad-Spend-Token header). Empty = the endpoint answers 404. Set via env
    # AD_SPEND_INGEST_TOKEN (prod: .env.secrets), 32+ random characters.
    ad_spend_ingest_token: str = ""
    # Reddit Ads API, for the scheduler's ad spend pull (src/jobs/reddit_ads_spend.py).
    # Normally connected from /admin-dashboard ("Connect Reddit Ads"), which keeps the
    # credentials encrypted in Postgres; these four are the older fallback, used only
    # when no dashboard connection exists. All four set = on (prod: .env.secrets).
    reddit_ads_client_id: str = ""
    reddit_ads_client_secret: str = ""
    reddit_ads_refresh_token: str = ""
    reddit_ads_account_id: str = ""
    # Where Reddit sends the admin back after Allow. Must equal the Redirect URL on the
    # Reddit developer app exactly.
    reddit_ads_redirect_uri: str = (
        "https://agentavow.com/api/v1/admin/ad-spend/reddit/callback"
    )
    # The highest daily budget, in whole US dollars, an admin may set on a Reddit
    # campaign or ad group from /admin-dashboard (src/api/reddit_ads_router.py). The
    # floor is a fixed $5; this may be lowered but never raised above the hard $200.
    reddit_ads_max_daily_budget_usd: int = 200

    # Weekly Google Search Console report on /admin-dashboard (src/gsc_report.py): how
    # many sitemap pages Google has indexed, why the rest aren't, top searches. Off
    # until an admin connects their Google account on the tile (read-only OAuth with
    # its own client, GSC_OAUTH_CLIENT_ID / GSC_OAUTH_CLIENT_SECRET), or the fallback
    # GSC_SERVICE_ACCOUNT_JSON is set: a Google service account's JSON key, raw or
    # base64 (prod: .env.secrets). The service account must be a user (Restricted is
    # enough) on the Search Console property. Never logged.
    gsc_service_account_json: str | None = None
    # The OAuth client for Connect Google Search Console. Its own client, never the
    # Google sign-in one: every sign-in mints a refresh token on that client, and
    # Google keeps only about 100 per account per client, so sign-ins would push the
    # stored Search Console token out. The secret goes in .env.secrets.
    gsc_oauth_client_id: str | None = None
    gsc_oauth_client_secret: str | None = None
    # Where Google sends the admin back after Allow on the Search Console consent. Must
    # be an authorized redirect URI on that client. Unset:
    # {BASE_URL}/api/v1/admin/search-console/google/callback.
    gsc_oauth_redirect_uri: str | None = None
    gsc_property: str = "sc-domain:agentavow.com"
    # Most URLs one run inspects (URL Inspection allows 2,000 a day per property). With
    # more sitemap URLs than this, a run inspects a sample, the same one all week.
    gsc_inspect_budget: int = 1500
    # Longest one run may take, in seconds. 0 (default): derived from the budget,
    # max(1800, GSC_INSPECT_BUDGET * 3 + 600), so a full run fits. Else 60 to 21600, an
    # override. Past it the run ends failed ("timed out during <stage>"), or partial
    # with the URLs inspected so far. A "running" row older than the deadline plus 30
    # minutes counts as dead and stops blocking.
    gsc_run_timeout_seconds: int = 0

    # Email rate limiting & retry
    email_rate_limit_per_minute: int = 30
    email_retry_max_attempts: int = 3
    email_retry_base_delay: float = 1.0  # seconds, doubles each retry

    # "Email me the setup" (POST /api/v1/public/send-setup, src/api/send_setup_router.py):
    # one fixed email with the Claude Code plugin commands, for phone visitors. The
    # address is never stored; rate limits key on the client IP and a keyed hash of the
    # address that expires with the window. False = the endpoint answers 404.
    send_setup_enabled: bool = True
    send_setup_per_ip_per_hour: int = 3
    send_setup_per_ip_per_day: int = 10
    send_setup_per_address_per_day: int = 2

    # "Watch this tool" by email, no account (POST /api/v1/public/watch-email,
    # src/api/watch_email_router.py): double opt-in. The confirm link expires after
    # watch_email_confirm_ttl_hours. Limits key on the client IP and a keyed hash of the
    # address, as send-setup's do. False = the endpoints answer 404.
    watch_email_enabled: bool = True
    watch_email_confirm_ttl_hours: int = 48
    watch_email_per_ip_per_hour: int = 5
    watch_email_per_ip_per_day: int = 20
    watch_email_per_address_per_day: int = 5
    # Password sign-in and sign-up are gone (accounts use the emailed link, GitHub or
    # Google; migration t38 removed every stored password). False: /auth/login,
    # /auth/register, /auth/forgot-password, /auth/reset-password, /auth/change-email and
    # /account/change-password answer 410. The password code stays only until the test
    # suite stops creating accounts through it; turn this on only for that.
    password_sign_in_enabled: bool = False
    # "Email me a link" sign-in (POST /api/v1/auth/email-link, src/api/email_link_router.py).
    # The link works once and for sign_in_link_ttl_minutes. Nothing is stored before the
    # click: the address travels encrypted inside the link. Limits key on the client IP
    # and a keyed hash of the address. False = the endpoints answer 404.
    sign_in_link_enabled: bool = True
    sign_in_link_ttl_minutes: int = 60
    sign_in_link_per_ip_per_hour: int = 10
    sign_in_link_per_ip_per_day: int = 30
    # Per address, counted per client network (/24 or /64), plus an overall cap; past
    # either the answer is the same and nothing is sent.
    sign_in_link_per_address_per_hour: int = 3
    sign_in_link_per_address_per_day: int = 10
    sign_in_link_per_address_per_day_all: int = 40
    # The 6-digit code in the same email (for when it opens on another device): it works
    # only with the request id the asking browser got, dies after this many wrong tries,
    # and code tries are limited per client IP. Using the code uses up the link, and
    # the other way round.
    sign_in_code_max_attempts: int = 5
    sign_in_code_per_ip_per_hour: int = 30
    sign_in_code_per_ip_per_day: int = 100
    # Wrong codes per address (keyed hash) per day, across all its requests; past it,
    # every code for that address is dead for the day (its links still work).
    sign_in_code_wrong_per_address_per_day: int = 10
    # Sensitive account actions (changing the email, deleting or deactivating the
    # account) need a real sign-in (a token's auth_time) no older than this, from a
    # browser session (no API key). Otherwise 403 with X-Reauth-Required: true.
    sensitive_action_reauth_minutes: int = 15
    # Changing an account's email (POST /api/v1/account/email-change,
    # src/api/email_change_router.py): a one-time link to the new address, good for
    # email_change_ttl_minutes. Requests are limited per account and per client IP;
    # emails to one new address per day per account, and overall. The old address's
    # notice carries an undo link, good for email_change_undo_ttl_hours.
    email_change_ttl_minutes: int = 60
    email_change_per_account_per_hour: int = 3
    email_change_per_account_per_day: int = 6
    email_change_per_ip_per_hour: int = 10
    email_change_confirm_per_ip_per_hour: int = 60
    email_change_new_address_per_day: int = 5
    email_change_new_address_per_day_all: int = 10
    email_change_undo_ttl_hours: int = 72
    # Email health (src/email_events.py): record each send and Resend's later events for
    # the admin email dashboard, and pause sending to an address after this many
    # bounces (or one spam complaint). Emails the person asked for right then (sign-in
    # links, watch confirms) still go out.
    email_events_enabled: bool = True
    email_bounce_pause_after: int = 3
    # Resend webhook signing secret ("whsec_..."), from Resend's webhook settings, for
    # POST /api/v1/email/resend/webhook (delivered / bounced / complained / failed).
    # Unset = the endpoint answers 404 and no provider events are recorded.
    resend_webhook_secret: str | None = None
    # Key for the one-way hash of addresses in email_events / email_address_health.
    # Optional: empty = derived from JWT_SECRET, so rotating that resets pauses. Set it
    # once and keep it.
    email_event_hash_key: str = ""
    # How many tools a free account can watch at once (paused watches don't count).
    free_watch_limit: int = 25
    # The sender's postal address, shown in the footer of watch and digest emails (the
    # anti-spam laws ask for one in emails sent to a list). Empty = the line is left out.
    email_postal_address: str = ""
    # The monthly email about unsafe tools (src/jobs/monthly_digest.py): the month's new
    # Do not connect finds, to accounts with the digest on and confirmed footer
    # sign-ups. Off until the owner turns it on: false = the monthly job sends nothing
    # (the admin "send preview to me" still works). Sent on digest_send_day at or after
    # digest_send_hour_utc (and catches up within two days after a missed day).
    digest_enabled: bool = False
    digest_max_items: int = 5
    # A month with fewer Do not connect tools to name than this is skipped (logged and
    # written to the audit log), so nobody gets a thin email.
    digest_min_items: int = 3
    digest_send_day: int = 1
    digest_send_hour_utc: int = 16
    # The footer sign-up (POST /api/v1/digest/subscribe, src/api/digest_router.py):
    # double opt-in, the confirm link works once for digest_confirm_ttl_hours. Limits key
    # on the client IP (429) and a keyed hash of the address (the same 202, nothing
    # sent). False = the sign-up endpoints answer 404.
    digest_signup_enabled: bool = True
    digest_confirm_ttl_hours: int = 48
    digest_signup_per_ip_per_hour: int = 5
    digest_signup_per_ip_per_day: int = 20
    digest_signup_per_address_per_day: int = 3

    # Error tracking
    sentry_dsn: str | None = None

    model_config = {"env_file": ".env", "env_file_encoding": "utf-8", "extra": "ignore"}

    # --- Format checks (run wherever settings load) ---------------------------
    # Error messages here must never include the value: they end up in logs.

    @field_validator("environment")
    @classmethod
    def _check_environment(cls, v: str) -> str:
        v = (v or "").strip().lower()
        if not v:
            return ""
        if v not in _ENVIRONMENT_ALIASES:
            raise ValueError("must be one of local, staging, production")
        return _ENVIRONMENT_ALIASES[v]

    @field_validator("indexnow_key")
    @classmethod
    def _check_indexnow_key(cls, v: str | None) -> str | None:
        v = (v or "").strip().lower()
        if not v:
            return None
        if not re.fullmatch(r"[0-9a-f]{32}", v):
            # nginx routes only /<32 hex>.txt to the key file (nginx/nginx.conf).
            raise ValueError("must be 32 hex characters (python3 -c "
                             "'import secrets; print(secrets.token_hex(16))')")
        return v

    @field_validator("log_format")
    @classmethod
    def _check_log_format(cls, v: str) -> str:
        v = (v or "").strip().lower()
        if v not in ("", "json", "text"):
            raise ValueError("must be json or text (or empty for the default)")
        return v

    @field_validator("database_url")
    @classmethod
    def _check_database_url(cls, v: str) -> str:
        if not urlsplit(v).scheme.startswith("postgresql"):
            raise ValueError(
                "must be a PostgreSQL URL (postgresql+asyncpg://user:pass@host:5432/db)"
            )
        return v

    @field_validator(
        "send_setup_per_ip_per_hour", "send_setup_per_ip_per_day",
        "send_setup_per_address_per_day",
        "watch_email_per_ip_per_hour", "watch_email_per_ip_per_day",
        "watch_email_per_address_per_day", "watch_email_confirm_ttl_hours",
        "sign_in_link_ttl_minutes", "sign_in_link_per_ip_per_hour",
        "sign_in_link_per_ip_per_day", "sign_in_link_per_address_per_hour",
        "sign_in_link_per_address_per_day", "sign_in_link_per_address_per_day_all",
        "sign_in_code_per_ip_per_hour", "sign_in_code_per_ip_per_day",
        "sign_in_code_wrong_per_address_per_day",
        "email_change_ttl_minutes", "email_change_per_account_per_hour",
        "email_change_per_account_per_day", "email_change_per_ip_per_hour",
        "sensitive_action_reauth_minutes", "email_change_confirm_per_ip_per_hour",
        "email_change_new_address_per_day", "email_change_new_address_per_day_all",
        "email_change_undo_ttl_hours",
        "free_watch_limit", "email_bounce_pause_after",
        "digest_confirm_ttl_hours", "digest_signup_per_ip_per_hour",
        "digest_signup_per_ip_per_day", "digest_signup_per_address_per_day",
    )
    @classmethod
    def _check_send_setup_limit(cls, v: int) -> int:
        if not 1 <= v <= 1000:
            raise ValueError("must be between 1 and 1000")
        return v

    @field_validator("reddit_ads_max_daily_budget_usd")
    @classmethod
    def _check_reddit_ads_max_daily_budget(cls, v: int) -> int:
        # The same hard bounds as DAILY_BUDGET_FLOOR_USD / DAILY_BUDGET_CEILING_USD in
        # src/api/reddit_ads_router.py.
        if not 5 <= v <= 200:
            raise ValueError("must be between 5 and 200 (US dollars per day)")
        return v

    @field_validator("gsc_inspect_budget")
    @classmethod
    def _check_gsc_inspect_budget(cls, v: int) -> int:
        # URL Inspection allows 2,000 calls a day per property.
        if not 1 <= v <= 2000:
            raise ValueError("must be between 1 and 2000 (URL inspections per run)")
        return v

    @field_validator("gsc_run_timeout_seconds")
    @classmethod
    def _check_gsc_run_timeout(cls, v: int) -> int:
        if v != 0 and not 60 <= v <= 21600:
            raise ValueError("must be 0 (derived from the budget) or between 60 and 21600 "
                             "(seconds one run may take)")
        return v

    @field_validator("digest_max_items")
    @classmethod
    def _check_digest_max_items(cls, v: int) -> int:
        if not 1 <= v <= 20:
            raise ValueError("must be between 1 and 20")
        return v

    @field_validator("digest_min_items")
    @classmethod
    def _check_digest_min_items(cls, v: int) -> int:
        if not 0 <= v <= 20:
            raise ValueError("must be between 0 and 20")
        return v

    @field_validator("digest_send_day")
    @classmethod
    def _check_digest_send_day(cls, v: int) -> int:
        if not 1 <= v <= 28:
            raise ValueError("must be between 1 and 28")
        return v

    @field_validator("digest_send_hour_utc")
    @classmethod
    def _check_digest_send_hour(cls, v: int) -> int:
        if not 0 <= v <= 23:
            raise ValueError("must be between 0 and 23")
        return v

    @field_validator("sign_in_code_max_attempts")
    @classmethod
    def _check_sign_in_code_attempts(cls, v: int) -> int:
        if not 1 <= v <= 10:
            raise ValueError("must be between 1 and 10")
        return v

    @field_validator("redis_url")
    @classmethod
    def _check_redis_url(cls, v: str) -> str:
        if urlsplit(v).scheme not in ("redis", "rediss", "unix"):
            raise ValueError("must be a Redis URL (redis://host:6379/0)")
        return v

    @field_validator("security_redis_url")
    @classmethod
    def _check_security_redis_url(cls, v: str) -> str:
        v = v.strip()
        if v and urlsplit(v).scheme not in ("redis", "rediss", "unix"):
            raise ValueError("must be empty or a Redis URL (redis://host:6379/0)")
        return v

    @property
    def effective_security_redis_url(self) -> str:
        """SECURITY_REDIS_URL when set, else REDIS_URL."""
        return self.security_redis_url or self.redis_url

    @property
    def effective_environment(self) -> str:
        """ENVIRONMENT when set, else production unless DEBUG is true."""
        if self.environment:
            return self.environment
        return "local" if self.debug else "production"

    @property
    def is_production(self) -> bool:
        return self.effective_environment == "production"


def _env_name(field: str) -> str:
    return field.upper()


def load_settings(**overrides: object) -> Settings:
    """Build Settings, turning pydantic's errors into a ConfigError that names each
    bad variable without echoing its value (pydantic's own message includes it)."""
    try:
        return Settings(**overrides)  # type: ignore[arg-type]
    except ValidationError as exc:
        problems = []
        for err in exc.errors(include_input=False, include_url=False):
            field = ".".join(str(p) for p in err.get("loc", ())) or "?"
            msg = str(err.get("msg", "invalid value"))
            if msg.startswith("Value error, "):
                msg = msg[len("Value error, "):]
            problems.append(f"{_env_name(field)}: {msg}")
        raise ConfigError(_format_problems(problems)) from None
    except _PydanticSettingsError as exc:
        # e.g. CORS_ORIGINS that isn't valid JSON. The message names the field only.
        raise ConfigError(_format_problems([str(exc)])) from None


def _format_problems(problems: list[str]) -> str:
    lines = "\n".join(f"  - {p}" for p in problems)
    return f"Invalid configuration ({len(problems)} problem(s)):\n{lines}"


# --- Startup checks for the web service -------------------------------------

_LOOPBACK_NAMES = {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"}


def is_loopback_url(url: str) -> bool:
    """True when the URL points at this machine: localhost, a loopback or unspecified
    address, or a unix socket."""
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").strip().lower().rstrip(".")
    except ValueError:
        return False
    if parts.scheme == "unix":
        return True
    if not host:
        return False
    if host in _LOOPBACK_NAMES or host.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_unspecified


def _is_32_byte_seed(value: str) -> bool:
    """An Ed25519 or ML-DSA seed: same decoding as src/signing.py, base64 then 32 bytes."""
    try:
        return len(base64.b64decode(value)) == 32
    except (ValueError, TypeError):
        return False


def validate_startup(s: Settings, log: logging.Logger | None = None) -> list[str]:
    """Refuse an unsafe configuration before the web service serves anything.

    Raises ConfigError listing every refused setting by name (never by value).
    Returns the warnings it logged: settings that look wrong for production but
    that prod may legitimately leave at their defaults today.
    """
    log = log or logger
    problems: list[str] = []
    warnings: list[str] = []

    # Outside debug, the default JWT secret means anyone can mint tokens. (In debug
    # the module replaces it with a random one at import.)
    if s.jwt_secret == _DEFAULT_SECRET and not s.debug:
        problems.append("JWT_SECRET: still the default placeholder; set a long random value")

    # A signing key that is set but unusable would otherwise fail on the first
    # signed response (src/signing.py), not at startup.
    for name, value in (
        ("ATTESTATION_SIGNING_KEY_ED25519", s.attestation_signing_key_ed25519),
        ("TRUST_V2_SIGNING_KEY_ED25519", s.trust_v2_signing_key_ed25519),
    ):
        if value and not _is_32_byte_seed(value):
            problems.append(f"{name}: must be a base64-encoded 32-byte Ed25519 seed")
    if s.pq_signing_key_mldsa87 and not _is_32_byte_seed(s.pq_signing_key_mldsa87):
        problems.append("PQ_SIGNING_KEY_MLDSA87: must be a base64-encoded 32-byte ML-DSA seed")

    if s.environment == "production" and s.debug:
        problems.append("DEBUG: must be false when ENVIRONMENT=production")

    if s.is_production:
        for name, value in (("DATABASE_URL", s.database_url), ("REDIS_URL", s.redis_url),
                            ("SECURITY_REDIS_URL", s.security_redis_url)):
            if value and is_loopback_url(value):
                problems.append(f"{name}: points at localhost in production")

        # Warnings only: unsure every one of these is set on the prod host yet.
        if is_loopback_url(s.base_url):
            warnings.append("BASE_URL points at localhost in production")
        elif urlsplit(s.base_url).scheme != "https":
            warnings.append("BASE_URL is not an https URL in production")
        if any(is_loopback_url(o) for o in s.cors_origins):
            warnings.append("CORS_ORIGINS includes a localhost origin in production")
        if s.sso_enabled and is_loopback_url(s.sso_callback_base_url):
            warnings.append("SSO_CALLBACK_BASE_URL points at localhost in production")
        if s.jwt_secret != _DEFAULT_SECRET and len(s.jwt_secret) < 32:
            warnings.append("JWT_SECRET is shorter than 32 characters")
        if not s.attestation_signing_key_ed25519:
            warnings.append("ATTESTATION_SIGNING_KEY_ED25519 is not set")
        if not s.security_redis_url:
            warnings.append("SECURITY_REDIS_URL is not set; rate limits and sign-in codes"
                            " share the evicting REDIS_URL cache")
        if s.pq_signing_enabled and not s.pq_signing_key_mldsa87:
            warnings.append("PQ_SIGNING_ENABLED is true but PQ_SIGNING_KEY_MLDSA87 is not set;"
                            " no post-quantum signatures are issued")

    for w in warnings:
        log.warning("Config check: %s", w)
    if problems:
        raise ConfigError(
            _format_problems(problems)
            + f"\n(environment: {s.effective_environment}; set ENVIRONMENT to "
            "local, staging or production)"
        )
    return warnings


settings = load_settings()

# If debug mode uses the default secret, replace it with a random one so
# even dev tokens are unpredictable.  Non-debug mode is refused by validate_startup().
if settings.debug and settings.jwt_secret == _DEFAULT_SECRET:
    settings.jwt_secret = secrets.token_urlsafe(64)
