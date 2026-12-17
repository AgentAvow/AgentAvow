# Refactor candidates: files over 1,500 lines

Produced for #414 on 2026-12-15 from `main` (code files: .py, .ts, .tsx, .js). Line counts include comments and docstrings. A listed file is a candidate, not a mandate: split it when work in that file is next planned, one area per PR, with behaviour unchanged and tests passing before and after.

Regenerate the list:

```bash
git ls-files '*.py' '*.ts' '*.tsx' '*.js' | xargs wc -l | awk '$1 > 1500 && $2 != "total"' | sort -rn
```

| Lines | File | Suggested split |
| ---: | --- | --- |
| 12,710 | `src/scanner/scan.py` | Follow the approved plan in #415: a `src/scanner/static/` package split by detection category (exec, exfiltration, secrets, install hooks, prompt injection, dependencies), with `scan.py` kept as the orchestrator and compatibility re-exports. |
| 5,363 | `src/api/public_scan_router.py` | Split by surface: repo scans, package scans (`/package/...`), MCP endpoint scans, badges/cards/verdict views, and the capture/history helpers (`_capture_community_scan`, `_record_scan_history`) into a `public_scan/` package with one router per file. |
| 4,679 | `plugins/agentavow-trust/scripts/agentavow_pre_install.py` | Split into a package beside the script: MCP-add parsing (claude/codex/gemini/grok), package-install parsing, own-files guard (the shell reader), and the dev-server warning; keep the hook entry point thin. Must keep `integrations/claude-code/` byte-identical, so move both copies together. |
| 4,679 | `integrations/claude-code/agentavow_pre_install.py` | Byte-identical copy of the plugin script; follows its split (or becomes a generated copy). |
| 4,266 | `plugins/agentavow-trust/scripts/agentavow_precheck.py` | Split target resolution (MCP config readers), the scan client and response reducer (`_scan`, `_verdict`), the signed-grade cache, and the session-start summary into modules. |
| 4,266 | `integrations/claude-code/agentavow_precheck.py` | Byte-identical copy of the plugin script; follows its split. |
| 3,639 | `src/bridges/mcp_streamable.py` | Separate the transport (Streamable HTTP session handling) from the tool implementations and the response shapers. |
| 3,190 | `src/scanner/printed_hint.py` | Split the shell/JS/Python readers (how each language prints an install hint) from the shared classifier. |
| 3,093 | `src/models.py` | One module per domain under `src/models/` (entities and auth, scans and catalog, marketplace and payments, marketing, watches and alerts), re-exported from `src/models/__init__.py` so imports don't change. |
| 2,882 | `web/src/rebrand/pages/Check.tsx` | Extract the result card, findings list, advisory and coverage panels, and the input form into components under `rebrand/components/check/`. |
| 2,521 | `src/jobs/scheduler.py` | Move each loop next to its job (`src/jobs/<job>.py` already holds most of the work); keep `scheduler.py` to the lock and the task registry. |
| 2,452 | `plugins/agentavow-trust/scripts/agentavow_pretool_gate.py` | Split the allow-list and confirmation codes, the per-call answer lookup, and the definition-drift check. |
| 2,452 | `integrations/claude-code/agentavow_pretool_gate.py` | Byte-identical copy of the plugin script; follows its split. |
| 2,319 | `tests/test_agentavow_pre_install.py` | Split by the hook's concern (server adds, package installs, own-files guard, hosts), following the script's split. |
| 2,300 | `src/api/admin_router.py` | Split by admin area: trust and moderation, growth and analytics, cleanup and maintenance, rate limits and audit logs. |
| 2,145 | `src/api/scan_catalog_router.py` | Separate Browse/catalog reads, the community-row cache and refill, and percentile/stat endpoints. |
| 2,142 | `integrations/docker-mcp-gateway/agentavow_docker_gate.py` | Split gateway config parsing, the answer lookup, and the decision/report output. |
| 2,072 | `tests/test_docker_mcp_gate.py` | Split along the gate's split. |
| 2,002 | `src/scanner/credential_flow.py` | Split the source finders (env, files, helpers) from the sink/flow tracker and the vendor-endpoint allow rules. |
| 1,974 | `src/api/tool_pages_router.py` | Separate the HTML tool pages from the sitemap endpoints. |
| 1,971 | `src/scanner/skill_key_flow.py` | Split the SKILL.md readers from the key-flow analysis, as `credential_flow.py` would be. |
| 1,957 | `src/scanner/npm_scripts.py` | Split lifecycle-hook analysis, the known-tool tables, and the host allowlist parsing. |
| 1,926 | `src/api/marketplace_router.py` | Separate listings/search from payments (Stripe checkout, payment status, webhooks). |
| 1,836 | `src/api/jwks_router.py` | Most of the file is large inline conformance vectors (webhook, CTE, action-ref near-miss, CTEF error codes, interop test vectors), not key handling. Move the vector endpoints and their data out of the key routes (`/.well-known/jwks.json` and key revocations). |
| 1,778 | `src/scanner/artifact_scan.py` | Split per artifact type (npm tarball, wheel/sdist, crate) behind a shared file-selection core. |
| 1,763 | `scripts/seed_staging.py` | Move the fixture data to JSON/YAML files and keep the script to loading them. |
| 1,733 | `src/scanner/artifact_fetch.py` | Split per registry (npm, PyPI, crates, Docker) behind a shared download/size-cap core. |
| 1,689 | `web/src/rebrand/pages/AdminDashboard.tsx` | One component per dashboard panel (ads, installs, scans, growth). |
| 1,670 | `web/src/pages/Profile.tsx` | Extract the profile header, activity feed, and settings tabs into components. |
| 1,663 | `src/bridges/mcp_handler.py` | Separate the JSON-RPC dispatch from the tool handlers. |
| 1,656 | `src/api/metrics_dashboard_router.py` | Group the metric endpoints by dashboard section, with the shared query helpers in a service module. |
| 1,647 | `web/src/pages/BotOnboarding.tsx` | One component per onboarding step. |
| 1,608 | `src/api/feed_router.py` | Separate the feed and leaderboard reads from the posting/interaction writes. |
| 1,599 | `sdk/js/src/gate.ts` | Split the policy evaluation, the attestation verification, and the transport. |
| 1,516 | `scripts/seed_production.py` | As `seed_staging.py`: data files plus a small loader. |
| 1,502 | `src/api/marketing_router.py` | Separate drafts and proposals, digests and recaps, and the trigger endpoints. |

Notes:

- `integrations/claude-code/agentavow_*.py` are byte-identical copies of the plugin scripts (AGENTS.md, plugin version bumps). Split them together, or generate the copies.
- `src/scanner/scan.py` has an approved plan (#415). Docs for the scanner package should describe that split, not the file as it stands (#414).
