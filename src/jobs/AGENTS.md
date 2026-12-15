# src/jobs: background jobs and the scheduler

Read the root `AGENTS.md` first; this file adds what is specific to this folder.

## Purpose
Periodic and background work: trust recompute, watch re-scans and alerts, health
probes (`mcp_health.py`, `scan_health.py`, `api_health_check.py`), behavioral sandbox
backfill and eval, daily metrics, marketing syncs, and the webhook worker.
`scheduler.py` starts the loops in the process that holds the Redis scheduler lock.

## Public surface
- `start_scheduler()` (called from the app lifespan) and each job's entry function.
- Settings in `src/config.py` gate jobs (`*_enabled`, intervals, limits); every new
  setting is documented in `.env.example` (`tests/test_settings.py` checks it).

## Rules
- A job is off or capped by a setting until the owner turns it on; new jobs default to
  off when they act on production data or send email.
- Fail-open per tick: catch, log and keep the loop alive; never let one bad tick kill
  the loop. Alert the admin through the existing throttled helpers, not by raising.
- Jobs run only in the lock holder. Give each loop a task name and, if it can be started
  twice, guard it like the MCP health tasks do.
- Put a job's logic in its own module; keep `scheduler.py` to registration (it is on
  `docs/refactor-candidates.md`).

## Verify a change
- The job's own tests (`tests/test_<job>*.py`, e.g. `tests/test_behavioral_eval_job.py`).
- `make test-unit`; jobs that touch the database also need the test database.
