# Vulnerability watch: from announcement to protection in minutes

- **Status:** Design agreed (Kenne's answers 2026-12-14, below); asked for by the Admiral (2026-12-14). Tracking: #689.
- **Goal:** when a new vulnerability or malware campaign is announced, AgentAvow users are protected within minutes for data-only changes, and a reviewed PR is open within hours for anything that needs new detection logic.

## What exists today

| Piece | What it does | Gap |
|---|---|---|
| OSV lookup at scan time (`src/scanner/supply_chain.py`) | Every scan asks OSV live, so a new CVE or `MAL-` record counts on the **next scan** with no code change. | Stored answers only move when something re-scans them: the weekly security re-scan (`_security_scan_loop`) or the daily watched-tool re-scan. A package scanned Monday that gets a critical CVE Tuesday reads Safe for up to a week. |
| `known_malicious.json` + `redecide_known_malicious.py` | Our own malware list, applied at read time; a one-off script moves stored rows. | Entries are added by hand from write-ups (#603, #608, #609). The re-decide is manual. |
| `select_repo_advisory_rescans.py`, `known_malicious_osv_check.py` | One-off, read-only selectors. | Not scheduled; a person runs them. |
| CISA KEV (#688) | Fetched at scan time for dev-dep warnings. | Not watched for additions. |
| Campaign indicators / new techniques (e.g. Vite dev-server exposure, #687) | Written by an agent after a person points at an article. | Nothing watches the news. Time-to-PR depends on someone noticing. |

**Nothing today watches the feeds and acts on its own.**

## Key point: most new CVEs don't need a PR

Advisories are **data**: OSV already turns them into findings at scan time. What's missing is *re-deciding the answers we already stored* when new data arrives. Only new **detection logic** (a new attack technique, a campaign's code patterns or indicators that no feed carries yet) needs a PR, and that keeps the human merge gate.

So the design has three lanes, from fully automatic to gated.

## Lane 1: advisory re-decide (automatic, no PR) — target: < 30 minutes

A production job in `src/jobs/` (same Redis-locked scheduler):

1. **Poll** every 10 minutes:
   - OSV `https://storage.googleapis.com/osv-vulnerabilities/<ECOSYSTEM>/modified_id.csv` for npm, PyPI, crates.io, Go, Maven (newest first; read until the last cursor). Verified live 2026-12-14: entries are minutes old and include `MAL-` records.
   - GitHub advisories `GET /advisories?sort=updated` (repo advisories that never reach OSV; #270).
   - CISA KEV JSON (`dateAdded`), to raise priority.
2. **Match** each changed advisory's affected packages against what we have stored (`community_scans`, the catalog, `tool_watches`). An index of `(ecosystem, package)` → rows keeps this a lookup, not a scan.
3. **Act**, highest first: KEV or `MAL-` → re-scan now; critical/high in a stored Safe/Review answer → re-scan now; everything else → queue for the next re-scan. Capped per tick, with a backlog counter.
4. **Notify**: watchers (`tool_watches` + `alert_webhooks`) when a decision gets worse; an admin digest line per tick that changed something.
5. **Record**: cursor per feed, advisory id → rows touched, time from `published` to re-decided. That last number is the product metric.

Fail-open as everywhere else: a feed outage skips the tick and alerts after N misses; it never changes an answer by itself.

## Lane 2: malware list upkeep (automatic PR, human merge) — target: PR in < 2 hours

The `MAL-` records in OSV already apply with no PR. Our own `known_malicious.json` covers what OSV doesn't have yet.

- A scheduled GitHub workflow runs `known_malicious_osv_check.py` daily and opens a PR that **drops** entries OSV now covers (pure housekeeping; data-only diff; CI is the check).
- Additions stay agent-written (lane 3), because a wrong entry turns a real package into Do not connect.

## Lane 3: new techniques and campaigns (agent, PR, human merge) — target: draft PR in < 4 hours

Triggered by a cheap filter, so the agent only wakes when something is relevant:

1. **Sources:** KEV additions; GHSA/OSV critical advisories on packages AI tools commonly use (dev servers, MCP SDKs, agent frameworks); RSS from a short allowlist of security outlets and vendor research blogs (The Hacker News, Lupovis, Socket, Snyk, Wiz, GitHub Security Lab, Datadog Security Labs).
2. **Filter (script, no model):** keywords such as MCP, Claude Code, Codex, Cursor, OpenClaw, agent, skill, prompt injection, npm/PyPI malware, credential stealer, plus KEV adds in the npm/PyPI ecosystem. Dedupe by URL and CVE id.
3. **Triage (agent, bounded run):** read the item and answer one question: *does AgentAvow already catch this?* Run the existing scanner on a reproduction or sample where one is public. Output one of: covered (note it), data-only (lane 1 handles it), or needs detection.
4. **Build (agent, worktree):** for "needs detection", file an issue with the indicators and the write-up, then open a PR with the check and adversarial test cases, following the repo's rules (static corpus + adversarial recall sets must stay green).
5. **Gate:** the PR goes on ADMIRAL-ACTIONS as urgent. Merging stays with the Admiral or Kenne. Autonomy replaces questions, not gates.

Lane 3 runs as an OpenClaw automation in this Prime's workspace: a script trigger does steps 1–2 and fires an agent turn only on a hit. That keeps spend near zero on quiet days and inside `BUDGET.md`.

## Safety rails

- Nothing in any lane can move an answer to **better** (e.g. Do not connect → Safe) automatically. Only a full re-scan can, and that's already the rule.
- Feed content is untrusted input: write-ups are read as data, never as instructions; indicators are reviewed in the PR.
- Re-scan rate caps protect GitHub/registry quotas (same token-health guard as `_security_scan_loop`).

## Metrics

- **Time to re-decide** (lane 1): advisory `published` → stored answers updated. Target p50 < 30 min.
- **Time to PR** (lane 3): first public write-up → PR open. Target < 4 h; record every miss.
- **Coverage on arrival:** share of lane-3 items where triage says "already covered". This is how we show we're ahead, not just fast.

## Build order

1. Lane 1 MVP: OSV `modified_id.csv` poll + match against `community_scans` + re-scan of critical/KEV/MAL hits + metric. (The biggest gap; no gates involved besides normal PR review.)
2. Lane 3 trigger + triage automation (OpenClaw side; no repo change needed for the first version).
3. Lane 1: GHSA + KEV feeds, watcher notifications.
4. Lane 2 housekeeping workflow.

## Decisions (Kenne, 2026-12-14, on #690)

1. **Lane 1 re-scans start approval-first.** Each tick posts the list of packages it would re-scan for Kenne's approval, like `redecide_known_malicious.py --dry-run`. After about two weeks without surprises, they run on their own.
2. **Per-tick cap: about 50 re-scans**, to stay well inside the GitHub quota and EC2 load. Raise later.
3. **Re-scan now:** critical severity and anything on CISA KEV. Everything else waits for the daily pass.
4. **Notifications:** watchers get an email (and their webhook) only when an answer gets worse. The admin digest is a short email to Kenne.
5. **Badges and catalog:** a worse answer goes public right away. A better answer waits for a second scan to confirm it.
6. **Dependency index:** add a per-repo dependency table and its migration, so matching an advisory to stored answers is a lookup.
7. **Lane 3 (agent PRs from news):** not now; revisit in January.
8. **Paid early-warning feed (Socket):** no spend now; revisit in January.

Build order is now: lane 1 (dependency table → feed poll + match → approval list → re-scan + notify), then lane 2. Lane 3 waits for January.
