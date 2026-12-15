# src/api: the HTTP API (FastAPI routers)

Read the root `AGENTS.md` first; this file adds what is specific to this folder.

## Purpose
One router module per feature (`*_router.py`, ~110 of them), mounted in `src/main.py`.
Service modules beside them (`*_service.py`, helpers such as `account_matching.py`) hold
logic shared by more than one router. The public scan surface (`public_scan_router.py`,
`scan_catalog_router.py`, `tool_pages_router.py`, badge and card routers) is what the
site, the plugin, the MCP server and CI actions call.

## Public surface
- Every route lives under `/api/v1` (exceptions only in `docs/api/route-allowlist.json`,
  with a reason). The committed `docs/api/openapi.json` is the contract.
- Response shapes the plugin reads (`trust_score`, `decision`, `incident_history`,
  `advisories`, `findings.items`) are a compatibility surface: add fields, don't rename
  or remove them.
- Signed attestations are built from the scan payload (`_build_scan_payload`); anything
  added there is signed (ADR 0008, 0010).

## Rules
- After a route or model change run `make openapi` and commit `docs/api/openapi.json`
  (ADR 0006). Errors are problem+json from `src/errors/` (ADR 0005).
- `Idempotency-Key` stays optional (ADR 0007); a route that returns a plaintext secret
  goes in `SECRET_ROUTES` in `src/idempotency.py`.
- Don't put large data in the public scan response or its signed payload; hand it to
  storage another way (e.g. an in-process hand-off to the capture step).
- Several routers are over 1,500 lines (`docs/refactor-candidates.md`). Prefer adding a
  new router module to growing one of them.

## Verify a change
- `make openapi-check` and the router's own tests (`tests/test_<feature>*.py`).
- `make test-unit` for the fast suite; route tests that use the `db` fixture need the
  test database (root `AGENTS.md`, "Backend").
