# WIP: vulnerability watch lane 1, step 1 (dependency index) — #689

Done in this branch:
- `ScanDependency` model + migration t47 (`scan_dependencies`, unique per full_name+eco+name+version, index on (ecosystem, name)).
- `supply_chain.dependency_keys()` and `SupplyChainResult.dependencies` ("eco|name|version|dev", capped 2000).

Open design point (decide next cycle):
- The scan → `data` dict → response / cache / attestation path. `supply_chain` is SIGNED
  (public_scan_router ~2099), so the dependency list must NOT go into `sc_summary`.
- Plan: `ScanResult.dependency_index` (new field), copied into `data["_dependency_index"]`
  by the two dict builders (service.py ~139, public_scan_router ~1997), popped in
  `_capture_community_scan` before anything else reads `data`, then written to
  `scan_dependencies` (delete rows for full_name, bulk insert). Check that responses
  and the scan cache never carry the `_` key (grep where `data` is cached/returned).
- Tests: dependency_keys (dedupe, prod wins, cap); capture writes/replaces rows (integration-marked).
- Remove this file before opening the PR.
