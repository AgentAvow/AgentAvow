# src/trust: trust scores, aggregation and outbound trust signals

Read the root `AGENTS.md` first; this file adds what is specific to this folder.

## Purpose
Entity trust (as opposed to a scan's trust score, which `src/scanner/` computes):
`score.py` recomputes stored trust with attestation decay; `aggregator_v2.py` and
`aggregate_sources.py` combine internal and external providers
(`external_providers.py`, `erc8004_signals.py`); `envelope_v2.py` and
`ctef_error_codes.py` shape the CTEF envelope; `outbound_webhooks.py` delivers trust
events.

## Public surface
- The aggregation parameters in `aggregation_params.py` and the envelope and error
  codes are published contracts (see `docs/standards/` and the conformance vectors).

## Rules
- A change to scoring parameters or the envelope shape changes published numbers or a
  spec: write it down in an ADR or the standard's changelog, in the same PR.
- Keep scan scoring in `src/scanner/`; don't mix the two scores.

## Verify a change
- `tests/test_aip_trust_layer.py`, `tests/test_graph_trust_flow.py`,
  `tests/test_framework_trust_modifiers.py`, and the CTEF conformance tests.
- `make test-unit`.
