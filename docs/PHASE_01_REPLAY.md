# Phase 01F/H: offline replay and causal baseline features

Status: PARTIALLY_QUALIFIED / SYNTHETIC_ONLY.

Foundation hosted CI: run 46916395884, SHA
14b79ee04e813c9857780125c615e2ef159fb73c, Python 3.12 and 3.13 passed.
The new patch is locally tested; its own hosted qualification is pending.

## Acceptance scope
- Capture a complete ordered range of immutable daily catalog pins in a read-only query.
- Verify the captured raw archive, checksum, normalized data and manifest against independent regeneration.
- Reject missing/duplicated/out-of-order bars and mixed instruments/timeframes.
- Emit only trailing features with explicit theoretical availability at exclusive bar end.
- Publish content-addressed JSONL + manifest only after complete export; repeat export verifies bytes.
- Preserve the foundation paper-only restrictions and avoid new third-party dependencies.

## Evidence and limitations
Synthetic archives span the 2024/2025 timestamp cutover. Tests cover manual
feature calculations, null warm-up, flat/declining RSI, prefix invariance,
future perturbation, context precision independence, captured pin selection,
missing days, tampered later-day failure and feature custody. This demonstrates
software behavior on the tested inputs, not market-data availability, financial
edge or actual feed latency. The catalog and local filesystem are trusted
operator storage; authenticity and concurrent hostile filesystem mutation are
not qualified. Atomic rename is not power-loss durability qualification.
Parquet/DuckDB, live stream reconnection and measured availability, listing
and tick/lot history, data license review, full Phase 00 closure and real
market source qualification remain open. No trading credentials or orders.
