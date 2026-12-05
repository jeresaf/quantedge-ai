# Optional analytics and hosted integration candidate

DuckDB 1.4.5 (MIT upstream metadata) and websockets 16.0 (BSD-3-Clause upstream metadata) are exact version candidates, not release-approved dependencies. Hosted integration installs wheel-only with no transitive dependencies and checks both Python environments. Hash-locked wheel inventory, offline installation, security review, and licensing closure remain outstanding.

Parquet export reads verified immutable historical pins and validates every row on round-trip. Explicit UTC timestamps, DECIMAL(38,12) numeric fields, BIGINT trades; excess precision or magnitude rejects, never silently rounds. Ordered export, content-addressed manifest with exact source pins and file hash. Repeat export verifies existing artifact. Binary reproducibility across versions/architectures, large-range performance, trusted storage and power-loss durability are not qualified. No user-supplied SQL or network extensions are enabled by this module.

A separate public archive job attempts two days each for BTCUSDT and ETHUSDT on either side of the timestamp cutover, then verifies reuse and generates features. It must fail on unavailable or malformed data. No raw archive uploads or market performance claims. No external live WebSocket test yet; transport reconnect is exercised via injected synthetic disconnect. Source terms and economic/volume integrity beyond structural validation remain unresolved.

## Hosted integration remediation
Run 46923340303 at 8b62d655d7695ef58af02f11507b5da41cfdee5b passed the four public archive acquisitions and feature exports (job 143610970476). Optional dependency jobs discovered DuckDB's Python TIMESTAMPTZ result conversion requires pytz even when pip check succeeds. Add explicit candidate pytz==2025.2 (MIT); disable matrix fail-fast and close SQLite connections deterministically. Full integration remains pending on the corrected commit.
