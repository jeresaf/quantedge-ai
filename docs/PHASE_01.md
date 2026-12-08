# Phase 01A–01B — historical market data candidate

Baseline: 14b79ee04e813c9857780125c615e2ef159fb73c. Hosted Foundation qualification run 46916395884 succeeded on that exact SHA. This candidate does not close Phase 00 dependency, policy or security approval gates. No strategy promotion or prospective paper/live execution is enabled.

## Scope
A standard-library, read-only Binance public spot daily kline archive adapter. Research allowlist BTCUSDT and ETHUSDT, intervals 1m, 5m, 15m, 1h, 4h and 1d. No authenticated endpoints. Source documentation: https://github.com/binance/binance-public-data (daily archives, SHA-256 checksums, spot timestamps change to microseconds on 2025-01-01). Source choice is a candidate, not exchange onboarding authorization or data redistribution approval.

Strict UTC-day coverage: missing, duplicate, unordered, off-grid, wrong-unit and extra candles reject the whole day. No forward filling. Verify raw ZIP against provider checksum before opening; reject unexpected members and oversized responses. Validate OHLC and decimal fields, trade counts and taker volume bounds. Zero-volume rows are counted, not silently discarded. Full listing/holiday histories, historical exchange filters and independently verified volume accuracy are not established. The venue/symbol allowlist is not point-in-time eligibility metadata.

Each retained dataset contains raw ZIP, checksum, normalized JSONL and deterministic manifest with content hashes, coverage and timestamp conventions. Dataset identity is deterministic for the manifest; existing files are checked on repeated import. Atomic directory publication prevents readers observing a partially prepared dataset under normal local filesystem conditions; this is not signed, durable immutable custody or crash-durability qualification. Receipt timestamps are unknown in historical archives. End time is only a theoretical availability lower bound, not proof of when a historical trader could observe the bar. No execution-grade dataset qualification is asserted.

## Usage

```bash
python -m quantedge.market_data BTCUSDT 1h 2024-12-31 --download
python -m quantedge.market_data BTCUSDT 1h 2025-01-01 --download
python -m quantedge.market_data ETHUSDT 1h 2025-01-01 --download
```

Alternatively supply `--archive /path/to/file.zip --checksum /path/to/file.zip.CHECKSUM` instead of `--download`. Default output under ignored `data/historical/`. Do not commit data or secrets to public GitHub. Download mode is bounded, read-only and rejects redirects. A missing archive or inaccessible source fails; no fallback or fabricated data. No retries/bulk scheduler in this slice.

## Qualification
26 local unittest methods pass (16 foundation + 10 market data), including the existing seeded differential cases. Market-data fixtures are synthetic, including both timestamp eras; network acquisition is mocked. Actual source acquisition, volume quality cross-checks, point-in-time instrument metadata, source terms and license review, receipt-time capture, storage durability, multi-day gaps, realtime WebSocket ingestion, reconnect/backfill and hosted CI on this candidate remain pending. Phase 01A/B partial, 01C/D not complete. Overall PARTIALLY_QUALIFIED / SYNTHETIC_ONLY. No market data or profitability evidence is claimed.

## Phase 01B continuation — resumable range acquisition

`python -m quantedge.bulk_data BTCUSDT 1h 2024-12-31 2025-01-02 --download --output data/historical` requests an inclusive UTC date range (maximum 3660 days). Use the same command again to resume. The SQLite catalog pins each symbol/interval/day to one content-addressed dataset. On reuse, all four retained files are validated and the expected dataset is regenerated from the archived bytes. Corrupt pins or files fail closed; they are not silently replaced. A source revision requires a separately controlled catalog/version migration, not yet implemented. Catalog updates are transactional; publication and catalog insertion are not a single filesystem transaction, so interrupted publication can leave an unreferenced dataset. This is not power-loss durability qualification or protection against a malicious actor able to rewrite the entire local store. Use a trusted local output directory.

The range report contains all requested days and explicit failures, exits nonzero if incomplete, and does not fill missing bars. Retry transient transport/HTTP 408/5xx failures a bounded number of times, not invalid contents or 404. HTTP 418/429 stops further new acquisition requests in that run; existing pins may still be verified. No parallel downloads. The range catalog and report are operational metadata, not proof of economic validity. No realtime ingestion, external analytical dependency, strategy promotion or execution authority is added.

Local network attempt: DNS resolution of data.binance.vision failed in the build environment; no actual archive was acquired. Synthetic fixtures and mocked transport only. The user should first run the short cross-cutover smoke test, then verify identical pins on a repeat run. Review data terms/availability before larger acquisition. Hosted qualification of the continuation remains pending.
