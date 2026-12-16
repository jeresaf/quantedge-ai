# QuantEdge AI — engineering qualification candidate

**Current development:** Phase 19 offline engineering qualification. Production release, research admission and live trading remain blocked. See the [installation and operations runbook](docs/ENGINEERING_RUNBOOK.md) and [Phase 19E–F acceptance scope](docs/PHASE_19E_F_LOCAL_ACCEPTANCE.md). The material below is retained as historical Phase 00/01 documentation; do not interpret its acquisition examples as authorization to acquire real data.

---

# QuantEdge AI — Phase 00 foundation (0.0.1)

Status: **PARTIALLY_QUALIFIED / SYNTHETIC_ONLY**. Research software, not a trading system. No exchange integration, credentials, external data, real orders or live mode. No profitability claim.

## Run locally
Requires Python 3.12+; no third-party packages for this slice. Tested here on Python 3.13.5.

```bash
python3 -m unittest discover -s tests -v
python3 -m quantedge
```

On Windows use `python` instead of `python3`. Run from the project root. The CLI prints JSON, including deterministic input hashes and two-engine agreement. To retain a new run: `python -m quantedge > result.json`.

## Contents
- `docs/FOUNDATION.md`: mandate, requirements, decisions, threat model, data design, gates, dependency review and roadmap.
- `examples/strategy.json`: restricted illustrative moving-average strategy with decimal configuration values.
- `quantedge/batch.py`, `quantedge/event.py`: independently written batch and streaming implementations; shared domain types and input validation only.
- `tests/`: local unit tests and seeded differential replay.
- `evidence/`: retained synthetic result and test log.
- `.github/workflows/foundation.yml`: proposed hosted CI; not yet run remotely. GitHub actions tags must be pinned to reviewed full SHAs before release.

## Semantics and limits
The fixture contains 22 invented hourly bars with UTC opening timestamps. Signals use closed bars, fills are at the following bar open plus adverse slippage. Long/cash only; at most one position; each entry consumes at most 10% of initial paper capital including fees. Quantity rounds down to 8 decimals (not an exchange tick/lot specification). End equity marks open holdings at final close, without assumed liquidation. The engine has no stops, volume/depth, partial fills, queue position, latency distribution, funding, broker reconciliation or portfolio controls; it is not eligible for prospective paper deployment. The two implementations share input semantics and therefore agreement does not establish real-world fill accuracy. The illustrative strategy is not a trade recommendation.

## Next milestone
Phase 01A canonical instruments and versioned real market data ingestion, only after Phase 00 policy/dependency review. All live features remain out of scope.

## Historical market data candidate (Phase 01A/B)

See [Phase 01 scope and qualification](docs/PHASE_01.md). Read-only public archive importer; strict UTC-day coverage and checksums; no live execution. Run `python -m quantedge.market_data --help`. External acquisition and source qualification remain pending.

### Resumable historical range acquisition

`python -m quantedge.bulk_data BTCUSDT 1h 2024-12-31 2025-01-02 --download` collects a short inclusive UTC range and prints a JSON report. Repeat to verify and reuse pinned datasets. Incomplete ranges return nonzero. See `docs/PHASE_01.md` for qualifications and limitations.

### Phase 01F/H — verified offline replay and features

After collecting a complete date range with `quantedge.bulk_data`, export
causal features from the pinned data, without contacting the exchange:

```sh
python3 -m quantedge.research_data BTCUSDT 1h 2024-12-31 2025-01-02 --window 14
```

Each successful export publishes `features.jsonl` and `manifest.json` under
`data/features/<artifact-id>/`. The manifest binds the ordered daily dataset
IDs, feature configuration and output SHA-256. A gap, corrupt archive or
custody mismatch rejects the export; no partial artifact is published. The
export is deterministic under the same implementation and inputs. Availability
is the theoretical exclusive candle end, not measured receipt time; this is
not sufficient to assume a fill at that same timestamp. Features are trailing
simple-window SMA, arithmetic close return, population standard deviation of
returns, simple ATR and simple RSI (not Wilder smoothing). Warm-up and flat
RSI are null. No paper or real order routes are added. JSONL is an interim
format, not qualification of Parquet/DuckDB or live streaming.
