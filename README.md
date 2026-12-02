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
