# Phase 00 — foundation requirements and qualification policy

## 00A Mandate
Discover falsifiable market hypotheses and evaluate net risk-adjusted returns. A no-trade or no-survivor result is valid. Paper only until a later independently approved live phase. Owner must approve changes to financial permissions, market scope, risk policies, and strategy promotion. Research workers cannot execute or access credentials. No return target is promised. Initial study universe proposed: BTC/USDT and ETH/USDT spot, long/cash, unleveraged, closed bars. UTC storage, Africa/Kampala display. No actual exchange selection or funding authorization.

## 00B Source registry
User-provided: two Grok Bot +EV Strategy Miner images (roles, scan-and-test funnel, gates, paper-only mandate, reporting); MIT Sloan Business Club Quant Bible (probability, expected value, confidence intervals, regression, case studies and market making); AI resource image and links. These are educational and architectural references, not evidence of an edge.

Key reference URLs (candidate reading and technical checks):
- https://www.anthropic.com/engineering/building-effective-agents — prefer simple controlled workflows.
- https://arxiv.org/abs/2308.08155 — AutoGen.
- https://cookbook.openai.com/examples/orchestrating_agents — routines/handoffs.
- https://arxiv.org/abs/2411.04468 — Magentic-One.
- https://cognition.ai/blog/dont-build-multi-agents — coordination counterpoint.
- https://github.com/microsoft/RD-Agent — automated research inspiration.
- https://escholarship.org/uc/item/4w1110bb — probability of backtest overfitting.
- https://doi.org/10.2139/ssrn.2460551 — deflated Sharpe ratio.
- https://www.nber.org/papers/w24877 — cryptocurrency return research.
- https://github.com/binance/binance-public-data — candidate historical source, not approved for execution.

## 00C Architecture decisions
ADR-001: modular Python core; deterministic state machine, no agent in financial authority path. ADR-002: structured declarative strategies with exact schema, no arbitrary generated code. ADR-003: immutable research artifacts keyed by input/strategy/config/code hashes. ADR-004: separate fast research and event-driven execution simulations. ADR-005: PostgreSQL for metadata/ledger, Parquet + DuckDB for analytics (not implemented). ADR-006: paper-only runtime; no network trading routes or secret access in research. ADR-007: provider-neutral AI; begin with one coordinator and typed tasks. ADR-008: store UTC event time and available-at/receive time separately; never use revisions before publication.

Proposed data entities: instrument (venue, symbol, asset type, validity interval, tick, lot); dataset_version (source, hash, coverage, known gaps, time convention); market_event (instrument, event time, availability time, sequence, payload); hypothesis (economic rationale, invalidation, family, creator); strategy_version (immutable specification, parent, digest); experiment (dataset, code, config, seed, split, costs, outcome); qualification (gate, result, artifact); approval (actor, scope, version); order, fill, journal entry, balance projection, incident. Uniqueness and transaction boundaries to be implemented in later phases. Research must not write execution ledger. Audit records append-only with separate custody.

Threat model: prompt injection from research papers/web pages -> untrusted data, no action authority; malicious generated code -> typed DSL and isolated sandbox, no secrets/network by default; data leakage -> available-at joins and sealed holdout; data poisoning -> source checksums and gap/duplicate checks; duplicate fills -> idempotent order keys and reconciliation; stale feed -> fail closed; compromised dependency -> pinned versions, SBOM, vulnerability checks and license review; execution host crash -> durable journal and replay; operator error -> versioned policy, approval, fail-closed startup. These are design controls, not yet operationally qualified.

## 00D Dependency decision register (2026-12-02)
Prototype has zero third-party runtime dependencies. External engines not installed or tested. Candidate status only:
- VectorBT: rapid research; source-available Apache 2.0 with Commons Clause, verify commercial use with counsel. https://vectorbt.dev/terms/
- NautilusTrader: event-driven, configurable fills; LGPL v3 noted in upstream docs; qualify stable version, adapters and redistribution implications. https://github.com/nautechsystems/nautilus_trader ; https://nautilustrader.io/docs/latest/concepts/backtesting/fill-models/
- Qlib: research/ML, project metadata MIT; qualify crypto data adaptation and runtime compatibility. https://github.com/microsoft/qlib/blob/main/pyproject.toml
- RD-Agent, QuantStats, PyPortfolioOpt, LEAN, GS Quant, CCXT, DuckDB, PostgreSQL, FastAPI: proposed, not yet license/runtime qualified. Require exact pinned version, transitive dependency inventory, offline installation, tests, security and license review before acceptance. Keep replaceable adapter interfaces.

## 00E Statistical policy
Pre-register hypotheses and family-level trial budgets (initial suggestion 50/day; not a target), record every trial including failures and abandoned attempts. Keep training and validation chronological; purge overlapping labels and embargo where justified; reserve access-controlled final holdout. Use point-in-time datasets including instrument eligibility, timestamps and realistic fees. Estimate net EV = pW - (1-p)L - C for gross W,L and costs C; do not subtract costs twice. Compare cash, exposure-matched buy-and-hold, and random-entry benchmark where relevant. Use block bootstrap or dependence-robust intervals, report effective sample size, predefine required precision and power. For multiple tests adopt a family-specific pre-registered procedure (e.g. Holm for confirmatory claims, FDR for exploratory screening with assumptions documented). Report DSR/PBO where applicable; no threshold shopping. Use fresh evidence for promotion; prevent holdout reuse. No fixed 30-trade or 100-trade minimum suffices alone. Confirmatory rule proposed: one-sided 95% dependence-aware lower bound of net EV > 0 after selection controls; stress at 2x modeled trading costs and reject material failure. Report worst-case drawdowns, turnover, tails, regime breakdown, execution uncertainty; no claim of guaranteed profitability.

Gates: G01 economic rationale; G02 data integrity; G03 causal availability; G04 development viability; G05 OOS viability; G06 adequate statistical precision; G07 selection correction; G08 parameter stability; G09 cost stress; G10 regime robustness; G11 benchmark comparison; G12 independent replay; G13 portfolio compatibility; G14 operational recovery; G15 prospective validation. G01–G14 as applicable before prospective paper trading, G15 before any live consideration; PASS/FAIL/BLOCKED/NOT_APPLICABLE with justified evidence. No strategy currently qualifies. A score never overrides a failed gate. Research status transitions: IDEA -> REGISTERED -> BACKTESTED -> VALIDATING -> PAPER_CANDIDATE -> PAPER_TRADING -> FORWARD_QUALIFIED -> AWAITING_APPROVAL. No live transition implemented. Reject/suspend/quarantine/retire with reason at any stage.

## 00F Risk constitution
Illustrative future paper policy, awaiting approval: virtual capital 10,000 USD equivalent; risk/trade 0.25%, hard max 0.5%, aggregate planned open risk 1%, daily 1%, weekly 3%, drawdown warning 5%, kill 10%, no leverage, no shorting, no martingale, no averaging down. Account equity and time-zone reset semantics must be defined before implementation. Stop loss is not a guarantee; include gap/slippage stress. Independent risk gateway must enforce pre-order limits and reconciliation, prevent unauthorized changes, and block new orders on stale data or mismatch. Emergency flatten/protection behavior to be defined separately. Prototype only enforces PAPER, long/cash and 10% maximum initial-capital entry spend including fees; it has no full risk gateway or protective stops. Do not confuse entry allocation with loss risk.

## 00G Engineering conventions
Typed immutable domain records; Decimal for money, explicit rounding, timezone-aware UTC; versioned schemas; deterministic seeds and run manifests; no network calls in unit tests; dependency lockfiles and separate integration CI; changes through reviewed branches/PRs; test failure blocks promotion. Prototype uses standard-library unittest and two Python versions configured in CI. No hosted CI or remote created. Build/release custody, signed approvals and SBOM are pending.

## 00H Prototype
Two implementations simulate one long/cash moving-average condition from closed hourly bars and execute at next open with fees and adverse slippage. Shared domain contract; independent signal generation and processing. Synthetic data only. Tests check deterministic replay, parity, no lookahead prefix effect, costs, cash, quantity budget, bad prices/gaps/duplicates, denied LIVE and invalid parameters, and 100 seeded differential cases. It does not establish trading performance or production execution safety.

## Phase 00 exit review
00A–C draft complete; owner approval pending. 00D desk review partial; runtime qualification blocked. 00E–F draft policies, implementation/approval pending. 00G local scaffold and CI definition complete; hosted CI not run. 00H synthetic reference prototype passes local checks; external-engine parity not run. Overall PARTIALLY_QUALIFIED. No automatic promotion to live or paper deployment.

## Implementation sequence
01 market data, 02 quantitative research, 03 statistical adversarial validation, 04 constrained research agents, 05 event-driven simulation, 06 risk/portfolio, 07 prospective paper, 08 dashboard, 09 ML/controlled learning, 10 hardening, 11 separately authorized and legally reviewed live pilot, 12 multi-market expansion. Before Phase 01, review source license/data availability and decide exact historical venue. Phase 01A must deliver canonical instrument schema, validity intervals, UTC event/availability semantics, decimal/tick/lot representation, data manifest/checksum, deterministic fixture tests and gap policies. Phase 01B downloads public data without credentials. No live exchange keys at this stage.
