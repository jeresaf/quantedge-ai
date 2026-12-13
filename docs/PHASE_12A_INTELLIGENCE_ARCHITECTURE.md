# Phase 12A — synthetic-only multi-agent intelligence architecture

Decision: parallelize engineering preparation and Phase 11 acceptance, per operator approval. This is not research admission or the operational Phase 12 release; the freeze and independent authority remain mandatory. Baseline 0b1ca8d7201419c2de31bd67ff65caba26d1ed94, PR #42 merged after seven reported pre-merge checks passed. Known adjacent source/log review covers 32 attempts as documented in Phase 11A; independent completeness remains open. No real data, provider call, economic evaluation, live order or holdout release authorized. Last documented runtime security: 63 blockers.

## Architecture decision

Reuse existing bounded proposal interface (agent_contracts, agents, provider_exchange/gateway), hash-chain audit, research registry and signed scheduler, synthetic pipeline, portfolio/paper execution, causal validation and admin snapshot. Do not build a second financial execution engine. The existing agents.execute entrypoint requires admission and stays closed. The new reference control-plane graph maps ten role responsibilities to existing modules without invoking those modules' financial functions. Supervisor scopes task, market intelligence produces observation, research proposes, strategy drafts specification, validation checks design, risk reviews limits, portfolio drafts allocation, execution drafts simulation, learning drafts follow-up. Monitor collects terminal outcome even on veto. Learning cannot auto-modify strategy, protocol, or budget; it only proposes a separately reviewed follow-up. Only the existing signed synthetic worker may perform actual authorized fixture execution, subject to its existing limits. The new execution role has design-only permission, not orders or simulation execution.

Phase 12A implements an executable architecture contract and four fixed routing rehearsals (nominal, data gap, validation veto, risk veto). Receipts bind predecessor hashes and task; deterministic, no clock, no input dataset, no credentials, no model, no file loading, no arbitrary callbacks, no retries. DESIGN_ROUTED describes a fixture message path, not a real specialist's approval, a completed experiment, or an independently authenticated record. It is a trusted Python reference, not an OS sandbox. All economic and admission outputs remain blocked.

Run locally only at final agreed regression checkpoint, or inspect in hosted CI:
    python -m quantedge.intelligence_architecture
    python -m quantedge.intelligence_architecture --scenario risk_veto

## Technology selection (initial ADR, not dependency installation)

| Component | Decision | Rationale and required evidence before adoption |
|---|---|---|
| Native Python graph | Adopt for reference | Small deterministic typed contracts and reuse existing controls; assess persistence and cancellation in 12B |
| LangGraph | Candidate for 12B | Durable execution and human review; demonstrate replay without duplicate budget consumption, no model-controlled authority, local checkpoint isolation |
| OpenAI Agents SDK | Candidate provider adapter | Handoffs, guardrails and tracing; verify strict proposal schemas, no tools with financial authority, redaction, disabled external tracing by default, explicit budget and provider approval |
| NautilusTrader | Isolated simulation comparison candidate | Event-driven backtest/live semantics; compare synthetic fills, costs, order lifecycle and deterministic replay against existing portfolio; never import live venue adapters into worker |
| VectorBT | Deferred exploration candidate | Vectorized research aids; prevent unbounded grids and account for every trial; compare semantics, licensing and memory |
| DuckDB/SQLite | Retain | Existing analytical and local ledger storage; no migration now |
| PostgreSQL/FastAPI/React | Deferred | Introduce only when concurrent user access, API and dashboard boundaries are designed |
| MLflow/Prometheus/Grafana | Deferred | Evaluate non-sensitive metadata and operational metrics, no trading credentials or raw provider responses |

Official feature documentation reviewed: https://github.com/langchain-ai/docs/blob/main/src/oss/langgraph/overview.mdx ; https://openai.github.io/openai-agents-python/ ; https://nautilustrader.io/docs/latest/concepts/overview/ ; https://vectorbt.dev/getting-started/usage/ . These support capability descriptions, not independent qualification. No third-party package installed or version selected. Before integration require license review, compatible pinned version, reproducible dependency lock, offline fixture equivalence, vulnerability inventory, resource limits, no paid model calls and independent authority boundary. Native reference is default until an adapter proves value.

## Next phases

12B: implement bounded role message schemas and persisted supervisor transitions; compare optional orchestration adapter with native reference using fixture-only fault/cancellation scenarios. 12C: hypothesis draft generator with fixed synthetic allowlist, traceable falsifier and explicit review, no adaptive economic search. 12D: route approved fabricated tasks to the existing signed synthetic worker, compare deterministic results against existing pipeline and reconcile exactly-once budget; no new execution authority. Phase 13 real-market research remains contingent on independent Phase 11 admission with fixed protocol and trial ceiling. Operational tracks remain separate: independent storage, physical-host recovery, security disposition, independent protocol and custody. Acceptance here is software design only.

Four regression tests exercise graph/role isolation, deterministic receipts, veto propagation and frozen authority. Hosted qualification pending; no local tests run during implementation.
