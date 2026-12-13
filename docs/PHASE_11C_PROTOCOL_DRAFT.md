# Phase 11C — prospective protocol draft, not preregistration

PR #29 merged at 934f004cd94349864ac714428d6c2e8e41264303. All 18 reported pre-merge and 9 main push workflows passed. Original ledger reconciliation run 49114207955, artifact 16676172603: three unique ledger files, five campaign identities, 118 attempt occurrences, zero matching or divergent campaign identities; bundle index 930043f512f0e7a764d3b8388d9a604ccf1f1e774e4b26a11f613c5bd8f994b5. Main owner export rehearsal run 49115105346 passed. Independent durable owner custody has not yet been witnessed. Historical total remains incomplete.

## Proposed design for independent review

One candidate, two existing research assets, hourly UTC decisions, cash and buy-and-hold controls, three illustrative all-in one-way cost assumptions (10, 20, 40 bps). These are design assumptions, not measured exchange costs or investment advice. No strategy is selected, no parameter search allowed. Candidate identity and complete causal feature/execution specification must be fixed before collecting or viewing eligible evaluation observations. Require explicit warmup, gap rules, next-bar execution, conservative fees/slippage, position and turnover constraints and reproducible data/source identities. Review independently for feasibility, benchmark comparability and actual market friction. No tuning on prior failed studies or selection by retrospective performance.

Proposed accounting: 2 assets × 3 cost scenarios × 3 policies (one candidate and two benchmarks) = 18 economic evaluation slots. 2 assets × 3 costs × 2 benchmarks × 2 block lengths = 24 paired diagnostic comparisons. These are proposed slots, not authorized attempts or independently calibrated tests. Calibration, training, exploration, model selection, retries, alternate splits and unplanned analyses are outside this design; any future necessary additional work needs separately preregistered budget and independent review. Stop on missing or noncontiguous data, provenance mismatch, invalid/degenerate aligned returns, cost-model failure, exhausted budget or interruption; retain all attempts and do not retry. Report absolute net returns, paired differences, exposure, turnover, drawdown and all negative/null outcomes. No automatic promotion threshold.

Predeclare base cost and buy-and-hold as primary benchmark, cash and stressed costs as complementary diagnostics. Existing centered circular-block bootstrap is approximate and requires independent review for dependence, nonstationarity, sample sufficiency and cross-asset comparisons. Global Holm family of 24 would require a separate validated aggregation implementation; current per-call paired_inference cannot establish this global correction automatically. No confirmatory or profitability claim from this draft. Dates intentionally unset: prior observations may already have been examined, and reserved February–December 2025 is not released. Choose independently certified unseen observations, define chronological development/evaluation separation, provenance, and sampling protocol before exposure. No current holdout access.

## Machine-readable review

    PYTHONPATH=. python deployment/protocol_review.py evidence/prospective-protocol-draft-v1.json

Review checks the fixed draft shape, date ordering and protected interval, bounded references, evaluation/comparison accounting and zero authorization. It does not authenticate references, implement a backtest, assert power, verify unseen dates, or release admission even if every reference is filled. Proposed design may be revised only before any observation, through independent review. No real-data run, provider call or order. Historical reconciliation, candidate specification, unseen data selection, independent approval and security disposition remain open. Hosted tests pending.

## Owner action still required

On a clean reviewed checkout at 934f004 or later reviewed main, using the existing Python environment and authenticated gh:

    bash deployment/owner_custody.sh "$HOME/quantedge-original-custody"

Preserve original bundle and independent trusted manifests on separately controlled storage before 2027-01-01. Existing evidence does not establish independent custody. Do not upload keys or raw local ledgers. Independent reviewer must verify actual artifacts and all admission requirements; no self-authorization.
