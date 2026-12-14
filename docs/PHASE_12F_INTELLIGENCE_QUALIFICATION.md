# Phase 12F.1 — integrated synthetic qualification

Baseline 94033e87228a0217ebf22ef48e263a7d6c1ccc5e passed all 20 visible push and PR workflows. A new dedicated qualification workflow runs on Python 3.12 and 3.13 and retains evidence for 16 cases: two independent logical runs of each of four complete/blocked routes, four subprocess faults, budget denial, interrupted reservation, cancellation and completion rollback. Each case retains its SQLite ledger and canonical final view. Independent checks reconstruct event fingerprints, reservation charges, balances, state fingerprints and frozen authority. The report includes the checked-out source revision, Python version and SHA256SUMS. Push and pull_request artifacts are separate; PR checkout may be a merge revision, recorded explicitly.

Run from an exact clean checkout, using a fresh output directory outside the repository:

    python -m quantedge.intelligence_qualification /tmp/qe-intelligence-evidence --revision "$(git rev-parse HEAD)"
    (cd /tmp/qe-intelligence-evidence && sha256sum --check SHA256SUMS)

The revision argument is a caller assertion in manual runs; hosted workflow derives it from Git. Logical equality is not physical database reproducibility or authenticated evidence. Failure aborts the command and partial evidence may remain. No real market data, external model calls, economic evaluation, actual spending, holdout, orders or admission. Performance/concurrency workload and final local acceptance remain next. Hosted qualification pending; local testing deferred.
