# Phase 12D.1 — deterministic specialist criticism

Baseline c0dab7ae280d6a5a15f222e2aa0c3e24e15d1554 passed all 20 visible hosted workflows. This batch adds six fixed-fixture critics: data quality, research, strategy, validation, risk and governance. The first five evaluate the submitted products using separate consistency rules; governance compares the supplied report to the qualified specialist reference and checks frozen authority. The critics do not invoke a provider or perform financial evaluations. A correctly reported fixture veto still produces a substantive challenge, not a governance integrity failure.

The assessment is bound to the verified checkpoint and actual submitted report bytes (canonical JSON). Fixed finding codes, ordered hashed receipts, missing/skipped role states, and distinct incomplete/cancelled/challenged/no-challenge outcomes are retained. A no-challenge finding is not an approval or admission decision. The CLI reads bounded checkpoint/report files:

    python -m quantedge.intelligence_specialists /tmp/qe-fixture-export.json --sha256 <exported-digest>
    python -m quantedge.intelligence_critics /tmp/qe-fixture-export.json /tmp/qe-specialist-report.json --sha256 <exported-digest>

Use a fresh private report file for the first command's output. Six tests cover four scenarios, all 40 nonterminal prefixes, cancellation, semantic tampering even after rehash, cross-task/authority mismatch, and invalid inventory/assessment tampering. No local tests until the agreed final acceptance checkpoint. Hosted qualification pending. This is a separate deterministic assessment, not independent human review, statistical validation, autonomous critic models, persisted adjudication, or enforcement inside the unified supervisor. No market data, holdout access, economic evaluations, live orders, research or production admission.
