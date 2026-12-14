# Phase 12D.2 — deterministic disagreement disposition

Baseline 9adb8dae3d8653200ed8eec8008d9fa913b10ef2: 20/20 visible hosted workflows passed. The resolver verifies the fixed checkpoint and reconstructs the submitted critic assessment before producing a disposition. Findings are linked to trusted route receipts, critic finding identities and a chained disagreement record. Evidence-integrity failure takes precedence over recorded veto, then substantive critic objection, cancellation, incomplete evidence and fixture agreement. Cancellation and recorded vetoes remain explicitly visible even when a higher-priority block applies. A substantive objection may precede a scheduled fixture veto (e.g. missing strategy fields before validation). There is no majority vote, override, retry, or new admission authority.

Use the existing checkpoint, specialist report and critic assessment files in a trusted private directory:

    python -m quantedge.intelligence_resolution /tmp/qe-fixture-export.json /tmp/qe-specialist-report.json /tmp/qe-critic-assessment.json --sha256 <exported-digest>

Six tests cover all four complete routes, 40 nonterminal prefixes, ten nominal cancellation positions, cancellation with prior veto, integrity precedence, forged assessment/resolution and frozen authority/hash chains. Hosted qualification pending; local tests deferred as agreed. This is a separate deterministic evidence-only reference, not actual autonomous consensus, human adjudication, durable escalation or transactional supervisor enforcement. Malformed evidence that cannot be validated is rejected, not silently accepted. No external provider, real market data, economic evaluation, holdout access, live orders, research or production admission.
