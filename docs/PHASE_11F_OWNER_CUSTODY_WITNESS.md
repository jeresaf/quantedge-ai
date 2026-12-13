# Phase 11F — owner custody witness and safe repeated invocation

Operator transcript supplied on 2026-12-13 reports successful offline verification on the ThinkPad at the original-custody destination, before and after pulling main 37f94454fb7d5a3c28cb2a35f025a9020ce15b7a. The operator also reports downloading the consolidated GitHub custody artifact. Observed reported output (repeated three times):

    {"explicit_logged_evaluation_executions":706,"external_authenticity":"UNVERIFIED","index_sha256":"930043f512f0e7a764d3b8388d9a604ccf1f1e774e4b26a11f613c5bd8f994b5","promotion":"BLOCKED","status":"OFFLINE_CUSTODY_VERIFICATION_ONLY","verified_files":8,"verified_original_attempts":118}

This index matches the previously inspected PR #29 owner rehearsal. Owner-held verified copy is reported present. Transcript is operator-supplied, not an independently collected disk image, evidence bundle or external custody attestation. Separate redundant storage, independently retained manifests and actual independent reviewer witness remain outstanding.

Repeated export encountered TLS timeout and later a fresh-destination rejection. The previous shell AND-list did not exit on its first failed test under errexit; it could attempt network retrieval even when the destination already existed. New behavior: an existing directory is verified offline and the verifier's exit status returned. Existing invalid directories are not replaced; files and final-component symlinks are rejected. Fresh paths still require a clean checkout and use bounded download and exact archive verification. Trusted local filesystem boundary; no race-free guarantee against hostile concurrent filesystem mutations. Four shell regression tests exercise the branching using command stubs; real bundle verification remains covered by existing tests and prior hosted rehearsals. PR #37 passed all 19 reported pre-merge workflows (9 push, 10 pull request) and merged at f47395d5e526c4438af3066b7e2bd217948cb19b. Post-merge qualification pending.

PR #36 merged at 37f94454fb7d5a3c28cb2a35f025a9020ce15b7a; all four reported main push runs passed. Runtime run 49128098865 inventory, Debian review and attestation succeeded; 63 blockers remain. Actual blocked dossier digest 6aeca39ee5e3ee358aadccc3f8ae01cd4a46afa5f73ebc2dbb0cb9f5f81fc075. No release authorization or holdout access.

Next owner action: store bundle and independently retained trusted manifests separately from the checkout and verify the copies, then obtain independent custody witness. Original ledger reconciliation completed according to the operator transcript below. Do not overwrite the verified bundle. Local historical inventory, physical-host recovery, security disposition and independent admission remain open. No new economic evaluation.

## Local original-ledger reconciliation witness

Operator supplied terminal output on 2026-12-13 from the existing virtual environment and verified owner bundle, using the reviewed checkout manifests and a fresh report path. Exact reported result:

    {"classification": "ORIGINAL_LEDGER_RECONCILIATION_ONLY", "distinct_campaign_ids": 5, "divergent_campaign_ids": 0, "ledger_attempt_occurrences": 118, "matching_campaign_ids": 0, "promotion": "BLOCKED", "sha256": "145a55fca35f3355bfa00133ae7a4a29a5c7c252e0fcaacd65375c27663e9d67", "unique_ledger_bytes": 3}

The report digest exactly matches the hosted original-ledger review in run 49114207955. Owner-reported offline reproducibility of the three retained original ledgers is established; the report file itself and execution environment were not independently acquired. No new market data or economic experiment is required for this review. The result covers the three original archives only, not other historical local registries, signed synthetic budget ledgers, or missing historical observations. The 118 original attempts are not a complete independent trial count. Preserve the report alongside the custody evidence. Independent storage witness, local registry inventory, physical recovery, security disposition and research admission remain open. No authorization or promotion.
