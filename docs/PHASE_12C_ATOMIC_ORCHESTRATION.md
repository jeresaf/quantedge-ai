# Phase 12C.3 — atomic synthetic orchestration reference

Baseline d6ba9aad0437b38eb45b1875f331aecb49e48db8 passed all 20 visible hosted workflows. This batch creates a new private SQLite fixture database, without modifying the earlier supervisor, inbox or output stores. It uses the existing routing, message projection and specialist reference functions. A single BEGIN IMMEDIATE transaction checks the expected composite cursor/head, appends the next fixed route, dependency messages, acknowledgement receipts and corresponding output, and verifies the complete persisted prefix before committing. Acknowledgements bind stable message and recipient receipt identities, rather than the changing transcript-prefix hash. They precede output insertion within the transaction. Any failure rolls back the entire transition.

    python -m quantedge.intelligence_orchestrator create /tmp/qe-orchestrator.db --scenario nominal
    python -m quantedge.intelligence_orchestrator show /tmp/qe-orchestrator.db
    python -m quantedge.intelligence_orchestrator advance /tmp/qe-orchestrator.db --cursor <current-cursor> --head <current-head>

Cancel accepts the same cursor/head arguments. Use fresh paths in a trusted private directory. Six regression methods cover all 44 route-prefix positions, 10 cancellation positions, late insertion failure rollback, competing advance/cancel, missing dependent records and no-overwrite/stale token rejection. Hosted qualification pending; local testing deferred to agreed checkpoint.

This is a deterministic reference, not a migration of existing stores, distributed orchestration or actual inter-agent transport. Pure adapter calculations are repeated during reference verification, including before acknowledgements are persisted; only committed records are atomic, not external computation. No independent freshness/authenticity, actual agent delivery or exactly-once external effects. No external provider, real market data, economic evaluation, simulation execution, holdout access, orders or promotion. The separate security stream and research freeze are unchanged.
