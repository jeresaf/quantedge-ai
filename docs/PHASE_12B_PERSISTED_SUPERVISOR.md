# Phase 12B.1 — persisted synthetic supervisor reference

Phase 12A baseline bd2caff9eda5f05d7f7aa37047ed2331ef4e116d has 20/20 visible push/PR workflow successes. Phase 11E remains independent and blocked. This batch adds a bounded SQLite reference checkpoint for one fixed fabricated route per freshly created private file. It does not call models, agents, tools, data providers or the existing signed synthetic worker.

Each advance verifies the entire persisted receipt prefix against the deterministic Phase 12A scenario, checks an explicit expected cursor and head, and commits one transition under BEGIN IMMEDIATE. A competing stale writer is rejected. A cancelled route stores a terminal monitor receipt referencing the completed prefix. Reopening validates all receipts; no retries or new economic experiments are authorized. An uncommitted write must roll back. These are trusted local fixture records, not independently authenticated audit evidence: a trusted database owner could replace the entire fixture. No multi-host coordination, external model calls, paid provider, execution adapter, production service or new dependency is introduced.

Six regression tests cover four scenarios across reopen, cancellation, simultaneous stale writers, transaction rollback, tampered receipts/existing destination, and frozen authority. Hosted qualification pending. Local tests deferred to the final agreed checkpoint. Optional LangGraph comparison is deferred until the native transition reference is qualified.

Operator demonstration after qualification (fresh disposable path):
    python -m quantedge.intelligence_checkpoint create /tmp/qe-fixture-new.db --scenario risk_veto
    python -m quantedge.intelligence_checkpoint show /tmp/qe-fixture-new.db
    python -m quantedge.intelligence_checkpoint advance /tmp/qe-fixture-new.db --cursor 0 --head <printed-head>

Use the current cursor and head for every transition; cancel uses the same arguments. No real data, orders, holdout access, budget changes or admission changes.