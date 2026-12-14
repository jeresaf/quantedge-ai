# Phase 12B.4 — persistent fixed-checkpoint acknowledgement reference

Baseline 7431c8390e87a8d7c6cfb1aa4f581286cfeaf245: all 20 visible hosted workflows passed. This batch adds a separate SQLite inbox for one independently fingerprinted portable fabricated checkpoint. It stores the exact canonical checkpoint and verifies it on every read. Acknowledgements are deterministic receipt records bound to the transcript, message and preceding acknowledgement. A transaction under BEGIN IMMEDIATE compares the expected cursor and head before acknowledging the next exact message. All persisted receipts are recomputed on reopen. A wrong checkpoint digest, unexpected message or stale cursor cannot advance the inbox.

    python -m quantedge.intelligence_inbox create /tmp/qe-fixture-export.json /tmp/qe-inbox.db --sha256 <exported-digest>
    python -m quantedge.intelligence_inbox show /tmp/qe-inbox.db --sha256 <exported-digest>
    python -m quantedge.intelligence_inbox ack /tmp/qe-inbox.db --sha256 <exported-digest> --cursor <current-cursor> --head <current-head> --message <next-message-sha256>

Use fresh paths in a trusted private directory. The inbox is bound to a fixed checkpoint; newer supervisor checkpoints are not automatically synchronized. ACKNOWLEDGED means only that the available reference messages have acknowledgement records, even for a pending or cancelled supervisor. No actual message transport, authenticated agent delivery, cross-host fencing, agent invocation or exactly-once external effects. The database owner can replace or roll back the entire store; the independent checkpoint digest does not attest acknowledgement freshness. Publication uses same-filesystem no-overwrite hard linking, not a power-loss guarantee.

Six regression methods cover all four complete routes (68 acknowledgements), cancellation/empty prefixes, competing acknowledgements, uncommitted rollback, wrong identity and tampering/no overwrite. Local tests deferred to agreed checkpoint, hosted qualification pending. No models, external data, holdout, economic evaluations, orders or production authorization.
