# Phase 12C.2 — persistent specialist output reference

Baseline b729ab1cd602e6d054c60136473e24f5b9ccc6c4 passed all 20 visible hosted workflows. This adds a separate local SQLite store for one fixed verified fabricated checkpoint. It binds the reference specialist report and message transcript and reconstructs every output record and its dependencies on each read. A transaction checks expected cursor, previous output fingerprint and next output identity before storing the exact reference record. A skipped role stores a null product, not an invented result.

    python -m quantedge.intelligence_outputs create /tmp/qe-fixture-export.json /tmp/qe-outputs.db --sha256 <exported-digest>
    python -m quantedge.intelligence_outputs show /tmp/qe-outputs.db --sha256 <exported-digest>
    python -m quantedge.intelligence_outputs record /tmp/qe-outputs.db --sha256 <exported-digest> --cursor <current-cursor> --head <current-head> --output <next-output-sha256>

Use fresh paths in a trusted private directory. Six tests cover all four routes (40 output records), empty/cancelled prefixes, stale concurrent commits, rollback, incorrect checkpoint/output identities and missing dependency records/no overwrite. RECORDED refers only to the fixed prefix, not workflow completion. Reference functions are recomputed during validation; this is exactly one committed record per cursor, not exactly-once computation, authenticated agent execution or a distributed queue. The transcript binding does not prove inbox acknowledgement. No synchronization with newer checkpoints or live supervisor. A trusted database owner can roll back records. No external models, real data, economic evaluation, holdout access, orders, or promotion. Hosted qualification pending; local testing deferred.
