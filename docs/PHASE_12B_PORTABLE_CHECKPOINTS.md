# Phase 12B.2 — portable supervisor checkpoints

Phase 12B.1 baseline 57e5eef183ee476ff16a8f24ed5a4a1ef00dd550: 20/20 visible hosted workflows passed. Security stream f922e5f independently passed 19/19; no branch merge or admission change.

The portable format contains a canonical JSON envelope and a fixed fabricated route prefix. Export prints a SHA-256 fingerprint. Verification requires a separately supplied expected fingerprint, reconstructs the exact reference route and all counters, and rejects invalid, noncanonical, oversized or altered evidence. Restore replays the validated prefix via the existing transactional supervisor, preserves cancellation, verifies the resulting SQLite state and publishes a fresh database using a same-filesystem no-overwrite hard link. The destination directory must be trusted and support hard links. This is atomic visibility, not a crash/power-loss durability guarantee. Original and restored fixture databases are separate demonstrations, not mutually fenced replicas.

    python -m quantedge.intelligence_portability export /tmp/qe-fixture-new.db /tmp/qe-fixture-export.json
    python -m quantedge.intelligence_portability verify /tmp/qe-fixture-export.json --sha256 <printed-digest>
    python -m quantedge.intelligence_portability restore /tmp/qe-fixture-export.json /tmp/qe-fixture-copy.db --sha256 <printed-digest>

Use fresh paths in a private directory. A digest communicated independently can detect accidental modification but does not authenticate the operator or establish freshness; replay of a valid earlier export is possible. This is portable fixed-fixture state, not independent security approval, an execution ledger, or historical research custody. Six tests cover every prefix of four scenarios, all cancellation positions, rehashed tampering, existing destinations, input constraints and stale cursor rejection. Local testing deferred to final checkpoint; hosted qualification pending. No external models, real data, holdout access, economic evaluations, order placement or production authorization.
