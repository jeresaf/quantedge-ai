# Phase 21C.7 — native audited broker restart and principal separation

Baseline C.6: a8227680010a65c7ee4bfe21eb0130e16b456345 (23/23 hosted runs).

This dedicated hosted fixture keeps actual OpenBao v2.7.3 alive under a
distinct UID/GID, separate from the broker/audit producer, the two signing
sinks, witness and public recipient. No supplementary groups, no Linux
capabilities or privilege escalation. Both roles are probed for denial
of foreign private credentials, directories and process state. Only the
trusted root supervisor owns issuer keys and OpenBao initialization/root
authority. Credential generation directories are root-owned, group-accessible
only to the producer; files are 0440. Actual synthetic bearers are persisted
in this temporary fixture as plaintext in these read-only files, not as a
production protected-storage design. The OpenBao store is in-memory.

The broker reconstructs TLS contexts, actual bearer, leaf pins, signed CRL
and exact binding on every restart. It refuses forwarding while the signed
audit gate is unavailable, locked, stale or mismatched. An ACTIVE exact
generation is checked against actual native least-privilege read behavior.
Upon activation the signed audit history must advance first, then the
replacement actually reconciles native read/least privilege/retired bearer
denial before ACTIVE. The separate activation broker exits after installation
but before durable ACTIVE; a restart with a committed audit alone remains
locked. Explicit forward continuation is idempotent. A stale bundle on a
newly launched broker cannot pass admission. No native state mutation is
inferred from audit evidence.

Qualification captures 47 ordered cases, six actual SIGKILL terminations
of running brokers plus one abrupt activation-process exit, a witness loss,
native certificate and token retirement, unchanged version after initial
test write, and exact signed checkpoint after restart. This is not a
whole OpenBao restart or a persistent-store recovery qualification.
A separately keyed recipient UID verifies the public signed history.
All principals share the same physical hosted machine; the root supervisor
remains trusted. No genuine cross-host transfer or independent admin
attestation occurred.

Verify on matching candidate source with separately authenticated pins:

    python -B -m deployment.phase21c7_recovery verify --commit "$COMMIT" \
      --report report.json --report-pin "$REPORT_PIN" \
      --archive public-audit.zip --output verification.json

Owner-controlled disposable VM C.1/C.2 acceptance, protected persistent
native storage, real cross-host custody and production admission are
blocked. No actual provider data or credentials, provider access, spend,
holdout release, new research attempts or order placement is authorized.
