# Phase 21B.5/6 — signed audit, monitoring and synthetic configuration recovery

Baseline: 8cc21c1e2baed2b0c491a0e79ef38fa185f53803.

## Hosted CI correction

Exact baseline concluded 17/19 successful workflows. Both failed rehearsals
ran 834 tests and reported one failure in
`test_controller_rejects_public_directory_and_bad_clock`.

- Phase 19 full acceptance: https://github.com/jeresaf/quantedge-ai/actions/runs/49987374958
- Consolidated acceptance: https://github.com/jeresaf/quantedge-ai/actions/runs/49987374850

Root cause: their restrictive umask 077 masks mkdir(mode=0755) to 0700,
so the test had not actually made the directory public; rejection is
correctly not raised for a private directory. The regression now creates the
directory privately, explicitly chmods to 0755, verifies actual mode and
expects refusal. Controller guard, strict zero-skip acceptance and security
requirements are unchanged. Reproduce under both umask 077 and ordinary umask.
New hosted confirmation is required; no retrospective qualification.

## Audit implementation

Two separately executed local sink processes hold distinct Ed25519 keypairs.
Each accepts only the canonical fixed schema (attempt, phase, known synthetic
configuration digest, integer fixture clock, deterministic event ID). No
free-text fields, arbitrary payload or actual secrets are allowed. Each
record signs the sink-specific sequence, preceding record digest and event.
An append holds a process lock, verifies the complete existing chain, writes
a bounded record and fsyncs before acknowledging. A separate witness key
signs a checkpoint containing both sequence heads, common event-stream
digest, event count and prior checkpoint digest. A trusted controller
stores the current pin; restart detects partial writes, missing records,
unexpected tails, divergent logs and stale/replayed checkpoints.

**Scope:** distinct signing keys/processes and separate private directories
on the same OS user and filesystem. This is not independent storage media,
administrative separation, WORM, physically remote audit or production
key custody. Local integrity seals alone cannot prevent a privileged actor
from rolling back all trusted state, keys and storage. The public export is
verifiable without private keys if the expected trust and latest checkpoint
pins are held independently. The qualification report states both pins;
an independent reviewer must retain the latest pins outside the host.
No signatures in this package are independent D7/D8/D9 approval.

Monitoring reports HEALTHY or BLOCKED with specific sanitized reasons:
transaction locked, invalid/rollback clock, configuration integrity, audit
integrity/unavailable, stale heartbeat, or invalid journal/lock. A 60-second
fixture freshness limit is deliberately chosen, not owner-approved.
An explicit heartbeat can refresh an intact but stale fixture, never bypass
audit integrity. No monitoring daemon or alerts integration is deployed.

## Transaction and recovery

The fixture changes only an inert configuration digest. No actual process,
provider, application data, certificate, OpenBao lease, trade or order is
mutated. Before change the controller's durable atomic journal is LOCKED.
The PREPARE event must be written and checkpointed to both sinks before
staging. After staging, the decision to commit is durably recorded before
COMMIT is published. Only after both receipts and witness checkpoint does the
journal become ACTIVE.

If interrupted before the durable commit decision, explicit recovery restores
the previous synthetic digest at a new monotonic attempt, publishes ABORT,
then returns healthy. If interrupted after the decision, it verifies staged
configuration and idempotently finishes COMMIT. Recovery reconciles only the
single expected event extension of the pinned checkpoint; missing sink
receipt can be reconstructed only from the expected journal event. A
checkpoint completed before caller acknowledgment is not duplicated. No
automatic fallback to old revoked credential or reactivation of prior real
application state. This is idempotent recovery, not a general client request
idempotency contract. Unexpected or corrupt state stays blocked.

The explicit qualification exercises seven actual abrupt child-process exits,
real ENOSPC on the /dev/full fault device (not a full host filesystem),
actual blocked sink subprocess timeout, and a timeout after fsync but
before acknowledgment. It also verifies rehashed forged signature denial,
partial/truncated log rejection, independent trust/key/checkpoint pin
mismatch, and replay of both stores plus witness while the controller retains
the newer pin. The real OpenBao response-only commit ambiguity and deployment
rollback remain NOT_TESTED; process exits are not power loss tests.

## Reproduce

From an exact clean checkout on disposable Linux, with Python 3.12+, OpenSSL
Ed25519 support, and /dev/full:

    COMMIT=$(git rev-parse HEAD)
    (umask 077; python -m unittest discover -s tests -p 'test_phase21b*.py' -v)
    python -m unittest deployment.test_phase21b_live -v
    python -m deployment.phase21b_operations_qualification --commit "$COMMIT" \
      --output /tmp/qe21b56-qualification.json --public-export /tmp/qe21b56-public

Use fresh output paths. The full fault-injection fixture is not skipped in the
foundation test discovery: it is separately invoked; smaller actual signed
audit tests run in the normal discovery suite. Public export verification:

    python -m deployment.phase21b_operations verify-export /tmp/qe21b56-public \
      --trust-pin EXPECTED_TRUST_SHA256 --checkpoint-pin EXPECTED_CHECKPOINT_SHA256

Take the expected pins from the retained qualification report (or an
independent custody source). Public keys, signed records and checkpoint only;
no private keys. A replacement export from a new fixture will have different
random signing keys/signatures, hence different digests. Case inventory and
semantics, not random signature bytes, are reproducible.

## Outstanding for Phase 21B.7

Actual distinct-UID systemd/nftables VM qualification remains unrun. Integrate
the actual mTLS broker and OpenBao with service boundaries and remote,
independently held audit stores/checkpoint witness; exercise real response
acknowledgment ambiguity, storage outages, service restart, independent audit
recovery and deployment rollback including actual credentials. Production CA
and provider-side revocation, owner topology and independent D7/D8/D9 review
remain mandatory. All authority flags remain blocked, actual API spend zero.
