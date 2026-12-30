# Phase 21C.17 — Cross-node managed offline application

## Boundary and predecessor

C.16 exact commit `32a3c866e5385ddf59b841a46d9638b49dc9d0e6`, summary SHA-256
`d6dd6db5b101b93dbec710d0b09652f81050e763fd8338ae3ecf7eeec919756e`.
Its 33 returned exact-commit workflows completed successfully. Existing
C.15 loopback application policy and C.16 protocol remain supported with
their original scope. C.17 does not admit a real provider, real data,
credentials, spending, orders, research, holdout, release or promotion.

C.17 adds the separate `C17_REQUIRED` normal offline integration policy
and ledger classification `C17_MANAGED_NETWORK_OFFLINE_PROVIDER_ONLY`.
Ledger metadata pins the exact run, C.16 front configuration, floor
binding, externally chosen network digest, network scope and application
role. Its source closure includes C.17 executable application, qualification
and contract regression. Each dispatch validates the network binding and
runs the existing UID, capability, interface/route and execution-node
preflight before a single authority request; owner mode additionally
requires explicit owner attestation, a genuine isolated non-container
systemd VM and exact detached clean checkout with verified source bytes.

The request marker is globally stable across source/destination and replicas
within the run and exact policy (role-scoped nonce, one marker per task).
The network policy does not permit alternative worker fault modes. A
managed ledger cannot use the legacy invocation or a loopback fallback;
wrong or missing bindings fail closed. An acknowledged authority commit
precedes the existing SQLite reservation and offline worker. If the native
commit occurs but acknowledgement is lost, the transaction rolls back and
the worker does not run. Reconciliation finishes the exact authority/floor
intent; it **does not** replay the application task. A subsequent attempt
with its marker is denied. This is conservative at-most-once dispatch of
fabricated tasks, not exactly-once business completion or global monetary
budget across independent machines. Do not infer production privilege from
a local offline fixture, and do not treat this implementation as protection
against arbitrary code execution by a compromised application principal.

## Hosted qualification

The root supervisor provisions disposable test PKI and five Linux network
namespaces with the same C.16 fixed topology and six unprivileged UIDs.
The supervisor is common trusted custody, not an independent owner. Real
OpenBao 2.7.3 Raft storage and independent signed floor are used. Users of
the source/destination namespaces execute the real local offline application,
not a mock worker.

Cases cover external pin and node rejection, legacy/loopback fallback
denials, source/authority/native/floor partitions, source success and replay
denials, drain/activation, retired source, destination cross-role replay, two
concurrent destination ledgers racing the same task, floor partition,
actual native-commit process exit, pending startup denial, wrong-pin and
partitioned reconciliation denials, exact forward recovery and retries on
both destination ledgers. The verifier checks the exact signed application
observation sequence, continuity per ledger, actual worker outcomes (zero
provider/credential/spend/order), operator receipts, matching signed
authority/floor state, native commitment and reconstructed recovery pins.

## Legacy native reliability

The earlier C.8 and C.11 fixture workflows had intermittent HTTP 400 on
`POST /qe-provider/config` immediately after creating the KV mount.
Both use C.7's shared native setup. The candidate introduces bounded
read-only GET readiness (50 attempts, 100 ms spacing), accepting only
transient HTTP 400/404 during that just-created mount initialization.
The configuration mutation remains a **single** CAS-required POST, with an
explicit GET verifying boolean `cas_required=true` before policy/enrollment.
Unexpected statuses, exhaustion, write error or incorrect readback fail.
Local deterministic regressions cover the transition, exhaustion, non-transient
statuses, no mutation retry and strict readback. Hosted C.7–C.11 exact
candidate runs are needed before considering the recurring issue resolved;
one passing run alone cannot prove recurrence will never occur.

## Owner procedure (not executed by hosted CI)

Follow `docs/phase21c16-private-network.md` on five independently operated
owner-controlled guests, using the **C.17 candidate** and freshly generated
certificates/keys. Keep native and floor administrators independent, and
provide a trustworthy network binding digest from a separate channel.
C.16's public owner binding command computes the source closure for this
candidate; an old C.16 binding cannot be reused on the new code. Network
isolation and owner preflight must pass. Provision fresh directories only.
On source and destination, use the existing service UID/GID with all
capabilities removed and `NoNewPrivs=1`, e.g. from each isolated guest's
console (same `setpriv` prefix and working directory as C.16 runbook):

```bash
python -B -m deployment.phase21c17_application create \
  --root "$ROOT" --pin "$NETWORK_PIN" --role "$ROLE" \
  --ledger primary --attest DISPOSABLE_QE21C16_OWNER_VM_NO_PRODUCTION

python -B -m deployment.phase21c17_application invoke \
  --root "$ROOT" --pin "$NETWORK_PIN" --role "$ROLE" \
  --ledger primary --task 0 --epoch 1 --version 1 \
  --attest DISPOSABLE_QE21C16_OWNER_VM_NO_PRODUCTION
```

The latter example is source-only in the fresh epoch-1 state. For
destination use the operator-drained and activated epoch and exact current
version; select an unused fabricated task. Never automatically retry after
transport ambiguity. Capture public signed application observations,
operator/authority/floor evidence and separate native administrator evidence.
Owner mode prohibits hosted fault injection. Conduct owner-controlled link
cuts and supervised service stop/recovery using only disposable fixture
data. The C.17 verifier for hosted evidence deliberately refuses owner-mode
classification. Independent acceptance of owner evidence remains a separate
gate; do not promote on hosted success alone.
