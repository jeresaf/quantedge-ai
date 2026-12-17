# Phase 21C.3 — live credential rotation and forward-only cutover

Baseline `df35fbd55451681cee0d508ae355644778da3591`: all 19 hosted workflows
passed. Actual Phase 21C.1/C.2 VM evidence remains absent. This batch advances
the isolated fixture and does not replace those prerequisites.

## Durable gate

The private fsync/rename journal serializes activation against the live broker
handler. Its exact states are ACTIVE → LOCKED → ISSUED → REVOKED → VALIDATED →
ACTIVE at the next generation. It stores only certificate/token/CRL hashes
and bounded wall-clock validity deadlines, never credential values. Every
admission reads the journal under a shared lock and denies absent, malformed,
stale, locked, clock-rollback or mismatched state. The writer's exclusive lock
waits for an already-admitted handler to finish; all subsequent requests must
see LOCKED. The process-local install callback executes before the new ACTIVE
journal publication and under the same exclusive lock. An install interruption
leaves the journal in VALIDATED and admission denied.

The trusted fixture controller is responsible for verifying actual certificate
issuance, signed CRLs, native bearer revocation, and replacement permissions
before advancing stages. A marker is not itself proof of a remote mutation.
Two separate abrupt helper-process exits are injected after the durable lock
and revocation markers. Explicit forward continuation validates and activates
only different credential pins and digests; it cannot restore the old
generation. An ambiguous backend mutation without verified reconciliation is
not automatically recoverable. Only one trusted fixture rotation supervisor
is assumed; no concurrent multi-controller or independent administrative
authorization is established. The fixture selects a due credential using its
actual deadline and a bounded renewal-window policy; there is no deployed
continuous scheduler/timer.

## Local live TLS scope

The explicit, non-production qualifier creates a new loopback-only namespace,
uses a real TLS 1.3 listener in a separate process, real OpenSSL-issued leaf
keypairs and a signed CRL. It reloads the trust bundle at the listener, verifies
actual peer certificate pin and CRL, rejects untrusted bundle changes, and
continues only forward after interruption. Nineteen checks include two actual
abrupt child exits, listener restart in LOCKED and ACTIVE states, injected
activation failure, actual old leaf revocation and live denial. The backend
binding digests are **synthetic**, not actual OpenBao/provider credentials.

From an authenticated checkout, where unprivileged user/network namespace
creation is supported:

    COMMIT=$(git rev-parse HEAD)
    OUT=$(mktemp -d)
    umask 077
    unshare --user --map-root-user -- python -B -m deployment.phase21c3_live qualify \
      --commit "$COMMIT" --output "$OUT/rotation-local.json"
    python -B -m deployment.phase21c3_evidence source-receipt --commit "$COMMIT" > "$OUT/source.json"

Authenticate the source receipt against the exact checkout. Retain the
source and report SHA-256 pins separately. The verifier is nonprivileged:

    python -B -m deployment.phase21c3_evidence verify \
      --commit "$COMMIT" --source-pin "$SOURCE_PIN" \
      --local "$OUT/rotation-local.json" --local-pin "$LOCAL_PIN" \
      --output "$OUT/rotation-verified.json"

## Actual OpenBao hosted fixture

The established Phase 21 real OpenBao workflow now invokes a separate nested
C3 exercise within the actual already-running mTLS broker and OpenBao server
from the earlier certificate lifecycle tests. The legacy fixture case
inventories remain unchanged; the new nested report is validated in-process
and included in the existing qualification.json artifact. It exercises the
gateway role in the same UID fixture with its actual old certificate/token,
issuer, unchanged fixture secret version, and temporary bootstrap root.

Thirty checks include scheduled locking, old and staged live broker denial,
signed CRL rotation and native OpenBao CRL readback, actual retired-leaf login
denial, observed native bearer surviving CRL prior to explicit revocation,
old bearer explicit revocation and replay denial with two trusted backend
certificates, new least-privilege token permission checks, forward-only
activation after two journal helper abrupt exits, unaffected auditor
admission and live TLS retirement. Root authority is still temporary fixture
authority and is revoked by the existing caller after exercise. The gate
denies all served application requests while pending; the trusted test
orchestrator may use its separate admin path for reconciliation.

An actual passing hosted run on the exact commit is required before
claiming these real OpenBao cases passed. To verify the nested evidence,
include `--hosted /path/to/qualification.json --hosted-pin "$HOSTED_PIN"` in
the local verification command. The verifier checks the parent and transport
seals, candidate, pinned Bao binary hash, deny-authority flags, exact
nested case inventory, and source hashes. The externally communicated pins
and self-sealed reports do not constitute independent execution or approval.

The C3 same-UID fixture does not exercise live certificate/CRL/token reload
across the C2 UID/nftables boundary or persistent production services.
Neither actual C1 nor C2 VM acceptance is inferred from these results. Their
reports must be collected and verified at their own pinned candidate commits
using their respective runbooks. Production CA key custody, independently
administered CRL distribution, unattended rotation service, provider-side
revocation, external egress, independent audit storage and D7/D8/D9 remain
unqualified. No provider calls, real trading or spend are authorized.
