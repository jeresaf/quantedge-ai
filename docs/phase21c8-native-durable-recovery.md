# Phase 21C.8 — native durable Raft storage, restart and cold restore

Baseline C.7: 934c47b8eb53919f2c2e417a3aed6fd2e9b34663 (24/24 hosted workflows).
The prior C.7 fixture remains in-memory by default; C.8 opt-in uses an
actual single-node integrated Raft store owned by the separately confined OpenBao UID. It runs the
47 prior broker lifecycle cases and 56 new native storage recovery cases.
The root supervisor controls the disposable store, CA, unseal key, and
backup custody. No protected production credential storage is established.

The root supervisor stops native OpenBao before taking private cold copies
of the physical encrypted Raft store. The inventory includes all directories and
regular files, bounded sizes and SHA-256 hashes, rejects symlinks and hard
links, and is bound to the expected signed rotation checkpoint, binding
digest, and generation by an externally retained manifest pin. Restore
verifies the entire inventory before publishing a fresh destination and
reinstates the native UID. The cold restore tree is fsynced before rename.
No raw store snapshot, unseal material, bearer or raw logs are exported.
This is a single-node stopped-process physical copy, not multi-node Raft HA or the official Raft snapshot API,
online backup or an independently managed disaster recovery deployment.

Native actual SIGKILL, restart and sealed lifecycle require manual correct
unseal; wrong unseal is denied. The replacement token, revoked old token,
CRL and role policy must survive restart and restored current image.

The dedicated broker recovery mode checks the exact runtime binding under
the signed audit gate, then performs a least-privilege native probe read.
The probe must show the known fixture data version 2, the current gateway
bearer must lack metadata privilege, and the retired bearer must be denied.
While native is down/sealed or stale, all broker roles deny rather than
forward the caller's operation. The probe itself is a native read, not a
forwarded caller operation. This is fixture-specific, not general freshness
attestation, automatic production scheduler or distributed transaction
protocol.

An older otherwise valid snapshot is rejected against the later authority
pins. A separate deliberate fault clone uses the OLD pins while the signed
gate remains current. Native rollback can revive the old bearer, so the
broker must refuse all roles (including writes). The latest verified
snapshot is restored into a fresh directory; its native KV, revocation and
audit gate are reconciled and stale CAS remains denied. This containment is
at the broker boundary; a trusted administrator controlling native store
restore and direct native endpoints is still security-critical. Physical
host custody and independent storage administrator are not established.

Verify the public evidence on exact candidate source with externally pinned
report and artifact hashes:

    python -B -m deployment.phase21c8_durable verify --commit "$COMMIT" \
      --report report.json --report-pin "$REPORT_PIN" \
      --archive public-audit.zip --output verification.json

No provider access, actual API expenditure, model calls, economic evaluation,
holdout release, real orders or promotion is authorized. Owner-controlled
C.1/C.2 VM execution, protected credential store and independent cross-host
custody, D7/D8/D9 and production admission remain blocked.

The initial hosted candidate failed before initialization because the legacy
file backend was removed in OpenBao v2.7. The corrected candidate retains
the signed v2.7.3 release and uses supported single-node integrated Raft
on a separate loopback cluster port. See the official release announcement:
https://openbao.org/blog/release-v2-7-0/ and storage configuration:
https://openbao.org/docs/configuration/storage/raft/.
