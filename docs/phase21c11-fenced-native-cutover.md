# Phase 21C.11 — cooperative single-active native cutover

C.10 parent 0a79f148b3348e9e83069dae01ab105aefcb28cb passed 27/27 hosted
workflows. C.11 repeats the full 186 native C.7–C.10 cases, then exercises
46 cutover cases in an actual disposable OpenBao and loopback mTLS fixture.

A new distinct Linux UID (11223) owns an Ed25519 fencing authority and durable
signed three-epoch chain: SOURCE_ACTIVE → DRAINED → DESTINATION_ACTIVE.
The C.10 separate recovery signer authorizes an intent precisely bound to its
signed staged receipt, credential generation, signed audit checkpoint and
fencing key. The root-maintained independently located floor pins each
committed epoch; it is advanced only after journal publication. Any mismatch
denies admission. The authority verifies the real signed audit snapshot and
checks its hash on every admission. Both actual broker listeners request a
peer-authenticated local authorization and hold the same shared kernel lock
through the complete request, including durable audit and forwarding.
Transitions require the exclusive lock. A separate source UID process proves
actual nonblocking exclusive-lock contention, then releases the shared
admission so the real transition can execute. Abrupt journal publication
exits, stale signed journal restoration with the current floor intact,
authority SIGKILL/restart, replay and both broker restarts are tested.

The source remains live but denied after activation. The original pre-fence
broker is killed, and its runnable C.9 envelope removed before migration.
Destination startup requires epoch 3 and the exact staged C.10 encrypted
transfer; the receiver UID reconstructs credentials in memory. Destination
reads, auditor access, stale CAS, revoked TLS and role denial are tested
against native OpenBao; only the destination commits the next synthetic
CAS version. The source key service is stopped and stale source/legacy
restart is refused. The signed rotation checkpoint remains unchanged.
The C.10 parent report describes the earlier staged checkpoint; the C.11
report describes the later actual fixture cutover.

## Qualification boundary

Single kernel, one trusted root orchestrator, one file lock, one shared native
OpenBao backend. Source and destination cooperate with the lock and fence;
the shared migrated native credentials are not provider-side fencing tokens.
A compromised broker that bypasses the guard, compromised root that replays
both journal and floor together, independent physical host, network partition
or distributed consensus is not qualified. The destination fixture broker
runs under the destination recipient custody UID; it verifies the pinned
public audit snapshot rather than continuously querying the source live audit
chain. Actual source cutover within the fixture does not authorize production
migration. No externally transferred keys or credentials, real provider,
economic evaluation, model calls, spend, orders or holdout release. Owner
controlled C.1/C.2 VM acceptance, D7/D8/D9, independent custody, production DR
and production admission remain blocked.

Verify exact candidate and public evidence:

    python -B -m deployment.phase21c11_cutover verify --commit "$COMMIT" \
      --report report.json --report-pin "$REPORT_PIN" \
      --archive public-audit.zip --output verification.json
