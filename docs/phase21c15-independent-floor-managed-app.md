# C.15 — independently keyed online rollback floor and actual offline application integration

Baseline C.14 efbf84190261eb26fd74dcbabc18570cd5cb97eb:
27/27 push-triggered workflows passed and 51/51 native qualification cases.
C.14 summary pin: 70a869a6b23a0c2d354c2ab41de6d6bae809186af3800e7b22ec84a4d8b917c1.

## Scope
The native OpenBao single-node Raft service and authority remain on the
disposable isolated CI machine. A sixth capability-free UID operates a
separate floor service with an independent CA, service/client keys, signing
key and private journal. The authority has only the pinned mTLS client
credential and signed-receipt interface, not floor private files or signing
material. The native backend identity cannot substitute for the floor
client. Only the authority can call the floor. The supervisor/root remains
trusted; simultaneous rollback by root of all services is outside scope.

The floor stores an exact deterministic authority journal and publishes
monotonic CAS transitions under an interprocess lock. It reconstructs the
only permitted next event, refusing a stale predecessor or incompatible
event. The authority checks the signed floor, local state, native version,
native value hash and transaction marker before admitting any operation.
The intent is local, but there is no locally writable rollback floor.
Four durable fault points remain explicit. A lost acknowledgement is not
proof of non-commit, and recovery never issues a second native CAS.

## Actual application path
The existing quantedge.provider_integration offline SQLite reservation,
worker, response validation and completion path gains an explicit managed
fixture mode. Its policy fingerprint is distinct from the legacy offline
policy; managed metadata and dispatch inventory must agree with that policy.
The native authority commits a fabricated task marker before the SQLite
reservation is durably published. A role-scoped stable nonce prevents a denied source request from poisoning
the destination role. A globally stable task marker is scoped to the run,
pinned binding, fixed managed policy and task (not role, database path or
version). Both the native authority and independent floor reject reuse of a
committed managed marker. This protects fresh replicas and post-cutover roles
without letting an uncommitted denial burn another role's task. The legacy invocation API refuses a managed ledger. If online
authority or the independent floor is unavailable, no new reservation,
worker execution or fallback occurs. Offline worker output and reservation
outcome still use the existing validated provider fixture workflow.

A marker committed remotely before an ambiguous local outcome is consumed:
do not retry or assume the worker completed. The hosted fixture includes an
actual application invocation interrupted after native CAS, exact operator
reconciliation, and denial of retry. Offline worker completion after a
permitted dispatch is not a lease, production credential, or authorization
for later external operations. The legacy unmanaged offline fixtures remain
supported and cannot contact a provider. The managed ledger is not protected
against arbitrary code or database surgery by its own UID; the external
authority journal remains the point-of-dispatch replay boundary. No paid
provider gateway is enabled, and no real provider/key/environment secret is
loaded.

## Qualification
- Distinct UID, native/front/floor trust separation, cross-UID file and TLS
  denial, stale floor CAS refusal.
- Actual offline source/destination application calls with SQLite evidence
  and real built-in worker subprocess execution; legacy entrypoint bypass,
  duplicate/replica/cross-role replay, retired source and floor outage
  denied without new application ledger mutation.
- Cold restore both local authority journal and native Raft store together
  while retaining the independent floor; admission must refuse. Restore
  exact current state and verify success.
- Four actual authority process exits; independent-floor pin validation and
  exact recovery. Verify signed floor journal and native report agree with
  signed application observations and fault records.
- Hosted namespace execution only, not a two/three/four-physical-host
  acceptance, and not production application integration. No real access,
  real trades, provider spend, release or promotion.

Next: independently operated disposable VMs and retained external floor,
network partition/firewall/restore evidence, C.1/C.2 and C.13 owner runs,
actual service deployment boundary and independent review. Do not run the
privileged fixture on original Host A/B or production systems.
