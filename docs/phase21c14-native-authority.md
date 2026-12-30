# Phase 21C.14 — native authority integration and exact transaction reconciliation

Scope: disposable single-machine OpenBao 2.7.3 single-node Raft-storage fixture using
fabricated values only. C.13 exact parent 16a2a461445b0e970e5f1830ace8872e5d02aaff
has 30/30 completed successful workflows. Its externally retained public
report SHA-256 is 0b152aa48cf07fdf3b0b0499310d3d00fe055c075b9eba4fe8f7a1aef3240e90.

## Trust model and actual resource

The C.13 sole online mTLS executor now calls a real OpenBao KV v2 data path
in the C.14 fixture, with CAS required by the native mount. This is not a
second offline permission system. Source, destination, operator, authority,
and OpenBao run as five distinct capability-free Linux UIDs inside an
isolated loopback/PID namespace. The application-role processes receive only
their respective front-end TLS keys. They have no native key or token and
cannot read the authority journal/floor or native server private key.
A separate native CA and exact certificate-auth role permit only the
authority's bridge principal to obtain a short-lived, no-default-policy
native bearer. No client bearer is published or written to the report.
The native bearer allows only read/create/update of the single fixture
resource, not other resources, admin routes, or delete. Direct attempts
using the front leaves and an unenrolled native leaf must be denied.
The root fixture supervisor is trusted and intentionally retains admin/unseal
capability in memory for bootstrap and controlled native restore tests.

The native record contains a fresh run ID, fabricated value, and exact
transaction marker. The marker is the hash of the committing authority
event. Each check reconciles native KV version, value SHA-256 and marker to
the deterministic C.13 journal and the independently located floor.
An equal native version is not sufficient. The floor also binds the native
TLS identities, exact binary and code receipt, scope and current config.
No URL/provider endpoint, real credential, remote code or runtime fallback.

## Crash consistency

A single authority interprocess lock covers identity-checked operations.
Every accepted request, including a denied role or stale CAS, first checks
the current journal/floor and native commitment, then durably publishes an
exact one-event intent in the floor directory. An authorized write performs
the actual KV v2 CAS and reads back native state. Any native failure prevents
a successful response. The authority atomically publishes the next journal,
then next floor, verifies native state again and clears the pending intent
with directory fsync. No native data mutation is performed for denied,
replayed or non-write events. Locks and directory ownership are fixture
boundaries, not evidence of an independent distributed consensus system.

A pending intent blocks startup and every normal request. Explicit
reconciliation requires separately retained pending and current-floor
SHA-256 values. It reconstructs the exact predecessor and successor from
the deterministic authorization journal and validates both the floor and
native observation; arbitrary state is never adopted. Recovery semantics:

| Interruption | Actual native | Local state/floor | Permitted reconciliation |
|---|---|---|---|
| After durable intent | Previous | Previous/previous | Abort uncommitted |
| After actual native CAS | Exact successor | Previous/previous | Forward exact planned event |
| After local state publication | Exact successor | Successor/previous | Forward floor |
| After floor publication | Exact successor | Successor/successor | Clear exact completed intent |
| Unrelated native write, wrong marker/hash, stale floor or impossible order | Mismatch | Any | Block |

A transport error is not proof the request did not commit. Never retry a
native write blindly. The fixture checks actual process exits with code 97
at the four boundaries, and no response is admitted for the interrupted
request. The explicit reconcile command never writes a second native CAS.
A client must reconcile observed status before making another authorized
request; this is not a production resumption protocol.

## Qualification

- Re-run the complete existing Phase 21 focused regression suite in CI.
- Run 19 exact native C.13 plan operations, including transitions, stale
  epoch, source retirement, native committed writes and nonce replay, with
  signed client observations produced under the respective UID. Both
  authority-outage observations exercise actual absent listeners.
- Check native ACL, CAS-required rejection of missing/stale CAS, TLS and
  cross-UID file denial; a live native outage returns HTTP 503 without a
  floor advance.
- Cold-copy the actual stopped OpenBao Raft store at native version 2, then
  version 3. Retain the current authority floor and restore the v2 store.
  Native auth and read may succeed, but the authority startup must refuse
  mismatch. Create an unrelated value at the same version 3 in the
  disposable restored copy: that must also refuse. Restore exact current
  v3 native image and verify admission, not merely process availability.
- Exercise crash after intent, actual native CAS, local state and floor.
  Test wrong reconciliation pins and an unrelated native commit while
  pending. Abort only the uncommitted intent; three committed writes are
  reconciled forward to native version 6. Actual concurrent application CAS
  requests commit one winner at version 7; source remains denied.
- Validate the signed prefix plan and final report, public client certificate
  signatures, exact fault/pending/resolution trace, native commitment, source
  receipt, and externally pinned summary. Offline evidence verification
  reconciles these claims; it does not independently execute the faults.
- Native audit logs, native cold backup, private keys, admin/unseal values,
  bearer tokens and runtime storage are never exported. The evidence's
  fabricated fixture requests are intentionally public synthetic values.

The native workflow downloads the already pinned OpenBao release and verifies
upstream GPG fingerprint, signed checksum and exact binary digest before
running in fresh private namespaces. No native binary is bundled in evidence.

## Limitations and owner handoff

This phase integrates real mTLS application-role request subprocesses with an
actual native backend, **not the production trading application or provider
services**, and is not a two- or three-physical-host run. The pinned OpenBao build rejected the legacy file backend. C.14 therefore uses the
same supported single-node Raft storage family used by C.8, with deterministic
cold-restore tests. No HA or live-native
snapshot is qualified. The authority and retained floor are different
directories on the same trusted virtual host with the same service UID; an
administrator able to roll back the authority state, floor, and native
storage together is outside the proved threat model. The native service
listener is reachable in the loopback namespace but mTLS and ACL checks deny
direct client access; no real cross-machine network policy is demonstrated.
The native adapter explicitly rejects OWNER_VM scope, arbitrary endpoints
and provider values. Do not run this privileged fixture on the user's
existing Host A or Host B, daily-use laptop, shared server, production machine
or original custody storage.

Next: complete the owner-controlled C.1/C.2 and C.13 runbooks on truly fresh
disposable VMs, then advance C.14 to independently controlled native
authority/floor custody and actual application integration. Require explicit
operator evidence for independently controlled hosts, partitions, network
ACL, independently retained floor and restoration, and review actual
production service interface without loading credentials or making provider
calls. Production/real research, holdout, D7/D8/D9, real orders, release and
monetary promotion gates remain blocked.
