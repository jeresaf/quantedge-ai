# Phase 21C.12 — Native auth-mount retirement

Scope: disposable single-machine OpenBao 2.7.3 fixture. No real provider credential, API spend, production admission, trade, or release authority.

## Boundary

C.11 qualifies signed, monotonic broker-level cutover. C.12 additionally disables the **native** source certificate-auth mount and requires direct-backend denial of all known live source role tokens plus three independently minted tokens issued before retirement. Root is the trusted fixture supervisor, not an independent production administrator. The dedicated signing UID signs exact observed-state transitions; it does not independently interrogate the native administrator API. Root verifies the mount inventory before and after journal signing/publication.

The new destination broker (UID 11224) generates three independent role keys and CSRs and its own frontend TLS server key. The disposable issuer signs the client CSRs. Three exact certificate-auth roles at a different mount issue service tokens with the existing least-privilege policies, no default policy, short TTL, and loopback CIDR. The broker obtains tokens directly in its own memory. Its private keys are UID-restricted fixture files; they are not hardware-backed or a production credential store. New tokens are native OpenBao tokens for this fixture, not provider-issued credentials.

The signed protocol anchors C.11's final epoch, C.10's migration stage, the existing audit checkpoint and rotation binding, the signing authority, destination role and server certificate pins, frontend role certificates and revocation list. Transition observation requirements:

| Sequence | Stage | Source auth mount | Destination auth mount | Admission |
|---|---|---|---|---|
| 1 | INTENT | present | absent | deny destination |
| 2 | SOURCE_RETIRED | absent | absent | deny destination |
| 3 | DESTINATION_AUTHORIZED | absent | present | exact signed record and independent root-protected final pin |

C.12 induces an actual child exit immediately after the source mount has been disabled, before the journal advances. The trusted supervisor reconciles from the actual backend state without re-enabling the old mount. It tests old source bearers directly using original client identities and a distinct new destination TLS identity, and attempts a source UID bypass. The original C.11 destination broker must fail closed after native retirement. Only then is the replacement mount configured and the destination admitted.

The destination performs role-scoped reads and CAS (version 3 to 4), rejects stale CAS and revoked frontend TLS, and cannot restart against a stale signed intent. The fixture enumerates native token accessors for the destination mount only, revokes those three tokens, restarts/unseals the persistent backend, verifies absence of the retired mount and fresh unique destination logins and checks exact version 4. This is a same-store native restart, not a new cold-backup restore of C.12 state.

## Qualification

- Eight focused contract tests in `tests/test_phase21c12_native_fence.py`.
- 42 ordered C.12 cases, plus inherited C.7–C.11 cases.
- Exact commit-bound source hashes, nested parent receipts, signed retirement journal, externally pinned report and public audit archive.
- Hosted workflow downloads upstream signed checksums and the pinned release, confirms the release signing fingerprint and binary digest, uses disposable network/PID namespaces, then verifies the public output. Bounded download retries do not bypass signature or checksum checks.
- Local verification checks evidence integrity and scope; it does not independently execute the native fault scenario.

## Explicit limits and remaining work

The fixture does not establish source-host fencing against a separate stale OpenBao cluster, direct provider-side revocation, real two-host custody, independent administration or hardware custody, or production disaster recovery. A root administrator with the original backup and keys remains trusted, and a stale native backup could reintroduce retired native credentials if restored outside the authorized recovery process. Do not infer production readiness from a pass. The signed activation floor is local and root-protected, not a distributed consensus service. Real host A/B and owner-controlled C.1/C.2 acceptance are separate blocked gates.

Next: consolidate fixture evidence and prepare the owner-executed independent two-host and actual application-service qualification, with explicit provider and release gates retained.
