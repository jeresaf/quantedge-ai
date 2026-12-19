# Phase 21C.13 — independent online authority preparation

**Scope:** executable, fabricated-data mTLS authority and signed evidence
protocol. The hosted qualification uses live TLS 1.3 TCP over distinct
loopback addresses on one Linux machine. It exercises an authority-owned
synthetic hash/CAS resource, **not OpenBao or the production applications**.
The C.12 native retirement evidence remains a separate prerequisite.
C.1/C.2's actual VM reports and physical/independent-admin execution remain
blocked; this phase does not waive them.

## Architecture and limits

Source and destination clients have distinct TLS client identities and keys.
A third authority environment has its own TLS server identity, an operator
client identity and separate Ed25519 audit signing key. Each client connects
directly to the numeric authority IPv4 address; both sides validate the
certificate chain and exact leaf pin, the authority validates the client
address against its role, and request/response bodies have exact schemas.
No cached allow/lease or local data fallback is issued. An operation is
executed and journaled by the authority itself under an interprocess lock:

- SOURCE_ACTIVE (epoch 1): only source may read/write. A source CAS commit
  advances the version, not the epoch.
- DRAINED (epoch 2): no source or destination may touch the resource.
- DESTINATION_ACTIVE (epoch 3): only destination may read/write.
- Operator can drain/activate only at the matching current epoch and version,
  never reopen the source. Each operation checks nonce history and journal
  state. Two writes with the same expected version yield exactly one commit.

The authority durably publishes a bounded deterministic event chain then a
separately located floor using atomic replacement and directory fsync. Every
request and startup must exactly reconcile both. An interruption between
publications is **fail-stop**, not automatically repaired. A state-only
rollback cannot be admitted against the newer floor, even while a listener
is running. Both directories are owned by the authority service user; the
floor's placement is a tested file boundary, not hardware-backed monotonic
storage or distributed consensus. A privileged authority operator able to
roll back both can defeat this model. The authority is a single availability
dependency; partitioned clients receive no grants. A signed network error
does not itself distinguish a wire partition from a TLS/transport error.

The CAS resource is a digest of a fabricated fixture value, not a native
secret. The independent authority is a sole resource executor in this
prototype. Binding it to actual native OpenBao and an actual application
service, hardening the independent floor and proving a native stale-store
restoration denial are the next engineering boundaries. Do not deploy this
fixture in production; the listener is deliberately small, bounded in
journal size, not production rate-limited or HA.

## Actual owner-run three-VM procedure

**Never execute on existing Host A, Host B, a daily-use laptop, shared or
production system.** Create three fresh disposable systemd Linux VMs:
source, destination, and an authority guest administered separately for
this experiment. Use an isolated private virtual switch (no sensitive
network, no default IPv4/IPv6 route, no forwarded production volumes,
no provider credentials). Prepare reviewed exact-commit, detached,
clean clones and Python 3.12+, OpenSSL with Ed25519, git,
systemd-detect-virt on each guest before disconnecting external networks.
Operators arrange console access and independently record VM/hypervisor
identities and network settings; machine-id hashes are not physical
attestation. Run as a dedicated unprivileged account; no root firewall
installation or privileged service persistence is performed.

C.1 and C.2 are still required at their original commits and pins. See
their respective exact historic runbooks. C.13's owner network procedure
may be rehearsed independently but does not substitute for the prior gates.

Use the exact C.13 candidate and source receipt pin from the handoff, not
the C.12 parent. On each guest:

    git switch --detach "$COMMIT"
    test -z "$(git status --porcelain --untracked-files=no)"
    umask 077
    WORK=$(mktemp -d "$HOME/qe13-owner-XXXXXXXX")
    python -B -m deployment.phase21c13_authority source-pin --commit "$COMMIT"

Compare source pins to the independently supplied exact C.13 handoff.
Choose a new run ID using `openssl rand -hex 16`, share only its public
value, and on each guest run the following (the same run ID everywhere):

    python -B -m deployment.phase21c13_authority host-pin --run "$RUN"

Require three different host pins. Collect only the hashes through the
trusted operator channel, not raw machine identifiers.

### Public-key enrollment (four different leaf identities)

On source/destination generate an Ed25519 TLS private key and CSR locally
(change ROLE accordingly). On the authority guest generate its authority
(server) and operator (client) keys/CSRs in separate mode-0700 directories.
Never transfer any private key. Use the respective role name as CN.
For each role:

    mkdir -m 700 "$WORK/$ROLE"
    openssl req -new -newkey ed25519 -nodes -subj "/CN=qe13-$ROLE" \
      -keyout "$WORK/$ROLE/key.pem" -out "$WORK/$ROLE/leaf.csr"
    chmod 600 "$WORK/$ROLE/key.pem"
    openssl req -in "$WORK/$ROLE/leaf.csr" -verify -noout

The independently controlled disposable CA administrator generates a new
Ed25519 CA and signs the four reviewed CSRs, each with a unique positive
serial, one-day validity, CA:FALSE, critical digitalSignature key usage.
Use extendedKeyUsage=clientAuth for source, destination, operator; use
extendedKeyUsage=serverAuth and subjectAltName=IP:<authority private IP>
for authority. For example, from the private CA directory:

    openssl req -x509 -newkey ed25519 -nodes -days 1 -subj /CN=qe13-owner-ca \
      -addext basicConstraints=critical,CA:TRUE \
      -addext keyUsage=critical,keyCertSign,cRLSign \
      -keyout ca.key -out ca.pem
    chmod 600 ca.key
    # For each reviewed CSR create an appropriate extfile as described above.
    openssl x509 -req -in reviewed-role.csr -CA ca.pem -CAkey ca.key \
      -set_serial "0x$(openssl rand -hex 16)" -days 1 -extfile role.ext -out role.pem

Return only the public CA and correct leaf certificate to each identity.
Verify every leaf locally with OpenSSL and check it matches its CSR; retain
the three client public certs as source.pem, destination.pem, operator.pem
in a public review directory, not their private keys. Compute the exact
certificate pins using:

    python -B -m deployment.phase21c13_authority cert-pin --cert "$WORK/ROLE/leaf.pem"
    python -B -m deployment.phase21c13_authority cert-pin --cert "$WORK/ca.pem"

On the authority guest create a separate audit keypair:

    mkdir -m 700 "$WORK/signer"
    openssl genpkey -algorithm ED25519 -out "$WORK/signer/key.pem"
    chmod 600 "$WORK/signer/key.pem"
    openssl pkey -in "$WORK/signer/key.pem" -pubout -out "$WORK/signer/public.pem"
    sha256sum "$WORK/signer/public.pem"

No audit signing private key is supplied to clients or exported.

### Pinned run configuration

Prepare this JSON with real, independently checked pin/commit/address values
(replace each placeholder, do not copy from the hosted loopback evidence).
Operator IP and host pin must equal the authority's. Source and destination
must have different private addresses and host pins.

```json
{
  "scope":"OWNER_VM",
  "commit":"EXACT_C13_COMMIT",
  "source_pin":"EXACT_C13_SOURCE_RECEIPT_PIN",
  "run":"FRESH_32_HEX_RUN_ID",
  "c12_report_pin":"4315d90d83553651bd7b1e5b35c9bb7443185ed4627396600f1d0d73a94dd714",
  "authority":{"ip":"10.97.13.10","port":18423,"cert_pin":"SERVER_CERT_PIN","host_pin":"AUTHORITY_HOST_PIN"},
  "clients":{
    "source":{"ip":"10.97.13.11","cert_pin":"SOURCE_CERT_PIN","host_pin":"SOURCE_HOST_PIN"},
    "destination":{"ip":"10.97.13.12","cert_pin":"DESTINATION_CERT_PIN","host_pin":"DESTINATION_HOST_PIN"},
    "operator":{"ip":"10.97.13.10","cert_pin":"OPERATOR_CERT_PIN","host_pin":"AUTHORITY_HOST_PIN"}
  },
  "ca_pin":"CA_CERT_DER_SHA256",
  "audit_public_pin":"AUDIT_PUBLIC_PEM_SHA256"
}
```

Use your actual isolated private guest IPs; example addresses are not assigned
by the code. Canonicalize the reviewed configuration (no secrets):

    python -B -c 'import json,sys; from deployment.phase21b_boundary import encoded; sys.stdout.buffer.write(encoded(json.load(sys.stdin)))' \
      < "$WORK/config-reviewed.json" > "$WORK/config.json"
    python -B -m deployment.phase21c13_authority config-pin --config "$WORK/config.json"

Retain and communicate the config pin separately. Transfer identical public
config, CA and individual correct public leaf certs to the guests, checking
their pins independently. For every invocation below use explicit
`--config "$WORK/config.json" --config-pin "$CONFIG_PIN"`.

### Start and exercise

On the authority guest, create separate state and floor directories. For
the independent run, arrange the floor on separately retained storage that
is not rolled back with the state VM snapshot; the same service UID must own
both directories at mode 0700. The program checks directory identity, not
storage/hypervisor independence. Set STATE and FLOOR to the chosen absolute,
non-nested paths. Retain the floor separately subject to owner access
controls. Never initialize a previously used directory.

    mkdir -m 700 "$STATE" "$FLOOR"
    python -B -m deployment.phase21c13_authority init --config "$WORK/config.json" \
      --config-pin "$CONFIG_PIN" --state-dir "$STATE" --floor-dir "$FLOOR" \
      --attest FRESH_ISOLATED_DISPOSABLE_VM_ONLY

Start in an authority terminal; retain its console output. All VM preflights
check systemd, VM (not container), no default routes, host pin and exact
detached source, before network or state operations.

    python -B -m deployment.phase21c13_authority serve --config "$WORK/config.json" \
      --config-pin "$CONFIG_PIN" --state-dir "$STATE" --floor-dir "$FLOOR" \
      --ca "$WORK/ca.pem" --cert "$WORK/authority/leaf.pem" --key "$WORK/authority/key.pem" \
      --attest FRESH_ISOLATED_DISPOSABLE_VM_ONLY

From the other authority terminal generate the exact public plan:

    python -B -m deployment.phase21c13_authority plan --config "$WORK/config.json" \
      --config-pin "$CONFIG_PIN" --output "$WORK/plan.json"
    mkdir -m 700 "$WORK/requests"
    python -B - "$WORK/plan.json" "$WORK/requests" <<'PY'
    import json,sys
    from pathlib import Path
    from deployment.phase21b_boundary import encoded
    p=json.load(open(sys.argv[1]));d=Path(sys.argv[2])
    for i,w in enumerate(p["steps"],1):
        (d/f"{i:02d}-{w['role']}.json").write_bytes(encoded(w["request"]))
    for role,req in p["partition_requests"].items():
        (d/f"partition-{role}.json").write_bytes(encoded(req))
    PY

Execute the 19 numbered steps in order, each on its indicated guest
(operator on authority), using its role's own certificate and private key.
Distribute public request files only; keep the signed result of each call
and check `outcome.status=200` and the expected record result in plan.json.
Use a private receipts directory on each VM (mode 0700). No retries of a
completed step; a transport ambiguity is a blocked run, not a license to
blindly repeat. Use fresh directories and new run ID for a new trial.

    python -B -m deployment.phase21c13_authority request \
      --config "$WORK/config.json" --config-pin "$CONFIG_PIN" --role "$ROLE" \
      --ca "$WORK/ca.pem" --cert "$WORK/$ROLE/leaf.pem" --key "$WORK/$ROLE/key.pem" \
      --attest FRESH_ISOLATED_DISPOSABLE_VM_ONLY \
      --input "$REQUEST" --output "$RECEIPT"

- After step 4 (source CAS version 2), disconnect **only the disposable
  source guest's experimental NIC via the hypervisor console**, keep
  authority online, execute partition-source.json on source, and require
  its signed status 0 / no local fallback. Reconnect and continue step 5.
  A true partition might disrupt the configured source bind; status 0
  records only the observed transport failure. Keep the external operator
  network-disconnect record.
- After step 8 (drain), stop the authority service cleanly; keep a private
  copy of state.json at epoch 2, and restart with the unchanged floor.
- After step 15 (destination CAS version 3), disconnect only destination's
  experimental NIC, execute partition-destination.json, retain signed
  status 0. Reconnect. Stop authority. Securely retain current state.json;
  replace **state.json only** with the earlier epoch-2 copy **on this
  disposable fixture only**, preserving mode 0600. Do not move or replace
  floor.json. Startup must refuse. Retain its console error and the floor
  hash, restore the exact saved current state, and restart. If refusal is
  not observed, quarantine the fixture and stop. Never restore any state
  or floor on a live application or native backend.
- Finish steps 16–19. The exact signed authority journal must contain
  only the prescribed 19 events. The source cannot reopen; destination
  final version is 3. The two signed partition observations must have
  no authority journal entry, no grant and no write effect.

### Signed evidence and review

Stop the authority listener after completing all cases. On authority:

    python -B -m deployment.phase21c13_authority report --config "$WORK/config.json" \
      --config-pin "$CONFIG_PIN" --state-dir "$STATE" --floor-dir "$FLOOR" \
      --sign-dir "$WORK/signer" --attest FRESH_ISOLATED_DISPOSABLE_VM_ONLY \
      --output "$WORK/report.json"
    sha256sum "$WORK/report.json"

Collect public signed receipts (not private keys). Assemble
observations.json canonically with network_plan as the 19 signed receipts
in numbered order, and partition_observations containing source and
destination's signed offline receipt. Preserve the actual operator
network and rollback observations separately; those are not inferred from
client error codes. Export only report.json, observations.json, audit
public.pem, three public client leaf certs, public plan and config,
separately communicated external pins and sanitized console/VM/network
observations. Do **not** export state/floor snapshots, Git bundles, private
keys, raw machine IDs, real credentials or provider/custody data.

From the exact candidate checkout the independent reviewer runs:

    python -B -m deployment.phase21c13_authority verify-owner-bundle \
      --input "$REPORT" --report-pin "$REPORT_PIN" --config-pin "$CONFIG_PIN" \
      --public "$AUDIT_PUBLIC" --observations "$OBSERVATIONS" --cert-dir "$PUBLIC_CLIENT_CERTS"

Pass means the signed authority plan and 21 role-key-signed observations
reconcile to the externally pinned config/report. It does not cryptographically
prove independent physical machines, separate administrators, authentic
hypervisor records or physical network partition. The owner reviewer must
check those separately, plus the rollback refusal and external floor custody.
Do not claim actual native store recovery; the resource here is synthetic.

## Hosted qualification and next engineering gate

19 exact live TLS operations plus 20 additional identity/fault/evidence
checks, including both client outage probes, real concurrent CAS, actual
child exit between durable state and floor, stale state startup and live
denial, restoration of exact current state, signature and pin tampering
denials. 21 signed client observations and separate audit signature.
The report verifier validates the exact plan and trust bindings, not
independent execution of the fault checks. Hosted fixture leaf keys and
audit signing private key are temporary and never exported.

Proposed C.14: use this online authority boundary against a real native
OpenBao CAS backend and actual application-service request path, with the
independent authority's committed version/value floor checking native
restore before admission. Separate source native credentials must not be
available to callers; backend network/ACL enforcement must be qualified.
Operational, D7/D8/D9, research, production and release remain blocked,
zero provider spend and no real credentials/orders.
