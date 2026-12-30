# Phase 21C.16 — Private cross-node authority qualification

**Scope:** fabricated fixture only. The prior C.15 acceptance stays immutable.
No production, real provider, credential, research, holdout, economic run,
order, release, or D7/D8/D9 admission is authorized.

## What changes

The C.16 entrypoint runs the same deterministic native-CAS / journal /
independent signed rollback-floor protocol across a fixed RFC1918 subnet.
It does not modify the C.15 managed offline provider entrypoint or its
loopback-only binding. C.16 uses separately pinned TLS trust domains,
exact binary/source/config/floor receipts and an externally supplied network
binding digest. The hosted run uses actual Linux network namespaces, veth
links, a bridge without an external uplink, default-deny firewall policies,
distinct unprivileged UIDs and actual OpenBao 2.7.3 Raft storage.
The root fixture supervisor is trusted and common to all namespaces:
this is **not** independent owner VM evidence.

## Fixed isolated topology

| Node | IPv4 /24 | UID/GID | Inbound TCP |
| --- | --- | --- | --- |
| Source | 10.216.16.11 | 11232 | none |
| Destination | 10.216.16.12 | 11233 | none |
| Authority | 10.216.16.13 | 11231; operator 11234 | 18423 from source/destination |
| Native | 10.216.16.14 | 11230 | 18424 from authority only |
| Floor | 10.216.16.15 | 11235 | 18426 from authority only |

Only authority may initiate native and floor connections; the local operator
uses its own certificate on the authority VM. No default route, external
adapter, NAT, IPv6 traffic, DNS or Internet resource is needed. Control and
admin access are through the trusted hypervisor console, not SSH on this
network. These addresses and UIDs were chosen for the disposable rehearsal;
do not install into an existing network or reuse an occupied UID.

## Owner VM rehearsal — still outstanding

The hosted qualification is an engineering acceptance, not the owner gate.
Do not start the owner rehearsal on a production or valuable host. Five fresh
non-container systemd VMs on an owner-controlled isolated virtual switch
are required, with individually generated machine IDs, immutable detached
candidate checkout, no default gateway, no other NIC, no bridged Internet,
and separate native and floor administrators. Source the OpenBao binary and
candidate checkout via independently verified offline transfer. The owner
must decide and document hypervisor isolation and backup custody; a
common hypervisor administrator remains a shared trust dependency.

1. From each VM's console collect the run-specific host identity with a single
   freshly selected 32-hex run ID shared among the five nodes:

   ```bash
   python -B -m deployment.phase21c16_network identity --scope OWNER_VM --run "$RUN"
   ```

   The output is a digest, not the raw machine ID. Check uniqueness. On each
   VM provision only its named UID/GID; operator is local to authority.
   Keep the checkout root-owned and read-only, including Git objects.
   Disable IPv6 on the private interface and verify the one connected
   IPv4 route and exact address. Prepare the firewall policy for review:

   ```bash
   python -B -m deployment.phase21c16_network firewall --role "$NODE" > qe16-filter.rules
   ```

   On a **fresh** isolated guest, an authorized guest administrator reviews and
   applies it from the console using `iptables-restore < qe16-filter.rules`.
   Do not apply a default-deny policy over a remote management session.
   Record actual firewall and routing inventory independently, including
   `iptables-save`, `ip -j address`, `ip -j route`. No network policy is
   applied by the Python owner entrypoint.

2. Establish three separately controlled short-lived CAs: front, native,
   floor. Generate Ed25519 keypairs locally and send only CSRs/public
   certificates for signing. Server certificates need serverAuth and exact IP
   SAN; client certificates need clientAuth. Native bridge CN is exactly
   `qe14-bridge`. Front leaf subjects are independent per authority, source,
   destination and operator. Native CA signs only native server, authority
   bridge and a separate native-admin certificate; floor CA signs floor
   server and authority floor-client. Separately generate Ed25519 audit and
   floor signing keypairs. CA private keys, native root/unseal material,
   leaf private keys and floor signing key never enter the public bundle.
   Do not use the hosted fixture provisioning function on owner machines.

3. Collect the public PEMs below in `$ROOT/public` on a public binding
   workstation. Public materials only, file names exact:

   `front-ca.pem`, `authority.pem`, `source.pem`, `destination.pem`,
   `operator.pem`, `audit.pem` (raw public signing key),
   `native-ca.pem`, `native-server.pem`, `native-bridge.pem`,
   `floor-ca.pem`, `floor-server.pem`, `floor-client.pem`,
   `floor-signing.pem` (raw public signing key).

   Generate a canonical JSON inventory (sorted keys, compact JSON plus the
   final newline) with exactly `host_pins` (object keyed by source,
   destination, authority, native, floor) and `binary_sha256` (hash of
   the independently signature-verified OpenBao binary). Then, from the
   exact detached candidate checkout:

   ```bash
   python -B -m deployment.phase21c16_network owner-bind \
     --root "$ROOT" --inventory "$INVENTORY" --commit "$CANDIDATE" --run "$RUN"
   ```

   This outputs the canonical network binding digest. Independently verify
   it and distribute the identical four generated JSON files and public PEMs.
   Distribute the digest separately through the owner-controlled channel.
   No existing binding is overwritten. A new run requires new private
   custody directories and freshly generated material.

4. Each VM has its own root-owned public directory, private directory owners
   set to their corresponding UID/GID and mode 0700 directories / 0600
   keys. All other private dirs must be absent on that guest. Exact paths:

   * source: `source/{leaf,key}.pem`; destination: `destination/{leaf,key}.pem`.
   * authority: `authority/{leaf,key}.pem`, `operator/{leaf,key}.pem` (operator
     UID only), `bridge/{leaf,key}.pem`, `floor-client/{leaf,key}.pem`,
     `signer/{public,key}.pem`, fresh `state/` and `floor/` (intent only).
   * floor: `floor-server/{leaf,key}.pem`, `floor-signer/{public,key}.pem`,
     fresh `custody/`.
   * native: local server/admin leaf+key, Raft store and audit log. The server
     runs as 11230; native administrator retains unseal and root token.
     Bind API to 10.216.16.14:18424, cluster to 10.216.16.14:18425,
     require TLS 1.3 and client certificates from the native CA. Enable
     durable Raft, file audit with raw logging disabled. Initialize exactly
     once, unseal locally, mount KV v2 at `qe-c14`, set and read back
     `cas_required=true`, configure certificate auth at
     `qe-c14-authority`. Only bridge cert CN `qe14-bridge` and exact
     leaf are enrolled; token policy `qe14-bridge` has read/create/update
     on `qe-c14/data/resource` only, no default policy, explicit maximum
     600 seconds, binding CIDR `10.216.16.13/32`. Create genesis via
     CAS 0 with keys `fixture` (the exact `GENESIS_VALUE` in
     phase21c13_authority.py), `run` (the run ID), `transaction`
     (64 zeros). Never export root/unseal tokens to authority. The hosted
     native-admin helper is intentionally prohibited in owner mode.

   Apply the exact role (substitute numeric UID for ROLE_UID), with
   no supplementary groups or capabilities, from the local console:

   ```bash
   sudo setpriv --reuid="$ROLE_UID" --regid="$ROLE_UID" --clear-groups \
     --inh-caps=-all --ambient-caps=-all --bounding-set=-all --no-new-privs -- \
     python3 -B -m deployment.phase21c16_network preflight \
     --root "$ROOT" --pin "$NETWORK_PIN" --role "$ROLE" \
     --attest DISPOSABLE_QE21C16_OWNER_VM_NO_PRODUCTION
   ```

   Run the same command with `floor-init` then `floor-serve` for floor;
   after native genesis and floor startup, `init` then `serve` on
   authority. The CLI checks its local role's VM, route, UID, source bytes
   and external binding pin. Start under separately owned service
   supervision with finite restart limits, no service privileges and no
   network reconfiguration permissions. Startup failure remains blocked.
   On owner VMs intentional fault injection is disabled.

5. Send fabricated canonical request JSON via the role's `client` action
   (stdin) using the same command prefix. The source may write at epoch 1
   with version 1; operator drains with resulting version and activates at
   epoch 2; destination may write at epoch 3. Roles sign observations.
   Never use real provider material. Capture `report` on authority and
   `floor-report` on floor, independently, with native administrator's
   actual version/value-hash/transaction observation. Document exact
   network cuts: source-to-authority, authority-to-native,
   authority-to-floor; check no state/native/floor advance before intent,
   then restore. With pending intent, capture digest externally and get
   the independent floor digest; authorized reconciliation uses
   `reconcile --pending-pin ... --floor-pin ...` only when exact. Do not
   automatically clear intents or reinitialize storage. A denial is not a
   provider retry authorization. Preserve independent floor backup and
   exact native/authority snapshots for tamper/recovery exercises.

## Evidence and gate separation

Hosted qualification tests actual TCP, leaf pinning, network firewall
denials, real OpenBao CAS, service restarts, source retirement, a native
commit with interrupted authority publication, partitioned reconciliation,
wrong-pin denial and exact signed floor/authority agreement. Its verifier
binds the exact commit, network source closure, report hashes, replay and
signed client observations. Supervisor-observed firewall/process events
are not independent external attestations.

Owner acceptance has not been executed. The owner must supply independent
host, firewall, native administrator, floor custodian, signed receipts,
partition/recovery and cold restore evidence for review. C.16 does not yet
integrate the actual managed provider application with owner-mode network
transport; C.15's verified actual application remains loopback-only. This
gap is deliberately visible rather than treating protocol tests as
application acceptance. Production and all prior admission gates stay
blocked. No phase promotion can be inferred from hosted success.
