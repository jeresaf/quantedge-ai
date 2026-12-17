# Phase 21B.2–21B.3 — disposable Linux service and network boundary

Classification: engineering-only fixture, not deployment or gate closure.

This batch follows the 16/16 successful Phase 21A review successor
`9c732032a0bf21da95e45b2df163842e36a8253a`. It preserves D7/D8/D9 blocks.

## Three deliberately separate scopes

1. **Service proposal:** Nine hardening-only systemd *probe* units and a
   sysusers configuration, retaining proposed UIDs 11001–11007, 11009 and
   11010. UID 11008 is reserved for the predecessor's unregistered probe.
   Units have no Install section, no application configuration, no credential
   references, no external networking, no host assignments and no start/apply
   automation. Probe units are intended for a fresh disposable Linux target;
   they are not a deployable production stack.
2. **Packet-filter proposal:** A standalone nftables proposal for a dedicated,
   initially empty fixture network namespace. Input/output/forward policies
   drop by default. It proposes only seven loopback IPv4 new-connection grants
   by UID and target port; replies for established loopback connections are
   allowed. No DNS/UDP, IPv6 grants or external egress. The rules are NOT applied
   or syntax/kernel-qualified in the current workspace. Never load this table
   in an existing host or shared namespace. The probe units in scope 1 have
   networking completely disabled; future real application units require
   separate end-to-end integration and authentication. Proposed ports are
   illustrative disposable values, not owner-approved production endpoints.
3. **Actual kernel socket-capability fixture:** Creates a fresh user namespace,
   then a new network namespace in the inner process before bringing up its
   loopback interface; rejects unexpected interfaces and IPv4 default route.
   A trusted supervisor constructs seven pre-authorized TCP pairs, then
   launches nine logical workers with exact inherited descriptors. Workers
   drop effective, permitted, inheritable, ambient and bounding capabilities,
   enable no_new_privs and install default-EPERM seccomp. Actual bidirectional
   exchange confirms the permitted descriptor relationships. New IPv4/IPv6,
   UDP, raw, UNIX sockets, socketpair, bind, connect, UDP DNS send, sendmsg,
   descriptor duplication and filesystem opens must all return EPERM.
   Workers use one namespace-mapped UID; no distinct-UID claim is made in this
   fixture. The 65 denied directed pairs are a proposal matrix, not 65
   individual network requests. A pair grants bidirectional byte exchange;
   the directional flow table identifies which role may initiate a future
   connection, not an application protocol or one-way data-flow guarantee.

The actual fixture does not run systemd, nftables, OpenBao, database, broker
code, mTLS, DNS-resolution infrastructure, production host segregation, or a
provider. It does not claim resistance to a compromised trusted supervisor,
kernel or physical administrator. The inherited descriptor boundary is
complementary to the earlier distinct UID and real mTLS OpenBao fixtures,
not their replacement or a production network access design.

## Reproduce

From the repository root, on disposable Linux with Python 3.12+, util-linux
unshare, libseccomp.so.2, and permitted user namespaces:

    COMMIT=$(git rev-parse HEAD)
    python -m deployment.phase21b_boundary prepare /tmp/qe21b-proposal --commit "$COMMIT"
    pin=$(sha256sum /tmp/qe21b-proposal/SHA256SUMS | cut -d' ' -f1)
    python -m deployment.phase21b_boundary verify /tmp/qe21b-proposal --commit "$COMMIT" --manifest-pin "$pin"
    systemd-analyze verify /tmp/qe21b-proposal/*.service
    QE21B_LIVE=1 python -m unittest discover -s tests -p test_phase21b_boundary.py -v
    python -m deployment.phase21b_boundary qualify --commit "$COMMIT" --output /tmp/qe21b-qualification.json

Use fresh output paths. If namespace creation or an enforcement probe fails,
the actual qualification fails, with no fallback to the host network. Unit
syntax checks are not runtime service qualification. The static guard tests
are automatically discovered by the existing foundation suite; the optional
kernel fixture requires the explicit environment variable. No GitHub workflow
permission change is needed for the static guards.

    python -m deployment.phase21b_boundary apply

The apply command exits 3 without side effects.

## Required follow-on gates

Disposable VM/runner booted with systemd and nftables: verify free service
UIDs, syntax and isolated activation, real cgroup/network/UID constraints,
all 72 directed role-pair expectations (including 65 actual negative probes),
anti-bypass and lifecycle/rollback. Integrate the qualified mTLS broker and
OpenBao with these real service boundaries. Qualify independent audit storage,
renewal and revocation under distinct runtime UIDs. Resolve owner topology,
firewall/DNS/TLS/provider-side revocation and independent D7/D8/D9 approvals
before production. Real provider credentials or live trading remain forbidden.
