# Phase 21C.2 — integrated real listener network qualification

Previous candidate: `218ac7dc185a876eb236a0f4dd42424a7a1a6d48` (19/19 hosted
workflows passed). C1 actual VM qualification is **not executed** at the
engineering checkpoint. This implementation does not waive it.

## Scope

The existing actual OpenBao 2.7.3 process-isolation fixture initializes a
disposable in-memory server, mutually authenticating broker, distinct UIDs
and read-only credential directories. Its 53 legacy cases remain unchanged;
the default hosted qualification still takes the legacy route. The new
optional integration uses the **same** already running listeners and
certificate/token state. Before applying the policy, it verifies the root
token is revoked. The prior fixture runs without nftables up to that point
in its fresh private network namespace; this is controlled bootstrap, not
continuous protection from process startup or a production deployment.

The new collector requires:

- actual, pinned C1 report for the exact previous commit, checked with the
  independently retained C1 source/report SHA-256 pins;
- independently authenticated exact candidate source receipt and a secure
  root-owned detached checkout;
- explicit fresh disposable VM attestation, systemd PID 1, no container,
  nftables, Python 3.12+, libseccomp, and unused numeric IDs;
- locally supplied, root-reviewed OpenBao 2.7.3 Linux amd64 release archive.
  SHA-256 of the compressed archive must match
  `131df9a21cf3dd2dff47107110b369c9974cbdaa482bcbc723b81b3403c68ecd`.
  This pin comes from the earlier verified upstream signed checksums. The
  extracted regular bao member must match
  `3bc86bbae4adaa1c79bb84670a09d4add3a4a4533d8f7eae95e23127a64a6ff8`
  (earlier runner's binary hash). The collector copies and rehashes the
  archive before parsing, extracts only the one bounded binary, and rehashes
  it; no download, archive-wide extraction or signature validation against
  an updated upstream release. The earlier verified signature is not a
  new online upstream attestation.

A privileged supervisor creates a private PID/mount namespace and the
child itself creates a new network namespace. Every nft invocation rechecks
the namespace identity, loopback-only inventory and absent IPv4 default
route. No nft access precedes fresh namespace validation. Rules are first
syntax-checked, then applied only if its table inventory is empty. No
host-wide flush, existing rules modification or host network fallback.
The supervisor's original namespace must be unchanged; the private
namespace is destroyed with the fixture processes.

Only four UID→listener grants exist:

- gateway → broker
- custodian → broker
- auditor → broker
- broker → OpenBao

The 10 runtime principals and trusted bootstrap supervisor each attempt
connections to both actual listeners (22 TCP checks, 4 allowed, 18
denied, each with matching kernel rule packet-counter increase).
A connection refusal or TLS error is NOT a firewall-denial result.
Then eight role-specific requests exercise the real mTLS broker and
OpenBao server under the policy: pinned gateway read, custodian CAS
rotation, verification of v3, auditor metadata, wrong-role denial,
caller-supplied bearer denial, stale-CAS denial and final state.
Both logs must remain bounded and free of the checked fabricated values.
There are no real provider credentials, provider calls, real orders,
persistent service installations or operational admission.

This is **not** all nine production application services: it runs a real
OpenBao and fixture broker with role-specific client probes, two listener
ports, and an isolated in-memory data path. There is no persistent systemd
application deployment, actual data collector/gateway/ledger process
integration, external DNS/TLS egress qualification, actual provider-side
revocation, real application recovery, or independent CA/audit custody.
The previously observed C1 and C2 fixture scopes cannot establish these
properties. Production admission, research, D7/D8/D9 and release remain
blocked.

## Execute only on a fresh throwaway VM

Do not run directly on Host A, Host B, your laptop, a shared server, a
container, or any production host. Never mount production/custody volumes or
load real secrets. Use the C1 root-owned checkout procedure with the **new**
candidate commit; complete C1 at its exact prior candidate first and retain
the actual C1 report/pin. Obtain the exact release archive through the normal
authenticated release process before disconnecting the VM from sensitive
networks. The archive is not included in the engineering handoff. Confirm
the hashes through the earlier historical evidence or trusted release
channel. Review the repository code before granting root execution.

From the root-owned detached checkout (root invocation follows the
C1 runbook, do not use root from a user-writable checkout):

    /usr/bin/python3 -B -m deployment.phase21c2_integrated_acceptance preflight

If and only if preflight is ready, and you actually know the VM is fresh
and disposable:

    /usr/bin/python3 -B -m deployment.phase21c2_integrated_acceptance collect \
      --commit "$COMMIT" --source-pin "$SOURCE_PIN" \
      --c1-report "$C1_REPORT" --c1-report-pin "$C1_REPORT_PIN" \
      --archive "$RELEASE_ARCHIVE" --attest FRESH_ISOLATED_DISPOSABLE_VM_ONLY \
      --output "$PRIVATE_ROOT_DIR/c2-integration.json"

Use the full candidate/source pin from the current engineering handoff.
Output must be fresh, absolute, outside the checkout, inside a secure
root-owned directory. Input paths are real local files. The private `init`
and `inner` commands are collector internals; do not invoke directly.
A failed C1 seal, archive hash, namespace, counter, application operation,
timeout or audit check must stop the run without accepted evidence.

Retain the resulting report SHA-256 independently via a trusted channel.
Upload only the public C2 report, its SHA-256, and the actual prior C1
report/pin if not already provided. Do not upload release archives, Git
bundles, temporary keys or fixture logs. Verify using the same authenticated
candidate (no root is necessary for verification):

    python3 -B -m deployment.phase21c2_integrated_acceptance verify \
      --commit "$COMMIT" --source-pin "$SOURCE_PIN" \
      --c1-report "$C1_REPORT" --c1-report-pin "$C1_REPORT_PIN" \
      --report "$C2_REPORT" --report-pin "$C2_REPORT_PIN" \
      --output /new/private/path/c2-verified.json

The verifier checks both complete pinned reports and the exact old 53
case inventory plus 8 post-policy application cases and all network
observations. These self-sealed reports with externally communicated
pins are not cryptographically independent execution attestations. A
dishonest producer who controls the evidence and every pin could
fabricate them. No actual combined VM run has been executed here.
