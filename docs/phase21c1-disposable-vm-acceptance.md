# Phase 21C.1 — strict disposable VM evidence collection

Phase 21B.7 baseline `021a0d6581bb0f63850d2bb29002f19e7a4210b6` completed
19/19 hosted workflows. This is historical CI, not evidence that an actual
systemd/nftables VM was qualified. This phase adds a guarded collector and
separate verifier around the earlier privileged harness, without weakening any
previous acceptance requirement.

## Safety and scope

**Do not run the privileged collector directly on Host A, Host B, your everyday
ThinkPad, a shared server, or any production machine.** Use a new, throwaway
Linux VM with no production credentials, data, provider access, mounted custody
volumes or privileged host shares. Use a VM snapshot or be willing to destroy
it. The VM must be disconnected from sensitive networks during qualification.
Virtualization detection is not proof of disposability: the operator must
actually know and attest that the VM is disposable.

Prerequisites: Linux with systemd as PID 1, Python 3.12+ at /usr/bin/python3,
libseccomp, systemd-detect-virt, nftables, util-linux/setpriv and git; privilege
to create a private network namespace and transient systemd units. Install
prerequisites on the disposable VM using the guest distribution's package
manager before disconnecting external networking. Numeric IDs 11001–11007,
11009 and 11010 must have no UID or GID collisions. A container, even inside
a VM, is rejected. No fallback to the supervisor network is supported.

The collector performs two consecutive trials only after the VM preflight,
explicit operator attestation, authenticated exact source pin and root-owned,
detached, clean Git checkout verification. Each trial runs the preexisting
private loopback nftables harness and then nine separately scoped transient
systemd probes. It checks all directed pairs, per-grant counters, deny counters,
all worker UID/capability/EPERM inventories, exact rules hash, and absence of
fixture-unit residue before and after the trial. The supervisor network
namespace must remain unchanged. Existing host firewall is not configured;
the inner nftables table disappears with its private namespace. These are
separate scopes: the systemd probes do not host the network listeners. Cleanup
evidence covers the supervisor namespace and named transient unit inventory,
not independent host forensics.

Record a failure and stop if any check fails; do not loosen controls and do not
rerun on a non-disposable host. The collector emits no accepted report for a
partial run. It creates neither permanent users/units nor application services.
It does not connect OpenBao, mTLS application endpoints, providers or the
Internet. There is no operational admission command; `admit` always exits 3.

## Operator procedure

1. Obtain the exact candidate commit and expected source receipt SHA-256 from
   the engineering handoff through a trusted channel. In the disposable VM,
   use your authenticated normal-user clone of quantedge-ai to retrieve the
   exact candidate. Review the source before running it as root.
2. Run the read-only preflight first as a normal user. The non-root result
   is expected to deny readiness. Do not import repository code as root from
   the normal-user checkout.

       python3 -B -m deployment.phase21c1_vm_acceptance preflight

3. From the normal-user repository, create an exact-commit Git bundle locally.
   Use the **full** commit and expected source pin from the handoff. This
   transfer is local to the VM only: do not upload the Git bundle as evidence.
   The temporary ref is not pushed. Review the bundle/commit identity.

       COMMIT=<full-candidate-commit>
       SOURCE_PIN=<expected-source-receipt-sha256>
       git fetch origin codex/phase-21-operational-identity
       git cat-file -e "$COMMIT^{commit}"
       git switch --detach "$COMMIT"
       test -z "$(git status --porcelain --untracked-files=all)" || exit 1
       TRANSFER=$(mktemp -d)
       git bundle create "$TRANSFER/candidate.bundle" HEAD
       git bundle verify "$TRANSFER/candidate.bundle"
       VM_DIR=$(sudo mktemp -d /root/qe21c1-XXXXXXXX)
       sudo git clone --no-checkout "$TRANSFER/candidate.bundle" "$VM_DIR/checkout"
       sudo git -C "$VM_DIR/checkout" checkout --detach "$COMMIT"

   A fresh root-owned checkout avoids Git dubious-ownership bypasses. Root
   and all checkout/output ancestors must not be writable by other users.
   Do not weaken permissions or use `safe.directory=*`.

4. Run the root preflight in the new root-owned checkout. The virtualization,
   systemd, tools, Python and unused IDs must all qualify.

       sudo /bin/bash -c 'set -eu; cd "$1/checkout"; /usr/bin/python3 -B -m deployment.phase21c1_vm_acceptance preflight' _ "$VM_DIR"

   Only if ready=true and you have explicitly confirmed a fresh isolated disposable
   VM, run the collector in that root-owned checkout.

       sudo /bin/bash -c 'set -eu; umask 077; cd "$1/checkout";          /usr/bin/python3 -B -m deployment.phase21c1_vm_acceptance collect          --commit "$2" --source-pin "$3"          --attest FRESH_ISOLATED_DISPOSABLE_VM_ONLY          --output "$1/vm-qualification.json"' _ "$VM_DIR" "$COMMIT" "$SOURCE_PIN"

   Allow several minutes for the two sequential trials. A preflight refusal,
   timeout, extra unit, wrong counter, failed systemd property, or any other
   failure blocks the gate. Do not use `--attest` to bypass a real environment
   constraint. Capture the error output if it fails.

5. After completion, retain the actual report pin separately. Export only the
   public report (not the root checkout, Git bundle, or any private data).
   The following copies into the fresh private transfer directory already created.

       sudo sha256sum "$VM_DIR/vm-qualification.json"
       sudo install -m 0600 -o "$(id -u)" -g "$(id -g)"          "$VM_DIR/vm-qualification.json" "$TRANSFER/vm-qualification.json"
       sha256sum "$TRANSFER/vm-qualification.json"

   Upload vm-qualification.json in this chat and provide the SHA-256 shown
   separately. Compare the hashes before uploading. Retain the report and
   separately communicated pins for review. This report contains only fixture
   results and no provider secrets. Dispose of the VM using the hypervisor
   after review; do not migrate the VM to a production role.

## Offline evidence verification

From the exact authenticated candidate checkout, with the operator's report
and independently retained source and report SHA-256 pins:

    python3 -B -m deployment.phase21c1_vm_acceptance verify       --commit "$COMMIT" --source-pin "$SOURCE_PIN"       --report-pin "$REPORT_PIN" --report "$TRANSFER/vm-qualification.json"       --output /new/private/path/vm-verified.json

The verifier requires exact report fields, all 144 directed flow outcomes,
14 exchanges, 130 blocked connects, 18 transient unit runs, 144 systemd
EPERM probes, exact source hashes, two distinct trial IDs, cleanup, real VM
preflight claims, and all deny-authority flags. It rejects altered claims
even if the report is resealed, and checks raw report integrity and
canonical JSON. Passage means pinned VM fixture evidence reconciled, NOT
independent execution attestation: a dishonest producer who controls the
evidence and all external pins could fabricate a matching report. The
operator's attestation is not a cryptographic hypervisor or independent
review signature. Both trials share one VM and are not physical separation.

No actual VM run has been executed by the engineering workspace. Current
fixture readiness is false (container, non-root, no nftables, no systemd PID 1).
Tests use explicitly constructed synthetic report shapes for verifier regressions;
none of those reports are accepted as actual evidence or exported as VM results.

Next gate: actual application/mTLS/OpenBao integration across enforced UID and
network boundaries, then independent CA/audit custody, actual revocation and
application recovery. D7/D8/D9 and operational/production/research admission
remain blocked.
