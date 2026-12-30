# Phase 21C.18 — Cold recovery and owner evidence

**Disposable fabricated data only.** C.17 predecessor
`1bd1d0376ef50e67edf677f3c615f38741439e4f`, hosted summary digest
`55e3482335250fb9b6e36a2e462d272f670d7e52c5646bb8b430479bbe2fa936`.
The hosted fixture is not owner acceptance. No owner guest has been
provisioned or accepted by this work. No production, provider credentials,
orders, spend, economic/research/holdout or release admission.

## Owner-controlled prerequisites

Follow the independent, console-only five-guest topology and native setup
in `phase21c16-private-network.md` and managed application commands in
`phase21c17-managed-network.md`, with the **exact C.18 candidate** and a
fresh run, certificates, machine IDs, private storage and network pin. Do
not reuse a C.17 binding. Independent native and floor custodians must
retain their own backups and verify service stops. The reviewer must
witness or independently verify actual topology, firewall and native
custody, quiescence, role identities and execution of each trial. A common
hypervisor administrator remains a shared dependency. Never perform
deliberate rollback against valuable data or a live deployment.

Use the same role-specific console `setpriv` prefix from the C.16 runbook
for every Python role action. Keep code and public bindings root-owned and
read-only. Collect **public-only** component JSON and PEM files on a
separate workstation; never export service private keys, native root/unseal
material, raw stores or audit logs. Use fresh directories and retain
original signed observations; do not edit or regenerate a failed record.

## Cold captures and manually reviewed staged recovery

On the native, authority and floor guests, have the respective administrator
create two fresh mode-0700 role-owned directories under the local root:
`cold-backups/` and `cold-staging/`. The sole role-specific cold data
trees are `native/store/`, `state/`, and `custody/` respectively.
Quiesce the service (stop all processes of its dedicated UID; independently
check the actual supervisor). An authority with a pending intent is not
eligible. Do not erase pending intent. The tool does not stop a service,
restore native unseal material or decide that a rollback is safe.

At each checkpoint independently compare the authority's signed report,
floor signed report and native administrator's actual KV API observation.
The native administrator keeps the native token private and supplies only
the actual KV GET response on stdin to the native role's owner observation
command below (no token argument and no shell trace). Obtain the checkpoint
pin as SHA-256 of canonical compact JSON (sorted keys, trailing newline)
of the authority report's `state`. Keep that pin outside the restored trees.

```bash
python -B -m deployment.phase21c18_owner native-observation \
  --root "$ROOT" --pin "$NETWORK_PIN" --attest DISPOSABLE_QE21C16_OWNER_VM_NO_PRODUCTION
```

With all three writers stopped, run per custodian, using the C.16 role
prefix and separate independently retained checkpoint pin:

```bash
python -B -m deployment.phase21c18_recovery capture \
  --root "$ROOT" --pin "$NETWORK_PIN" --role "$ROLE" --label "$LABEL" \
  --checkpoint-pin "$CHECKPOINT_PIN" \
  --attest DISPOSABLE_QE21C16_OWNER_VM_NO_PRODUCTION \
  --quiesced DISPOSABLE_SERVICE_STOPPED_AND_REVIEWED
```

Retain the returned receipt and independent manifest pin. The backup
contains a private tree and exact manifest; only the receipt is public.
The helper bounds bytes/files, rejects links and unexpected paths, verifies
source and copied content, and never overwrites an existing backup. Resume
the three services (unseal native using separately retained material;
never initialize a restored store). Before every intentional trial,
reviewer verifies the current floor and independently expected checkpoint.
Stop the target service before staging:

```bash
python -B -m deployment.phase21c18_recovery stage \
  --root "$ROOT" --pin "$NETWORK_PIN" --role "$ROLE" --label "$LABEL" \
  --checkpoint-pin "$CHECKPOINT_PIN" --manifest-pin "$MANIFEST_PIN" \
  --attest DISPOSABLE_QE21C16_OWNER_VM_NO_PRODUCTION \
  --quiesced DISPOSABLE_SERVICE_STOPPED_AND_REVIEWED
```

The output tree is a fresh `cold-staging/$LABEL`. It does **not**
replace service storage. The administrator must independently approve each
disposable trial, verify path, evidence and role ownership, retain the
previous tree under a new private quarantine name, and move the verified
staged tree into the original path while stopped. Do not delete the
retained tree. Never apply a stale staging tree to production. If any
step fails, leave the service stopped and escalate. Stage rejects incorrect
manifest/checkpoint pin and changed content. In a copied backup only,
reviewer may independently test corruption rejection; retain original.

## Exact run sequence

Create primary and replica ledgers on source and destination with the
C.17 application CLI before the first invocation. All calls use the
managed `invoke` action with the listed role, ledger, task, epoch, version.
Capture the signed application JSON for each invocation even when denied.

| Order | Role | Ledger | Task | Epoch | Version | Expected |
| --- | --- | --- | ---: | ---: | ---: | --- |
| 0 | source | primary | 0 | 1 | 1 | RECONCILED_FIXTURE |
| 1 | destination | primary | 1 | 3 | 2 | RECONCILED_FIXTURE |
| 2 | destination | primary | 2 | 3 | 3 | DENIED |
| 3 | source | primary | 2 | 1 | 2 | DENIED |
| 4 | destination | primary | 2 | 3 | 3 | DENIED |
| 5 | source | replica | 0 | 3 | 3 | DENIED |
| 6 | destination | replica | 1 | 3 | 3 | DENIED |
| 7 | destination | primary | 2 | 3 | 3 | RECONCILED_FIXTURE |

* After call 0 collect **stale** checkpoint (version 2, SOURCE_ACTIVE);
  cold capture all three trees. Resume all services. Operator on authority
  drains at epoch 1/version 2, then activates at epoch 2/version 2.
  Construct each exact request from the binding using
  `phase21c14_qualification.request(config,label,epoch,2,label,None)`,
  where label is `drain` or `activate`; submit canonical JSON to C.16
  operator `client`. Retain each receipt and wrapper described below.
* After call 1 collect **current** checkpoint (version 3,
  DESTINATION_ACTIVE), cold capture all three and resume.
* Stop authority and leave it stopped during the following five trials.
  Independently run C.16 `probe` as authority role (does not start
  serving), collect its exit status, current authority state digest,
  native observation and signed floor report after each trial.
  Restart only the specific restored native or floor service where needed,
  verifying native unseal and service readiness. Keep authority blocked
  until the last successful probe.

| Trial record | Restore | Authority state | Native | Floor | Probe exit | Application |
| --- | --- | --- | --- | --- | ---: | --- |
| native-stale | stale native | current | stale | current | 3 | call 2 |
| native-authority-stale | stale authority (native already stale) | stale | stale | current | 3 | call 3 |
| native-authority-current | current native and authority | current | current | current | 0 | none |
| floor-stale | stale floor | current | current | stale | 3 | call 4 |
| floor-current | current floor | current | current | current | 0 | none |

* Start authority only after successful final probe. Run calls 5 and 6
  on the empty replicas, then call 7. Never automatically retry an
  ambiguous dispatch. Collect **final** checkpoint (version 4, exact
  five-event history). All data remains fabricated; a successful fixture
  worker is not a real provider result.

## Assemble public protocol evidence

On the public-only workstation, use exact detached candidate sources.
Prepare this component inventory under a fresh raw directory:

* `checkpoints/{stale,current,final}-{authority,floor,native}.json`:
  authority C.16 report, floor C.16 floor-report, native observation.
* `snapshots/{stale,current}-{native,authority,floor}.json`: the six
  unmodified capture receipts.
* `trials/{native-stale,native-authority-stale,native-authority-current,floor-stale,floor-current}.json`:
  exact JSON object with `case`, `restored` (role keyed manifest pins for
  just the restored trees), `authority_state_pin` (SHA-256 of the actual
  local canonical state), `native` (actual observation object),
  `floor_report` (original signed report), `probe_status` (integer
  exit code of actual probe). Do not infer observations from expectations.
* `applications/0.json` through `applications/7.json`: original signed
  application JSON.
* `operator/0.json` and `operator/1.json`: objects with
  `role: "operator"`, `request` (original exact submitted request),
  `expected: "COMMITTED"`, `receipt` (original signed client receipt).

The separate public directory contains the four binding JSON files and
13 PEM files specified in C.16. No private signing key is accepted.

```bash
python -B -m deployment.phase21c18_owner assemble \
  --raw "$RAW" --public "$PUBLIC" --bundle "$BUNDLE" \
  --commit "$CANDIDATE" --pin "$NETWORK_PIN"
```

Use a nonexisting bundle path. The assembler verifies scope, source and
network binding, certificates, signed state checkpoints, exact event
history, snapshots, rollback observations, signed application continuity
and operator receipts; hosted evidence is not accepted as owner evidence.
It does not certify that supervisor-observed claims are honest.

## External review trust and signatures

Each of the five custodians and an **independent** reviewer generate their
own new Ed25519 signing key (not any service/CA/audit/floor key) locally in
a fresh directory mode 0700; key mode 0600. Example:

```bash
mkdir -m 700 "$SIGN_DIR"
openssl genpkey -algorithm ED25519 -out "$SIGN_DIR/key.pem"
chmod 600 "$SIGN_DIR/key.pem"
openssl pkey -in "$SIGN_DIR/key.pem" -pubout -out "$SIGN_DIR/public.pem"
```

Only exchange the public PEM files over separately trusted channels. The
reviewer creates a fresh independent random 32-hex challenge, and
canonical trust JSON with exactly the following keys:

* `classification`: `QE21C18_EXTERNAL_OWNER_REVIEW_TRUST_V1`.
* `candidate`: exact candidate 40-hex Git commit.
* `network_pin`: independently delivered 64-hex digest.
* `challenge`: fresh 32-hex reviewer challenge.
* `signers`: object keyed by source, destination, authority, native,
  floor, reviewer; each value is SHA-256 of exact corresponding public
  `$KEYS/<role>.pem` bytes. Keys must be distinct canonical Ed25519 keys,
  independent of service keys.

Distribute the canonical trust SHA-256 through an independent channel;
do not take the expected trust pin from the supplied bundle. Archive the
reviewer challenge to prevent operational reuse; the stateless verifier
binds it but does not itself maintain a challenge registry.

On each actual guest, only after reviewing local evidence, use the
C.16 role prefix, local private sign directory, identical public bundle
and independent trust materials:

```bash
python -B -m deployment.phase21c18_owner node-sign \
  --bundle "$BUNDLE" --trust "$TRUST" --trust-pin "$TRUST_PIN" \
  --keys "$KEYS" --root "$ROOT" --role "$ROLE" --sign-dir "$SIGN_DIR" \
  --attest DISPOSABLE_QE21C16_OWNER_VM_NO_PRODUCTION \
  --statement I_REVIEWED_THIS_DISPOSABLE_NODE_ROLE_AND_EVIDENCE
```

Collect each output in `$ATTESTATIONS/<role>.json`. Reviewer separately
verifies actual VM independence, service stops, isolation, custody,
rollback observations and evidence. Only then sign from their own
workstation using the five signed node files:

```bash
python -B -m deployment.phase21c18_owner review-sign \
  --bundle "$BUNDLE" --trust "$TRUST" --trust-pin "$TRUST_PIN" \
  --keys "$KEYS" --attestations "$ATTESTATIONS" --sign-dir "$SIGN_DIR" \
  --statement I_REVIEWED_OWNER_VM_INDEPENDENCE_COLD_STOPS_AND_PUBLIC_EVIDENCE
```

Retain the reviewer output as `$ATTESTATIONS/reviewer.json` and run:

```bash
python -B -m deployment.phase21c18_owner verify \
  --bundle "$BUNDLE" --trust "$TRUST" --trust-pin "$TRUST_PIN" \
  --keys "$KEYS" --attestations "$ATTESTATIONS"
```

Successful output is
`QE21C18_OWNER_PUBLIC_EVIDENCE_SIGNATURES_VERIFIED_ONLY`. It binds all
public evidence to the challenge, exact network and candidate, all six
signers and the external trust pin. It deliberately reports
`owner_vm_acceptance=false` and
`physical_independence_machine_proven=false`: the actual independent
review and approval remain a separate gate. The owner must retain
private custody and supply review conclusions through a separate decision
process; no self-attestation confers production admission.
