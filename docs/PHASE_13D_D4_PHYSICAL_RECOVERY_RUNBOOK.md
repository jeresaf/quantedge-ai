# Phase 13D D4 — two-physical-host recovery ceremony

Status: OPERATOR_EXECUTION_REQUIRED. This runbook uses disposable R5 fixtures, not real historical research or holdout data. Two distinct physical hosts, two distinct operators and an independent coordinator are required. A VM, second container, duplicate hostname or two accounts on one computer do not demonstrate physical separation. No operator should attest to something they did not observe. Coordinator independently verifies identities, physical separation, key custody and source unavailability before accepting any signed claim. Software checks alone do not establish these facts.

## 1. Prepare both machines

Use Linux with Python 3.12+, git, age, age-keygen and OpenSSL with Ed25519 support. Install tools through trusted distribution packages. Verify actual installed tools with the coordinator before registration. Keep all keys and work directories outside repository. On each host clone/fetch the repository using existing authorized access. Use two clean detached worktrees: fixture source at e76ac58e8391e3d763b7edbf0f80a61a88f88363; witness utilities at the reviewed D4 commit containing this runbook. Set absolute variables R5 and REVIEW to those worktrees; verify git rev-parse HEAD and clean status. No provider credential environment or production state.

On both hosts:
```bash
umask 077
export D4="$HOME/qe-d4"
mkdir -m 700 "$D4"
mkdir -m 700 "$D4/private" "$D4/public" "$D4/witness"
openssl genpkey -algorithm ED25519 -out "$D4/private/operator.pem"
openssl pkey -in "$D4/private/operator.pem" -pubout -out "$D4/public/operator.pub.pem"
```
On destination only:
```bash
age-keygen -o "$D4/private/recovery.agekey"
age-keygen -y "$D4/private/recovery.agekey" > "$D4/public/recipient.txt"
```
Never transfer private operator keys, recovery.agekey, or restored plaintext. Source must not receive decryption key. Do not upload keys to GitHub or chat.

On each host, set ROLE to actual source or destination, OPERATOR_ID and HOST_ID to coordinator-vetted distinct non-sensitive labels:
```bash
cd "$REVIEW"
python -m deployment.d13_recovery_preflight register --role "$ROLE" \
  --operator "$OPERATOR_ID" --host "$HOST_ID" \
  --public-key "$D4/public/operator.pub.pem" --output "$D4/public/registration.json"
```
Transfer only public registration and public key to coordinator (rename source.registration.json, destination.registration.json, source.pub.pem, destination.pub.pem), plus destination recipient.txt. Coordinator checks identities and key fingerprints independently; record witnessed tool provenance, physical separation and intended transport.

## 2. Coordinator creates unique plan

In reviewed witness checkout, coordinator sets C to private, fresh ceremony folder containing the verified public inputs, then:
```bash
umask 077
python -m deployment.d13_recovery_preflight plan \
  --source "$C/source.registration.json" --destination "$C/destination.registration.json" \
  --source-key "$C/source.pub.pem" --destination-key "$C/destination.pub.pem" \
  --recipient "$(cat "$C/recipient.txt")" --output "$C/plan.json"
sha256sum "$C/plan.json"
```
Send exact plan and public keys; communicate plan SHA256 independently over a verified separate channel. Each operator checks the received plan against that independently obtained PLAN_SHA, their role, key fingerprint, recipient and tool hashes. Never derive expected plan hash solely from the same transfer. Set PLAN_SHA from coordinator. Store plan and both public keys in each witness directory.

## 3. Source exports and signs

Source only; extract recipient from coordinator-approved plan after digest verification. Source has reviewed R5 worktree. 
```bash
printf '%s  %s\n' "$PLAN_SHA" "$D4/witness/plan.json" | sha256sum --check
RECIPIENT="$(python -c 'import json,sys;print(json.load(open(sys.argv[1]))["age_recipient"])' "$D4/witness/plan.json")"
cd "$R5"
PYTHONPATH=.:tests python -m deployment.encrypted_host_transfer export "$D4/bundle" --recipient "$RECIPIENT"
cp "$D4/bundle/receipt.json" "$D4/witness/receipt.json"
cd "$REVIEW"
python -m deployment.r9_recovery_witness statement "$D4/witness" --role source \
  --plan-sha256 "$PLAN_SHA" > "$D4/witness/source.json"
openssl pkeyutl -sign -inkey "$D4/private/operator.pem" -rawin \
  -in "$D4/witness/source.json" -out "$D4/witness/source.sig"
sha256sum "$D4/bundle/receipt.json"
```
Only sign if source claims are true. Transfer the four-file encrypted bundle (research.age, archive.age, policy.json, receipt.json) and separate public witness evidence to destination; convey receipt SHA256 through coordinator independently. Preserve original bundle unchanged. Coordinator observes source machine shut down or disconnected for duration of restore. Do not change source state or erase source disk to simulate failure.

## 4. Destination verifies then recovers

Destination obtains PLAN_SHA and RECEIPT_SHA independently, keeps bundle exact four files, and stores source signature and public witness evidence separately. With source unavailable and destination key held only locally:
```bash
cd "$REVIEW"
python -m deployment.d13_recovery_preflight check-source \
  --witness "$D4/witness" --bundle "$D4/bundle" \
  --plan-sha256 "$PLAN_SHA" --receipt-sha256 "$RECEIPT_SHA" > "$D4/preflight.json"
cd "$R5"
PYTHONPATH=.:tests python -m deployment.encrypted_host_transfer recover \
  "$D4/bundle" "$D4/restored" --identity "$D4/private/recovery.agekey" \
  --receipt-sha256 "$RECEIPT_SHA"
cp "$D4/restored/recovery.json" "$D4/witness/recovery.json"
cd "$REVIEW"
python -m deployment.r9_recovery_witness statement "$D4/witness" --role destination \
  --plan-sha256 "$PLAN_SHA" > "$D4/witness/destination.json"
openssl pkeyutl -sign -inkey "$D4/private/operator.pem" -rawin \
  -in "$D4/witness/destination.json" -out "$D4/witness/destination.sig"
```
Sign only if all destination claims were observed. Require PASS, one completed fixture job, seven reserved/started, four archive pins/datasets, offline execution denied with unchanged ledger. Retain coordinator notes recording actual start/end times, source isolation, physical host IDs and key-custody checks. Transfer only public signed witness evidence plus encrypted bundle, never restored directories or private keys.

## 5. Coordinator verifies once

Create a fresh evidence directory containing plan.json, receipt.json, recovery.json, research.age, archive.age, policy.json, source.json, source.pub.pem, source.sig, destination.json, destination.pub.pem, destination.sig. Verify expected plan/receipt pins through independent records. Use existing trusted private challenge ledger outside repository; do not reset ledger to rerun a challenge. In reviewed witness checkout:
```bash
python -m deployment.r9_recovery_witness verify "$CEREMONY_EVIDENCE" \
  --plan-sha256 "$PLAN_SHA" --ledger "$TRUSTED_LEDGER"
```
Capture output and checksums. A successful result only reconciles signed operator claims and report commitments. Physical independence, operator identity and key custody remain unverified by software. Coordinator must document actual witnessed observations and independent approval separately. If any preflight, source signature, recovery, or final check fails, stop, preserve evidence, diagnose, and use a fresh plan/challenge for another ceremony. Never overwrite evidence or authorize research, spending or production. Hosted regression tests qualify preparation only, never D4 physical execution.
