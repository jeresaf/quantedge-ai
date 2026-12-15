# Phase 11E-R5.4 — independent physical-host recovery preparation

## Hosted baseline
Exact implementation 5536ea4837311cc87ad24217817dccc65754e685: 18/18 visible push/PR runs passed. Comparative run 49245997258, job 151503956894, artifact 16731926893. Four synchronized claim races (16 contenders, four winners, 12 exclusions, 28 reserved, zero started, four interrupted); all four calls overlapped in every trial. Start spreads 2.845250, 4.298535, 3.924062, 4.542885 ms. These are bounded same-host SQLite results, not distributed fencing or throughput claims.

## Operator procedure (not yet witnessed)
Use two separate trusted physical Linux machines A and B, clean checkouts of the same reviewed commit, Python 3.12/3.13, OpenSSL and the existing pinned age custody tool build (Go 1.27.5, age 1.4.0, x/crypto 0.59.0). Do not use production ledgers. The tool creates fabricated fixtures only. The transfer contains two ciphertexts, a public signing policy and a receipt; no private keys or plaintext ledgers. The receipt digest must be independently communicated, not trusted solely from the bundle. The code does not attest host independence or promote the runtime.

On B, the independent custodian provisions a new classic X25519 age identity in private storage, mode 0600, using reviewed age tooling. Obtain its public recipient with age-keygen -y. Never share the identity. Send only the public recipient to A.

On A, in the reviewed checkout, with the pinned tools on PATH and a fresh destination outside the repository:

    PYTHONPATH=.:tests python deployment/encrypted_host_transfer.py export "$HOME/qe-host-transfer" --recipient "$RECIPIENT"

Record the exact printed receipt_sha256 and source_commit via an independently authenticated channel; transfer only the bundle directory to B via approved storage. Do not upload private identities, plaintext, or device identifiers to GitHub or chat.

On B, verify the reviewed commit and tool provenance independently. In the same reviewed checkout:

    PYTHONPATH=.:tests python deployment/encrypted_host_transfer.py recover "$HOME/qe-host-transfer" "$HOME/qe-host-restored" --identity "$IDENTITY_FILE" --receipt-sha256 "$EXPECTED_RECEIPT"

Use unused destinations. Recovery verifies both manifests, policy and ciphertext fingerprints, the seven-stage signed research summary, archive catalog identity and four datasets/pins, and blocks offline execution. Both restored snapshots publish together only after verification. Retain recovery.json, original receipt, source revision, tool hashes, elapsed time and private device/custodian witness records. Repeat with a wrong disposable identity and wrong receipt in unused destinations; confirm no destination is published. Use the existing same-host corrupted ciphertext regression as additional evidence, or repeat on a copy. Do not modify original custody evidence.

An independent reviewer must verify physical separation, identity custody, authenticated receipt, tool provenance and the recovery result, and attest through a separately approved process. The JSON explicitly states physical_independence=UNVERIFIED and release_authorized=false even after a successful run. This host-Python transfer is not an independent scratch-container deployment qualification. Existing physical-host and security gates remain blocked until evidence and approval are supplied. No existing research, holdout, production deployment or live trading authorization changes.
