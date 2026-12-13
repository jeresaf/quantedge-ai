# Phase 11B owner custody and original ledger comparison

PR #28 merged at 940ba5d6439ed69d8dc74a1da9b8cb85b8bb4c83 after 17 reported pre-merge runs passed. On 2026-12-13 the three original artifacts were unexpired and their API digests matched the committed manifest: 15636671373 (72526 bytes), 15636254158 (30518 bytes), 15637271891 (1307394 bytes); expiry 2027-01-01. Total 1410438 bytes. Direct artifact endpoint was rejected by the connector; per-run artifact metadata retrieval succeeded.

The new owner command downloads the exact original archives using read-only authenticated gh requests, limits each download to 128 MiB and 120 seconds, creates a fresh bundle outside the checkout and verifies it against reviewed checkout manifests. No credentials are retained. Use a clean trusted checkout and a fresh destination whose parent already exists:

    bash deployment/owner_custody.sh "$HOME/quantedge-original-custody"

Keep a separate reviewed copy of the three evidence manifests and at least two separately controlled storage copies of the bundle, independently verifying after copying. Do not upload private keys or raw local ledgers to a public repository. The existing offline verifier is:

    python -m quantedge.custody_verify "$HOME/quantedge-original-custody" --trusted /path/to/independently-retained/evidence

The original-ledger comparator first verifies the exact bundle, rechecks each archive digest and extracts only the allowlisted SQLite member into temporary storage. It applies the Phase 11B comparator to all three original ledgers and refuses an attempt-occurrence mismatch. Run with a fresh report destination outside the bundle:

    PYTHONPATH=. python deployment/original_ledger_review.py "$HOME/quantedge-original-custody" --trusted evidence --output "$HOME/quantedge-original-ledger-review.json"

Hosted rehearsal uses the same export command and retains only a compact reconciliation report, not another public archive copy. Historical research reports are not new economic evaluations. No full historical completeness, independent trial count, external authenticity, independent storage custody or release/admission is established. Hosted results pending; physical storage requires an owner or independent custodian. Exact original artifact loss still blocks a fresh download; existing verified owner copies remain usable offline. No new research or holdout access.
