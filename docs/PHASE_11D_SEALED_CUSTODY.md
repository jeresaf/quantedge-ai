# Phase 11D — sealed custody evidence verifier (candidate)

PR #31 merged at c54a841e2e14a697e1fa82bba16652fe98362d60 after 17 reported pre-merge runs passed. The global comparison reviewer is structural only. Admission remains blocked.

The offline sealed custody verifier accepts metadata only: a commitment to the reserved 2025-02-01 through 2025-12-31 period, manifest digest, protocol digest, implementation revision, and a bounded ordered denial-only journal ending SEALED. A domain-separated Ed25519 checkpoint signed by distinct custodian and reviewer keys binds trust record, commitment, event count, journal head and seal time. The operator supplies trusted public keys and protocol/revision references through a separate authenticated channel, and an independently retained expected checkpoint digest. The verifier checks both signatures and exact chain and checkpoint binding. It has no grant, access or release path; it cannot fetch or open a dataset. It does not issue signatures, create keys, implement storage isolation, verify event truth, prove that keys are held by independent people, detect unlogged access, or establish the manifest contents. Public market history remains publicly obtainable outside this application. Independently retained checkpoint is essential to detecting replacement or rollback; a locally self-generated trust record is not independent evidence.

Regression tests use disposable keys and fabricated digest-only evidence; no actual custody appointment, holdout access, credentials or economic evaluation. Hosted qualification pending. The reserved date guard remains unchanged. The real custodian and reviewer must independently document identities, protected storage, access restrictions, manifest commitments and journal provenance. No single-use release mechanism is implemented because no release has been authorized. Never provide secret keys in chat or commit them. The separate owner archive preservation and physical-host recovery gates remain open.

Offline invocation after independent evidence is available:

    PYTHONPATH=. python deployment/holdout_custody_review.py envelope.json --trusted /path/to/independent/trust.json --checkpoint EXPECTED_CHECKPOINT_SHA256

Use trusted copies, not a trust record or checkpoint supplied solely by the envelope producer. Even successful signature verification leaves promotion and holdout release blocked.
