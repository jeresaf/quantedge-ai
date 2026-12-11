# Phase 10F acceptance candidate

PR #22 merged at fc91953f402e5b2a7e1a2ad5c6d8a42ed81539f0; all 18 reported pre-merge runs passed. Dependency run 48825106925 on Python 3.12 and 3.13 reported zero findings for each age/age-keygen binary and all three optional Python distributions, with required coverage present. Exact observed Go stdlib v1.27.5, age v1.4.0, crypto v0.59.0, sys v0.50.0 and term v0.48.0. The age OSV query reported no findings. This closes the identified cryptographic remediation scope, not universal security clearance. Last fully witnessed prior main runtime run 48808300486 reported 190 occurrences (0 critical, 47 high, 56 medium, 70 low, 17 unknown), 64 blocking, 25 distinct IDs, 22 package groups, no reported fixes. Latest main scan and attestation must be verified separately. Release remains blocked.

## Structural cross-runner recovery

Two separate GitHub-hosted jobs export and restore only fabricated disposable snapshots using Python 3.13 and 3.12 respectively. The export job transfers a completed signed research ledger and four fabricated archive pins, with public policy and manifest commitments passed via job outputs. No private keys, credentials, real market data or real operational state are transferred. The restore job verifies byte hashes, exact budget and payload custody, four archive pins, and offline execution rejection. This deliberately uses plaintext synthetic fixtures, not independent encryption key custody, physical-host loss or production failover. CI results pending.

## Local acceptance

On a clean reviewed checkout, use Linux, Python 3.12/3.13, the three exact optional distributions from independently reviewed wheel hashes, OpenSSL, Go 1.27.5, qualified age/age-keygen v1.4.0 built with crypto v0.59.0, and Docker Compose. Review the hosted security decisions and exact-head CI before running. Do not use an existing operational environment or ledger. A build candidate can be generated via `bash deployment/build_custody_tools.sh /absolute/fresh/custody-tools`; verify its provenance, binary hashes and scanner results independently before use and put the reviewed tools on PATH. The local harness requires sudo for disposable container mount ownership and builds the locked image, which may need network access for Docker/apt dependencies; fixtures themselves do not contact market sources. It does not install optional dependencies or update operator tools.

Run from the reviewed checkout with an unused evidence directory:

    bash deployment/local_acceptance.sh "$HOME/quantedge-acceptance-evidence"

The script checks the clean tree, tool and dependency versions, runs Foundation and optional tests, deterministic output comparison, parallel workload, actual-clock claim recovery, structural export/restore, isolated signed container execution and encrypted recovery. It records environment identity, test logs, results and a top-level evidence hash manifest. Inspect skip counts, full logs and any failures before accepting the result; the manifest covers top-level reports rather than every nested snapshot member (snapshot manifests cover those). It does not perform a new vulnerability scan or independently establish tool security, host recovery, secure key custody or release approval. Local tests have not been executed.

## Final decision

PARTIALLY_QUALIFIED / SYNTHETIC_ONLY. Remaining gates: exact-head hosted results, independent review and remediation of runtime findings, independent encryption custody and separate physical-host/storage recovery, final local acceptance, independent release review and separately authorized research admission. No release, production trading, holdout access or profitability claim. No exceptions or severity suppressions.
