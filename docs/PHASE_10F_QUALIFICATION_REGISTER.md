# Phase 10F qualification register — 2026-12-11

Status: PARTIALLY_QUALIFIED / SYNTHETIC_ONLY. No production admission, live orders, validated economic edge, release approval or operational failover authorization.

## Witnessed baseline

Main d6b2da45090288789d0cedbb2c62b79db86210f6 contains PR #20; eleven reported pre-merge workflows passed. Main post-merge CI was still running when this register was drafted. Prior attestation run 48765001708 now reports successful inventory and attestation jobs after rerun. This does not imply future attestation availability.

- Signed research and fixed synthetic budget: qualified fixture execution; no live market admission.
- Scheduler, exclusive local ownership, heartbeat and watchdog: qualified bounded local fixtures.
- Restricted container, signed execution, restart and encrypted recovery: qualified disposable CI fixtures.
- Archive acquisition: hosted public archive and fixture integration; immutable pin verification, rate-limit handling, rolling windows, storage preflight, persistent journal, concurrent acquisition/backup exclusion. Not distributed locking, sustained real-world service qualification or a hard quota.
- Backup and encrypted custody: verified offline restoration, no operational ledger failover, independent key custody or power-loss durability witnessed.
- Software inventory, vulnerability assessment, evidence attestation: qualified evidence collection; release remains blocked.
- Workload run 48765658455, artifact 16513621521: eight independent jobs, four concurrent supervisors, 56 operations, 24 idle cycles, 9.879 seconds. Injected lease recovery 0.522 seconds; actual observed UTC lease expiry 120.528 seconds. Seven reserved attempts and one unresolved trial preserved. This was a controlled claim holder, not a running full pipeline, and not production capacity.
- Comparative runtime run 48763248297: retain Trixie (0 critical, 47 high, 18 unknown, 190 total findings); reject Bookworm (2 critical, 29 high, 18 unknown, 292 total). Both blocked. No exception or waiver. Current baseline's 65 blocking occurrences had no scanner-reported fixed version at the witnessed scan.

## Dependency audit candidate

The separate acquisition/custody audit runs on Python 3.12 and 3.13. It downloads the existing exact-version wheels, records their metadata and SHA-256, then installs offline using the generated observed hash list. This is per-run artifact binding, not a preapproved independent distribution lock. The audit verifies installed wheel identities and runs optional integration tests. It installs the actual host age package and records version and binary hashes, runs encrypted backup tests, and scans isolated copies of each binary using the checksum-verified Trivy scanner and shared database. Scan coverage must include the expected Python package/version and native age module/version; missing coverage fails the job rather than implying no findings. Severity findings block the recorded decision, but collecting a blocked decision can succeed. The audit does not cover the complete host OS, all native embedded code or source-level reachability. No scanner result is yet witnessed for this candidate.

## Outstanding acceptance gates

1. Actual dependency audit coverage and findings; review upstream fixes or alternative runtimes for the unresolved blocking findings.
2. Independent custody, key management, backup capacity and real host/storage disaster recovery; no operational rollback of spent research budgets.
3. Actual running research pipeline interruption, recovery under realistic workload, and sustained archive operations.
4. Final local end-to-end tests on a fresh disposable workspace; no existing ledgers, private keys or credentials used by CI fixtures.
5. Independent security and release approval, separate research admission and holdout authorization. No validated profitability or live trading authority.

These gates must remain open until independently supported by retained evidence. The current project is research infrastructure, not a production trading system.
