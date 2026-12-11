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

## PR #21 remediation — observed evidence and new candidate

Initial audit run 48768709541 failed on both Python versions. Optional wheel scans recognized all three specified distributions and reported zero findings. Both distro age binaries reported 32 blocking occurrences each, including one critical occurrence each, in Go stdlib v1.25.0; scanner inventory did not identify the main age module. These are overlapping findings, not 64 distinct vulnerabilities. The release block remains.

Candidate builds age v1.4.0 from exact versioned Go modules with Go 1.27.5 and checksum database verification. Upstream age release and Go tag were verified via repository metadata; the setup-go action is pinned to 924ae3a1cded613372ab5595356fb5720e22ba16. CI checks binary build metadata and reported version. Native binary scans require the exact Go stdlib version; the main age module is queried separately against OSV at the exact version, with the raw result retained. Any reported main-module vulnerability blocks the recorded decision regardless of severity; missing stdlib coverage, invalid OSV evidence, or transport errors fail CI. This does not establish full transitive/native-code coverage. Candidate build, functionality and findings remain unverified until fresh CI passes. The old distro binaries must not be considered security-qualified.

The actual worker pipeline now forwards the caller's explicit clock only when one is supplied; ordinary live trial admission allows the budget to sample the transaction clock. A Linux test instruments only the disposable child process, runs the actual first model operation, stops before its receipt, and SIGKILLs the child. The unmodified parent worker must record FAILED, preserve seven reserved and one unresolved started trial, and reject replay and completed-payload access. This is a deterministic fault boundary, not a random mid-computation kill or host power-loss test. New results remain pending.

## Operator acceptance sequence (research only)

Use a fresh checkout at an explicitly reviewed commit, no credentials or real ledgers. Verify exact-head hosted CI and retained evidence first, including actual security decisions rather than merely green collection jobs. Use Python 3.12 or 3.13, Linux, OpenSSL, Docker/Compose and the independently verified custody tools. Run `python -m unittest discover -s tests -v`; qualify optional dependencies in a disposable virtual environment using reviewed wheel hashes, then run `PYTHONPATH=tests python -m unittest discover -s tests_optional -v`. Use only disposable policies and synthetic data for `deployment/signed_smoke.py`, workload and interruption rehearsals. Never run fixtures against existing research state. The existing locked Dockerfile and compose isolation settings must remain unchanged unless a successor has been separately reviewed.

Before backup, stop every writer and worker, verify the terminal ledger and archive pins, and retain the manifest digest independently. Keep the age identity separate from snapshot storage and source trees; use a protected temporary filesystem. Restore into a new directory only; restored research/market snapshots are offline evidence, never operational failover or permission to reclaim spent budget. Test recovery of independently stored copies on a separate host and record the outcome. Do not remove offline markers to resume work. Record exact SHA, OS/tool versions, test counts, artifact digests and unresolved findings. Do not release, deploy to production or enable trading while any security, custody or admission gate is blocked. Local execution remains deferred until user-directed final testing.

## Candidate key-format compatibility follow-up

At PR #21 head 018cde5234b123661ab8d5e834cfe0213d6a3750, nine of twelve reported runs passed. The two Foundation matrix jobs executed 258 tests each and the actual-worker SIGKILL regression passed in both. The dependency audit, encrypted custody, and isolated service workflows failed after the source-built age tools were successfully built. Upstream age v1.4.0 keygen defaults to hybrid ML-KEM-768/X25519 recipients, whereas the application admits classic X25519 only. The disposable key fixture now detects the upstream -pq option and explicitly passes -pq=false where available, retains support for older classic-only keygen, and checks the resulting classic recipient format. Application encryption and identity validation remain unchanged; hybrid inputs are deliberately rejected. Operators using age v1.4.0 must explicitly select classic keys for this version of the application. No post-quantum migration or security clearance is claimed. The new Go and age vulnerability scan did not run to completion at the failed head. Requalification is required before merge.
