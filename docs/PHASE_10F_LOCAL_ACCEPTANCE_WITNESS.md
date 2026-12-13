# Phase 10F workstation acceptance witness — 2026-12-13

Accepted functional baseline: 4c01d2262dd3a5dc243105d8579a1bde7ff00c72. All nine reported main push workflows completed successfully. Hosted acceptance run 48845820317, artifact 16557445658. User-supplied workstation terminal transcript reports a clean synchronized checkout, successful execution of deployment/local_acceptance.sh and final evidence checksum verification. This is operator-reported evidence reviewed against hosted logs; raw local evidence files and their external archive have not been independently acquired or authenticated.

## Workstation results

Linux amd64, Python 3.13.18, OpenSSL 3.5.5, Docker 29.10.2, Compose 5.8.1. Go 1.27.5 distribution checksum verified in transcript. Python wheels duckdb 1.4.5, pytz 2025.2 and websockets 16.0 installed with --require-hashes using the retained hosted observed wheel requirements.

Foundation: 266 tests, 25.737 seconds, OK. Optional: 3 tests, 1.709 seconds, OK. No reported failures or skips. Parallel workload: eight independent jobs, four concurrent supervisors, 56 operations, 24 idle cycles, 10.277 seconds; parent and child peak RSS each 46564 KiB (not aggregate). Actual lease expiry: 120.599 seconds, seven reserved, one started unresolved, INTERRUPTED, no retry. Structural restore: four archive pins/datasets, seven reserved/started research operations, offline execution blocked. Restricted Docker job COMPLETE then IDLE on restart. Integrated encrypted recovery PASS, seven reserved/started, snapshot execution blocked. All 15 top-level evidence files verified. Final harness result PASS, production_admission=false, release_authorized=false, real_orders=0.

## Binary identity

Both locally reported SHA-256 digests exactly match the hosted main acceptance build logs:
- age: 449fa3cc567278343fcf22911cbde5ebc9be175bfaa2c93de597acac1eee1c53
- age-keygen: e71900756e1076dd336142a1834fc7ec3b5e50adcb517a98c013141e8e1ecdce

Embedded Go 1.27.5, age v1.4.0, crypto v0.59.0. PR #22 dependency audit reported zero findings with required coverage. Matching binary hashes corroborate build identity, not comprehensive security clearance. Hosted wheel hash records are observed per-run bindings, not independent permanent locks.

## Disposition

Functional acceptance PASS for the exact baseline; overall PARTIALLY_QUALIFIED / SYNTHETIC_ONLY. Main security run 48845820255 reported 190 runtime findings, 64 blocking occurrences, 25 distinct source advisories, all requiring review in the Debian cross-check. No waivers. Independent key custody, physical-host recovery, security disposition and independent release approval remain open. No production release, new economic experiments, holdout access, provider charges or live orders authorized. Preserve raw workstation evidence in owner-controlled storage, with independent archive digest. Do not publish the raw transcript or workstation identifiers. This documentation-only successor does not change the tested code or inherit approval for future functional changes.
