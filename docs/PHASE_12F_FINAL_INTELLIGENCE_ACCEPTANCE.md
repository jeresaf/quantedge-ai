# Phase 12F.3 — consolidated intelligence acceptance

## Hosted baseline

Commit 90c8bc4c3f5283c40d212bef9de4cd8e085d0420: all 22 visible hosted workflows passed (11 push, 11 pull_request). Dedicated qualification runs 49376480776 (push) and 49376494954 (PR) each passed Python 3.12 and 3.13 functional and performance steps, both SHA256SUMS checks and uploads. PR jobs checked out merge revision ea5186e9423e30504d12fb007c0630f8dba1b1a0. The following observed metrics were extracted from the performance JSON in job logs, not estimates. Archive contents have not been independently downloaded and rehashed.

| Job | Python | Sequential wall s | Parallel wall s | Sequential transition p50/p95 ms | Parallel transition p50/p95 ms | Performance artifact |
|---|---|---:|---:|---|---|---|
| 151963127128 push | 3.12.16 | 5.206 | 4.554 | 144.604 / 313.428 | 307.355 / 391.585 | 16802057511 |
| 151963128177 push | 3.13.18 | 5.764 | 4.898 | 144.420 / 365.063 | 342.451 / 425.241 | 16802227047 |
| 151963181133 PR | 3.12.16 | 6.444 | 4.699 | 187.973 / 377.330 | 342.013 / 423.547 | 16800599903 |
| 151963180553 PR | 3.13.18 | 4.247 | 3.276 | 117.629 / 258.260 | 227.351 / 286.647 | 16802740156 |

Functional artifacts: push 16800164759 (3.12), 16800154917 (3.13); PR 16802895031 (3.12), 16801527800 (3.13). All eight available and unexpired at inspection; workflow retention 30 days. Four jobs collectively passed 64 functional cases, 32 measured routes, 176 successful measured transitions, and 16 four-contender races with 16 exclusive reservations and 48 denied competitors. All sequential/parallel logical heads matched, abandoned attempts retained charges and late completion was denied. Database sizes 36/12/20/24 KiB for nominal/data gap/validation objection/risk veto. Self RSS 28092–28380 KiB; not aggregate memory. Each group has only 22 latency samples. Parallel wall times improved, per-transition latency rose. No performance SLA, sustained workload qualification, or real-provider performance evidence. Classification PASS_CORRECTNESS_BASELINE_ONLY.

## Operator acceptance

A single new wrapper runs the existing full disposable acceptance (foundation and optional suites, deterministic runner, operational workload, real-clock interruption, portable and encrypted recovery, restricted container smoke), then the functional and performance intelligence suites. It verifies the existing manifest and both intelligence manifests, checks exact revision and zero-authority fields and writes intelligence-acceptance.json plus INTELLIGENCE_SHA256SUMS. Earlier result.json only covers the base acceptance; the new summary covers the combined acceptance. The hosted acceptance-command workflow now invokes this same wrapper and retains the nested intelligence evidence. Hosted qualification of the wrapper is pending.

Use a clean exact checkout, a previously prepared Python 3.12/3.13 environment with websockets 16.0, duckdb 1.4.5 and pytz 2025.2, working Docker Compose, sudo, OpenSSL, Go 1.27.5 and age/age-keygen 1.4.0 built with golang.org/x/crypto 0.59.0. The existing acceptance script checks these prerequisites; do not relax them. If needed, the hosted preparation workflow documents pinned wheel download/verification and deployment/build_custody_tools.sh builds the disposable custody binaries. No production credentials, keys or state required. No automatic installation or user-machine actions.

    bash deployment/intelligence_acceptance.sh "$HOME/qe-intelligence-acceptance-$(date -u +%Y%m%dT%H%M%SZ)"

Verify the four manifests from their respective directories. Retain the full evidence privately. Share only the summary and relevant non-secret error output for review; never share identities, private keys or production data. The operator must perform the local run; hosted execution is not local acceptance.

## Open boundaries and release decision

* Offline specialist/critic fixtures and mock subprocesses only; no actual LLM integration or independent model reasoning.
* Provider profiles are one mock, comparison accounting is in memory, not actual token or billing measurement.
* Integrated escalation notices, independently authenticated review and provider admission remain absent. Ledger budgets are local to each database; no globally enforced ceiling, external exactly-once semantics or distributed fencing.
* Historical replay remains bounded to fixed routes and trusted local storage, not authenticated freshness or independent custody.
* Independent security review, physical-host recovery and historical completeness remain unresolved; main and security branch are untouched. No research admission, real market experiment, paper/live trading or production promotion authorized.

Phase 12 implementation is ready for consolidated fixture acceptance only; local acceptance and wrapper hosted qualification are outstanding. Even a PASS_LOCAL_FIXTURE_ACCEPTANCE_ONLY is not release authorization.
