# Phase 13D D9 — independent review claims boundary and engineering handoff

Exact correction 5277de1857d45e1112fc712e0b59d5cddaaf73ee: all 12 returned push workflows passed. TLS 49608153519 job 152769751489: six focused tests and actual TLS rotation/negative cases; artifact 16911149230 reported ZIP SHA256 5276d553411bbb308e1bef033f8fb63042d7aa7fb478972f26560fd31a09476d. Integrated TLS/PostgreSQL 49608153092 job 152769752587: four focused tests, fenced stale broker, pin rotation, duplicate, race 1/3, 30000 fabricated micro-USD encumbered, database login failure UNCERTAIN_NO_RETRY; artifact 16912326464 reported ZIP SHA256 7380720cc67df2e08906a0e8af90ac285bbfa45b113eb8e4b7cb83bc30a45d79. Both manifests reported all four entries OK. Prior five failures corrected without removing tests.

## D9 review boundary

A separately authenticated review coordinator must retain the exact plan SHA256 independently of packet transport, obtain reviewed scope and nine distinct metadata report digests, and independently vet six reviewer roles (security, recovery, custody, protocol, budget, admission) and their distinct Ed25519 public keys. Plan binds challenge, exact candidate commit, runtime manifest, protocol, all gate evidence digests, role keys and canonical UTC validity window (maximum seven days). Each gate claim signs a domain-separated canonical statement with the full plan pin and exact scope. Signed dispositions are SUPPORTED_CLAIM or BLOCKED; neither authorizes release. Each report is bounded metadata only, with gate, candidate and no-release binding. No raw historical, holdout, credential or provider data belongs in this packet. Separately authenticate and retain underlying evidence and reviewer identity, independence, key custody and access history. The verifier cannot establish completeness or truth from a signature.

CLI: python -m deployment.d13_admission_review /absolute/review-packet --plan-sha256 INDEPENDENT_PIN --ledger /absolute/existing-private-review-ledger. Exact inventory plan.json, claims.json and one GATE.json for each of the nine names in deployment/r10_consolidated_review.py BLOCKERS. Plan and claims schemas defined in validate_plan and statement. Local exclusive challenge record prevents local replay only; trusted clock/filesystem, no global rollback prevention. Report always retains all nine external blockers, no admission, no authorization, zero spend/attempts/orders. Existing admission.require_open unchanged. Six focused tests create ephemeral real Ed25519 keys and fabricated metadata, verify all signatures, preserve a blocked claim, reject mutation, substitution, missing evidence, expiry, key reuse and replay. No actual independent review signature collected. Hosted tests pending.

## Engineering backlog and owner-dependent boundaries

| Gate | Engineering evidence | Outstanding actual requirement |
| --- | --- | --- |
| D1 | Advisory scope, immutable findings and payload observations | Independent advisory dispositions and actual verified remediation |
| D2 | Native byte attribution and pinned source signature | Authenticated binary build provenance |
| D3 | Rebuilt file coverage and two scanner query mechanisms | Independent scanner coverage and disagreement review |
| D4 | Witness protocol and pre-restore preparation qualified | Two physical hosts/operators, actual recovery, independent witness |
| D5 | Original 118 attempts/706 executions reconciled | Independent storage/holdout custody and missing historical record accounting |
| D6 | Twelve-reference protocol review packet | Approved candidate/estimand, actual unseen windows, exact implementation, budget and protocol |
| D7 | Kernel UID and loopback TLS, cert rotation, PostgreSQL integration | Approved production identity, vault, secret custody, egress, provider revocation |
| D8 | Fenced authenticated DB authority, persistent liability, uncertain result handling | Actual account/model/prices, authenticated invoices, multi-node durability and provider-side caps |
| D9 | Signed claims verification only | Independent admission and explicit release authorization |

Continue functional engineering without using this packet to unlock anything: Phase 14 orchestration, 15 research infrastructure, 16 simulated execution and risk, 17 admin and monitoring, 18 deployment and resilience (including actual database failure/recovery lab), 19 consolidated qualification. New phases proposed/approved for engineering by owner, not qualified. Defer local full acceptance to end. Do not merge or promote, select real provider or credentials, access protected dates, execute economic experiments or spend. No automatic activation path. Remaining technical gaps may be addressed in successor phases while external approvals remain open.
