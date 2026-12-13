# Phase 11A — first adjacent historical log review

PR #40 merged at 6bcff48a6b5f1942be1102302d947578daf0cb15 after 20 reported pre-merge runs passed. Actual source capture run 49172176785, job 151265282319, artifact 16699449487 (13813 bytes, SHA-256 61a1e2bd88d3b09bd732ed63aad4853ae1e4f797da6664a87300494383018743, expires 2027-01-12) reported 32 attempts, 32 retained path/head revisions, 11 distinct blobs, zero unresolved source requests, no missing workflows, report digest e537be94416bd51a10745eacc908257c3d01093b1e621a7b4cffb084a1e217f4. This records the actual job summary, not an independent download or re-verification of the capture artifact.

Using GitHub repository run metadata filtered to 2026-12-02, historical workflow source at each recorded head, and actual job logs, the following ten push attempts (all attempt 1) were reviewed. Classifications describe observed commands and their apparent purpose, not a proof of complete executed code or absence of unlogged evaluations. No reruns or market acquisitions were triggered.

| Run | Job | Head revision | Workflow | Conclusion | Observed activity |
|---|---|---|---|---|---|
| 46948451508 | 143703015296 | 8d89c9252fac4c617d9153a33f38a64f588046fe | custody-export | success | Existing archive export and offline verification |
| 46948276265 | 143702413049 | 358b90228616a8bc83ca19a00eca356e86c933c8 | custody-export | success | Existing archive export |
| 46939846642 | 143671120406 | cb63e73bf019182b470b294f4f56948d9f905e85 | research-evidence | success | Retained 118-attempt evidence review |
| 46938762783 | 143667288052 | 2066ff9da6b0491937f20f3849543504d2204765 | research-evidence | success | Retained 118-attempt evidence review |
| 46936262676 | 143658650303 | af52ea664b933ff6681d9d0cd98681bcb9783db0 | research-evidence | success | Retained 118-attempt evidence review |
| 46939498096 | 143669897442 | e729a68684cf6c03a0cfc5f819fb6696811a0e00 | source-expansion | success | Source inventory and derivatives feature plumbing |
| 46938762529 | 143667286151 | 2066ff9da6b0491937f20f3849543504d2204765 | source-expansion | success | Source inventory and derivatives feature plumbing |
| 46935016448 | 143654169165 | 6da5941f8bb90c1e901762edc0dc69db0235c9d7 | source-expansion | success | Source inventory and derivatives feature plumbing |
| 46934972514 | 143654013309 | 0eeb516962b0da8d397bd6ef846bfccfb09a6cad | source-expansion | failure | Invalid signed funding rate |
| 46934921467 | 143653830846 | ee12fc26afcc47eaf45503ad4e4327944ecaf436 | source-expansion | failure | Invalid signed funding rate |

Custody export logs invoke quantedge.custody_export and the later revision also invokes custody_verify; the export output repeats existing historical counts, not fresh evaluations. Evidence review logs invoke quantedge.artifact_review and report the same retained 118 attempts and report digest 393508b88c5d0fe9791573a65e79f199911840876dbd2b2f680609e4104cc793. Do not add these counts again. Source expansion logs invoke quantedge.source_expansion. Its exact five head-revision source files were inspected: three successful run heads use blob dae1c766dc3bea0e5c95e6a19afca42a84724707; two failed heads use blob b06497c6124e7aa9d543035de6b6abb64bd90136. These entrypoints inventory monthly spot data during 2021–2024 and test a December 2024 funding/spot feature join, not a strategy performance evaluation. Failed logs explicitly report invalid signed funding rate. Successful job status does not establish full data continuity or absence of historical selection exposure. Dependent script provenance and complete logs are not independently authenticated.

Ten of the 32 recorded adjacent attempts now have observed activity classifications (8 success, 2 failure): two custody, three evidence reviews, five source expansion. Remaining 22 attempts not classified in this batch. No additional economic evaluation count established; the retained 706 logged executions, 246 economic executions and 118 original verified attempts remain unchanged lower bounds within their defined scopes. Effective independent trial count unknown. Historical completeness INCOMPLETE, research admission BLOCKED, holdout release false. No claim of external custody or security clearance. Documentation only.

## Second batch — all known adjacent attempts reviewed

PR #41 merged at 71d4d47d540060f28f36a3a5a1a0dae83917e794; seven reported pre-merge runs and three reported main push runs passed. Repository Actions run listings for December 2–13, 2026 (including pagination on busy days) identified 22 additional distinct adjacent push runs, all attempt 1. Their exact recorded-head YAML definitions and corresponding job logs were inspected using read-only GitHub queries. This equals the remaining count from the earlier capture; the capture artifact inventory was not independently downloaded and compared row-for-row.

| Run | Job | Head revision | Workflow | Conclusion | Observed activity |
|---|---|---|---|---|---|
| 47134432166 | 144352536638 | 4903af1c8b4573853318f599ccbaa1b2896b513d | positioning | success | Positioning source/feature smoke |
| 47134184927 | 144351684950 | eb543c6459b7af813f6f8f887eb5f976bb7c12ef | positioning | failure | Backward labels rejected for both symbols |
| 47134007396 | 144351045641 | 1b0e0e2c1126016c40c68f9c58098ab40dbcb9f5 | positioning | failure | Invalid metrics timestamp |
| 47469085445 | 145513005744 | 25c6d922f1c49ac2cbb4b4eb29f42ee761cbc653 | synthetic-pipeline | success | Fabricated predictive qualification |
| 47615511869 | 145974627816 | ee44fcd3b72544608f7e23941e6854c053890bba | synthetic-pipeline | success | Fabricated predictive qualification |
| 48003304271 | 147263384981 | 1e0e0fd3917b3feb7dc7fdf9ae926ad9b35a163f | positioning | success | Positioning source/feature smoke |
| 48003304405 | 147263383473 | 1e0e0fd3917b3feb7dc7fdf9ae926ad9b35a163f | synthetic-pipeline | success | Fabricated predictive qualification |
| 48003304533 | 147263383451 | 1e0e0fd3917b3feb7dc7fdf9ae926ad9b35a163f | source-expansion | success | Source inventory and feature join |
| 48003304298 | 147263383267 | 1e0e0fd3917b3feb7dc7fdf9ae926ad9b35a163f | research-evidence | success | Retained 118-attempt review |
| 48003304374 | 147263383982 | 1e0e0fd3917b3feb7dc7fdf9ae926ad9b35a163f | custody-export | success | Existing archive export and verification |
| 48753149323 | 149873725383 | c37ba00c7fd372968e6cda20219b5a67ba02380e | positioning | success | Positioning source/feature smoke |
| 48753149246 | 149873725239 | c37ba00c7fd372968e6cda20219b5a67ba02380e | synthetic-pipeline | success | Fabricated predictive qualification |
| 48753149204 | 149873725634 | c37ba00c7fd372968e6cda20219b5a67ba02380e | source-expansion | success | Source inventory and feature join |
| 48753149230 | 149873725007 | c37ba00c7fd372968e6cda20219b5a67ba02380e | research-evidence | success | Retained 118-attempt review |
| 48753149495 | 149873725108 | c37ba00c7fd372968e6cda20219b5a67ba02380e | custody-export | success | Existing archive export and verification |
| 48752096224 | 149870140364 | 7df4264e81bd9a50f688b882e2715a033b38ec71 | positioning | success | Positioning source/feature smoke |
| 48752096310 | 149870140944 | 7df4264e81bd9a50f688b882e2715a033b38ec71 | synthetic-pipeline | success | Fabricated predictive qualification |
| 48752096353 | 149870141239 | 7df4264e81bd9a50f688b882e2715a033b38ec71 | source-expansion | success | Source inventory and feature join |
| 48752096230 | 149870140829 | 7df4264e81bd9a50f688b882e2715a033b38ec71 | research-evidence | success | Retained 118-attempt review |
| 48752096303 | 149870140860 | 7df4264e81bd9a50f688b882e2715a033b38ec71 | custody-export | success | Existing archive export and verification |
| 48751257672 | 149867299253 | 23987c2a585b6e1576329de42ccc62e89310634c | source-expansion | success | Source inventory and feature join |
| 48750947289 | 149866254920 | 63393d9655d86fc7df9264516f73b3f532b0da89 | source-expansion | success | Source inventory and feature join |

Positioning logs invoke positioning_smoke and successful runs emit matching BTCUSDT and ETHUSDT December 2024 feature fingerprints with assumed label-plus-one-hour availability, not observed receipt timestamps. Two failed runs rejected metrics timestamps or backward labels. Synthetic workflow definitions and logs invoke the fabricated-data predictive qualification entrypoint; do not treat synthetic observations or repeated qualification as economic trials. Source expansion logs report 29976 candles per asset, repeated monthly rejections, and funding-feature joins. Success does not establish strict source continuity or causal availability. Repeated artifact review logs report the same 118 retained attempts and report fingerprint; custody export repeats existing bundle and index commitments. All classifications are observed activity/purpose classifications, not a complete transitive dependency audit or independently authenticated execution proof.

Combined observed activity across both batches:

| Workflow | Success | Failure | Total |
|---|---:|---:|---:|
| custody-export | 5 | 0 | 5 |
| research-evidence | 6 | 0 | 6 |
| source-expansion | 8 | 2 | 10 |
| positioning | 4 | 2 | 6 |
| synthetic-pipeline | 5 | 0 | 5 |
| Total | 28 | 4 | 32 |

Observed adjacent source/log review complete for these 32 run identities. No additional economic evaluation count established. Retained historical totals remain 706 explicitly logged executions, 246 economic executions, 118 original verified attempts. Effective independent trial count unknown. Historical completeness INCOMPLETE: deleted/unlisted runs, unobserved commands, historical selection exposure, unresolved counts in failed and predictive runs and independent reconciliation remain open. No new experiments or data acquisition. No holdout access.

## Current security witness

Exact main runtime run 49175929172, inventory job 151277345314, Debian review 151277509925, attestation 151277509949 all succeeded. Source 71d4d47d540060f28f36a3a5a1a0dae83917e794, image sha256:3b073e2d2e9e0b4aaba08e39097fe8d23d74ffb7693fc7f202e04657a1abcec6, scan 7a8169c60376219a560de4e5080751ddc97620c422457a0e147b295dd9885858. Counts 192 total (0 critical, 47 high, 59 medium, 70 low, 16 unknown), 63 blockers, 24 distinct source advisories, 63 tracker statuses require review, zero reported fixes, zero waivers. Runtime artifact 16702091058; tracker artifact 16701846934; both expire 2027-01-12. Runtime attestation success does not resolve security findings. This documentation update does not change the runtime or authorize release.

Remaining acceptance: independent budget and historical reconciliation, separately controlled custody storage, independently approved candidate/protocol and sealed holdout, security disposition, separate physical-host recovery, independent admission authority. No additional software-only evidence can substitute for these. 
