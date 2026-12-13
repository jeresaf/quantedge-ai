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
