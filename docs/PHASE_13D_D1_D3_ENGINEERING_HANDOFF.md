# Phase 13D D1–D3 engineering handoff (2026-12-15)

Cross-engine exact commit e4dbdab245390447f60d17417e2aec634a2a6430: 11 successful returned push workflows, comparative 49588762738 still running at inspection. Cross-engine run 49588763142 job 152699926445 passed four focused tests. Downloaded artifact 16904736262 ZIP SHA256 b6fd5583452bb6c4c343e66928d852a881d294d917431acef03067150af91cd3 independently matched; all 13 manifest members verified; SHA256SUMS SHA256 aefa48d36ff32105eb9608d987a014b30ce1649298a574fed58f6534e2f9ebb9.

| Evidence | Run | Artifact | Engineering observation |
| --- | --- | --- | --- |
| Frozen R5 | 49542141615 | 16880643987 | Original 19 review rows, 10 inherited blockers |
| Exact APK payload | 49573096867 | 16895629259 | 16/18 archives, 19/21 native payload matches; all 102 native files have observed origin bytes |
| Signed Python source and scope | 49576371798 | 16896439711 | Source signature valid under recipe pin; BusyBox/ssl_client payload bytes absent from frozen scratch inventory |
| Offline reconstruction | 49579977079 | 16899018813 | 2319/2319 declared identities; 102/102 native digests; different image ID |
| Grype queries | 49586603973 | 16900964911 | 9/10/10 matches raw/payload/all; recovered SQLite advisory, no lost raw finding |
| Trivy queries | 49588763142 | 16904736262 | 0/13/15 APK identities recognized; 0 findings each; all 19 review rows and 10 inherited blockers retained |

Artifact links use https://github.com/jeresaf/quantedge-ai/actions/runs/{run}/artifacts/{artifact}. Prior artifact pins are recorded in the preceding Phase 13D documents and code.

D1–D3 engineering evidence collection is ready for independent review, not security closure. No actual patch selected, no verified fix or not-affected disposition, no waiver, independent scanner coverage and authenticated binary build provenance unverified. Source signer trust not independently established. libapk and libffi historical archives unavailable; lower-confidence queries explicitly distinguished. Trivy APK recognition is not proof of advisory matching, and its APK-only queries cannot be compared as full Python coverage. Independent security reviewer must reconcile the SQLite CPE-vs-distribution mismatch, BusyBox affected-code scope including modified/static code, and all Python observations; document signed dispositions on exact image and evidence pins. Do not promote any image while these gates remain open.

Proceed in parallel to D4 disposable two-physical-host recovery preparation. No real research custody, external model calls, credentials, economic evaluation, spending or trading authorized.
