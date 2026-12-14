# Phase 11E-R7 — independent review preparation

## Qualified evidence baseline
Commit bc74cbdf693b8578a073b41d5038e32b2dd1a395: 19 visible hosted workflows passed. Push comparative run 49292597119, job 151663637275, artifact 16755140423. Python-series run 49292597026, job 151663625938, artifact 16753804784; PR run 49292607660, artifact 16754106161 (merge checkout bce8355f2be328bb98aec426ec0f763b6202126f). Ten operational checks passed. 379 portable regressions passed, seven skipped. The scratch candidate has 2,285 verified paths, 102 ELF files, 77 native extension import probes and two executable loader probes. Eighty-one native files lack APK attribution. All ten inherited blocking occurrences remain open; nine scratch Grype matches. Python 3.14 is pinned as an ordinary Alpine experiment only, 18 versus 19 findings, no newly reported identities. Twenty-eight OS packages identical, libffi and .python-rundeps changed, zstd-libs added. No production selection change.

## Evidence correction
The custody wrapper previously overwrote the recovered signed payload digest (evidence_sha256) with the artifact hash map. The raw loss-recovery.json preserves the original digest in previous artifacts. This revision keeps evidence_sha256 as the payload digest and uses artifact_sha256 for the file map. Consolidation checks the raw digest, file hashes, and exact stdlib review inputs and scanner counts. This does not change the recovery algorithm.

## Independent review checklist
| Gate | Evidence to obtain | Owner / status |
| --- | --- | --- |
| Security scanner coverage | Reconcile scanner database provenance, Alpine support warning, exact image and raw scan identities | Independent reviewer / open |
| SQLite and BusyBox | Exact affected-function absence or vendor fix evidence for four inherited identifiers and ten occurrences | Independent reviewer / open |
| Python | Nine scratch findings, source references and indirect execution analysis; independently verify any fix | Independent reviewer / open |
| Native provenance | Trace 81 unattributed files and assess upstream build authenticity; previous write blocked | Engineering + independent reviewer / open |
| Physical host recovery | Execute docs/PHASE_11E_R5_INDEPENDENT_HOST_RECOVERY.md with two separate trusted physical hosts and independent identity custody | Operator and witness / open |
| Historical custody | Preserve original evidence before expiry; verify receipt and archived artifacts independently | Owner / open |
| Local acceptance | Run deployment/local_acceptance.sh on a clean reviewed checkout and retain evidence outside repo | Operator / open |
| Research admission | Separate approved protocol, budget, holdout and custody evidence; independent admission authority | Authorized reviewer / blocked |

Do not treat successful workflow status or artifact hashes as independent authentication. Record the exact reviewed revision, image IDs, evidence hashes, scope, reviewer identity and disposition through an independently approved process. No private keys or plaintext historical ledgers in GitHub or chat. No gate is closed by this document. No production, research or release authorization; no real orders. No scratch Python 3.14 experiment is required for the present security review. Preserve the qualified 3.13 candidate while independent review is outstanding.
