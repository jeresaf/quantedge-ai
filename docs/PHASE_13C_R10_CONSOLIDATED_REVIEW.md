# Phase 13C-R10 — consolidated engineering acceptance

R9 c98b0e89e9eb9066d81793e8448cf63f1f512fc6 returned ten successful push workflows including 49559209466 (custody) and 49559209322 (comparative). R10 preserves the frozen R5 revision e76ac58e8391e3d763b7edbf0f80a61a88f88363 and its exact image identities. It does not repeat previously passed R5 local qualification or use a newer comparative artifact. It does not operate a trading system.

Run in clean R10 checkout using original R5 local evidence and a fresh extraction of comparative artifact from run 49542141615:
```bash
umask 077
export QE_R10_HOSTED="$(mktemp -d "$HOME/qe-r10-hosted-XXXXXX")"
gh run download 49542141615 --repo jeresaf/quantedge-ai --name comparative-runtime-evidence --dir "$QE_R10_HOSTED"
export QE_R10_EVIDENCE="$HOME/qe-r10-acceptance-$(date -u +%Y%m%dT%H%M%SZ)"
python -m deployment.r10_consolidated_review --hosted "$QE_R10_HOSTED" --local "$QE_COMBINED_EVIDENCE" --output "$QE_R10_EVIDENCE"
(cd "$QE_R10_EVIDENCE" && sha256sum --check SHA256SUMS)
```
The local input must be the submitted original R5 evidence directory, including monetary/policy.json, monetary/qualification.json, monetary/repeated.json and monetary/SHA256SUMS. Do not recreate or change historical manifests. The command requires OpenSSL Ed25519 support and Python 3.12+. It executes 22 focused R7–R10 test methods with zero skips and reconciles R7/R8 against pinned R5 data. It checks retained provider/monetary reports against exact hosted canonical report, pinned local manifests, recursive listed manifest members and original scope. It does not independently authenticate original archive bytes or local operator identity, or establish completeness beyond selected and manifest-listed files. It never performs external inference or economic evaluations. The R9 tests are local fabricated witness tests, not actual two-host verification.

Expected PASS_OFFLINE_REVIEW_ADMISSION_BLOCKED, 22 focused tests, 219 provider cases, 13 monetary cases, 60 prospective cases, four distinct advisory IDs (ten blocking occurrences), 102 native files (81 unattributed). Nine independent closure items remain open. The review revision is separate from the original qualified fixture revision. Any failure is a blocker to this engineering acceptance, not permission to rewrite historical pins. New output directory required on every retry; preserve failed output for diagnosis. Do not delete or modify input evidence.

No real provider, live model, price, credentials, research attempts, holdout release, economic evaluation, or trading authorized. Independently authenticated source/build provenance, security dispositions, physical recovery and key custody, historical reconciliation, protocol approval and provider admission remain required. No main merge. Tests and exact-artifact acceptance pending at commit time.
