# Phase 13C-R8 — native provenance queue

R7 f1dcc521263c588570bf8bd15ba5247f27435ce4 has ten returned exact push workflows passed, including comparative run 49551842672. That does not execute the frozen R5 artifact review. R8 extends offline evidence review, leaving original R5 images and all source branches unchanged.

Recompute the component inventory from source APK records, declared file manifest and retained ELF inventory. Recompute static ELF dependency candidates and bounded loader checks from retained reports. Bind exact original R5 summary and review hashes, nested selected evidence, image identities, component file fingerprints, and scanner report multisets. Join each native path with its source-package hints, dependency identities, aliases, direct loader observation and exact SBOM cataloger location hints. The output is a per-file work queue, not independently verified build provenance; no new artifact or binary executed. File hashes establish agreement with retained data, not origin authentication. No inference that /usr/local means authenticated CPython. No inference that package ownership, loader success or SBOM location proves build identity. The 81 unattributed files remain unresolved until signed source/build attestations or an independently verified reproducible build can bind each exact binary. The 21 source-path matches also require authenticated package build and binary binding.

Expected frozen inventory: 102 native paths, 21 source-package path matches, 81 unattributed, 77 extension and two executable direct probes, nine scratch Grype observations, zero verified build provenance. Per-class and SBOM hint counts are measured from actual artifact at execution, not assumed. Security gate BLOCKED.

After consolidated implementation, use the original R5 evidence directory from R7 (not a newer CI artifact):
```bash
python -m deployment.r8_native_provenance_review "$out" > "$out/r8-native-provenance.json"
python -m unittest discover -s tests -p test_r8_native_provenance_review.py -v
```
Expected status NATIVE_IDENTITIES_RECONCILED_PROVENANCE_UNVERIFIED. Full retained artifact has not been processed in this engineering session; local acceptance deferred. Do not alter pins or manufacture attestations if evidence differs.

Independent closure: collect authenticated CPython source release and exact official image build recipe, compiler/linker inputs, dependency provenance and digest-bound attestation; obtain signed Alpine package/build evidence and exact package-to-binary binding for retained native files; verify across all components and scanner coverage; qualify any successor independently. Keep holdout, credentials, actual model calls, actual expenditure, economic evaluation, orders and release prohibited.
