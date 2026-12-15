# Phase 11E-R3.9: scratch filesystem experiment

The Alpine package removal experiment was rejected because ca-certificates and alpine-baselayout depend on BusyBox. APK retained the packages; the removal assertion correctly failed. See hosted run 49226183016, artifact 16722173766.

The new trial assembles a separate final filesystem from the already scanned Alpine candidate, retaining Python, libraries, OpenSSL, certificates and application files. It does not inherit the parent's filesystem layers. The full source APK database is retained as provenance, with a file-hash manifest. This is not a complete installed-package SBOM and no scan reduction can establish remediation without file-to-package ownership and vulnerability applicability reconciliation.

All parent blockers remain inherited. The experiment records assembly or smoke rejection as a negative result, even if the evidence workflow is green. Grype coverage, signed end-to-end service recovery, file-level package ownership, independently verified security clearance and reproducible builds remain outstanding for this derivative. No production configuration or research permission changes.
