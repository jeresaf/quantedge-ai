# Phase 10F.4C — signed container execution candidate

Extends the existing hosted restricted-service smoke with a disposable, dual-signed synthetic job. Test keys are generated in a host temporary directory and removed before container launch; only the public policy and signed envelope are retained. The fixture requires a fresh empty state directory and absent policy file. It is qualification tooling, not production grant issuance.

The hosted workflow builds the restricted service, submits the fixed synthetic mandate, runs it in a non-root network-disabled container, verifies all seven operation receipts and four retained evidence files using the existing reconciliation and custody routines on the host, restarts the container against the same state, and requires an idle cycle and identical canonical evidence digest and budget totals. No real market data, holdout access, strategy promotion or real orders.

This tests orderly restart, not forced host failure, independent child isolation, malicious container behavior, storage quotas or production deployment. Test fixture uses ephemeral local keys, not independent approval. Base image pinning and SBOM remain pending. Hosted qualification is required; no local execution or workstation deployment performed.
