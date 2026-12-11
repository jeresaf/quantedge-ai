# Phase 10F.7D — runtime supply-chain inventory

All fifteen existing workflow files pin their shared GitHub Actions references to full upstream commit identifiers resolved from the previous major tags:

- actions/checkout v4: 11d5960a326750d5838078e36cf38b85af677262
- actions/setup-python v5: a26af69be951a213d495a4c3e4e4022e16d87065
- actions/upload-artifact v4: ea165f8d65b6e75b540449e92b4886f43607fa02

Upstream GitHub commit metadata reported verified signatures at resolution. The pin regression test checks the simple uses syntax employed by the repository; it is not a general YAML policy engine or proof of action safety.

The dedicated Runtime supply-chain inventory workflow resolves the candidate Python base tag to an immutable registry digest for that build, builds the runtime using that digest, records the actual image ID, enumerates installed Debian and Python packages inside the built image, records Python and OpenSSL versions, and retains an SPDX 2.3-format package inventory and SHA-256-bound build evidence as a CI artifact. The Dockerfile default remains mutable for normal development. Registry resolution is not an independently approved permanent digest lock. The apt repository and runner dependencies remain mutable. This evidence is not signed provenance, a complete transitive dependency graph, a license audit, vulnerability clearance, or proof of reproducible builds. The package inventory does not cover separate network acquisition and host-side encryption tooling.

No release or promotion is authorized. Required follow-up: review and commit approved platform-specific base digest and package locks, qualify the age and optional Python dependency environments, verify inventory against an independent SBOM tool, obtain vulnerability findings and remediation decisions, and bind the tested image to release evidence. No workstation tests were run.
