# Phase 10F.8B — runtime remediation candidate

The PR #16 triage run 48754827616 reported 73 blocking occurrences, eight with scanner-reported fixed versions and 65 without. Main run 48755468651 completed both inventory and attestation verification. The separate integrated recovery run 48755468593 retained artifact 16507245083. Neither result authorizes release.

This candidate locks libc-bin and libc6 to 2.41-12+deb13u6 and libzstd1 to 1.5.7+dfsg-1+deb13u1, matching the scanner-reported Debian fixes. It removes pip, setuptools and wheel from the restricted standard-library service's installed runtime environment. The inventory uses importlib.metadata rather than pip. The restricted container regression workflow verifies the exact patched versions and absence of those importable packaging tools, then runs the existing signed execution, restart and encrypted recovery tests.

Package availability, compatibility, reduction in reported findings and actual removal of vulnerable vendored libraries must be witnessed by CI and rescanning. Removing packaging tools does not erase bytes from underlying image layers, establish that every Python finding is removed, or resolve findings in other system packages. The base image and OpenSSL locks are unchanged. No severity suppression, waiver or scanner exclusion is introduced. The security decision remains fail-closed for all high, critical and unknown findings. No release approval is granted even if a scan reports none.

Remaining gates: verified candidate build and scan, triage of remaining findings, optional Python and host age dependency audit, independent custody, workload and interruption qualification, and local testing. No live execution or production admission is authorized.
