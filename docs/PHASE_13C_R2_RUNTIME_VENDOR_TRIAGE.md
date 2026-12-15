# Phase 13C-R2 — dated runtime vendor triage

Reviewed 2026-12-15. R1 61e247e97cb8539c1eeb1e03b268e4679b735b01 passed all three push workflows (49533197077, 49533197082, 49533197078). This documentation supplement is not a new runtime, patch implementation, vulnerability disposition or independent attestation.

## Evidence bound to existing comparison

Use b2924325b3b5191ec394d5338d4b80331a241592 push comparison job 152333050428 and PR merge checkout 05536daf4e5f499dd4a9be0a8cf023b4f5803220 job 152333071896; exact image IDs in R1. Do not transfer dispositions across builds or to provider branch. Retained open register: 19 rows, 10 inherited blocking occurrences across four advisories, nine scratch observations, 81 unattributed native files out of 102. Coverage/provenance unverified. Zero independently verified fixes, not-affected decisions or waivers.

## Current source review

All links reviewed on 2026-12-15. Findings below describe source statements; not authenticated exact-binary proof.

| Advisory | Source review | Proposed evidence path | Status |
|---|---|---|---|
| CVE-2026-119586 | [SQLite official register](https://www.sqlite.org/cves.html) distinguishes CLI recovery functionality from core library; [NVD](https://nvd.nist.gov/vuln/detail/cve-2026-119586) identifies shell versions through 3.54.1. [Red Hat](https://access.redhat.com/security/cve/cve-2026-119586) likewise distinguishes administrative and normal programmatic use. | Independent reviewer verifies exact shipped library/CLI inventory, operational and recovery pathways and vendor scope. Existing evidence that sqlite3 is not on PATH is insufficient alone. | OPEN |
| CVE-2026-38753 | [July 24 upstream correspondence](https://lists.busybox.net/pipermail/busybox/2026-July/092392.html) reported submitted patch not yet merged as of that date; [Debian tracker](https://security-tracker.debian.org/tracker/CVE-2026-38753) now records fixed forky/sid 1:1.38.0-3, bookworm/trixie vulnerable. | Verify Alpine package source, applicable patch and authenticated build binding; no cross-distribution version comparison. | OPEN |
| CVE-2026-38754 | Same July correspondence reports upstream merge a448b6d5b21e5b21249391389b6f0551d9bea136. [Debian tracker](https://security-tracker.debian.org/tracker/CVE-2026-38754) records fixed forky/sid 1:1.38.0-3. | Verify actual Alpine build contains reviewed fix; independent per-package applicability and exact-image disposition. | OPEN |
| CVE-2026-38755 | July correspondence reported submitted patch not yet merged at that time. [Debian tracker](https://security-tracker.debian.org/tracker/CVE-2026-38755) now records fixed forky/sid 1:1.38.0-3. | Same exact package evidence requirement; do not infer current upstream merge state from July correspondence. | OPEN |

[SUSE advisory SUSE-SU-2026:24154-1](https://www.suse.com/support/update/announcement/2026/suse-su-202624154-1/) corroborates distribution-specific remediation and severity disagreements. Historical BusyBox upstream correspondence cites CNA CVSS 4.9, 5.1, 2.9 versus earlier higher assessments; preserve scanner classifications and existing thresholds, no automatic severity downgrade. Nine BusyBox package occurrences remain open (busybox, busybox-binsh, ssl_client for each advisory).

[Alpine edge x86_64 BusyBox package](https://pkgs.alpinelinux.org/package/edge/main/x86_64/busybox) lists 1.38.0-r9, built December 1, packaging commit 670c4c332e98ff2e88db95867c088c82161d1cf5. Same version as tested, not proof of patch inclusion. [Alpine edge x86_64 SQLite package](https://pkgs.alpinelinux.org/package/edge/main/x86_64/sqlite) lists 3.55.0-r0, built December 10, packaging commit 2a17a7ad24d892cd4af0fd9f061d4b558cd49a45. This is a candidate for later reviewed qualification, not an approved fix. Direct Alpine advisory pages for CVE-2026-38753 and CVE-2026-119586 were inaccessible during review; no negative inference. Exact Alpine patch contents and authenticated binary provenance were not acquired. Do not mix edge packages into a stable runtime or pull unpinned versions.

## Engineering decision and next actions

1. Preserve b292432 and R9 handoff. No unverified dependency upgrades, source patches, new runtime selection or exclusions in this review. Require exact package source/build evidence and independent dispositions for all ten blocking occurrences; use the existing open register, not a replacement list.
2. Review the CLI-only SQLite scope against exact retained image contents and operational recovery procedures. If a successor is justified, qualify a pinned, supported consistent image with independently reviewed vendor evidence; a newer version alone is not closure.
3. BusyBox: obtain authoritative distribution-specific fix/build evidence; if unavailable retain blockers. Existing scratch omission findings are supplementary, not a waiver.
4. Nine Python observations, 81 unattributed native files, scanner coverage, independent tool/recovery provenance and combined provider/security runtime qualification remain open. This four-advisory review does not adjudicate those items or implement native attribution.
5. R3 provider selection preparation may proceed in parallel using non-secret/non-market requirements, with zero external calls. Independent security disposition remains a hard prerequisite for admission. R4 credential/budget preparation remains offline.

No newly verified fixes or not-affected decisions. No waivers. Security BLOCKED; 11E OPEN; 11F BLOCKED. No real calls, spend, data release, new economic evaluations or orders. Existing admission guards unchanged. Review does not claim newly qualified runtime. No local suite rerun requested for documentation.
