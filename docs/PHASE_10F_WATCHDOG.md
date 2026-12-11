# Phase 10F.3 — parent-side worker watchdog

The parent polls child completion with a two-second interval and checks claim-bound activity through read-only diagnostics. A twenty-second startup grace applies only before worker startup; stale activity at thirty seconds, missing claim, unknown activity, clock regression, terminal state or lease expiration rejects the running child. The existing monotonic wall-time budget is retained. Rejection, timeout or Python interruption triggers process-group SIGKILL and reaping. No retries, refunds, lease extensions or production authorization. Successful process exit still requires the existing independent evidence verification and terminal claim checks.

Tests exercise status classification, missing/expired claims, actual subprocess termination, wall timeout and successful input delivery. Existing signed worker tests exercise integration. Hosted qualification required; no local tests run.

The watchdog is independent of the child's heartbeat thread but depends on a trusted parent, local SQLite and clock. Polling and database contention may delay observation; it does not prove computation progress or bound an uninterruptible kernel wait. Parent death, escaped descendants and hostile filesystem access are not solved. OS/container isolation and service deployment remain pending.
