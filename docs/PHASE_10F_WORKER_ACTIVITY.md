# Phase 10F.2B — claim-bound worker activity

Worker startup and guarded budget-operation admission update the latest activity timestamp in the shared queue database, transactionally with the associated event. Explicit heartbeat calls require the active claim token and a started worker. Reject expired/terminal claims and backward timestamps. Heartbeats never renew a lease, authorize an operation, refund a budget or retry a job. Existing databases gain the activity table without fabricated historical timestamps.

Read-only diagnostics classify awaiting start, recent/stale activity, unknown legacy activity, clock regression, expired leases and terminal jobs. Default stale threshold 30 seconds is diagnostic only. No background periodic heartbeat is installed; long operations may appear stale. Possession of a local claim token is not independently authenticated process identity. Trusted clock, local database and filesystem remain assumptions. No credentials are returned in health reports. No production admission, external data acquisition or real orders.

Tests cover lifecycle, invalid tokens, expired and terminal claims, clock regression, transaction rollback, budget preservation and threshold bounds. Hosted qualification required; local tests deferred.
