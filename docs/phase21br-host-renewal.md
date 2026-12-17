# Phase 21B.2–3R and 21B.4 — disposable host harness and offline renewal

Baseline: 52060e05636ae18b7fd952a3fea43e3712803b36.

## CI correction

The exact baseline's Phase 19 full software acceptance rehearsal
(https://github.com/jeresaf/quantedge-ai/actions/runs/49977426317,
job 154050160853) reported 826 tests, OK (skipped=1), and zero SQLite
resource warnings. Its next assertion correctly rejected the skip. The only
skipped test was the opt-in Phase 21B live kernel fixture. The strict
zero-skip acceptance assertion is unchanged: the live test is now in
deployment/test_phase21b_live.py, explicitly run independently from tests/
discovery. The static and offline OpenSSL tests remain discovered in tests/.

## Privileged disposable host qualification

This is a prepared harness, NOT a recorded pass on an actual systemd/nftables
VM. The current workspace is non-root, not systemd PID 1, and has no nft.
No host firewall or service activation took place here.

Use only a fresh, isolated, disposable Linux VM (not a production/shared
host), with systemd PID 1, root, nftables, util-linux setpriv, Python 3.12+,
libseccomp and git. The numeric UIDs/GIDs must be unused. The operator must
explicitly attest the host is disposable. Use a clean checkout of the exact
candidate at the repository root; output must be a new absolute path outside
the checkout. No host-wide firewall change, persistent users or permanent
units are implemented.

    python -m deployment.phase21b_host_fixture preflight
    sudo python -m deployment.phase21b_host_fixture preflight

If and only if preflight says ready=true, on the disposable VM:

    COMMIT=$(git rev-parse HEAD)
    sudo python -m deployment.phase21b_host_fixture qualify \
      --commit "$COMMIT" --attest DISPOSABLE_VM_ONLY \
      --output /tmp/qe21br-host-qualification.json

The inner firewall process must create a fresh, loopback-only network
namespace before any nft invocation and require an empty nft table inventory.
Nine non-root numeric-UID listeners are preverified before applying the
isolated table. Seven authorized role-to-port connections must exchange
actual markers; 65 forbidden directed pairs must time out at connect, not
merely receive a connection refusal. Per-grant and deny packet counters must
corroborate traffic. Every fixture listener must remain alive throughout.
The table disappears with the private network namespace. All processes are
terminated in finally. Separately, nine random-name transient systemd
network-disabled probe units run as distinct numeric UIDs, using the earlier
hardening configuration. The actual application and live mTLS broker are
NOT installed by the harness. Systemd and nft tests are distinct scopes.
No automatic fallback to the host network.

## Automated offline renewal / revocation

The executed fixture uses real EC keys, OpenSSL CA issuance, certificate
key-pair checks, signed CRL creation, OpenSSL chain/CRL verification at an
injected monotonically advancing fixture clock, an atomic locked-state
journal, and synthetic opaque local leases tied to the active role and pin.
Initial lifetimes are 2/3/4 hours for the three fixture roles; the renewal
window is 30 minutes and CRL lifetime/refresh window 30/15 minutes. These
are fixture parameters, not owner-approved production policy.

A tick refreshes CRLs and rotates only due roles. At each mutating tick, a
durable LOCKED marker is written first. The replacement is signed, prior
certificate revoked, new signed CRL verified, unaffected roles validated,
and the fresh certificate/lease state activated atomically. Failure after
lock, issuance, revocation or before commit leaves all admission denied
even after process restart. A locked fixture cannot autonomously reactivate
an old credential. The lease check is purely synthetic; it does not prove
OpenBao bearer revocation, provider revocation, proof of private-key
possession, or production identity. CA keys and synthetic lease values exist
only inside private temporary directories, not in the report. There is no
deployed timer/daemon, production CA custody, independent CRL distribution,
or distinct-UID live application reload.

Reproduce (no network or provider credentials):

    COMMIT=$(git rev-parse HEAD)
    python -m unittest discover -s tests -p 'test_phase21b*.py' -v
    python -m unittest deployment.test_phase21b_live -v
    python -m deployment.phase21b_renewal --commit "$COMMIT" --output /tmp/qe21br-renewal.json

The offline renewal qualification has 37 checks, including actual expired
leaf, stale CRL and revoked leaf OpenSSL errors, pin/lease mismatch and four
durable interruption points. Explicit live seccomp tests remain separate
from zero-skip foundation acceptance.

## Remaining gates

Actual disposable VM qualification is still required. Integrate actual
mTLS broker/OpenBao with runtime service/UID and firewall boundaries.
Qualify independently held CA keys, fresh CRL publication and fail-closed
live reload; explicitly revoke old OpenBao bearer credentials and qualify
provider-side revocation before any provider connection. Next implement
independent durable audit storage and monitoring, then rollback and fault
injection. D7/D8/D9 remain BLOCKED; no release, production, research,
holdout, spend, real trades or economic evaluation authority.
