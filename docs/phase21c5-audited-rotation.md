# Phase 21C.5 — live TLS rotation bound to isolated audit custody

Baseline: 6045099094c329742259a7b87072cee55ef97ee5. The C4R distinct-UID
qualification passed; all 14 workflow runs returned for that commit succeeded.

## Protocol

C3's durable credential gate is composed with C4's independent sink and
witness services. Rotation is an explicit opt-in audit profile; the older
configuration-event profile still rejects rotation records. Rotation events
have only sequence, phase, generation, binding hash, clock and event ID.
The witness verifies signed chains and the full linked history before every
advance. The three records for the first rotation are:

- GENESIS: generation 1, SHA-256 of the exact initial binding.
- INTENT: generation 2, hash of the still-current retired binding.
- ACTIVATE: generation 2, hash of the exact replacement binding.

Admission holds the credential shared lock and audit shared lock through the
TLS handler, checks the external trust pin and current signed checkpoint,
requires the exact active generation and binding, and checks expiry again
after RPC. Audit outage, timeout, pending mutation, corruption, wrong trust,
nonmatching signed history or locked credential state deny admission.
No audit marker implies native backend or CA mutation.

Activation holds exclusive credential then audit lock, signs and commits the
replacement binding before installing, verifies installed CRL/leaf, checks
the audit again, then atomically publishes ACTIVE. The producer's exact
pending event and checkpoint are reconciled after interruption; a different
pending event, history or binding is denied. Installation is idempotent for
the exact replacement. A previously committed audit record does not alone
authorize access: the credential gate must be ACTIVE. A process can fail
between any audit health check and a later operation; continued availability
is not guaranteed, so each subsequent admission checks the audit again.
No request-by-request signed audit event is added by this gate.

## Qualification

The live TLS fixture uses real CA-issued client certs, TLS 1.3 mTLS, a real
signed CRL, two audit sinks and a separately keyed witness. In hosted mode
the producer/listener, audit sinks, witness and reader use distinct Linux
UIDs inside fresh network/PID namespaces. The trusted supervisor has access
to disposable private materials. The actual credential backend token hashes
are synthetic; C3 native OpenBao behavior remains a separate regression,
not an integrated native-token result. Local mode uses loopback TCP and
one UID, so it does not test peer UID authorization.

The suite includes four abrupt producer exits: after durable lock, after
first intent sink write, after witness activation commit, and after actual
CRL install but before ACTIVE. It also exercises audit outage and timeout,
listener restart, rollback of the credential journal, wrong trust pin,
exact recovery, real retired leaf rejection, and replay rejection for an
older independently signed public archive.

From exact candidate source (Linux user namespace supported):

    out=$(mktemp -d)
    umask 077
    commit=$(git rev-parse HEAD)
    unshare --user --map-root-user -- python -B -m deployment.phase21c5_qualification . qualify \
      --commit "$commit" --output "$out/report.json" --archive "$out/public-audit.zip"
    python -B -m deployment.phase21c5_qualification . verify --commit "$commit" \
      --report "$out/report.json" --report-pin "$(sha256sum "$out/report.json" | cut -d' ' -f1)" \
      --archive "$out/public-audit.zip" --output "$out/verification.json"

Hosted workflow runs with --distinct for both commands. The verifier requires
exact candidate, source hashes, case inventory and externally pinned report,
and verifies the actual transferred public signed rotation history.

## Independent recipient preparation

Send ONLY the public audit ZIP to the separately controlled host via an
approved authenticated transfer. Communicate archive SHA-256, trust SHA-256
and latest checkpoint SHA-256 over an independent authenticated custody
channel; the pins in the archive itself are not authority.

    python -B -m deployment.phase21c4_transfer receive /path/public-audit.zip /private/new-target \
      --rotation --archive-pin "$ARCHIVE_PIN" --trust-pin "$TRUST_PIN" --checkpoint-pin "$CHECKPOINT_PIN"

The target must not already exist and its parent must be private mode 0700
and owned by the recipient. Retain the recipient's receipt independently.
The local/hosted qualifications transfer only to a separate directory and,
in hosted mode, separate UID on the same execution host. No genuine
cross-host transmission or independent administrator attestation occurred.

## Remaining boundaries

Actual C1/C2 VM execution, a native OpenBao cutover under this integrated
audit gate, independent production CA/audit custody, external protected
storage, remote authenticated transfer, D7/D8/D9, production admission,
release, promotion and provider activity remain blocked. No credentials,
provider calls, real data, order placement or economic evaluations are
authorized. Root remains trusted. This is not a production scheduler,
distributed transaction coordinator or independent release authority.
