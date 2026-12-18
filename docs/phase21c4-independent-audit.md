# Phase 21C.4 — isolated audit custody qualification

Baseline: Phase 21C.3 commit 19734bb341799d0645281996729f69cd03922097;
19/19 hosted workflows succeeded.

## Design and scope

Two independent Ed25519 sink keys and a separate witness key live in distinct
private directories. The hosted qualifier runs the two sinks, witness,
producer, reader and unauthorized peer as six dedicated numeric identities
in disposable PID/network namespaces, without supplementary groups,
capabilities or privilege gain. The fixture creates no permanent users.
Unix socket server and client check kernel peer UID; only producer may append
or advance, reader may read public evidence. In same-UID fallback mode the
services instead use isolated loopback TCP, expressly without kernel peer
authentication. This is functional qualification, not a security boundary.

The witness checks both signed full chains and the previous checkpoint prefix,
and permits only one matching event to advance. Producer locks and fsyncs a
pending journal before the first append; admission checks both chains and
the pinned witness checkpoint and denies while pending, unavailable or
divergent. Recovery replays only the exact pending event and recognizes only
one valid witness advance; no duplicate signed records. There is no automatic
repair of unknown tails or ambiguous operations. Test supervisor restores
fixture bytes after deliberate corruption; this is not an automatic repair
feature. Root is trusted and can read/modify every store on this host.

The public transfer format is a bounded, fixed-inventory uncompressed ZIP
(with no private keys); validates its external archive, trust and latest
checkpoint pins, each sink signature and chain, and witness signature.
It stages in a fresh recipient private directory and only publishes after
validation. The recipient in this fixture is a separate directory and, in
hosted mode, separate UID on the **same physical execution host**. To prepare
an actual cross-host handoff, send only the public archive to an independent
recipient and deliver the three pins via authenticated independent custody.
An old valid archive does not satisfy a newer checkpoint pin. This is not
a private key or provider-data backup, nor an audit integration with live
OpenBao or a production service.

## Local execution

From the exact candidate checkout, using Linux user namespace support:

    out=$(mktemp -d)
    umask 077
    commit=$(git rev-parse HEAD)
    unshare --user --map-root-user -- python -B -m deployment.phase21c4_qualification qualify \
      --commit "$commit" --output "$out/report.json" --archive "$out/public-audit.zip"
    python -B -m deployment.phase21c4_qualification verify --commit "$commit" \
      --report "$out/report.json" --report-pin "$(sha256sum "$out/report.json" | cut -d' ' -f1)" \
      --archive "$out/public-audit.zip" --output "$out/verification.json"

The hosted workflow uses a private PID and network namespace and numeric UID
isolation; its report verifier requires --distinct. Compare the candidate,
report/ZIP digests and source hashes to authenticated GitHub artifacts.

## Independent host receipt

On the designated recipient, with the exact source checkout, independently
communicated archive, trust and latest checkpoint pins, and an empty target
inside a new mode-0700 parent directory:

    python -B -m deployment.phase21c4_transfer receive /path/public-audit.zip /private/new-target \
      --archive-pin "$ARCHIVE_PIN" --trust-pin "$TRUST_PIN" --checkpoint-pin "$CHECKPOINT_PIN"

Recipient should retain the signed audit evidence, independent pin custody and
the verification receipt. This operation is deliberately public-only and
does not restore a private signing key or make any deployment admission.

## Limitations and next gates

C4 reports establish only a disposable same-machine fixture. No independent
administrators, physical audit host, immutable external/WORM storage,
production integration, actual C1/C2 VM evidence, independently attested
D7/D8/D9, production admission, provider calls, credential acquisition,
economic evaluation, order placement, or promotion are authorized.
The strict schemas cover synthetic configuration heartbeat events only.
No continuous service, remote authentication, trusted time, archive
encryption or cross-host liveness are established; use approved protected
transport and independently pinned keys for real audit infrastructure.
