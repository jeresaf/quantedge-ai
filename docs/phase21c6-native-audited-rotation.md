# Phase 21C.6 — native OpenBao rotation under signed audit custody

Baseline: C.5 candidate 5fa7a1079b14473ed0b0313e6497f82f16084fb9.
This is a disposable fixture, not a rollout or a production scheduler.

The existing C.3 native OpenBao lifecycle is exercised first. C.6 adds one
actual native certificate and bearer rotation under C.5's signed gate.
The broker checks the exact native bearer digest, installed TLS/SSL context
objects, leaf pins and signed CRL bytes on each admission; matching the
journal alone is insufficient. It holds the gate and audit locks while
admitting and forwarding. Gate failure returns 503 before native forwarding,
including a denied custodian write. Native audit sizes must remain unchanged.
In production, immutable certificate/key handles and native configuration
attestation would require separately controlled processes and protected keys.

The 46-case hosted inventory includes native issuance, signed CRL enforcement,
old bearer survival until explicit native revocation, cross-certificate bearer
replay denial, least privilege, and unchanged KV data/version. The independent
sink/witness services actually stop or pause, and three journal helper
processes exit abruptly at fixed durable boundaries. An exception after the
actual in-process native replacement installation tests forward continuation;
it does not simulate killing and rebuilding the entire OpenBao/broker process.
The final signed history has GENESIS, INTENT, ACTIVATE and six sink records.
The recipient independently verifies the public signed chain and latest
checkpoint under a distinct UID on the same execution host.

The hosted supervisor runs in fresh loopback-only network and PID namespaces,
with pinned signed OpenBao v2.7.3 release and SHA-256-pinned executable. The
broker and native OpenBao share a producer UID; two sinks and witness have
separate keys and distinct UIDs. The trusted root supervisor controls faults
using an ordered bounded private pipe, not arbitrary child-requested commands.
The fixture does not establish independent administrator or hardware custody.

The dedicated workflow does not replace the C.3/C.4/C.5 workflows. It exports
only reports, the public signed archive and upstream signed release checksums.
Validate the exact candidate report and archive on the matching source tree:

    python -B -m deployment.phase21c6_hosted verify --commit "$COMMIT" \
      --report report.json --report-pin "$REPORT_PIN" \
      --archive public-audit.zip --output verification.json

Pins must come from an authenticated channel, not merely from the archive.
C1/C2 actual disposable VM execution, physical cross-host custody and
independent execution attestation, production broker/audit integration,
automatic scheduler, D7/D8/D9, production admission and promotion remain
blocked. No provider credentials, network provider access, actual API spend,
economic evaluation, or order placement is authorized.
