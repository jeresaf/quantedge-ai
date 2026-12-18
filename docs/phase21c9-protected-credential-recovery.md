# Phase 21C.9 — protected synthetic credential recovery

Baseline: C.8R 6507e2a8f1d167966aba876cff05d6551af0267a; all 21 listed hosted
workflows passed. C.9 replays the 47 C.7 and 56 C.8 cases on actual OpenBao
single-node Raft before introducing protected generation storage.

The earlier fixture temporarily provisions root-owned readable synthetic
broker files. C.9 encrypts both complete credential generations using
OpenSSL CMS AuthEnvelopedData AES-256-GCM with RSA-OAEP/SHA-256, including
all private TLS material and role bearers. After taking the encrypted
copies it kills the original broker and removes its dedicated plaintext
credential directory. The trusted root issuer still controls temporary
issuance material; this is not an end-to-end production provisioning system.
The replacement broker loads the exact approved current envelope via a
private UNIX socket and sealed anonymous memfds for TLS keys/certificates;
only in-memory bearer strings remain. The intentionally revoked old
synthetic bearer is included in the current envelope solely for a native
negative probe, not for admission.

An independent Linux key custodian UID owns the RSA key and authorization
state in a mode-0700 directory. The broker, native daemon, and audit
principals cannot read the key files; the key custodian cannot access
broker ciphertext storage directly. The trusted root issues Ed25519
signed tickets binding generation, actual binding digest, signed
checkpoint, recipient certificate, ciphertext digest and prior ticket
pin. The custodian checks signed authority and durably advances 1 -> 2,
rejects older tickets and wrong predecessor, and allows exact replay.
Only a peer with the broker's actual kernel UID/GID can request matching
current decryption or entitlement. The broker checks active signed
checkpoint, current ciphertext identity and custodian entitlement plus
native version, policy and retired-token denial before forwarding.

A separate private encrypted backup is verified against the current
signed authorization. A real helper exits before atomic restore publication,
so the absent destination stays denied. Already authorized current bytes
are restored exactly into fresh root-owned read-only storage. Older and
modified ciphertext are rejected. Key service termination, temporary key
unavailability and a wrong private key fail closed. The exact original
key is recovered from a retained private fixture path; irreversible key
destruction, actual isolated hardware KMS or independent physical
administrator custody is not tested. A compromised custodian or root is
outside this fixture trust model, and a running broker legitimately holds
decrypted keys and tokens in process memory. No credential, private key,
ciphertext backup, raw native store or private log is exported.

Verify exact source and public audit archive:

    python -B -m deployment.phase21c9_protected verify --commit "$COMMIT" \
      --report report.json --report-pin "$REPORT_PIN" \
      --archive public-audit.zip --output verification.json

No actual provider data, credentials, provider connection, API expenditure,
new attempts, holdout release, economic evaluation, real orders or production
admission is authorized. C.1/C.2 owner-controlled VM execution, physical
cross-host transfer, independently administered protected storage and
D7/D8/D9 remain blocked.
