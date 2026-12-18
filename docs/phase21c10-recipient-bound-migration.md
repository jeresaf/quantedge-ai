# Phase 21C.10 — recipient-bound staged protected credential migration

Baseline C.9: 3e385294b961d6211d1eb18946d7ede03eaaf73d, 26/26 hosted workflows passed.
This qualification runs the entire C.7/C.8/C.9 native fixture and then 35
recipient-bound staged migration cases using the same current signed checkpoint.

The source key custodian (UID 11220) rewraps the complete authenticated C.9
generation in memory to a newly generated RSA recipient certificate owned by
destination UID 11222, using CMS AES-256-GCM/RSA-OAEP-SHA256. A separate
recovery signing UID 11221 authorizes an exact root-pinned, single-transfer
anchor (generation 2, epoch 1, fixture host IDs, current C.9 ticket and signed
checkpoint, binding, source ciphertext, destination identity and public signing
keys). The source signs the rewrapped ciphertext digest; the authority then
signs approval of that exact export. The recipient requires the separately
supplied exact approval pin, reconstructs and verifies actual TLS material
in memory, and signs a stage-only receipt. No plaintext generation or private
key is exported; encrypted transfer files remain within the disposable fixture.

Source and destination have independent lock-protected durable one-publication
journals. Abrupt exit after fsync but before publication leaves only encrypted
staging; retry publishes once. Exact replay is byte-identical; a second validly
signed conflicting ciphertext is refused by the destination journal. The test-only
negative-vector signing commands are restricted to the disposable fixture
and must not be installed as operational signing APIs.

The destination remains **STAGED_NOT_ACTIVE**. The source broker remains active
on its original C.9 generation; no source shutdown/cutover, distributed
fencing, destination native daemon restoration or real migration is claimed.
The signed public protocol and original C.7-C.9 audit archive are independently
verified against the exact commit and external report hash. Physical host
identity, root-independent administration, hardware custody, irreversible
key loss and production DR remain unqualified. The single epoch and root-pinned
anchor are fixture boundaries, not a general multi-epoch production migration
service. All C.1/C.2 owner-controlled VM and D7/D8/D9 gates remain blocked.

    python -B -m deployment.phase21c10_migration verify --commit "$COMMIT" \
      --report report.json --report-pin "$REPORT_PIN" \
      --archive public-audit.zip --output verification.json

No actual provider, market data, credential, API expenditure, economic
evaluation, real order, promotion, holdout release or production admission.
