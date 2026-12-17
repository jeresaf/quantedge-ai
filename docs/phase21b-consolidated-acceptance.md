# Phase 21B.7: consolidated engineering acceptance (not operational admission)

The exact Phase 21B.5–B.6 baseline `a7965e88dbc39419cb53df57e5fa3f8def82da52`
completed all 19 hosted push workflows. This is an observed engineering CI
receipt, not independently signed acceptance or CI evidence for subsequent
commits. Phase 21A's three original pinned archives are revalidated, not relabeled.

The new collector regenerates B proposal, seccomp, offline renewal and signed audit
recovery fixtures on one candidate. Verification requires separate externally
retained manifest, source receipt, audit key trust, and checkpoint pins.
It validates an exact bounded inventory, denies links, checks canonical JSON
and exact report schemas (including case names and authority), compares local
fixture source against the supplied pinned source receipt, re-verifies historic
archives and actual public signatures. The source receipt must be authenticated
against the intended Git commit outside this program. Fixture signatures prove
integrity under those keys, not independent authorship or physical separation.
Self-sealed qualification reports are not signatures or remote execution
attestations. A malicious producer with control of all pins is outside this
integrity check's trust model. No private keys, tokens or provider endpoints
are included. Do not use this verifier on a concurrently writable evidence tree.

## Repeat on an exact candidate

Use a clean authenticated checkout, Python 3.12+, OpenSSL, GnuPG, libseccomp,
user/network namespaces and the three original Phase 21A evidence archives.
Do not run as root or on a production host. A failed fixture aborts collection;
an incomplete output directory cannot verify and must not be reused.
Run from the repository root:

```sh
COMMIT=$(git rev-parse HEAD)
test -z "$(git status --porcelain)" || exit 1
OUT=$(mktemp -d)
export COMMIT OUT
python - <<'PY'
import os
from pathlib import Path
from deployment import phase21b_acceptance as a
from deployment import phase21b_boundary as b
Path(os.environ["OUT"],"source.json").write_bytes(b.encoded(a.source_receipt(os.environ["COMMIT"])))
PY
SOURCE_PIN=$(sha256sum "$OUT/source.json" | cut -d' ' -f1)
# HISTORY_DIR points to the retained Phase 21A archives.
python -m deployment.phase21b_acceptance collect "$OUT/evidence" \
  --commit "$COMMIT" --source-receipt "$OUT/source.json" --source-pin "$SOURCE_PIN" \
  --historical-dir "$HISTORY_DIR" --output "$OUT/acceptance.json"
```

Retain the four pins from acceptance.json outside the evidence tree; authenticate
the source receipt against the Git commit. An independent verifier must obtain
these pins through a trusted channel, not simply read them from an untrusted archive.
Use `verify` with the same root and commit plus `--manifest-pin`, `--source-pin`,
`--trust-pin`, `--checkpoint-pin`, and a fresh external `--output`.
A successful verify means **engineering fixture evidence only**.
`python -m deployment.phase21b_acceptance admit` always exits 3.
There is no command to authorize release, load credentials or apply configuration.

## Remaining admission evidence

1. Owner-approved real topology, installed service/secret identity inventory and provider credential/billing custody.
2. Fresh explicitly attested disposable VM: nine distinct numeric UIDs in actual
   transient systemd units, nftables isolated network with 7 permitted and 65 denied
   flows and corroborating counters. Follow phase21br-host-renewal.md. Do not apply
   the proposal to a production/shared host. Preflight readiness is not a pass.
3. Actual application+mTLS+OpenBao service integration across enforced UID and
   network boundaries, including independent OpenBao binary rehash, external DNS/TLS egress and compromise containment.
4. Independent CA key custody, scheduler, CRL distribution and distinct-UID reload.
5. Actual OpenBao bearer and separately authorized provider-side revocation.
6. Independently administered durable audit sinks/witness and deployed monitoring.
7. Real application rollback and ambiguous OpenBao response, restart/outage recovery.
8. Named privileged administrator certificate binding, phishing-resistant MFA, rate limits, root recovery quorum, independent dual-human approval, signed D7/D8/D9 review and explicit owner release decision.

All eight remain blocked or unexecuted even when the fixture register verifies.
No real provider, economic evaluation, holdout, research, orders, spend or new
attempts are authorized. The next engineering action is disposable VM
qualification, then integrated service qualification and independent review.
