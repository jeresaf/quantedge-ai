# QuantEdge AI — engineering installation and operations

**Scope:** offline engineering fixtures only. No production release, provider connection, actual market acquisition, economic evaluation, holdout access or real orders. Current development branch: `codex/phase-19-qualification`. The original Phase 00 instructions remain historical. Run in Linux from a fresh detached Git checkout, Python 3.12 or 3.13, Git, OpenSSL, matching Chrome/ChromeDriver. Native age v1.4.0 and age-keygen v1.4.0 are required for complete software acceptance (build with the previously reviewed `deployment/build_custody_tools.sh`, Go 1.27.5, public module acquisition permitted solely for tool preparation). No pip dependencies for this software acceptance suite. Docker/Compose required only for separate isolated container qualification. Do not install or supply real provider or exchange secrets.

## 1. Exact candidate checkout

Use your authenticated private GitHub access; no credentials in commands or logs.

```bash
cd "$HOME/Projects/quantedge-ai"
git fetch origin codex/phase-19-qualification
candidate="$(git rev-parse FETCH_HEAD)"
checkout="$HOME/Projects/qe-acceptance-${candidate:0:12}"
git worktree add --detach "$checkout" "$candidate"
cd "$checkout"
git status --short
python3 --version
```

Use the exact commit specified for acceptance, not a moving branch when comparing evidence. If the worktree exists, use a fresh directory; never delete unreviewed work. Ensure Python 3.12 or 3.13 is active as `python` (activate a suitable virtual environment located outside the checkout). No untracked or modified tracked files. Do not reuse real research directories.

## 2. Full local software acceptance

```bash
# If native age tools are not already prepared, check Go version first.
go version
tools="$HOME/qe-custody-tools-${candidate:0:12}"
bash deployment/build_custody_tools.sh "$tools"
export PATH="$tools:$PATH"
age --version
age-keygen --version
chromedriver --version
export QE19_LOCAL_EVIDENCE="$HOME/qe19-local-${candidate:0:12}-$(date -u +%Y%m%dT%H%M%SZ)"
bash deployment/phase19_local_acceptance.sh "$QE19_LOCAL_EVIDENCE"
(cd "$QE19_LOCAL_EVIDENCE"; sha256sum --check SHA256SUMS)
python -m json.tool "$QE19_LOCAL_EVIDENCE/acceptance.json"
```

If the reviewed tools directory exists, reuse its verified binaries rather than rebuilding over it; check both versions and previously retained checksums. Chrome and ChromeDriver must be compatible; use installed reviewed binaries, or set CHROMEWEBDRIVER to the driver directory. Do not bypass browser sandboxing. A missing tool, skipped test, SQLite connection leak, failed command, dirty source or mismatched evidence stops acceptance. The command runs full unittest discovery with zero skips, deterministic foundation replay, exact candidate inventory, integration, security reconciliation and actual Chrome checks. Outputs are private, outside the checkout. A failed run can leave diagnostic evidence; use a new directory for a subsequent run. Report is software-only and does not attest the identity or location of the machine. The separate hosted exact-commit container qualification must also pass. Hosted rehearsal is not the user's local acceptance.

## 3. Launch the local demonstration dashboard

```bash
umask 077
demo="$(mktemp -d "$HOME/qe-dashboard-demo.XXXXXXXX")"
python -m quantedge.phase16_report create "$demo/bundle"
python -m quantedge.phase15_report create "$demo/research.json"
paper_pin="$(sha256sum "$demo/bundle/packet.json" | cut -d' ' -f1)"
research_pin="$(sha256sum "$demo/research.json" | cut -d' ' -f1)"
python -m quantedge.control_centre provision "$demo/credentials.json"
python -m quantedge.control_centre serve --credentials "$demo/credentials.json" --bundle "$demo/bundle" --sha256 "$paper_pin" --research-packet "$demo/research.json" --research-sha256 "$research_pin" --port 8765
```

Open http://127.0.0.1:8765 on the same machine. Choose viewer, auditor or administrator and the distinct password created during provisioning. Browser Basic auth retains credentials; use a private window and close it afterward. Do not forward the listener or expose to a LAN. Ctrl+C stops the server. Fixture snapshot is verified at startup only. Roles are read-only; emergency actions are offline fixed-fixture CLI, not dashboard buttons.

## 4. Private container and incident response

The existing [Phase 18 qualification workflow](../.github/workflows/phase18-private-dashboard.yml) is the reproducible container procedure on a disposable hosted Linux runner. It prepares private fixture TLS material, a network-none, read-only nonroot container, a separate audit volume, and distinct UID client. It stops and restores the fixture service, then intentionally corrupts the disposable audit to verify denial. Do not run that destructive qualification sequence on any retained operational environment. There are no published ports; it is not a remote browser endpoint. Use Phase 18A–G documentation for the exact boundary.

If the private service returns 503, stop requests, preserve journal and manifests, and inspect offline with `python -m quantedge.operational_audit --help`. Never delete or rewrite history to recover readiness. Capacity is 2048 events; no automatic rotation. Recovery from an independently pinned, verified quiesced evidence backup requires separately retained credentials and operator review. `python -m quantedge.dashboard_recovery --help` documents the fixture archive commands; same-host recovery is not physical failover. Do not reuse disposable CI identities for real systems.

## 5. Evidence and release handoff

Return acceptance.json, full-suite.log, inventory.json, integration.json, security.json, browser/browser.json and SHA256SUMS (or the entire software acceptance evidence directory). Never share private keys, passwords, credential verifiers, provider tokens or actual datasets. Compare commit with hosted workflow head SHA; do not treat earlier green runs as current evidence. Nine independent D9 gates and twelve research references remain unresolved; historical completeness incomplete, independent trial count unknown. Production identity, provenance, security dispositions, physical recovery and independent release require external evidence. No causal real strategy-to-order implementation, exchange integration or profitability claim.
