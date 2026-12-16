# Phase 17A–B — local read-only administrative control centre

Predecessor fdddfbcbaf5c42076c8afab73be167d861845726: 13/13 returned push workflows passed. Dedicated run 49702827200 job 153104084789, 31 focused tests, nineteen manifest entries reported OK. Artifact 16954529496 reported ZIP SHA256 2103c0f82651b8e21a54ca8fa6b9fccf197eee15c8a7c3fb3ae725395b4f7e2e. Phase 16 offline engineering qualified.

17A adds a dependency-free responsive HTML/CSS control centre with six navigation destinations, explicit fixture-mode classification, verified-at-startup Phase 16 packet overview, portfolio shutdown summary, and clearly labelled placeholders for later modules. No external assets, scripts, or mutable HTTP routes. 17B adds three fixed logical roles (viewer, auditor, administrator), browser Basic authentication, per-role route authorization, distinct 16–128 byte passwords, PBKDF2-HMAC-SHA256 600000 iterations with random distinct salts, private owner-only Linux file, exclusive offline provisioning, request host/origin restrictions, no-store and CSP, bounded global failed-auth limiter and single-thread loopback listener with socket timeout. No password or verifier artifact upload. Eight HTTP-focused tests pending hosted qualification.

Local launch from repository root (Linux):
```sh
umask 077
python -m quantedge.phase16_report create "$HOME/qe-demo-paper-bundle"
pin="$(sha256sum "$HOME/qe-demo-paper-bundle/packet.json" | cut -d' ' -f1)"
python -m quantedge.control_centre provision "$HOME/qe-local-credentials.json"
python -m quantedge.control_centre serve --credentials "$HOME/qe-local-credentials.json" --bundle "$HOME/qe-demo-paper-bundle" --sha256 "$pin" --port 8765
```
Open http://127.0.0.1:8765 on the same host, authenticate with the selected role name and its distinct password. Do not expose or forward this listener. Basic auth uses plaintext HTTP on loopback, browser may retain credentials, no logout/session revocation UI, no MFA, no TLS or remote identity proof, no production authorization claim. Global failure limiting may deny legitimate local users temporarily. Local OS/process trust is required; snapshot is verified at startup, not live. No existing research admission or execution controls changed. Local full acceptance deferred. Phase 17C–E next: verified intelligence, research and portfolio read models; 17F–G operational audit, hardened control boundaries and browser/accessibility qualification.
