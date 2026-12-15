#!/usr/bin/env bash
# Disposable, network-enabled package index query only. No state/credentials/mounts.
# The tested runtime image is not changed; no package upgrade is executed.
set -euo pipefail
image="${1:?immutable candidate image ID}" out="${2:?evidence directory}"
[[ "$image" =~ ^sha256:[0-9a-f]{64}$ ]]
status=AVAILABLE
if ! timeout 180 docker run --rm --user 0:0 --cap-drop ALL --security-opt no-new-privileges --pids-limit 64 --memory 256m --cpus 1 --entrypoint sh "$image" -ec '
  cat /etc/apk/repositories >&2
  apk update >&2
  apk policy busybox busybox-binsh ssl_client sqlite-libs openssl
' > "$out/apk-policy.txt" 2> "$out/apk-policy.log"; then
  status=UNAVAILABLE
fi
if [[ ! -s "$out/apk-policy.txt" ]]; then status=UNAVAILABLE; fi
printf '%s\n' "$status" > "$out/apk-policy-status.txt"
cat "$out/apk-policy.txt"
