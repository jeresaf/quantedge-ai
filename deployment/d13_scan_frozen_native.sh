#!/usr/bin/env bash
# Reconstruct a disposable candidate from exact prior source and package inputs.
set -euo pipefail
umask 077
frozen="${1:?frozen evidence}" payload="${2:?payload evidence}" source="${3:?source evidence}" checkout="${4:?frozen source checkout}" out="${5:?fresh output}" scanners="${6:?scanner directory}" trivy="${7:?Trivy}"
mkdir "$out"
out="$(realpath "$out")"
checkout="$(realpath "$checkout")"
test "$(git -C "$checkout" rev-parse HEAD)" = e76ac58e8391e3d763b7edbf0f80a61a88f88363
test -z "$(git -C "$checkout" status --porcelain)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
base=python@sha256:b47659d21a60135f52f162f9a9234784dcef99bdbaf6cd57c8486bfd0eddb29d
docker pull --platform linux/amd64 "$base"
# Copy only tracked source into an isolated build context.
git -C "$checkout" archive HEAD | tar -xf - -C "$tmp"
python -m deployment.d13_scanner_coverage prepare "$payload" "$source" "$tmp/d13-openssl.apk"
python - "$tmp" <<'PY'
from pathlib import Path
import sys
p=Path(sys.argv[1])
text=(p/"deployment/Dockerfile.alpine-comparison").read_text()
old="RUN addgroup -g 10001 quantedge && adduser -D -H -u 10001 -G quantedge quantedge \\\n    && apk add --no-cache openssl=3.5.10-r0"
new="COPY d13-openssl.apk /tmp/d13-openssl.apk\nRUN addgroup -g 10001 quantedge && adduser -D -H -u 10001 -G quantedge quantedge \\\n    && apk verify /tmp/d13-openssl.apk && apk add --no-network /tmp/d13-openssl.apk && rm /tmp/d13-openssl.apk"
if text.count(old)!=1: raise ValueError("unexpected frozen Dockerfile")
(p/"Dockerfile.d13-offline").write_text(text.replace(old,new))
PY
cp "$tmp/Dockerfile.d13-offline" "$out/offline-build.Dockerfile"
docker build --network none --pull=false --platform linux/amd64 --build-arg "BASE_IMAGE=$base" -f "$tmp/Dockerfile.d13-offline" -t quantedge-comparison:alpine "$tmp" > "$out/parent-build.log" 2>&1 || { cat "$out/parent-build.log"; exit 1; }
docker build --network none --pull=false --platform linux/amd64 -f "$tmp/deployment/Dockerfile.alpine-scratch" -t quantedge-d13:scope "$tmp" > "$out/scratch-build.log" 2>&1 || { cat "$out/scratch-build.log"; exit 1; }
image="$(docker image inspect quantedge-d13:scope --format '{{.Id}}')"
docker image inspect "$image" > "$out/image-inspect.json"
docker image inspect --platform linux/amd64 "$image" > "$out/image-platform.json"
docker save "$image" -o "$tmp/scope.tar"
sha256sum "$tmp/scope.tar" > "$out/image-archive.sha256"
python -m deployment.d13_scanner_coverage bind "$frozen" "$tmp/scope.tar" "$out"
# Explicitly enable all-file metadata and SHA256; ordinary SBOM package
# detection remains a separate metric. Raw image scanners never run the image.
export SYFT_FILE_METADATA_SELECTION=all SYFT_FILE_METADATA_DIGESTS=sha256
export SYFT_CHECK_FOR_APP_UPDATE=false GRYPE_CHECK_FOR_APP_UPDATE=false
"$scanners/syft" version > "$out/syft-version.txt"
"$scanners/syft" scan "docker-archive:$tmp/scope.tar" -o syft-json > "$out/syft-all-files.json"
"$scanners/grype" version > "$out/grype-version.txt"
export GRYPE_DB_CACHE_DIR="$tmp/grype-cache"
"$scanners/grype" db update
"$scanners/grype" db status -o json > "$out/grype-db-status.json"
find "$GRYPE_DB_CACHE_DIR" -type f -name '*.db' -print0 | sort -z | xargs -0 -r sha256sum > "$out/grype-db.sha256"
test -s "$out/grype-db.sha256"
GRYPE_DB_AUTO_UPDATE=false "$scanners/grype" "sbom:$out/syft-all-files.json" -o json > "$out/grype.json"
"$trivy" --version > "$out/trivy-version.txt"
"$trivy" image --download-db-only
"$trivy" --version > "$out/trivy-db-version.txt"
"$trivy" image --skip-db-update --input "$tmp/scope.tar" --scanners vuln --list-all-pkgs --format json --output "$out/trivy.json" --timeout 10m
sha256sum --check "$out/image-archive.sha256"
python -m deployment.d13_scanner_coverage review "$frozen" "$tmp/scope.tar" "$out"
(cd "$out"; find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS; sha256sum --check SHA256SUMS)
