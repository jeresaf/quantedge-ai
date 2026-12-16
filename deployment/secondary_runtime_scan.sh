#!/usr/bin/env bash
set -euo pipefail
bin="${1:?scanner directory}" archive="${2:?archive}" out="${3:?evidence directory}"
export GRYPE_CHECK_FOR_APP_UPDATE=false SYFT_CHECK_FOR_APP_UPDATE=false
export GRYPE_DB_CACHE_DIR="$(mktemp -d)"
trap 'rm -rf "$GRYPE_DB_CACHE_DIR"' EXIT
"$bin/syft" version > "$out/syft-version.txt"
"$bin/grype" version > "$out/grype-version.txt"
sha256sum "$archive" > "$out/secondary-archive.sha256"
"$bin/syft" scan "docker-archive:$archive" -o syft-json > "$out/syft.json"
"$bin/grype" db update
"$bin/grype" db status -o json > "$out/grype-db-status.json"
find "$GRYPE_DB_CACHE_DIR" -type f -name '*.db' -print0 | sort -z | xargs -0 -r sha256sum > "$out/grype-db.sha256"
test -s "$out/grype-db.sha256"
GRYPE_DB_AUTO_UPDATE=false "$bin/grype" "sbom:$out/syft.json" -o json > "$out/grype.json"
python3 deployment/secondary_runtime_review.py "$out" --package-type "${4:-apk}"
