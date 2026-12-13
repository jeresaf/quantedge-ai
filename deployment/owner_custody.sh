#!/usr/bin/env bash
# Read-only retrieval of the three exact historical archives; no experiments.
set -euo pipefail
umask 077
cd "$(git rev-parse --show-toplevel)"
test -z "$(git status --porcelain)" || { echo "Clean reviewed checkout required" >&2; exit 1; }
out="${1:?Provide absolute bundle path outside checkout}"
[[ "$out" == /* ]] || exit 1
# Strip trailing slashes before checking the final path component.
while [[ "$out" != / && "$out" == */ ]]; do out="${out%/}"; done
if [[ -L "$out" ]]; then
  echo "Symlink bundle destination rejected" >&2
  exit 1
fi
out="$(realpath -m "$out")"
checkout="$(pwd -P)"
case "$out/" in "$checkout/"*) echo "Bundle must be outside checkout" >&2; exit 1;; esac
if [[ -e "$out" || -L "$out" ]]; then
  if [[ ! -d "$out" || -L "$out" ]]; then
    echo "Existing destination is not a safe bundle directory" >&2
    exit 1
  fi
  # Existing bundles are never refreshed or overwritten. A failed verification
  # is a hard failure, not a reason to fetch or replace evidence.
  exec python -m quantedge.custody_verify "$out" --trusted evidence
fi
test -d "$(dirname "$out")"
src="$(mktemp -d)"
trap 'rm -rf -- "$src"' EXIT
for id in 15636671373 15636254158 15637271891; do
  # Linux bash file limit, in KiB, bounds each download.
  (ulimit -f 131072; timeout 120 gh api --method GET "repos/jeresaf/quantedge-ai/actions/artifacts/$id/zip" > "$src/$id.zip")
done
python -m quantedge.custody_export "$src" "$out"
python -m quantedge.custody_verify "$out" --trusted evidence
