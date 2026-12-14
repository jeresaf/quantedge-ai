#!/usr/bin/env bash
# Release asset digests recorded from upstream GitHub release metadata.
set -euo pipefail
dest="${1:?destination required}"
mkdir -p "$dest"
fetch() {
  local name="$1" version="$2" digest="$3" archive
  archive="${name}_${version}_linux_amd64.tar.gz"
  curl --fail --silent --show-error --location --retry 2 --max-time 180 --max-filesize 268435456 "https://github.com/anchore/$name/releases/download/v$version/$archive" -o "$dest/$archive"
  echo "$digest  $dest/$archive" | sha256sum --check
  tar -xzf "$dest/$archive" -C "$dest" "$name"
  rm "$dest/$archive"
}
fetch grype 0.122.1 f1ba7e2917ee1395618de20a98da0aa7c0fb1788927797651047c50502a37538
fetch syft 1.57.2 ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b
