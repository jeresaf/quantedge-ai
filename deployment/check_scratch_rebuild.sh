#!/usr/bin/env bash
# Compare two scratch assemblies from the same already-built source image.
set -euo pipefail
parent="${1:?source image}" first="${2:?first scratch image}" out="${3:?evidence directory}"
[[ "$parent" =~ ^sha256:[0-9a-f]{64}$ && "$first" =~ ^sha256:[0-9a-f]{64}$ ]]
[[ "$(docker image inspect quantedge-comparison:alpine --format '{{.Id}}')" == "$parent" ]]
tmp="$(mktemp -d)"
cid=""
cleanup() {
  if [[ -n "$cid" ]]; then docker rm -f "$cid" >/dev/null || true; fi
  rm -rf "$tmp"
}
trap cleanup EXIT
export_image() {
  cid="$(docker create --network none "$1")"
  docker export "$cid" -o "$2"
  docker rm "$cid" >/dev/null
  cid=""
}
docker build --no-cache --network none --pull=false --platform linux/amd64 -f deployment/Dockerfile.alpine-scratch -t quantedge-comparison:scratch-repeat . > "$out/rebuild.log" 2>&1 || { cat "$out/rebuild.log"; exit 1; }
repeat="$(docker image inspect quantedge-comparison:scratch-repeat --format '{{.Id}}')"
[[ "$(docker image inspect quantedge-comparison:alpine --format '{{.Id}}')" == "$parent" ]]
export_image "$parent" "$tmp/source.tar"
docker save "$first" -o "$tmp/first.tar"
docker save "$repeat" -o "$tmp/repeat.tar"
docker image inspect "$parent" "$first" "$repeat" > "$out/rebuild-images.json"
docker image inspect --platform linux/amd64 "$first" "$repeat" > "$out/rebuild-platform-images.json"
python3 deployment/scratch_integrity_review.py "$tmp/source.tar" "$tmp/first.tar" "$tmp/repeat.tar" "$out"
