#!/usr/bin/env bash
# Separate same-source experiment. Never replace the qualified candidate tag.
set -euo pipefail
parent="${1:?source image}" original="${2:?qualified comparison image}" out="${3:?evidence directory}"
dir="$out/deterministic"; mkdir "$dir"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
epoch="$(git show -s --format=%ct HEAD)"
printf '%s\n' "$epoch" > "$dir/source-date-epoch.txt"
docker version > "$dir/docker-version.txt"
docker buildx version > "$dir/buildx-version.txt"
docker buildx inspect > "$dir/builder.txt"
for trial in a b; do
  [[ "$(docker image inspect quantedge-comparison:alpine --format '{{.Id}}')" == "$parent" ]]
  # Compare payloads separately from timestamp-bearing build attestations.
  if ! docker buildx build --no-cache --network none --pull=false --platform linux/amd64 \
       --build-arg "SOURCE_DATE_EPOCH=$epoch" --provenance=false --sbom=false \
       --output "type=docker,dest=$tmp/$trial.tar,rewrite-timestamp=true" \
       -t quantedge-comparison:deterministic -f deployment/Dockerfile.alpine-scratch . \
       > "$dir/build-$trial.log" 2>&1; then
    cat "$dir/build-$trial.log"
    python3 - "$dir" "$parent" <<'PY'
import json,sys
from pathlib import Path
p=Path(sys.argv[1])
r={"classification":"SAME_SOURCE_DETERMINISTIC_EXPERIMENT","status":"BUILD_REJECTED","source_image_id":sys.argv[2],"release_authorized":False,"production_admission":False}
(p/"result.json").write_text(json.dumps(r,sort_keys=True)+"\n")
print(json.dumps(r,sort_keys=True))
PY
    exit 0
  fi
done
docker save "$original" -o "$tmp/original.tar"
docker image inspect "$original" > "$dir/original-inspect.json"
docker image inspect --platform linux/amd64 "$original" > "$dir/original-platform-inspect.json"
PYTHONPATH=. python3 deployment/deterministic_scratch_review.py "$tmp/original.tar" "$tmp/a.tar" "$tmp/b.tar" "$dir" "$parent"
