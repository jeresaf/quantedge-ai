#!/usr/bin/env bash
# Disposable CI image inventory, not a release or production scan approval.
set -euo pipefail
umask 077
out="${1:?fresh report directory}"
scanner="${2:?verified trivy binary}"
secondary="${3:?verified secondary scanner directory}"
commit="$(git rev-parse HEAD)"
mkdir "$out"
for scope in research dashboard; do
  dockerfile=deployment/Dockerfile
  if [ "$scope" = dashboard ]; then dockerfile=deployment/Dockerfile.dashboard; fi
  dir="$out/$scope"; mkdir "$dir"
  base="$(awk '$1=="FROM"{print $2}' "$dockerfile")"
  [[ "$base" =~ ^python@sha256:[0-9a-f]{64}$ ]]
  tag="qe20-$scope:$commit"
  docker build --platform linux/amd64 -f "$dockerfile" -t "$tag" .
  image="$(docker image inspect "$tag" --format '{{.Id}}')"
  docker run --rm --network none --entrypoint dpkg-query "$image" -W -f='${binary:Package}\t${Version}\t${Architecture}\t${db:Status-Status}\n' | awk -F '\t' '$4=="installed"{OFS="\t";print $1,$2,$3}' > "$dir/os-packages.tsv"
  docker run --rm --network none --entrypoint python "$image" -c 'import importlib.metadata as m,json; print(json.dumps(sorted(({"name":d.metadata["Name"],"version":d.version} for d in m.distributions()),key=lambda d:d["name"].lower())))' > "$dir/python-packages.json"
  python3 deployment/release_inventory.py --commit "$commit" --base "$base" --image "$image" --os-packages "$dir/os-packages.tsv" --python-packages "$dir/python-packages.json" --output "$dir"
  docker run --rm --network none --entrypoint dpkg-query "$image" -W -f='${Package}\t${Version}\t${source:Package}\t${source:Version}\t${db:Status-Status}\n' | awk -F '\t' '$5=="installed"{OFS="\t";print $1,$2,$3,$4}' > "$dir/source-packages.tsv"
  docker image inspect "$image" > "$dir/image-inspect.json"
  sha256sum "$dockerfile" > "$dir/dockerfile.sha256"
  archive="$(mktemp --suffix=.tar)"
  trap 'rm -f "$archive"' EXIT
  docker save "$image" -o "$archive"
  sha256sum "$archive" | cut -d' ' -f1 > "$dir/image-archive.sha256"
  python3 -m deployment.phase20_archive_identity "$archive" --inspect "$dir/image-inspect.json" --image "$image" --output "$dir/archive-identity.json"
  "$scanner" image --input "$archive" --skip-db-update --scanners vuln --list-all-pkgs --format json --output "$dir/vulnerabilities.json" --timeout 10m
  "$scanner" version > "$dir/trivy-version.txt"
  bash deployment/secondary_runtime_scan.sh "$secondary" "$archive" "$dir" deb
  python3 -m deployment.phase20_runtime_review "$dir" --commit "$commit"
  rm "$archive"; trap - EXIT
done
