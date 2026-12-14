#!/usr/bin/env bash
set -euo pipefail
root="${1:?fresh output directory}" trivy="${2:?verified Trivy}" bin="${3:?verified scanners}"
mkdir "$root"; root="$(realpath "$root")"
commit="$(git rev-parse HEAD)"
old="python@sha256:b47659d21a60135f52f162f9a9234784dcef99bdbaf6cd57c8486bfd0eddb29d"
tag="python:3.14.11-alpine3.25"
docker pull --platform linux/amd64 "$old"
docker pull --platform linux/amd64 "$tag"
new="$(docker image inspect "$tag" --format '{{index .RepoDigests 0}}')"
[[ "$new" =~ ^(python|docker.io/library/python)@sha256:[0-9a-f]{64}$ ]]
docker pull --platform linux/amd64 "$new"
printf '%s\n' "$new" > "$root/candidate-resolved-base.txt"
tmp="$(mktemp -d)"
fixture=""
cleanup() {
  rm -rf "$tmp"
  if [[ -n "$fixture" ]]; then sudo rm -rf "$fixture"; fi
}
trap cleanup EXIT
export GRYPE_DB_CACHE_DIR="$tmp/grype-db" GRYPE_CHECK_FOR_APP_UPDATE=false SYFT_CHECK_FOR_APP_UPDATE=false
"$bin/grype" db update
"$bin/grype" db status -o json > "$root/grype-db-status.json"
find "$GRYPE_DB_CACHE_DIR" -type f -name '*.db' -print0 | sort -z | xargs -0 -r sha256sum > "$root/grype-db.sha256"
test -s "$root/grype-db.sha256"
"$bin/grype" version > "$root/grype-version.txt"
"$bin/syft" version > "$root/syft-version.txt"
"$trivy" --version > "$root/trivy-version.txt"
args=(--rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --pids-limit 128 --memory 1024m --cpus 1 --tmpfs /tmp:rw,noexec,nosuid,nodev,size=128m,mode=1777 --user 10001:10001)
for series in 313 314; do
  out="$root/$series"; mkdir "$out"
  base="$old"; if [[ "$series" == 314 ]]; then base="$new"; fi
  docker build --platform linux/amd64 --build-arg "BASE_IMAGE=$base" -f deployment/Dockerfile.alpine-comparison -t "quantedge-python-series:$series" . > "$out/build.log" 2>&1 || { cat "$out/build.log"; exit 1; }
  image="$(docker image inspect "quantedge-python-series:$series" --format '{{.Id}}')"
  docker run "${args[@]}" --entrypoint python "$image" -c 'import json,sys,sqlite3,ssl; from pathlib import Path; print(json.dumps({"python":sys.version.split()[0],"sqlite":sqlite3.sqlite_version,"openssl":ssl.OPENSSL_VERSION,"alpine":Path("/etc/alpine-release").read_text().strip()}))' > "$out/runtime.json"
  docker run "${args[@]}" --entrypoint python "$image" -c 'from pathlib import Path
for block in Path("/lib/apk/db/installed").read_text().split("\n\n"):
    if not block.strip(): continue
    f={l[0]:l[2:] for l in block.splitlines() if len(l)>2 and l[1]==":"}
    print(f["P"],f["V"],f["A"],sep="\t")' > "$out/os-packages.tsv"
  docker run "${args[@]}" --entrypoint python "$image" -c 'import importlib.metadata as m,json; print(json.dumps([{"name":d.metadata["Name"],"version":d.version} for d in m.distributions()]))' > "$out/python-packages.json"
  python3 deployment/release_inventory.py --commit "$commit" --base "$base" --image "$image" --package-type apk --os-packages "$out/os-packages.tsv" --python-packages "$out/python-packages.json" --output "$out"
  docker save "$image" -o "$tmp/runtime.tar"
  sha256sum "$tmp/runtime.tar" > "$out/archive.sha256"
  "$trivy" image --skip-db-update --input "$tmp/runtime.tar" --scanners vuln --format json --output "$out/vulnerabilities.json" --timeout 10m 2>&1 | tee "$out/scanner.log"
  "$bin/syft" scan "docker-archive:$tmp/runtime.tar" -o syft-json > "$out/syft.json"
  GRYPE_DB_AUTO_UPDATE=false "$bin/grype" "sbom:$out/syft.json" -o json > "$out/grype.json"
  rm "$tmp/runtime.tar"
  python3 deployment/vulnerability_gate.py "$out"
  rc=0
  docker run "${args[@]}" -v "$(pwd)/tests:/app/tests:ro" -v "$(pwd)/deployment:/app/deployment:ro" -v "$(pwd)/.github:/app/.github:ro" -v "$(pwd)/docs:/app/docs:ro" -v "$(pwd)/evidence:/app/evidence:ro" -v "$(pwd)/examples:/app/examples:ro" --entrypoint python "$image" /app/deployment/alpine_regression.py > "$out/regression.log" 2>&1 || rc=$?
  printf '%s\n' "$rc" > "$out/regression.exit"
  tail -n 6 "$out/regression.log"
  fixture="$(mktemp -d)"; chmod 755 "$fixture"; mkdir -m 700 "$fixture/state"
  PYTHONPATH=. python3 deployment/signed_smoke.py prepare "$fixture/state" "$fixture/policy.json"
  chmod 444 "$fixture/policy.json"
  sudo chown -R 10001:10001 "$fixture/state"
  docker run "${args[@]}" --init -v "$fixture/state:/state" -v "$fixture/policy.json:/policy.json:ro" "$image" --root /state --policy /policy.json --cycles 1 > "$out/first.json"
  docker run "${args[@]}" --init -v "$fixture/state:/state" -v "$fixture/policy.json:/policy.json:ro" "$image" --root /state --policy /policy.json --cycles 1 > "$out/restart.json"
  sudo chown -R "$(id -u):$(id -g)" "$fixture/state"
  PYTHONPATH=. python3 deployment/signed_smoke.py verify "$fixture/state" "$fixture/policy.json" > "$out/signed-verification.json"
  rm -rf "$fixture"; fixture=""
done
sha256sum --check "$root/grype-db.sha256"
python3 deployment/python_series_review.py "$root" "$commit"
