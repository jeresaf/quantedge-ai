#!/usr/bin/env bash
# An unsuccessful experimental build is retained as evidence, not a release pass.
set -euo pipefail
root="${1:?comparison evidence}" scanner="${2:?Trivy}" secondary="${3:?secondary tools}"
out="$root/reduced"
mkdir "$out"
parent="$(docker image inspect quantedge-comparison:alpine --format '{{.Id}}')"
python3 - "$root/alpine/build-evidence.json" "$parent" <<'PY'
import json,sys
assert json.load(open(sys.argv[1]))["image_id"]==sys.argv[2]
PY
status() {
  python3 - "$out" "$parent" "$1" "${image:-}" <<'PY'
import json,sys
from pathlib import Path
out,parent,status,image=sys.argv[1:]
r={"classification":"EXPERIMENTAL_REDUCED_RUNTIME_ONLY","parent_image_id":parent,
   "image_id":image or None,"experiment_status":status,"promotion":"BLOCKED",
   "release_authorized":False,"production_admission":False}
(Path(out)/"experiment.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
print(json.dumps(r,sort_keys=True))
PY
}
if ! docker build --network none --pull=false --platform linux/amd64 -f deployment/Dockerfile.alpine-reduced -t quantedge-comparison:reduced . > "$out/build.log" 2>&1; then
  cat "$out/build.log"
  status PACKAGE_REMOVAL_BUILD_REJECTED
  exit 0
fi
cat "$out/build.log"
image="$(docker image inspect quantedge-comparison:reduced --format '{{.Id}}')"
docker image inspect "$parent" "$image" > "$out/lineage.json"
python3 - "$out/lineage.json" <<'PY'
import json,sys
p,c=json.load(open(sys.argv[1]))
assert c["RootFS"]["Layers"][:len(p["RootFS"]["Layers"])]==p["RootFS"]["Layers"]
assert c["Config"]["User"]=="10001:10001"
PY
docker run --rm --network none --read-only --cap-drop ALL --entrypoint python "$image" -c 'from pathlib import Path
for block in Path("/lib/apk/db/installed").read_text().split("\n\n"):
    if not block.strip(): continue
    fields={l[0]:l[2:] for l in block.splitlines() if len(l)>2 and l[1]==":"}
    print(fields["P"],fields["V"],fields["A"],sep="\t")' > "$out/os-packages.tsv"
python3 - "$root/alpine/os-packages.tsv" "$out/os-packages.tsv" <<'PY'
import sys
p,c=[{l.split("\t")[0]:l.strip() for l in open(f) if l.strip()} for f in sys.argv[1:]]
assert not {"busybox","busybox-binsh","ssl_client"} & c.keys()
assert c.get("sqlite-libs")==p["sqlite-libs"]
assert c.get("openssl")==p["openssl"]
print("Removed packages:",sorted(p.keys()-c.keys()))
assert all(p[k]==v for k,v in c.items())
PY
docker run --rm --network none --read-only --cap-drop ALL --entrypoint python "$image" -c 'import importlib.metadata as m,json; print(json.dumps(sorted(({"name":d.metadata["Name"],"version":d.version} for d in m.distributions()),key=lambda d:d["name"].lower())))' > "$out/python-packages.json"
base="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["resolved_base"])' "$root/alpine/build-evidence.json")"
python3 deployment/release_inventory.py --commit "$(git rev-parse HEAD)" --base "$base" --image "$image" --package-type apk --os-packages "$out/os-packages.tsv" --python-packages "$out/python-packages.json" --output "$out"
fixture=""
cleanup() {
  rm -f "$out/runtime.tar"
  if [[ -n "$fixture" ]]; then sudo rm -rf "$fixture"; fi
}
trap cleanup EXIT
docker save "$image" -o "$out/runtime.tar"
"$scanner" image --skip-db-update --input "$out/runtime.tar" --scanners vuln --format json --output "$out/vulnerabilities.json" --timeout 10m 2>&1 | tee "$out/scanner.log"
bash deployment/secondary_runtime_scan.sh "$secondary" "$out/runtime.tar" "$out"
python3 deployment/vulnerability_gate.py "$out"
python3 deployment/comparison_coverage.py "$out"
if ! docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --pids-limit 128 --memory 1024m --cpus 1 --tmpfs /tmp:rw,noexec,nosuid,nodev,size=128m,mode=1777 --user 10001:10001 \
  -v "$(pwd)/tests:/app/tests:ro" -v "$(pwd)/deployment:/app/deployment:ro" \
  -v "$(pwd)/.github:/app/.github:ro" -v "$(pwd)/docs:/app/docs:ro" \
  -v "$(pwd)/evidence:/app/evidence:ro" -v "$(pwd)/examples:/app/examples:ro" \
  --entrypoint python "$image" /app/deployment/alpine_regression.py > "$out/regression.log" 2>&1; then
  cat "$out/regression.log"
  status PORTABLE_REGRESSION_FAILED
  exit 0
fi
cat "$out/regression.log"
fixture="$(mktemp -d)"
chmod 755 "$fixture"
mkdir -m 700 "$fixture/state"
PYTHONPATH=. python3 deployment/signed_smoke.py prepare "$fixture/state" "$fixture/policy.json"
chmod 444 "$fixture/policy.json"
sudo chown -R 10001:10001 "$fixture/state"
args=(--rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --init --pids-limit 64 --memory 1024m --cpus 1 --tmpfs /tmp:rw,noexec,nosuid,nodev,size=32m,mode=1777 --user 10001:10001 -v "$fixture/state:/state" -v "$fixture/policy.json:/policy.json:ro")
docker run "${args[@]}" "$image" --root /state --policy /policy.json --cycles 1 > "$out/first.json"
docker run "${args[@]}" "$image" --root /state --policy /policy.json --cycles 1 > "$out/restart.json"
python3 -c 'import json,sys; a,b=[json.load(open(p)) for p in sys.argv[1:]]; assert a["outcomes"]=={"COMPLETE":1} and b["outcomes"]=={"IDLE":1}; assert all(r["real_orders"]==0 and r["production_admission"] is False for r in (a,b))' "$out/first.json" "$out/restart.json"
sudo chown -R "$(id -u):$(id -g)" "$fixture/state"
PYTHONPATH=. python3 deployment/signed_smoke.py verify "$fixture/state" "$fixture/policy.json" > "$out/signed-verification.json"
status SOFTWARE_CHECKS_PASSED_SECURITY_UNVERIFIED
