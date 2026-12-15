#!/usr/bin/env bash
set -euo pipefail
root="${1:?comparison evidence}" scanner="${2:?Trivy}" secondary="${3:?secondary tools}"
out="$root/scratch"; mkdir "$out"
parent="$(docker image inspect quantedge-comparison:alpine --format '{{.Id}}')"
image=""
status() {
  python3 - "$out" "$parent" "$image" "$1" <<'PY'
import json,sys
from pathlib import Path
out,parent,image,status=sys.argv[1:]
r={"classification":"EXPERIMENTAL_SCRATCH_RUNTIME_ONLY","source_image_id":parent,
   "image_id":image or None,"experiment_status":status,"coverage":"UNVERIFIED",
   "source_blockers_inherited":True,"promotion":"BLOCKED",
   "production_admission":False,"release_authorized":False}
(Path(out)/"experiment.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
print(json.dumps(r,sort_keys=True))
PY
}
cp "$root/alpine/combined-security.json" "$out/inherited-source-security.json"
if ! docker build --network none --pull=false --platform linux/amd64 -f deployment/Dockerfile.alpine-scratch -t quantedge-comparison:scratch . > "$out/build.log" 2>&1; then
  cat "$out/build.log"; status ASSEMBLY_REJECTED; exit 0
fi
cat "$out/build.log"
image="$(docker image inspect quantedge-comparison:scratch --format '{{.Id}}')"
docker image inspect "$parent" "$image" > "$out/lineage.json"
python3 - "$out/lineage.json" <<'PY'
import json,sys
p,c=json.load(open(sys.argv[1]))
assert not set(p["RootFS"]["Layers"]) & set(c["RootFS"]["Layers"])
assert c["Config"]["User"]=="10001:10001"
PY
args=(--rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --pids-limit 128 --memory 1024m --cpus 1 --tmpfs /tmp:rw,noexec,nosuid,nodev,size=128m,mode=1777 --user 10001:10001)
if ! docker run "${args[@]}" --entrypoint /usr/local/bin/python "$image" -c 'import json,shutil,sqlite3,ssl,subprocess; print(json.dumps({"sqlite":sqlite3.sqlite_version,"openssl":ssl.OPENSSL_VERSION,"executables":{n:shutil.which(n) for n in ("sh","awk","busybox","ssl_client","openssl")}})); assert all(shutil.which(n) is None for n in ("sh","awk","busybox","ssl_client")); assert sqlite3.connect(":memory:").execute("select 1").fetchone()==(1,); assert ssl.create_default_context().cert_store_stats()["x509_ca"]>0; subprocess.run(["openssl","version"],check=True)' > "$out/surface.log" 2>&1; then
  cat "$out/surface.log"; status RUNTIME_SMOKE_FAILED; exit 0
fi
cat "$out/surface.log"
docker run "${args[@]}" --entrypoint /usr/local/bin/python "$image" -c 'from pathlib import Path; print(Path("/usr/share/quantedge-source/assembled-files.json").read_text(),end="")' > "$out/assembled-files.json"
docker run "${args[@]}" --entrypoint /usr/local/bin/python "$image" -c 'from pathlib import Path; print(Path("/usr/share/quantedge-source/source-apk-installed.txt").read_text(),end="")' > "$out/source-apk-installed.txt"
cmp "$root/alpine/apk-installed.txt" "$out/source-apk-installed.txt"
python3 deployment/scratch_ownership_review.py "$out"
docker run "${args[@]}" -v "$(pwd)/deployment:/review:ro" --entrypoint /usr/local/bin/python "$image" /review/scratch_file_inventory.py > "$out/file-inventory.json"
PYTHONPATH=. python3 deployment/scratch_component_review.py "$out" "$image" "$(git rev-parse HEAD)"
python3 deployment/scratch_native_review.py "$out" "$image" "$(git rev-parse HEAD)"
PYTHONPATH=. python3 deployment/scratch_headless_review.py "$out" "$parent" "$image" "$(git rev-parse HEAD)"
docker run "${args[@]}" -v "$(pwd)/deployment:/review:ro" -v "$out/native-review.json:/native-review.json:ro" --entrypoint /usr/local/bin/python "$image" /review/scratch_loader_probe.py /native-review.json > "$out/loader-probe.json"
python3 deployment/scratch_loader_review.py "$out" "$image" "$(git rev-parse HEAD)"
bash deployment/check_scratch_rebuild.sh "$parent" "$image" "$out"
# Missing installed-package metadata is not a clean security result.
fixture=""
db_cache="$(mktemp -d)"
cleanup() {
  rm -f "$out/runtime.tar"
  rm -rf "$db_cache"
  if [[ -n "$fixture" ]]; then sudo rm -rf "$fixture"; fi
}
trap cleanup EXIT
docker save "$image" -o "$out/runtime.tar"
sha256sum "$out/runtime.tar" > "$out/archive.sha256"
"$scanner" image --skip-db-update --input "$out/runtime.tar" --scanners vuln --format json --output "$out/vulnerabilities.json" --timeout 10m 2>&1 | tee "$out/scanner.log"
"$secondary/syft" scan "docker-archive:$out/runtime.tar" -o syft-json > "$out/syft.json"
export GRYPE_DB_CACHE_DIR="$db_cache" GRYPE_CHECK_FOR_APP_UPDATE=false
"$secondary/grype" db update
"$secondary/grype" db status -o json > "$out/grype-db-status.json"
find "$db_cache" -type f -name '*.db' -print0 | sort -z | xargs -0 -r sha256sum > "$out/grype-db.sha256"
test -s "$out/grype-db.sha256"
GRYPE_DB_AUTO_UPDATE=false "$secondary/grype" "sbom:$out/syft.json" -o json > "$out/grype.json"
python3 - "$out" <<'PY'
import json,sys,hashlib
from pathlib import Path
p=Path(sys.argv[1])
names=("syft.json","grype.json","grype-db-status.json","grype-db.sha256","vulnerabilities.json","archive.sha256","ownership-review.json","inherited-source-security.json")
raw={n:(p/n).read_bytes() for n in names}
g=json.loads(raw["grype.json"])
s=json.loads(raw["syft.json"])
assert isinstance(g["matches"],list) and isinstance(s["artifacts"],list)
r={"classification":"SCRATCH_SCAN_EVIDENCE_ONLY","grype_matches":len(g["matches"]),
   "syft_artifacts":len(s["artifacts"]),"syft_apk_artifacts":sum(a.get("type")=="apk" for a in s["artifacts"]),
   "source_blockers_inherited":True,"coverage":"UNVERIFIED","release_authorized":False,
   "evidence_sha256":{n:hashlib.sha256(v).hexdigest() for n,v in raw.items()}}
(p/"scan-review.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
print(json.dumps(r,sort_keys=True))
PY
if ! docker run "${args[@]}" -v "$(pwd)/tests:/app/tests:ro" -v "$(pwd)/deployment:/app/deployment:ro" \
  -v "$(pwd)/.github:/app/.github:ro" -v "$(pwd)/docs:/app/docs:ro" \
  -v "$(pwd)/evidence:/app/evidence:ro" -v "$(pwd)/examples:/app/examples:ro" \
  --entrypoint /usr/local/bin/python "$image" /app/deployment/alpine_regression.py > "$out/regression.log" 2>&1; then
  cat "$out/regression.log"; status PORTABLE_REGRESSION_FAILED; exit 0
fi
cat "$out/regression.log"
fixture="$(mktemp -d)"
chmod 755 "$fixture"
mkdir -m 700 "$fixture/state"
PYTHONPATH=. python3 deployment/signed_smoke.py prepare "$fixture/state" "$fixture/policy.json"
chmod 444 "$fixture/policy.json"
sudo chown -R 10001:10001 "$fixture/state"
service_args=("${args[@]}" --init -v "$fixture/state:/state" -v "$fixture/policy.json:/policy.json:ro")
docker run "${service_args[@]}" "$image" --root /state --policy /policy.json --cycles 1 > "$out/first.json"
docker run "${service_args[@]}" "$image" --root /state --policy /policy.json --cycles 1 > "$out/restart.json"
python3 -c 'import json,sys; a,b=[json.load(open(p)) for p in sys.argv[1:]]; assert a["outcomes"]=={"COMPLETE":1} and b["outcomes"]=={"IDLE":1}; assert all(r["real_orders"]==0 and r["production_admission"] is False for r in (a,b))' "$out/first.json" "$out/restart.json"
sudo chown -R "$(id -u):$(id -g)" "$fixture/state"
PYTHONPATH=. python3 deployment/signed_smoke.py verify "$fixture/state" "$fixture/policy.json" > "$out/signed-verification.json"
status SIGNED_SERVICE_AND_REGRESSION_PASSED_SECURITY_UNVERIFIED
bash deployment/check_deterministic_scratch.sh "$parent" "$image" "$out"
bash deployment/check_scratch_workload.sh "$image" "$out"
