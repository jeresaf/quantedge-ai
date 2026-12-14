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
# Missing installed-package metadata is not a clean security result.
trap 'rm -f "$out/runtime.tar"' EXIT
docker save "$image" -o "$out/runtime.tar"
sha256sum "$out/runtime.tar" > "$out/archive.sha256"
"$scanner" image --skip-db-update --input "$out/runtime.tar" --scanners vuln --format json --output "$out/vulnerabilities.json" --timeout 10m 2>&1 | tee "$out/scanner.log"
"$secondary/syft" scan "docker-archive:$out/runtime.tar" -o syft-json > "$out/syft.json"
if ! docker run "${args[@]}" -v "$(pwd)/tests:/app/tests:ro" -v "$(pwd)/deployment:/app/deployment:ro" \
  -v "$(pwd)/.github:/app/.github:ro" -v "$(pwd)/docs:/app/docs:ro" \
  -v "$(pwd)/evidence:/app/evidence:ro" -v "$(pwd)/examples:/app/examples:ro" \
  --entrypoint /usr/local/bin/python "$image" /app/deployment/alpine_regression.py > "$out/regression.log" 2>&1; then
  cat "$out/regression.log"; status PORTABLE_REGRESSION_FAILED; exit 0
fi
cat "$out/regression.log"
status PORTABLE_REGRESSION_PASSED_SECURITY_UNVERIFIED
