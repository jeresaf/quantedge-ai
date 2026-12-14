#!/usr/bin/env bash
# Hosted disposable fixtures only; no production promotion.
set -euo pipefail
root="${1:?fresh evidence root required}"
scanner="${2:?verified scanner path required}"
secondary="${3:?verified secondary scanner directory required}"
mkdir "$root"
root="$(realpath "$root")"
baseline="$(awk '$1=="FROM"{print $2}' deployment/Dockerfile)"
[[ "$baseline" =~ ^python@sha256:[0-9a-f]{64}$ ]]
docker pull --platform linux/amd64 python:3.13-slim-bookworm
candidate="$(docker image inspect python:3.13-slim-bookworm --format '{{index .RepoDigests 0}}')"
[[ "$candidate" =~ @sha256:[0-9a-f]{64}$ ]]
docker build --platform linux/amd64 -f deployment/Dockerfile -t quantedge-comparison:baseline .
docker build --platform linux/amd64 --build-arg "BASE_IMAGE=$candidate" -f deployment/Dockerfile.comparison -t quantedge-comparison:candidate .
alpine="python@sha256:b47659d21a60135f52f162f9a9234784dcef99bdbaf6cd57c8486bfd0eddb29d"
docker pull --platform linux/amd64 "$alpine"
[[ "$alpine" =~ @sha256:[0-9a-f]{64}$ ]]
docker build --platform linux/amd64 --build-arg "BASE_IMAGE=$alpine" -f deployment/Dockerfile.alpine-comparison -t quantedge-comparison:alpine .
for kind in baseline candidate alpine; do
  out="$root/$kind"
  mkdir "$out"
  image="$(docker image inspect "quantedge-comparison:$kind" --format '{{.Id}}')"
  base="$baseline"
  if [[ "$kind" == candidate ]]; then base="$candidate"; fi
  package_type=deb
  if [[ "$kind" == alpine ]]; then
    base="$alpine"
    package_type=apk
    docker run --rm --network none --entrypoint python "$image" -c 'from pathlib import Path
for block in Path("/lib/apk/db/installed").read_text().split("\n\n"):
    fields = {line[0]: line[2:] for line in block.splitlines() if len(line)>2 and line[1]==":"}
    if not block.strip(): continue
    print(fields["P"], fields["V"], fields["A"], sep="\t")' > "$out/os-packages.tsv"
  else
  docker run --rm --network none --entrypoint dpkg-query "$image" -W -f='${binary:Package}\t${Version}\t${Architecture}\t${db:Status-Status}\n' | awk -F '\t' '$4=="installed"{OFS="\t";print $1,$2,$3}' > "$out/os-packages.tsv"
  fi
  docker run --rm --network none --entrypoint python "$image" -c 'import importlib.metadata as m,json; print(json.dumps(sorted(({"name":d.metadata["Name"],"version":d.version} for d in m.distributions()),key=lambda d:d["name"].lower())))' > "$out/python-packages.json"
  python3 deployment/release_inventory.py --commit "$(git rev-parse HEAD)" --base "$base" --image "$image" --package-type "$package_type" --os-packages "$out/os-packages.tsv" --python-packages "$out/python-packages.json" --output "$out"
  docker save "$image" -o "$root/runtime.tar"
  "$scanner" image --skip-db-update --input "$root/runtime.tar" --scanners vuln --format json --output "$out/vulnerabilities.json" --timeout 10m 2>&1 | tee "$out/scanner.log"
  if [[ "$kind" == alpine ]]; then
    bash deployment/secondary_runtime_scan.sh "$secondary" "$root/runtime.tar" "$out"
  fi
  rm "$root/runtime.tar"
  python3 deployment/vulnerability_gate.py "$out"
  python3 deployment/comparison_coverage.py "$out"
  if [[ "$kind" == alpine ]]; then
    # Fetch distribution advisory evidence on the host, never inside the runtime.
    docker run --rm --network none --entrypoint cat "$image" /lib/apk/db/installed > "$out/apk-installed.txt"
    for channel in main community; do
      curl --fail --silent --show-error --location --retry 2 --max-time 60 --max-filesize 33554432 "https://secdb.alpinelinux.org/v3.25/$channel.json" -o "$out/secdb-$channel.json" || {
        rm -f "$out/secdb-$channel.json"
        echo "Alpine advisory feed unavailable: $channel" >&2
      }
    done
    python3 deployment/alpine_secdb_review.py "$out"
    python3 deployment/alpine_version_review.py "$out" "$image"
    python3 deployment/combined_runtime_review.py "$out"
    bash deployment/probe_alpine_remediation.sh "$image" "$out"
    python3 deployment/runtime_remediation_review.py "$out"
    docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --user 10001:10001 --pids-limit 64 --memory 256m --cpus 1 --entrypoint python "$image" -c 'import json,shutil,sqlite3,sys; print(json.dumps({"executables":{n:shutil.which(n) for n in ("sqlite3","busybox","awk","sh","openssl","ssl_client")},"python":sys.version,"sqlite_library":sqlite3.sqlite_version},sort_keys=True))' > "$out/runtime-surface.json"
    python3 deployment/runtime_applicability_review.py "$out"
    # Run the complete portable suite, retaining the Debian-only module on host CI.
    docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --pids-limit 128 --memory 1024m --cpus 1 --tmpfs /tmp:rw,noexec,nosuid,nodev,size=128m,mode=1777 --user 10001:10001 \
      -v "$(pwd)/tests:/app/tests:ro" -v "$(pwd)/deployment:/app/deployment:ro" \
      -v "$(pwd)/.github:/app/.github:ro" -v "$(pwd)/docs:/app/docs:ro" \
      -v "$(pwd)/evidence:/app/evidence:ro" -v "$(pwd)/examples:/app/examples:ro" \
      --entrypoint python "$image" /app/deployment/alpine_regression.py > "$out/regression.log" 2>&1 || { cat "$out/regression.log"; exit 1; }
    cat "$out/regression.log"
  fi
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
  rm -rf "$fixture"
done
python3 - "$root" <<'PY'
import json,sys
from pathlib import Path
root=Path(sys.argv[1])
rows={k:json.loads((root/k/"security-decision.json").read_text()) for k in ("baseline","candidate","alpine")}
coverage={k:json.loads((root/k/"coverage.json").read_text()) for k in rows}
result={"applicability":json.loads((root/"alpine"/"applicability-review.json").read_text()),"remediation":json.loads((root/"alpine"/"remediation-review.json").read_text()),"combined_security":json.loads((root/"alpine"/"combined-security.json").read_text()),"secondary_scan":json.loads((root/"alpine"/"secondary-review.json").read_text()),"alpine_version_review":json.loads((root/"alpine"/"version-review.json").read_text()),"alpine_secdb":json.loads((root/"alpine"/"secdb-review.json").read_text()),"coverage":coverage,"classification":"COMPARATIVE_CANDIDATE_EVIDENCE_ONLY","runtimes":rows,"promotion":"BLOCKED","production_admission":False,"real_orders":0}
(root/"comparison.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
print(json.dumps(result,sort_keys=True))
PY
