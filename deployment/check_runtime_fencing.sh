#!/usr/bin/env bash
# Two overlapping runtimes, disposable state only.
set -euo pipefail
root="${1:?comparison evidence}"
out="$root/fencing"; mkdir "$out"
baseline="$(docker image inspect quantedge-comparison:baseline --format '{{.Id}}')"
scratch="$(docker image inspect quantedge-comparison:scratch --format '{{.Id}}')"
python3 - "$root/migration/review.json" "$baseline" "$scratch" <<'PY'
import json,sys
r=json.load(open(sys.argv[1]))
assert r["status"]=="PASS" and r["baseline_image_id"]==sys.argv[2] and r["scratch_image_id"]==sys.argv[3]
PY
fixture="$(mktemp -d)"
holder=""
cleanup() {
  if [[ -n "$holder" ]]; then docker rm -f "$holder" >/dev/null 2>&1 || true; fi
  sudo rm -rf -- "$fixture"
}
trap cleanup EXIT
chmod 755 "$fixture"
for direction in forward reverse; do
  mkdir -m 700 "$fixture/$direction" "$fixture/$direction-control"
  PYTHONPATH=. python3 deployment/signed_smoke.py prepare "$fixture/$direction" "$fixture/$direction-policy.json"
  chmod 444 "$fixture/$direction-policy.json"
  sudo chown -R 10001:10001 "$fixture/$direction" "$fixture/$direction-control"
  args=(--network none --read-only --cap-drop ALL --security-opt no-new-privileges --init
        --pids-limit 64 --memory 1024m --cpus 1 --tmpfs /tmp:rw,noexec,nosuid,nodev,size=32m,mode=1777
        --user 10001:10001 -v "$fixture/$direction:/state" -v "$fixture/$direction-policy.json:/policy.json:ro"
        -v "$(pwd)/deployment:/app/deployment:ro" --env PYTHONPATH=/app --entrypoint python)
  control="$fixture/$direction-control"
  if [[ "$direction" == forward ]]; then source="$baseline"; target="$scratch"; else source="$scratch"; target="$baseline"; fi
  holder="$(docker run -d "${args[@]}" -v "$control:/control" "$source" /app/deployment/runtime_fencing_fixture.py hold)"
  for ((i=0;i<80;i++)); do
    docker logs "$holder" > "$out/$direction-holder.json"
    if [[ -s "$out/$direction-holder.json" ]]; then break; fi
    [[ "$(docker inspect "$holder" --format '{{.State.Running}}')" == true ]]
    sleep .25
  done
  python3 -c 'import json,sys; assert json.load(open(sys.argv[1]))["status"]=="HOLDER_READY"' "$out/$direction-holder.json"
  timeout 30 docker run --rm "${args[@]}" -v "$control:/control:ro" "$target" /app/deployment/runtime_fencing_fixture.py contend > "$out/$direction-contend.json"
  [[ "$(docker inspect "$holder" --format '{{.State.Running}}')" == true ]]
  docker kill --signal KILL "$holder" >/dev/null
  [[ "$(docker wait "$holder")" == 137 ]]
  docker rm "$holder" >/dev/null
  holder=""
  timeout 30 docker run --rm "${args[@]}" -v "$control:/control:ro" "$target" /app/deployment/runtime_fencing_fixture.py recover > "$out/$direction-recover.json"
  timeout 30 docker run --rm "${args[@]}" -v "$control:/control:ro" "$source" /app/deployment/runtime_fencing_fixture.py verify > "$out/$direction-verify.json"
done
python3 deployment/runtime_fencing_review.py "$out" "$baseline" "$scratch" "$(git rev-parse HEAD)"
