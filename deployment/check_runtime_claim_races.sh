#!/usr/bin/env bash
# Four fresh fixtures; four contenders each. No existing state or credentials.
set -euo pipefail
root="${1:?comparison evidence}"
out="$root/claim-races"; mkdir "$out"
baseline="$(docker image inspect quantedge-comparison:baseline --format '{{.Id}}')"
scratch="$(docker image inspect quantedge-comparison:scratch --format '{{.Id}}')"
python3 - "$root/fencing/review.json" "$baseline" "$scratch" <<'PY'
import json,sys
r=json.load(open(sys.argv[1]))
assert r["status"]=="PASS" and r["baseline_image_id"]==sys.argv[2] and r["scratch_image_id"]==sys.argv[3]
PY
fixture="$(mktemp -d)"
cids=()
cleanup() {
  for cid in "${cids[@]}"; do docker rm -f "$cid" >/dev/null 2>&1 || true; done
  sudo rm -rf -- "$fixture"
}
trap cleanup EXIT
chmod 755 "$fixture"
workers=(debian-0 scratch-0 debian-1 scratch-1)
for trial in 0 1 2 3; do
  dir="$fixture/$trial"; mkdir -m 755 "$dir"
  mkdir -m 700 "$dir/state"
  mkdir -m 755 "$dir/control"
  PYTHONPATH=. python3 deployment/signed_smoke.py prepare "$dir/state" "$dir/policy.json"
  chmod 444 "$dir/policy.json"
  sudo chown -R 10001:10001 "$dir/state" "$dir/control"
  args=(--network none --read-only --cap-drop ALL --security-opt no-new-privileges --init
        --pids-limit 64 --memory 256m --cpus 1 --tmpfs /tmp:rw,noexec,nosuid,nodev,size=32m,mode=1777
        --user 10001:10001 -v "$dir/state:/state" -v "$dir/policy.json:/policy.json:ro"
        -v "$(pwd)/deployment:/app/deployment:ro" --env PYTHONPATH=/app --entrypoint python)
  cids=()
  for ((i=0;i<4;i++)); do
    worker="${workers[$(((i+trial)%4))]}"
    image="$baseline"; [[ "$worker" != scratch-* ]] || image="$scratch"
    cids+=("$(docker run -d "${args[@]}" -v "$dir/control:/control" "$image" /app/deployment/runtime_claim_race.py contend "$worker")")
  done
  for ((i=0;i<80;i++)); do
    ready=0
    for worker in "${workers[@]}"; do
      if [[ -f "$dir/control/$worker.ready" ]]; then ready=$((ready+1)); fi
    done
    [[ "$ready" != 4 ]] || break
    sleep .25
  done
  [[ "$ready" == 4 ]]
  sudo touch "$dir/control/go"
  for ((i=0;i<4;i++)); do
    cid="${cids[$i]}"
    worker="${workers[$(((i+trial)%4))]}"
    [[ "$(timeout 45 docker wait "$cid")" == 0 ]]
    docker logs "$cid" > "$out/$trial-$worker.json"
    docker rm "$cid" >/dev/null
  done
  cids=()
  timeout 30 docker run --rm "${args[@]}" "$baseline" /app/deployment/runtime_claim_race.py inspect > "$out/$trial-debian-claimed.json"
  timeout 30 docker run --rm "${args[@]}" "$scratch" /app/deployment/runtime_claim_race.py inspect > "$out/$trial-scratch-claimed.json"
  deadline="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["deadline"])' "$out/$trial-debian-claimed.json")"
  timeout 30 docker run --rm "${args[@]}" "$scratch" /app/deployment/runtime_claim_race.py recover "$deadline" > "$out/$trial-scratch-recovered.json"
  timeout 30 docker run --rm "${args[@]}" "$baseline" /app/deployment/runtime_claim_race.py recover "$deadline" > "$out/$trial-debian-recovered.json"
done
python3 deployment/runtime_claim_race_review.py "$out" "$baseline" "$scratch" "$(git rev-parse HEAD)"
