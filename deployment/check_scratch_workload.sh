#!/usr/bin/env bash
# Synthetic disposable fixtures only; no real ledgers or credentials.
set -euo pipefail
image="${1:?candidate image ID}" out="${2:?evidence directory}"
[[ "$image" =~ ^sha256:[0-9a-f]{64}$ ]]
dir="$out/workload"; mkdir "$dir"
args=(--rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges
      --pids-limit 128 --memory 1024m --cpus 1 --tmpfs /tmp:rw,noexec,nosuid,nodev,size=128m,mode=1777
      --user 10001:10001 --init --env PYTHONPATH=/app
      -v "$(pwd)/deployment:/app/deployment:ro" --entrypoint /usr/local/bin/python)
run_fixture() {
  local name="$1"; shift
  timeout 240 docker run "${args[@]}" "$image" "$@" | tee "$dir/$name.json"
}
run_fixture baseline /app/deployment/operational_workload.py
run_fixture extended /app/deployment/operational_workload.py --jobs 24 --concurrency 6
run_fixture interruption /app/deployment/interruption_rehearsal.py
run_fixture real-clock-interruption /app/deployment/interruption_rehearsal.py --real-clock
python3 deployment/scratch_workload_review.py "$dir" "$image" "$(git rev-parse HEAD)"
