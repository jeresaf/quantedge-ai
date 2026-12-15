#!/usr/bin/env bash
# Only fresh synthetic fixtures. Never change production compose or use existing state.
set -euo pipefail
root="${1:?comparison evidence}"
out="$root/migration"; mkdir "$out"
baseline="$(docker image inspect quantedge-comparison:baseline --format '{{.Id}}')"
scratch="$(docker image inspect quantedge-comparison:scratch --format '{{.Id}}')"
python3 - "$root" "$baseline" "$scratch" <<'PY'
import json,sys
from pathlib import Path
p=Path(sys.argv[1])
b=json.loads((p/"baseline/build-evidence.json").read_text())
s=json.loads((p/"scratch/experiment.json").read_text())
c=json.loads((p/"scratch/custody/review.json").read_text())
assert b["image_id"]==sys.argv[2]
assert s["image_id"]==c["image_id"]==sys.argv[3]
assert c["status"]=="PASS" and c["production_admission"] is False
PY
fixture="$(mktemp -d)"
trap 'sudo rm -rf -- "$fixture"' EXIT
chmod 755 "$fixture"
for direction in forward reverse; do
  mkdir -m 700 "$fixture/$direction"
  PYTHONPATH=. python3 deployment/signed_smoke.py prepare "$fixture/$direction" "$fixture/$direction-policy.json"
  chmod 444 "$fixture/$direction-policy.json"
  sudo chown -R 10001:10001 "$fixture/$direction"
  args=(--rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges
        --init --pids-limit 64 --memory 1024m --cpus 1 --tmpfs /tmp:rw,noexec,nosuid,nodev,size=32m,mode=1777
        --user 10001:10001 -v "$fixture/$direction:/state" -v "$fixture/$direction-policy.json:/policy.json:ro"
        -v "$(pwd)/deployment:/app/deployment:ro" --env PYTHONPATH=/app)
  if [[ "$direction" == forward ]]; then
    source="$baseline"; target="$scratch"
  else
    source="$scratch"; target="$baseline"
  fi
  # Read and reconcile pending state in the source, then complete it in the target.
  docker run "${args[@]}" --entrypoint python "$source" /app/deployment/migration_fixture_review.py pending /state /policy.json > "$out/$direction-pending-source.json"
  docker run "${args[@]}" --entrypoint python "$target" /app/deployment/migration_fixture_review.py pending /state /policy.json > "$out/$direction-pending-target.json"
  docker run "${args[@]}" "$target" --root /state --policy /policy.json --cycles 1 > "$out/$direction-complete.json"
  docker run "${args[@]}" --entrypoint python "$target" /app/deployment/signed_smoke.py verify /state /policy.json > "$out/$direction-verified-target.json"
  docker run "${args[@]}" --entrypoint python "$source" /app/deployment/signed_smoke.py verify /state /policy.json > "$out/$direction-verified-source.json"
  docker run "${args[@]}" "$source" --root /state --policy /policy.json --cycles 1 > "$out/$direction-rollback.json"
  docker run "${args[@]}" --entrypoint python "$source" /app/deployment/signed_smoke.py verify /state /policy.json > "$out/$direction-verified-rollback.json"
  docker run "${args[@]}" "$target" --root /state --policy /policy.json --cycles 1 > "$out/$direction-return.json"
  docker run "${args[@]}" --entrypoint python "$target" /app/deployment/signed_smoke.py verify /state /policy.json > "$out/$direction-verified-return.json"
done
python3 deployment/runtime_migration_review.py "$out" "$baseline" "$scratch" "$(git rev-parse HEAD)"
