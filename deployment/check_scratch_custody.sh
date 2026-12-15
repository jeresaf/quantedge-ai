#!/usr/bin/env bash
# Qualification only. Mount native tools read-only; never mount an existing ledger.
set -euo pipefail
root="${1:?comparison evidence}" tools="${2:?fresh custody tool build}"
out="$root/scratch/custody"; mkdir "$out"
image="$(docker image inspect quantedge-comparison:scratch --format '{{.Id}}')"
python3 - "$root/scratch/experiment.json" "$root/scratch/workload/review.json" "$image" <<'PY'
import json,sys
a,b=[json.load(open(p)) for p in sys.argv[1:3]]
assert a["image_id"]==b["image_id"]==sys.argv[3]
assert a["experiment_status"]=="SIGNED_SERVICE_AND_REGRESSION_PASSED_SECURITY_UNVERIFIED"
assert b["status"]=="PASS"
PY
for f in build.go.mod build.go.sum build-modules.txt age-build.txt age-keygen-build.txt; do
  cp "$tools/$f" "$out/$f"
done
sha256sum "$tools/age" "$tools/age-keygen" > "$out/tool-sha256.txt"
args=(--rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges
      --pids-limit 128 --memory 1024m --cpus 1 --tmpfs /tmp:rw,noexec,nosuid,nodev,size=128m,mode=1777
      --user 10001:10001 --init --env PYTHONPATH=/app:/app/tests
      --env PATH=/custody-tools:/usr/local/bin:/usr/bin:/bin
      -v "$tools:/custody-tools:ro" -v "$(pwd)/deployment:/app/deployment:ro"
      -v "$(pwd)/tests:/app/tests:ro" --entrypoint /usr/local/bin/python)
timeout 240 docker run "${args[@]}" "$image" -m unittest discover -s /app/tests -p test_encrypted_backup.py -v 2>&1 | tee "$out/encrypted-tests.log"
grep -Eq '^Ran 2 tests ' "$out/encrypted-tests.log"
grep -qx 'OK' "$out/encrypted-tests.log"
timeout 240 docker run "${args[@]}" "$image" /app/deployment/scratch_loss_rehearsal.py | tee "$out/loss-recovery.json"
python3 - "$out" "$image" "$(git rev-parse HEAD)" <<'PY'
import hashlib,json,re,sys
from pathlib import Path
p=Path(sys.argv[1])
r=json.loads((p/"loss-recovery.json").read_text())
assert r["classification"]=="DISPOSABLE_ENCRYPTED_LOSS_REHEARSAL"
assert r["status"]=="PASS" and r["reserved"]==r["started"]==7
assert r["source_deleted"] is True and r["plaintext_snapshot_deleted"] is True
assert r["negative_checks"]==["wrong_identity","wrong_manifest","damaged_ciphertext"]
assert r["snapshot_execution"]=="BLOCKED" and r["real_orders"]==0
assert r["production_admission"] is False
assert re.fullmatch("[0-9a-f]{64}",r["evidence_sha256"])
r.update(image_id=sys.argv[2],source_commit=sys.argv[3],encrypted_tests_passed=2,
         custody_tools_external=True,physical_host_recovery=False,source_blockers_inherited=True,
         release_authorized=False,artifact_sha256={f.name:hashlib.sha256(f.read_bytes()).hexdigest()
                                                   for f in sorted(p.iterdir()) if f.is_file()})
(p/"review.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
print(json.dumps(r,sort_keys=True))
PY
