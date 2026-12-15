#!/usr/bin/env bash
# Exact-image offline fixture evidence; no production or provider admission.
set -euo pipefail
umask 077
cd "$(git rev-parse --show-toplevel)"
root="${1:?comparative evidence directory}"
revision="$(git rev-parse HEAD)"
out="$root/provider-runtime"
mkdir "$out"
# Use the exact images named by the existing comparative review, not rebuilt tags.
python3 - "$root" "$revision" > "$out/images.txt" <<'PY'
import json,re,sys
from pathlib import Path
p=Path(sys.argv[1]); revision=sys.argv[2]
s=json.loads((p/"qualification-summary.json").read_text())
r=json.loads((p/"open-runtime-review.json").read_text())
if s["source_commit"]!=revision or r["source_commit"]!=revision:
    raise ValueError("comparison revision mismatch")
if s["operational_status"]!="PASS" or s["security_gate"]!="BLOCKED" or r["security_gate"]!="BLOCKED":
    raise ValueError("comparison scope mismatch")
for key in ("alpine_image_id","scratch_image_id"):
    image=s[key]
    if not re.fullmatch("sha256:[0-9a-f]{64}",image) or image!=r[key]:
        raise ValueError("image identity mismatch")
    print(image)
PY
mapfile -t images < "$out/images.txt"
[[ "${#images[@]}" == 2 ]]
args=(--rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --pids-limit 128 --memory 1024m --cpus 1 --tmpfs /tmp:rw,noexec,nosuid,nodev,size=128m,mode=1777 --user 10001:10001)
program='from quantedge.experiment_registry import canonical; from quantedge.provider_acceptance import qualification as provider; from quantedge.provider_monetary import qualification as monetary; print(canonical({"provider":provider(),"monetary":monetary()}))'
python3 -B -c "$program" > "$out/host.json"
for index in 0 1; do
  image="${images[$index]}"
  [[ "$(docker image inspect "$image" --format '{{.Id}}')" == "$image" ]]
  kind=alpine
  if [[ "$index" == 1 ]]; then kind=scratch; fi
  docker run "${args[@]}" -v "$PWD/deployment:/app/deployment:ro" -v "$PWD/evidence:/app/evidence:ro" \
    --entrypoint /usr/local/bin/python "$image" -B -c "$program" > "$out/$kind.json"
  cmp "$out/host.json" "$out/$kind.json"
done
python3 - "$root" "$revision" <<'PY'
import hashlib,json,sys
from pathlib import Path
root=Path(sys.argv[1]); revision=sys.argv[2]; p=root/"provider-runtime"
s=json.loads((root/"qualification-summary.json").read_text())
r=json.loads((p/"host.json").read_text())
a,b=r["provider"],r["monetary"]
if a["status"]!="PASS_CONSOLIDATED_OFFLINE_PROVIDER_FIXTURES_ONLY" or b["status"]!="PASS_OFFLINE_MONETARY_FIXTURES_ONLY":
    raise ValueError("provider qualification mismatch")
if (a["named_fixture_cases"],a["accepted_cases"],a["denied_cases"],a["uncertain_cases"])!=(219,82,132,5):
    raise ValueError("provider coverage mismatch")
if len(b["cases"])!=13 or b["race"]!={"contenders":4,"winners":2,"denied":2}:
    raise ValueError("monetary coverage mismatch")
for row in (a,b):
    if any(row[k] is not False for k in ("provider_connected","credential_loaded","research_admission","production_admission","release_authorized")) or any(type(row[k]) is not int or row[k]!=0 for k in ("actual_api_spend","model_calls","economic_evaluations","real_orders")) or row["promotion"]!="BLOCKED":
        raise ValueError("authority mismatch")
names=("qualification-summary.json","open-runtime-review.json","provider-runtime/images.txt","provider-runtime/host.json","provider-runtime/alpine.json","provider-runtime/scratch.json")
result={"classification":"COMBINED_EXACT_IMAGE_OFFLINE_PROVIDER_FIXTURES_ONLY","source_commit":revision,
        "alpine_image_id":s["alpine_image_id"],"scratch_image_id":s["scratch_image_id"],
        "provider_cases":219,"monetary_cases":13,"report_bytes_equal":True,
        "evidence_sha256":{n:hashlib.sha256((root/n).read_bytes()).hexdigest() for n in names},
        "status":"PASS_OFFLINE_IMAGE_FIXTURES_ONLY","security_gate":"BLOCKED",
        "provider_connected":False,"credential_loaded":False,"research_admission":False,
        "production_admission":False,"release_authorized":False,"holdout_release_authorized":False,
        "actual_api_spend":0,"model_calls":0,"economic_evaluations":0,"real_orders":0,"promotion":"BLOCKED"}
with (p/"result.json").open("x") as f:
    json.dump(result,f,sort_keys=True);f.write("\n")
print(json.dumps(result,sort_keys=True))
PY
(cd "$out"; sha256sum *.json images.txt > SHA256SUMS; sha256sum --check SHA256SUMS)
